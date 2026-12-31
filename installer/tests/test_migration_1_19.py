"""Migration 1.18.0 -> 1.19.0 on a database with people.

The database of 1.18.0 is schema.sql without the block of 1.19.0. After the
migration: every account, id, binding and the history are there; former Super
Administrators are still Super Administrators; everybody else who had one of
the six retired roles is a Viewer with the same scope (allow and deny) and
nothing more; nobody got a permission they did not have.
"""

import os
import sys
import unittest
import uuid
from pathlib import Path

import pytest

DSN = os.environ.get("SERVERGUARD_TEST_DSN")
INSTALLER = Path(__file__).resolve().parent.parent
SCHEMA = (INSTALLER / "modules/postgresql/schema.sql").read_text(encoding="utf-8")
MIGRATION = (INSTALLER / "fastapi/migration_1.19.0_two_roles.sql").read_text(encoding="utf-8")

pytestmark = [pytest.mark.integration, pytest.mark.security]


def schema_1_18() -> str:
    return SCHEMA[: SCHEMA.index(MIGRATION.rstrip())] + "\nCOMMIT;\n"


@unittest.skipUnless(DSN, "SERVERGUARD_TEST_DSN is not set")
class Migration119Test(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.name = "sg_test_" + uuid.uuid4().hex[:8]
        with psycopg.connect(DSN, autocommit=True) as conn:
            if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='serverguard_app'").fetchone():
                conn.execute("CREATE ROLE serverguard_app LOGIN PASSWORD 'unused'")
            conn.execute(f"CREATE DATABASE {self.name}")
        self.addCleanup(self.drop)
        with psycopg.connect(DSN, dbname=self.name, autocommit=True) as conn:
            conn.execute(schema_1_18())

    def drop(self):
        import psycopg

        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE {self.name} WITH (FORCE)")

    def connect(self):
        import psycopg

        return psycopg.connect(DSN, dbname=self.name)

    def person(self, conn, name, *roles, is_super=False, deleted=False):
        """An account with these assignments: (code, expires interval or None)."""
        user = conn.execute(
            """INSERT INTO users (username, email, password_hash, status, is_super_admin, deleted_at)
               VALUES (%s,%s,'x','active',%s,CASE WHEN %s THEN NOW() END) RETURNING id""",
            (name, name + "@example.com", is_super, deleted)).fetchone()[0]
        assignments = []
        for code, expires in roles:
            assignments.append(conn.execute(
                """INSERT INTO user_roles (user_id, role_id, assigned_at, expires_at, reason)
                   SELECT %s, id, NOW() - INTERVAL '7 days', NOW() + %s::interval, 'before'
                   FROM roles WHERE code=%s AND organization_id IS NULL
                   RETURNING id""", (user, expires, code)).fetchone()[0])
        return user, assignments

    def bind(self, conn, user, assignment, scope, target, effect="allow", permissions=None):
        return conn.execute(
            """INSERT INTO admin_access_grants (user_id, scope_type, target_id, user_role_id, effect, permissions)
               VALUES (%s,%s,%s,%s,%s,%s) RETURNING id""",
            (user, scope, target, assignment, effect, permissions)).fetchone()[0]

    def valid_roles(self, conn, user):
        return sorted(row[0] for row in conn.execute(
            """SELECT r.code FROM user_roles ur JOIN roles r ON r.id=ur.role_id
               WHERE ur.user_id=%s AND sg_role_is_valid(ur)""", (user,)).fetchall())

    def test_people_keep_their_accounts_and_scope_and_become_viewers(self):
        with self.connect() as conn:
            self.assertEqual(conn.execute("SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1").fetchone()[0],
                             "1.18.0")
            organization = conn.execute("SELECT id FROM organizations ORDER BY id LIMIT 1").fetchone()[0]
            dc = conn.execute("INSERT INTO data_centers (organization_id, name) VALUES (%s,'dc') RETURNING id",
                              (organization,)).fetchone()[0]
            zone = conn.execute("""INSERT INTO network_zones (organization_id, data_center_id, name)
                                   VALUES (%s,%s,'z') RETURNING id""", (organization, dc)).fetchone()[0]
            servers = [conn.execute("""INSERT INTO servers (organization_id, data_center_id, network_zone_id, name)
                                       VALUES (%s,%s,%s,%s) RETURNING id""",
                                    (organization, dc, zone, f"s{i}")).fetchone()[0]
                       for i in range(3)]
            boss, boss_roles = self.person(conn, "boss", ("security_admin", None), is_super=True)
            op, (op_role,) = self.person(conn, "op", ("operator", None))
            allow = self.bind(conn, op, op_role, "data_center", dc)
            deny = self.bind(conn, op, op_role, "server", servers[2], "deny")
            useless = self.bind(conn, op, op_role, "server", servers[1], permissions=["agents.enroll"])
            pair, (audit_role, view_role) = self.person(conn, "pair", ("auditor", None), ("viewer", None))
            self.bind(conn, pair, audit_role, "server", servers[0])
            self.bind(conn, pair, view_role, "server", servers[1])
            temp, (temp_role,) = self.person(conn, "temp", ("maintenance_support", "10 days"))
            self.bind(conn, temp, temp_role, "server", servers[0])
            gone, _ = self.person(conn, "gone", ("ot_admin", None), deleted=True)
            ended, _ = self.person(conn, "ended", ("infrastructure_admin", "-1 day"))
            plain, _ = self.person(conn, "plain")
            conn.execute("""INSERT INTO access_requests (requester_id, role_id, scope_type, target_id, expires_at, reason)
                            SELECT %s, id, 'server', %s, NOW() + INTERVAL '1 day', 'need'
                            FROM roles WHERE code='operator'""", (op, servers[0]))
            before = conn.execute("SELECT id, username, public_id FROM users ORDER BY id").fetchall()
            assignments_before = conn.execute("SELECT COUNT(*) FROM user_roles").fetchone()[0]
            audit_before = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        with self.connect() as conn:  # migrate.py: one transaction of its own
            conn.execute(MIGRATION)

        with self.connect() as conn:
            self.assertEqual(conn.execute("SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1").fetchone()[0],
                             "1.19.0")
            # Accounts and ids, history of assignments and audit: kept.
            self.assertEqual(conn.execute("SELECT id, username, public_id FROM users ORDER BY id").fetchall(), before)
            self.assertGreaterEqual(conn.execute("SELECT COUNT(*) FROM user_roles").fetchone()[0], assignments_before)
            self.assertGreater(conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0], audit_before)

            # Two built-in roles; the six are archived custom roles.
            self.assertEqual(sorted(r[0] for r in conn.execute("SELECT code FROM roles WHERE is_system").fetchall()),
                             ["super_admin", "viewer"])
            self.assertEqual(conn.execute("""SELECT COUNT(*) FROM roles WHERE code IN ('security_admin',
                'infrastructure_admin','ot_admin','operator','maintenance_support','auditor')
                AND archived_at IS NOT NULL AND NOT is_system""").fetchone()[0], 6)

            # A Super Administrator is still one, and only by the column.
            self.assertTrue(conn.execute("SELECT is_super_admin FROM users WHERE id=%s", (boss,)).fetchone()[0])
            self.assertEqual(self.valid_roles(conn, boss), [])
            self.assertIn("Super Administrator", conn.execute("SELECT revoke_reason FROM user_roles WHERE id=%s",
                                                              (boss_roles[0],)).fetchone()[0])

            # Everybody else with a retired role is a Viewer, once.
            for user in (op, pair, temp):
                self.assertEqual(self.valid_roles(conn, user), ["viewer"], user)
            self.assertEqual(self.valid_roles(conn, gone), [])
            self.assertEqual(self.valid_roles(conn, ended), [])
            self.assertEqual(self.valid_roles(conn, plain), [])
            self.assertFalse(conn.execute("SELECT is_super_admin FROM users WHERE id=%s", (op,)).fetchone()[0])
            # A temporary role becomes a temporary Viewer.
            self.assertIsNotNone(conn.execute(
                """SELECT ur.expires_at FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                   WHERE ur.user_id=%s AND r.code='viewer'""", (temp,)).fetchone()[0])
            # The old Viewer assignment of "pair" is kept, not doubled.
            self.assertEqual(conn.execute("""SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                                             WHERE ur.user_id=%s AND r.code='viewer'""", (pair,)).fetchone()[0], 1)

            # Bindings: the same scope on the Viewer assignment; the old rows revoked, not deleted.
            carried = conn.execute(
                """SELECT g.scope_type, g.target_id, g.effect, g.permissions FROM admin_access_grants g
                   JOIN user_roles ur ON ur.id=g.user_role_id JOIN roles r ON r.id=ur.role_id
                   WHERE g.user_id=%s AND r.code='viewer' AND g.revoked_at IS NULL ORDER BY g.id""", (op,)).fetchall()
            self.assertEqual(carried, [("data_center", dc, "allow", None), ("server", servers[2], "deny", None)])
            for binding in (allow, deny, useless):
                self.assertIsNotNone(conn.execute("SELECT revoked_at FROM admin_access_grants WHERE id=%s",
                                                  (binding,)).fetchone()[0])
            self.assertEqual(conn.execute(
                """SELECT COUNT(*) FROM admin_access_grants g JOIN user_roles ur ON ur.id=g.user_role_id
                   JOIN roles r ON r.id=ur.role_id WHERE g.user_id=%s AND r.code='viewer' AND g.revoked_at IS NULL""",
                (pair,)).fetchone()[0], 2)

            # The record of the migration and the cancelled request.
            outcomes = dict(conn.execute("SELECT old_role_code, outcome FROM role_migration_1_19").fetchall())
            self.assertEqual(outcomes, {"security_admin": "super_admin", "operator": "viewer", "auditor": "viewer",
                                        "maintenance_support": "viewer", "ot_admin": "deleted_user"})
            self.assertEqual(conn.execute("SELECT status FROM access_requests").fetchone()[0], "cancelled")

            # Nobody may do more than before: what rbac reads now is the Viewer only.
            sys.path.insert(0, str(INSTALLER / "fastapi"))
            import permission_registry as registry
            import rbac

            with conn.cursor() as cur:
                for user in (op, pair, temp):
                    access = rbac.build_access(cur, user, "x", False)
                    self.assertEqual(access.permissions, set(registry.SYSTEM_ROLES["viewer"].permissions))
                    self.assertTrue(rbac.is_read_only(access))
                    self.assertFalse(access.can("infrastructure.connection.view"))
                op_access = rbac.build_access(cur, op, "x", False)
                self.assertTrue(op_access.allows("infrastructure.view", "server", servers[0]))
                self.assertFalse(op_access.allows("infrastructure.view", "server", servers[2]))  # the deny
