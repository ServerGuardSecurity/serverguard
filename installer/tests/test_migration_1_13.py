"""Migration 1.12.0 -> 1.13.0 on a database with data.

The database of 1.12.0 is schema.sql up to the block of 1.13.0. After the
migration every grant keeps its meaning, the eight system roles keep all their
permissions, and a new installation (schema.sql) equals an updated one.
"""

import os
import unittest
import uuid
from pathlib import Path

import pytest

DSN = os.environ.get("SERVERGUARD_TEST_DSN")
INSTALLER = Path(__file__).resolve().parent.parent
SCHEMA = (INSTALLER / "modules/postgresql/schema.sql").read_text(encoding="utf-8")
MIGRATION = (INSTALLER / "fastapi/migration_1.13.0_access_control.sql").read_text(encoding="utf-8")


def later_migrations() -> list[str]:
    """Every migration after 1.13.0, in the order of migrate.py."""
    import sys

    sys.path.insert(0, str(INSTALLER / "fastapi"))
    import migrate

    after = [name for version, name in migrate.MIGRATIONS
             if migrate.version_number(version) > migrate.version_number("1.13.0")]
    return [(INSTALLER / "fastapi" / name).read_text(encoding="utf-8") for name in after]
MARKER = "-- ============================================================================\n-- Unified access control"

pytestmark = [pytest.mark.integration, pytest.mark.security]


def schema_1_12() -> str:
    return SCHEMA[: SCHEMA.index(MARKER)] + "\nCOMMIT;\n"


@unittest.skipUnless(DSN, "SERVERGUARD_TEST_DSN is not set")
class Migration113Test(unittest.TestCase):
    def database(self, sql: str) -> str:
        import psycopg

        name = "sg_test_" + uuid.uuid4().hex[:8]
        with psycopg.connect(DSN, autocommit=True) as conn:
            if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='serverguard_app'").fetchone():
                conn.execute("CREATE ROLE serverguard_app LOGIN PASSWORD 'unused'")
            conn.execute(f"CREATE DATABASE {name}")
        self.addCleanup(self.drop, name)
        with psycopg.connect(DSN, dbname=name, autocommit=True) as conn:
            conn.execute(sql)
        return name

    @staticmethod
    def drop(name):
        import psycopg

        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE {name} WITH (FORCE)")

    def matrix(self, conn):
        return {
            (role, permission)
            for role, permission in conn.execute(
                """SELECT r.code, p.code FROM roles r JOIN role_permissions rp ON rp.role_id = r.id
                   JOIN permissions p ON p.id = rp.permission_id"""
            ).fetchall()
        }

    def test_update_keeps_every_grant_and_permission(self):
        import psycopg

        name = self.database(schema_1_12())
        with psycopg.connect(DSN, dbname=name) as conn:
            self.assertEqual(conn.execute("SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1").fetchone()[0], "1.12.0")
            organization = conn.execute("SELECT id FROM organizations ORDER BY id LIMIT 1").fetchone()[0]
            dc = conn.execute("INSERT INTO data_centers (organization_id, name) VALUES (%s,'dc') RETURNING id",
                              (organization,)).fetchone()[0]
            user = conn.execute("""INSERT INTO users (username, email, password_hash, status)
                                   VALUES ('old','old@example.com','x','active') RETURNING id""").fetchone()[0]
            conn.execute("INSERT INTO user_roles (user_id, role_id) SELECT %s, id FROM roles WHERE code='operator'",
                         (user,))
            conn.execute("INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'data_center',%s)",
                         (user, dc))
            before = self.matrix(conn)
            conn.commit()
            conn.execute(MIGRATION)
            conn.commit()
            after = self.matrix(conn)
            self.assertEqual(conn.execute("SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1").fetchone()[0], "1.13.0")
            for later in later_migrations():
                conn.execute(later)
                conn.commit()
            self.assertTrue(before <= after, before - after)  # nothing taken from anybody
            grant = conn.execute("""SELECT effect, user_role_id, permissions, conditions, revoked_at
                                    FROM admin_access_grants WHERE user_id=%s""", (user,)).fetchone()
            self.assertEqual(grant, ("allow", None, None, {}, None))
            # The old API replaces plain grants: still possible.
            conn.execute("SET ROLE serverguard_app")
            conn.execute("DELETE FROM admin_access_grants WHERE user_id=%s", (user,))
            conn.execute("RESET ROLE")
            conn.rollback()
            dangerous = conn.execute("""SELECT r.code, p.code FROM roles r JOIN role_permissions rp ON rp.role_id=r.id
                                        JOIN permissions p ON p.id=rp.permission_id
                                        WHERE p.is_dangerous AND r.code <> 'super_admin'""").fetchall()
            self.assertEqual(dangerous, [])
            updated = self.matrix(conn)

        fresh = self.database(SCHEMA)
        with psycopg.connect(DSN, dbname=fresh) as conn:
            self.assertEqual(self.matrix(conn), updated)
            columns = conn.execute("""SELECT table_name, column_name, data_type FROM information_schema.columns
                                      WHERE table_schema='public' ORDER BY 1, 2""").fetchall()
        with psycopg.connect(DSN, dbname=name) as conn:
            self.assertEqual(conn.execute("""SELECT table_name, column_name, data_type FROM information_schema.columns
                                             WHERE table_schema='public' ORDER BY 1, 2""").fetchall(), columns)

    def test_migrate_py_knows_the_migration(self):
        import sys

        sys.path.insert(0, str(INSTALLER / "fastapi"))
        import migrate

        self.assertIn(("1.13.0", "migration_1.13.0_access_control.sql"), migrate.MIGRATIONS)
        self.assertIn(("1.14.0", "migration_1.14.0_ssh_sessions.sql"), migrate.MIGRATIONS)
