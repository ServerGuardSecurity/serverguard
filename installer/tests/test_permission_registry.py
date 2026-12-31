"""The Permission Registry against the migrations, the database and the API.

The registry (permission_registry.py) is one place for every permission. These
tests keep it equal to what the migrations write (permissions, role_permissions,
the eight roles of 1.10.0-1.18.0 and the two built-in roles of 1.19.0), to the lists the API still has of its own
(rbac.READ_ONLY_PERMISSIONS, rbac.LEGACY, roles_api.SECTIONS) and to decision В4:
a dangerous permission is never given to a system role but the Super Administrator.
"""

import re
import sys
import unittest
from pathlib import Path

import pytest

INSTALLER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(INSTALLER / "fastapi"))

import permission_registry as registry  # noqa: E402
from access_model import LEVELS  # noqa: E402

from tests.central import CentralTest  # noqa: E402

pytestmark = pytest.mark.security

MIGRATION = INSTALLER / "fastapi/migration_1.10.0_roles.sql"
MIGRATION_1_13 = INSTALLER / "fastapi/migration_1.13.0_access_control.sql"
SCHEMA = INSTALLER / "modules/postgresql/schema.sql"


def permissions_in(sql: str) -> dict[str, tuple[str, str, bool]]:
    """code -> (resource, action, scoped) of the INSERT INTO permissions of a SQL file."""
    start = sql.index("INSERT INTO permissions (code, name, resource, action, scoped, description) VALUES")
    block = sql[start:sql.index("ON CONFLICT (code) DO NOTHING;", start)]
    return {
        m.group(1): (m.group(2), m.group(3), m.group(4) == "TRUE")
        for m in re.finditer(r"\('([a-z_.]+)', '(?:[^']|'')*', '([a-z_]+)', '([a-z_]+)', (TRUE|FALSE),", block)
    }


def permissions_in_1_13(sql: str) -> dict[str, tuple]:
    """The registry rows of migration 1.13.0."""
    start = sql.index("INSERT INTO permissions (code, name, resource, action, scoped, category, risk_level")
    block = sql[start:sql.index("ON CONFLICT (code) DO UPDATE", start)]
    found = {}
    pattern = (r"\('([a-z_.]+)', '(?:[^']|'')*', '([a-z_]+)', '([a-z_]+)', (TRUE|FALSE), '[a-z_]+', '([a-z]+)', "
               r"(TRUE|FALSE), (TRUE|FALSE), ARRAY\[([^\]]*)\], '([0-9.]+)'\)")
    for m in re.finditer(pattern, block):
        levels = tuple(item.strip().strip("'") for item in m.group(8).split(","))
        found[m.group(1)] = (m.group(2), m.group(3), m.group(4) == "TRUE", m.group(5), m.group(6) == "TRUE",
                             m.group(7) == "TRUE", levels, m.group(9))
    return found


def matrix_in(sql: str) -> dict[str, set[str]]:
    """role -> permissions of the INSERT INTO role_permissions ... VALUES of a SQL file."""
    start = sql.index("INSERT INTO role_permissions (role_id, permission_id)")
    block = sql[start:sql.index(") AS m(role, permission)", start)]
    matrix: dict[str, set[str]] = {}
    for role, permission in re.findall(r"\('([a-z_]+)', '([a-z_.]+)'\)", block):
        matrix.setdefault(role, set()).add(permission)
    return matrix


@pytest.mark.unit
class RegistryTest(unittest.TestCase):
    def test_codes_are_unique_and_well_formed(self):
        codes = [p.code for p in registry.PERMISSIONS]
        self.assertEqual(len(codes), len(set(codes)))
        for permission in registry.PERMISSIONS:
            with self.subTest(permission.code):
                self.assertRegex(permission.code, r"^[a-z]+(\.[a-z_]+)+$")
                self.assertIn(permission.risk, registry.RISKS)
                self.assertTrue(set(permission.levels) <= set(LEVELS), permission.levels)
                self.assertIn("global", permission.levels)
                if not permission.scoped:
                    self.assertEqual(permission.levels, ("global",))
                self.assertFalse(permission.read_only and permission.dangerous)

    def test_registry_is_what_migration_1_10_0_writes(self):
        written = permissions_in(MIGRATION.read_text(encoding="utf-8"))
        current = {p.code: (p.resource, p.action, p.scoped) for p in registry.available("1.12.0")}
        self.assertEqual(current, written)

    def test_registry_is_what_a_new_installation_gets(self):
        self.assertEqual(permissions_in(SCHEMA.read_text(encoding="utf-8")),
                         permissions_in(MIGRATION.read_text(encoding="utf-8")))

    def test_system_roles_are_the_matrix_of_the_migration(self):
        """The regression matrix: no permission of the eight roles was added or lost."""
        matrix = matrix_in(MIGRATION.read_text(encoding="utf-8"))
        matrix["super_admin"] = set(permissions_in(MIGRATION.read_text(encoding="utf-8")))  # CROSS JOIN
        self.assertEqual(set(registry.SYSTEM_ROLES_1_10), set(matrix))
        self.assertEqual(len(registry.SYSTEM_ROLES_1_18), 8)
        self.assertEqual(set(registry.SYSTEM_ROLES), {"super_admin", "viewer"})
        self.assertEqual(set(registry.SYSTEM_ROLES_1_18) - set(registry.SYSTEM_ROLES), registry.RETIRED_ROLES)
        for code, role in registry.SYSTEM_ROLES_1_10.items():
            with self.subTest(code):
                self.assertEqual(set(role.permissions), matrix[code])
        self.assertEqual(matrix_in(SCHEMA.read_text(encoding="utf-8")),
                         {k: v for k, v in matrix.items() if k != "super_admin"})

    def test_domains_ranks_and_limits_of_the_system_roles(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        ranks = dict(re.findall(r"\('([a-z_]+)', (\d+)\)", sql[sql.index("UPDATE roles r SET workspace_rank"):]))
        for code, role in registry.SYSTEM_ROLES_1_18.items():
            with self.subTest(code):
                self.assertEqual(str(role.rank), ranks[code])
        old = registry.SYSTEM_ROLES_1_18
        self.assertEqual(old["infrastructure_admin"].domain, "it")
        self.assertEqual(old["ot_admin"].domain, "ot")
        self.assertEqual({c for c, r in old.items() if r.domain != "all"}, {"infrastructure_admin", "ot_admin"})
        self.assertEqual({c: r.max_days for c, r in old.items() if r.max_days}, {"maintenance_support": 30})
        # 1.19.0: both built-in roles act in every domain and have no time limit.
        self.assertEqual({(c, r.domain, r.max_days) for c, r in registry.SYSTEM_ROLES.items()},
                         {("super_admin", "all", None), ("viewer", "all", None)})

    def test_no_dangerous_permission_for_system_roles_but_the_super_administrator(self):
        """Decision В4."""
        dangerous = {p.code for p in registry.PERMISSIONS if p.dangerous}
        self.assertTrue({"ssh.connect", "ssh.connect.privileged", "databases.query.write", "databases.restore",
                         "agents.update", "roles.custom.manage", "access.bindings.manage"} <= dangerous)
        for code, role in registry.SYSTEM_ROLES.items():
            if code != "super_admin":
                with self.subTest(code):
                    self.assertEqual(role.permissions & dangerous, frozenset())

    def test_system_roles_have_only_permissions_of_the_database(self):
        for version, roles in (("1.12.0", registry.SYSTEM_ROLES_1_10), ("1.16.0", registry.SYSTEM_ROLES_1_18),
                               ("1.19.0", registry.SYSTEM_ROLES)):
            current = {p.code for p in registry.available(version)}
            for role in roles.values():
                self.assertTrue(role.permissions <= current, role.code)
            self.assertEqual(roles["super_admin"].permissions, current)

    def test_migration_1_13_0_adds_what_the_registry_says(self):
        sql = MIGRATION_1_13.read_text(encoding="utf-8")
        written = permissions_in_1_13(sql)
        self.assertEqual(written, {p.code: (p.resource, p.action, p.scoped, p.risk, p.read_only, p.dangerous,
                                            p.levels, p.introduced) for p in registry.available("1.13.0")})
        start = sql.index("FROM (VALUES ")
        pairs = re.findall(r"\('([a-z_]+)', '([a-z_.]+)'\)", sql[start:sql.index(") AS m(role, permission)", start)])
        added: dict[str, set[str]] = {}
        for role, permission in pairs:
            added.setdefault(role, set()).add(permission)
        self.assertEqual(added, {r: set(p) for r, p in registry.ADDED_1_13.items() if p})
        for code, role in registry.SYSTEM_ROLES_1_18.items():
            if code != "super_admin":
                self.assertEqual(role.permissions, registry.SYSTEM_ROLES_1_10[code].permissions | added.get(code, set())
                                 | set(registry.ADDED_1_16[code]))
        self.assertIn(sql.split("-- Permission Registry", 1)[1], SCHEMA.read_text(encoding="utf-8"))

    def test_read_only_list_of_the_api_is_the_registry(self):
        import rbac

        self.assertEqual(rbac.READ_ONLY_PERMISSIONS, registry.read_only_codes())
        self.assertEqual(registry.read_only_codes() - registry.read_only_codes("1.12.0"),
                         {"access.bindings.view", "ssh.sessions.view", "databases.view", "servers.operations.view"})
        self.assertEqual(rbac.LEGACY, registry.LEGACY)
        self.assertTrue(registry.is_read_only(registry.SYSTEM_ROLES["viewer"].permissions))
        self.assertTrue(registry.is_read_only(registry.SYSTEM_ROLES_1_18["auditor"].permissions))
        self.assertFalse(registry.is_read_only(registry.SYSTEM_ROLES_1_18["operator"].permissions))
        self.assertFalse(registry.is_read_only({"no.such.permission"}))

    def test_sections_of_the_desktop_name_registered_permissions(self):
        import roles_api

        for section, needs in roles_api.SECTIONS:
            for code in needs:
                with self.subTest(section):
                    self.assertIsNotNone(registry.get(code), code)

    def test_legacy_codes_resolve(self):
        self.assertEqual(registry.get("manage").code, "infrastructure.update")
        self.assertIsNone(registry.get("nothing"))

    def test_planned_permissions_wait_for_their_migration(self):
        planned = {p.code for p in registry.PERMISSIONS} - {p.code for p in registry.available("1.12.0")}
        self.assertIn("ssh.connect", planned)
        self.assertEqual(planned, {p.code for p in registry.PERMISSIONS if p.introduced in ("1.13.0", "1.16.0")})
        self.assertEqual(len(registry.available("1.16.0")), len(registry.PERMISSIONS))


@pytest.mark.unit
class CustomRoleTest(unittest.TestCase):
    """Decision В8: custom roles from registered permissions only."""

    def test_valid_role(self):
        codes = registry.validate_custom_role("night_operator", ["view", "agents.view"], "ot", 14)
        self.assertEqual(codes, {"infrastructure.view", "agents.view"})

    def test_refusals(self):
        cases = {
            ("Night", ("agents.view",), "all", None): "invalid_role_code",
            ("viewer", ("agents.view",), "all", None): "system_role",
            ("night_op", ("agents.view",), "dmz", None): "invalid_domain",
            ("night_op", ("agents.view",), "all", 400): "invalid_period",
            ("night_op", (), "all", None): "empty_role",
            ("night_op", ("agents.fly",), "all", None): "unknown_permission",
        }
        for (code, permissions, domain, days), reason in cases.items():
            with self.subTest(code=code, reason=reason):
                with self.assertRaises(registry.RoleDefinitionError) as caught:
                    registry.validate_custom_role(code, permissions, domain, days)
                self.assertEqual(caught.exception.code, reason)
        self.assertEqual(registry.validate_custom_role("ssh_users", ["ssh.connect"]), {"ssh.connect"})
        with self.assertRaises(registry.RoleDefinitionError):  # a database of 1.12.0 does not have it yet
            registry.validate_custom_role("ssh_users", ["ssh.connect"], schema_version="1.12.0")


@pytest.mark.integration
class RegistryDatabaseTest(CentralTest):
    """A new installation (schema.sql, 1.13.0) has exactly the registry and the matrix."""

    def test_database_is_the_registry(self):
        with self.connect() as conn:
            rows = conn.execute("""SELECT code, resource, action, scoped, risk_level, is_read_only, is_dangerous,
                                          scope_levels, introduced_in FROM permissions""").fetchall()
            self.assertEqual({r[0]: (r[1], r[2], r[3], r[4], r[5], r[6], tuple(r[7]), r[8]) for r in rows},
                             {p.code: (p.resource, p.action, p.scoped, p.risk, p.read_only, p.dangerous, p.levels,
                                       p.introduced) for p in registry.PERMISSIONS})
            rows = conn.execute(
                """SELECT r.code, r.infrastructure_domain, r.workspace_rank, r.max_days,
                          ARRAY(SELECT p.code FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
                                WHERE rp.role_id = r.id)
                   FROM roles r WHERE r.organization_id IS NULL AND r.is_system""").fetchall()
        roles = {code: (domain, rank, days, set(perms)) for code, domain, rank, days, perms in rows}
        self.assertEqual(roles, {r.code: (r.domain, r.rank, r.max_days, set(r.permissions))
                                 for r in registry.SYSTEM_ROLES.values()})


@pytest.mark.unit
class Migration116Test(unittest.TestCase):
    def test_migration_1_16_0_adds_what_the_registry_says(self):
        sql = (INSTALLER / "fastapi/migration_1.16.0_server_operations.sql").read_text(encoding="utf-8")
        start = sql.index("FROM (VALUES ")
        pairs = re.findall(r"\('([a-z_]+)', '([a-z_.]+)'\)", sql[start:sql.index(") AS m(role, permission)", start)])
        added: dict[str, set[str]] = {}
        for role, permission in pairs:
            added.setdefault(role, set()).add(permission)
        self.assertEqual(added, {r: set(p) for r, p in registry.ADDED_1_16.items() if p})
        codes = set(re.findall(r"^\s+\('([a-z_]+\.[a-z_.]+)', '", sql, re.MULTILINE))
        self.assertEqual(codes, {p.code for p in registry.PERMISSIONS if p.introduced == "1.16.0"})
        dangerous = {p.code for p in registry.PERMISSIONS if p.dangerous}
        for role, permissions in added.items():
            self.assertFalse(permissions & dangerous, role)


@pytest.mark.unit
class Migration119Test(unittest.TestCase):
    """1.19.0: two built-in roles. The migration says what the registry says."""

    SQL = (INSTALLER / "fastapi/migration_1.19.0_two_roles.sql").read_text(encoding="utf-8")

    def test_viewer_gets_what_the_registry_says(self):
        start = self.SQL.index("FROM (VALUES ")
        added = set(re.findall(r"\('([a-z_.]+)'\)", self.SQL[start:self.SQL.index(") AS m(permission)", start)]))
        self.assertEqual(added, set(registry.ADDED_1_19_VIEWER))
        self.assertEqual(registry.SYSTEM_ROLES["viewer"].permissions,
                         registry.SYSTEM_ROLES_1_18["viewer"].permissions | added)

    def test_viewer_only_looks_and_never_sees_how_to_sign_in(self):
        viewer = registry.SYSTEM_ROLES["viewer"].permissions
        self.assertTrue(registry.is_read_only(viewer))
        self.assertNotIn("infrastructure.connection.view", viewer)
        self.assertFalse(viewer & {p.code for p in registry.PERMISSIONS if p.dangerous})
        self.assertTrue({"infrastructure.view", "agents.view", "security.events.view", "security.ports.view",
                         "reports.infrastructure.view"} <= viewer)

    def test_the_six_roles_are_retired(self):
        start = self.SQL.index("CREATE TEMPORARY TABLE retired_roles")
        codes = set(re.findall(r"'([a-z_]+)'", self.SQL[start:self.SQL.index(";", start)]))
        self.assertEqual(codes, set(registry.RETIRED_ROLES))
        self.assertNotIn("viewer", codes)
        self.assertNotIn("super_admin", codes)

    def test_a_retired_code_is_no_custom_role(self):
        for code in registry.RETIRED_ROLES:
            with self.assertRaises(registry.RoleDefinitionError) as caught:
                registry.validate_custom_role(code, ["infrastructure.view"])
            self.assertEqual(caught.exception.code, "retired_role")

    def test_new_installations_and_updates_get_it(self):
        body = self.SQL[self.SQL.index("UPDATE roles SET description"):]
        self.assertIn(body.strip(), SCHEMA.read_text(encoding="utf-8"))
        self.assertIn('("1.19.0", "migration_1.19.0_two_roles.sql")',
                      (INSTALLER / "fastapi/migrate.py").read_text(encoding="utf-8"))

    def test_nobody_is_made_a_super_administrator(self):
        """The migration never writes users.is_super_admin nor assigns the role super_admin."""
        self.assertNotRegex(self.SQL, r"(?i)UPDATE\s+users")
        self.assertNotRegex(self.SQL, r"(?i)is_super_admin\s*=\s*TRUE")
