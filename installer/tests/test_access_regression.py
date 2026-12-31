"""Regression matrix: rbac of today (on access_model.decide) answers like rbac of 1.12.0.

For every system role and every pair of them, every grant set of 1.12.0, every
permission and every node of a small enterprise, the new decision must equal
what rbac.build_access answers today. The only difference allowed is the one
docs/access-control-stage2.md names (see allowed_difference): on a record tied
to no place, the old code let two roles add up.

tests/legacy_rbac_1_12.py is the frozen rbac.py of 1.12.0. The unit part builds
both from a fake cursor; the integration part reads the same people from a real
database (schema.sql) with the real queries.

Since 1.19.0 only Super Administrator and Viewer are built in. The decision does
not depend on role codes, so the eight roles of 1.10.0-1.18.0
(registry.SYSTEM_ROLES_1_18) stay the fixtures here: on the database the six
retired ones are taken out of the archive for the test, as custom roles with
the same permissions would be.
"""

import itertools
import sys
import unittest
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fastapi"))

import permission_registry as registry
import rbac
from access_model import GLOBAL

from tests import legacy_rbac_1_12 as legacy

from tests.central import CentralTest

pytestmark = pytest.mark.security

ROLES = tuple(registry.SYSTEM_ROLES_1_18)
PERMISSIONS = tuple(p.code for p in registry.available("1.12.0"))

# id -> (data center) / (data center, zone type) / (zone) / (group, zone, data center)
DATA_CENTERS = (1, 2, 3)
ZONES = {10: (1, "IT"), 20: (1, "OT"), 40: (1, "DMZ"), 30: (2, "IT")}
GROUPS = {100: 10, 200: 20}
SERVERS = {1000: (100, 10, 1), 1001: (None, 10, 1), 2000: (200, 20, 1), 4000: (None, 40, 1), 3000: (None, 30, 2)}

GRANT_SETS = {
    "none": [],
    "global": [("global", None)],
    "plant": [("data_center", 1)],
    "it_zone": [("network_zone", 10)],
    "ot_zone": [("network_zone", 20)],
    "it_group": [("server_group", 100)],
    "ot_server": [("server", 2000)],
    "loose_server": [("server", 1001)],
    "mixed": [("data_center", 2), ("server", 2000), ("server_group", 100)],
}

NODES = ([GLOBAL] + [("data_center", d) for d in DATA_CENTERS] + [("network_zone", z) for z in ZONES]
         + [("server_group", g) for g in GROUPS] + [("server", s) for s in SERVERS])


class FakeCursor:
    """Answers the queries of rbac.build_access from the tables above."""

    def __init__(self, roles, grants):
        self.roles, self.grants, self.rows = roles, grants, []

    def execute(self, sql, params=None):
        self.one = None
        if "information_schema.columns" in sql:
            self.one, self.rows = (1,), []
        elif "FROM admin_access_grants g" in sql:  # the bindings of 1.13.0: plain allows of the person
            self.rows = [(f"b{n}", scope, target, "allow", None, None, {}, None, None)
                         for n, (scope, target) in enumerate(self.grants)]
        elif "to_regclass" in sql:
            self.one, self.rows = (False,), []
        elif ("FROM network_subnets" in sql or "network_subnet_id" in sql or "FROM maintenance_tasks" in sql
              or "FROM managed_database" in sql):
            self.rows = []
        elif "FROM user_roles ur JOIN roles r" in sql:
            codes = list(self.roles)
            if params["super"] and "super_admin" not in codes:
                codes.append("super_admin")
            self.rows = []
            for number, code in enumerate(codes):
                role = registry.SYSTEM_ROLES_1_18[code]
                self.rows.append((code, role.name, role.domain, role.rank, f"a{number}", None, None,
                                  sorted(role.permissions)))
        elif "FROM admin_access_grants" in sql:
            self.rows = list(self.grants)
        elif "FROM data_centers" in sql:
            self.rows = [(d,) for d in DATA_CENTERS]
        elif "FROM network_zones" in sql:
            self.rows = [(z, dc, kind) for z, (dc, kind) in ZONES.items()]
        elif "FROM server_groups" in sql:
            self.rows = list(GROUPS.items())
        elif "FROM servers" in sql:
            self.rows = [(s, *place) for s, place in SERVERS.items()]
        else:  # pragma: no cover
            raise AssertionError(f"unexpected query {sql}")

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.one


def old_answer(access: rbac.Access, permission: str, node) -> bool:
    """What a route of 1.12.0 asks: can() for platform permissions, allows() on a place."""
    if not registry.get(permission).scoped:
        return access.can(permission)
    if node == GLOBAL:
        return access.allows_anchor(permission, None, None, None)
    return access.allows(permission, *node)


def allowed_difference(roles, permission, node) -> bool:
    """The one documented difference, on a record tied to no place (allows_anchor
    without server, zone and data center: incidents, maintenance and policies of
    the whole company). 1.12.0 took the permission from one role and the domain
    "all" from another one (an IT administrator who is also a Viewer acted on
    records that may be OT); decide needs one role with both."""
    return node == GLOBAL and not any(
        permission in registry.SYSTEM_ROLES_1_18[code].permissions and registry.SYSTEM_ROLES_1_18[code].domain == "all"
        for code in roles
    )


def compare(test, cursor_for, people):
    """people: iterable of (label, roles, grants). Returns the number of checked answers."""
    checked = 0
    differences = []
    for label, roles, grants in people:
        is_super = "super_admin" in roles
        old_access = legacy.build_access(cursor_for(roles, grants), 7, "person", is_super)
        new_access = rbac.build_access(cursor_for(roles, grants), 7, "person", is_super)
        for permission in PERMISSIONS:
            for node in NODES:
                old = old_answer(old_access, permission, node)
                new = old_answer(new_access, permission, node)
                checked += 1
                if old != new and not (old and not new and allowed_difference(roles, permission, node)):
                    differences.append((label, permission, node, old, new))
        for kind, ids in (("dc", DATA_CENTERS), ("zone", ZONES), ("group", GROUPS), ("server", SERVERS)):
            for ident in ids:
                for test_name in ("ok", "visible"):
                    method = f"{kind}_{test_name}"
                    if not hasattr(old_access, method):
                        continue
                    if getattr(old_access, method)(ident) != getattr(new_access, method)(ident) and \
                            not two_domains(roles):
                        differences.append((label, method, ident))
    test.assertEqual(differences[:20], [], f"{len(differences)} differences")
    return checked


def two_domains(roles) -> bool:
    """An IT and an OT role and no role of every domain: lists stay the same, only "full" differs."""
    domains = {registry.SYSTEM_ROLES_1_18[code].domain for code in roles}
    return "all" not in domains and {"it", "ot"} <= domains


def everybody():
    for grants_label, grants in GRANT_SETS.items():
        for roles in itertools.chain(((r,) for r in ROLES), itertools.combinations(ROLES, 2)):
            yield f"{'+'.join(roles)} / {grants_label}", roles, grants


@pytest.mark.unit
class RegressionMatrixTest(unittest.TestCase):
    def test_decide_answers_like_1_12_0(self):
        checked = compare(self, FakeCursor, everybody())
        # 36 role sets x 9 grant sets x 43 permissions x 14 nodes
        self.assertEqual(checked, 36 * len(GRANT_SETS) * len(PERMISSIONS) * len(NODES))

    def test_the_documented_difference_exists(self):
        """An IT and an OT administrator with global access: the old code allowed a
        record tied to no place, decide does not (roles never add up)."""
        roles, grants = ("infrastructure_admin", "ot_admin"), [("global", None)]
        self.assertTrue(old_answer(legacy.build_access(FakeCursor(roles, grants), 7, "p", False),
                                   "infrastructure.update", GLOBAL))
        self.assertFalse(old_answer(rbac.build_access(FakeCursor(roles, grants), 7, "p", False),
                                    "infrastructure.update", GLOBAL))

    def test_the_difference_needs_two_roles(self):
        """One role alone, of any domain, gets exactly the answers of 1.12.0 everywhere."""
        for code in ROLES:
            for grants in GRANT_SETS.values():
                old_access = legacy.build_access(FakeCursor((code,), grants), 7, "p", code == "super_admin")
                new_access = rbac.build_access(FakeCursor((code,), grants), 7, "p", code == "super_admin")
                self.assertEqual(old_access.full, new_access.full, (code, grants))
                self.assertEqual(old_access.global_scope, new_access.global_scope, (code, grants))
                if not old_access.full:
                    self.assertEqual(old_access.acc_server, new_access.acc_server, (code, grants))
                for permission in PERMISSIONS:
                    for node in NODES:
                        self.assertEqual(old_answer(old_access, permission, node),
                                         old_answer(new_access, permission, node),
                                         (code, grants, permission, node))

    def test_viewer_does_not_lend_its_domain(self):
        roles, grants = ("infrastructure_admin", "viewer"), [("global", None)]
        old_access = legacy.build_access(FakeCursor(roles, grants), 7, "p", False)
        new_access = rbac.build_access(FakeCursor(roles, grants), 7, "p", False)
        self.assertTrue(old_answer(old_access, "maintenance.assign", GLOBAL))  # 1.12.0: the roles added up
        self.assertFalse(old_answer(new_access, "maintenance.assign", GLOBAL))
        self.assertTrue(new_access.allows("maintenance.assign", "server", 1000))  # its IT server


@pytest.mark.integration
class RegressionDatabaseTest(CentralTest):
    """The same comparison with the real queries on a real database."""

    def setUp(self):
        super().setUp()
        organization = self.main_organization()
        self.real = {}
        with self.connect() as conn:
            for dc in DATA_CENTERS:
                self.real[("data_center", dc)] = conn.execute(
                    "INSERT INTO data_centers (organization_id, name) VALUES (%s,%s) RETURNING id",
                    (organization, f"dc{dc}")).fetchone()[0]
            for zone, (dc, kind) in ZONES.items():
                self.real[("network_zone", zone)] = conn.execute(
                    """INSERT INTO network_zones (organization_id, data_center_id, name, zone_type)
                       VALUES (%s,%s,%s,%s) RETURNING id""",
                    (organization, self.real[("data_center", dc)], f"z{zone}", kind)).fetchone()[0]
            for group, zone in GROUPS.items():
                self.real[("server_group", group)] = conn.execute(
                    """INSERT INTO server_groups (organization_id, data_center_id, network_zone_id, name)
                       VALUES (%s,%s,%s,%s) RETURNING id""",
                    (organization, self.real[("data_center", ZONES[zone][0])], self.real[("network_zone", zone)],
                     f"g{group}")).fetchone()[0]
            for server, (group, zone, dc) in SERVERS.items():
                self.real[("server", server)] = conn.execute(
                    """INSERT INTO servers (organization_id, data_center_id, network_zone_id, server_group_id, name)
                       VALUES (%s,%s,%s,%s,%s) RETURNING id""",
                    (organization, self.real[("data_center", dc)], self.real[("network_zone", zone)],
                     self.real.get(("server_group", group)), f"s{server}")).fetchone()[0]

    def test_decide_answers_like_1_12_0_on_the_database(self):
        from tests.central import switch_role

        with self.connect() as conn:  # the retired roles, as custom roles with their permissions
            conn.execute("UPDATE roles SET archived_at=NULL, archived_by=NULL, archive_reason=NULL "
                         "WHERE organization_id IS NULL AND code = ANY(%s)", (sorted(registry.RETIRED_ROLES),))

        people = [("single", (r,)) for r in ROLES] + [("pair", ("infrastructure_admin", "viewer")),
                                                      ("pair", ("ot_admin", "operator")),
                                                      ("pair", ("infrastructure_admin", "ot_admin"))]
        back = {real: node for node, real in self.real.items()}
        differences = []
        checked = 0
        for number, (_, roles) in enumerate(people):
            for grants_label, grants in GRANT_SETS.items():
                name = f"p{number}_{grants_label}"
                is_super = "super_admin" in roles
                with self.connect() as conn:
                    user = conn.execute(
                        """INSERT INTO users (username, email, password_hash, is_active, status, is_super_admin)
                           VALUES (%s,%s,'x',TRUE,'active',%s) RETURNING id""",
                        (name, name + "@example.com", is_super)).fetchone()[0]
                    for code in roles:
                        if code == "super_admin":
                            continue
                        if len(roles) == 1:
                            switch_role(conn, user, code, "20 days" if code == "maintenance_support" else None)
                        else:
                            conn.execute(
                                """INSERT INTO user_roles (user_id, role_id, reason, expires_at)
                                   SELECT %s, id, 'test', NULL FROM roles WHERE code=%s AND organization_id IS NULL""",
                                (user, code))
                    real_grants = [(kind, None if kind == "global" else self.real[(kind, ident)])
                                   for kind, ident in grants]
                    for kind, target in real_grants:
                        conn.execute("INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,%s,%s)",
                                     (user, kind, target))
                with self.connect_app() as conn, conn.cursor() as cur:  # as the API: its role and rights
                    old_access = legacy.build_access(cur, user, name, is_super)
                    new_access = rbac.build_access(cur, user, name, is_super)
                for permission in PERMISSIONS:
                    for node in NODES:
                        real = node if node == GLOBAL else (node[0], self.real[node])
                        old = old_answer(old_access, permission, real)
                        new = old_answer(new_access, permission, real)
                        checked += 1
                        if old != new and not (old and not new and allowed_difference(roles, permission, node)):
                            differences.append((roles, grants_label, permission, back.get(real[1], real), old, new))
        self.assertEqual(differences[:20], [], f"{len(differences)} differences")
        self.assertEqual(checked, len(people) * len(GRANT_SETS) * len(PERMISSIONS) * len(NODES))
