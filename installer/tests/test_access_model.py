"""The rules of access_model.decide, one by one (docs/access-control-plan.md, §3.3).

The enterprise of these tests:

    organization 1
      data center 1 ── zone 10 (IT) ── subnet 15 ── group 100 ── server 1000
                    │                            └─ server 1001 (no group, subnet 15)
                    │                 └─ database instance 1 on server 1000 ── database 2 ── schema 3
                    └─ zone 20 (OT) ── group 200 ── server 2000
      data center 2 ── zone 30 (IT) ── server 3000
"""

import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fastapi"))

from access_model import (
    GLOBAL,
    Assignment,
    Binding,
    ConditionError,
    Context,
    Hierarchy,
    Subject,
    check_delegation,
    decide,
    validate_binding,
    validate_conditions,
)

import permission_registry as registry

pytestmark = [pytest.mark.unit, pytest.mark.security]

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)  # a Monday


def enterprise() -> Hierarchy:
    h = Hierarchy()
    h.add(("organization", 1))
    h.add(("data_center", 1), ("organization", 1))
    h.add(("data_center", 2), ("organization", 1))
    for zone, dc, domain in ((10, 1, "it"), (20, 1, "ot"), (30, 2, "it")):
        h.add(("network_zone", zone), ("data_center", dc))
        h.zone_domains[zone] = domain
    h.add(("subnet", 15), ("network_zone", 10))
    h.add(("server_group", 100), ("subnet", 15), ("network_zone", 10))
    h.add(("server_group", 200), ("network_zone", 20))
    h.add(("server", 1000), ("server_group", 100), ("subnet", 15), ("network_zone", 10), ("data_center", 1))
    h.add(("server", 1001), None, ("subnet", 15), ("network_zone", 10), ("data_center", 1))
    h.add(("server", 2000), ("server_group", 200), ("network_zone", 20), ("data_center", 1))
    h.add(("server", 3000), ("network_zone", 30), ("data_center", 2))
    h.add(("database_instance", 1), ("server", 1000))
    h.add(("database", 2), ("database_instance", 1))
    h.add(("database_schema", 3), ("database", 2))
    return h


def role(code, assignment=None, domain=None, permissions=None):
    # The decision does not depend on the code: the roles retired in 1.19.0 stay
    # here as custom roles with the same permissions (and domain).
    system = registry.SYSTEM_ROLES.get(code) or registry.SYSTEM_ROLES_1_18.get(code)
    return Assignment(code, domain or (system.domain if system else "all"),
                      frozenset(permissions if permissions is not None else system.permissions), assignment)


def allow(level, node_id, **values):
    return Binding((level, node_id), "allow", **values)


def deny(level, node_id, **values):
    return Binding((level, node_id), "deny", **values)


class DecideTest(unittest.TestCase):
    def setUp(self):
        self.h = enterprise()
        self.c = Context(now=NOW, client_ip="10.1.2.3")

    def decide(self, subject, permission, node, context=None):
        return decide(subject, permission, node, self.h, context or self.c)

    # -- 0-2: the permission itself ------------------------------------------

    def test_unknown_permission_is_refused_even_for_the_super_administrator(self):
        boss = Subject(1, is_super=True)
        self.assertEqual(self.decide(boss, "agents.fly", ("server", 1000)).code, "unknown_permission")

    def test_super_administrator_needs_no_binding(self):
        boss = Subject(1, is_super=True, bindings=[deny("server", 1000)])
        self.assertTrue(self.decide(boss, "infrastructure.update", ("server", 1000)))

    def test_deny_by_default(self):
        nobody = Subject(2, assignments=[role("operator", "a")])
        decision = self.decide(nobody, "infrastructure.view", ("server", 1000))
        self.assertFalse(decision)
        self.assertEqual(decision.code, "scope_denied")
        self.assertEqual(self.decide(Subject(3), "infrastructure.view", ("server", 1000)).code, "permission_denied")

    def test_permission_must_be_in_the_role(self):
        viewer = Subject(2, assignments=[role("viewer", "a")], bindings=[allow("global", None)])
        self.assertTrue(self.decide(viewer, "infrastructure.view", ("server", 1000)))
        self.assertEqual(self.decide(viewer, "infrastructure.update", ("server", 1000)).code, "permission_denied")

    def test_legacy_code_means_the_new_one(self):
        admin = Subject(2, assignments=[role("infrastructure_admin", "a")], bindings=[allow("data_center", 1)])
        self.assertTrue(self.decide(admin, "manage", ("server", 1000)))

    # -- inheritance ----------------------------------------------------------

    def test_allow_is_inherited_downwards_on_every_level(self):
        for node in (("global", None), ("organization", 1), ("data_center", 1), ("network_zone", 10),
                     ("subnet", 15), ("server_group", 100), ("server", 1000), ("database_instance", 1),
                     ("database", 2)):
            with self.subTest(node=node):
                admin = Subject(2, assignments=[role("infrastructure_admin", "a")], bindings=[Binding(node)])
                self.assertTrue(self.decide(admin, "infrastructure.view", ("database_schema", 3)))

    def test_allow_never_goes_upwards_or_sideways(self):
        admin = Subject(2, assignments=[role("operator", "a")], bindings=[allow("server_group", 100)])
        self.assertTrue(self.decide(admin, "agents.view", ("server", 1000)))
        for node in (("network_zone", 10), ("data_center", 1), ("server", 1001), ("server", 2000),
                     ("subnet", 15), ("global", None)):
            with self.subTest(node=node):
                self.assertFalse(self.decide(admin, "agents.view", node))

    def test_server_without_group_inherits_from_its_subnet_and_zone(self):
        for node in (("subnet", 15), ("network_zone", 10), ("data_center", 1)):
            admin = Subject(2, assignments=[role("operator", "a")], bindings=[Binding(node)])
            self.assertTrue(self.decide(admin, "agents.view", ("server", 1001)), node)

    # -- deny ---------------------------------------------------------------

    def test_explicit_deny_is_stronger_than_inheritance(self):
        admin = Subject(2, assignments=[role("infrastructure_admin", "a")],
                        bindings=[allow("data_center", 1), deny("server", 1000)])
        self.assertTrue(self.decide(admin, "infrastructure.update", ("server", 1001)))
        decision = self.decide(admin, "infrastructure.update", ("server", 1000))
        self.assertEqual((decision.allowed, decision.code), (False, "scope_denied"))
        self.assertEqual(decision.binding.node, ("server", 1000))
        self.assertFalse(self.decide(admin, "infrastructure.view", ("database", 2)))  # below the denied server

    def test_allow_below_a_deny_does_not_count(self):
        """Decision В2: no exception from an exception."""
        admin = Subject(2, assignments=[role("operator", "a")],
                        bindings=[deny("network_zone", 10), allow("server", 1000)])
        self.assertFalse(self.decide(admin, "agents.view", ("server", 1000)))

    def test_deny_of_the_subject_holds_for_every_role(self):
        person = Subject(2, assignments=[role("operator", "a"), role("viewer", "b")],
                         bindings=[allow("global", None), deny("data_center", 2)])
        self.assertFalse(self.decide(person, "infrastructure.view", ("server", 3000)))
        self.assertTrue(self.decide(person, "infrastructure.view", ("server", 2000)))

    def test_deny_of_one_assignment_narrows_only_that_role(self):
        person = Subject(2, assignments=[role("operator", "op"), role("viewer", "view")],
                         bindings=[allow("data_center", 1, assignment="op"), deny("server", 1000, assignment="op"),
                                   allow("global", None, assignment="view")])
        self.assertFalse(self.decide(person, "agents.enroll", ("server", 1000)))  # only the operator may
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000)))  # the viewer still sees it
        self.assertTrue(self.decide(person, "agents.enroll", ("server", 1001)))

    def test_deny_limited_to_permissions(self):
        admin = Subject(2, assignments=[role("infrastructure_admin", "a")],
                        bindings=[allow("global", None),
                                  deny("server", 1000, permissions=frozenset({"infrastructure.update"}))])
        self.assertFalse(self.decide(admin, "infrastructure.update", ("server", 1000)))
        self.assertTrue(self.decide(admin, "infrastructure.view", ("server", 1000)))

    def test_deny_on_global_takes_a_platform_permission(self):
        auditor = Subject(2, assignments=[role("auditor", "a")])
        self.assertTrue(self.decide(auditor, "audit.export", GLOBAL))
        auditor.bindings.append(deny("global", None, permissions=frozenset({"audit.export"})))
        self.assertFalse(self.decide(auditor, "audit.export", GLOBAL))
        self.assertTrue(self.decide(auditor, "audit.view", GLOBAL))
        auditor.bindings.append(deny("data_center", 1))
        self.assertTrue(self.decide(auditor, "audit.view", GLOBAL))  # a place does not take a platform permission

    def test_order_of_bindings_does_not_matter(self):
        bindings = [allow("data_center", 1), deny("server", 1000), allow("server", 1000)]
        for order in (bindings, bindings[::-1], bindings[1:] + bindings[:1]):
            admin = Subject(2, assignments=[role("operator", "a")], bindings=list(order))
            self.assertFalse(self.decide(admin, "agents.view", ("server", 1000)))
            self.assertTrue(self.decide(admin, "agents.view", ("server", 1001)))

    # -- assignments and roles -------------------------------------------------

    def test_roles_never_add_up(self):
        """The permission of one role and the scope of another give nothing."""
        person = Subject(2, assignments=[role("infrastructure_admin", "admin"), role("viewer", "view")],
                         bindings=[allow("server", 1000, assignment="admin"), allow("global", None, assignment="view")])
        self.assertTrue(self.decide(person, "infrastructure.update", ("server", 1000)))
        self.assertFalse(self.decide(person, "infrastructure.update", ("server", 3000)))
        self.assertTrue(self.decide(person, "infrastructure.view", ("server", 3000)))

    def test_own_allow_of_an_assignment_replaces_the_subject_ones(self):
        person = Subject(2, assignments=[role("operator", "op")],
                         bindings=[allow("global", None), allow("server", 1000, assignment="op")])
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000)))
        self.assertFalse(self.decide(person, "agents.view", ("server", 3000)))

    def test_binding_of_another_assignment_is_ignored(self):
        person = Subject(2, assignments=[role("operator", "op")], bindings=[allow("global", None, assignment="old")])
        self.assertFalse(self.decide(person, "agents.view", ("server", 1000)))

    def test_allow_limited_to_permissions(self):
        person = Subject(2, assignments=[role("operator", "op")],
                         bindings=[allow("global", None, permissions=frozenset({"agents.view"}))])
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000)))
        self.assertFalse(self.decide(person, "agents.enroll", ("server", 1000)))

    def test_domain_of_the_role(self):
        it = Subject(2, assignments=[role("infrastructure_admin", "a")], bindings=[allow("global", None)])
        ot = Subject(3, assignments=[role("ot_admin", "a")], bindings=[allow("global", None)])
        self.assertTrue(self.decide(it, "infrastructure.update", ("server", 1000)))
        self.assertFalse(self.decide(it, "infrastructure.update", ("server", 2000)))
        self.assertTrue(self.decide(ot, "infrastructure.update", ("server", 2000)))
        self.assertFalse(self.decide(ot, "infrastructure.update", ("database", 2)))  # on an IT server
        self.assertTrue(self.decide(ot, "infrastructure.update", ("data_center", 1)))  # no domain

    def test_record_tied_to_no_place_needs_a_role_of_every_domain(self):
        it = Subject(2, assignments=[role("infrastructure_admin", "a")], bindings=[allow("global", None)])
        both = Subject(3, assignments=[role("infrastructure_admin", "a"), role("ot_admin", "b")],
                       bindings=[allow("global", None)])
        operator = Subject(4, assignments=[role("operator", "a")], bindings=[allow("global", None)])
        self.assertFalse(self.decide(it, "infrastructure.update", GLOBAL))
        self.assertFalse(self.decide(both, "infrastructure.update", GLOBAL))  # two roles do not add up
        self.assertTrue(self.decide(operator, "agents.view", GLOBAL))

    def test_custom_role(self):
        night = role("night_shift", "n", domain="ot", permissions={"agents.view", "agents.enroll"})
        person = Subject(2, assignments=[night], bindings=[allow("data_center", 1)])
        self.assertTrue(self.decide(person, "agents.enroll", ("server", 2000)))
        self.assertFalse(self.decide(person, "agents.enroll", ("server", 1000)))
        self.assertFalse(self.decide(person, "agents.configure", ("server", 2000)))

    # -- periods and conditions ------------------------------------------------

    def test_period_of_a_binding(self):
        hour = timedelta(hours=1)
        for values, expected in (({}, True), ({"starts_at": NOW + hour}, False), ({"expires_at": NOW}, False),
                                 ({"starts_at": NOW - hour, "expires_at": NOW + hour}, True),
                                 ({"revoked_at": NOW - hour}, False)):
            with self.subTest(values=values):
                person = Subject(2, assignments=[role("operator", "a")], bindings=[allow("global", None, **values)])
                self.assertEqual(bool(self.decide(person, "agents.view", ("server", 1000))), expected)

    def test_ended_deny_no_longer_holds(self):
        person = Subject(2, assignments=[role("operator", "a")],
                         bindings=[allow("global", None), deny("server", 1000, expires_at=NOW)])
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000)))

    def test_time_window(self):
        window = {"days": [1, 2, 3, 4, 5], "from": "08:00", "to": "20:00", "tz": "Europe/Kyiv"}
        person = Subject(2, assignments=[role("operator", "a")],
                         bindings=[allow("global", None, conditions={"time_window": window})])
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000)))  # 14:00 in Kyiv, Monday
        evening = Context(now=NOW + timedelta(hours=7))  # 21:00 in Kyiv
        decision = self.decide(person, "agents.view", ("server", 1000), evening)
        self.assertEqual((decision.allowed, decision.code), (False, "condition_not_met"))
        sunday = Context(now=NOW - timedelta(days=1))
        self.assertFalse(self.decide(person, "agents.view", ("server", 1000), sunday))

    def test_time_window_over_midnight(self):
        window = {"days": [1], "from": "22:00", "to": "06:00", "tz": "UTC"}
        person = Subject(2, assignments=[role("operator", "a")],
                         bindings=[allow("global", None, conditions={"time_window": window})])
        monday_night = Context(now=datetime(2026, 12, 28, 23, 0, tzinfo=UTC))
        tuesday_morning = Context(now=datetime(2026, 12, 29, 5, 0, tzinfo=UTC))
        tuesday_night = Context(now=datetime(2026, 12, 29, 23, 0, tzinfo=UTC))
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000), monday_night))
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000), tuesday_morning))
        self.assertFalse(self.decide(person, "agents.view", ("server", 1000), tuesday_night))

    def test_client_networks(self):
        person = Subject(2, assignments=[role("operator", "a")],
                         bindings=[allow("global", None, conditions={"client_networks": ["10.0.0.0/8", "fd00::/8"]})])
        for ip, expected in (("10.1.2.3", True), ("192.168.1.1", False), ("fd00::1", True), (None, False),
                             ("not an address", False)):
            with self.subTest(ip=ip):
                context = Context(now=NOW, client_ip=ip)
                self.assertEqual(bool(self.decide(person, "agents.view", ("server", 1000), context)), expected)

    def test_confirmation_and_security_key(self):
        person = Subject(2, assignments=[role("operator", "a")],
                         bindings=[allow("global", None, conditions={"require_confirmation": True,
                                                                      "require_security_key": True})])
        self.assertFalse(self.decide(person, "agents.view", ("server", 1000), Context(now=NOW, confirmed=True)))
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000),
                                    Context(now=NOW, confirmed=True, security_key=True)))

    def test_maintenance_task(self):
        support = Subject(2, assignments=[role("maintenance_support", "a")],
                          bindings=[allow("network_zone", 10, conditions={"maintenance_task": "active"})])
        working = Context(now=NOW, active_task_servers=frozenset({1000}))
        self.assertTrue(self.decide(support, "maintenance.work", ("server", 1000), working))
        self.assertTrue(self.decide(support, "infrastructure.view", ("database", 2), working))  # on that server
        self.assertFalse(self.decide(support, "maintenance.work", ("server", 1001), working))
        self.assertFalse(self.decide(support, "maintenance.work", ("server", 1000)))

    def test_approval_by_a_protected_operation(self):
        binding = allow("global", None, conditions={"approval": "protected_operation"}, ident=7)
        person = Subject(2, assignments=[role("operator", "a")], bindings=[binding])
        self.assertFalse(self.decide(person, "agents.view", ("server", 1000)))
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000),
                                    Context(now=NOW, approved_bindings=frozenset({7}))))

    def test_unknown_or_broken_condition_never_holds(self):
        for conditions in ({"weather": "sunny"}, {"client_networks": "10.0.0.0/8"}, {"require_confirmation": 1}):
            with self.subTest(conditions=conditions):
                person = Subject(2, assignments=[role("operator", "a")],
                                 bindings=[allow("global", None, conditions=conditions)])
                self.assertFalse(self.decide(person, "agents.view", ("server", 1000),
                                             Context(now=NOW, client_ip="10.0.0.1", confirmed=True)))

    def test_conditional_deny_holds_only_under_its_conditions(self):
        person = Subject(2, assignments=[role("operator", "a")],
                         bindings=[allow("global", None),
                                   deny("global", None, conditions={"client_networks": ["192.168.0.0/16"]})])
        self.assertTrue(self.decide(person, "agents.view", ("server", 1000)))
        self.assertFalse(self.decide(person, "agents.view", ("server", 1000), Context(now=NOW, client_ip="192.168.1.1")))

    def test_condition_not_met_is_reported_only_without_a_deny(self):
        person = Subject(2, assignments=[role("operator", "a")],
                         bindings=[allow("global", None, conditions={"require_confirmation": True}),
                                   deny("server", 1000)])
        self.assertEqual(self.decide(person, "agents.view", ("server", 1000)).code, "scope_denied")
        self.assertEqual(self.decide(person, "agents.view", ("server", 1001)).code, "condition_not_met")


class ValidationTest(unittest.TestCase):
    def setUp(self):
        self.h = enterprise()
        self.person = Subject(2, assignments=[role("operator", "op")])

    def test_conditions(self):
        validate_conditions({"time_window": {"days": [1, 5], "from": "08:00", "to": "18:00", "tz": "UTC"},
                             "client_networks": ["10.0.0.0/8"], "maintenance_task": "active"})
        for broken in ({"x": 1}, {"time_window": {"days": [8]}}, {"time_window": {"from": "25:00"}},
                       {"time_window": {"tz": "Mars/Olympus"}}, {"time_window": {"from": "08:00", "to": "08:00"}},
                       {"client_networks": []}, {"maintenance_task": "done"}, {"approval": "boss"}, []):
            with self.subTest(broken=broken), self.assertRaises(ConditionError):
                validate_conditions(broken)

    def test_bindings(self):
        validate_binding(self.person, allow("server", 1000, assignment="op"), self.h)
        validate_binding(self.person, deny("database_schema", 3), self.h)
        broken = [
            Binding(("server", 1000), "maybe"),
            Binding(("planet", 1)),
            Binding(("global", 5)),
            Binding(("server", 99)),
            allow("server", 1000, assignment="someone_else"),
            allow("server", 1000, permissions=frozenset({"agents.fly"})),
            allow("server", 1000, permissions=frozenset()),
            allow("server", 1000, permissions=frozenset({"audit.view"})),  # a platform permission on a server
            allow("server", 1000, starts_at=datetime(2027, 1, 2, tzinfo=UTC), expires_at=datetime(2027, 1, 1, tzinfo=UTC)),
            allow("server", 1000, conditions={"weather": "sunny"}),
        ]
        for binding in broken:
            with self.subTest(binding=binding), self.assertRaises(ValueError):
                validate_binding(self.person, binding, self.h)

    def test_super_administrator_cannot_be_denied(self):
        with self.assertRaises(ValueError):
            validate_binding(Subject(1, is_super=True), deny("server", 1000), self.h)

    def test_unknown_parent_levels_are_refused(self):
        with self.assertRaises(ValueError):
            Hierarchy().add(("server", 1), ("database", 2))
        with self.assertRaises(ValueError):
            Hierarchy().add(("planet", 1))


class DelegationTest(unittest.TestCase):
    """Decision В3: nobody gives more permissions or a wider scope than they have."""

    def setUp(self):
        self.h = enterprise()
        inviter = role("lead", "l", permissions={"users.invite", "agents.view", "agents.enroll"})
        self.lead = Subject(2, assignments=[inviter], bindings=[allow("data_center", 1)])

    def test_within_own_permissions_and_scope(self):
        self.assertEqual(check_delegation(self.lead, ["agents.view"], [("server", 1000), ("network_zone", 20)], self.h), [])

    def test_more_permissions(self):
        self.assertEqual(check_delegation(self.lead, ["agents.configure"], [("server", 1000)], self.h),
                         ["agents.configure: not on server 1000"])

    def test_wider_scope(self):
        problems = check_delegation(self.lead, ["agents.view"], [("data_center", 2), ("global", None)], self.h)
        self.assertEqual(problems, ["agents.view: not on data_center 2", "agents.view: not on global None"])

    def test_without_the_invite_permission(self):
        operator = Subject(3, assignments=[role("operator", "o")], bindings=[allow("global", None)])
        self.assertEqual(check_delegation(operator, ["agents.view"], [("server", 1000)], self.h),
                         ["users.invite: not permitted"])

    def test_denied_part_of_own_scope(self):
        self.lead.bindings.append(deny("server", 1000))
        self.assertEqual(check_delegation(self.lead, ["agents.view"], [("server", 1000)], self.h),
                         ["agents.view: not on server 1000"])

    def test_super_administrator_gives_anything(self):
        boss = Subject(1, is_super=True)
        self.assertEqual(check_delegation(boss, ["users.delete", "agents.revoke"], [("global", None)], self.h), [])

    def test_unknown_permission(self):
        self.assertEqual(check_delegation(self.lead, ["agents.fly"], [], self.h), ["agents.fly: unknown permission"])
