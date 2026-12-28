#!/usr/bin/env python3
"""The unified model of access: Role / Scope / Conditions, and its one decision.

docs/access-control-plan.md, §3. This module reads nothing and writes nothing:
the API loads the subject, the hierarchy and the context from the database
and asks ``decide``. The same inputs always give the same answer.

Terms
-----
* Assignment - a valid role assignment of the subject (user_roles): role code,
  domain (all|it|ot) and the permissions of the role.
* Binding    - a node of the scope with an effect (allow|deny), optionally only
  for some permissions, only for one assignment, only for a period and only
  under conditions (admin_access_grants, extended in 1.13.0). A binding without
  an assignment belongs to the subject and applies to every assignment: every
  grant of 1.12.0 is such an "allow" binding.
* Node       - (level, id) in the hierarchy; ("global", None) is the root.

The decision (§3.3), for subject u, permission p, object o and context c
--------------------------------------------------------------------------
0. p unknown to the registry                      -> DENY unknown_permission
1. u is a Super Administrator                     -> ALLOW  (no binding limits one)
2. A = assignments of u whose role has p; A empty -> DENY permission_denied
3. A binding is active if it is not revoked, its period holds now and all of
   its conditions hold in c. An inactive binding counts as absent; a condition
   never turns into a refusal of its own.
4. For each assignment a in A:
     denies(a) = active deny bindings of u for p, of the subject or of a;
     allows(a) = active allow bindings of a for p, or, if a has no allow binding
                 of its own at all, those of the subject;
     a is blocked if a deny of denies(a) lies on o or on any ancestor of o:
       an explicit deny is stronger than any inheritance, whatever is allowed
       below it (decision В2);
     a permits if it is not blocked, an allow of allows(a) lies on o or on an
       ancestor of o (inheritance downwards), and the domain of the role
       contains the domain of o.
5. ALLOW if some assignment permits. Roles never add up: the permission, the
   scope and the domain come from the same assignment.
6. Otherwise DENY (deny by default): condition_not_met if a binding would have
   permitted with its conditions met, else scope_denied.

Two rules keep the answers of 1.12.0:
* A permission that is not scoped (a permission of the platform, such as
  audit.view) needs no binding: the role is enough, as in 1.12.0. Only a deny on
  ("global", None) for it takes it away.
* A scoped permission on the root or on an organization (a record tied to no
  place) needs a role of every domain (domain "all"): an IT or an OT role
  cannot act on what may belong to the other domain.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, time
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import permission_registry as registry

Node = tuple[str, Any]
GLOBAL: Node = ("global", None)

# Parent levels of every level. A node may have several parents (a server
# lies in its group, its subnet, its zone and its data center); its ancestors
# are all nodes reachable upwards.
PARENT_LEVELS: dict[str, tuple[str, ...]] = {
    "organization": ("global",),
    "data_center": ("organization", "global"),
    "network_zone": ("data_center",),
    "subnet": ("network_zone",),
    "server_group": ("subnet", "network_zone"),
    "server": ("server_group", "subnet", "network_zone", "data_center"),
    "database_instance": ("server",),
    "database": ("database_instance",),
    "database_schema": ("database",),
}
LEVELS = ("global", *PARENT_LEVELS)

EFFECTS = ("allow", "deny")
DECISION_CODES = ("allowed", "unknown_permission", "permission_denied", "scope_denied", "condition_not_met")


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------


@dataclass
class Hierarchy:
    """Parents of the nodes and the IT/OT domain of the network zones."""

    parents: dict[Node, set[Node]] = field(default_factory=dict)
    zone_domains: dict[Any, str] = field(default_factory=dict)  # zone id -> it | ot

    def add(self, node: Node, *parents: Node | None) -> None:
        if node[0] not in PARENT_LEVELS:
            raise ValueError(f"unknown level {node[0]!r}")
        known = self.parents.setdefault(node, set())
        for parent in parents:
            if parent is None or (parent[1] is None and parent[0] != "global"):
                continue
            if parent[0] not in PARENT_LEVELS[node[0]]:
                raise ValueError(f"{parent[0]} cannot contain {node[0]}")
            known.add(parent)

    def ancestors(self, node: Node) -> set[Node]:
        """The node, everything above it, and the root."""
        seen = {node, GLOBAL}
        waiting = [node]
        while waiting:
            for parent in self.parents.get(waiting.pop(), ()):
                if parent not in seen:
                    seen.add(parent)
                    waiting.append(parent)
        return seen

    def domain(self, node: Node) -> str | None:
        """it or ot for a zone and everything in a zone; None above the zones (data centers)."""
        for level, ident in self.ancestors(node):
            if level == "network_zone" and ident in self.zone_domains:
                return self.zone_domains[ident]
        return None

    @classmethod
    def from_tree(cls, tree) -> Hierarchy:
        """From rbac.Tree: data centers, zones, subnets (1.13.0), groups, servers."""
        hierarchy = cls()
        for dc in tree.dcs:
            hierarchy.add(("data_center", dc))
        for zone, (dc, domain) in tree.zones.items():
            hierarchy.add(("network_zone", zone), ("data_center", dc))
            hierarchy.zone_domains[zone] = domain
        subnets = getattr(tree, "subnets", {})
        for subnet, zone in subnets.items():
            hierarchy.add(("subnet", subnet), ("network_zone", zone))
        group_subnets = getattr(tree, "group_subnets", {})
        for group, zone in tree.groups.items():
            subnet = group_subnets.get(group)
            hierarchy.add(("server_group", group), ("network_zone", zone),
                          ("subnet", subnet) if subnet in subnets else None)
        server_subnets = getattr(tree, "server_subnets", {})
        for server, (group, zone, dc) in tree.servers.items():
            subnet = server_subnets.get(server)
            hierarchy.add(("server", server), ("server_group", group) if group in tree.groups else None,
                          ("subnet", subnet) if subnet in subnets else None,
                          ("network_zone", zone), ("data_center", dc))
        for instance, server in getattr(tree, "db_instances", {}).items():
            if server in tree.servers:
                hierarchy.add(("database_instance", instance), ("server", server))
        objects = getattr(tree, "db_objects", {})
        for ident, (instance, parent, kind) in objects.items():
            if ("database_instance", instance) not in hierarchy.parents:
                continue
            if kind == "database":
                hierarchy.add(("database", ident), ("database_instance", instance))
            elif parent in objects:
                hierarchy.add(("database_schema", ident), ("database", parent))
        return hierarchy


@dataclass(frozen=True)
class Assignment:
    """A valid role assignment (rbac.RoleGrant fits as well)."""

    code: str
    domain: str
    permissions: frozenset[str]
    assignment: str | None = None

    def fits(self, domain: str | None) -> bool:
        return domain is None or self.domain == "all" or self.domain == domain


@dataclass(frozen=True)
class Binding:
    node: Node
    effect: str = "allow"
    permissions: frozenset[str] | None = None  # None: every permission of the role
    assignment: str | None = None  # None: every assignment of the subject
    conditions: Mapping[str, Any] = field(default_factory=dict)
    starts_at: datetime | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    ident: Any = None

    def covers(self, permission: str) -> bool:
        return self.permissions is None or permission in self.permissions


@dataclass
class Subject:
    user_id: int
    is_super: bool = False
    assignments: list[Any] = field(default_factory=list)
    bindings: list[Binding] = field(default_factory=list)


@dataclass
class Context:
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    client_ip: str | None = None
    confirmed: bool = False  # password entered again recently (sessions.confirmed_at)
    security_key: bool = False  # a security key confirmed this request
    active_task_servers: frozenset[Any] = frozenset()  # servers with an own maintenance task in progress
    approved_bindings: frozenset[Any] = frozenset()  # bindings released by a protected operation


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    role: str | None = None
    binding: Binding | None = None
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed


# ---------------------------------------------------------------------------
# Conditions (§3.4): only these keys exist; anything else makes a binding invalid.
# ---------------------------------------------------------------------------


class ConditionError(ValueError):
    pass


def _clock(value: str) -> time:
    try:
        hours, minutes = value.split(":")
        return time(int(hours), int(minutes))
    except (AttributeError, ValueError) as error:
        raise ConditionError(f"time {value!r} is not HH:MM") from error


def _check_time_window(value: Any) -> None:
    if not isinstance(value, Mapping) or set(value) - {"days", "from", "to", "tz"}:
        raise ConditionError("time_window has days, from, to and tz")
    days = value.get("days", [1, 2, 3, 4, 5, 6, 7])
    if not isinstance(days, list) or not days or any(not isinstance(d, int) or not 1 <= d <= 7 for d in days):
        raise ConditionError("time_window.days are 1 (Monday) to 7 (Sunday)")
    if _clock(value.get("from", "00:00")) == _clock(value.get("to", "23:59")):
        raise ConditionError("time_window is empty")
    try:
        ZoneInfo(value.get("tz", "UTC"))
    except (ZoneInfoNotFoundError, ValueError) as error:
        raise ConditionError("time_window.tz is not a time zone") from error


def _check_networks(value: Any) -> None:
    if not isinstance(value, list) or not value:
        raise ConditionError("client_networks is a list of networks")
    for item in value:
        try:
            ipaddress.ip_network(item, strict=False)
        except (TypeError, ValueError) as error:
            raise ConditionError(f"{item!r} is not a network") from error


def _check_true(name: str):
    def check(value: Any) -> None:
        if value is not True:
            raise ConditionError(f"{name} can only be true")
    return check


def _check_task(value: Any) -> None:
    if value != "active":
        raise ConditionError("maintenance_task can only be 'active'")


def _check_approval(value: Any) -> None:
    if value != "protected_operation":
        raise ConditionError("approval can only be 'protected_operation'")


CONDITION_CHECKS = {
    "time_window": _check_time_window,
    "client_networks": _check_networks,
    "require_confirmation": _check_true("require_confirmation"),
    "require_security_key": _check_true("require_security_key"),
    "maintenance_task": _check_task,
    "approval": _check_approval,
}


def validate_conditions(conditions: Mapping[str, Any]) -> None:
    """Raise ConditionError for anything but the known keys with valid values."""
    if not isinstance(conditions, Mapping):
        raise ConditionError("conditions are an object")
    for key, value in conditions.items():
        check = CONDITION_CHECKS.get(key)
        if check is None:
            raise ConditionError(f"unknown condition {key!r}")
        check(value)


def _in_window(window: Mapping[str, Any], now: datetime) -> bool:
    local = now.astimezone(ZoneInfo(window.get("tz", "UTC")))
    start, end = _clock(window.get("from", "00:00")), _clock(window.get("to", "23:59"))
    moment = local.time().replace(second=0, microsecond=0)
    days = window.get("days", [1, 2, 3, 4, 5, 6, 7])
    if start <= end:
        return local.isoweekday() in days and start <= moment <= end
    # Over midnight: the part after midnight belongs to the day before.
    if moment >= start:
        return local.isoweekday() in days
    yesterday = (local.isoweekday() - 2) % 7 + 1
    return moment <= end and yesterday in days


def conditions_hold(binding: Binding, node: Node, hierarchy: Hierarchy, context: Context) -> bool:
    """All conditions of the binding hold. An invalid condition never holds (fail closed)."""
    try:
        validate_conditions(binding.conditions)
    except ConditionError:
        return False
    for key, value in binding.conditions.items():
        if key == "time_window" and not _in_window(value, context.now):
            return False
        if key == "client_networks":
            try:
                address = ipaddress.ip_address(context.client_ip or "")
            except ValueError:
                return False
            if not any(address in ipaddress.ip_network(item, strict=False) for item in value):
                return False
        if key == "require_confirmation" and not context.confirmed:
            return False
        if key == "require_security_key" and not context.security_key:
            return False
        if key == "maintenance_task":
            servers = {ident for level, ident in hierarchy.ancestors(node) if level == "server"}
            if not servers & set(context.active_task_servers):
                return False
        if key == "approval" and binding.ident not in context.approved_bindings:
            return False
    return True


def in_period(binding: Binding, now: datetime) -> bool:
    return (binding.revoked_at is None
            and (binding.starts_at is None or binding.starts_at <= now)
            and (binding.expires_at is None or binding.expires_at > now))


# ---------------------------------------------------------------------------
# The decision
# ---------------------------------------------------------------------------


def _assignment_id(assignment: Any) -> Any:
    return getattr(assignment, "assignment", None)


def decide(subject: Subject, permission: str, node: Node, hierarchy: Hierarchy,
           context: Context | None = None) -> Decision:
    """May the subject use the permission on the node? See the module docstring."""
    context = context or Context()
    known = registry.get(permission)
    if known is None:
        return Decision(False, "unknown_permission", reason=f"{permission} is not in the registry")
    permission = known.code
    if subject.is_super:
        return Decision(True, "allowed", "super_admin", reason="Super Administrator")

    holders = [a for a in subject.assignments if permission in {registry.canonical(c) for c in a.permissions}]
    if not holders:
        return Decision(False, "permission_denied", reason="no valid role has this permission")

    target = node if known.scoped else GLOBAL
    path = hierarchy.ancestors(target)
    # A record tied to no place may be of either domain: only a role of all of them acts on it.
    # An unknown node (not loaded, or gone) is treated the same way: it may be of any domain.
    unknown = target != GLOBAL and target not in hierarchy.parents
    domain = "every" if unknown or target[0] in ("global", "organization") else hierarchy.domain(target)
    own_allows = {_assignment_id(a): False for a in holders}
    for binding in subject.bindings:
        if binding.effect == "allow" and binding.assignment in own_allows:
            own_allows[binding.assignment] = True

    blocked_by: Binding | None = None
    waiting_for_condition: Binding | None = None
    for assignment in holders:
        mine = _assignment_id(assignment)
        allow_owner = mine if own_allows.get(mine) else None
        permit: Binding | None = None
        blocked = False
        for binding in subject.bindings:
            if binding.effect not in EFFECTS or not binding.covers(permission):
                continue
            if binding.effect == "deny":
                if binding.assignment not in (None, mine) or binding.node not in path:
                    continue
                if in_period(binding, context.now) and conditions_hold(binding, target, hierarchy, context):
                    blocked, blocked_by = True, binding
                    break
                continue
            if binding.assignment != allow_owner or permit is not None:
                continue
            if binding.node not in path:
                continue
            if not in_period(binding, context.now):
                continue
            if not conditions_hold(binding, target, hierarchy, context):
                waiting_for_condition = waiting_for_condition or binding
                continue
            permit = binding
        if blocked:
            continue
        if not known.scoped:
            return Decision(True, "allowed", assignment.code, reason="a permission of the role, not of a place")
        if permit is None or not assignment.fits(domain):
            continue
        return Decision(True, "allowed", assignment.code, permit, reason="allowed by the binding")

    if waiting_for_condition is not None and blocked_by is None:
        return Decision(False, "condition_not_met", binding=waiting_for_condition,
                        reason="a condition of the access does not hold now")
    return Decision(False, "scope_denied", binding=blocked_by,
                    reason="explicitly denied" if blocked_by else "outside the access")


# ---------------------------------------------------------------------------
# Delegation (decision В3): nobody gives more than they have.
# ---------------------------------------------------------------------------


def check_delegation(grantor: Subject, permissions: Iterable[str], nodes: Iterable[Node], hierarchy: Hierarchy,
                     context: Context | None = None, manage_permission: str = "users.invite") -> list[str]:
    """Problems with giving these permissions on these nodes; empty when allowed.

    The grantor needs ``manage_permission`` and must hold every permission on
    every node themselves, now. Deny bindings only narrow and are not checked here.
    """
    context = context or Context()
    problems = []
    if not decide(grantor, manage_permission, GLOBAL, hierarchy, context):
        problems.append(f"{manage_permission}: not permitted")
        return problems
    nodes = list(nodes) or [GLOBAL]
    for code in sorted({registry.canonical(p) for p in permissions}):
        known = registry.get(code)
        if known is None:
            problems.append(f"{code}: unknown permission")
            continue
        for node in nodes if known.scoped else [GLOBAL]:
            if not decide(grantor, code, node, hierarchy, context):
                problems.append(f"{code}: not on {node[0]} {node[1]}")
    return problems


def validate_binding(subject: Subject, binding: Binding, hierarchy: Hierarchy) -> None:
    """Raise ValueError for a binding that cannot be stored."""
    if binding.effect not in EFFECTS:
        raise ValueError("effect is allow or deny")
    if binding.node[0] not in LEVELS or (binding.node[0] == "global") != (binding.node[1] is None):
        raise ValueError("unknown node")
    if binding.node != GLOBAL and binding.node not in hierarchy.parents:
        raise ValueError("the node does not exist")
    if binding.effect == "deny" and subject.is_super:
        raise ValueError("a Super Administrator cannot be denied")
    if binding.permissions is not None:
        unknown = [p for p in binding.permissions if registry.get(p) is None]
        if unknown or not binding.permissions:
            raise ValueError("unknown permissions in the binding")
        for code in binding.permissions:
            if binding.node[0] not in registry.get(code).levels:
                raise ValueError(f"{code} means nothing on the level {binding.node[0]}")
    if binding.assignment is not None and binding.assignment not in {_assignment_id(a) for a in subject.assignments}:
        raise ValueError("the binding names an assignment of somebody else")
    if binding.expires_at is not None and binding.starts_at is not None and binding.expires_at <= binding.starts_at:
        raise ValueError("the end must be after the start")
    try:
        validate_conditions(binding.conditions)
    except ConditionError as error:
        raise ValueError(str(error)) from error


# ---------------------------------------------------------------------------
# From the data of 1.12.0
# ---------------------------------------------------------------------------


def legacy_bindings(grants: Iterable[tuple[str, Any]]) -> list[Binding]:
    """admin_access_grants rows (scope_type, target_id) of 1.12.0: subject-wide allows."""
    return [Binding(GLOBAL if scope == "global" else (scope, target)) for scope, target in grants]
