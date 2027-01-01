#!/usr/bin/env python3
"""Permission Registry: every permission of ServerGuard, in one place.

What the registry says about a permission:

* ``scoped``      - TRUE: valid only on objects inside the access (scope) of the
                    role assignment; FALSE: a permission of the platform itself.
* ``levels``      - the scope levels where it means something (access_model.LEVELS).
* ``read_only``   - changes nothing; whoever has only such permissions is refused
                    every changing request (request_guard.py).
* ``risk``        - low, medium, high, critical: shown in the Desktop and used for
                    confirmations.
* ``dangerous``   - never given automatically to a system role other than the
                    Super Administrator (decision В4 of docs/access-control-plan.md):
                    only a custom role or a Super Administrator has it.
* ``introduced``  - the schema version whose migration writes the permission.
                    Permissions of a later version are planned: the API refuses
                    them until the database has them.

The database (tables permissions and role_permissions, written by migrations
only) stays what the API reads on every request. The tests keep the registry,
the migrations, rbac.READ_ONLY_PERMISSIONS and roles_api.SECTIONS equal
(installer/tests/test_permission_registry.py).

SYSTEM_ROLES is the permission matrix of the two built-in roles of 1.19.0
(Super Administrator and Viewer): it is the regression matrix of access
control. SYSTEM_ROLES_1_18 keeps the eight roles of 1.10.0-1.18.0 as history,
for the tests of the older migrations; RETIRED_ROLES names the six that 1.19.0
retired.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

# Scope levels, from the widest. access_model.py knows their parents.
SERVER_LEVELS = ("global", "organization", "data_center", "network_zone", "subnet", "server_group", "server")
DATABASE_LEVELS = ("database_instance", "database", "database_schema")
ALL_LEVELS = SERVER_LEVELS + DATABASE_LEVELS
PLATFORM = ("global",)

RISKS = ("low", "medium", "high", "critical")
CURRENT_SCHEMA = "1.19.0"


def _version(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split("."))


@dataclass(frozen=True)
class Permission:
    code: str
    name: str
    category: str
    action: str
    scoped: bool
    risk: str = "low"
    read_only: bool = False
    dangerous: bool = False
    levels: tuple[str, ...] = SERVER_LEVELS
    introduced: str = "1.10.0"

    @property
    def resource(self) -> str:
        """The column permissions.resource of the database."""
        return self.category


def _p(code, name, category, action, scoped, risk="low", *, read_only=False, dangerous=False, levels=None,
       introduced="1.10.0") -> Permission:
    if levels is None:
        levels = SERVER_LEVELS if scoped else PLATFORM
    return Permission(code, name, category, action, scoped, risk, read_only, dangerous, tuple(levels), introduced)


S, P = True, False  # scoped, platform

PERMISSIONS: tuple[Permission, ...] = (
    # -- infrastructure ------------------------------------------------------
    _p("infrastructure.view", "View infrastructure", "infrastructure", "view", S, read_only=True),
    _p("infrastructure.connection.view", "View connection details", "infrastructure", "view", S, "medium",
       read_only=True),
    _p("infrastructure.sites.create", "Create data centers", "infrastructure", "create", P, "medium"),
    _p("infrastructure.networks.create", "Create networks", "infrastructure", "create", S, "medium"),
    _p("infrastructure.groups.create", "Create server groups", "infrastructure", "create", S),
    _p("infrastructure.servers.create", "Register servers", "infrastructure", "create", S, "medium"),
    _p("infrastructure.update", "Edit infrastructure", "infrastructure", "update", S, "medium"),
    _p("infrastructure.archive", "Archive infrastructure", "infrastructure", "delete", S, "critical", dangerous=True),
    _p("map.configure", "Configure the map", "map", "update", P, "medium"),
    # -- agents ----------------------------------------------------------------
    _p("agents.view", "View agents", "agents", "view", S, read_only=True),
    _p("agents.enroll", "Enroll agents", "agents", "enroll", S, "high"),
    _p("agents.configure", "Configure agents", "agents", "update", S, "high"),
    _p("agents.revoke", "Revoke agents", "agents", "delete", S, "critical", dangerous=True),
    # -- security --------------------------------------------------------------
    _p("security.events.view", "View security events", "security", "view", S, read_only=True),
    _p("security.ports.view", "View open ports", "security", "view", S, read_only=True),
    _p("security.incidents.view", "View incidents", "security", "view", S, read_only=True),
    _p("security.incidents.create", "Register incidents", "security", "create", S),
    _p("security.incidents.update", "Investigate incidents", "security", "update", S),
    _p("security.incidents.assign", "Assign incidents", "security", "assign", S),
    _p("security.incidents.close", "Close incidents", "security", "close", S, "medium"),
    _p("security.policies.view", "View security policies", "security", "view", S, read_only=True),
    _p("security.policies.manage", "Manage security policies", "security", "update", S, "high"),
    _p("security.reports.view", "Security reports", "security", "view", S, read_only=True),
    _p("reports.infrastructure.view", "Infrastructure reports", "reports", "view", S, read_only=True),
    # -- audit -----------------------------------------------------------------
    _p("audit.view", "View the audit log", "audit", "view", P, "medium", read_only=True),
    _p("audit.export", "Export the audit log", "audit", "export", P, "medium", read_only=True),
    _p("audit.history.view", "View object history", "audit", "view", S, read_only=True),
    # -- administrators ----------------------------------------------------------
    _p("users.view", "View administrators", "users", "view", P, read_only=True),
    _p("users.invite", "Invite administrators", "users", "create", P, "high", dangerous=True),
    _p("users.access.manage", "Manage access", "users", "update", P, "critical", dangerous=True),
    _p("users.roles.manage", "Manage roles", "users", "update", P, "critical", dangerous=True),
    _p("users.block", "Block administrators", "users", "update", P, "high", dangerous=True),
    _p("users.sessions.manage", "End sessions", "users", "update", P, "high", dangerous=True),
    _p("users.delete", "Delete administrators", "users", "delete", P, "critical", dangerous=True),
    # -- the platform ----------------------------------------------------------
    _p("system.status.view", "Central status", "system", "view", P, read_only=True),
    _p("system.notifications.manage", "Notification rules", "system", "update", P, "medium"),
    _p("system.mail.manage", "Mail settings", "system", "update", P, "medium"),
    _p("notifications.acknowledge", "Acknowledge alarms", "notifications", "update", S),
    # -- maintenance -----------------------------------------------------------
    _p("maintenance.view", "View maintenance", "maintenance", "view", S, read_only=True),
    _p("maintenance.request", "Request maintenance", "maintenance", "create", S),
    _p("maintenance.assign", "Assign maintenance", "maintenance", "assign", S),
    _p("maintenance.work", "Carry out maintenance", "maintenance", "update", S),
    _p("maintenance.comment", "Comment maintenance", "maintenance", "comment", S),
    # ========================================================================
    # Planned (docs/access-control-plan.md, §5): written by later migrations.
    # ========================================================================
    _p("access.bindings.view", "View access bindings", "access", "view", P, read_only=True, introduced="1.13.0"),
    _p("access.bindings.manage", "Manage access bindings", "access", "update", P, "critical", dangerous=True,
       introduced="1.13.0"),
    _p("access.requests.create", "Request temporary access", "access", "create", P, introduced="1.13.0"),
    _p("access.requests.approve", "Approve access requests", "access", "approve", P, "critical", dangerous=True,
       introduced="1.13.0"),
    _p("roles.custom.manage", "Manage custom roles", "roles", "update", P, "critical", dangerous=True,
       introduced="1.13.0"),
    _p("agents.restart", "Restart agents", "agents", "restart", S, "medium", introduced="1.13.0"),
    _p("agents.update", "Update and install agents", "agents", "update", S, "high", dangerous=True,
       introduced="1.13.0"),
    _p("ssh.connect", "Open SSH sessions", "ssh", "connect", S, "high", dangerous=True, introduced="1.13.0"),
    _p("ssh.connect.privileged", "SSH as root or with sudo", "ssh", "connect", S, "critical", dangerous=True,
       introduced="1.13.0"),
    _p("ssh.sessions.view", "View SSH sessions", "ssh", "view", S, read_only=True, introduced="1.13.0"),
    _p("ssh.sessions.terminate", "Terminate SSH sessions", "ssh", "delete", S, "medium", dangerous=True,
       introduced="1.13.0"),
    _p("ssh.bastions.manage", "Manage bastion hosts", "ssh", "update", S, "high", dangerous=True,
       levels=("global", "organization", "data_center", "network_zone"), introduced="1.13.0"),
    _p("databases.view", "View databases", "databases", "view", S, read_only=True, levels=ALL_LEVELS,
       introduced="1.13.0"),
    _p("databases.manage", "Register databases", "databases", "update", S, "high", dangerous=True,
       levels=ALL_LEVELS, introduced="1.13.0"),
    _p("databases.connect", "Connect to databases", "databases", "connect", S, "high", dangerous=True,
       levels=ALL_LEVELS, introduced="1.13.0"),
    _p("databases.query.read", "Read data", "databases", "read", S, "high", dangerous=True, levels=ALL_LEVELS,
       introduced="1.13.0"),
    _p("databases.query.write", "Change data", "databases", "write", S, "critical", dangerous=True,
       levels=ALL_LEVELS, introduced="1.13.0"),
    _p("databases.schema.manage", "Change database structure", "databases", "update", S, "critical",
       dangerous=True, levels=ALL_LEVELS, introduced="1.13.0"),
    # Stage 9 (1.16.0): administrative operations on servers (server_operations.py).
    _p("servers.operations.view", "View server operations", "servers", "view", S, read_only=True,
       introduced="1.16.0"),
    _p("servers.diagnostics.run", "Run diagnostics", "servers", "run", S, introduced="1.16.0"),
    _p("servers.services.manage", "Restart services", "servers", "update", S, "high", introduced="1.16.0"),
    _p("servers.packages.update", "Install package updates", "servers", "update", S, "critical", dangerous=True,
       introduced="1.16.0"),
    _p("servers.reboot", "Reboot servers", "servers", "reboot", S, "critical", dangerous=True, introduced="1.16.0"),
    _p("databases.restore", "Restore databases", "databases", "restore", S, "critical", dangerous=True,
       levels=("global", "organization", "data_center", "network_zone", "subnet", "server_group", "server",
               "database_instance", "database"), introduced="1.13.0"),
)

BY_CODE: dict[str, Permission] = {permission.code: permission for permission in PERMISSIONS}

# The four coarse permissions of 1.9.0 (the same as rbac.LEGACY).
LEGACY = {
    "view": "infrastructure.view",
    "operate": "agents.enroll",
    "manage": "infrastructure.update",
    "security": "security.ports.view",
}

# ---------------------------------------------------------------------------
# The eight system roles, as the migrations write them (1.10.0).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SystemRole:
    code: str
    name: str
    domain: str  # all, it or ot
    rank: int
    max_days: int | None
    permissions: frozenset[str]


def _role(code, name, domain, rank, max_days, permissions: Iterable[str]) -> SystemRole:
    return SystemRole(code, name, domain, rank, max_days, frozenset(permissions))


_INFRASTRUCTURE = (
    "infrastructure.view", "infrastructure.connection.view", "infrastructure.sites.create",
    "infrastructure.networks.create", "infrastructure.groups.create", "infrastructure.servers.create",
    "infrastructure.update", "map.configure", "agents.view", "agents.enroll", "agents.configure",
    "security.events.view", "security.ports.view", "reports.infrastructure.view", "audit.history.view",
    "system.status.view", "notifications.acknowledge", "maintenance.view", "maintenance.request",
    "maintenance.assign", "maintenance.comment",
)

SYSTEM_ROLES_1_10: dict[str, SystemRole] = {
    role.code: role
    for role in (
        _role("super_admin", "Super Administrator", "all", 10, None,
              (p.code for p in PERMISSIONS if p.introduced == "1.10.0")),
        _role("security_admin", "Security Administrator", "all", 20, None, (
            "infrastructure.view", "agents.view", "security.events.view", "security.ports.view",
            "security.incidents.view", "security.incidents.create", "security.incidents.update",
            "security.incidents.assign", "security.incidents.close", "security.policies.view",
            "security.policies.manage", "security.reports.view", "audit.view", "audit.history.view", "users.view",
            "notifications.acknowledge", "maintenance.view", "maintenance.request", "maintenance.comment")),
        _role("infrastructure_admin", "Infrastructure Administrator", "it", 30, None, _INFRASTRUCTURE),
        _role("ot_admin", "OT Administrator", "ot", 40, None,
              (p for p in _INFRASTRUCTURE if p not in ("infrastructure.sites.create", "map.configure",
                                                       "system.status.view"))),
        _role("operator", "Operator", "all", 50, None, (
            "infrastructure.view", "infrastructure.connection.view", "agents.view", "agents.enroll",
            "security.events.view", "security.ports.view", "reports.infrastructure.view",
            "notifications.acknowledge", "maintenance.view", "maintenance.request", "maintenance.comment")),
        _role("maintenance_support", "Maintenance / Support", "all", 60, 30, (
            "infrastructure.view", "infrastructure.connection.view", "agents.view", "security.events.view",
            "security.ports.view", "maintenance.view", "maintenance.work", "maintenance.comment")),
        _role("auditor", "Auditor", "all", 70, None, (
            "infrastructure.view", "agents.view", "security.events.view", "security.incidents.view",
            "security.policies.view", "security.reports.view", "reports.infrastructure.view", "audit.view",
            "audit.export", "audit.history.view", "users.view", "maintenance.view")),
        _role("viewer", "Viewer", "all", 80, None, (
            "infrastructure.view", "agents.view", "security.events.view", "reports.infrastructure.view")),
    )
}

# What migration 1.13.0 adds to the system roles: only permissions that are not
# dangerous (decision В4). The Super Administrator gets every new permission.
ADDED_1_13: dict[str, tuple[str, ...]] = {
    "security_admin": ("ssh.sessions.view", "databases.view", "access.bindings.view", "access.requests.create"),
    "infrastructure_admin": ("ssh.sessions.view", "databases.view", "access.requests.create", "agents.restart"),
    "ot_admin": ("ssh.sessions.view", "databases.view", "access.requests.create", "agents.restart"),
    "operator": ("ssh.sessions.view", "databases.view", "access.requests.create", "agents.restart"),
    "maintenance_support": ("databases.view", "access.requests.create"),
    # The Auditor and the Viewer stay read-only: they get only what changes nothing.
    "auditor": ("ssh.sessions.view", "databases.view", "access.bindings.view"),
    "viewer": (),
}

# What migration 1.16.0 adds (stage 9): diagnostics and the journal; restarting
# services for the administrators of the infrastructure. Reboot and package
# updates are dangerous: custom roles only.
ADDED_1_16: dict[str, tuple[str, ...]] = {
    "security_admin": ("servers.operations.view",),
    "infrastructure_admin": ("servers.operations.view", "servers.diagnostics.run", "servers.services.manage"),
    "ot_admin": ("servers.operations.view", "servers.diagnostics.run", "servers.services.manage"),
    "operator": ("servers.operations.view", "servers.diagnostics.run"),
    "maintenance_support": ("servers.operations.view", "servers.diagnostics.run"),
    "auditor": ("servers.operations.view",),
    "viewer": (),
}

# Before 1.19.0: the matrix of the eight system roles as migrations 1.10.0,
# 1.13.0 and 1.16.0 wrote it. History: the tests check those migrations with it.
SYSTEM_ROLES_1_18: dict[str, SystemRole] = {
    code: SystemRole(
        role.code,
        role.name,
        role.domain,
        role.rank,
        role.max_days,
        frozenset(p.code for p in PERMISSIONS)
        if code == "super_admin"
        else role.permissions | frozenset(ADDED_1_13[code]) | frozenset(ADDED_1_16[code]),
    )
    for code, role in SYSTEM_ROLES_1_10.items()
}

# Migration 1.19.0: only two built-in roles. These six are retired: archived
# custom roles nobody can be given again, and no custom role may take their code.
RETIRED_ROLES: frozenset[str] = frozenset(
    {"security_admin", "infrastructure_admin", "ot_admin", "operator", "maintenance_support", "auditor"}
)

# What 1.19.0 gives the Viewer: an observer of the servers in its scope. Only
# permissions that change nothing; never infrastructure.connection.view.
ADDED_1_19_VIEWER: tuple[str, ...] = ("security.ports.view", "ssh.sessions.view", "servers.operations.view")

# The built-in roles of today. The Super Administrator is made by the column
# users.is_super_admin only (a protected operation), never by an assignment.
SYSTEM_ROLES: dict[str, SystemRole] = {
    "super_admin": SYSTEM_ROLES_1_18["super_admin"],
    "viewer": SystemRole(
        "viewer", "Viewer", "all", 80, None,
        SYSTEM_ROLES_1_18["viewer"].permissions | frozenset(ADDED_1_19_VIEWER),
    ),
}

# ---------------------------------------------------------------------------
# Questions about the registry
# ---------------------------------------------------------------------------


def canonical(code: str) -> str:
    """The code of today for a code of any version."""
    return LEGACY.get(code, code)


def get(code: str) -> Permission | None:
    return BY_CODE.get(canonical(code))


def available(schema_version: str = CURRENT_SCHEMA) -> tuple[Permission, ...]:
    """The permissions a database of this version has."""
    limit = _version(schema_version)
    return tuple(p for p in PERMISSIONS if _version(p.introduced) <= limit)


def read_only_codes(schema_version: str = CURRENT_SCHEMA) -> frozenset[str]:
    return frozenset(p.code for p in available(schema_version) if p.read_only)


# How the retired roles were called. Once archived (migration 1.19.0) no answer
# of Central shows them, not even in the history: the database keeps them only.
RETIRED_NAMES: frozenset[str] = frozenset(SYSTEM_ROLES_1_18[code].name for code in RETIRED_ROLES)


def retired_words(cur) -> frozenset[str]:
    """Codes and names of the retired roles that are archived in this database."""
    cur.execute(
        """SELECT code, name FROM roles WHERE organization_id IS NULL AND archived_at IS NOT NULL
           AND code = ANY(%s)""",
        (sorted(RETIRED_ROLES),),
    )
    found = cur.fetchall()
    return frozenset(code for code, _ in found) | frozenset(
        name for code, name in found if name) | frozenset(SYSTEM_ROLES_1_18[code].name for code, _ in found)


def hide_retired(value, hidden: frozenset[str]):
    """A copy of JSON-like data (audit details) without the retired roles:
    list items that name one are left out, other values that name one become None."""
    if not hidden:
        return value
    if isinstance(value, dict):
        return {key: hide_retired(item, hidden) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [hide_retired(item, hidden) for item in value if not (isinstance(item, str) and item in hidden)]
    if isinstance(value, str) and value in hidden:
        return None
    return value


def is_read_only(permissions: Iterable[str]) -> bool:
    """Only permissions that change nothing (unknown codes count as changing)."""
    return all(getattr(get(code), "read_only", False) for code in permissions)


# A custom role: lower-case letters, digits and underscores, starting with a letter.
ROLE_CODE = re.compile(r"[a-z][a-z0-9_]{2,63}")


class RoleDefinitionError(ValueError):
    """A custom role that cannot exist. ``code`` names the reason for the client."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def validate_custom_role(code: str, permissions: Iterable[str], domain: str = "all",
                         max_days: int | None = None, schema_version: str = CURRENT_SCHEMA) -> frozenset[str]:
    """Check a custom role (decision В8). Returns its permissions as canonical codes.

    The grantor's own limits (decision В3) are checked by access_model.check_delegation.
    """
    if not ROLE_CODE.fullmatch(code or ""):
        raise RoleDefinitionError("invalid_role_code", "Use 3-64 lower-case letters, digits and underscores.")
    if code in SYSTEM_ROLES:
        raise RoleDefinitionError("system_role", "A system role cannot be redefined.")
    if code in RETIRED_ROLES:
        raise RoleDefinitionError("retired_role", "This code belonged to a role retired in 1.19.0.")
    if domain not in ("all", "it", "ot"):
        raise RoleDefinitionError("invalid_domain", "The domain is all, it or ot.")
    if max_days is not None and not 1 <= max_days <= 365:
        raise RoleDefinitionError("invalid_period", "A time limit is 1 to 365 days.")
    known = {p.code for p in available(schema_version)}
    codes = frozenset(canonical(item) for item in permissions)
    if not codes:
        raise RoleDefinitionError("empty_role", "A role needs at least one permission.")
    unknown = sorted(codes - known)
    if unknown:
        raise RoleDefinitionError("unknown_permission", "Unknown permissions: " + ", ".join(unknown))
    return codes
