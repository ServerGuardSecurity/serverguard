#!/usr/bin/env python3
"""Who may do what, and where. Every route of the API asks here.

An action is permitted only if all of these hold, checked on every request:

1. the account is active (not blocked, not deleted, password not pending);
2. one of its role assignments is valid now: started, not ended, not revoked
   (roles.max_days: a role with a time limit counts only with an end);
3. that role has the permission (table role_permissions, written by migrations
   only: the API cannot change it);
4. the object is inside the scope of that same assignment (admin_access_grants,
   bindings since 1.13.0): an allow on a node covers everything below it,
   data_center -> network_zone -> subnet -> server_group -> server; an explicit
   deny on the node or above it is stronger than any allow; a binding counts
   only in its period and under its conditions;
5. the object is in the domain of that role (roles.infrastructure_domain): a
   custom role may act in OT networks only (ot) or in every other network (it).
   Data centers belong to no domain.

Since 1.19.0 there are two built-in roles: the Super Administrator (the column
users.is_super_admin) and the Viewer (read-only, inside its bindings). Other
roles are custom roles of the Super Administrator.

The decision itself is access_model.decide (docs/access-control-plan.md, §3.3);
this module loads its inputs from the database. Several roles never add up to
more than each of them allows on its own.

Nothing a client sends about its roles or permissions is used: only the user
id of the session token, and the rest is read from the database.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import psycopg

import access_model as model
import permission_registry as registry

logger = logging.getLogger("serverguard.rbac")

# Fields that tell how to reach and sign in to a server: hidden without
# infrastructure.connection.view (a Viewer never has it).
MANAGEMENT_FIELDS = ("management_url", "management_username", "management_port", "management_ip", "public_ip")

# The four coarse permissions of 1.9.0, for callers that still use them.
LEGACY = registry.LEGACY

# The role whose work page an administrator opens first, if not in the database.
DEFAULT_RANK = 100

# Valid role assignments of one user, with the permissions of each role.
ROLES_QUERY = """
SELECT r.code, r.name, r.infrastructure_domain, r.workspace_rank, ur.public_id::text, ur.starts_at, ur.expires_at,
       ARRAY(SELECT p.code FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
             WHERE rp.role_id = r.id ORDER BY p.code)
FROM user_roles ur JOIN roles r ON r.id = ur.role_id
WHERE ur.user_id = %(user)s AND sg_role_is_valid(ur)
UNION ALL
SELECT r.code, r.name, r.infrastructure_domain, r.workspace_rank, NULL, NULL, NULL,
       ARRAY(SELECT p.code FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
             WHERE rp.role_id = r.id ORDER BY p.code)
FROM roles r
WHERE %(super)s AND r.code = 'super_admin' AND r.organization_id IS NULL
"""

# For the message of a refusal: what the user had before.
ENDED_ROLES_QUERY = """
SELECT BOOL_OR(ur.revoked_at IS NOT NULL), BOOL_OR(ur.revoked_at IS NULL AND ur.expires_at <= NOW()),
       BOOL_OR(ur.revoked_at IS NULL AND ur.starts_at > NOW())
FROM user_roles ur WHERE ur.user_id = %s AND NOT sg_role_is_valid(ur)
"""

ACTIVE_USER_QUERY = """SELECT id, username, is_super_admin FROM users
WHERE id=%s AND is_active AND status='active' AND deleted_at IS NULL LIMIT 1"""


@dataclass(frozen=True)
class RoleGrant:
    """One valid role assignment of the user."""

    code: str
    name: str
    domain: str  # all, it or ot
    rank: int
    permissions: frozenset[str]
    assignment: str | None = None
    starts_at: datetime | None = None
    expires_at: datetime | None = None

    def fits(self, domain: str | None) -> bool:
        """The role acts on objects of this domain (None: no domain, e.g. a data center)."""
        return domain is None or self.domain == "all" or self.domain == domain


def zone_domain(zone_type: str | None) -> str:
    return "ot" if (zone_type or "").upper() == "OT" else "it"


@dataclass
class Tree:
    """The (id-only) infrastructure: enough to resolve bindings and domains."""

    dcs: set[int] = field(default_factory=set)
    zones: dict[int, tuple[int, str]] = field(default_factory=dict)  # zone -> (data center, domain)
    groups: dict[int, int] = field(default_factory=dict)  # group -> zone
    servers: dict[int, tuple[int | None, int, int]] = field(default_factory=dict)  # server -> (group, zone, dc)
    # Since 1.13.0: subnets of the zones, and the subnet of groups and servers.
    subnets: dict[int, int] = field(default_factory=dict)  # subnet -> zone
    group_subnets: dict[int, int] = field(default_factory=dict)
    server_subnets: dict[int, int] = field(default_factory=dict)
    organization: int | None = None
    # Since 1.17.0: databases below the servers.
    db_instances: dict[int, int] = field(default_factory=dict)  # instance -> server
    db_objects: dict[int, tuple[int, int | None, str]] = field(default_factory=dict)  # object -> (instance, parent, kind)


_schema: dict[str, bool] = {}  # once a database has 1.13.0, it keeps it


def has_bindings(cur) -> bool:
    """The database has the bindings of 1.13.0 (until then grants are plain allows)."""
    if not _schema.get("1.13.0"):
        cur.execute(
            """SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = 'admin_access_grants' AND column_name = 'effect'"""
        )
        _schema["1.13.0"] = cur.fetchone() is not None
    return _schema["1.13.0"]


def has_databases(cur) -> bool:
    """The database has the registry of databases of 1.17.0."""
    if not _schema.get("1.17.0"):
        cur.execute("SELECT to_regclass('public.managed_database_objects') IS NOT NULL")
        _schema["1.17.0"] = bool(cur.fetchone()[0])
    return _schema["1.17.0"]


def load_tree(cur) -> Tree:
    tree = Tree()
    cur.execute("SELECT id FROM data_centers WHERE deleted_at IS NULL")
    tree.dcs = {row[0] for row in cur.fetchall()}
    cur.execute("SELECT id, data_center_id, zone_type FROM network_zones WHERE deleted_at IS NULL")
    tree.zones = {row[0]: (row[1], zone_domain(row[2])) for row in cur.fetchall()}
    cur.execute("SELECT id, network_zone_id FROM server_groups WHERE deleted_at IS NULL")
    tree.groups = {row[0]: row[1] for row in cur.fetchall()}
    cur.execute("SELECT id, server_group_id, network_zone_id, data_center_id FROM servers WHERE deleted_at IS NULL")
    tree.servers = {row[0]: (row[1], row[2], row[3]) for row in cur.fetchall()}
    if has_bindings(cur):
        cur.execute("SELECT id, network_zone_id FROM network_subnets")
        tree.subnets = {row[0]: row[1] for row in cur.fetchall()}
        cur.execute("SELECT id, network_subnet_id FROM server_groups WHERE deleted_at IS NULL AND network_subnet_id IS NOT NULL")
        tree.group_subnets = {row[0]: row[1] for row in cur.fetchall()}
        cur.execute("SELECT id, network_subnet_id FROM servers WHERE deleted_at IS NULL AND network_subnet_id IS NOT NULL")
        tree.server_subnets = {row[0]: row[1] for row in cur.fetchall()}
    if has_databases(cur):
        cur.execute("SELECT id, server_id FROM managed_databases WHERE deleted_at IS NULL")
        tree.db_instances = {row[0]: row[1] for row in cur.fetchall()}
        cur.execute("SELECT id, managed_database_id, parent_id, kind FROM managed_database_objects WHERE deleted_at IS NULL")
        tree.db_objects = {row[0]: (row[1], row[2], row[3]) for row in cur.fetchall()}
    return tree


def hierarchy_of(tree: Tree) -> model.Hierarchy:
    return model.Hierarchy.from_tree(tree)


class Access:
    """What one administrator may do, and where, for the duration of a request.

    *_ok(id)       - the node may be read in detail: infrastructure.view there.
    *_visible(id)  - the node is shown in lists: readable, or it contains
                     something readable (the tree is drawn down to it).
    allows(p, kind, id) - permission p on that node (access_model.decide).
                     Use this for every change.
    decide(p, kind, id) - the same with the reason (Decision).
    """

    def __init__(
        self,
        user_id: int,
        username: str,
        permissions: set[str],
        full: bool,
        acc_dc: set[int] | None = None,
        acc_zone: set[int] | None = None,
        acc_group: set[int] | None = None,
        acc_server: set[int] | None = None,
        vis_dc: set[int] | None = None,
        vis_zone: set[int] | None = None,
        vis_group: set[int] | None = None,
        is_super: bool = False,
        roles: list[RoleGrant] | None = None,
        tree: Tree | None = None,
        global_scope: bool | None = None,
        bindings: list[model.Binding] | None = None,
        context: model.Context | None = None,
    ):
        expanded = {LEGACY.get(code, code) for code in permissions}
        self.user_id = user_id
        self.username = username
        self.roles = roles if roles is not None else [RoleGrant("custom", "", "all", DEFAULT_RANK, frozenset(expanded))]
        self.permissions = set().union(*(role.permissions for role in self.roles)) if self.roles else set()
        self.full = full
        self.global_scope = full if global_scope is None else global_scope
        self.is_super = is_super
        self.tree = tree or Tree()
        self.hierarchy = hierarchy_of(self.tree)
        self.context = context or model.Context()
        # Without bindings (callers that build an Access themselves): what "full" says.
        if bindings is None:
            bindings = [model.Binding(model.GLOBAL)] if full else []
            for kind, ids in (("data_center", acc_dc), ("network_zone", acc_zone), ("server_group", acc_group),
                              ("server", acc_server)):
                bindings += [model.Binding((kind, ident)) for ident in ids or ()]
        self.bindings = bindings
        self.subject = model.Subject(user_id, is_super, list(self.roles), bindings)
        self.acc_dc = acc_dc or set()
        self.acc_zone = acc_zone or set()
        self.acc_group = acc_group or set()
        self.acc_server = acc_server or set()
        self.vis_dc = vis_dc or set()
        self.vis_zone = vis_zone or set()
        self.vis_group = vis_group or set()

    # -- permissions ------------------------------------------------------

    def can(self, permission: str) -> bool:
        """The permission somewhere: through any valid role. A permission of the
        platform (not scoped) also must not be denied on global."""
        permission = LEGACY.get(permission, permission)
        if permission not in self.permissions:
            return False
        known = registry.get(permission)
        if known is not None and not known.scoped and not self.is_super:
            return self.decide(permission, "global", None).allowed
        return True

    def role_codes(self) -> list[str]:
        return [role.code for role in sorted(self.roles, key=lambda role: role.rank)]

    def primary_role(self) -> RoleGrant | None:
        return min(self.roles, key=lambda role: role.rank, default=None)

    def domain_of(self, kind: str, node_id: int | None) -> str | None:
        """Domain of a node; None for data centers and unknown nodes."""
        if node_id is None or kind == "data_center":
            return None
        tree = self.tree
        if kind == "server" and node_id in tree.servers:
            node_id, kind = tree.servers[node_id][1], "network_zone"
        if kind == "server_group" and node_id in tree.groups:
            node_id, kind = tree.groups[node_id], "network_zone"
        if kind == "subnet" and node_id in tree.subnets:
            node_id, kind = tree.subnets[node_id], "network_zone"
        if kind == "network_zone" and node_id in tree.zones:
            return tree.zones[node_id][1]
        return None

    def in_scope(self, kind: str, node_id: int | None) -> bool:
        if self.full:
            return True
        return {
            "data_center": self.acc_dc,
            "network_zone": self.acc_zone,
            "server_group": self.acc_group,
            "server": self.acc_server,
        }.get(kind, set()).__contains__(node_id)

    def decide(self, permission: str, kind: str, node_id: Any) -> model.Decision:
        node = model.GLOBAL if kind == "global" else (kind, node_id)
        return model.decide(self.subject, LEGACY.get(permission, permission), node, self.hierarchy, self.context)

    def allows(self, permission: str, kind: str, node_id: int | None) -> bool:
        """The permission on this node, through one role whose scope and domain contain it."""
        return self.decide(permission, kind, node_id).allowed

    def allows_anchor(self, permission: str, server: int | None, zone: int | None, dc: int | None) -> bool:
        """The permission on a record tied to a server, else a network, else a data
        center; a record tied to nothing needs a role of every domain with access to everything."""
        if server is not None:
            return self.allows(permission, "server", server)
        if zone is not None:
            return self.allows(permission, "network_zone", zone)
        if dc is not None:
            return self.allows(permission, "data_center", dc)
        return self.allows(permission, "global", None)

    def allows_domain(self, permission: str, zone_type: str) -> bool:
        """The permission for a new network of this type."""
        domain = zone_domain(zone_type)
        return any(permission in role.permissions and role.fits(domain) for role in self.roles)

    def shown(self, server: dict[str, Any]) -> dict[str, Any]:
        """A server as this administrator may see it."""
        if server.get("id") is not None and isinstance(server["id"], int):
            visible = self.allows("infrastructure.connection.view", "server", server["id"])
        else:
            zone = server.get("network_zone_id")
            domain = self.domain_of("network_zone", zone) if zone is not None else None
            visible = any("infrastructure.connection.view" in role.permissions and role.fits(domain)
                          for role in self.roles)
        if visible:
            return server
        return server | {name: None for name in MANAGEMENT_FIELDS if name in server}

    # -- the tree ---------------------------------------------------------

    def dc_ok(self, node_id: int) -> bool:
        return self.full or node_id in self.acc_dc

    def zone_ok(self, node_id: int) -> bool:
        return self.full or node_id in self.acc_zone

    def group_ok(self, node_id: int) -> bool:
        return self.full or node_id in self.acc_group

    def server_ok(self, node_id: int) -> bool:
        return self.full or node_id in self.acc_server

    def dc_visible(self, node_id: int) -> bool:
        return self.full or node_id in self.vis_dc

    def zone_visible(self, node_id: int) -> bool:
        return self.full or node_id in self.vis_zone

    def group_visible(self, node_id: int) -> bool:
        return self.full or node_id in self.vis_group

    def summary(self) -> dict[str, Any]:
        """For the client: what to show. The API checks again on every request."""
        return {
            "global": self.global_scope,
            "full": self.full,
            "data_centers": len(self.acc_dc) if not self.full else None,
            "networks": len(self.acc_zone) if not self.full else None,
            "servers": len(self.acc_server) if not self.full else None,
            "domains": sorted({role.domain for role in self.roles}),
            "denied": sum(1 for b in self.bindings if b.effect == "deny"),
            "temporary": sum(1 for b in self.bindings if b.expires_at is not None),
        }


def load_roles(cur, user_id: int, is_super_admin: bool) -> list[RoleGrant]:
    cur.execute(ROLES_QUERY, {"user": user_id, "super": bool(is_super_admin)})
    roles = []
    seen = set()
    for code, name, domain, rank, assignment, starts_at, expires_at, permissions in cur.fetchall():
        code = code.lower()
        if code == "super_admin" and not is_super_admin:
            continue  # only the column makes a Super Administrator (protected operation)
        if (code, assignment) in seen:
            continue
        seen.add((code, assignment))
        roles.append(
            RoleGrant(code, name, domain or "all", rank or DEFAULT_RANK, frozenset(permissions or ()),
                      assignment, starts_at, expires_at)
        )
    return roles


BINDINGS_QUERY = """
SELECT g.public_id::text, g.scope_type, g.target_id, g.effect, g.permissions, ur.public_id::text, g.conditions,
       g.starts_at, g.expires_at
FROM admin_access_grants g LEFT JOIN user_roles ur ON ur.id = g.user_role_id
WHERE g.user_id = %s AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > NOW())
"""


def load_bindings(cur, user_id: int) -> list[model.Binding]:
    if not has_bindings(cur):
        cur.execute("SELECT scope_type, target_id FROM admin_access_grants WHERE user_id=%s", (user_id,))
        return model.legacy_bindings(cur.fetchall())
    cur.execute(BINDINGS_QUERY, (user_id,))
    bindings = []
    for ident, scope, target, effect, permissions, assignment, conditions, starts_at, expires_at in cur.fetchall():
        bindings.append(model.Binding(
            model.GLOBAL if scope == "global" else (scope, target), effect,
            frozenset(registry.canonical(p) for p in permissions) if permissions else None,
            assignment, conditions or {}, starts_at, expires_at, None, ident,
        ))
    return bindings


def request_context(cur, user_id: int, bindings: list[model.Binding], confirmed: bool = False) -> model.Context:
    """What the conditions of the bindings are checked against."""
    import audit_trail

    servers: frozenset[int] = frozenset()
    if any("maintenance_task" in b.conditions for b in bindings):
        cur.execute(
            "SELECT DISTINCT server_id FROM maintenance_tasks WHERE assignee_id=%s AND status='in_progress' AND server_id IS NOT NULL",
            (user_id,),
        )
        servers = frozenset(row[0] for row in cur.fetchall())
    return model.Context(client_ip=audit_trail.current().get("ip"), confirmed=bool(confirmed),
                         active_task_servers=servers)


def build_access(cur, user_id: int, username: str, is_super_admin: bool, confirmed: bool = False) -> Access:
    roles = load_roles(cur, user_id, is_super_admin)
    bindings = load_bindings(cur, user_id)
    tree = load_tree(cur)
    context = request_context(cur, user_id, bindings, confirmed)
    access = Access(user_id, username, set(), full=False, is_super=bool(is_super_admin), roles=roles, tree=tree,
                    bindings=bindings, context=context)
    hierarchy = access.hierarchy

    def readable(kind: str, node_id: int) -> bool:
        return model.decide(access.subject, "infrastructure.view", (kind, node_id), hierarchy, context).allowed

    active_allows_global = any(
        b.effect == "allow" and b.node == model.GLOBAL and model.in_period(b, context.now) for b in bindings
    )
    access.global_scope = bool(is_super_admin) or active_allows_global
    denies = any(b.effect == "deny" for b in bindings)
    if bool(is_super_admin) or (readable("global", None) and not denies):
        access.full = True
        return access

    access.acc_dc = {d for d in tree.dcs if readable("data_center", d)}
    access.acc_zone = {z for z in tree.zones if readable("network_zone", z)}
    access.acc_group = {g for g in tree.groups if readable("server_group", g)}
    access.acc_server = {s for s in tree.servers if readable("server", s)}

    # Every ancestor of a readable node is shown as well.
    vis_dc, vis_zone, vis_group = set(access.acc_dc), set(access.acc_zone), set(access.acc_group)
    for sid in access.acc_server:
        gid, zid, dcid = tree.servers[sid]
        if gid in tree.groups:
            vis_group.add(gid)
        if zid in tree.zones:
            vis_zone.add(zid)
        if dcid in tree.dcs:
            vis_dc.add(dcid)
    for gid in list(vis_group):
        if tree.groups[gid] in tree.zones:
            vis_zone.add(tree.groups[gid])
    for zid in list(vis_zone):
        if tree.zones[zid][0] in tree.dcs:
            vis_dc.add(tree.zones[zid][0])
    access.vis_dc, access.vis_zone, access.vis_group = vis_dc, vis_zone, vis_group
    return access


# -- refusals -------------------------------------------------------------

MESSAGES = {
    "permission_denied": "Your role does not permit this action.",
    "scope_denied": "This object is outside your access.",
    "role_expired": "Your role has expired.",
    "role_not_started": "Your role is not valid yet.",
    "access_revoked": "Your access was revoked.",
    "policy_denied": "The security policy does not permit this operation.",
    "account_inactive": "User is no longer active.",
}


def refusal_code(cur, user_id: int, access: Access | None) -> str:
    """Why somebody without a permission has none: for a clear message."""
    if access is not None and access.roles:
        return "permission_denied"
    try:
        cur.execute(ENDED_ROLES_QUERY, (user_id,))
        revoked, expired, not_started = cur.fetchone() or (None, None, None)
    except psycopg.Error:
        return "permission_denied"
    if expired:
        return "role_expired"
    if not_started:
        return "role_not_started"
    if revoked:
        return "access_revoked"
    return "permission_denied"


def load_user(cur, user_id: int) -> tuple[int, str, bool] | None:
    cur.execute(ACTIVE_USER_QUERY, (user_id,))
    row = cur.fetchone()
    return (row[0], row[1], bool(row[2])) if row else None


def is_read_only(access: Access) -> bool:
    """Nobody but an administrator with at least one changing permission changes anything."""
    return not (access.permissions - READ_ONLY_PERMISSIONS)


# Permissions that change nothing: whoever has only these is refused every
# changing request (request_guard.py), whatever the route says.
READ_ONLY_PERMISSIONS = registry.read_only_codes()


# -- the check every route makes ------------------------------------------


def deny(status: int, code: str, message: str | None = None):
    """A refusal the client can explain: ``code`` names the reason."""
    from fastapi.responses import JSONResponse

    import audit_trail

    if status == 403:
        audit_trail.note_refusal(code)
    return JSONResponse(
        status_code=status, content={"success": False, "code": code, "message": message or MESSAGES.get(code, code)}
    )


def outside(what: str = "object"):
    return deny(403, "scope_denied", f"You do not have access to this {what}.")


def authorizer(get_database_connection, verify_token):
    """``authorize(header, permission)`` -> (Access, None) or (None, refusal).

    The permission is checked here for "anywhere"; the route checks the object
    itself with ``access.allows``.
    """

    def authorize(authorization: str | None, permission: str):
        import audit_trail

        audit_trail.note_permission(LEGACY.get(permission, permission))
        payload = verify_token(authorization)
        if payload is None:
            return None, deny(401, "authentication_required", "Authentication token is missing or expired.")
        try:
            user_id = int(payload["sub"])
        except (KeyError, TypeError, ValueError):
            return None, deny(401, "authentication_required", "Invalid authentication token.")
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                user = load_user(cur, user_id)
                if user is None:
                    return None, deny(401, "account_inactive")
                access = build_access(cur, *user, confirmed=bool(payload.get("confirmed")))
                if not access.can(permission):
                    return None, deny(403, refusal_code(cur, user_id, access))
        except (psycopg.errors.UndefinedFunction, psycopg.errors.UndefinedColumn):
            logger.exception("Authorization needs the database of 1.10.0")
            return None, deny(503, "database_outdated", "The database is not updated to 1.10.0. Run migrate.py on Central.")
        except (psycopg.Error, RuntimeError, OSError):
            logger.exception("Authorization failed")
            return None, deny(503, "unavailable", "Authorization service unavailable.")
        return access, None

    return authorize
