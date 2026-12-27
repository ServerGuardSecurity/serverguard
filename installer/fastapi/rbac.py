#!/usr/bin/env python3
"""Who may do what, and where. Every route of the API asks here.

An action is permitted only if all of these hold, checked on every request:

1. the account is active (not blocked, not deleted, password not pending);
2. one of its role assignments is valid now: started, not ended, not revoked
   (roles.max_days: a role with a time limit counts only with an end);
3. that role has the permission (table role_permissions, written by migrations
   only: the API cannot change it);
4. the object is inside the access grants (admin_access_grants): a grant on a
   node covers everything below it, data_center -> network_zone ->
   server_group -> server; Super Administrators and "global" grants cover all;
5. the object is in the domain of that role (roles.infrastructure_domain): the
   OT Administrator acts in OT networks only, the Infrastructure Administrator
   in every other network. Data centers belong to no domain.

Several roles never add up to more than each of them allows on its own: a
permission counts on an object only through a role whose domain contains it.

Nothing a client sends about its roles or permissions is used: only the user
id of the session token, and the rest is read from the database.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import psycopg

logger = logging.getLogger("serverguard.rbac")

# Fields that tell how to sign in to a server: hidden without
# infrastructure.connection.view.
MANAGEMENT_FIELDS = ("management_url", "management_username", "management_port")

# The four coarse permissions of 1.9.0, for callers that still use them.
LEGACY = {
    "view": "infrastructure.view",
    "operate": "agents.enroll",
    "manage": "infrastructure.update",
    "security": "security.ports.view",
}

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
    """The (id-only) infrastructure: enough to resolve grants and domains."""

    dcs: set[int] = field(default_factory=set)
    zones: dict[int, tuple[int, str]] = field(default_factory=dict)  # zone -> (data center, domain)
    groups: dict[int, int] = field(default_factory=dict)  # group -> zone
    servers: dict[int, tuple[int | None, int, int]] = field(default_factory=dict)  # server -> (group, zone, dc)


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
    return tree


class Access:
    """What one administrator may do, and where, for the duration of a request.

    *_ok(id)       - the node is inside the access and the domain of a role
                     that may see it: the node may be read in detail.
    *_visible(id)  - the node is shown in lists: access, or the node contains
                     something accessible (the tree is drawn down to it).
    allows(p, kind, id) - permission p on that node, through a role whose
                     domain contains it. Use this for every change.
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
        self.acc_dc = acc_dc or set()
        self.acc_zone = acc_zone or set()
        self.acc_group = acc_group or set()
        self.acc_server = acc_server or set()
        self.vis_dc = vis_dc or set()
        self.vis_zone = vis_zone or set()
        self.vis_group = vis_group or set()

    # -- permissions ------------------------------------------------------

    def can(self, permission: str) -> bool:
        """The permission somewhere: through any valid role."""
        return LEGACY.get(permission, permission) in self.permissions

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

    def allows(self, permission: str, kind: str, node_id: int | None) -> bool:
        """The permission on this node: in the access, through a role whose domain contains it."""
        permission = LEGACY.get(permission, permission)
        if not self.in_scope(kind, node_id):
            return False
        domain = self.domain_of(kind, node_id)
        return any(permission in role.permissions and role.fits(domain) for role in self.roles)

    def allows_anchor(self, permission: str, server: int | None, zone: int | None, dc: int | None) -> bool:
        """The permission on a record tied to a server, else a network, else a data
        center; a record tied to nothing needs access to everything."""
        if server is not None:
            return self.allows(permission, "server", server)
        if zone is not None:
            return self.allows(permission, "network_zone", zone)
        if dc is not None:
            return self.allows(permission, "data_center", dc)
        return self.global_scope and self.full and self.can(permission)

    def allows_domain(self, permission: str, zone_type: str) -> bool:
        """The permission for a new network of this type."""
        domain = zone_domain(zone_type)
        return any(permission in role.permissions and role.fits(domain) for role in self.roles)

    def shown(self, server: dict[str, Any]) -> dict[str, Any]:
        """A server as this administrator may see it."""
        zone = server.get("network_zone_id")
        domain = self.domain_of("network_zone", zone) if zone is not None else None
        if any("infrastructure.connection.view" in role.permissions and role.fits(domain) for role in self.roles):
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


def build_access(cur, user_id: int, username: str, is_super_admin: bool) -> Access:
    roles = load_roles(cur, user_id, is_super_admin)
    cur.execute("SELECT scope_type, target_id FROM admin_access_grants WHERE user_id=%s", (user_id,))
    grants = cur.fetchall()
    global_scope = bool(is_super_admin) or any(scope == "global" for scope, _ in grants)

    seeing = [role for role in roles if "infrastructure.view" in role.permissions]
    unrestricted = any(role.domain == "all" for role in seeing) or {"it", "ot"} <= {role.domain for role in seeing}
    # The domains of the roles are checked on every node, so the tree is
    # needed as soon as one role is limited to a domain.
    limited = any(role.domain != "all" for role in roles)
    tree = load_tree(cur) if limited or not (global_scope and unrestricted) else Tree()
    if global_scope and unrestricted:
        return Access(user_id, username, set(), full=True, is_super=bool(is_super_admin), roles=roles,
                      global_scope=True, tree=tree)

    if global_scope:
        g_dc, g_zone, g_group, g_server = set(tree.dcs), set(), set(), set()
    else:
        g_dc = {t for scope, t in grants if scope == "data_center"}
        g_zone = {t for scope, t in grants if scope == "network_zone"}
        g_group = {t for scope, t in grants if scope == "server_group"}
        g_server = {t for scope, t in grants if scope == "server"}

    domains = {role.domain for role in seeing}
    def seen_domain(zone: int | None) -> bool:
        return zone in tree.zones and ("all" in domains or tree.zones[zone][1] in domains)

    acc_dc = g_dc & tree.dcs
    acc_zone = {z for z, (dc, _) in tree.zones.items() if (z in g_zone or dc in g_dc) and seen_domain(z)}
    acc_group = {g for g, z in tree.groups.items() if (g in g_group or z in acc_zone) and seen_domain(z)}
    acc_server = {
        sid
        for sid, (gid, zid, dcid) in tree.servers.items()
        if seen_domain(zid)
        and (sid in g_server or gid in acc_group or zid in acc_zone or dcid in g_dc
             or tree.zones.get(zid, (None, ""))[0] in g_dc)
    }

    # Every ancestor of an accessible node is shown as well.
    vis_dc, vis_zone, vis_group = set(acc_dc), set(acc_zone), set(acc_group)
    for sid in acc_server:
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

    return Access(
        user_id, username, set(), full=False, is_super=bool(is_super_admin), roles=roles, tree=tree,
        global_scope=global_scope, acc_dc=acc_dc, acc_zone=acc_zone, acc_group=acc_group, acc_server=acc_server,
        vis_dc=vis_dc, vis_zone=vis_zone, vis_group=vis_group,
    )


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
READ_ONLY_PERMISSIONS = frozenset({
    "infrastructure.view", "agents.view", "security.events.view", "security.ports.view",
    "security.incidents.view", "security.policies.view", "security.reports.view", "reports.infrastructure.view",
    "audit.view", "audit.export", "audit.history.view", "users.view", "maintenance.view",
    "system.status.view", "infrastructure.connection.view",
})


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
                access = build_access(cur, *user)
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
