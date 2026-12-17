#!/usr/bin/env python3
"""ServerGuard Central infrastructure and agent API.

This module is intentionally separate from the authentication implementation.
The main API registers the routes with ``register_infrastructure_routes``.
SSH passwords are never accepted by this API and are not stored in PostgreSQL;
the Qt client may use them transiently while installing the agent.

Access model
------------
Every administrator route checks two independent things:

1. ROLE   - what the administrator may do ("view", "operate", "manage").
            See ROLE_PERMISSIONS below.
2. GRANTS - where the administrator may do it (table admin_access_grants).
            A grant on a node covers everything below it:
            data_center -> network_zone -> server_group -> server.
            Super Administrators and "global" grants cover everything.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import time
import traceback
from typing import Any, Callable

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb


# --------------------------------------------------------------------------
# Role -> permitted actions. Edit this table to change what roles may do.
#   view    - see infrastructure and telemetry inside the granted scope
#   operate - renew enrollment tokens (agent installation)
#   manage  - create and delete infrastructure inside the granted scope
# --------------------------------------------------------------------------
ALL_PERMISSIONS = {"view", "operate", "manage"}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "super_admin": {"view", "operate", "manage"},
    "infrastructure_admin": {"view", "operate", "manage"},
    "ot_admin": {"view", "operate", "manage"},
    "security_admin": {"view"},
    "operator": {"view", "operate"},
    "maintenance_support": {"view", "operate"},
    "viewer": {"view"},
    "auditor": {"view"},
}


class DataCenterCreateRequest(BaseModel):
    organization_id: int | None = None
    name: str = Field(min_length=1, max_length=255)
    code: str | None = Field(default=None, max_length=128)
    description: str | None = None
    location: str | None = Field(default=None, max_length=255)
    country_code: str | None = Field(default=None, min_length=2, max_length=2)
    timezone: str = Field(default="UTC", max_length=64)


class NetworkCreateRequest(BaseModel):
    organization_id: int | None = None
    data_center_id: int
    name: str = Field(min_length=1, max_length=255)
    code: str | None = Field(default=None, max_length=128)
    zone_type: str = Field(default="IT", max_length=32)
    network_scope: str = Field(default="LOCAL", max_length=32)
    security_level: str = Field(default="standard", max_length=32)
    description: str | None = None


class ServerGroupCreateRequest(BaseModel):
    organization_id: int | None = None
    data_center_id: int
    network_zone_id: int
    name: str = Field(min_length=1, max_length=255)
    code: str | None = Field(default=None, max_length=128)
    description: str | None = None


class ServerCreateRequest(BaseModel):
    organization_id: int | None = None
    data_center_id: int
    network_zone_id: int
    server_group_id: int
    name: str = Field(min_length=1, max_length=255)
    management_url: str = Field(min_length=1, max_length=1024)
    public_ip: str
    management_username: str = Field(min_length=1, max_length=128)
    management_port: int = Field(default=22, ge=1, le=65535)
    hostname: str | None = Field(default=None, max_length=255)
    management_ip: str | None = None
    server_type: str = Field(default="general", max_length=64)
    criticality: str = Field(default="normal", max_length=32)
    description: str | None = None


class EnrollmentRequest(BaseModel):
    token: str = Field(min_length=20, max_length=512)
    agent_version: str = Field(default="1.0.0", max_length=64)
    hostname: str | None = Field(default=None, max_length=255)


class AgentPayload(BaseModel):
    agent_version: str = Field(default="1.0.0", max_length=64)
    collected_at: float | None = None
    hostname: str = Field(min_length=1, max_length=255)
    operating_system: dict[str, Any] = Field(default_factory=dict)
    memory: dict[str, Any] = Field(default_factory=dict)
    storage: dict[str, Any] = Field(default_factory=dict)
    system_info: dict[str, Any] = Field(default_factory=dict)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _error(status: int, message: str):
    return JSONResponse(status_code=status, content={"success": False, "message": message})


def _json_server(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "public_id": str(row[0]), "name": row[1], "hostname": row[2],
        "management_ip": str(row[3]) if row[3] else None,
        "management_port": row[4], "status": row[5], "last_seen_at": row[6],
        "server_group_id": row[7], "network_zone_id": row[8],
        "data_center_id": row[9], "operating_system": row[10],
        "operating_system_version": row[11], "management_url": row[12],
        "management_username": row[13],
    }


# ==========================================================================
# Access context
# ==========================================================================

class Access:
    """What one administrator may do and where, resolved for one request.

    *_ok(id)       - the administrator has access to the node: a grant on the
                     node itself or on any node above it. Required to manage
                     the node or to read its telemetry.
    *_visible(id)  - the node is shown in lists: access, or the node contains
                     something the administrator has access to (so the tree
                     can be drawn down to the granted servers).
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
    ):
        self.user_id = user_id
        self.username = username
        self.permissions = permissions
        self.full = full
        self.acc_dc = acc_dc or set()
        self.acc_zone = acc_zone or set()
        self.acc_group = acc_group or set()
        self.acc_server = acc_server or set()
        self.vis_dc = vis_dc or set()
        self.vis_zone = vis_zone or set()
        self.vis_group = vis_group or set()

    def can(self, action: str) -> bool:
        return action in self.permissions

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


def build_access(cur, user_id: int, username: str, is_super_admin: bool) -> Access:
    cur.execute(
        """SELECT r.code FROM user_roles ur
        JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id=%s
          AND (ur.expires_at IS NULL OR ur.expires_at > NOW())""",
        (user_id,),
    )
    roles = {row[0].lower() for row in cur.fetchall()}
    if is_super_admin:
        roles.add("super_admin")

    permissions: set[str] = set()
    for role in roles:
        permissions |= ROLE_PERMISSIONS.get(role, set())

    cur.execute(
        "SELECT scope_type, target_id FROM admin_access_grants WHERE user_id=%s",
        (user_id,),
    )
    grants = cur.fetchall()

    full = is_super_admin or any(scope == "global" for scope, _ in grants)
    if full:
        return Access(user_id, username, permissions, full=True)

    # Load the (id-only) infrastructure tree and resolve the grants.
    cur.execute("SELECT id FROM data_centers WHERE deleted_at IS NULL")
    dcs = {row[0] for row in cur.fetchall()}

    cur.execute("SELECT id, data_center_id FROM network_zones WHERE deleted_at IS NULL")
    zones = {row[0]: row[1] for row in cur.fetchall()}

    cur.execute("SELECT id, network_zone_id FROM server_groups WHERE deleted_at IS NULL")
    groups = {row[0]: row[1] for row in cur.fetchall()}

    cur.execute(
        """SELECT id, server_group_id, network_zone_id, data_center_id
        FROM servers WHERE deleted_at IS NULL"""
    )
    servers = {row[0]: (row[1], row[2], row[3]) for row in cur.fetchall()}

    g_dc = {t for scope, t in grants if scope == "data_center"}
    g_zone = {t for scope, t in grants if scope == "network_zone"}
    g_group = {t for scope, t in grants if scope == "server_group"}
    g_server = {t for scope, t in grants if scope == "server"}

    acc_dc = g_dc & dcs
    acc_zone = {z for z, dc in zones.items() if z in g_zone or dc in g_dc}
    acc_group = {g for g, z in groups.items() if g in g_group or z in acc_zone}

    acc_server: set[int] = set()
    for sid, (gid, zid, dcid) in servers.items():
        if (
            sid in g_server
            or gid in acc_group
            or zid in acc_zone
            or dcid in g_dc
            or zones.get(zid) in g_dc
        ):
            acc_server.add(sid)

    # Visibility: every ancestor of an accessible node is shown as well.
    vis_dc = set(acc_dc)
    vis_zone = set(acc_zone)
    vis_group = set(acc_group)

    for sid in acc_server:
        gid, zid, dcid = servers[sid]
        if gid in groups:
            vis_group.add(gid)
        if zid in zones:
            vis_zone.add(zid)
        if dcid in dcs:
            vis_dc.add(dcid)

    for gid in list(vis_group):
        zid = groups[gid]
        if zid in zones:
            vis_zone.add(zid)

    for zid in list(vis_zone):
        dcid = zones[zid]
        if dcid in dcs:
            vis_dc.add(dcid)

    return Access(
        user_id, username, permissions, full=False,
        acc_dc=acc_dc, acc_zone=acc_zone, acc_group=acc_group,
        acc_server=acc_server, vis_dc=vis_dc, vis_zone=vis_zone,
        vis_group=vis_group,
    )


def register_infrastructure_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable[[], Any],
    verify_token: Callable[[str | None], Any],
    require_super_admin: Callable[[str | None], tuple[Any, Any]] | None = None,
):
    """Register infrastructure CRUD and server-agent routes on the main app.

    ``require_super_admin`` is no longer used here; it is accepted so that
    older callers keep working.
    """

    def authorize(authorization: str | None, action: str):
        """Authenticate the administrator and check the role for ``action``.

        Returns (Access, None) or (None, error response).
        """
        payload = verify_token(authorization)
        if payload is None:
            return None, _error(401, "Authentication token is missing or expired.")

        try:
            user_id = int(payload["sub"])
        except (KeyError, TypeError, ValueError):
            return None, _error(401, "Invalid authentication token.")

        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    """SELECT id, username, is_super_admin FROM users
                    WHERE id=%s AND is_active=true AND status='active'
                      AND deleted_at IS NULL LIMIT 1""",
                    (user_id,),
                )
                user = cur.fetchone()
                if not user:
                    return None, _error(401, "User is no longer active.")

                access = build_access(cur, user[0], user[1], bool(user[2]))
        except Exception:
            traceback.print_exc()
            return None, _error(503, "Authorization service unavailable.")

        if not access.can(action):
            return None, _error(403, "Your role does not permit this action.")

        return access, None

    def resolve_org(cur, requested: int | None) -> int | None:
        if requested is not None:
            cur.execute(
                "SELECT id FROM organizations WHERE id=%s AND deleted_at IS NULL AND status='active'",
                (requested,),
            )
            row = cur.fetchone()
            return row[0] if row else None
        cur.execute("SELECT id FROM organizations WHERE deleted_at IS NULL AND status='active' ORDER BY id LIMIT 1")
        row = cur.fetchone()
        return row[0] if row else None

    def drop_grants(cur, scope: str, target_id: int) -> None:
        """Remove grants that point to a node that was just deleted."""
        cur.execute(
            "DELETE FROM admin_access_grants WHERE scope_type=%s AND target_id=%s",
            (scope, target_id),
        )

    # ======================================================================
    # Catalog and lists (role: view; filtered by access)
    # ======================================================================

    @app.get("/api/v1/infrastructure/catalog")
    def infrastructure_catalog(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT public_id, id, name, code, location, status
                         FROM data_centers WHERE deleted_at IS NULL ORDER BY name""")
            data_centers = [
                {"public_id": str(row[0]), "id": row[1], "name": row[2], "code": row[3],
                 "location": row[4], "status": row[5]}
                for row in cur.fetchall() if access.dc_visible(row[1])
            ]
            cur.execute("""SELECT public_id, id, data_center_id, name, code,
                             network_scope, status FROM network_zones
                         WHERE deleted_at IS NULL ORDER BY name""")
            networks = [
                {"public_id": str(row[0]), "id": row[1], "data_center_id": row[2],
                 "name": row[3], "code": row[4], "network_scope": row[5],
                 "status": row[6]}
                for row in cur.fetchall() if access.zone_visible(row[1])
            ]
            cur.execute("""SELECT public_id, id, data_center_id, network_zone_id, name, code, status
                         FROM server_groups WHERE deleted_at IS NULL ORDER BY name""")
            groups = [
                {"public_id": str(row[0]), "id": row[1], "data_center_id": row[2],
                 "network_zone_id": row[3], "name": row[4], "code": row[5], "status": row[6]}
                for row in cur.fetchall() if access.group_visible(row[1])
            ]
        return {"success": True, "data_centers": data_centers,
                "networks": networks, "server_groups": groups}

    @app.get("/api/v1/infrastructure/data-centers")
    def list_data_centers(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied: return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT public_id, id, name, code, location, timezone, status
                         FROM data_centers WHERE deleted_at IS NULL ORDER BY name""")
            rows = [r for r in cur.fetchall() if access.dc_visible(r[1])]
        return {"success": True, "data_centers": [
            {"public_id": str(r[0]), "id": r[1], "name": r[2], "code": r[3],
             "location": r[4], "timezone": r[5], "status": r[6]} for r in rows
        ]}

    @app.get("/api/v1/infrastructure/networks")
    def list_networks(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied: return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT public_id, id, name, code, zone_type, network_scope,
                         security_level, data_center_id, status FROM network_zones
                         WHERE deleted_at IS NULL ORDER BY name""")
            rows = [r for r in cur.fetchall() if access.zone_visible(r[1])]
        return {"success": True, "networks": [
            {"public_id": str(r[0]), "id": r[1], "name": r[2], "code": r[3],
             "zone_type": r[4], "network_scope": r[5], "security_level": r[6],
             "data_center_id": r[7], "status": r[8]} for r in rows
        ]}

    @app.get("/api/v1/infrastructure/server-groups")
    def list_server_groups(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied: return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT public_id, id, name, code, data_center_id,
                         network_zone_id, status FROM server_groups
                         WHERE deleted_at IS NULL ORDER BY name""")
            rows = [r for r in cur.fetchall() if access.group_visible(r[1])]
        return {"success": True, "server_groups": [
            {"public_id": str(r[0]), "id": r[1], "name": r[2], "code": r[3],
             "data_center_id": r[4], "network_zone_id": r[5], "status": r[6]} for r in rows
        ]}

    @app.get("/api/v1/infrastructure/servers")
    def list_servers(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied: return denied

        query = """SELECT public_id, name, hostname, management_ip, management_port,
                     status, last_seen_at, server_group_id, network_zone_id, data_center_id,
                     operating_system, operating_system_version, management_url,
                     management_username FROM servers
                     WHERE deleted_at IS NULL"""
        params: tuple[Any, ...] = ()

        if not access.full:
            allowed_ids = sorted(access.acc_server)
            if not allowed_ids:
                return {"success": True, "servers": []}
            query += " AND id = ANY(%s)"
            params = (allowed_ids,)

        query += " ORDER BY name"

        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(query, params)
            rows = cur.fetchall()
        return {"success": True, "servers": [_json_server(r) for r in rows]}

    @app.get("/api/v1/infrastructure/servers/{server_public_id}/telemetry")
    def get_server_telemetry(server_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied: return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT s.id, t.collected_at, t.received_at, t.memory, t.storage,
                         t.operating_system, t.system_info FROM servers s
                         LEFT JOIN server_telemetry_latest t ON t.server_id=s.id
                         WHERE s.public_id=%s AND s.deleted_at IS NULL""", (server_public_id,))
            row = cur.fetchone()
        if not row: return _error(404, "Server was not found.")
        if not access.server_ok(row[0]): return _error(403, "You do not have access to this server.")
        return {"success": True, "server_id": row[0], "collected_at": row[1],
                "received_at": row[2], "memory": row[3] or {}, "storage": row[4] or {},
                "operating_system": row[5] or {}, "system_info": row[6] or {}}

    # ======================================================================
    # Creation (role: manage; the parent node must be inside the access scope)
    # ======================================================================

    @app.post("/api/v1/infrastructure/data-centers")
    def create_data_center(data: DataCenterCreateRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied: return denied
        # A new data center is not below any node: only full access may add one.
        if not access.full:
            return _error(403, "Only administrators with full access may create data centers.")
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id = resolve_org(cur, data.organization_id)
            if organization_id is None: return _error(400, "Active organization was not found.")
            cur.execute("""INSERT INTO data_centers
                (organization_id, name, code, description, location, country_code, timezone)
                VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING public_id, id""",
                (organization_id, data.name.strip(), data.code, data.description,
                 data.location, data.country_code.upper() if data.country_code else None, data.timezone))
            public_id, row_id = cur.fetchone()
        return {"success": True, "id": row_id, "public_id": str(public_id), "created_by": access.username}

    @app.post("/api/v1/infrastructure/networks")
    def create_network(data: NetworkCreateRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied: return denied
        if not access.dc_ok(data.data_center_id):
            return _error(403, "You do not have access to this data center.")
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id = resolve_org(cur, data.organization_id)
            if organization_id is None: return _error(400, "Active organization was not found.")
            cur.execute("SELECT 1 FROM data_centers WHERE id=%s AND organization_id=%s AND deleted_at IS NULL",
                        (data.data_center_id, organization_id))
            if cur.fetchone() is None: return _error(400, "Data center does not belong to the organization.")
            cur.execute("""INSERT INTO network_zones
                (organization_id, data_center_id, name, code, zone_type, network_scope,
                 security_level, description) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                 RETURNING public_id, id""",
                (organization_id, data.data_center_id, data.name.strip(), data.code,
                 data.zone_type.upper(), data.network_scope.upper(), data.security_level.lower(), data.description))
            public_id, row_id = cur.fetchone()
        return {"success": True, "id": row_id, "public_id": str(public_id)}

    @app.post("/api/v1/infrastructure/server-groups")
    def create_server_group(data: ServerGroupCreateRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied: return denied
        if not access.zone_ok(data.network_zone_id):
            return _error(403, "You do not have access to this network zone.")
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id = resolve_org(cur, data.organization_id)
            if organization_id is None: return _error(400, "Active organization was not found.")
            cur.execute("SELECT 1 FROM data_centers WHERE id=%s AND organization_id=%s AND deleted_at IS NULL",
                        (data.data_center_id, organization_id))
            if cur.fetchone() is None: return _error(400, "Data center does not belong to the organization.")
            cur.execute("""SELECT 1 FROM network_zones
                         WHERE id=%s AND organization_id=%s AND data_center_id=%s
                         AND deleted_at IS NULL""",
                        (data.network_zone_id, organization_id, data.data_center_id))
            if cur.fetchone() is None:
                return _error(400, "Network does not belong to the selected data center.")
            cur.execute("""INSERT INTO server_groups
                (organization_id, data_center_id, network_zone_id, name, code, description)
                VALUES (%s,%s,%s,%s,%s,%s) RETURNING public_id, id""",
                (organization_id, data.data_center_id, data.network_zone_id,
                 data.name.strip(), data.code, data.description))
            public_id, row_id = cur.fetchone()
        return {"success": True, "id": row_id, "public_id": str(public_id), "network_zone_id": data.network_zone_id}

    @app.post("/api/v1/infrastructure/servers")
    def create_server(data: ServerCreateRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied: return denied
        if not access.group_ok(data.server_group_id):
            return _error(403, "You do not have access to this server group.")
        try:
            management_ip = data.management_ip or data.public_ip
            if management_ip: ipaddress.ip_address(management_ip)
            if data.public_ip: ipaddress.ip_address(data.public_ip)
        except ValueError:
            return _error(422, "Invalid server IP address.")
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id = resolve_org(cur, data.organization_id)
            if organization_id is None: return _error(400, "Active organization was not found.")
            cur.execute("SELECT 1 FROM data_centers WHERE id=%s AND organization_id=%s AND deleted_at IS NULL",
                        (data.data_center_id, organization_id))
            if cur.fetchone() is None: return _error(400, "Data center does not belong to the organization.")
            cur.execute("""SELECT 1 FROM network_zones
                         WHERE id=%s AND organization_id=%s AND data_center_id=%s
                         AND deleted_at IS NULL""",
                        (data.network_zone_id, organization_id, data.data_center_id))
            if cur.fetchone() is None:
                return _error(400, "Network does not belong to the selected data center.")
            cur.execute("""SELECT 1 FROM server_groups WHERE id=%s AND organization_id=%s
                         AND data_center_id=%s AND network_zone_id=%s
                         AND deleted_at IS NULL""",
                        (data.server_group_id, organization_id, data.data_center_id,
                         data.network_zone_id))
            if cur.fetchone() is None:
                return _error(400, "Server group must belong to the selected data center and network.")
            management_ip = data.management_ip or data.public_ip
            cur.execute("""INSERT INTO servers
                (organization_id, data_center_id, network_zone_id, server_group_id, name,
                 hostname, description, server_type, management_url, management_username,
                 management_ip, public_ip, management_port, status, criticality)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s)
                 RETURNING public_id, id""",
                (organization_id, data.data_center_id, data.network_zone_id, data.server_group_id,
                 data.name.strip(), data.hostname or None, data.description, data.server_type,
                 data.management_url, data.management_username,
                 management_ip, data.public_ip,
                 data.management_port, data.criticality))
            public_id, server_id = cur.fetchone()
            raw_token = secrets.token_urlsafe(32)
            cur.execute("""INSERT INTO server_agents (server_id, agent_status)
                         VALUES (%s,'enrolling') RETURNING public_id, id""", (server_id,))
            agent_public_id, agent_id = cur.fetchone()
            cur.execute("""INSERT INTO server_agent_enrollment_tokens
                         (server_id, token_hash, created_by, expires_at)
                         VALUES (%s,%s,%s,NOW() + INTERVAL '30 minutes')""",
                        (server_id, _sha256(raw_token), access.user_id))
        return {"success": True, "server": {"id": server_id, "public_id": str(public_id), "name": data.name},
                "agent": {"id": agent_id, "public_id": str(agent_public_id),
                          "enrollment_token": raw_token, "expires_in_minutes": 30},
                "security_note": "The enrollment token is returned once. SSH passwords are not stored by Central."}

    # ======================================================================
    # Agent enrollment (role: operate; the server must be inside the scope)
    # ======================================================================

    @app.post("/api/v1/infrastructure/servers/{server_public_id}/enrollment")
    def renew_enrollment(server_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "operate")
        if denied: return denied
        raw_token = secrets.token_urlsafe(32)
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM servers WHERE public_id=%s AND deleted_at IS NULL", (server_public_id,))
            server = cur.fetchone()
            if not server: return _error(404, "Server was not found.")
            if not access.server_ok(server[0]):
                return _error(403, "You do not have access to this server.")
            cur.execute("UPDATE server_agent_enrollment_tokens SET revoked_at=NOW() WHERE server_id=%s AND used_at IS NULL AND revoked_at IS NULL", (server[0],))
            cur.execute("""INSERT INTO server_agent_enrollment_tokens
                         (server_id, token_hash, created_by, expires_at)
                         VALUES (%s,%s,%s,NOW() + INTERVAL '30 minutes')""",
                        (server[0], _sha256(raw_token), access.user_id))
        return {"success": True, "server_public_id": server_public_id,
                "enrollment_token": raw_token, "expires_in_minutes": 30}

    # ======================================================================
    # Agent-facing routes (authenticated by the agent token, not by admins)
    # ======================================================================

    def agent_from_token(cur, authorization: str | None):
        if not authorization: return None
        scheme, _, raw = authorization.partition(" ")
        if scheme.lower() != "bearer" or not raw: return None
        cur.execute("""SELECT a.id, a.server_id FROM server_agents a
                     WHERE a.agent_token_hash=%s AND a.agent_status NOT IN ('disabled','revoked')""",
                    (_sha256(raw),))
        return cur.fetchone()

    @app.post("/api/v1/agents/enroll")
    def enroll_agent(data: EnrollmentRequest, request: Request):
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT id, server_id FROM server_agent_enrollment_tokens
                         WHERE token_hash=%s AND used_at IS NULL AND revoked_at IS NULL
                         AND expires_at > NOW() FOR UPDATE""", (_sha256(data.token),))
            enrollment = cur.fetchone()
            if not enrollment: return _error(401, "Enrollment token is invalid or expired.")
            enrollment_id, server_id = enrollment
            agent_token = secrets.token_urlsafe(48)
            cur.execute("""SELECT id FROM server_agents WHERE server_id=%s FOR UPDATE""", (server_id,))
            agent = cur.fetchone()
            if not agent: return _error(409, "Agent record does not exist for this server.")
            cur.execute("""UPDATE server_agent_enrollment_tokens SET used_at=NOW() WHERE id=%s""", (enrollment_id,))
            cur.execute("""UPDATE server_agents SET agent_token_hash=%s, agent_status='active',
                         agent_version=%s, registered_at=NOW(), last_heartbeat_at=NOW(),
                         updated_at=NOW() WHERE id=%s""", (_sha256(agent_token), data.agent_version, agent[0]))
            cur.execute("""UPDATE servers SET status='online', hostname=COALESCE(%s, hostname),
                         last_seen_at=NOW(), updated_at=NOW() WHERE id=%s""", (data.hostname, server_id))
        return {"success": True, "agent_token": agent_token, "server_id": server_id,
                "api_base_path": "/api/v1/agents"}

    @app.post("/api/v1/agents/heartbeat")
    def agent_heartbeat(data: EnrollmentRequest, request: Request, authorization: str | None = Header(default=None)):
        with get_database_connection() as conn, conn.cursor() as cur:
            agent = agent_from_token(cur, authorization)
            if not agent: return _error(401, "Agent token is invalid or revoked.")
            agent_id, server_id = agent
            cur.execute("""UPDATE server_agents SET agent_status='active', agent_version=%s,
                         last_heartbeat_at=NOW(), updated_at=NOW() WHERE id=%s""", (data.agent_version, agent_id))
            cur.execute("UPDATE servers SET status='online', last_seen_at=NOW(), updated_at=NOW() WHERE id=%s", (server_id,))
            cur.execute("""INSERT INTO server_agent_heartbeats
                         (agent_id, agent_version, status, source_ip) VALUES (%s,%s,'online',%s)""",
                        (agent_id, data.agent_version, request.client.host if request.client else None))
        return {"success": True, "received_at": time.time()}

    @app.post("/api/v1/agents/telemetry")
    def agent_telemetry(data: AgentPayload, request: Request, authorization: str | None = Header(default=None)):
        with get_database_connection() as conn, conn.cursor() as cur:
            agent = agent_from_token(cur, authorization)
            if not agent: return _error(401, "Agent token is invalid or revoked.")
            agent_id, server_id = agent
            collected_at = data.collected_at or time.time()
            telemetry = data.model_dump() if hasattr(data, "model_dump") else data.dict()
            cur.execute("""INSERT INTO server_telemetry_latest
                (server_id, agent_id, collected_at, received_at, memory, storage,
                 operating_system, system_info, raw_payload)
                VALUES (%s,%s,to_timestamp(%s),NOW(),%s,%s,%s,%s,%s)
                ON CONFLICT (server_id) DO UPDATE SET agent_id=EXCLUDED.agent_id,
                collected_at=EXCLUDED.collected_at, received_at=NOW(), memory=EXCLUDED.memory,
                storage=EXCLUDED.storage, operating_system=EXCLUDED.operating_system,
                system_info=EXCLUDED.system_info, raw_payload=EXCLUDED.raw_payload""",
                (server_id, agent_id, collected_at, Jsonb(data.memory), Jsonb(data.storage),
                 Jsonb(data.operating_system), Jsonb(data.system_info), Jsonb(telemetry)))
            cur.execute("""INSERT INTO server_telemetry_history
                (server_id, agent_id, collected_at, telemetry)
                VALUES (%s,%s,to_timestamp(%s),%s)""", (server_id, agent_id, collected_at, Jsonb(telemetry)))
            cur.execute("""UPDATE server_agents SET last_telemetry_at=NOW(), last_heartbeat_at=NOW(),
                         agent_status='active', updated_at=NOW() WHERE id=%s""", (agent_id,))
            cur.execute("UPDATE servers SET status='online', hostname=%s, last_seen_at=NOW(), updated_at=NOW() WHERE id=%s", (data.hostname, server_id))
        return {"success": True, "received_at": time.time(), "server_id": server_id}

    # ======================================================================
    # Helper endpoints for cascade delete (role: view; filtered by access)
    # ======================================================================

    @app.get("/api/v1/infrastructure/server-groups/{group_public_id}/servers")
    def get_group_servers(group_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied: return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM server_groups WHERE public_id=%s AND deleted_at IS NULL", (group_public_id,))
            group = cur.fetchone()
            if not group: return _error(404, "Server group was not found.")
            if not access.group_visible(group[0]):
                return _error(403, "You do not have access to this server group.")
            cur.execute("""SELECT public_id, name, hostname, management_ip, management_port,
                             status, last_seen_at, public_ip, management_username, id
                          FROM servers WHERE server_group_id=%s AND deleted_at IS NULL""", (group[0],))
            rows = [r for r in cur.fetchall() if access.server_ok(r[9])]
        return {"success": True, "servers": [
            {"public_id": str(r[0]), "name": r[1], "hostname": r[2],
             "management_ip": str(r[3]) if r[3] else None, "management_port": r[4],
             "status": r[5], "last_seen_at": r[6], "public_ip": str(r[7]) if r[7] else None,
             "management_username": r[8]} for r in rows
        ]}

    @app.get("/api/v1/infrastructure/networks/{network_public_id}/server-groups")
    def get_network_groups(network_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied: return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM network_zones WHERE public_id=%s AND deleted_at IS NULL", (network_public_id,))
            network = cur.fetchone()
            if not network: return _error(404, "Network was not found.")
            if not access.zone_visible(network[0]):
                return _error(403, "You do not have access to this network zone.")
            cur.execute("""SELECT public_id, name, code, data_center_id, network_zone_id, status, id
                          FROM server_groups WHERE network_zone_id=%s AND deleted_at IS NULL""", (network[0],))
            rows = [r for r in cur.fetchall() if access.group_visible(r[6])]
        return {"success": True, "server_groups": [
            {"public_id": str(r[0]), "name": r[1], "code": r[2],
             "data_center_id": r[3], "network_zone_id": r[4], "status": r[5]} for r in rows
        ]}

    @app.get("/api/v1/infrastructure/data-centers/{dc_public_id}/networks")
    def get_dc_networks(dc_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied: return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM data_centers WHERE public_id=%s AND deleted_at IS NULL", (dc_public_id,))
            dc = cur.fetchone()
            if not dc: return _error(404, "Data center was not found.")
            if not access.dc_visible(dc[0]):
                return _error(403, "You do not have access to this data center.")
            cur.execute("""SELECT public_id, name, code, zone_type, network_scope,
                             security_level, data_center_id, status, id
                          FROM network_zones WHERE data_center_id=%s AND deleted_at IS NULL""", (dc[0],))
            rows = [r for r in cur.fetchall() if access.zone_visible(r[8])]
        return {"success": True, "networks": [
            {"public_id": str(r[0]), "name": r[1], "code": r[2],
             "zone_type": r[3], "network_scope": r[4], "security_level": r[5],
             "data_center_id": r[6], "status": r[7]} for r in rows
        ]}

    # ======================================================================
    # Deletion (role: manage; the node itself must be inside the access scope)
    # ======================================================================

    @app.delete("/api/v1/infrastructure/servers/{server_public_id}")
    def delete_server(server_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied: return denied
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT id FROM servers WHERE public_id=%s AND deleted_at IS NULL", (server_public_id,))
                server = cur.fetchone()
                if not server: return _error(404, "Server was not found.")
                server_id = server[0]
                if not access.server_ok(server_id):
                    return _error(403, "You do not have access to this server.")
                # Delete telemetry history
                cur.execute("DELETE FROM server_telemetry_history WHERE server_id=%s", (server_id,))
                # Delete latest telemetry
                cur.execute("DELETE FROM server_telemetry_latest WHERE server_id=%s", (server_id,))
                # Delete agent heartbeats
                cur.execute("DELETE FROM server_agent_heartbeats WHERE agent_id IN (SELECT id FROM server_agents WHERE server_id=%s)", (server_id,))
                # Disable agent
                cur.execute("UPDATE server_agents SET agent_status='disabled', updated_at=NOW() WHERE server_id=%s", (server_id,))
                # Revoke enrollment tokens
                cur.execute("UPDATE server_agent_enrollment_tokens SET revoked_at=NOW() WHERE server_id=%s AND used_at IS NULL AND revoked_at IS NULL", (server_id,))
                # Soft delete server
                cur.execute("UPDATE servers SET deleted_at=NOW(), status='offline', updated_at=NOW() WHERE id=%s", (server_id,))
                drop_grants(cur, "server", server_id)
            return {"success": True, "message": "Server deleted."}
        except Exception as e:
            traceback.print_exc()
            return _error(500, f"Internal error: {e}")

    @app.delete("/api/v1/infrastructure/server-groups/{group_public_id}")
    def delete_server_group(group_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied: return denied
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT id FROM server_groups WHERE public_id=%s AND deleted_at IS NULL", (group_public_id,))
                group = cur.fetchone()
                if not group: return _error(404, "Server group was not found.")
                group_id = group[0]
                if not access.group_ok(group_id):
                    return _error(403, "You do not have access to this server group.")
                # Check for dependent servers
                cur.execute("SELECT 1 FROM servers WHERE server_group_id=%s AND deleted_at IS NULL", (group_id,))
                if cur.fetchone():
                    return _error(400, "Cannot delete group with active servers. Delete or move servers first.")
                cur.execute("UPDATE server_groups SET deleted_at=NOW(), updated_at=NOW() WHERE id=%s", (group_id,))
                drop_grants(cur, "server_group", group_id)
            return {"success": True, "message": "Server group deleted."}
        except Exception as e:
            traceback.print_exc()
            return _error(500, f"Internal error: {e}")

    @app.delete("/api/v1/infrastructure/networks/{network_public_id}")
    def delete_network(network_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied: return denied
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT id FROM network_zones WHERE public_id=%s AND deleted_at IS NULL", (network_public_id,))
                network = cur.fetchone()
                if not network: return _error(404, "Network was not found.")
                network_id = network[0]
                if not access.zone_ok(network_id):
                    return _error(403, "You do not have access to this network zone.")
                # Check for dependent server groups
                cur.execute("SELECT 1 FROM server_groups WHERE network_zone_id=%s AND deleted_at IS NULL", (network_id,))
                if cur.fetchone():
                    return _error(400, "Cannot delete network with active server groups. Delete groups first.")
                cur.execute("UPDATE network_zones SET deleted_at=NOW(), updated_at=NOW() WHERE id=%s", (network_id,))
                drop_grants(cur, "network_zone", network_id)
            return {"success": True, "message": "Network deleted."}
        except Exception as e:
            traceback.print_exc()
            return _error(500, f"Internal error: {e}")

    @app.delete("/api/v1/infrastructure/data-centers/{dc_public_id}")
    def delete_data_center(dc_public_id: str, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied: return denied
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT id FROM data_centers WHERE public_id=%s AND deleted_at IS NULL", (dc_public_id,))
                dc = cur.fetchone()
                if not dc: return _error(404, "Data center was not found.")
                dc_id = dc[0]
                if not access.dc_ok(dc_id):
                    return _error(403, "You do not have access to this data center.")
                # Check for dependent networks
                cur.execute("SELECT 1 FROM network_zones WHERE data_center_id=%s AND deleted_at IS NULL", (dc_id,))
                if cur.fetchone():
                    return _error(400, "Cannot delete data center with active networks. Delete networks first.")
                cur.execute("UPDATE data_centers SET deleted_at=NOW(), updated_at=NOW() WHERE id=%s", (dc_id,))
                drop_grants(cur, "data_center", dc_id)
            return {"success": True, "message": "Data center deleted."}
        except Exception as e:
            traceback.print_exc()
            return _error(500, f"Internal error: {e}")