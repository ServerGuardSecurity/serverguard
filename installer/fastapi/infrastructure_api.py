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
import logging
from pathlib import Path
import math
import secrets
import time
from datetime import datetime, UTC
from typing import Any
from collections.abc import Callable
from uuid import UUID

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StrictBool
import psycopg
from psycopg.types.json import Jsonb

from connection_map import register_connection_map_routes
from ports_api import register_port_routes
from relay_api import agent_configuration, register_relay_routes, write_outage_log


# --------------------------------------------------------------------------
# Role -> permitted actions. Edit this table to change what roles may do.
#   view    - see infrastructure and telemetry inside the granted scope
#   operate - renew enrollment tokens (agent installation)
#   manage  - create infrastructure inside the granted scope, switch agent
#             modules on and off
#   security - see the open ports of servers: a map of what can be attacked
# Deleting and revoking agents belong to Super Administrators alone
# (protected_operations.py), whatever this table says.
# --------------------------------------------------------------------------
ALL_PERMISSIONS = {"view", "operate", "manage", "security"}
# How to sign in to a server: of no use to whoever may only look.
MANAGEMENT_FIELDS = ("management_url", "management_username", "management_port")

logger = logging.getLogger("serverguard.infrastructure")


def _installed_build() -> str:
    """The fingerprint of these files, stored by the update from the Desktop."""
    try:
        return Path(__file__).with_name("build.txt").read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return ""


CENTRAL_BUILD = _installed_build()

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "super_admin": {"view", "operate", "manage", "security"},
    "infrastructure_admin": {"view", "operate", "manage", "security"},
    "ot_admin": {"view", "operate", "manage", "security"},
    "security_admin": {"view", "security"},
    "operator": {"view", "operate", "security"},
    "maintenance_support": {"view", "operate", "security"},
    "viewer": {"view"},
    "auditor": {"view", "security"},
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


MODULE_NAME_PATTERN = r"^[a-z0-9_]+(\.[a-z0-9_]+)*$"
AGENT_SETTINGS = ("interval_seconds", "security_scan_interval")
# The agent reports at least every 30 seconds.
AGENT_ONLINE_SECONDS = 90


class AgentModuleState(BaseModel):
    name: str = Field(max_length=128, pattern=MODULE_NAME_PATTERN)
    title: str = Field(default="", max_length=255)
    enabled: bool
    error: str | None = Field(default=None, max_length=500)


class AgentState(BaseModel):
    configuration_version: int = Field(ge=0)
    modules: list[AgentModuleState] = Field(max_length=200)
    interval_seconds: int
    security_scan_interval: int


class AgentHeartbeat(BaseModel):
    agent_version: str = Field(default="1.0.0", max_length=64)
    hostname: str | None = Field(default=None, max_length=255)
    state: AgentState | None = None  # absent in agents older than 1.2.0


class AgentControlRequest(BaseModel):
    modules: dict[str, StrictBool] = Field(default_factory=dict, max_length=200)
    interval_seconds: int | None = Field(default=None, ge=2, le=3600)
    security_scan_interval: int | None = Field(default=None, ge=5, le=3600)
    restart: bool = False


class AgentPayload(BaseModel):
    agent_version: str = Field(default="1.0.0", max_length=64)
    collected_at: float | None = None
    hostname: str = Field(min_length=1, max_length=255)
    operating_system: dict[str, Any] = Field(default_factory=dict)
    memory: dict[str, Any] = Field(default_factory=dict)
    storage: dict[str, Any] = Field(default_factory=dict)
    system_info: dict[str, Any] = Field(default_factory=dict)


class AgentSecurityEvent(BaseModel):
    event_id: UUID
    event_type: str = Field(min_length=1, max_length=128)
    # Upper bound: 9999-12-31, the last date Python and the client can show.
    detected_at: float = Field(ge=0, le=253402300799)
    details: dict[str, Any] = Field(default_factory=dict)


class AgentSecurityEvents(BaseModel):
    events: list[AgentSecurityEvent] = Field(min_length=1, max_length=100)


# Severity and title by event type. Other types are accepted as "info", so a
# new agent module does not need a Central update.
SECURITY_EVENT_TYPES: dict[str, tuple[str, str]] = {
    "user_created": ("medium", "Создан пользователь Linux"),
    "user_deleted": ("medium", "Удалён пользователь Linux"),
    "user_modified": ("medium", "Изменён пользователь Linux"),
    "ssh_key_added": ("high", "Добавлен SSH-ключ"),
    "ssh_key_removed": ("medium", "Удалён SSH-ключ"),
    "ssh_login_success": ("info", "Вход по SSH"),
    "ssh_login_failed": ("low", "Неудачный вход по SSH"),
    "port_opened": ("medium", "Открыт новый порт"),
    "port_closed": ("info", "Порт закрыт"),
    "port_owner_changed": ("high", "Порт занят другой программой"),
    "port_exposed": ("medium", "Опасный порт доступен из сети"),
    "port_suspicious": ("high", "Подозрительная программа на порту"),
    "reverse_shell": ("critical", "Командная оболочка управляется по сети"),
    "connection_flood": ("high", "Слишком много подключений"),
    "agent_settings_changed": ("info", "Изменены настройки агента"),
    "agent_revoked": ("high", "Доступ агента отозван"),
    "central_outage_log": ("medium", "Журнал потери связи с Central"),
}
# From this many failures in one report the event looks like a brute force.
FAILED_LOGIN_WARNING_ATTEMPTS = 10
# Written by Central only: an agent must not be able to imitate them.
CENTRAL_EVENT_PREFIXES = (
    "operation_",
    "protected_operation_",
    "security_key_",
    "server_lost",
    "server_back",
    "controller_",
    "connection_restored",
    "connection_warning",
    "central_unreachable",
)
# What a controller says about another server: it reaches Central through an intermediary.
RELAYED_EVENT_TYPES = ("connection_restored", "connection_warning", "central_unreachable")
SEVERITY_LEVELS = {"info": "INFO", "low": "INFO", "medium": "WARNING", "high": "WARNING", "critical": "CRITICAL"}
EVENT_TIME_KEYS = ("occurred_at", "first_at", "last_at", "no_answer_since", "since")


def _storable(value: Any) -> Any:
    """Replace characters PostgreSQL rejects (NUL and lone surrogates).

    Names on a managed server can contain anything. Rejecting them would make
    the agent resend the same batch forever.
    """
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {_storable(str(key)): _storable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_storable(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _event_row(event: AgentSecurityEvent) -> dict[str, Any]:
    details = _storable(event.details)
    event_type = _storable(event.event_type)
    if event_type.startswith(CENTRAL_EVENT_PREFIXES):
        event_type = ("agent." + event_type)[:128]
    severity, title = SECURITY_EVENT_TYPES.get(event.event_type, ("info", event.event_type))
    attempts = details.get("attempts")
    if (
        event.event_type == "ssh_login_failed"
        and isinstance(attempts, int)
        and attempts >= FAILED_LOGIN_WARNING_ATTEMPTS
    ):
        severity = "medium"
    if event.event_type == "port_opened" and details.get("exposure") == "local":
        severity = "low"  # only programs of the same server can reach it
    try:
        source_ip = str(ipaddress.ip_address(str(details.get("source_ip")))).partition("%")[0]
    except ValueError:
        source_ip = None
    # The time of the login itself is more exact than the time it was noticed.
    occurred_at = details.get("occurred_at", details.get("last_at"))
    if not isinstance(occurred_at, (int, float)) or not 0 <= occurred_at <= event.detected_at:
        occurred_at = event.detected_at
    return {
        "public_id": event.event_id,
        "event_type": event_type,
        "severity": severity,
        "source_ip": source_ip,
        "title": _storable(title),
        "details": Jsonb(details),
        "occurred_at": occurred_at,
    }


def _json_event(row: tuple[Any, ...]) -> dict[str, Any]:
    """One event in the format of the client's event journal (EventsView)."""
    public_id, event_type, severity, source_ip, title, details, occurred_at, server, source = row
    details = dict(details or {})
    for internal in ("affected_server_ids", "initiator_id"):  # numbers for notifications
        details.pop(internal, None)
    for key in EVENT_TIME_KEYS:
        if isinstance(details.get(key), (int, float)) and 0 <= details[key] <= 253402300799:
            details[key] = datetime.fromtimestamp(details[key], UTC).isoformat(timespec="seconds")
    username = details.get("username")
    if not username and isinstance(details.get("usernames"), list):
        username = ", ".join(str(name) for name in details["usernames"])
    if server:
        details["server"] = server
    # "direct": the server's own agent said it; "relayed": another server said it about
    # this one; "central": Central noticed it itself.
    seen_by_central = "relayed" if event_type in RELAYED_EVENT_TYPES else "central"
    delivery = "direct" if source == "agent" else seen_by_central
    return {
        "public_id": str(public_id),
        "delivery": delivery,
        "category": "security",
        "action": event_type,
        "severity": severity,
        "level": SEVERITY_LEVELS.get(severity, "INFO"),
        "username": username or None,
        "ip": str(source_ip) if source_ip else None,
        "timestamp": occurred_at.timestamp(),
        "created_at": occurred_at.isoformat(),
        "description": f"{title} ({server})" if server else title,
        "details": details,
    }


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _error(status: int, message: str):
    return JSONResponse(status_code=status, content={"success": False, "message": message})


def _json_server(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "public_id": str(row[0]),
        "name": row[1],
        "hostname": row[2],
        "management_ip": str(row[3]) if row[3] else None,
        "management_port": row[4],
        "status": row[5],
        "last_seen_at": row[6],
        "server_group_id": row[7],
        "network_zone_id": row[8],
        "data_center_id": row[9],
        "operating_system": row[10],
        "operating_system_version": row[11],
        "management_url": row[12],
        "management_username": row[13],
        "data_center_name": row[14],
        "network_name": row[15],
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
        is_super: bool = False,
    ):
        self.user_id = user_id
        self.username = username
        self.permissions = permissions
        self.full = full
        self.is_super = is_super
        self.acc_dc = acc_dc or set()
        self.acc_zone = acc_zone or set()
        self.acc_group = acc_group or set()
        self.acc_server = acc_server or set()
        self.vis_dc = vis_dc or set()
        self.vis_zone = vis_zone or set()
        self.vis_group = vis_group or set()

    def can(self, action: str) -> bool:
        return action in self.permissions

    def shown(self, server: dict[str, Any]) -> dict[str, Any]:
        """A server as this administrator may see it."""
        if self.permissions == {"view"}:
            return server | {field: None for field in MANAGEMENT_FIELDS if field in server}
        return server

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
        return Access(user_id, username, permissions, full=True, is_super=is_super_admin)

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
        if sid in g_server or gid in acc_group or zid in acc_zone or dcid in g_dc or zones.get(zid) in g_dc:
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
        user_id,
        username,
        permissions,
        full=False,
        acc_dc=acc_dc,
        acc_zone=acc_zone,
        acc_group=acc_group,
        acc_server=acc_server,
        vis_dc=vis_dc,
        vis_zone=vis_zone,
        vis_group=vis_group,
    )


def register_infrastructure_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable[[], Any],
    verify_token: Callable[[str | None], Any],
    require_super_admin: Callable[[str | None], tuple[Any, Any]] | None = None,
    certificate_pins: Callable[[], dict[str, Any]] | None = None,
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
        except (psycopg.Error, RuntimeError, OSError):
            logger.exception("Authorization failed")
            return None, _error(503, "Authorization service unavailable.")

        if not access.can(action):
            return None, _error(403, "Your role does not permit this action.")

        return access, None

    def resolve_org(cur, requested: int | None, access: Access) -> int | None:
        """Organization of a new object; None if the caller may not use it.

        The number comes from the client, so it proves nothing: without
        membership only the main organization can be used.
        """
        cur.execute("SELECT id FROM organizations WHERE deleted_at IS NULL AND status='active' ORDER BY id LIMIT 1")
        row = cur.fetchone()
        main = row[0] if row else None
        if requested is None or requested == main:
            return main
        cur.execute(
            """SELECT o.id FROM organizations o WHERE o.id=%s AND o.deleted_at IS NULL AND o.status='active'
               AND (%s OR EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id=o.id
                                  AND m.user_id=%s AND m.membership_status='active'))""",
            (requested, access.is_super, access.user_id),
        )
        row = cur.fetchone()
        return row[0] if row else None

    def write_audit(cur, access: Access, action: str, server_public_id: UUID, details: dict[str, Any]) -> None:
        cur.execute(
            "SELECT sg_audit(%s::bigint,%s,'server',%s,'success',%s)",
            (access.user_id, action, str(server_public_id), Jsonb(details)),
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
                {
                    "public_id": str(row[0]),
                    "id": row[1],
                    "name": row[2],
                    "code": row[3],
                    "location": row[4],
                    "status": row[5],
                }
                for row in cur.fetchall()
                if access.dc_visible(row[1])
            ]
            cur.execute("""SELECT public_id, id, data_center_id, name, code,
                             network_scope, status FROM network_zones
                         WHERE deleted_at IS NULL ORDER BY name""")
            networks = [
                {
                    "public_id": str(row[0]),
                    "id": row[1],
                    "data_center_id": row[2],
                    "name": row[3],
                    "code": row[4],
                    "network_scope": row[5],
                    "status": row[6],
                }
                for row in cur.fetchall()
                if access.zone_visible(row[1])
            ]
            cur.execute("""SELECT public_id, id, data_center_id, network_zone_id, name, code, status
                         FROM server_groups WHERE deleted_at IS NULL ORDER BY name""")
            groups = [
                {
                    "public_id": str(row[0]),
                    "id": row[1],
                    "data_center_id": row[2],
                    "network_zone_id": row[3],
                    "name": row[4],
                    "code": row[5],
                    "status": row[6],
                }
                for row in cur.fetchall()
                if access.group_visible(row[1])
            ]
        return {"success": True, "data_centers": data_centers, "networks": networks, "server_groups": groups}

    @app.get("/api/v1/infrastructure/data-centers")
    def list_data_centers(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT public_id, id, name, code, location, timezone, status
                         FROM data_centers WHERE deleted_at IS NULL ORDER BY name""")
            rows = [r for r in cur.fetchall() if access.dc_visible(r[1])]
        return {
            "success": True,
            "data_centers": [
                {
                    "public_id": str(r[0]),
                    "id": r[1],
                    "name": r[2],
                    "code": r[3],
                    "location": r[4],
                    "timezone": r[5],
                    "status": r[6],
                }
                for r in rows
            ],
        }

    @app.get("/api/v1/infrastructure/networks")
    def list_networks(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT public_id, id, name, code, zone_type, network_scope,
                         security_level, data_center_id, status FROM network_zones
                         WHERE deleted_at IS NULL ORDER BY name""")
            rows = [r for r in cur.fetchall() if access.zone_visible(r[1])]
        return {
            "success": True,
            "networks": [
                {
                    "public_id": str(r[0]),
                    "id": r[1],
                    "name": r[2],
                    "code": r[3],
                    "zone_type": r[4],
                    "network_scope": r[5],
                    "security_level": r[6],
                    "data_center_id": r[7],
                    "status": r[8],
                }
                for r in rows
            ],
        }

    @app.get("/api/v1/infrastructure/server-groups")
    def list_server_groups(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("""SELECT public_id, id, name, code, data_center_id,
                         network_zone_id, status FROM server_groups
                         WHERE deleted_at IS NULL ORDER BY name""")
            rows = [r for r in cur.fetchall() if access.group_visible(r[1])]
        return {
            "success": True,
            "server_groups": [
                {
                    "public_id": str(r[0]),
                    "id": r[1],
                    "name": r[2],
                    "code": r[3],
                    "data_center_id": r[4],
                    "network_zone_id": r[5],
                    "status": r[6],
                }
                for r in rows
            ],
        }

    @app.get("/api/v1/infrastructure/servers")
    def list_servers(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied

        query = """SELECT public_id, name, hostname, management_ip, management_port,
                     status, last_seen_at, server_group_id, network_zone_id, data_center_id,
                     operating_system, operating_system_version, management_url,
                     management_username,
                     (SELECT d.name FROM data_centers d WHERE d.id=data_center_id) AS data_center_name,
                     (SELECT z.name FROM network_zones z WHERE z.id=network_zone_id) AS network_name,
                     (SELECT a.agent_version FROM server_agents a WHERE a.server_id=servers.id
                        AND a.agent_status='active' LIMIT 1) AS agent_version
                     FROM servers WHERE deleted_at IS NULL"""
        params: tuple[Any, ...] = ()

        if not access.full:
            allowed_ids = sorted(access.acc_server)
            if not allowed_ids:
                return {"success": True, "central_version": app.version, "central_build": CENTRAL_BUILD, "servers": []}
            query += " AND id = ANY(%s)"
            params = (allowed_ids,)

        query += " ORDER BY name"

        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(query, params)
            rows = cur.fetchall()
        return {
            "success": True,
            "central_version": app.version,
            "central_build": CENTRAL_BUILD,
            "servers": [access.shown(_json_server(r[:-1]) | {"agent_version": r[-1]}) for r in rows],
        }

    @app.get("/api/v1/infrastructure/servers/{server_public_id}/telemetry")
    def get_server_telemetry(server_public_id: UUID, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT s.id, t.collected_at, t.received_at, t.memory, t.storage,
                         t.operating_system, t.system_info FROM servers s
                         LEFT JOIN server_telemetry_latest t ON t.server_id=s.id
                         WHERE s.public_id=%s AND s.deleted_at IS NULL""",
                (server_public_id,),
            )
            row = cur.fetchone()
        if not row:
            return _error(404, "Server was not found.")
        if not access.server_ok(row[0]):
            return _error(403, "You do not have access to this server.")
        return {
            "success": True,
            "server_id": row[0],
            "collected_at": row[1],
            "received_at": row[2],
            "memory": row[3] or {},
            "storage": row[4] or {},
            "operating_system": row[5] or {},
            "system_info": row[6] or {},
        }

    # ======================================================================
    # Creation (role: manage; the parent node must be inside the access scope)
    # ======================================================================

    @app.post("/api/v1/infrastructure/data-centers")
    def create_data_center(data: DataCenterCreateRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied:
            return denied
        # A new data center is not below any node: only full access may add one.
        if not access.full:
            return _error(403, "Only administrators with full access may create data centers.")
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id = resolve_org(cur, data.organization_id, access)
            if organization_id is None:
                return _error(403, "You do not have access to this organization.")
            cur.execute(
                """INSERT INTO data_centers
                (organization_id, name, code, description, location, country_code, timezone)
                VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING public_id, id""",
                (
                    organization_id,
                    data.name.strip(),
                    data.code,
                    data.description,
                    data.location,
                    data.country_code.upper() if data.country_code else None,
                    data.timezone,
                ),
            )
            public_id, row_id = cur.fetchone()
        return {"success": True, "id": row_id, "public_id": str(public_id), "created_by": access.username}

    @app.post("/api/v1/infrastructure/networks")
    def create_network(data: NetworkCreateRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied:
            return denied
        if not access.dc_ok(data.data_center_id):
            return _error(403, "You do not have access to this data center.")
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id = resolve_org(cur, data.organization_id, access)
            if organization_id is None:
                return _error(403, "You do not have access to this organization.")
            cur.execute(
                "SELECT 1 FROM data_centers WHERE id=%s AND organization_id=%s AND deleted_at IS NULL",
                (data.data_center_id, organization_id),
            )
            if cur.fetchone() is None:
                return _error(400, "Data center does not belong to the organization.")
            cur.execute(
                """INSERT INTO network_zones
                (organization_id, data_center_id, name, code, zone_type, network_scope,
                 security_level, description) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                 RETURNING public_id, id""",
                (
                    organization_id,
                    data.data_center_id,
                    data.name.strip(),
                    data.code,
                    data.zone_type.upper(),
                    data.network_scope.upper(),
                    data.security_level.lower(),
                    data.description,
                ),
            )
            public_id, row_id = cur.fetchone()
        return {"success": True, "id": row_id, "public_id": str(public_id)}

    @app.post("/api/v1/infrastructure/server-groups")
    def create_server_group(data: ServerGroupCreateRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied:
            return denied
        if not access.zone_ok(data.network_zone_id):
            return _error(403, "You do not have access to this network zone.")
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id = resolve_org(cur, data.organization_id, access)
            if organization_id is None:
                return _error(403, "You do not have access to this organization.")
            cur.execute(
                "SELECT 1 FROM data_centers WHERE id=%s AND organization_id=%s AND deleted_at IS NULL",
                (data.data_center_id, organization_id),
            )
            if cur.fetchone() is None:
                return _error(400, "Data center does not belong to the organization.")
            cur.execute(
                """SELECT 1 FROM network_zones
                         WHERE id=%s AND organization_id=%s AND data_center_id=%s
                         AND deleted_at IS NULL""",
                (data.network_zone_id, organization_id, data.data_center_id),
            )
            if cur.fetchone() is None:
                return _error(400, "Network does not belong to the selected data center.")
            cur.execute(
                """INSERT INTO server_groups
                (organization_id, data_center_id, network_zone_id, name, code, description)
                VALUES (%s,%s,%s,%s,%s,%s) RETURNING public_id, id""",
                (
                    organization_id,
                    data.data_center_id,
                    data.network_zone_id,
                    data.name.strip(),
                    data.code,
                    data.description,
                ),
            )
            public_id, row_id = cur.fetchone()
        return {"success": True, "id": row_id, "public_id": str(public_id), "network_zone_id": data.network_zone_id}

    @app.post("/api/v1/infrastructure/servers")
    def create_server(data: ServerCreateRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "manage")
        if denied:
            return denied
        if not access.group_ok(data.server_group_id):
            return _error(403, "You do not have access to this server group.")
        try:
            management_ip = data.management_ip or data.public_ip
            if management_ip:
                ipaddress.ip_address(management_ip)
            if data.public_ip:
                ipaddress.ip_address(data.public_ip)
        except ValueError:
            return _error(422, "Invalid server IP address.")
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id = resolve_org(cur, data.organization_id, access)
            if organization_id is None:
                return _error(403, "You do not have access to this organization.")
            cur.execute(
                "SELECT 1 FROM data_centers WHERE id=%s AND organization_id=%s AND deleted_at IS NULL",
                (data.data_center_id, organization_id),
            )
            if cur.fetchone() is None:
                return _error(400, "Data center does not belong to the organization.")
            cur.execute(
                """SELECT 1 FROM network_zones
                         WHERE id=%s AND organization_id=%s AND data_center_id=%s
                         AND deleted_at IS NULL""",
                (data.network_zone_id, organization_id, data.data_center_id),
            )
            if cur.fetchone() is None:
                return _error(400, "Network does not belong to the selected data center.")
            cur.execute(
                """SELECT 1 FROM server_groups WHERE id=%s AND organization_id=%s
                         AND data_center_id=%s AND network_zone_id=%s
                         AND deleted_at IS NULL""",
                (data.server_group_id, organization_id, data.data_center_id, data.network_zone_id),
            )
            if cur.fetchone() is None:
                return _error(400, "Server group must belong to the selected data center and network.")
            management_ip = data.management_ip or data.public_ip
            # A server in a private network is reached only by its management IP.
            public_ip = data.public_ip if data.public_ip and ipaddress.ip_address(data.public_ip).is_global else None
            cur.execute(
                """INSERT INTO servers
                (organization_id, data_center_id, network_zone_id, server_group_id, name,
                 hostname, description, server_type, management_url, management_username,
                 management_ip, public_ip, management_port, status, criticality)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s)
                 RETURNING public_id, id""",
                (
                    organization_id,
                    data.data_center_id,
                    data.network_zone_id,
                    data.server_group_id,
                    data.name.strip(),
                    data.hostname or None,
                    data.description,
                    data.server_type,
                    data.management_url,
                    data.management_username,
                    management_ip,
                    public_ip,
                    data.management_port,
                    data.criticality,
                ),
            )
            public_id, server_id = cur.fetchone()
            raw_token = secrets.token_urlsafe(32)
            cur.execute(
                """INSERT INTO server_agents (server_id, agent_status)
                         VALUES (%s,'enrolling') RETURNING public_id, id""",
                (server_id,),
            )
            agent_public_id, agent_id = cur.fetchone()
            cur.execute(
                """INSERT INTO server_agent_enrollment_tokens
                         (server_id, token_hash, created_by, expires_at)
                         VALUES (%s,%s,%s,NOW() + INTERVAL '30 minutes')""",
                (server_id, _sha256(raw_token), access.user_id),
            )
        return {
            "success": True,
            "server": {"id": server_id, "public_id": str(public_id), "name": data.name},
            "agent": {
                "id": agent_id,
                "public_id": str(agent_public_id),
                "enrollment_token": raw_token,
                "expires_in_minutes": 30,
            },
            "security_note": "The enrollment token is returned once. SSH passwords are not stored by Central.",
        }

    # ======================================================================
    # Agent enrollment (role: operate; the server must be inside the scope)
    # ======================================================================

    @app.post("/api/v1/infrastructure/servers/{server_public_id}/enrollment")
    def renew_enrollment(server_public_id: UUID, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "operate")
        if denied:
            return denied
        raw_token = secrets.token_urlsafe(32)
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM servers WHERE public_id=%s AND deleted_at IS NULL", (server_public_id,))
            server = cur.fetchone()
            if not server:
                return _error(404, "Server was not found.")
            if not access.server_ok(server[0]):
                return _error(403, "You do not have access to this server.")
            cur.execute(
                "UPDATE server_agent_enrollment_tokens SET revoked_at=NOW() WHERE server_id=%s AND used_at IS NULL AND revoked_at IS NULL",
                (server[0],),
            )
            cur.execute(
                """INSERT INTO server_agent_enrollment_tokens
                         (server_id, token_hash, created_by, expires_at)
                         VALUES (%s,%s,%s,NOW() + INTERVAL '30 minutes')""",
                (server[0], _sha256(raw_token), access.user_id),
            )
            write_audit(cur, access, "agent.enroll", server_public_id, {"username": access.username})
        return {
            "success": True,
            "server_public_id": server_public_id,
            "enrollment_token": raw_token,
            "expires_in_minutes": 30,
        }

    # ======================================================================
    # Agent control (role: view to look, manage to change)
    # ======================================================================

    def load_agent(cur, access: Access, server_public_id: UUID, lock: bool = False):
        """Return (agent row, None) or (None, error response)."""
        cur.execute(
            "SELECT id, organization_id FROM servers WHERE public_id=%s AND deleted_at IS NULL", (server_public_id,)
        )
        server = cur.fetchone()
        if not server:
            return None, _error(404, "Server was not found.")
        if not access.server_ok(server[0]):
            return None, _error(403, "You do not have access to this server.")
        cur.execute(
            f"""SELECT id, agent_version, agent_status, last_heartbeat_at,
                         COALESCE(last_heartbeat_at > NOW() - INTERVAL '{AGENT_ONLINE_SECONDS} seconds', FALSE),
                         configuration_version, metadata
                      FROM server_agents WHERE server_id=%s {"FOR UPDATE" if lock else ""}""",
            (server[0],),
        )
        agent = cur.fetchone()
        if not agent:
            return None, _error(404, "The server has no agent.")
        keys = ("id", "version", "status", "last_heartbeat_at", "online", "configuration_version", "metadata")
        return {**dict(zip(keys, agent, strict=True)), "server_id": server[0], "organization_id": server[1]}, None

    def agent_view(agent: dict[str, Any], access: Access) -> dict[str, Any]:
        """Agent state for the client, with changes still on their way applied."""
        state = agent["metadata"].get("state")
        view = {
            "version": agent["version"],
            "status": agent["status"],
            "online": agent["online"],
            "last_heartbeat_at": agent["last_heartbeat_at"],
            "controllable": state is not None,
            "can_manage": access.can("manage"),
            "can_revoke": access.is_super,
            "pending": False,
            "modules": [],
        }
        if state is None:
            return view
        changes = agent["metadata"].get("changes") or {}
        switches = changes.get("modules", {})
        view["pending"] = state["configuration_version"] != agent["configuration_version"]
        view["modules"] = [
            {
                **module,
                "enabled": switches.get(module["name"], module["enabled"]),
                "pending": switches.get(module["name"], module["enabled"]) != module["enabled"],
            }
            for module in state["modules"]
        ]
        for key in AGENT_SETTINGS:
            view[key] = changes.get(key, state[key])
        return view

    @app.get("/api/v1/infrastructure/servers/{server_public_id}/agent")
    def get_agent(server_public_id: UUID, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            agent, failed = load_agent(cur, access, str(server_public_id))
            if failed:
                return failed
            return {"success": True, "agent": agent_view(agent, access)}

    @app.post("/api/v1/infrastructure/servers/{server_public_id}/agent")
    def control_agent(
        server_public_id: UUID, data: AgentControlRequest, authorization: str | None = Header(default=None)
    ):
        access, denied = authorize(authorization, "manage")
        if denied:
            return denied
        requested = data.model_dump(exclude_defaults=True)
        if not requested:
            return _error(422, "No changes were given.")
        with get_database_connection() as conn, conn.cursor() as cur:
            agent, failed = load_agent(cur, access, str(server_public_id), lock=True)
            if failed:
                return failed
            state = agent["metadata"].get("state")
            if state is None:
                return _error(409, "The agent does not support remote control. Reinstall the agent.")
            unknown = set(data.modules) - {module["name"] for module in state["modules"]}
            if unknown:
                return _error(422, "Unknown module: " + ", ".join(sorted(unknown)))

            changes = {}
            if state["configuration_version"] != agent["configuration_version"]:
                changes = agent["metadata"].get("changes") or {}  # not applied yet: add to them
            changes = {**changes, **requested, "modules": {**changes.get("modules", {}), **data.modules}}
            agent["metadata"]["changes"] = changes
            agent["configuration_version"] += 1
            cur.execute(
                """UPDATE server_agents SET configuration_version=%s, metadata=metadata || %s,
                         updated_at=NOW() WHERE id=%s""",
                (agent["configuration_version"], Jsonb({"changes": changes}), agent["id"]),
            )
            # Switching monitoring off must leave a trace in the journal.
            weakened = any(name.split(".")[0] == "security" and not enabled for name, enabled in data.modules.items())
            cur.execute(
                """INSERT INTO security_events
                (organization_id, user_id, server_id, agent_id, event_type, severity, source, title, details)
                VALUES (%s,%s,%s,%s,'agent_settings_changed',%s,'central',%s,%s)""",
                (
                    agent["organization_id"],
                    access.user_id,
                    agent["server_id"],
                    agent["id"],
                    "medium" if weakened else "info",
                    SECURITY_EVENT_TYPES["agent_settings_changed"][1],
                    Jsonb({"username": access.username, "changes": requested}),
                ),
            )
            write_audit(
                cur, access, "agent.configure", server_public_id, {"username": access.username, "changes": requested}
            )
            return {"success": True, "agent": agent_view(agent, access)}

    # Revoking an agent needs a security key: security_keys_api.py.

    # ======================================================================
    # Agent-facing routes (authenticated by the agent token, not by admins)
    # ======================================================================

    def agent_from_token(cur, authorization: str | None):
        if not authorization:
            return None
        scheme, _, raw = authorization.partition(" ")
        if scheme.lower() != "bearer" or not raw:
            return None
        presented = _sha256(raw)
        cur.execute(
            """SELECT a.id, a.server_id, a.agent_token_hash IS DISTINCT FROM %(hash)s FROM server_agents a
                     WHERE (a.agent_token_hash=%(hash)s OR a.metadata->>'next_token_hash'=%(hash)s)
                       AND a.agent_status NOT IN ('disabled','revoked')""",
            {"hash": presented},
        )
        agent = cur.fetchone()
        if not agent:
            return None
        if agent[2]:
            # First use of a renewed token proves that the agent has saved it: the old one ends here.
            cur.execute(
                """UPDATE server_agents SET agent_token_hash=%s, metadata=metadata - 'next_token_hash',
                         updated_at=NOW() WHERE id=%s""",
                (presented, agent[0]),
            )
        return agent[:2]

    # Controller hierarchy, connection states and the map (connection_map.py).
    connections = register_connection_map_routes(
        app,
        get_database_connection=get_database_connection,
        authorize=authorize,
        agent_from_token=agent_from_token,
        error=_error,
    )
    app.state.connection_map = connections

    # Reports of servers that lost Central, brought by others (relay_api.py).
    register_relay_routes(
        app, get_database_connection=get_database_connection, agent_from_token=agent_from_token, error=_error
    )

    # Open ports of the servers (ports_api.py).
    register_port_routes(
        app,
        get_database_connection=get_database_connection,
        authorize=authorize,
        agent_from_token=agent_from_token,
        load_agent=load_agent,
        error=_error,
        storable=_storable,
    )

    @app.post("/api/v1/agents/enroll")
    def enroll_agent(data: EnrollmentRequest, request: Request):
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT id, server_id FROM server_agent_enrollment_tokens
                         WHERE token_hash=%s AND used_at IS NULL AND revoked_at IS NULL
                         AND expires_at > NOW() FOR UPDATE""",
                (_sha256(data.token),),
            )
            enrollment = cur.fetchone()
            if not enrollment:
                logger.warning("Agent enrollment refused: token invalid or expired")
                return _error(401, "Enrollment token is invalid or expired.")
            enrollment_id, server_id = enrollment
            agent_token = secrets.token_urlsafe(48)
            cur.execute("""SELECT id FROM server_agents WHERE server_id=%s FOR UPDATE""", (server_id,))
            agent = cur.fetchone()
            if not agent:
                return _error(409, "Agent record does not exist for this server.")
            cur.execute("""UPDATE server_agent_enrollment_tokens SET used_at=NOW() WHERE id=%s""", (enrollment_id,))
            cur.execute(
                """UPDATE server_agents SET agent_token_hash=%s, agent_status='active',
                         metadata=metadata - 'next_token_hash', agent_version=%s, registered_at=NOW(), last_heartbeat_at=NOW(),
                         updated_at=NOW() WHERE id=%s""",
                (_sha256(agent_token), data.agent_version, agent[0]),
            )
            cur.execute(
                """UPDATE servers SET status='online', hostname=COALESCE(%s, hostname),
                         last_seen_at=NOW(), updated_at=NOW() WHERE id=%s""",
                (data.hostname, server_id),
            )
        logger.info("Agent enrolled: server %s, version %s, host %s", server_id, data.agent_version, data.hostname)
        return {"success": True, "agent_token": agent_token, "server_id": server_id, "api_base_path": "/api/v1/agents"}

    @app.post("/api/v1/agents/rotate-token")
    def rotate_agent_token(authorization: str | None = Header(default=None)):
        """Give the agent its next token. The current one works until the next is
        used, so an answer lost on the way does not lock the agent out."""
        with get_database_connection() as conn, conn.cursor() as cur:
            agent = agent_from_token(cur, authorization)
            if not agent:
                return _error(401, "Agent token is invalid or revoked.")
            agent_token = secrets.token_urlsafe(48)
            cur.execute(
                "UPDATE server_agents SET metadata=metadata || %s, updated_at=NOW() WHERE id=%s",
                (Jsonb({"next_token_hash": _sha256(agent_token)}), agent[0]),
            )
        return {"success": True, "agent_token": agent_token}

    @app.post("/api/v1/agents/heartbeat")
    def agent_heartbeat(data: AgentHeartbeat, request: Request, authorization: str | None = Header(default=None)):
        with get_database_connection() as conn, conn.cursor() as cur:
            agent = agent_from_token(cur, authorization)
            if not agent:
                return _error(401, "Agent token is invalid or revoked.")
            agent_id, server_id = agent
            cur.execute(
                """UPDATE server_agents SET agent_status='active', agent_version=%s,
                         last_heartbeat_at=NOW(), updated_at=NOW()
                         WHERE id=%s AND agent_status NOT IN ('disabled','revoked')""",
                (data.agent_version, agent_id),
            )
            if not cur.rowcount:
                return _error(401, "Agent token is invalid or revoked.")  # a moment ago
            cur.execute(
                "UPDATE servers SET status='online', last_seen_at=NOW(), updated_at=NOW() WHERE id=%s", (server_id,)
            )
            cur.execute(
                """INSERT INTO server_agent_heartbeats
                         (agent_id, agent_version, status, source_ip) VALUES (%s,%s,'online',%s)""",
                (agent_id, data.agent_version, request.client.host if request.client else None),
            )
            answer = {"success": True, "received_at": time.time()}
            if data.state is not None:
                configuration = exchange_agent_state(cur, agent_id, data.state)
                if configuration:
                    answer["configuration"] = configuration
        if certificate_pins is not None:
            try:
                answer["certificate"] = certificate_pins()
            except (OSError, ValueError, RuntimeError):
                logger.exception("Certificate pins could not be read")  # monitoring goes on without it
        watch = connections.watch_for(server_id)
        if watch is not None:
            answer["watch"] = watch
        if connections.relay_lists is not None and data.state is not None:
            with get_database_connection() as conn, conn.cursor() as cur:
                answer["relay"] = agent_configuration(cur, agent_id, connections.relay_lists.get(server_id))
        return answer

    def exchange_agent_state(cur, agent_id: int, state: AgentState) -> dict[str, Any] | None:
        """Store what the agent runs with; return changes it has not applied yet.

        server_agents.metadata holds "state" (last report) and "changes" (made
        by administrators, for configuration_version). The agent has applied
        them when it reports that version.
        """
        cur.execute("SELECT configuration_version, metadata FROM server_agents WHERE id=%s FOR UPDATE", (agent_id,))
        version, metadata = cur.fetchone()
        previous = metadata.get("state")
        reported = _storable(state.model_dump())
        changes = metadata.get("changes") or {}
        if state.configuration_version == version:
            changes = {}
        elif state.configuration_version == 0 and previous and previous["configuration_version"] > 0:
            # The agent lost its settings (server was reinstalled): restore them.
            changes = {
                **{key: previous[key] for key in AGENT_SETTINGS},
                **changes,
                "modules": {**{m["name"]: m["enabled"] for m in previous["modules"]}, **changes.get("modules", {})},
            }
            changes.pop("restart", None)
        if reported != previous or changes != metadata.get("changes"):
            cur.execute(
                "UPDATE server_agents SET metadata = metadata || %s WHERE id=%s",
                (Jsonb({"state": reported, "changes": changes}), agent_id),
            )
        if state.configuration_version == version:
            return None
        return {"version": version, **changes}

    @app.post("/api/v1/agents/telemetry")
    def agent_telemetry(data: AgentPayload, request: Request, authorization: str | None = Header(default=None)):
        with get_database_connection() as conn, conn.cursor() as cur:
            agent = agent_from_token(cur, authorization)
            if not agent:
                return _error(401, "Agent token is invalid or revoked.")
            agent_id, server_id = agent
            collected_at = data.collected_at or time.time()
            telemetry = data.model_dump() if hasattr(data, "model_dump") else data.dict()
            cur.execute(
                """INSERT INTO server_telemetry_latest
                (server_id, agent_id, collected_at, received_at, memory, storage,
                 operating_system, system_info, raw_payload)
                VALUES (%s,%s,to_timestamp(%s),NOW(),%s,%s,%s,%s,%s)
                ON CONFLICT (server_id) DO UPDATE SET agent_id=EXCLUDED.agent_id,
                collected_at=EXCLUDED.collected_at, received_at=NOW(), memory=EXCLUDED.memory,
                storage=EXCLUDED.storage, operating_system=EXCLUDED.operating_system,
                system_info=EXCLUDED.system_info, raw_payload=EXCLUDED.raw_payload""",
                (
                    server_id,
                    agent_id,
                    collected_at,
                    Jsonb(data.memory),
                    Jsonb(data.storage),
                    Jsonb(data.operating_system),
                    Jsonb(data.system_info),
                    Jsonb(telemetry),
                ),
            )
            cur.execute(
                """INSERT INTO server_telemetry_history
                (server_id, agent_id, collected_at, telemetry)
                VALUES (%s,%s,to_timestamp(%s),%s) ON CONFLICT DO NOTHING""",
                (server_id, agent_id, collected_at, Jsonb(telemetry)),
            )
            cur.execute(
                """UPDATE server_agents SET last_telemetry_at=NOW(), last_heartbeat_at=NOW(),
                         agent_status='active', updated_at=NOW()
                         WHERE id=%s AND agent_status NOT IN ('disabled','revoked')""",
                (agent_id,),
            )
            if not cur.rowcount:
                return _error(401, "Agent token is invalid or revoked.")
            cur.execute(
                "UPDATE servers SET status='online', hostname=%s, last_seen_at=NOW(), updated_at=NOW() WHERE id=%s",
                (data.hostname, server_id),
            )
        return {"success": True, "received_at": time.time(), "server_id": server_id}

    @app.post("/api/v1/agents/security-events")
    def agent_security_events(data: AgentSecurityEvents, authorization: str | None = Header(default=None)):
        with get_database_connection() as conn, conn.cursor() as cur:
            agent = agent_from_token(cur, authorization)
            if not agent:
                return _error(401, "Agent token is invalid or revoked.")
            agent_id, server_id = agent
            cur.execute("SELECT organization_id FROM servers WHERE id=%s", (server_id,))
            owner = {"organization_id": cur.fetchone()[0], "server_id": server_id, "agent_id": agent_id}
            # The agent resends a batch if the answer was lost: skip known events.
            cur.executemany(
                """INSERT INTO security_events
                (public_id, organization_id, server_id, agent_id, event_type, severity,
                 source, source_ip, title, details, occurred_at)
                SELECT %(public_id)s::uuid,%(organization_id)s::bigint,%(server_id)s::bigint,%(agent_id)s::bigint,
                 %(event_type)s,%(severity)s,'agent',%(source_ip)s::inet,%(title)s,%(details)s::jsonb,
                 to_timestamp(%(occurred_at)s)
                WHERE NOT EXISTS (SELECT 1 FROM purged_event_ids WHERE public_id=%(public_id)s::uuid)
                ON CONFLICT (public_id) DO NOTHING""",
                [{**owner, **_event_row(event)} for event in data.events],
            )
            stored = cur.rowcount
            outages = [e for e in data.events if e.event_type == "central_outage_log"]
            if stored and outages:
                cur.execute("SELECT name FROM servers WHERE id=%s", (server_id,))
                name = cur.fetchone()[0]
        if stored and outages:
            for outage in outages:
                write_outage_log(name, _storable(outage.details))
        return {"success": True, "received": len(data.events), "stored": stored}

    # ======================================================================
    # Security event journal (role: view; filtered by access)
    # ======================================================================

    @app.get("/api/v1/admin/events")
    def list_security_events(
        page: int = Query(default=1, ge=1, le=1_000_000),
        page_size: int = Query(default=50, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        scope = {"full": access.full, "servers": list(access.acc_server)}
        condition = "(%(full)s OR e.server_id = ANY(%(servers)s::bigint[]))"
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM security_events e WHERE {condition}", scope)
            total = cur.fetchone()[0]
            cur.execute(
                f"""SELECT e.public_id, e.event_type, e.severity, e.source_ip, e.title,
                             e.details, e.occurred_at, s.name, e.source
                          FROM security_events e LEFT JOIN servers s ON s.id=e.server_id
                          WHERE {condition} ORDER BY e.occurred_at DESC, e.id DESC
                          LIMIT %(limit)s OFFSET %(offset)s""",
                {**scope, "limit": page_size, "offset": (page - 1) * page_size},
            )
            events = [_json_event(row) for row in cur.fetchall()]
        return {
            "success": True,
            "events": events,
            "pagination": {
                "total": total,
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, -(-total // page_size)),
            },
        }

    # ======================================================================
    # Helper endpoints for cascade delete (role: view; filtered by access)
    # ======================================================================

    @app.get("/api/v1/infrastructure/server-groups/{group_public_id}/servers")
    def get_group_servers(group_public_id: UUID, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM server_groups WHERE public_id=%s AND deleted_at IS NULL", (group_public_id,))
            group = cur.fetchone()
            if not group:
                return _error(404, "Server group was not found.")
            if not access.group_visible(group[0]):
                return _error(403, "You do not have access to this server group.")
            cur.execute(
                """SELECT public_id, name, hostname, management_ip, management_port,
                             status, last_seen_at, public_ip, management_username, id
                          FROM servers WHERE server_group_id=%s AND deleted_at IS NULL""",
                (group[0],),
            )
            rows = [r for r in cur.fetchall() if access.server_ok(r[9])]
        return {
            "success": True,
            "servers": [
                access.shown(
                    {
                        "public_id": str(r[0]),
                        "name": r[1],
                        "hostname": r[2],
                        "management_ip": str(r[3]) if r[3] else None,
                        "management_port": r[4],
                        "status": r[5],
                        "last_seen_at": r[6],
                        "public_ip": str(r[7]) if r[7] else None,
                        "management_username": r[8],
                    }
                )
                for r in rows
            ],
        }

    @app.get("/api/v1/infrastructure/networks/{network_public_id}/server-groups")
    def get_network_groups(network_public_id: UUID, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM network_zones WHERE public_id=%s AND deleted_at IS NULL", (network_public_id,))
            network = cur.fetchone()
            if not network:
                return _error(404, "Network was not found.")
            if not access.zone_visible(network[0]):
                return _error(403, "You do not have access to this network zone.")
            cur.execute(
                """SELECT public_id, name, code, data_center_id, network_zone_id, status, id
                          FROM server_groups WHERE network_zone_id=%s AND deleted_at IS NULL""",
                (network[0],),
            )
            rows = [r for r in cur.fetchall() if access.group_visible(r[6])]
        return {
            "success": True,
            "server_groups": [
                {
                    "public_id": str(r[0]),
                    "name": r[1],
                    "code": r[2],
                    "data_center_id": r[3],
                    "network_zone_id": r[4],
                    "status": r[5],
                }
                for r in rows
            ],
        }

    @app.get("/api/v1/infrastructure/data-centers/{dc_public_id}/networks")
    def get_dc_networks(dc_public_id: UUID, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM data_centers WHERE public_id=%s AND deleted_at IS NULL", (dc_public_id,))
            dc = cur.fetchone()
            if not dc:
                return _error(404, "Data center was not found.")
            if not access.dc_visible(dc[0]):
                return _error(403, "You do not have access to this data center.")
            cur.execute(
                """SELECT public_id, name, code, zone_type, network_scope,
                             security_level, data_center_id, status, id
                          FROM network_zones WHERE data_center_id=%s AND deleted_at IS NULL""",
                (dc[0],),
            )
            rows = [r for r in cur.fetchall() if access.zone_visible(r[8])]
        return {
            "success": True,
            "networks": [
                {
                    "public_id": str(r[0]),
                    "name": r[1],
                    "code": r[2],
                    "zone_type": r[3],
                    "network_scope": r[4],
                    "security_level": r[5],
                    "data_center_id": r[6],
                    "status": r[7],
                }
                for r in rows
            ],
        }

    # ======================================================================
    # Deletion is a protected operation. The old addresses only refuse: no check
    # of the object, so that the answer says nothing about it.
    # ======================================================================

    def refuse_deletion(object_type: str, public_id: UUID, authorization: str | None):
        from protected_operations import block  # it needs this module itself

        access, denied = authorize(authorization, "manage")
        if denied:
            return denied
        return block(
            get_database_connection,
            access.user_id,
            access.username,
            "infrastructure.archive",
            object_type,
            str(public_id),
        )

    @app.delete("/api/v1/infrastructure/servers/{server_public_id}")
    def delete_server(server_public_id: UUID, authorization: str | None = Header(default=None)):
        return refuse_deletion("server", server_public_id, authorization)

    @app.delete("/api/v1/infrastructure/server-groups/{group_public_id}")
    def delete_server_group(group_public_id: UUID, authorization: str | None = Header(default=None)):
        return refuse_deletion("server_group", group_public_id, authorization)

    @app.delete("/api/v1/infrastructure/networks/{network_public_id}")
    def delete_network(network_public_id: UUID, authorization: str | None = Header(default=None)):
        return refuse_deletion("network_zone", network_public_id, authorization)

    @app.delete("/api/v1/infrastructure/data-centers/{dc_public_id}")
    def delete_data_center(dc_public_id: UUID, authorization: str | None = Header(default=None)):
        return refuse_deletion("data_center", dc_public_id, authorization)
