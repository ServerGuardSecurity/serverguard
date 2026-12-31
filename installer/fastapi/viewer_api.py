#!/usr/bin/env python3
"""The API of the Viewer window (ViewerWindow): observation, never change.

Every route is a GET and needs infrastructure.view somewhere; each object is
then checked with the same access decision as the rest of the API
(rbac.Access.allows, access_model.decide): the bindings of the assignment,
deny stronger than allow, periods and conditions. A Viewer is never given
anything just for being a Viewer: without bindings it sees nothing.

  GET /api/v1/viewer/servers                        servers in the access, with their state
  GET /api/v1/viewer/servers/{id}                   one server: place, system, agent, telemetry, ports
  GET /api/v1/viewer/servers/{id}/metrics           history of the measured values
  GET /api/v1/viewer/events                         events and logs, with filters and pages
  GET /api/v1/viewer/events/{id}                    one event in full
  GET /api/v1/viewer/security                       security state of the servers in the access
  GET /api/v1/viewer/agents                         agents, their versions and modules
  GET /api/v1/viewer/updates                        installed and published agent versions, history
  GET /api/v1/viewer/administrators                 who is responsible for what the Viewer sees

Connection data (address, port, account, URL) is never returned here: it needs
infrastructure.connection.view, which a Viewer does not have. Changing
requests of a Viewer are refused before any route by request_guard.py.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Query
from fastapi.responses import JSONResponse

from infrastructure_api import AGENT_ONLINE_SECONDS, _json_event
from notifications import EVENT_CATEGORIES
from rbac import build_access, deny, load_user, refusal_code

logger = logging.getLogger("serverguard.viewer")


# Сервер считается рабочим, если его статус "online" и последний сигнал
# получен не раньше, чем указанное количество минут назад.
STALE_AFTER_MINUTES = 5
# Measured values the agent may send, and where they are in a telemetry document.
METRICS = ("cpu", "memory", "disk", "network", "processes", "services", "filesystems")
EVENT_SEVERITIES = ("info", "low", "medium", "high", "critical")
EVENT_CATEGORY_NAMES = ("security", "connections", "servers", "controllers", "system", "administration")
MAX_METRIC_POINTS = 360

SERVERS_QUERY = """
    SELECT s.id, s.public_id, s.name, s.hostname, s.description, s.server_type, s.criticality,
           s.status, s.last_seen_at, sa.agent_status, sa.agent_version, sa.last_heartbeat_at,
           COALESCE(sa.last_heartbeat_at > NOW() - (%(online_seconds)s * INTERVAL '1 second'), FALSE),
           dc.name, z.name, z.zone_type, sn.name, g.name,
           (s.status = 'online'
            AND s.last_seen_at IS NOT NULL
            AND s.last_seen_at > NOW() - (%(stale_minutes)s * INTERVAL '1 minute')),
           COALESCE(NULLIF(t.operating_system->>'pretty_name', ''), s.operating_system),
           COALESCE(NULLIF(t.operating_system->>'version', ''), s.operating_system_version),
           t.memory, t.storage, t.collected_at
    FROM servers s
    LEFT JOIN network_zones z ON z.id = s.network_zone_id
    LEFT JOIN data_centers dc ON dc.id = COALESCE(s.data_center_id, z.data_center_id)
    LEFT JOIN network_subnets sn ON sn.id = s.network_subnet_id
    LEFT JOIN server_groups g ON g.id = s.server_group_id
    LEFT JOIN server_agents sa ON sa.server_id = s.id
    LEFT JOIN server_telemetry_latest t ON t.server_id = s.id
    WHERE s.deleted_at IS NULL AND s.id = ANY(%(servers)s::bigint[])
    ORDER BY dc.name NULLS LAST, z.name NULLS LAST, s.name
"""

# Active administrators with the allow bindings that are in force now and the
# names of the granted nodes. No login, e-mail, address or session: a Viewer
# only needs to know whom to call.
RESPONSIBLE_QUERY = """
    SELECT u.id,
           COALESCE(NULLIF(BTRIM(u.display_name), ''),
                    NULLIF(BTRIM(CONCAT_WS(' ', u.first_name, u.last_name)), ''),
                    u.username),
           u.is_super_admin, role.code, role.name,
           a.scope_type, a.target_id,
           COALESCE(dc.name, z.name, g.name, s.name)
    FROM users u
    LEFT JOIN LATERAL (
        SELECT r.code, r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = u.id AND sg_role_is_valid(ur)
        ORDER BY r.workspace_rank, r.code LIMIT 1
    ) role ON TRUE
    LEFT JOIN admin_access_grants a
        ON a.user_id = u.id AND a.effect = 'allow' AND a.revoked_at IS NULL
       AND (a.starts_at IS NULL OR a.starts_at <= NOW()) AND (a.expires_at IS NULL OR a.expires_at > NOW())
    LEFT JOIN data_centers dc
        ON a.scope_type = 'data_center' AND dc.id = a.target_id AND dc.deleted_at IS NULL
    LEFT JOIN network_zones z
        ON a.scope_type = 'network_zone' AND z.id = a.target_id AND z.deleted_at IS NULL
    LEFT JOIN server_groups g
        ON a.scope_type = 'server_group' AND g.id = a.target_id AND g.deleted_at IS NULL
    LEFT JOIN servers s
        ON a.scope_type = 'server' AND s.id = a.target_id AND s.deleted_at IS NULL
    WHERE u.is_active AND u.status = 'active' AND u.deleted_at IS NULL
      AND (u.is_super_admin OR role.code IS NOT NULL)
    ORDER BY u.is_super_admin DESC, 2, u.id, a.scope_type, 8
"""

# The category of an event, as notifications.category_of says it, in SQL.
_CATEGORY_VALUES = ", ".join(
    f"('{kind}', '{category}')" for kind, category in sorted(EVENT_CATEGORIES.items())
    if re.fullmatch(r"[a-z_]+", kind) and re.fullmatch(r"[a-z_]+", category)
)
EVENT_CATEGORY_SQL = f"""COALESCE(e.category,
    CASE WHEN e.event_type LIKE 'operation\\_%%' OR e.event_type LIKE 'security\\_key\\_%%' THEN 'administration' END,
    (SELECT m.category FROM (VALUES {_CATEGORY_VALUES}) AS m(kind, category) WHERE m.kind = e.event_type),
    'security')"""


def _moment(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def _percent(used: Any, total: Any) -> float | None:
    try:
        used, total = float(used), float(total)
    except (TypeError, ValueError):
        return None
    return round(100.0 * used / total, 1) if total > 0 else None


def published_agent_version() -> str | None:
    """The agent version Central offers to its servers: the one installed beside it."""
    try:
        text = (Path(__file__).resolve().parent.parent / "sg_agent" / "__init__.py").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    found = re.search(r'^VERSION = "([0-9.]+)"', text, re.MULTILINE)
    return found.group(1) if found else None


def _version_key(version: str | None) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in (version or "").split("."))
    except ValueError:
        return ()


def update_available(installed: str | None, published: str | None) -> bool | None:
    """None: not known. An agent that cannot name its version is older."""
    if not published:
        return None
    return _version_key(installed) < _version_key(published)


def modules_of(metadata: dict | None) -> list[dict[str, Any]]:
    """The modules the agent reported, without anything that changes them."""
    state = (metadata or {}).get("state") or {}
    return [
        {"name": str(module.get("name", "")), "title": str(module.get("title", "") or ""),
         "enabled": bool(module.get("enabled", True)), "error": module.get("error") or None}
        for module in state.get("modules") or []
        if isinstance(module, dict)
    ]


def metric_state(telemetry: dict | None) -> dict[str, str]:
    """For each measured value: collected, or not collected by this agent."""
    telemetry = telemetry or {}
    present = {
        "cpu": bool(telemetry.get("cpu")),
        "memory": bool((telemetry.get("memory") or {}).get("total_bytes")),
        "disk": bool((telemetry.get("storage") or {}).get("total_bytes")),
        "network": bool({k: v for k, v in (telemetry.get("network") or {}).items() if k != "ports"}),
        "processes": (telemetry.get("system_info") or {}).get("process_count") is not None,
        "services": bool(telemetry.get("services")),
        "filesystems": bool((telemetry.get("storage") or {}).get("filesystems")),
    }
    return {name: "collected" if present[name] else "not_collected" for name in METRICS}


def server_summary(row) -> dict[str, Any]:
    (_, public_id, name, hostname, description, server_type, criticality, status, last_seen_at, agent_status,
     agent_version, agent_heartbeat, agent_online, dc, zone, zone_type, subnet, group, is_working, os_name,
     os_version, memory, storage, collected_at) = row
    memory, storage = memory or {}, storage or {}
    return {
        "public_id": str(public_id),
        "name": name,
        "hostname": hostname or "",
        "description": description or "",
        "server_type": server_type,
        "criticality": criticality,
        "status": status,
        "is_working": bool(is_working),
        "last_seen_at": _moment(last_seen_at),
        "operating_system": os_name or "",
        "operating_system_version": os_version or "",
        "agent_status": agent_status or "",
        "agent_version": agent_version or "",
        "agent_online": bool(agent_online),
        "agent_last_heartbeat_at": _moment(agent_heartbeat),
        "data_center": dc or "",
        "network_zone": zone or "",
        "network_zone_type": zone_type or "",
        "subnet": subnet or "",
        "server_group": group or "",
        "memory_percent": _percent(memory.get("used_bytes"), memory.get("total_bytes")),
        "disk_percent": _percent(storage.get("used_bytes"), storage.get("total_bytes")),
        "telemetry_at": _moment(collected_at),
    }


def responsible_for(rows, access) -> list[dict]:
    """Administrators of what this Viewer sees.

    A node is named only if the Viewer sees it, and an administrator without
    such a node is not listed: the rest of the organization stays unknown.
    """
    visible = {
        "data_center": access.dc_visible,
        "network_zone": access.zone_visible,
        "server_group": access.group_visible,
        "server": access.server_ok,
    }
    found: dict[int, dict] = {}
    for user_id, name, is_super, role_code, role_name, scope, target, target_name in rows:
        person = found.setdefault(
            user_id,
            {
                "name": name,
                "role_code": "super_admin" if is_super else role_code,
                "role_name": "Super Administrator" if is_super else role_name,
                "everything": bool(is_super),
                "scopes": [],
            },
        )
        if scope == "global":
            person["everything"] = True
        elif scope in visible and target_name is not None and visible[scope](target):
            person["scopes"].append({"type": scope, "name": target_name})
    return [person for person in found.values() if person["everything"] or person["scopes"]]


class Missing(Exception):
    """The object does not exist or is outside the access: the same answer for both."""


def register_viewer_routes(app: FastAPI, *, get_database_connection, verify_token):
    """Register viewer endpoints. Called from auth_api.py."""

    def answer(authorization: str | None, failure: str, action, permission: str = "infrastructure.view"):
        """Run ``action(cursor, access)`` for a signed-in administrator with the permission somewhere."""
        payload = verify_token(authorization)
        if payload is None:
            return JSONResponse(
                status_code=401,
                content={"success": False, "message": "Authentication token is missing or expired."},
            )
        try:
            user_id = int(payload["sub"])
        except (KeyError, TypeError, ValueError):
            return JSONResponse(status_code=401, content={"success": False, "message": "Invalid authentication token."})

        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                user = load_user(cur, user_id)
                if user is None:
                    return JSONResponse(
                        status_code=401,
                        content={"success": False, "message": "User account is no longer active."},
                    )
                access = build_access(cur, *user)
                if not access.can(permission):
                    return deny(403, refusal_code(cur, user_id, access))
                try:
                    return action(cur, access)
                except Missing:
                    return JSONResponse(status_code=404, content={"success": False, "code": "not_found",
                                                                  "message": "Not found."})
        except (psycopg.Error, RuntimeError, OSError, ValueError):
            logger.exception("Viewer request failed")
            return JSONResponse(status_code=503, content={"success": False, "message": failure})

    def visible_servers(access, permission: str = "infrastructure.view") -> list[int]:
        """Servers where the permission holds: each checked by the access decision."""
        return sorted(sid for sid in access.tree.servers if access.allows(permission, "server", sid))

    def server_id_of(cur, access, public_id: UUID, permission: str = "infrastructure.view") -> int:
        cur.execute("SELECT id FROM servers WHERE public_id=%s AND deleted_at IS NULL", (str(public_id),))
        row = cur.fetchone()
        if row is None or not access.allows(permission, "server", row[0]):
            raise Missing  # outside the access looks the same as not there
        return row[0]

    # ------------------------------------------------------------------ servers

    @app.get("/api/v1/viewer/servers")
    def viewer_servers(authorization: str | None = Header(default=None)):
        """Servers the viewer may see, with their working state."""

        def action(cur, access):
            cur.execute(SERVERS_QUERY, {"servers": visible_servers(access), "stale_minutes": STALE_AFTER_MINUTES,
                                        "online_seconds": AGENT_ONLINE_SECONDS})
            servers = [server_summary(row) for row in cur.fetchall()]
            working = sum(1 for server in servers if server["is_working"])
            return {
                "success": True,
                "summary": {"total": len(servers), "working": working, "not_working": len(servers) - working},
                "servers": servers,
            }

        return answer(authorization, "Could not load servers.", action)

    @app.get("/api/v1/viewer/servers/{server_public_id}")
    def viewer_server(server_public_id: UUID, authorization: str | None = Header(default=None)):
        """One server in full, as far as the access allows."""

        def action(cur, access):
            server_id = server_id_of(cur, access, server_public_id)
            cur.execute(SERVERS_QUERY, {"servers": [server_id], "stale_minutes": STALE_AFTER_MINUTES,
                                        "online_seconds": AGENT_ONLINE_SECONDS})
            server = server_summary(cur.fetchone())
            cur.execute(
                """SELECT t.collected_at, t.memory, t.storage, t.operating_system, t.system_info, t.cpu, t.services,
                          t.network, sa.registered_at, sa.last_telemetry_at, sa.last_error, sa.metadata
                   FROM servers s LEFT JOIN server_telemetry_latest t ON t.server_id = s.id
                   LEFT JOIN server_agents sa ON sa.server_id = s.id WHERE s.id = %s""",
                (server_id,),
            )
            (collected_at, memory, storage, os_info, system_info, cpu, services, network, registered_at,
             last_telemetry, last_error, metadata) = cur.fetchone()
            telemetry = {"memory": memory, "storage": storage, "system_info": system_info, "cpu": cpu,
                         "services": services, "network": network}
            server["system"] = {
                "operating_system": os_info or {},
                "cpu_count": (system_info or {}).get("cpu_count"),
                "architecture": (system_info or {}).get("architecture"),
                "memory": memory or {},
                "storage": storage or {},
                "collected_at": _moment(collected_at),
            }
            server["metrics"] = metric_state(telemetry)
            server["services"] = services if isinstance(services, list) else None
            server["agent"] = {
                "version": server["agent_version"],
                "status": server["agent_status"],
                "online": server["agent_online"],
                "last_heartbeat_at": server["agent_last_heartbeat_at"],
                "last_telemetry_at": _moment(last_telemetry),
                "registered_at": _moment(registered_at),
                "last_error": last_error or None,
                "modules": modules_of(metadata),
            }
            # Open ports: only where security.ports.view holds on this server.
            if access.allows("security.ports.view", "server", server_id):
                ports = (network or {}).get("ports")
                server["ports"] = {"visible": True, "snapshot": ports if isinstance(ports, dict) else None}
            else:
                server["ports"] = {"visible": False, "snapshot": None}
            return {"success": True, "server": server}

        return answer(authorization, "Could not load the server.", action)

    @app.get("/api/v1/viewer/servers/{server_public_id}/metrics")
    def viewer_metrics(server_public_id: UUID, hours: int = Query(default=24, ge=1, le=24 * 31),
                       authorization: str | None = Header(default=None)):
        """The measured values over time, averaged into at most MAX_METRIC_POINTS points.

        A value the agent does not collect has no points and is marked not_collected."""

        def action(cur, access):
            server_id = server_id_of(cur, access, server_public_id)
            step = max(60, hours * 3600 // MAX_METRIC_POINTS)
            cur.execute(
                """SELECT to_timestamp(floor(EXTRACT(EPOCH FROM collected_at) / %(step)s) * %(step)s) AS at,
                          AVG(100.0 * (telemetry->'memory'->>'used_bytes')::numeric
                              / NULLIF((telemetry->'memory'->>'total_bytes')::numeric, 0)),
                          AVG(100.0 * (telemetry->'storage'->>'used_bytes')::numeric
                              / NULLIF((telemetry->'storage'->>'total_bytes')::numeric, 0)),
                          AVG(CASE WHEN jsonb_typeof(telemetry->'cpu'->'usage_percent') = 'number'
                                   THEN (telemetry->'cpu'->>'usage_percent')::numeric END),
                          AVG(CASE WHEN jsonb_typeof(telemetry->'system_info'->'process_count') = 'number'
                                   THEN (telemetry->'system_info'->>'process_count')::numeric END)
                   FROM server_telemetry_history
                   WHERE server_id = %(server)s AND collected_at > NOW() - %(hours)s * INTERVAL '1 hour'
                   GROUP BY 1 ORDER BY 1""",
                {"server": server_id, "step": step, "hours": hours},
            )
            series: dict[str, list] = {"memory": [], "disk": [], "cpu": [], "processes": []}
            for at, memory, disk, cpu, processes in cur.fetchall():
                for name, value in (("memory", memory), ("disk", disk), ("cpu", cpu), ("processes", processes)):
                    if value is not None:
                        series[name].append({"at": _moment(at), "value": round(float(value), 1)})
            cur.execute("""SELECT telemetry FROM server_telemetry_history WHERE server_id=%s
                           ORDER BY collected_at DESC LIMIT 1""", (server_id,))
            latest = cur.fetchone()
            state = metric_state(latest[0] if latest else None)
            return {"success": True, "hours": hours, "step_seconds": step, "series": series, "metrics": state}

        return answer(authorization, "Could not load the measured values.", action)

    # ------------------------------------------------------------------ events

    @app.get("/api/v1/viewer/events")
    def viewer_events(
        server: UUID | None = None,
        category: str | None = Query(default=None, max_length=32),
        severity: str | None = Query(default=None, max_length=16),
        source: str | None = Query(default=None, max_length=64),
        since: datetime | None = None,
        until: datetime | None = None,
        days: int | None = Query(default=None, ge=1, le=366),
        search: str | None = Query(default=None, max_length=200),
        page: int = Query(default=1, ge=1, le=1_000_000),
        page_size: int = Query(default=100, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ):
        """Events of the servers where security.events.view holds, newest first."""

        def action(cur, access):
            if category is not None and category not in EVENT_CATEGORY_NAMES:
                return JSONResponse(status_code=422, content={"success": False, "message": "Unknown category."})
            if severity is not None and severity not in EVENT_SEVERITIES:
                return JSONResponse(status_code=422, content={"success": False, "message": "Unknown severity."})
            servers = visible_servers(access, "security.events.view")
            conditions = [
                "(e.server_id = ANY(%(servers)s::bigint[]) OR (e.server_id IS NULL AND %(central)s))",
                # News about administrators are for those who may see administrators.
                f"({EVENT_CATEGORY_SQL} <> 'administration' OR %(administration)s)",
            ]
            values: dict[str, Any] = {
                "servers": servers,
                "central": access.allows("security.events.view", "global", None),
                "administration": access.can("users.view"),
            }
            if server is not None:
                conditions.append("e.server_id = %(server)s")
                values["server"] = server_id_of(cur, access, server, "security.events.view")
            if category is not None:
                conditions.append(f"{EVENT_CATEGORY_SQL} = %(category)s")
                values["category"] = category
            if severity is not None:
                conditions.append("e.severity = %(severity)s")
                values["severity"] = severity
            if source is not None:
                conditions.append("e.source = %(source)s")
                values["source"] = source
            start = since or (datetime.now(UTC) - timedelta(days=days) if days else None)
            if start is not None:
                conditions.append("e.occurred_at >= %(since)s")
                values["since"] = start
            if until is not None:
                conditions.append("e.occurred_at <= %(until)s")
                values["until"] = until
            if search:
                conditions.append("(e.title ILIKE %(search)s OR e.event_type ILIKE %(search)s)")
                values["search"] = "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where = " AND ".join(conditions)
            cur.execute(f"SELECT COUNT(*) FROM security_events e WHERE {where}", values)
            total = cur.fetchone()[0]
            cur.execute(
                f"""SELECT e.public_id, e.event_type, e.severity, e.source_ip, e.title, e.details, e.occurred_at,
                           s.name, e.source, e.delivery_path, {EVENT_CATEGORY_SQL}, s.public_id
                    FROM security_events e LEFT JOIN servers s ON s.id = e.server_id
                    WHERE {where} ORDER BY e.occurred_at DESC, e.id DESC
                    LIMIT %(limit)s OFFSET %(offset)s""",
                {**values, "limit": page_size, "offset": (page - 1) * page_size},
            )
            events = []
            for row in cur.fetchall():
                event = _json_event(row[:10])
                event["category"] = row[10]
                event["server_id"] = str(row[11]) if row[11] else None
                event["source"] = row[8]
                events.append(event)
            return {
                "success": True,
                "events": events,
                "filters": {"categories": list(EVENT_CATEGORY_NAMES), "severities": list(EVENT_SEVERITIES)},
                "pagination": {"total": total, "page": page, "page_size": page_size,
                               "total_pages": max(1, -(-total // page_size))},
            }

        return answer(authorization, "Could not load events.", action, "security.events.view")

    @app.get("/api/v1/viewer/events/{event_public_id}")
    def viewer_event(event_public_id: UUID, authorization: str | None = Header(default=None)):
        """One event with its description and details."""

        def action(cur, access):
            cur.execute(
                f"""SELECT e.public_id, e.event_type, e.severity, e.source_ip, e.title, e.details, e.occurred_at,
                           s.name, e.source, e.delivery_path, {EVENT_CATEGORY_SQL}, s.public_id, e.server_id,
                           e.description, e.received_at
                    FROM security_events e LEFT JOIN servers s ON s.id = e.server_id WHERE e.public_id = %s""",
                (str(event_public_id),),
            )
            row = cur.fetchone()
            if row is None:
                raise Missing
            server_id, category = row[12], row[10]
            allowed = (access.allows("security.events.view", "server", server_id) if server_id is not None
                       else access.allows("security.events.view", "global", None))
            if not allowed or (category == "administration" and not access.can("users.view")):
                raise Missing
            event = _json_event(row[:10])
            event.update({"category": category, "server_id": str(row[11]) if row[11] else None,
                          "source": row[8], "text": row[13] or "", "received_at": _moment(row[14])})
            return {"success": True, "event": event}

        return answer(authorization, "Could not load the event.", action, "security.events.view")

    # ------------------------------------------------------------------ security

    @app.get("/api/v1/viewer/security")
    def viewer_security(days: int = Query(default=7, ge=1, le=90), authorization: str | None = Header(default=None)):
        """Security state of each server: events by severity, warnings, open ports, monitoring modules."""

        def action(cur, access):
            servers = visible_servers(access, "security.events.view")
            cur.execute(
                f"""SELECT s.public_id, s.name,
                           COUNT(e.id) FILTER (WHERE e.severity = 'critical'),
                           COUNT(e.id) FILTER (WHERE e.severity = 'high'),
                           COUNT(e.id) FILTER (WHERE e.severity = 'medium'),
                           COUNT(e.id), MAX(e.occurred_at) FILTER (WHERE e.severity IN ('high', 'critical')),
                           s.id, sa.metadata, t.network->'ports'
                    FROM servers s
                    LEFT JOIN security_events e ON e.server_id = s.id
                         AND e.occurred_at > NOW() - %(days)s * INTERVAL '1 day'
                         AND {EVENT_CATEGORY_SQL} <> 'administration'
                    LEFT JOIN server_agents sa ON sa.server_id = s.id
                    LEFT JOIN server_telemetry_latest t ON t.server_id = s.id
                    WHERE s.deleted_at IS NULL AND s.id = ANY(%(servers)s::bigint[])
                    GROUP BY s.id, s.public_id, s.name, sa.metadata, t.network
                    ORDER BY 3 DESC, 4 DESC, s.name""",
                {"servers": servers, "days": days},
            )
            items = []
            totals = {"critical": 0, "high": 0, "medium": 0, "events": 0}
            for public_id, name, critical, high, medium, count, last_alarm, server_id, metadata, ports in cur.fetchall():
                modules = [m for m in modules_of(metadata) if m["name"].startswith("security")]
                show_ports = access.allows("security.ports.view", "server", server_id)
                open_ports = None
                if show_ports and isinstance(ports, dict) and isinstance(ports.get("ports"), list):
                    open_ports = len(ports["ports"])
                items.append({
                    "server_id": str(public_id), "name": name,
                    "critical": critical, "high": high, "medium": medium, "events": count,
                    "last_alarm_at": _moment(last_alarm),
                    "open_ports": open_ports,
                    "modules": modules,
                    "problems": [m["name"] for m in modules if m["error"] or not m["enabled"]],
                    "state": "critical" if critical else "warning" if high or any(
                        m["error"] for m in modules) else "ok",
                })
                totals["critical"] += critical
                totals["high"] += high
                totals["medium"] += medium
                totals["events"] += count
            cur.execute(
                f"""SELECT e.public_id, e.event_type, e.severity, e.source_ip, e.title, e.details, e.occurred_at,
                           s.name, e.source, e.delivery_path
                    FROM security_events e JOIN servers s ON s.id = e.server_id
                    WHERE e.server_id = ANY(%(servers)s::bigint[]) AND e.severity IN ('high', 'critical')
                      AND e.occurred_at > NOW() - %(days)s * INTERVAL '1 day'
                      AND {EVENT_CATEGORY_SQL} <> 'administration'
                    ORDER BY e.occurred_at DESC LIMIT 50""",
                {"servers": servers, "days": days},
            )
            warnings = [_json_event(row) for row in cur.fetchall()]
            return {"success": True, "days": days, "totals": totals, "servers": items, "warnings": warnings,
                    # No vulnerability scanner exists yet: said, not invented.
                    "vulnerabilities": {"available": False}}

        return answer(authorization, "Could not load the security state.", action, "security.events.view")

    # ------------------------------------------------------------------ agents and updates

    @app.get("/api/v1/viewer/agents")
    def viewer_agents(authorization: str | None = Header(default=None)):
        def action(cur, access):
            published = published_agent_version()
            cur.execute(
                """SELECT s.public_id, s.name, sa.agent_version, sa.agent_status, sa.last_heartbeat_at,
                          COALESCE(sa.last_heartbeat_at > NOW() - (%(online)s * INTERVAL '1 second'), FALSE),
                          sa.last_telemetry_at, sa.last_error, sa.metadata, sa.registered_at
                   FROM servers s LEFT JOIN server_agents sa ON sa.server_id = s.id
                   WHERE s.deleted_at IS NULL AND s.id = ANY(%(servers)s::bigint[]) ORDER BY s.name""",
                {"servers": visible_servers(access, "agents.view"), "online": AGENT_ONLINE_SECONDS},
            )
            agents = []
            for (public_id, name, version, status, heartbeat, online, telemetry, error, metadata,
                 registered) in cur.fetchall():
                agents.append({
                    "server_id": str(public_id), "server": name, "installed": status is not None,
                    "version": version or "", "status": status or "", "online": bool(online),
                    "last_heartbeat_at": _moment(heartbeat), "last_telemetry_at": _moment(telemetry),
                    "registered_at": _moment(registered), "last_error": error or None,
                    "modules": modules_of(metadata),
                    "update_available": update_available(version, published) if status else None,
                })
            return {"success": True, "published_version": published, "agents": agents}

        return answer(authorization, "Could not load agents.", action, "agents.view")

    @app.get("/api/v1/viewer/updates")
    def viewer_updates(days: int = Query(default=90, ge=1, le=366), authorization: str | None = Header(default=None)):
        """Versions installed now and the published one; when each agent changed its version."""

        def action(cur, access):
            published = published_agent_version()
            servers = visible_servers(access, "agents.view")
            cur.execute(
                """SELECT agent_version, COUNT(*) FROM server_agents
                   WHERE server_id = ANY(%(servers)s::bigint[]) AND agent_status NOT IN ('revoked')
                   GROUP BY agent_version ORDER BY agent_version""",
                {"servers": servers},
            )
            versions = [{"version": version or "", "agents": count,
                         "update_available": update_available(version, published)} for version, count in cur.fetchall()]
            # A change of the version in the heartbeats is an installed update.
            cur.execute(
                """SELECT s.public_id, s.name, h.previous, h.agent_version, h.received_at
                   FROM (SELECT agent_id, agent_version, received_at,
                                LAG(agent_version) OVER (PARTITION BY agent_id ORDER BY received_at) AS previous
                         FROM server_agent_heartbeats
                         WHERE received_at > NOW() - %(days)s * INTERVAL '1 day') h
                   JOIN server_agents sa ON sa.id = h.agent_id JOIN servers s ON s.id = sa.server_id
                   WHERE s.id = ANY(%(servers)s::bigint[]) AND h.previous IS NOT NULL
                     AND h.previous IS DISTINCT FROM h.agent_version
                   ORDER BY h.received_at DESC LIMIT 500""",
                {"servers": servers, "days": days},
            )
            history = [{"server_id": str(public_id), "server": name, "from": previous or "", "to": version or "",
                        "at": _moment(at),
                        "result": "updated" if _version_key(version) >= _version_key(previous) else "downgraded"}
                       for public_id, name, previous, version, at in cur.fetchall()]
            return {"success": True, "published_version": published, "versions": versions, "history": history}

        return answer(authorization, "Could not load updates.", action, "agents.view")

    # ------------------------------------------------------------------ people

    @app.get("/api/v1/viewer/administrators")
    def viewer_administrators(authorization: str | None = Header(default=None)):
        """Who is responsible for what the viewer sees."""

        def action(cur, access):
            cur.execute(RESPONSIBLE_QUERY)
            return {"success": True, "administrators": responsible_for(cur.fetchall(), access)}

        return answer(authorization, "Could not load administrators.", action)
