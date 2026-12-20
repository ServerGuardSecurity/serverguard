#!/usr/bin/env python3
"""Read-only API for administrators whose role is 'viewer'.

Returns the servers the viewer has access to, with their working state.
Only users whose primary role is 'viewer' may call this endpoint.
"""

import logging

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

logger = logging.getLogger("serverguard.viewer")

VIEWER_ROLE_CODE = "viewer"

# Сервер считается рабочим, если его статус "online" и последний сигнал
# получен не раньше, чем указанное количество минут назад.
STALE_AFTER_MINUTES = 5

# Тот же смысл доступа, что и в main.py: доступ к узлу включает всё, что внутри него.
SERVER_ACCESS_CONDITION = """(
    EXISTS (
        SELECT 1 FROM admin_access_grants a
        WHERE a.user_id = %(user_id)s AND (
            a.scope_type = 'global'
            OR (a.scope_type = 'server'       AND a.target_id = s.id)
            OR (a.scope_type = 'server_group' AND a.target_id = s.server_group_id)
            OR (a.scope_type = 'network_zone' AND a.target_id = s.network_zone_id)
            OR (a.scope_type = 'data_center'
                AND a.target_id IN (s.data_center_id, z.data_center_id))
        )
    )
)"""

VIEWER_SERVERS_QUERY = f"""
    SELECT s.public_id, s.name, s.hostname, s.server_type, s.criticality,
           s.status, s.last_seen_at, sa.agent_status,
           dc.name AS data_center_name,
           z.name AS network_zone_name,
           g.name AS server_group_name,
           (s.status = 'online'
            AND s.last_seen_at IS NOT NULL
            AND s.last_seen_at > NOW() - (%(stale_minutes)s * INTERVAL '1 minute')
           ) AS is_working
    FROM servers s
    LEFT JOIN network_zones z ON z.id = s.network_zone_id
    LEFT JOIN data_centers dc
        ON dc.id = COALESCE(s.data_center_id, z.data_center_id)
    LEFT JOIN server_groups g ON g.id = s.server_group_id
    LEFT JOIN server_agents sa ON sa.server_id = s.id
    WHERE s.deleted_at IS NULL
      AND {SERVER_ACCESS_CONDITION}
    ORDER BY dc.name NULLS LAST, z.name NULLS LAST, s.name
"""


def _load_user_role(cur, user_id: int):
    """Return (role_code, is_super_admin) or (None, False) if the account is not active."""
    cur.execute(
        """SELECT u.is_super_admin,
                  (SELECT r.code FROM user_roles ur
                   JOIN roles r ON r.id = ur.role_id
                   WHERE ur.user_id = u.id
                   ORDER BY r.code LIMIT 1)
        FROM users u
        WHERE u.id = %s
          AND u.is_active = TRUE
          AND u.status = 'active'
          AND u.deleted_at IS NULL
        LIMIT 1""",
        (user_id,),
    )
    row = cur.fetchone()
    if row is None:
        return None, False

    is_super, role_code = row
    return role_code or "", bool(is_super)


def register_viewer_routes(app: FastAPI, *, get_database_connection, verify_token):
    """Register viewer endpoints. Called from main.py."""

    @app.get("/api/v1/viewer/servers")
    def viewer_servers(authorization: str | None = Header(default=None)):
        """Servers the viewer may see, with their working state."""
        payload = verify_token(authorization)
        if payload is None:
            return JSONResponse(
                status_code=401,
                content={
                    "success": False,
                    "message": "Authentication token is missing or expired.",
                },
            )

        try:
            user_id = int(payload["sub"])
        except (KeyError, TypeError, ValueError):
            return JSONResponse(
                status_code=401,
                content={"success": False, "message": "Invalid authentication token."},
            )

        try:
            with get_database_connection() as conn:
                with conn.cursor() as cur:
                    role_code, is_super = _load_user_role(cur, user_id)

                    if role_code is None:
                        return JSONResponse(
                            status_code=401,
                            content={
                                "success": False,
                                "message": "User account is no longer active.",
                            },
                        )

                    if is_super or role_code != VIEWER_ROLE_CODE:
                        return JSONResponse(
                            status_code=403,
                            content={
                                "success": False,
                                "message": "This endpoint is available only for the viewer role.",
                            },
                        )

                    cur.execute(
                        VIEWER_SERVERS_QUERY,
                        {
                            "user_id": user_id,
                            "stale_minutes": STALE_AFTER_MINUTES,
                        },
                    )
                    rows = cur.fetchall()

        except (psycopg.Error, RuntimeError, OSError, ValueError):
            logger.exception("Viewer server list request failed")
            return JSONResponse(
                status_code=503,
                content={
                    "success": False,
                    "message": "Could not load servers.",
                },
            )

        servers = []
        for (
            public_id,
            name,
            hostname,
            server_type,
            criticality,
            status,
            last_seen_at,
            agent_status,
            data_center_name,
            network_zone_name,
            server_group_name,
            is_working,
        ) in rows:
            servers.append(
                {
                    "public_id": str(public_id),
                    "name": name,
                    "hostname": hostname or "",
                    "server_type": server_type,
                    "criticality": criticality,
                    "status": status,
                    "agent_status": agent_status or "",
                    "last_seen_at": last_seen_at.isoformat() if last_seen_at else None,
                    "data_center": data_center_name or "",
                    "network_zone": network_zone_name or "",
                    "server_group": server_group_name or "",
                    "is_working": bool(is_working),
                }
            )

        working = sum(1 for server in servers if server["is_working"])

        return {
            "success": True,
            "summary": {
                "total": len(servers),
                "working": working,
                "not_working": len(servers) - working,
            },
            "servers": servers,
        }
