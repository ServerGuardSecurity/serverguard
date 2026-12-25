#!/usr/bin/env python3
"""Read-only API for administrators whose role is 'viewer'.

Returns the servers the viewer has access to, with their working state, and
who is responsible for them. Only users whose primary role is 'viewer' may call
these endpoints.
"""

import logging

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

from infrastructure_api import build_access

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
                     AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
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


# Active administrators with their grants and the names of the granted nodes.
# No login, e-mail, address or session: a Viewer only needs to know whom to call.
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
        WHERE ur.user_id = u.id AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
        ORDER BY r.code LIMIT 1
    ) role ON TRUE
    LEFT JOIN admin_access_grants a ON a.user_id = u.id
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


def register_viewer_routes(app: FastAPI, *, get_database_connection, verify_token):
    """Register viewer endpoints. Called from main.py."""

    def answer(authorization: str | None, failure: str, action):
        """Run ``action(cursor, user_id)`` for a signed-in Viewer."""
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
            with get_database_connection() as conn, conn.cursor() as cur:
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

                return action(cur, user_id)

        except (psycopg.Error, RuntimeError, OSError, ValueError):
            logger.exception("Viewer request failed")
            return JSONResponse(
                status_code=503,
                content={"success": False, "message": failure},
            )

    @app.get("/api/v1/viewer/servers")
    def viewer_servers(authorization: str | None = Header(default=None)):
        """Servers the viewer may see, with their working state."""

        def action(cur, user_id):
            cur.execute(
                VIEWER_SERVERS_QUERY,
                {"user_id": user_id, "stale_minutes": STALE_AFTER_MINUTES},
            )
            return _server_list(cur.fetchall())

        return answer(authorization, "Could not load servers.", action)

    @app.get("/api/v1/viewer/administrators")
    def viewer_administrators(authorization: str | None = Header(default=None)):
        """Who is responsible for what the viewer sees."""

        def action(cur, user_id):
            access = build_access(cur, user_id, "", False)
            cur.execute(RESPONSIBLE_QUERY)
            return {"success": True, "administrators": responsible_for(cur.fetchall(), access)}

        return answer(authorization, "Could not load administrators.", action)


def _server_list(rows) -> dict:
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
