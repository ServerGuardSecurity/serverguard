#!/usr/bin/env python3
"""Administrator management for Super Administrators.

Endpoints:
  POST   /api/v1/admin/administrators/{public_id}/delete - delete an administrator
  DELETE /api/v1/admin/administrators/{public_id}        - delete an administrator
  POST   /api/v1/admin/administrators/{public_id}/access - replace access grants
  PUT    /api/v1/admin/administrators/{public_id}/access - replace access grants

POST variants exist because the client transport only supports GET and POST.
"""

import json
import logging
import uuid
from typing import Literal

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from notifications import record_event

logger = logging.getLogger("serverguard.admin_management")

SUPER_ADMIN_ROLE_CODE = "super_admin"


class AccessGrant(BaseModel):
    scope: Literal["global", "data_center", "network_zone", "server_group", "server"]
    target_id: str | None = None


class AccessUpdateRequest(BaseModel):
    access_grants: list[AccessGrant] = Field(default_factory=list, max_length=500)


def _parse_public_id(value: str) -> str | None:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def _load_target_for_update(cur, public_id: str):
    """Return (user_id, is_super_admin, username, role_code) or None if not found."""
    cur.execute(
        """SELECT u.id, u.is_super_admin, u.username,
                  (SELECT r.code FROM user_roles ur
                   JOIN roles r ON r.id = ur.role_id
                   WHERE ur.user_id = u.id
                   ORDER BY r.code LIMIT 1) AS role_code
        FROM users u
        WHERE u.public_id = %s AND u.deleted_at IS NULL
        LIMIT 1 FOR UPDATE""",
        (public_id,),
    )
    return cur.fetchone()


def _write_audit(cur, actor_id: int, action: str, target_public_id: str, details: dict) -> None:
    cur.execute(
        """INSERT INTO audit_logs
        (actor_user_id, action, resource_type, resource_id, result, details)
        VALUES (%s, %s, 'user', %s, 'success', %s::jsonb)""",
        (
            actor_id,
            action,
            target_public_id,
            json.dumps(details, ensure_ascii=False),
        ),
    )


def register_admin_management_routes(
    app: FastAPI,
    *,
    get_database_connection,
    require_super_admin,
    resolve_access_grants,
):
    """Register administrator management endpoints. Called from main.py."""

    def _delete_administrator(admin_public_id: str, authorization: str | None):
        creator, error_response = require_super_admin(authorization)
        if error_response is not None:
            return error_response

        public_id = _parse_public_id(admin_public_id)
        if public_id is None:
            return JSONResponse(
                status_code=400,
                content={"success": False, "message": "Invalid administrator id."},
            )

        try:
            with get_database_connection() as conn:
                with conn.cursor() as cur:
                    target = _load_target_for_update(cur, public_id)
                    if target is None:
                        return JSONResponse(
                            status_code=404,
                            content={"success": False, "message": "Administrator was not found."},
                        )

                    target_id, is_super, target_name, _role_code = target

                    if target_id == creator["id"]:
                        return JSONResponse(
                            status_code=409,
                            content={"success": False, "message": "You cannot delete your own account."},
                        )

                    if is_super:
                        cur.execute(
                            """SELECT COUNT(*) FROM users
                            WHERE is_super_admin = TRUE
                              AND is_active = TRUE
                              AND status = 'active'
                              AND deleted_at IS NULL
                              AND id <> %s""",
                            (target_id,),
                        )
                        if cur.fetchone()[0] == 0:
                            return JSONResponse(
                                status_code=409,
                                content={
                                    "success": False,
                                    "message": "The last Super Administrator cannot be deleted.",
                                },
                            )

                    cur.execute(
                        """UPDATE sessions
                        SET status = 'revoked',
                            revoked_at = NOW(),
                            revoked_by = %s,
                            revoke_reason = %s
                        WHERE user_id = %s AND status = 'active'""",
                        (creator["id"], "Administrator account deleted", target_id),
                    )

                    cur.execute(
                        "DELETE FROM admin_access_grants WHERE user_id = %s",
                        (target_id,),
                    )

                    cur.execute(
                        """UPDATE users
                        SET deleted_at = NOW(),
                            is_active = FALSE,
                            status = 'disabled',
                            updated_at = NOW()
                        WHERE id = %s""",
                        (target_id,),
                    )

                    _write_audit(
                        cur,
                        creator["id"],
                        "administrator.delete",
                        public_id,
                        {"target_user_id": target_id},
                    )
                    record_event(
                        cur, "administrator_deleted", "high", "Удалён администратор",
                        user_id=creator["id"],
                        details={"username": creator["username"], "administrator": target_name},
                    )

            return {"success": True, "message": "Administrator deleted."}

        except (psycopg.Error, RuntimeError, OSError, ValueError):
            logger.exception("Administrator delete failed")
            return JSONResponse(
                status_code=503,
                content={"success": False, "message": "Could not delete administrator."},
            )

    def _update_access(admin_public_id: str, data: AccessUpdateRequest, authorization: str | None):
        creator, error_response = require_super_admin(authorization)
        if error_response is not None:
            return error_response

        public_id = _parse_public_id(admin_public_id)
        if public_id is None:
            return JSONResponse(
                status_code=400,
                content={"success": False, "message": "Invalid administrator id."},
            )

        try:
            with get_database_connection() as conn:
                with conn.cursor() as cur:
                    target = _load_target_for_update(cur, public_id)
                    if target is None:
                        return JSONResponse(
                            status_code=404,
                            content={"success": False, "message": "Administrator was not found."},
                        )

                    target_id, is_super, target_name, role_code = target
                    role_code = role_code or ""

                    if is_super or role_code == SUPER_ADMIN_ROLE_CODE:
                        return JSONResponse(
                            status_code=409,
                            content={
                                "success": False,
                                "message": "Super Administrator always has full access and cannot be changed.",
                            },
                        )

                    if target_id == creator["id"]:
                        return JSONResponse(
                            status_code=409,
                            content={"success": False, "message": "You cannot change your own access."},
                        )

                    rows, grant_error = resolve_access_grants(
                        cur, data.access_grants, role_code
                    )
                    if grant_error:
                        return JSONResponse(
                            status_code=400,
                            content={"success": False, "message": grant_error},
                        )

                    cur.execute(
                        "DELETE FROM admin_access_grants WHERE user_id = %s",
                        (target_id,),
                    )

                    for scope_type, internal_id in rows:
                        cur.execute(
                            """INSERT INTO admin_access_grants
                            (user_id, scope_type, target_id, created_by)
                            VALUES (%s, %s, %s, %s)""",
                            (target_id, scope_type, internal_id, creator["id"]),
                        )

                    _write_audit(
                        cur,
                        creator["id"],
                        "administrator.access_update",
                        public_id,
                        {
                            "target_user_id": target_id,
                            "scopes": [scope for scope, _ in rows],
                        },
                    )
                    record_event(
                        cur, "administrator_access_changed", "medium", "Изменены права администратора",
                        user_id=creator["id"],
                        details={"username": creator["username"], "administrator": target_name},
                    )

            return {
                "success": True,
                "message": "Access updated.",
                "access": {
                    "global": any(scope == "global" for scope, _ in rows),
                    "grants_count": len(rows),
                },
            }

        except (psycopg.Error, RuntimeError, OSError, ValueError):
            logger.exception("Administrator access update failed")
            return JSONResponse(
                status_code=503,
                content={"success": False, "message": "Could not update access."},
            )

    @app.post("/api/v1/admin/administrators/{admin_public_id}/delete")
    def delete_administrator_post(
        admin_public_id: str,
        authorization: str | None = Header(default=None),
    ):
        return _delete_administrator(admin_public_id, authorization)

    @app.delete("/api/v1/admin/administrators/{admin_public_id}")
    def delete_administrator(
        admin_public_id: str,
        authorization: str | None = Header(default=None),
    ):
        return _delete_administrator(admin_public_id, authorization)

    @app.post("/api/v1/admin/administrators/{admin_public_id}/access")
    def update_access_post(
        admin_public_id: str,
        data: AccessUpdateRequest,
        authorization: str | None = Header(default=None),
    ):
        return _update_access(admin_public_id, data, authorization)

    @app.put("/api/v1/admin/administrators/{admin_public_id}/access")
    def update_administrator_access(
        admin_public_id: str,
        data: AccessUpdateRequest,
        authorization: str | None = Header(default=None),
    ):
        return _update_access(admin_public_id, data, authorization)