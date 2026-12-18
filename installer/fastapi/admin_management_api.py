#!/usr/bin/env python3
"""Administrator management for Super Administrators.

Endpoints:
  POST   /api/v1/admin/administrators/{public_id}/delete - delete an administrator
  DELETE /api/v1/admin/administrators/{public_id}        - delete an administrator
  POST   /api/v1/admin/administrators/{public_id}/access - replace access grants
  PUT    /api/v1/admin/administrators/{public_id}/access - replace access grants
  POST   /api/v1/admin/administrators/{public_id}/invitation - new link for an
         administrator who has not registered yet; the old one stops working

POST variants exist because the client transport only supports GET and POST.
"""

import hashlib
import json
import logging
import secrets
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


class InvitationRecreateRequest(BaseModel):
    expires_in_minutes: int | None = Field(default=15)  # None: no expiration


def describe_registration(must_change_password, created_at, invited_at, expires_at, expired, used_at) -> dict:
    """Whether the administrator has already registered, and if not, why.

    Choosing an own password is the last step of the registration.
    """
    if not must_change_password:
        state = "registered"
    elif invited_at is None:
        state = "no_link"
    else:
        state = "expired" if expired else "waiting"
    times = {"created_at": created_at, "invited_at": invited_at, "expires_at": expires_at, "registered_at": used_at}
    return {"state": state, **{key: value.timestamp() if value else None for key, value in times.items()}}


def load_registrations(cur, user_id: int | None = None) -> dict[int, dict]:
    """Registration of all administrators or of one, by the internal user id."""
    cur.execute(
        """SELECT u.id, u.must_change_password, u.created_at,
                  i.created_at, i.expires_at, i.expires_at <= NOW(), i.used_at
        FROM users u
        LEFT JOIN LATERAL (
            SELECT created_at, expires_at, used_at FROM admin_invitations
            WHERE user_id = u.id AND revoked_at IS NULL
            ORDER BY id DESC LIMIT 1
        ) i ON TRUE
        WHERE u.deleted_at IS NULL
          AND (%(user)s::bigint IS NULL OR u.id = %(user)s::bigint)""",
        {"user": user_id},
    )
    return {row[0]: describe_registration(*row[1:]) for row in cur.fetchall()}


def replace_invitation(cur, user_id: int, creator_id: int, token_hash: str, password_hash: str,
                       expires_in_minutes: int | None) -> None:
    """Make the old links and the old temporary password useless and store new ones."""
    cur.execute(
        """UPDATE admin_invitations SET revoked_at = NOW()
        WHERE user_id = %s AND used_at IS NULL AND revoked_at IS NULL""",
        (user_id,),
    )
    cur.execute(
        """UPDATE users
        SET password_hash = %s, failed_login_count = 0, locked_until = NULL, updated_at = NOW()
        WHERE id = %s""",
        (password_hash, user_id),
    )
    cur.execute(
        """INSERT INTO admin_invitations (user_id, created_by, token_hash, expires_at)
        VALUES (%s, %s, %s, NOW() + make_interval(mins => %s::int))""",
        (user_id, creator_id, token_hash, expires_in_minutes),
    )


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
    hash_password,
    invitation_expiry_options,
    create_invitation_link,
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

    @app.post("/api/v1/admin/administrators/{admin_public_id}/invitation")
    def recreate_invitation(
        admin_public_id: str,
        data: InvitationRecreateRequest,
        authorization: str | None = Header(default=None),
    ):
        creator, error_response = require_super_admin(authorization)
        if error_response is not None:
            return error_response

        def refuse(status: int, message: str):
            return JSONResponse(status_code=status, content={"success": False, "message": message})

        public_id = _parse_public_id(admin_public_id)
        if public_id is None:
            return refuse(400, "Invalid administrator id.")
        if data.expires_in_minutes is not None and data.expires_in_minutes not in invitation_expiry_options:
            return refuse(422, "Unsupported invitation expiration value.")

        token = secrets.token_urlsafe(32)
        temporary_password = secrets.token_urlsafe(15)
        try:
            link = create_invitation_link(token)
            with get_database_connection() as conn:
                with conn.cursor() as cur:
                    if _load_target_for_update(cur, public_id) is None:
                        return refuse(404, "Administrator was not found.")
                    cur.execute(
                        """SELECT u.id, u.username, u.first_name, u.last_name, u.email,
                                  u.must_change_password, u.is_active AND u.status = 'active',
                                  (SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
                                   WHERE ur.user_id = u.id ORDER BY r.code LIMIT 1)
                        FROM users u WHERE u.public_id = %s AND u.deleted_at IS NULL""",
                        (public_id,),
                    )
                    user_id, username, first, last, email, not_registered, active, role_name = cur.fetchone()
                    if not not_registered:
                        return refuse(409, "The administrator has already registered. A new link is not needed.")
                    if not active:
                        return refuse(409, "The account is disabled.")

                    replace_invitation(
                        cur, user_id, creator["id"], hashlib.sha256(token.encode("utf-8")).hexdigest(),
                        hash_password(temporary_password), data.expires_in_minutes,
                    )
                    _write_audit(
                        cur, creator["id"], "administrator.invitation_recreate", public_id,
                        {"target_user_id": user_id, "expires_in_minutes": data.expires_in_minutes},
                    )
                    record_event(
                        cur, "invitation_recreated", "medium", "Создана новая ссылка приглашения",
                        user_id=creator["id"],
                        details={"username": creator["username"], "administrator": username},
                    )

            return {
                "success": True,
                "message": "A new invitation was created. The previous link no longer works.",
                "administrator": {
                    "public_id": public_id,
                    "username": username,
                    "first_name": first or "",
                    "last_name": last or "",
                    "email": email or "",
                    "role_name": role_name or "",
                },
                "temporary_password": temporary_password,
                "invitation": {"link": link, "expires_in_minutes": data.expires_in_minutes, "single_use": True},
            }

        except (psycopg.Error, RuntimeError, OSError, ValueError):
            logger.exception("Invitation could not be recreated")
            return refuse(503, "Could not create a new invitation.")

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