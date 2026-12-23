#!/usr/bin/env python3
"""Sessions of signed-in users: issue, renew, list and revoke.

Every access token belongs to a row in ``sessions`` and stops working as soon
as that row is revoked. Clients that describe their device when signing in get
a short access token and a refresh token; older clients get one longer token
that can be revoked as well.

A refresh token works once. If a used one is presented again, it was copied,
so the whole session is revoked: Central cannot tell the owner from the thief.
Only hashes of refresh tokens are stored.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from typing import Any
from collections.abc import Callable
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from notifications import record_event

logger = logging.getLogger("serverguard.sessions")

ACCESS_TOKEN_SECONDS = 15 * 60
LEGACY_TOKEN_SECONDS = 60 * 60  # clients without refresh tokens
SESSION_HOURS = 12  # after that the password is needed again
CONFIRMATION_MINUTES = 10  # how long an entered password allows critical actions


class Device(BaseModel):
    """Shown in the list of sessions. Never used to decide about access."""

    name: str = Field(default="", max_length=255)
    operating_system: str = Field(default="", max_length=128)
    client_version: str = Field(default="", max_length=64)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=256)


class LogoutRequest(BaseModel):
    refresh_token: str | None = Field(default=None, max_length=256)


class RevokeAllRequest(BaseModel):
    include_current: bool = False


class ConfirmRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _clean(value: str) -> str | None:
    return value.replace("\x00", "").strip() or None


def _add_refresh_token(cur, session_id: int, family: UUID | None = None) -> tuple[int, str]:
    raw = secrets.token_urlsafe(48)
    cur.execute(
        """INSERT INTO session_refresh_tokens (session_id, token_hash, token_family, expires_at)
        SELECT id, %s, COALESCE(%s, gen_random_uuid()), expires_at FROM sessions WHERE id=%s
        RETURNING id""",
        (_hash(raw), family, session_id),
    )
    return cur.fetchone()[0], raw


def create_session(cur, user_id: int, device: Device | None, ip: str | None, user_agent: str) -> dict[str, Any]:
    """Start a session. With a device it is renewable, without one it is short."""
    cur.execute(
        """INSERT INTO sessions (user_id, device_name, operating_system, client_version, ip_address,
                                 user_agent, expires_at)
        VALUES (%s,%s,%s,%s,%s,%s, NOW() + make_interval(secs => %s))
        RETURNING id, public_id""",
        (
            user_id,
            _clean(device.name) if device else None,
            _clean(device.operating_system) if device else None,
            _clean(device.client_version) if device else None,
            ip,
            user_agent.replace("\x00", "")[:500],
            SESSION_HOURS * 3600 if device else LEGACY_TOKEN_SECONDS,
        ),
    )
    session_id, public_id = cur.fetchone()
    refresh_token = _add_refresh_token(cur, session_id)[1] if device else None
    return {
        "public_id": str(public_id),
        "refresh_token": refresh_token,
        "lifetime": ACCESS_TOKEN_SECONDS if device else LEGACY_TOKEN_SECONDS,
    }


def revoke_sessions(
    cur, user_id: int, revoked_by: int | None, reason: str, *, only: str | None = None, keep: str | None = None
) -> int:
    """Revoke sessions of one user: all, one (only) or all but one (keep)."""
    cur.execute(
        """UPDATE sessions SET status='revoked', revoked_at=NOW(), revoked_by=%(by)s, revoke_reason=%(reason)s
        WHERE user_id=%(user)s AND status='active'
          AND (%(only)s::uuid IS NULL OR public_id=%(only)s::uuid)
          AND (%(keep)s::uuid IS NULL OR public_id<>%(keep)s::uuid)
        RETURNING id""",
        {"user": user_id, "by": revoked_by, "reason": reason, "only": only, "keep": keep},
    )
    revoked = [row[0] for row in cur.fetchall()]
    if revoked:
        cur.execute(
            """UPDATE session_refresh_tokens SET revoked_at=NOW()
                    WHERE session_id=ANY(%s) AND revoked_at IS NULL""",
            (revoked,),
        )
    return len(revoked)


def renew(cur, raw_token: str, ip: str | None) -> dict[str, Any] | None:
    """Exchange a refresh token for the next one; None if it is not accepted.

    Does not raise for a reused token: the revocation has to be committed.
    """
    cur.execute(
        """SELECT t.id, t.token_family, t.consumed_at IS NOT NULL,
                  t.revoked_at IS NULL AND t.expires_at > NOW(),
                  s.id, s.public_id, s.status='active' AND s.expires_at > NOW(),
                  EXTRACT(EPOCH FROM s.expires_at - NOW())::bigint,
                  u.id, u.username, u.is_active AND u.status='active' AND u.deleted_at IS NULL
        FROM session_refresh_tokens t
        JOIN sessions s ON s.id=t.session_id
        JOIN users u ON u.id=s.user_id
        WHERE t.token_hash=%s FOR UPDATE OF t, s""",
        (_hash(raw_token),),
    )
    row = cur.fetchone()
    if row is None:
        return None
    (
        token_id,
        family,
        consumed,
        token_valid,
        session_id,
        public_id,
        session_valid,
        remaining,
        user_id,
        username,
        user_active,
    ) = row

    if consumed and session_valid:
        revoke_sessions(cur, user_id, None, "Refresh token reused", only=str(public_id))
        record_event(
            cur,
            "refresh_token_reused",
            "critical",
            "Повторно использован токен обновления: сессия завершена",
            user_id=user_id,
            ip=ip,
            details={"username": username},
        )
        logger.warning("Refresh token reuse: session %s revoked", public_id)
        return None
    if consumed or not token_valid or not session_valid or not user_active:
        return None

    new_id, raw = _add_refresh_token(cur, session_id, family)
    cur.execute("UPDATE session_refresh_tokens SET consumed_at=NOW(), replaced_by=%s WHERE id=%s", (new_id, token_id))
    cur.execute("UPDATE sessions SET last_activity_at=NOW() WHERE id=%s", (session_id,))
    return {
        "public_id": str(public_id),
        "refresh_token": raw,
        "user_id": user_id,
        "username": username,
        "lifetime": max(1, min(ACCESS_TOKEN_SECONDS, int(remaining))),
    }


def clean_up(cur) -> None:
    """Forget what is no longer needed. The sessions themselves stay for a while as history."""
    cur.execute("UPDATE sessions SET status='expired' WHERE status='active' AND expires_at <= NOW()")
    cur.execute("DELETE FROM session_refresh_tokens WHERE expires_at < NOW() - INTERVAL '7 days'")
    cur.execute("""DELETE FROM sessions s WHERE s.expires_at < NOW() - INTERVAL '90 days'
                AND NOT EXISTS (SELECT 1 FROM session_refresh_tokens t WHERE t.session_id=s.id)""")
    cur.execute("DELETE FROM login_attempts WHERE attempted_at < NOW() - INTERVAL '30 days'")


def list_sessions(cur, user_id: int, current: str | None) -> list[dict[str, Any]]:
    cur.execute(
        """SELECT public_id, device_name, operating_system, client_version, host(ip_address),
                  authenticated_at, last_activity_at, expires_at
        FROM sessions WHERE user_id=%s AND status='active' AND expires_at > NOW()
        ORDER BY last_activity_at DESC LIMIT 200""",
        (user_id,),
    )
    return [
        {
            "id": str(row[0]),
            "device": row[1] or "",
            "operating_system": row[2] or "",
            "client_version": row[3] or "",
            "ip": row[4],
            "authenticated_at": row[5].timestamp(),
            "last_activity_at": row[6].timestamp(),
            "expires_at": row[7].timestamp(),
            "current": str(row[0]) == current,
        }
        for row in cur.fetchall()
    ]


def register_session_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable[[], Any],
    verify_token: Callable[..., Any],
    require_super_admin: Callable[[str | None], tuple[Any, Any]],
    issue_token: Callable[[int, str, str, int], tuple[str, int]],
    check_password: Callable[..., bool | None],
    client_ip: Callable[[Request], str],
) -> None:
    def refuse(status: int, message: str, code: str | None = None):
        content: dict[str, Any] = {"success": False, "message": message}
        if code:
            content["code"] = code
        return JSONResponse(status_code=status, content=content)

    def signed_out():
        return refuse(401, "The session has ended. Sign in again.", "session_ended")

    @app.post("/api/v1/auth/refresh")
    def refresh(data: RefreshRequest, request: Request):
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                session = renew(cur, data.refresh_token, client_ip(request))
            if session is None:
                return signed_out()
            token, expires = issue_token(
                session["user_id"], session["username"], session["public_id"], session["lifetime"]
            )
        except (psycopg.Error, RuntimeError, OSError, ValueError):
            logger.exception("Session could not be renewed")
            return refuse(503, "Authentication service unavailable.")
        return {
            "success": True,
            "token": token,
            "token_type": "Bearer",
            "expires_at": expires,
            "expires_in": session["lifetime"],
            "refresh_token": session["refresh_token"],
        }

    @app.post("/api/v1/auth/logout")
    def logout(data: LogoutRequest | None = None, authorization: str | None = Header(default=None)):
        """Works with the access token or, if it has just expired, with the refresh token."""
        payload = verify_token(authorization, allow_password_change=True)
        with get_database_connection() as conn, conn.cursor() as cur:
            if payload is not None:
                owner = (int(payload["sub"]), payload["sid"])
            elif data is not None and data.refresh_token:
                cur.execute(
                    """SELECT s.user_id, s.public_id FROM session_refresh_tokens t
                            JOIN sessions s ON s.id=t.session_id WHERE t.token_hash=%s""",
                    (_hash(data.refresh_token),),
                )
                owner = cur.fetchone()
            else:
                owner = None
            if owner is None:
                return signed_out()
            revoke_sessions(cur, owner[0], owner[0], "Signed out", only=str(owner[1]))
        return {"success": True, "message": "Signed out."}

    @app.post("/api/v1/auth/confirm")
    def confirm(data: ConfirmRequest, request: Request, authorization: str | None = Header(default=None)):
        """Enter the password again before critical actions."""
        payload = verify_token(authorization)
        if payload is None:
            return signed_out()
        with get_database_connection() as conn, conn.cursor() as cur:
            correct = check_password(cur, int(payload["sub"]), data.password)
            if correct:
                cur.execute(
                    "UPDATE sessions SET confirmed_at=NOW() WHERE public_id=%s AND status='active'", (payload["sid"],)
                )
        if correct is None:
            return refuse(429, "Too many attempts. Try again later.")
        if not correct:
            return refuse(403, "The password is incorrect.", "wrong_password")
        return {"success": True, "valid_for_seconds": CONFIRMATION_MINUTES * 60}

    @app.get("/api/v1/auth/sessions")
    def own_sessions(authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return signed_out()
        with get_database_connection() as conn, conn.cursor() as cur:
            return {"success": True, "sessions": list_sessions(cur, int(payload["sub"]), payload["sid"])}

    @app.post("/api/v1/auth/sessions/revoke-all")
    def revoke_own_sessions(data: RevokeAllRequest, authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return signed_out()
        user_id = int(payload["sub"])
        with get_database_connection() as conn, conn.cursor() as cur:
            count = revoke_sessions(
                cur, user_id, user_id, "Ended by the user", keep=None if data.include_current else payload["sid"]
            )
            record_event(
                cur,
                "sessions_revoked",
                "info",
                "Завершены сессии пользователя",
                user_id=user_id,
                details={"username": payload["username"], "sessions": count},
            )
        return {"success": True, "revoked": count}

    @app.post("/api/v1/auth/sessions/{session_id}/revoke")
    def revoke_own_session(session_id: UUID, authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return signed_out()
        user_id = int(payload["sub"])
        with get_database_connection() as conn, conn.cursor() as cur:
            # The owner is part of the condition: a foreign session is "not found".
            if not revoke_sessions(cur, user_id, user_id, "Ended by the user", only=str(session_id)):
                return refuse(404, "The session was not found.")
        return {"success": True, "revoked": 1}

    # ---------------------------------------------------- Super Administrator

    def find_user(cur, public_id: UUID):
        cur.execute("SELECT id, username FROM users WHERE public_id=%s AND deleted_at IS NULL", (str(public_id),))
        return cur.fetchone()

    def revoke_for(admin_public_id: UUID, session_id: UUID | None, authorization: str | None):
        actor, denied = require_super_admin(authorization)
        if denied is not None:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            user = find_user(cur, admin_public_id)
            if user is None:
                return refuse(404, "Administrator was not found.")
            count = revoke_sessions(
                cur, user[0], actor["id"], "Ended by an administrator", only=str(session_id) if session_id else None
            )
            if session_id and not count:
                return refuse(404, "The session was not found.")
            record_event(
                cur,
                "sessions_revoked",
                "medium",
                "Завершены сессии администратора",
                user_id=actor["id"],
                details={"username": actor["username"], "administrator": user[1], "sessions": count},
            )
        return {"success": True, "revoked": count}

    @app.get("/api/v1/admin/administrators/{admin_public_id}/sessions")
    def administrator_sessions(admin_public_id: UUID, authorization: str | None = Header(default=None)):
        _, denied = require_super_admin(authorization)
        if denied is not None:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            user = find_user(cur, admin_public_id)
            if user is None:
                return refuse(404, "Administrator was not found.")
            return {"success": True, "sessions": list_sessions(cur, user[0], None)}

    @app.post("/api/v1/admin/administrators/{admin_public_id}/sessions/revoke-all")
    def revoke_administrator_sessions(admin_public_id: UUID, authorization: str | None = Header(default=None)):
        return revoke_for(admin_public_id, None, authorization)

    @app.post("/api/v1/admin/administrators/{admin_public_id}/sessions/{session_id}/revoke")
    def revoke_administrator_session(
        admin_public_id: UUID, session_id: UUID, authorization: str | None = Header(default=None)
    ):
        return revoke_for(admin_public_id, session_id, authorization)
