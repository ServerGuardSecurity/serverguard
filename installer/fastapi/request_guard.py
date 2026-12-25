#!/usr/bin/env python3
"""Protection of changing requests, applied before the routes run.

* ``Idempotency-Key``: a request with the same key is carried out only once.
  The answer itself is not stored, because it may contain one-time secrets.
* A Viewer only looks: of the changing requests, only those about their own
  sign-in and messages are accepted. A new route is refused until listed.
* The actions in operation_policy.py need a recently entered password
  (POST /api/v1/auth/confirm) and a key. Signing in does not count, and there is
  no exception for old clients: anybody can pretend to be one.

Agents and the authentication routes have their own protection from the last two.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from collections.abc import Callable

import psycopg
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from operation_policy import route_action

logger = logging.getLogger("serverguard.guard")

KEY_PATTERN = re.compile(r"[A-Za-z0-9_-]{16,128}")
UNGUARDED = ("/api/v1/agents/", "/api/v1/auth/")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# The changing requests a Viewer may send. Acknowledging a critical message is
# deliberately not here: it is an action of whoever handles the alarm.
VIEWER_ALLOWED = re.compile(
    r"/api/v1/(agents|auth)/.*"  # agents have their own tokens; auth is about the caller alone
    r"|/api/v1/notifications/(push|push/confirm|preferences)"
    r"|/api/v1/(admin/)?notifications/(read-all|[^/]+/read)"
)
# A viewer role that has expired still allows nothing: it must not open the way.
READ_ONLY_USER = """SELECT NOT u.is_super_admin
        AND EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                    WHERE ur.user_id=u.id AND LOWER(r.code)='viewer')
        AND NOT EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                        WHERE ur.user_id=u.id AND LOWER(r.code)<>'viewer'
                          AND (ur.expires_at IS NULL OR ur.expires_at > NOW()))
    FROM users u WHERE u.id=%s"""


def is_critical(method: str, path: str) -> bool:
    return route_action(method, path) is not None


def _refuse(status: int, code: str, message: str):
    return JSONResponse(status_code=status, content={"success": False, "code": code, "message": message})


def clean_up(cur) -> None:
    # Longer than a session lives: after that the request is refused anyway.
    cur.execute("DELETE FROM idempotency_keys WHERE created_at < NOW() - INTERVAL '2 days'")


def register_request_guard(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    def refuse_viewer(authorization: str | None):
        """The refusal for a Viewer, or None for everybody else."""
        payload = verify_token(authorization)
        if payload is None:
            return None  # the route answers 401
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(READ_ONLY_USER, (int(payload["sub"]),))
                row = cur.fetchone()
        except (psycopg.Error, RuntimeError, OSError):
            logger.exception("The role could not be checked")
            return _refuse(503, "unavailable", "The service is temporarily unavailable.")
        if row and row[0]:
            return _refuse(403, "not_permitted", "Your role does not permit this action.")
        return None

    def check(method: str, path: str, key: str | None, authorization: str | None):
        """Return (refusal or None, user id if the key was taken)."""
        payload = verify_token(authorization)
        if payload is None:
            return None, None  # the route answers 401
        if is_critical(method, path):
            if key is None:
                return _refuse(400, "idempotency_key_required", "The Idempotency-Key header is required."), None
            if not payload["confirmed"]:
                return _refuse(403, "confirmation_required", "Enter your password to confirm this action."), None
        if key is None:
            return None, None
        if not KEY_PATTERN.fullmatch(key):
            return _refuse(400, "invalid_idempotency_key", "The Idempotency-Key header is invalid."), None
        user_id = int(payload["sub"])
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO idempotency_keys (user_id, key) VALUES (%s,%s)
                            ON CONFLICT DO NOTHING RETURNING user_id""",
                    (user_id, key),
                )
                taken = cur.fetchone() is not None
        except psycopg.errors.UndefinedTable:
            return _refuse(
                503, "database_outdated", "The database is not updated to 1.6.0. Run migrate.py on Central."
            ), None
        except (psycopg.Error, RuntimeError, OSError):
            logger.exception("Idempotency key could not be stored")
            return _refuse(503, "unavailable", "The service is temporarily unavailable."), None
        if not taken:
            return _refuse(409, "duplicate_request", "This request has already been carried out."), None
        return None, user_id

    def release(user_id: int, key: str) -> None:
        """The action failed and changed nothing: it may be tried again."""
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("DELETE FROM idempotency_keys WHERE user_id=%s AND key=%s", (user_id, key))
        except (psycopg.Error, RuntimeError, OSError):
            logger.exception("Idempotency key could not be released")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        key = request.headers.get("idempotency-key")
        if request.method not in SAFE_METHODS and not VIEWER_ALLOWED.fullmatch(path):
            refusal = await run_in_threadpool(refuse_viewer, request.headers.get("authorization"))
            if refusal is not None:
                return refusal
        if (
            request.method in SAFE_METHODS
            or path.startswith(UNGUARDED)
            or (key is None and not is_critical(request.method, path))
        ):
            return await call_next(request)

        refusal, user_id = await run_in_threadpool(
            check, request.method, path, key, request.headers.get("authorization")
        )
        if refusal is not None:
            return refusal
        try:
            response = await call_next(request)
        except Exception:
            if user_id is not None:
                await run_in_threadpool(release, user_id, key)
            raise
        if user_id is not None and response.status_code >= 400:
            await run_in_threadpool(release, user_id, key)
        return response
