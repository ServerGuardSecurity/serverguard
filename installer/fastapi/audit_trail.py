#!/usr/bin/env python3
"""The audit log in the database: who did what, with which role and permission,
from where, in which request, and with what result.

Records are written through sg_audit_request (migration 1.10.0): the API can
add them but neither change nor delete them (triggers of audit_logs).

Refusals are recorded as well: every 403 answer of an administrator route
becomes an ``access.denied`` record with the reason the route gave. One person
leaves at most MAX_DENIALS of them in ten minutes, so that a client that
retries in a loop cannot fill the log.
"""

from __future__ import annotations

import contextvars
import logging
from collections.abc import Callable
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from audit_logger import request_id

logger = logging.getLogger("serverguard.audit_trail")

MAX_DENIALS = 30
# Routes whose refusals are not about administrator rights.
NOT_AUDITED = ("/api/v1/agents/", "/api/v1/auth/")

# Set for every request by the HTTP middleware of auth_api.py. A dict, so that
# routes running in the thread pool can fill it in (a context is copied there).
_request: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar("audit_request", default=None)


def begin(ip: str, user_agent: str, method: str, path: str) -> contextvars.Token:
    return _request.set({"ip": ip, "user_agent": user_agent[:512], "method": method, "path": path})


def end(token: contextvars.Token) -> None:
    _request.reset(token)


def current() -> dict[str, Any]:
    return _request.get() or {}


def note_refusal(code: str, permission: str | None = None) -> None:
    """Called by every refusal of rbac.py: the middleware records it."""
    found = _request.get()
    if found is not None:
        found["refused"] = code
        if permission:
            found["permission"] = permission


def note_permission(permission: str) -> None:
    found = _request.get()
    if found is not None:
        found["permission"] = permission


def _ip(value: str | None) -> str | None:
    import ipaddress

    try:
        return str(ipaddress.ip_address(value or ""))
    except ValueError:
        return None


def record(
    cur,
    actor: int | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    details: dict[str, Any] | None = None,
    *,
    result: str = "success",
    access: Any = None,
    permission: str | None = None,
) -> None:
    """One audit record, in the transaction of the change it describes."""
    context = current()
    full = {
        **(details or {}),
        "request_id": request_id.get(),
        **({"permission": permission or context.get("permission")} if (permission or context.get("permission")) else {}),
    }
    if access is not None:
        full["roles"] = access.role_codes()
        full.setdefault("username", access.username)
    cur.execute(
        "SELECT sg_audit_request(%s::bigint,%s,%s,%s,%s,%s,%s::inet,%s)",
        (actor, action, resource_type, resource_id, result, Jsonb(full), _ip(context.get("ip")),
         context.get("user_agent")),
    )


def record_denial(connect: Callable[[], Any], user_id: int, status: int) -> None:
    """After a refused request: what was asked, why it was refused."""
    context = current()
    path = context.get("path", "")
    if not path.startswith("/api/v1/") or path.startswith(NOT_AUDITED):
        return
    try:
        with connect() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT COUNT(*) FROM audit_logs WHERE actor_user_id=%s AND action='access.denied'
                   AND occurred_at > NOW() - INTERVAL '10 minutes'""",
                (user_id,),
            )
            if cur.fetchone()[0] >= MAX_DENIALS:
                return
            record(
                cur,
                user_id,
                "access.denied",
                "route",
                f"{context.get('method', '')} {path}"[:128],
                {"status": status, "reason": context.get("refused") or "not_permitted"},
                result="denied",
            )
    except (psycopg.Error, RuntimeError, OSError):
        logger.exception("A refusal was not recorded")  # it is refused nevertheless
