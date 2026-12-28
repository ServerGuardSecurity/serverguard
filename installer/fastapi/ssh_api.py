#!/usr/bin/env python3
"""SSH sessions of the Desktop (1.14.0, docs/access-control-stage6.md).

The Desktop connects to the server itself, directly (or through a bastion,
stage 7): no SSH traffic, password, key or terminal content passes Central or
the relay. Central decides and keeps the journal:

* POST /api/v1/ssh/sessions                  may I open a session? (ssh.connect on the server,
                                              ssh.connect.privileged for root)
* POST /api/v1/ssh/sessions/{id}/heartbeat   still allowed? (every minute; the access is decided again)
* POST /api/v1/ssh/sessions/{id}/end         the session ended
* GET  /api/v1/ssh/sessions                  the journal (ssh.sessions.view, servers in the access)
* POST /api/v1/ssh/sessions/{id}/terminate   ask the session to close (ssh.sessions.terminate)

A Desktop that does not obey the heartbeat is not stopped by this alone: the
server-side check is the SSH user certificate of stage 7.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Query
from pydantic import BaseModel, Field

import audit_trail
import rbac
from protected_operations import answer_refusal, refusal

logger = logging.getLogger("serverguard.ssh")

HEARTBEAT_SECONDS = 60
# A session not seen for this long is shown as lost (the Desktop died or lost the network).
LOST_AFTER_SECONDS = 5 * HEARTBEAT_SECONDS
PRIVILEGED_USERS = {"root"}


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.answer = rbac.deny(status, code, message)


class SessionRequest(BaseModel):
    server: UUID
    login_user: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z_][A-Za-z0-9._-]{0,127}$")
    reason: str | None = Field(default=None, max_length=1000)


class EndRequest(BaseModel):
    reason: Literal["closed", "disconnected", "access_ended", "terminated", "expired", "failed"] = "closed"
    bytes_in: int | None = Field(default=None, ge=0)
    bytes_out: int | None = Field(default=None, ge=0)


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


def _moment(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def valid_until(access: rbac.Access, decision) -> datetime | None:
    """The earliest end of what allowed the session: the role assignment and the binding."""
    ends = []
    if decision.binding is not None and decision.binding.expires_at is not None:
        ends.append(decision.binding.expires_at)
    for role in access.roles:
        if role.code == decision.role and role.expires_at is not None:
            ends.append(role.expires_at)
    return min(ends) if ends else None


def decide_session(access: rbac.Access, server_id: int, login_user: str):
    """The decision for a session, or a Refused."""
    decision = access.decide("ssh.connect", "server", server_id)
    if decision.allowed and login_user in PRIVILEGED_USERS:
        decision = access.decide("ssh.connect.privileged", "server", server_id)
    if not decision.allowed:
        if not access.allows("infrastructure.view", "server", server_id):
            raise Refused(404, "not_found", "Server was not found.")
        raise Refused(403, decision.code, rbac.MESSAGES.get(decision.code, decision.reason))
    return decision


def register_ssh_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def answer(work: Callable[[], dict]):
        try:
            return {"success": True, **work()}
        except Refused as refused:
            return refused.answer
        except psycopg.Error as error:
            found = refusal(error)
            if found:
                return answer_refusal(*found)
            logger.exception("SSH session request failed")
            return answer_refusal("unavailable", "SSH sessions are temporarily unavailable.")

    def fresh_access(cur, payload) -> rbac.Access:
        user = rbac.load_user(cur, int(payload["sub"]))
        if user is None:
            raise Refused(401, "account_inactive", "User is no longer active.")
        return rbac.build_access(cur, *user, confirmed=bool(payload.get("confirmed")))

    @app.post("/api/v1/ssh/sessions")
    def start_session(data: SessionRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "ssh.connect")
        if denied:
            return denied
        payload = verify_token(authorization)

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    """SELECT id, name, COALESCE(host(management_ip), hostname), COALESCE(management_port, 22),
                              management_username
                       FROM servers WHERE public_id=%s AND deleted_at IS NULL""",
                    (str(data.server),),
                )
                row = cur.fetchone()
                if row is None:
                    raise Refused(404, "not_found", "Server was not found.")
                server_id, name, host, port, default_user = row
                decision = decide_session(access, server_id, data.login_user)
                if not host:
                    raise Refused(409, "no_address", "The server has no management address.")
                until = valid_until(access, decision)
                cur.execute("SELECT id FROM sessions WHERE public_id=%s", (payload["sid"],))
                session_row = cur.fetchone()
                cur.execute(
                    """INSERT INTO ssh_sessions (user_id, session_id, server_id, route, login_user, privileged,
                                                 client_ip, reason, valid_until)
                       VALUES (%s,%s,%s,'direct',%s,%s,%s,%s,%s) RETURNING public_id""",
                    (access.user_id, session_row[0] if session_row else None, server_id, data.login_user,
                     data.login_user in PRIVILEGED_USERS, audit_trail.current().get("ip"),
                     (data.reason or "").strip() or None, until),
                )
                ident = cur.fetchone()[0]
                audit_trail.record(cur, access.user_id, "ssh.session.start", "server", str(data.server),
                                   access=access, permission="ssh.connect",
                                   details={"session": str(ident), "login_user": data.login_user, "server": name,
                                            "role": decision.role, "valid_until": _moment(until)})
            return {"session": {"id": str(ident), "host": host, "port": port, "login_user": data.login_user,
                                "server_name": name, "default_user": default_user, "route": "direct",
                                "valid_until": _moment(until), "heartbeat_seconds": HEARTBEAT_SECONDS}}

        return answer(work)

    def own_session(cur, access: rbac.Access, session_id: UUID):
        cur.execute(
            """SELECT id, server_id, login_user, ended_at, terminate_requested_at, valid_until
               FROM ssh_sessions WHERE public_id=%s AND user_id=%s FOR UPDATE""",
            (str(session_id), access.user_id),
        )
        row = cur.fetchone()
        if row is None:
            raise Refused(404, "not_found", "The session was not found.")
        return row

    @app.post("/api/v1/ssh/sessions/{session_id}/heartbeat")
    def heartbeat(session_id: UUID, authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                access = fresh_access(cur, payload)
                ident, server_id, login_user, ended_at, terminate_at, until = own_session(cur, access, session_id)
                if ended_at is not None:
                    return {"continue": False, "reason": "ended"}
                cur.execute("UPDATE ssh_sessions SET last_seen_at=NOW() WHERE id=%s", (ident,))
                if terminate_at is not None:
                    return {"continue": False, "reason": "terminated"}
                if until is not None and until <= datetime.now(UTC):
                    return {"continue": False, "reason": "expired"}
                try:
                    decision = decide_session(access, server_id, login_user)
                except Refused:
                    return {"continue": False, "reason": "access_ended"}
                now_until = valid_until(access, decision)
            return {"continue": True, "valid_until": _moment(now_until), "heartbeat_seconds": HEARTBEAT_SECONDS}

        return answer(work)

    @app.post("/api/v1/ssh/sessions/{session_id}/end")
    def end_session(session_id: UUID, data: EndRequest, authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                user = rbac.load_user(cur, int(payload["sub"]))
                if user is None:
                    raise Refused(401, "account_inactive", "User is no longer active.")
                access = rbac.Access(user[0], user[1], set(), full=False, roles=[])
                ident, _, login_user, ended_at, _, _ = own_session(cur, access, session_id)
                if ended_at is not None:
                    return {"already_ended": True}
                cur.execute(
                    """UPDATE ssh_sessions SET ended_at=NOW(), end_reason=%s, bytes_in=%s, bytes_out=%s,
                              last_seen_at=NOW() WHERE id=%s""",
                    (data.reason, data.bytes_in, data.bytes_out, ident),
                )
                audit_trail.record(cur, access.user_id, "ssh.session.end", "ssh_session", str(session_id),
                                   details={"reason": data.reason, "login_user": login_user,
                                            "bytes_in": data.bytes_in, "bytes_out": data.bytes_out})
            return {}

        return answer(work)

    @app.get("/api/v1/ssh/sessions")
    def journal(
        active: bool = False,
        server: UUID | None = None,
        limit: int = Query(default=200, ge=1, le=1000),
        authorization: str | None = Header(default=None),
    ):
        access, denied = authorize(authorization, "ssh.sessions.view")
        if denied:
            return denied

        def work():
            conditions, values = [], []
            if active:
                conditions.append("s.ended_at IS NULL")
            if server is not None:
                conditions.append("v.public_id = %s")
                values.append(str(server))
            where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    f"""SELECT s.public_id, s.server_id, v.public_id, v.name, u.username, s.login_user, s.privileged,
                               s.route, host(s.client_ip), s.started_at, s.last_seen_at, s.valid_until, s.ended_at,
                               s.end_reason, s.bytes_in, s.bytes_out, s.terminate_requested_at, s.user_id
                        FROM ssh_sessions s JOIN servers v ON v.id = s.server_id JOIN users u ON u.id = s.user_id
                        {where} ORDER BY s.started_at DESC LIMIT %s""",
                    (*values, limit),
                )
                rows = cur.fetchall()
            now = datetime.now(UTC)
            items = []
            for (ident, server_id, server_public, server_name, username, login_user, privileged, route, client_ip,
                 started_at, last_seen_at, until, ended_at, end_reason, bytes_in, bytes_out, terminate_at,
                 user_id) in rows:
                if user_id != access.user_id and not access.allows("ssh.sessions.view", "server", server_id):
                    continue
                state = ("ended" if ended_at else "terminating" if terminate_at
                         else "lost" if (now - last_seen_at).total_seconds() > LOST_AFTER_SECONDS else "active")
                items.append({
                    "id": str(ident), "server": {"id": str(server_public), "name": server_name},
                    "administrator": username, "login_user": login_user, "privileged": privileged, "route": route,
                    "client_ip": client_ip, "started_at": _moment(started_at), "last_seen_at": _moment(last_seen_at),
                    "valid_until": _moment(until), "ended_at": _moment(ended_at), "end_reason": end_reason,
                    "bytes_in": bytes_in, "bytes_out": bytes_out, "state": state,
                    "can_terminate": ended_at is None and terminate_at is None
                    and access.allows("ssh.sessions.terminate", "server", server_id),
                })
            return {"sessions": items}

        return answer(work)

    @app.post("/api/v1/ssh/sessions/{session_id}/terminate")
    def terminate(session_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "ssh.sessions.terminate")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    """SELECT id, server_id, ended_at, terminate_requested_at, user_id
                       FROM ssh_sessions WHERE public_id=%s FOR UPDATE""",
                    (str(session_id),),
                )
                row = cur.fetchone()
                if row is None or not access.allows("ssh.sessions.view", "server", row[1]):
                    raise Refused(404, "not_found", "The session was not found.")
                ident, server_id, ended_at, terminate_at, owner = row
                if not access.allows("ssh.sessions.terminate", "server", server_id):
                    raise Refused(403, "scope_denied", "You may not end sessions on this server.")
                if ended_at is not None or terminate_at is not None:
                    raise Refused(409, "already_ended", "The session has already ended or is ending.")
                cur.execute(
                    """UPDATE ssh_sessions SET terminate_requested_at=NOW(), terminated_by=%s, terminate_reason=%s
                       WHERE id=%s""",
                    (access.user_id, data.reason.strip(), ident),
                )
                audit_trail.record(cur, access.user_id, "ssh.session.terminate", "ssh_session", str(session_id),
                                   access=access, details={"reason": data.reason.strip(), "owner": owner})
            return {}

        return answer(work)
