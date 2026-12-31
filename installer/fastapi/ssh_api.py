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

Stage 7 (1.15.0):
* the answer to POST /ssh/sessions names the bastion when the server or its
  network zone has one (route "bastion"): the Desktop jumps through it;
* POST /api/v1/ssh/certificates               certificates for the key of the Desktop, for minutes,
                                              for this session's server and login (and the bastion);
* GET  /api/v1/ssh/ca, /api/v1/ssh/ca/setup   the public key of the CA and the commands that make a
                                              server trust it (ssh.connect.privileged on the server);
* GET/POST/PATCH /api/v1/ssh/bastions, POST /api/v1/ssh/bastions/{id}/archive, PUT /api/v1/ssh/routes
                                              bastions and routes (ssh.bastions.manage).

With certificates the server itself refuses whoever Central did not sign for:
the heartbeat is then no longer the only control.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Query
from pydantic import BaseModel, Field

import audit_trail
import rbac
import ssh_ca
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


class CertificateRequest(BaseModel):
    session: UUID
    public_key: str = Field(min_length=20, max_length=2000)
    # A key of its own for the bastion (the Desktop makes one per hop); else the same key.
    bastion_public_key: str | None = Field(default=None, min_length=20, max_length=2000)


class BastionRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    host: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9.:_-]{1,255}$")
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z_][A-Za-z0-9._-]{0,127}$")
    host_key_fingerprint: str | None = Field(default=None, pattern=r"^SHA256:[A-Za-z0-9+/]{43}$")
    description: str | None = Field(default=None, max_length=2000)
    data_center: UUID | None = None
    network_zone: UUID | None = None


class RouteRequest(BaseModel):
    scope_type: Literal["server", "network_zone"]
    target_id: UUID
    bastion: UUID | None = None  # None: direct (or the bastion of the zone, for a server)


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

    def ca_directory() -> Path:
        from auth_api import load_database_config  # at call time: auth_api imports this module

        return ssh_ca.configured_directory(load_database_config)

    def ca_ready() -> bool:
        return (ca_directory() / "ca.key").is_file()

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
                    """SELECT s.id, s.name, COALESCE(host(s.management_ip), s.hostname), COALESCE(s.management_port, 22),
                              s.management_username, COALESCE(s.ssh_bastion_id, z.ssh_bastion_id)
                       FROM servers s JOIN network_zones z ON z.id = s.network_zone_id
                       WHERE s.public_id=%s AND s.deleted_at IS NULL""",
                    (str(data.server),),
                )
                row = cur.fetchone()
                if row is None:
                    raise Refused(404, "not_found", "Server was not found.")
                server_id, name, host, port, default_user, bastion_id = row
                bastion = None
                if bastion_id is not None:
                    cur.execute(
                        """SELECT id, public_id, name, host, port, username, host_key_fingerprint
                           FROM ssh_bastions WHERE id=%s AND archived_at IS NULL""",
                        (bastion_id,),
                    )
                    found = cur.fetchone()
                    if found is None:
                        raise Refused(409, "bastion_archived", "The bastion of this server is archived.")
                    bastion = {"id": str(found[1]), "name": found[2], "host": found[3], "port": found[4],
                               "username": found[5], "host_key_fingerprint": found[6]}
                decision = decide_session(access, server_id, data.login_user)
                if not host:
                    raise Refused(409, "no_address", "The server has no management address.")
                until = valid_until(access, decision)
                cur.execute("SELECT id FROM sessions WHERE public_id=%s", (payload["sid"],))
                session_row = cur.fetchone()
                cur.execute(
                    """INSERT INTO ssh_sessions (user_id, session_id, server_id, route, login_user, privileged,
                                                 client_ip, reason, valid_until, bastion_id)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING public_id""",
                    (access.user_id, session_row[0] if session_row else None, server_id,
                     "bastion" if bastion else "direct", data.login_user, data.login_user in PRIVILEGED_USERS,
                     audit_trail.current().get("ip"), (data.reason or "").strip() or None, until, bastion_id),
                )
                ident = cur.fetchone()[0]
                audit_trail.record(cur, access.user_id, "ssh.session.start", "server", str(data.server),
                                   access=access, permission="ssh.connect",
                                   details={"session": str(ident), "login_user": data.login_user, "server": name,
                                            "role": decision.role, "valid_until": _moment(until)})
            return {"session": {"id": str(ident), "host": host, "port": port, "login_user": data.login_user,
                                "server_name": name, "server_id": str(data.server), "default_user": default_user,
                                "route": "bastion" if bastion else "direct", "bastion": bastion,
                                "valid_until": _moment(until), "heartbeat_seconds": HEARTBEAT_SECONDS,
                                "certificates": ca_ready()}}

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
                # The account on the server and the address of the Desktop are connection
                # data: whoever only looks sees that a session took place, not how.
                own = user_id == access.user_id
                connection = own or access.allows("infrastructure.connection.view", "server", server_id)
                items.append({
                    "id": str(ident), "server": {"id": str(server_public), "name": server_name},
                    "administrator": username, "login_user": login_user if connection else None,
                    "privileged": privileged, "route": route,
                    "client_ip": client_ip if connection else None, "started_at": _moment(started_at), "last_seen_at": _moment(last_seen_at),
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

    # ------------------------------------------------------------------ certificates (stage 7)

    @app.post("/api/v1/ssh/certificates")
    def certificates(data: CertificateRequest, authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")

        def work():
            directory = ca_directory()
            try:
                user_key = ssh_ca.parse_user_key(data.public_key)
                bastion_key = ssh_ca.parse_user_key(data.bastion_public_key) if data.bastion_public_key else user_key
            except ssh_ca.CertificateError as error:
                raise Refused(422, "invalid_key", str(error)) from error
            with get_database_connection() as conn, conn.cursor() as cur:
                access = fresh_access(cur, payload)
                ident, server_id, login_user, ended_at, terminate_at, until = own_session(cur, access, data.session)
                if ended_at is not None or terminate_at is not None:
                    raise Refused(409, "session_ended", "The session has ended.")
                decision = decide_session(access, server_id, login_user)  # the access, decided again now
                now = datetime.now(UTC)
                ends = valid_until(access, decision) or now + ssh_ca.LIFETIME
                if until is not None:
                    ends = min(ends, until)
                cur.execute(
                    """SELECT v.public_id, b.id, b.public_id, b.username FROM ssh_sessions s
                       JOIN servers v ON v.id = s.server_id LEFT JOIN ssh_bastions b ON b.id = s.bastion_id
                       WHERE s.id=%s""",
                    (ident,),
                )
                server_public, bastion_id, bastion_public, bastion_user = cur.fetchone()
                fingerprint = ssh_ca.fingerprint(user_key)
                hops = [("server", server_id, [ssh_ca.principal_for_server(str(server_public), login_user)], True,
                         False, user_key)]
                if bastion_id is not None:
                    hops.append(("bastion", bastion_id,
                                 [ssh_ca.principal_for_bastion(str(bastion_public), bastion_user)], False, True,
                                 bastion_key))
                result = {}
                for kind, target, principals, pty, forwarding, hop_key in hops:
                    after, before = now - ssh_ca.CLOCK_SKEW, min(ends, now + ssh_ca.LIFETIME)
                    if before <= now:
                        raise Refused(403, "access_ended", "Your access to this server has ended.")
                    cur.execute(
                        """INSERT INTO ssh_certificates (user_id, ssh_session_id, server_id, bastion_id, principals,
                                                         key_fingerprint, valid_after, valid_before)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING serial""",
                        (access.user_id, ident, target if kind == "server" else None,
                         target if kind == "bastion" else None, principals, ssh_ca.fingerprint(hop_key), after, before),
                    )
                    serial = cur.fetchone()[0]
                    try:
                        line, _, _ = ssh_ca.sign(directory, hop_key, serial, f"{access.username}:{data.session}",
                                                 principals, before, pty=pty, port_forwarding=forwarding, now=now)
                    except ssh_ca.CertificateError as error:
                        raise Refused(503, "ca_not_configured", str(error)) from error
                    result[kind] = {"certificate": line, "serial": serial, "principals": principals,
                                    "valid_before": _moment(before)}
                    if kind == "server":
                        cur.execute("UPDATE ssh_sessions SET certificate_serial=%s WHERE id=%s", (serial, ident))
                audit_trail.record(cur, access.user_id, "ssh.certificate.issue", "ssh_session", str(data.session),
                                   access=access, permission="ssh.connect",
                                   details={"key": fingerprint,
                                            "serials": [item["serial"] for item in result.values()],
                                            "principals": [p for item in result.values() for p in item["principals"]]})
            return {"certificates": result}

        return answer(work)

    @app.get("/api/v1/ssh/ca")
    def certificate_authority(authorization: str | None = Header(default=None)):
        if verify_token(authorization) is None:
            return rbac.deny(401, "authentication_required")

        def work():
            try:
                key = ssh_ca.load_key(ca_directory())
            except ssh_ca.CertificateError as error:
                raise Refused(503, "ca_not_configured", str(error)) from error
            return {"public_key": ssh_ca.public_line(key), "fingerprint": ssh_ca.fingerprint(key.public_key()),
                    "lifetime_seconds": int(ssh_ca.LIFETIME.total_seconds())}

        return answer(work)

    @app.get("/api/v1/ssh/ca/setup")
    def certificate_setup(server: UUID, users: str = Query(min_length=1, max_length=500),
                          authorization: str | None = Header(default=None)):
        """The commands that make one server trust the CA, for these login users."""
        access, denied = authorize(authorization, "ssh.connect.privileged")
        if denied:
            return denied

        def work():
            logins = sorted({item.strip() for item in users.split(",") if item.strip()})
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT id FROM servers WHERE public_id=%s AND deleted_at IS NULL", (str(server),))
                row = cur.fetchone()
                if row is None or not access.allows("infrastructure.view", "server", row[0]):
                    raise Refused(404, "not_found", "Server was not found.")
                if not access.allows("ssh.connect.privileged", "server", row[0]):
                    raise Refused(403, "scope_denied", "You may not configure SSH of this server.")
            try:
                line = ssh_ca.public_line(ssh_ca.load_key(ca_directory()))
                script = ssh_ca.server_setup_script(
                    line, {login: [ssh_ca.principal_for_server(str(server), login)] for login in logins})
            except ssh_ca.CertificateError as error:
                raise Refused(422 if "user name" in str(error) else 503, "ca_not_configured", str(error)) from error
            return {"script": script, "principals": {login: ssh_ca.principal_for_server(str(server), login)
                                                     for login in logins}}

        return answer(work)

    # ------------------------------------------------------------------ bastions (stage 7)

    def place_of(cur, data_center: UUID | None, zone: UUID | None) -> tuple[int | None, int | None, str, int | None]:
        """(data center id, zone id, scope kind, scope id) of a bastion."""
        if zone is not None:
            cur.execute("SELECT id, data_center_id FROM network_zones WHERE public_id=%s AND deleted_at IS NULL",
                        (str(zone),))
            row = cur.fetchone()
            if row is None:
                raise Refused(404, "not_found", "Network zone was not found.")
            return row[1], row[0], "network_zone", row[0]
        if data_center is not None:
            cur.execute("SELECT id FROM data_centers WHERE public_id=%s AND deleted_at IS NULL", (str(data_center),))
            row = cur.fetchone()
            if row is None:
                raise Refused(404, "not_found", "Data center was not found.")
            return row[0], None, "data_center", row[0]
        return None, None, "global", None

    @app.get("/api/v1/ssh/bastions")
    def bastions(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "infrastructure.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT b.public_id, b.name, b.host, b.port, b.username, b.host_key_fingerprint, b.description,
                          b.data_center_id, b.network_zone_id, d.public_id, z.public_id
                   FROM ssh_bastions b LEFT JOIN data_centers d ON d.id = b.data_center_id
                   LEFT JOIN network_zones z ON z.id = b.network_zone_id
                   WHERE b.archived_at IS NULL ORDER BY b.name"""
            )
            rows = cur.fetchall()
        items = []
        for public_id, name, host, port, user, fingerprint, description, dc, zone, dc_public, zone_public in rows:
            kind, target = ("network_zone", zone) if zone else ("data_center", dc) if dc else ("global", None)
            if kind != "global" and not access.allows("infrastructure.view", kind, target):
                continue
            # How to reach the bastion is connection data: not for whoever only looks.
            reachable = access.allows("infrastructure.connection.view", kind, target)
            items.append({"id": str(public_id), "name": name, "host": host if reachable else None,
                          "port": port if reachable else None, "username": user if reachable else None,
                          "host_key_fingerprint": fingerprint if reachable else None,
                          "description": description or "",
                          "data_center": str(dc_public) if dc_public else None,
                          "network_zone": str(zone_public) if zone_public else None,
                          "can_manage": access.allows("ssh.bastions.manage", kind, target)})
        return {"success": True, "bastions": items}

    @app.post("/api/v1/ssh/bastions")
    def create_bastion(data: BastionRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "ssh.bastions.manage")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                dc, zone, kind, target = place_of(cur, data.data_center, data.network_zone)
                if not access.allows("ssh.bastions.manage", kind, target):
                    raise Refused(403, "scope_denied", "You may not add bastions here.")
                organization = None
                cur.execute("SELECT id FROM organizations WHERE deleted_at IS NULL ORDER BY id LIMIT 1")
                organization = cur.fetchone()[0]
                cur.execute(
                    """INSERT INTO ssh_bastions (organization_id, data_center_id, network_zone_id, name, host, port,
                                                 username, host_key_fingerprint, description, created_by)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING public_id""",
                    (organization, dc, zone, data.name.strip(), data.host, data.port, data.username,
                     data.host_key_fingerprint, (data.description or "").strip() or None, access.user_id),
                )
                ident = cur.fetchone()[0]
                audit_trail.record(cur, access.user_id, "ssh.bastion.create", "ssh_bastion", str(ident),
                                   access=access, details=data.model_dump(mode="json"))
            return {"bastion": str(ident)}

        return answer(work)

    def bastion_of(cur, access: rbac.Access, public_id: UUID):
        cur.execute(
            """SELECT id, data_center_id, network_zone_id FROM ssh_bastions WHERE public_id=%s AND archived_at IS NULL
               FOR UPDATE""",
            (str(public_id),),
        )
        row = cur.fetchone()
        if row is None:
            raise Refused(404, "not_found", "The bastion was not found.")
        kind, target = ("network_zone", row[2]) if row[2] else ("data_center", row[1]) if row[1] else ("global", None)
        if not access.allows("ssh.bastions.manage", kind, target):
            raise Refused(403, "scope_denied", "You may not change this bastion.")
        return row[0]

    @app.patch("/api/v1/ssh/bastions/{bastion_id}")
    def update_bastion(bastion_id: UUID, data: BastionRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "ssh.bastions.manage")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                ident = bastion_of(cur, access, bastion_id)
                dc, zone, kind, target = place_of(cur, data.data_center, data.network_zone)
                if not access.allows("ssh.bastions.manage", kind, target):
                    raise Refused(403, "scope_denied", "You may not move the bastion there.")
                cur.execute(
                    """UPDATE ssh_bastions SET name=%s, host=%s, port=%s, username=%s, host_key_fingerprint=%s,
                              description=%s, data_center_id=%s, network_zone_id=%s, updated_at=NOW() WHERE id=%s""",
                    (data.name.strip(), data.host, data.port, data.username, data.host_key_fingerprint,
                     (data.description or "").strip() or None, dc, zone, ident),
                )
                audit_trail.record(cur, access.user_id, "ssh.bastion.update", "ssh_bastion", str(bastion_id),
                                   access=access, details=data.model_dump(mode="json"))
            return {}

        return answer(work)

    @app.post("/api/v1/ssh/bastions/{bastion_id}/archive")
    def archive_bastion(bastion_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "ssh.bastions.manage")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                ident = bastion_of(cur, access, bastion_id)
                cur.execute("SELECT COUNT(*) FROM servers WHERE ssh_bastion_id=%s AND deleted_at IS NULL", (ident,))
                servers = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM network_zones WHERE ssh_bastion_id=%s AND deleted_at IS NULL",
                            (ident,))
                if servers or cur.fetchone()[0]:
                    raise Refused(409, "bastion_in_use", "Servers or networks still go through this bastion.")
                cur.execute("UPDATE ssh_bastions SET archived_at=NOW(), updated_at=NOW() WHERE id=%s", (ident,))
                audit_trail.record(cur, access.user_id, "ssh.bastion.archive", "ssh_bastion", str(bastion_id),
                                   access=access, details={"reason": data.reason.strip()})
            return {}

        return answer(work)

    @app.put("/api/v1/ssh/routes")
    def set_route(data: RouteRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "ssh.bastions.manage")
        if denied:
            return denied

        def work():
            table = "servers" if data.scope_type == "server" else "network_zones"
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(f"SELECT id FROM {table} WHERE public_id=%s AND deleted_at IS NULL", (str(data.target_id),))
                row = cur.fetchone()
                if row is None or not access.allows("infrastructure.view", data.scope_type, row[0]):
                    raise Refused(404, "not_found", "The object was not found.")
                if not access.allows("ssh.bastions.manage", data.scope_type, row[0]):
                    raise Refused(403, "scope_denied", "You may not change the SSH route here.")
                bastion = None
                if data.bastion is not None:
                    cur.execute("SELECT id FROM ssh_bastions WHERE public_id=%s AND archived_at IS NULL",
                                (str(data.bastion),))
                    found = cur.fetchone()
                    if found is None:
                        raise Refused(404, "not_found", "The bastion was not found.")
                    bastion = found[0]
                cur.execute(f"UPDATE {table} SET ssh_bastion_id=%s WHERE id=%s", (bastion, row[0]))
                audit_trail.record(cur, access.user_id, "ssh.route.set", data.scope_type, str(data.target_id),
                                   access=access, details={"bastion": str(data.bastion) if data.bastion else None})
            return {}

        return answer(work)
