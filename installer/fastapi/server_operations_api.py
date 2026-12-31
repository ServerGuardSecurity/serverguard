#!/usr/bin/env python3
"""Administrative operations on servers (stage 9) and databases (stage 10).

* GET  /api/v1/servers/{server}/operations        what this administrator may run there
* POST /api/v1/servers/{server}/operations        allow one run: Central makes the exact command
* POST /api/v1/operation-runs/{run}/certificate   an SSH certificate for minutes whose force-command
                                                  is that command (and one for the bastion)
* POST /api/v1/operation-runs/{run}/result        the exit code and the end of the output
* GET  /api/v1/operation-runs                     the journal (servers.operations.view, in the access)
* POST /api/v1/operation-runs/{run}/approve|reject  a second administrator (stage 11)

Runs that need approval wait in pending_approval; nobody approves their own.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Query
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

import audit_trail
import rbac
import server_operations as catalog
import ssh_ca
from protected_operations import answer_refusal, refusal

logger = logging.getLogger("serverguard.operations")

RUN_LIFETIME = timedelta(minutes=10)
APPROVAL_LIFETIME = timedelta(hours=24)


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.answer = rbac.deny(status, code, message)


class RunRequest(BaseModel):
    operation: str = Field(min_length=1, max_length=64)
    parameters: dict[str, Any] = Field(default_factory=dict)
    login_user: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z_][A-Za-z0-9._-]{0,127}$")
    reason: str | None = Field(default=None, max_length=1000)


class CertificateRequest(BaseModel):
    public_key: str = Field(min_length=20, max_length=2000)
    bastion_public_key: str | None = Field(default=None, min_length=20, max_length=2000)


class ResultRequest(BaseModel):
    exit_code: int = Field(ge=-1, le=255)
    output: str = Field(default="", max_length=200000)


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


def _moment(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def register_server_operation_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def ca_directory() -> Path:
        from auth_api import load_database_config

        return ssh_ca.configured_directory(load_database_config)

    def answer(work: Callable[[], dict]):
        try:
            return {"success": True, **work()}
        except Refused as refused:
            return refused.answer
        except psycopg.Error as error:
            found = refusal(error)
            if found:
                return answer_refusal(*found)
            logger.exception("Operation request failed")
            return answer_refusal("unavailable", "Operations are temporarily unavailable.")

    def caller(cur, authorization: str | None):
        payload = verify_token(authorization)
        if payload is None:
            raise Refused(401, "authentication_required", "Authentication token is missing or expired.")
        user = rbac.load_user(cur, int(payload["sub"]))
        if user is None:
            raise Refused(401, "account_inactive", "User is no longer active.")
        return rbac.build_access(cur, *user, confirmed=bool(payload.get("confirmed"))), payload

    def server_of(cur, access: rbac.Access, public_id: UUID):
        cur.execute(
            """SELECT s.id, s.name, COALESCE(host(s.management_ip), s.hostname), COALESCE(s.management_port, 22),
                      COALESCE(s.ssh_bastion_id, z.ssh_bastion_id)
               FROM servers s JOIN network_zones z ON z.id = s.network_zone_id
               WHERE s.public_id=%s AND s.deleted_at IS NULL""",
            (str(public_id),),
        )
        row = cur.fetchone()
        if row is None or not access.allows("infrastructure.view", "server", row[0]):
            raise Refused(404, "not_found", "Server was not found.")
        return row

    def bastion_of(cur, bastion_id: int | None) -> dict | None:
        if bastion_id is None:
            return None
        cur.execute("""SELECT public_id, name, host, port, username, host_key_fingerprint FROM ssh_bastions
                       WHERE id=%s AND archived_at IS NULL""", (bastion_id,))
        row = cur.fetchone()
        if row is None:
            raise Refused(409, "bastion_archived", "The bastion of this server is archived.")
        return {"id": str(row[0]), "name": row[1], "host": row[2], "port": row[3], "username": row[4],
                "host_key_fingerprint": row[5]}

    def node_of(cur, operation: catalog.Operation, server_id: int, parameters: dict) -> tuple[str, Any]:
        """Where the run is decided: the server, or the database on it (stage 10)."""
        if operation.level == "server" or "database" not in parameters:
            return ("server", server_id)
        try:
            with cur.connection.transaction():  # a savepoint: a missing table must not end the transaction
                cur.execute(
                    """SELECT o.id FROM managed_database_objects o
                       JOIN managed_databases d ON d.id = o.managed_database_id
                       WHERE d.server_id=%s AND o.kind='database' AND o.name=%s AND o.deleted_at IS NULL
                         AND d.deleted_at IS NULL LIMIT 1""",
                    (server_id, parameters["database"]),
                )
                row = cur.fetchone()
        except psycopg.errors.UndefinedTable:
            return ("server", server_id)  # before 1.17.0 the server stands for its databases
        return ("database", row[0]) if row else ("server", server_id)

    @app.get("/api/v1/servers/{server_id}/operations")
    def operations(server_id: UUID, authorization: str | None = Header(default=None)):
        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                access, _ = caller(cur, authorization)
                server = server_of(cur, access, server_id)
            return {"operations": [catalog.describe(op) | {"allowed": access.allows(op.permission, "server", server[0])}
                                   for op in catalog.OPERATIONS.values()]}

        return answer(work)

    @app.post("/api/v1/servers/{server_id}/operations")
    def request_run(server_id: UUID, data: RunRequest, authorization: str | None = Header(default=None)):
        def work():
            operation = catalog.OPERATIONS.get(data.operation)
            if operation is None:
                raise Refused(404, "unknown_operation", "This operation does not exist.")
            try:
                parameters = catalog.checked_parameters(operation, data.parameters)
                command = catalog.render(operation, parameters, data.login_user)
            except catalog.OperationError as error:
                raise Refused(422, "invalid_parameters", str(error)) from error
            with get_database_connection() as conn, conn.cursor() as cur:
                access, payload = caller(cur, authorization)
                server = server_of(cur, access, server_id)
                node = node_of(cur, operation, server[0], parameters)
                decision = access.decide(operation.permission, *node)
                if not decision.allowed:
                    raise Refused(403, decision.code, rbac.MESSAGES.get(decision.code, decision.reason))
                if operation.confirm and not payload.get("confirmed"):
                    audit_trail.note_refusal("confirmation_required")
                    raise Refused(403, "confirmation_required", "Enter your password again for this operation.")
                bastion = bastion_of(cur, server[4])
                now = datetime.now(UTC)
                status = "pending_approval" if operation.approval else "authorized"
                cur.execute(
                    """INSERT INTO server_operation_runs (user_id, server_id, operation, permission, parameters,
                                                          login_user, command, status, reason, expires_at)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING public_id""",
                    (access.user_id, server[0], operation.code, operation.permission, Jsonb(parameters),
                     data.login_user, command, status, (data.reason or "").strip() or None,
                     now + (APPROVAL_LIFETIME if operation.approval else RUN_LIFETIME)),
                )
                run = cur.fetchone()[0]
                audit_trail.record(cur, access.user_id, "server.operation.request", "server", str(server_id),
                                   access=access, permission=operation.permission,
                                   details={"run": str(run), "operation": operation.code, "status": status,
                                            "command": command, "login_user": data.login_user})
            return {"run": {"id": str(run), "status": status, "command": command, "operation": operation.code,
                            "stdin": parameters.get(operation.stdin) if operation.stdin else None,
                            "host": server[2], "port": server[3], "login_user": data.login_user,
                            "server_name": server[1], "bastion": bastion,
                            "certificates": (ca_directory() / "ca.key").is_file()}}

        return answer(work)

    def own_run(cur, access: rbac.Access, run_id: UUID, lock: bool = True):
        cur.execute(
            f"""SELECT r.id, r.server_id, r.operation, r.permission, r.parameters, r.login_user, r.command, r.status,
                       r.expires_at, v.public_id, COALESCE(v.ssh_bastion_id, z.ssh_bastion_id), r.user_id
                FROM server_operation_runs r JOIN servers v ON v.id = r.server_id
                JOIN network_zones z ON z.id = v.network_zone_id
                WHERE r.public_id=%s {'FOR UPDATE OF r' if lock else ''}""",
            (str(run_id),),
        )
        row = cur.fetchone()
        if row is None:
            raise Refused(404, "not_found", "The run was not found.")
        return row

    @app.post("/api/v1/operation-runs/{run_id}/certificate")
    def run_certificate(run_id: UUID, data: CertificateRequest, authorization: str | None = Header(default=None)):
        def work():
            try:
                key = ssh_ca.parse_user_key(data.public_key)
                bastion_key = ssh_ca.parse_user_key(data.bastion_public_key) if data.bastion_public_key else key
            except ssh_ca.CertificateError as error:
                raise Refused(422, "invalid_key", str(error)) from error
            with get_database_connection() as conn, conn.cursor() as cur:
                access, _ = caller(cur, authorization)
                (ident, server_id, operation_code, permission, parameters, login, command, status, expires_at,
                 server_public, bastion_id, owner) = own_run(cur, access, run_id)
                if owner != access.user_id:
                    raise Refused(404, "not_found", "The run was not found.")
                if status != "authorized" or expires_at <= datetime.now(UTC):
                    raise Refused(409, "run_not_ready", "This run is not allowed to start (finished, expired, or "
                                                        "waiting for approval).")
                operation = catalog.OPERATIONS[operation_code]
                node = node_of(cur, operation, server_id, parameters)
                if not access.allows(permission, *node):  # decided again: the access may have ended
                    raise Refused(403, "access_ended", "Your access to this operation has ended.")
                now = datetime.now(UTC)
                before = min(expires_at, now + ssh_ca.LIFETIME)
                hops = [("server", server_id, ssh_ca.principal_for_server(str(server_public), login), key, command)]
                if bastion_id is not None:
                    cur.execute("SELECT public_id, username FROM ssh_bastions WHERE id=%s", (bastion_id,))
                    b_public, b_user = cur.fetchone()
                    hops.append(("bastion", bastion_id, ssh_ca.principal_for_bastion(str(b_public), b_user),
                                 bastion_key, None))
                result = {}
                for kind, target, principal, hop_key, force in hops:
                    cur.execute(
                        """INSERT INTO ssh_certificates (user_id, server_id, bastion_id, principals, key_fingerprint,
                                                         valid_after, valid_before, operation_run_id, force_command)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING serial""",
                        (access.user_id, target if kind == "server" else None, target if kind == "bastion" else None,
                         [principal], ssh_ca.fingerprint(hop_key), now - ssh_ca.CLOCK_SKEW, before, ident, force),
                    )
                    serial = cur.fetchone()[0]
                    try:
                        line, _, _ = ssh_ca.sign(ca_directory(), hop_key, serial, f"{access.username}:run:{run_id}",
                                                 [principal], before, pty=False, port_forwarding=kind == "bastion",
                                                 force_command=force, now=now)
                    except ssh_ca.CertificateError as error:
                        raise Refused(503, "ca_not_configured", str(error)) from error
                    result[kind] = {"certificate": line, "serial": serial}
                audit_trail.record(cur, access.user_id, "ssh.certificate.issue", "operation_run", str(run_id),
                                   access=access, permission=permission,
                                   details={"force_command": command, "serials": [v["serial"] for v in result.values()]})
            return {"certificates": result}

        return answer(work)

    @app.post("/api/v1/operation-runs/{run_id}/result")
    def run_result(run_id: UUID, data: ResultRequest, authorization: str | None = Header(default=None)):
        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                access, _ = caller(cur, authorization)
                (ident, server_id, operation, _permission, parameters, _login, _command, status, _expires,
                 _server_public, _bastion, owner) = own_run(cur, access, run_id)
                if owner != access.user_id:
                    raise Refused(404, "not_found", "The run was not found.")
                if status != "authorized":
                    raise Refused(409, "run_not_ready", "This run is not waiting for a result.")
                output = data.output[-catalog.OUTPUT_LIMIT:]
                final = "succeeded" if data.exit_code == 0 else "failed"
                cur.execute(
                    """UPDATE server_operation_runs SET status=%s, finished_at=NOW(), exit_code=%s, output=%s
                       WHERE id=%s""",
                    (final, data.exit_code, output, ident),
                )
                discovered = 0
                if final == "succeeded" and operation in ("db_list", "db_schemas"):
                    import database_api  # stage 10: what the run listed goes into the registry

                    discovered = database_api.discover(cur, server_id, operation, parameters, output)
                audit_trail.record(cur, access.user_id, "server.operation.result", "operation_run", str(run_id),
                                   access=access, details={"exit_code": data.exit_code, "status": final,
                                                           "discovered": discovered})
            return {"status": final, "discovered": discovered}

        return answer(work)

    @app.get("/api/v1/operation-runs")
    def journal(server: UUID | None = None, limit: int = Query(default=200, ge=1, le=1000),
                authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "servers.operations.view")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    f"""SELECT r.public_id, r.server_id, v.public_id, v.name, u.username, r.operation, r.parameters,
                               r.login_user, r.command, r.status, r.created_at, r.finished_at, r.exit_code, r.output,
                               a.username, r.user_id, r.permission
                        FROM server_operation_runs r JOIN servers v ON v.id = r.server_id
                        JOIN users u ON u.id = r.user_id LEFT JOIN users a ON a.id = r.approved_by
                        {'WHERE v.public_id = %s' if server else ''} ORDER BY r.created_at DESC LIMIT %s""",
                    (*((str(server),) if server else ()), limit),
                )
                rows = cur.fetchall()
            items = []
            for (ident, server_id, server_public, server_name, username, operation, parameters, login, command,
                 status, created, finished, exit_code, output, approver, owner, permission) in rows:
                if owner != access.user_id and not access.allows("servers.operations.view", "server", server_id):
                    continue
                items.append({"id": str(ident), "server": {"id": str(server_public), "name": server_name},
                              "administrator": username, "operation": operation,
                              "parameters": {k: v for k, v in parameters.items() if k != "query"},
                              # The account used on the server is connection data.
                              "login_user": login if owner == access.user_id or access.allows(
                                  "infrastructure.connection.view", "server", server_id) else None,
                              "command": command, "status": status,
                              "created_at": _moment(created), "finished_at": _moment(finished),
                              "exit_code": exit_code, "output": output, "approved_by": approver,
                              "can_approve": status == "pending_approval" and owner != access.user_id
                              and access.allows(permission, "server", server_id)})
            return {"runs": items}

        return answer(work)

    # ------------------------------------------------------------------ the second administrator (stage 11)

    def decide_run(run_id: UUID, data: ReasonRequest, authorization: str | None, approve: bool):
        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                access, payload = caller(cur, authorization)
                (ident, server_id, operation_code, permission, parameters, _login, command, status, expires_at,
                 _server_public, _bastion, owner) = own_run(cur, access, run_id)
                operation = catalog.OPERATIONS[operation_code]
                node = node_of(cur, operation, server_id, parameters)
                if not access.allows("infrastructure.view", "server", server_id):
                    raise Refused(404, "not_found", "The run was not found.")
                if owner == access.user_id:
                    raise Refused(403, "own_run", "A second administrator approves; not the one who asked.")
                if not access.allows(permission, *node):
                    raise Refused(403, "permission_denied", "Only somebody who may run this operation here approves it.")
                if not payload.get("confirmed"):
                    audit_trail.note_refusal("confirmation_required")
                    raise Refused(403, "confirmation_required", "Enter your password again to approve.")
                if status != "pending_approval":
                    raise Refused(409, "already_decided", "The run is not waiting for approval.")
                if expires_at <= datetime.now(UTC):
                    cur.execute("UPDATE server_operation_runs SET status='expired' WHERE id=%s", (ident,))
                    raise Refused(409, "run_expired", "The run has expired.")
                cur.execute(
                    """UPDATE server_operation_runs SET status=%s, approved_by=%s, approved_at=NOW() WHERE id=%s""",
                    ("authorized" if approve else "rejected", access.user_id, ident),
                )
                audit_trail.record(cur, access.user_id, "server.operation.approve" if approve else "server.operation.reject",
                                   "operation_run", str(run_id), access=access, permission=permission,
                                   details={"reason": data.reason.strip(), "command": command, "owner": owner})
            return {"status": "authorized" if approve else "rejected"}

        return answer(work)

    @app.post("/api/v1/operation-runs/{run_id}/approve")
    def approve_run(run_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        return decide_run(run_id, data, authorization, True)

    @app.post("/api/v1/operation-runs/{run_id}/reject")
    def reject_run(run_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        return decide_run(run_id, data, authorization, False)
