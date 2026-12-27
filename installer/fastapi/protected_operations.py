#!/usr/bin/env python3
"""Protected operations: deleting infrastructure and changing who has full power.

The rules are enforced by functions of the database (sg_operation_*, see
migration_1.7.0_protected_operations.sql); the API has no right to change the
protected columns itself. This module calls them, refuses the old ways and
carries out operations when their waiting period is over.

Only Super Administrators ask for and approve operations. An approval is given
with the password or with a security key: protected_settings.keys_required.

Central checks the rights of the initiator a second time with its own code
(build_access) before an operation is requested and before it is carried out, and
then also checks the stored signatures again.
"""

from __future__ import annotations

import logging
import threading
from typing import Any
from collections.abc import Callable

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb

import security_keys
from rbac import build_access
from notifications import record_event

logger = logging.getLogger("serverguard.operations")

WORKER_SECONDS = 5
RETENTION_BATCHES = 100  # of 10 000 records of each kind in one hourly round
REFUSED = "SG001"  # SQLSTATE of refusals by the database functions
STATUS_CODES = {
    "session_ended": 401,
    "not_found": 404,
    "not_permitted": 403,
    "own_account": 403,
    "confirmation_required": 403,
    "protected_operation_required": 403,
    "reason_required": 422,
    "unknown_action": 422,
    "too_many_attempts": 429,
    "security_key_required": 403,
    "security_key_invalid": 403,
    "signature_invalid": 403,
    "registration_invalid": 403,
    "response_invalid": 403,
    "security_key_cloned": 403,
    "model_not_allowed": 403,
    "owner_key_needed": 403,
    "other_person_needed": 403,
    "same_person": 403,
    "unavailable": 503,
    # Roles and accounts (migration 1.10.0)
    "unknown_role": 422,
    "invalid_period": 422,
    "expiry_required": 422,
    "already_assigned": 409,
    "already_revoked": 409,
    "already_blocked": 409,
    "not_blocked": 409,
    "last_super_admin": 409,
}
# More refused attempts of one person in ten minutes are not stored.
MAX_BLOCKED_EVENTS = 50


def refusal(error: psycopg.Error) -> tuple[str, str] | None:
    """(code, explanation) if the database refused for a reason to be shown."""
    if error.sqlstate != REFUSED:
        return None
    return error.diag.message_primary or "refused", error.diag.message_detail or "The request was refused."


def answer_refusal(code: str, explanation: str) -> JSONResponse:
    return JSONResponse(
        status_code=STATUS_CODES.get(code, 409), content={"success": False, "code": code, "message": explanation}
    )


def install_refusal_handler(app: FastAPI) -> None:
    """Refusals of database triggers become answers, other errors stay errors."""

    @app.exception_handler(psycopg.Error)
    def handle(request: Request, error: psycopg.Error):
        found = refusal(error)
        if found is None:
            raise error
        return answer_refusal(*found)


def run_request(
    connect: Callable[[], Any], payload: dict[str, Any] | None, action: Callable[[Any, dict[str, Any]], dict[str, Any]]
):
    """Answer a request with ``action(cursor, token)``, carried out in one transaction."""
    if payload is None:
        return answer_refusal("session_ended", "The session has ended. Sign in again.")
    try:
        with connect() as conn, conn.cursor() as cur:
            return {"success": True, **action(cur, payload)}
    except LookupError:
        return answer_refusal("not_found", "The requested object was not found.")
    except (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedFunction):
        return answer_refusal("unavailable", "The database is not updated to 1.7.0. Run migrate.py on Central.")
    except psycopg.Error as error:
        found = refusal(error)
        if found:
            return answer_refusal(*found)
        logger.exception("Request failed")
        return answer_refusal("unavailable", "Protected operations are temporarily unavailable.")


def write_audit(
    cur, actor_id: int | None, action: str, resource_type: str, resource_id: str, result: str, details: dict[str, Any]
) -> None:
    cur.execute(
        "SELECT sg_audit(%s::bigint,%s,%s,%s,%s,%s)",
        (actor_id, action, resource_type, resource_id, result, Jsonb(details)),
    )


def block(
    connect: Callable[[], Any], user_id: int, username: str, action: str, object_type: str, object_id: str
) -> JSONResponse:
    """Answer of the old endpoints that once did this directly."""
    try:
        with connect() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT COUNT(*) FROM security_events WHERE event_type='protected_operation_bypass'
                           AND user_id=%s AND occurred_at > NOW() - INTERVAL '10 minutes'""",
                (user_id,),
            )
            if cur.fetchone()[0] < MAX_BLOCKED_EVENTS:
                details = {"username": username, "action": action, "object_type": object_type, "object_id": object_id}
                write_audit(cur, user_id, "protected_operation.bypass", object_type, object_id, "denied", details)
                record_event(
                    cur,
                    "protected_operation_bypass",
                    "high",
                    "Попытка обойти защищённую операцию",
                    user_id=user_id,
                    details=details,
                )
    except (psycopg.Error, RuntimeError, OSError):
        logger.exception("A refused request was not recorded")  # it is refused nevertheless
    return answer_refusal(
        "protected_operation_required",
        "This action needs a protected operation. Update ServerGuard and confirm it there.",
    )


def central_allows(cur, user_id: int, object_type: str, object_id: int) -> bool:
    """The check of Central itself, independent of the one in the database:
    only Super Administrators, and only objects of their organizations."""
    cur.execute(
        """SELECT username, is_super_admin FROM users
                   WHERE id=%s AND is_active AND status='active' AND deleted_at IS NULL""",
        (user_id,),
    )
    user = cur.fetchone()
    if user is None:
        return False
    access = build_access(cur, user_id, user[0], bool(user[1]))
    if not access.is_super:
        return False
    if object_type == "administrator":
        return True
    covers = {
        "data_center": access.dc_ok,
        "network_zone": access.zone_ok,
        "server_group": access.group_ok,
        "server": access.server_ok,
    }.get(object_type)
    return covers is not None and access.allows("infrastructure.archive", object_type, object_id) and covers(object_id)


class OperationWorker:
    """Expires, announces and carries out operations. Its only memory is the
    database, so it continues after a restart where it was."""

    def __init__(self, connect: Callable[[], Any]) -> None:
        self.connect = connect
        self.stopping = threading.Event()
        self.last_error = ""
        self.retention_rounds = 0

    def start(self) -> None:
        threading.Thread(target=self._loop, name="protected-operations", daemon=True).start()

    def _loop(self) -> None:
        while not self.stopping.wait(WORKER_SECONDS):
            try:
                self.run_once()
                self.last_error = ""
            except Exception as error:  # the database may be restarting
                if type(error).__name__ != self.last_error:
                    self.last_error = type(error).__name__
                    logger.exception("Protected operations are not processed")

    def run_once(self) -> dict[str, str]:
        """Returns {operation: status} of the operations that were due."""
        if self.retention_rounds % 720 == 0:  # once an hour
            self.clean_up()
        self.retention_rounds += 1
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM sg_operations_due()")
            due = [row[0] for row in cur.fetchall()]
            cur.execute("SELECT execution_enabled FROM protected_settings")
            enabled = cur.fetchone()[0]
        if not enabled:
            return {}
        results = {}
        for operation in due:
            try:
                results[str(operation)] = self.execute(operation)
            except Exception:  # the next operation must not wait for this one
                logger.exception("Operation %s was not carried out", operation)
        return results

    def clean_up(self) -> None:
        """Remove expired records, batch by batch, until none are left.

        A failure must not hold up the operations; the next hour tries again.
        """
        try:
            for _ in range(RETENTION_BATCHES):
                with self.connect() as conn, conn.cursor() as cur:
                    cur.execute("SELECT sg_apply_retention()")
                    if not cur.fetchone()[0]:
                        return
        except Exception:
            logger.exception("Expired records were not removed")

    def execute(self, operation) -> str:
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT status, initiator_id, object_type, object_id FROM protected_operations WHERE public_id=%s",
                (operation,),
            )
            status, *initiator_and_object = cur.fetchone()
            if status != "WAITING":
                return status
            if not central_allows(cur, *initiator_and_object):
                cur.execute("SELECT sg_operation_abort(%s,'not_permitted')", (operation,))
                return "FAILED"
            try:
                security_keys.check_approvals(cur, operation)
            except security_keys.Rejected as error:
                logger.error("Operation %s has no valid signature: %s", operation, error)
                cur.execute("SELECT sg_operation_abort(%s,'signature_invalid')", (operation,))
                return "FAILED"
            cur.execute("SELECT sg_operation_execute(%s)", (operation,))
            status = cur.fetchone()[0]
        logger.info("Operation %s: %s", operation, status)
        return status
