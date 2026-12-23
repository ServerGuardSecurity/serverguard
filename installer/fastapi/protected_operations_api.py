#!/usr/bin/env python3
"""API of protected operations (protected_operations.py).

  POST /api/v1/operations/preview       consequences and required protection
  POST /api/v1/operations               ask for an operation
  GET  /api/v1/operations               own ones; Super Administrators: all of their organizations
  GET  /api/v1/operations/{id}          one, with approvals and history
  POST /api/v1/operations/{id}/cancel   initiator or Super Administrator
  POST /api/v1/operations/{id}/reject   another Super Administrator

All of this is for Super Administrators. Approving: security_keys_api.py.
"""

from __future__ import annotations

from typing import Any, Literal
from collections.abc import Callable
from uuid import UUID

from fastapi import FastAPI, Header, Query
from pydantic import BaseModel, Field

from protected_operations import OperationWorker, central_allows, run_request
import lifecycle

ObjectType = Literal["data_center", "network_zone", "server_group", "server", "administrator"]


class OperationTarget(BaseModel):
    action: str = Field(min_length=1, max_length=64)
    object_type: ObjectType
    object_id: UUID


class OperationRequest(OperationTarget):
    reason: str = Field(min_length=1, max_length=1000)
    include_children: bool = False
    # From the preview: exactly what the user has seen and agreed to.
    snapshot_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class EndRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


VISIBLE = """(o.initiator_id = %(user)s OR EXISTS (
    SELECT 1 FROM users u JOIN organization_members m ON m.user_id = u.id
    WHERE u.id = %(user)s AND u.is_super_admin AND m.organization_id = o.organization_id
      AND m.membership_status = 'active'))"""
COLUMNS = """o.public_id, o.action, o.policy, o.level, o.status, o.object_type, o.object_public_id, o.object_name,
    o.object_count, o.include_children, o.reason, i.username, o.created_at, o.approve_before, o.execute_after,
    o.execute_before, o.finished_at, o.last_error, p.needs_second, o.consequences, o.id, o.initiator_id = %(user)s,
    p.needs_key AND (SELECT keys_required FROM protected_settings)"""


def _time(value) -> float | None:
    return value.timestamp() if value else None


def describe(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "id": str(row[0]),
        "action": row[1],
        "policy": row[2],
        "level": row[3],
        "status": row[4],
        "object_type": row[5],
        "object_id": str(row[6]),
        "object_name": row[7],
        "object_count": row[8],
        "include_children": row[9],
        "reason": row[10],
        "initiator": row[11],
        "created_at": _time(row[12]),
        "approve_before": _time(row[13]),
        "execute_after": _time(row[14]),
        "execute_before": _time(row[15]),
        "finished_at": _time(row[16]),
        "error": row[17],
        "needs_second": row[18],
        "needs_key": row[22],
        "own": row[21],
        "can_cancel": row[4] in ("PENDING_APPROVAL", "WAITING"),
    }


def register_protected_operation_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> OperationWorker:
    worker = OperationWorker(get_database_connection)
    lifecycle.on_startup(app, worker.start)
    lifecycle.on_shutdown(app, worker.stopping.set)

    def answer(authorization: str | None, action: Callable[[Any, dict[str, Any]], dict[str, Any]]):
        return run_request(get_database_connection, verify_token(authorization), action)

    def load_preview(cur, payload: dict[str, Any], data: OperationTarget) -> dict[str, Any]:
        cur.execute(
            "SELECT sg_operation_preview(%s,%s,%s,%s)", (payload["sid"], data.action, data.object_type, data.object_id)
        )
        plan = cur.fetchone()[0]
        if not central_allows(cur, int(payload["sub"]), data.object_type, plan["target"]):
            raise LookupError
        return plan

    @app.post("/api/v1/operations/preview")
    def preview(data: OperationTarget, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            plan = load_preview(cur, payload, data)
            for internal in ("actor", "target", "organization"):
                plan.pop(internal)
            return {"preview": plan}

        return answer(authorization, action)

    @app.post("/api/v1/operations")
    def create(data: OperationRequest, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            load_preview(cur, payload, data)
            cur.execute(
                "SELECT sg_operation_create(%s,%s,%s,%s,%s,%s,%s)",
                (
                    payload["sid"],
                    data.action,
                    data.object_type,
                    data.object_id,
                    data.reason.replace("\x00", ""),
                    data.include_children,
                    data.snapshot_hash,
                ),
            )
            return {"operation": load(cur, payload, cur.fetchone()[0])}

        return answer(authorization, action)

    def load(cur, payload: dict[str, Any], operation: UUID) -> dict[str, Any]:
        cur.execute(
            f"""SELECT {COLUMNS} FROM protected_operations o JOIN users i ON i.id=o.initiator_id
                        JOIN operation_policies p ON p.action=o.policy
                        WHERE o.public_id=%(id)s AND {VISIBLE}""",
            {"id": operation, "user": int(payload["sub"])},
        )
        row = cur.fetchone()
        if row is None:
            raise LookupError
        cur.execute(
            """SELECT a.part, u.username, a.method, k.public_id, k.label, a.approved_at FROM operation_approvals a
                       JOIN users u ON u.id=a.user_id LEFT JOIN security_keys k ON k.id=a.key_id
                       WHERE a.operation_id=%s ORDER BY a.id""",
            (row[20],),
        )
        approvals = [
            {
                "part": part,
                "username": name,
                "method": method,
                "key_id": str(key) if key else None,
                "key_label": label,
                "approved_at": _time(at),
            }
            for part, name, method, key, label, at in cur.fetchall()
        ]
        cur.execute(
            """SELECT h.event, u.username, h.details, h.occurred_at FROM operation_history h
                       LEFT JOIN users u ON u.id=h.actor_user_id WHERE h.operation_id=%s ORDER BY h.id""",
            (row[20],),
        )
        shown = ("reason", "part", "method", "error", "execute_after", "purge_after")
        history = [
            {
                "event": event,
                "username": name,
                "occurred_at": _time(at),
                "details": {key: details[key] for key in shown if key in details},
            }
            for event, name, details, at in cur.fetchall()
        ]
        return {**describe(row), "consequences": row[19], "approvals": approvals, "history": history}

    @app.get("/api/v1/operations")
    def list_operations(
        open_only: bool = False,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        authorization: str | None = Header(default=None),
    ):
        def action(cur, payload):
            values = {"user": int(payload["sub"]), "limit": limit, "offset": offset}
            condition = VISIBLE + (" AND o.status IN ('PENDING_APPROVAL','WAITING')" if open_only else "")
            cur.execute(f"SELECT COUNT(*) FROM protected_operations o WHERE {condition}", values)
            total = cur.fetchone()[0]
            cur.execute(
                f"""SELECT {COLUMNS} FROM protected_operations o JOIN users i ON i.id=o.initiator_id
                            JOIN operation_policies p ON p.action=o.policy WHERE {condition}
                            ORDER BY o.id DESC LIMIT %(limit)s OFFSET %(offset)s""",
                values,
            )
            return {"operations": [describe(row) for row in cur.fetchall()], "total": total}

        return answer(authorization, action)

    @app.get("/api/v1/operations/{operation}")
    def get_operation(operation: UUID, authorization: str | None = Header(default=None)):
        return answer(authorization, lambda cur, payload: {"operation": load(cur, payload, operation)})

    def end(operation: UUID, status: str, data: EndRequest, authorization: str | None):
        def action(cur, payload):
            cur.execute(
                "SELECT sg_operation_close(%s,%s,%s,%s)",
                (payload["sid"], operation, status, data.reason.replace("\x00", "")),
            )
            return {"operation": load(cur, payload, operation)}

        return answer(authorization, action)

    @app.post("/api/v1/operations/{operation}/cancel")
    def cancel(operation: UUID, data: EndRequest, authorization: str | None = Header(default=None)):
        return end(operation, "CANCELLED", data, authorization)

    @app.post("/api/v1/operations/{operation}/reject")
    def reject(operation: UUID, data: EndRequest, authorization: str | None = Header(default=None)):
        return end(operation, "REJECTED", data, authorization)

    return worker
