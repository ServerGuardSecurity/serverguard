#!/usr/bin/env python3
"""Temporary access on request (stage 11, 1.18.0).

* POST /api/v1/access/requests                ask: a role (or more access for one's roles) on one object,
                                               until a time (at most 30 days), with a reason
                                               (access.requests.create)
* GET  /api/v1/access/requests                one's own requests and those one may decide
* POST /api/v1/access/requests/{id}/approve   (access.requests.approve; never one's own; the approver
* POST /api/v1/access/requests/{id}/reject     must have that much access: decision В3; password again)
* POST /api/v1/access/requests/{id}/cancel    the requester withdraws a pending request

Approving writes an ordinary role assignment and a binding, both ending at
the end of the request: the access ends by itself and stays in the history.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header
from pydantic import AwareDatetime, BaseModel, Field

import access_model as model
import audit_trail
import permission_registry as registry
import rbac
from access_api import Level, node_of
from access_api import Refused as ObjectRefused
from notifications import record_event
from protected_operations import answer_refusal, refusal

logger = logging.getLogger("serverguard.access_requests")
LONGEST = timedelta(days=30)


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.answer = rbac.deny(status, code, message)


class AccessRequestBody(BaseModel):
    role_code: str | None = Field(default=None, max_length=64)
    scope_type: Level
    target_id: UUID
    permissions: list[str] | None = Field(default=None, max_length=100)
    starts_at: AwareDatetime | None = None
    expires_at: AwareDatetime
    reason: str = Field(min_length=1, max_length=1000)


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


def _moment(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def register_access_request_routes(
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
            logger.exception("Access request failed")
            return answer_refusal("unavailable", "Access requests are temporarily unavailable.")

    def given_permissions(cur, role_id: int | None, requester: rbac.Access, permissions: list[str] | None) -> list[str]:
        """What approving gives: the role's permissions, or (without a role) the chosen ones of the requester's roles."""
        if role_id is not None:
            cur.execute("""SELECT ARRAY(SELECT p.code FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id
                                        WHERE rp.role_id=%s)""", (role_id,))
            codes = list(cur.fetchone()[0])
            return sorted(set(codes) & set(permissions)) if permissions else sorted(codes)
        return sorted(permissions or requester.permissions)

    @app.post("/api/v1/access/requests")
    def create(data: AccessRequestBody, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "access.requests.create")
        if denied:
            return denied

        def work():
            start = data.starts_at or datetime.now(UTC)
            if data.expires_at <= start or data.expires_at > start + LONGEST:
                raise Refused(422, "invalid_period", "Temporary access ends after its start, within 30 days.")
            if data.permissions and any(registry.get(code) is None for code in data.permissions):
                raise Refused(422, "unknown_permission", "Unknown permissions.")
            with get_database_connection() as conn, conn.cursor() as cur:
                try:
                    node = node_of(cur, data.scope_type, data.target_id)
                except ObjectRefused as error:
                    raise Refused(404, "not_found", "The object was not found.") from error
                if not access.allows("infrastructure.view", *node):
                    raise Refused(404, "not_found", "The object was not found.")  # only what one can see
                role_id = None
                if data.role_code:
                    cur.execute("""SELECT id FROM roles WHERE code=%s AND organization_id IS NULL AND archived_at IS NULL
                                   AND code <> 'super_admin'""", (data.role_code,))
                    row = cur.fetchone()
                    if row is None:
                        raise Refused(404, "unknown_role", "This role does not exist.")
                    role_id = row[0]
                cur.execute(
                    """INSERT INTO access_requests (requester_id, role_id, scope_type, target_id, permissions, starts_at,
                                                    expires_at, reason)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING public_id""",
                    (access.user_id, role_id, node[0], node[1],
                     sorted({registry.canonical(p) for p in data.permissions}) if data.permissions else None,
                     data.starts_at, data.expires_at, data.reason.strip()),
                )
                ident = cur.fetchone()[0]
                audit_trail.record(cur, access.user_id, "access.request.create", "access_request", str(ident),
                                   access=access, details=data.model_dump(mode="json"))
                record_event(cur, "access_requested", "medium", "Запрошен временный доступ", user_id=access.user_id,
                             details={"username": access.username, "role": data.role_code, "request": str(ident)})
            return {"request": str(ident)}

        return answer(work)

    @app.get("/api/v1/access/requests")
    def listing(authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                user = rbac.load_user(cur, int(payload["sub"]))
                if user is None:
                    raise Refused(401, "account_inactive", "User is no longer active.")
                access = rbac.build_access(cur, *user)
                cur.execute(
                    """SELECT q.public_id, q.requester_id, u.username, r.code, q.scope_type, q.target_id, q.permissions,
                              q.starts_at, q.expires_at, q.reason, q.status, q.created_at, d.username, q.decision_reason
                       FROM access_requests q JOIN users u ON u.id = q.requester_id
                       LEFT JOIN roles r ON r.id = q.role_id LEFT JOIN users d ON d.id = q.decided_by
                       ORDER BY q.created_at DESC LIMIT 500"""
                )
                rows = cur.fetchall()
                hidden = registry.retired_words(cur)
            approver = access.can("access.requests.approve")
            items = []
            for (ident, requester, username, role, scope, target, permissions, starts, ends, reason, status, created,
                 decider, decision) in rows:
                own = requester == access.user_id
                visible = own or (approver and (scope in ("organization",) or access.allows("infrastructure.view",
                                                                                              scope, target)))
                if not visible or role in hidden:  # a request for a retired role is not shown
                    continue
                items.append({"id": str(ident), "requester": username, "role": role, "scope_type": scope,
                              "permissions": permissions, "starts_at": _moment(starts), "expires_at": _moment(ends),
                              "reason": reason, "status": status, "created_at": _moment(created),
                              "decided_by": decider, "decision_reason": decision, "own": own,
                              "can_decide": status == "pending" and approver and not own})
            return {"requests": items}

        return answer(work)

    def decide(request_id: UUID, data: ReasonRequest, authorization: str | None, approve: bool):
        access, denied = authorize(authorization, "access.requests.approve")
        if denied:
            return denied
        payload = verify_token(authorization)

        def work():
            if not payload.get("confirmed"):
                audit_trail.note_refusal("confirmation_required")
                raise Refused(403, "confirmation_required", "Enter your password again to decide an access request.")
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    """SELECT id, requester_id, role_id, scope_type, target_id, permissions, starts_at, expires_at,
                              status, reason FROM access_requests WHERE public_id=%s FOR UPDATE""",
                    (str(request_id),),
                )
                row = cur.fetchone()
                if row is None:
                    raise Refused(404, "not_found", "The request was not found.")
                ident, requester, role_id, scope, target, permissions, starts, ends, status, reason = row
                if requester == access.user_id:
                    raise Refused(403, "own_request", "Somebody else decides your own request.")
                if status != "pending":
                    raise Refused(409, "already_decided", "The request was already decided.")
                if ends <= datetime.now(UTC):
                    cur.execute("UPDATE access_requests SET status='expired' WHERE id=%s", (ident,))
                    raise Refused(409, "request_expired", "The requested time is already over.")
                if not approve:
                    cur.execute("""UPDATE access_requests SET status='rejected', decided_by=%s, decided_at=NOW(),
                                   decision_reason=%s WHERE id=%s""", (access.user_id, data.reason.strip(), ident))
                    audit_trail.record(cur, access.user_id, "access.request.reject", "access_request", str(request_id),
                                       access=access, details={"reason": data.reason.strip()})
                    return {"status": "rejected"}
                cur.execute("SELECT username, is_super_admin FROM users WHERE id=%s", (requester,))
                requester_name, requester_super = cur.fetchone()
                requester_access = rbac.build_access(cur, requester, requester_name, requester_super)
                given = given_permissions(cur, role_id, requester_access, permissions)
                problems = model.check_delegation(access.subject, given, [(scope, target)], access.hierarchy,
                                                  access.context, "access.requests.approve")
                if problems:
                    raise Refused(403, "delegation_denied", "You cannot give more than you have: " + "; ".join(problems[:5]))
                assignment = None
                if role_id is not None:
                    cur.execute(
                        """INSERT INTO user_roles (user_id, role_id, assigned_by, starts_at, expires_at, reason)
                           VALUES (%s,%s,%s,%s,%s,%s) RETURNING id""",
                        (requester, role_id, access.user_id, starts, ends, "Temporary access: " + reason),
                    )
                    assignment = cur.fetchone()[0]
                cur.execute(
                    """INSERT INTO admin_access_grants (user_id, scope_type, target_id, created_by, user_role_id, effect,
                                                        permissions, starts_at, expires_at, reason)
                       VALUES (%s,%s,%s,%s,%s,'allow',%s,%s,%s,%s) RETURNING id""",
                    (requester, scope, target, access.user_id, assignment, permissions, starts, ends,
                     "Temporary access: " + reason),
                )
                grant = cur.fetchone()[0]
                cur.execute(
                    """UPDATE access_requests SET status='approved', decided_by=%s, decided_at=NOW(), decision_reason=%s,
                              created_user_role_id=%s, created_grant_id=%s WHERE id=%s""",
                    (access.user_id, data.reason.strip(), assignment, grant, ident),
                )
                audit_trail.record(cur, access.user_id, "access.request.approve", "access_request", str(request_id),
                                   access=access, details={"reason": data.reason.strip(), "requester": requester_name,
                                                           "permissions": given, "until": _moment(ends)})
                record_event(cur, "access_granted", "medium", "Выдан временный доступ", user_id=access.user_id,
                             details={"username": access.username, "administrator": requester_name,
                                      "recipient_ids": [requester], "until": _moment(ends)})
            return {"status": "approved"}

        return answer(work)

    @app.post("/api/v1/access/requests/{request_id}/approve")
    def approve(request_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        return decide(request_id, data, authorization, True)

    @app.post("/api/v1/access/requests/{request_id}/reject")
    def reject(request_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        return decide(request_id, data, authorization, False)

    @app.post("/api/v1/access/requests/{request_id}/cancel")
    def cancel(request_id: UUID, authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("""UPDATE access_requests SET status='cancelled' WHERE public_id=%s AND requester_id=%s
                               AND status='pending' RETURNING id""", (str(request_id), int(payload["sub"])))
                if cur.fetchone() is None:
                    raise Refused(404, "not_found", "No pending request of yours was found.")
            return {"status": "cancelled"}

        return answer(work)
