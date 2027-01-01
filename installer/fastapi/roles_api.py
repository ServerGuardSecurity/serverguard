#!/usr/bin/env python3
"""Roles of administrators: the workspace of the signed-in person, the catalog
of roles, and their management by a Super Administrator.

  GET  /api/v1/auth/workspace                         own roles, permissions, sections
  GET  /api/v1/admin/roles                            built-in and custom roles, their permissions
  GET  /api/v1/admin/users                            administrators with roles, status, activity
  GET  /api/v1/admin/administrators/{id}/roles        every assignment, valid and past
  POST /api/v1/admin/administrators/{id}/roles        assign a role (start, end, reason)
  POST /api/v1/admin/role-assignments/{id}/revoke     take a role back at once
  POST /api/v1/admin/administrators/{id}/block        block an account, end its sessions
  POST /api/v1/admin/administrators/{id}/unblock

Changes are made by functions of the database (sg_role_assign, sg_role_revoke,
sg_user_block, sg_user_unblock, migration 1.10.0). They check again that the
caller is an active Super Administrator who entered the password a moment ago,
never touch the caller's own account and never block the last Super
Administrator. The API itself cannot change or delete an assignment.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Query
from pydantic import AwareDatetime, BaseModel, Field

import audit_trail
import permission_registry as registry
import rbac
from notifications import record_event
from protected_operations import answer_refusal, refusal

logger = logging.getLogger("serverguard.roles")

# Sections of the client and what opens them (any of the permissions).
SECTIONS: list[tuple[str, tuple[str, ...]]] = [
    ("overview", ("infrastructure.view",)),
    ("events", ("security.events.view",)),
    ("incidents", ("security.incidents.view",)),
    ("policies", ("security.policies.view",)),
    ("assets", ("infrastructure.view",)),
    ("map", ("infrastructure.view",)),
    ("relay", ("agents.view",)),  # Agent Relay v2 (relay_v2_api.py)
    ("maintenance", ("maintenance.view",)),
    ("reports", ("reports.infrastructure.view", "security.reports.view")),
    ("audit", ("audit.view",)),
    ("access", ("users.view",)),
    ("network", ("system.status.view",)),
    ("operations", ("users.delete", "infrastructure.archive")),
    ("settings", ()),
]

# The workspace of each built-in role: its name and the section it opens with.
# A custom role opens the first section its permissions allow.
WORKSPACES: dict[str, tuple[str, str]] = {
    "super_admin": ("Administration", "overview"),
    "viewer": ("Observation", "overview"),
}

# The sections of the Viewer's own window (ViewerWindow), and what opens them.
# Server Details belongs to "servers"; "profile" needs nothing.
VIEWER_SECTIONS: list[tuple[str, tuple[str, ...]]] = [
    ("overview", ("infrastructure.view",)),
    ("servers", ("infrastructure.view",)),
    ("events", ("security.events.view",)),
    ("monitoring", ("infrastructure.view",)),
    ("security", ("security.events.view", "security.ports.view")),
    ("map", ("infrastructure.view",)),
    ("agents", ("agents.view",)),
    ("updates", ("agents.view",)),
    ("reports", ("reports.infrastructure.view",)),
    ("profile", ()),
]


class Refused(Exception):
    """A refusal found by the API before the database is asked."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.answer = rbac.deny(status, code, message)


class RoleAssignRequest(BaseModel):
    role_code: str = Field(min_length=2, max_length=64, pattern=r"^[a-z_]+$")
    starts_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None
    reason: str = Field(min_length=1, max_length=1000)
    comment: str | None = Field(default=None, max_length=2000)


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


def _moment(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def sections_of(access: rbac.Access) -> list[str]:
    """Sections that one of the roles opens; each role through its own permissions."""
    shown = set()
    for role in access.roles:
        for name, needs in SECTIONS:
            if not needs or needs[0] == "" or any(code in role.permissions for code in needs):
                shown.add(name)
    return [name for name, _ in SECTIONS if name in shown]


def viewer_sections_of(access: rbac.Access) -> list[str]:
    """Sections of the Viewer window this person may open."""
    return [name for name, needs in VIEWER_SECTIONS if not needs or any(access.can(code) for code in needs)]


def workspace_of(access: rbac.Access) -> dict[str, Any]:
    primary = access.primary_role()
    code = primary.code if primary else ""
    title, home = WORKSPACES.get(code, ("Overview", "overview"))
    sections = sections_of(access)
    return {"code": code, "title": title, "home": home if home in sections else (sections[0] if sections else "")}


def describe_role(role: rbac.RoleGrant, now: datetime) -> dict[str, Any]:
    return {
        "code": role.code,
        "name": role.name,
        "domain": role.domain,
        "assignment": role.assignment,
        "starts_at": _moment(role.starts_at),
        "expires_at": _moment(role.expires_at),
        "seconds_left": int((role.expires_at - now).total_seconds()) if role.expires_at else None,
    }


def assignment_state(revoked_at, starts_at, expires_at, needs_end: bool, now: datetime) -> str:
    if revoked_at is not None:
        return "revoked"
    if expires_at is not None and expires_at <= now:
        return "expired"
    if starts_at is not None and starts_at > now:
        return "scheduled"
    if needs_end and expires_at is None:
        return "invalid"  # older rows of a role that must end
    return "active"


def register_role_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable[[], Any],
    verify_token: Callable[[str | None], Any],
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def database_change(authorization: str | None, permission: str, change: Callable[[Any, dict, rbac.Access], dict]):
        """Run a change made by a database function, with its refusals as answers."""
        access, denied = authorize(authorization, permission)
        if denied:
            return denied
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                return {"success": True, **change(cur, payload, access)}
        except LookupError:
            return answer_refusal("not_found", "The administrator was not found.")
        except Refused as refused:
            return refused.answer
        except psycopg.Error as error:
            found = refusal(error)
            if found:
                if found[0] in ("not_permitted", "own_account", "confirmation_required", "last_super_admin"):
                    audit_trail.note_refusal(found[0])
                return answer_refusal(*found)
            logger.exception("Role change failed")
            return answer_refusal("unavailable", "Roles are temporarily unavailable.")

    def target_of(cur, public_id: UUID) -> tuple[int, str]:
        cur.execute("SELECT id, username FROM users WHERE public_id=%s AND deleted_at IS NULL", (str(public_id),))
        row = cur.fetchone()
        if row is None:
            raise LookupError
        return row[0], row[1]

    # ------------------------------------------------------------------
    # The workspace of the signed-in administrator
    # ------------------------------------------------------------------

    @app.get("/api/v1/auth/workspace")
    def own_workspace(authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                user = rbac.load_user(cur, int(payload["sub"]))
                if user is None:
                    return rbac.deny(401, "account_inactive")
                access = rbac.build_access(cur, *user)
                cur.execute("SELECT public_id, display_name, email FROM users WHERE id=%s", (user[0],))
                public_id, display_name, email = cur.fetchone()
                ended = None if access.roles else rbac.refusal_code(cur, user[0], access)
        except (psycopg.errors.UndefinedFunction, psycopg.errors.UndefinedColumn):
            return rbac.deny(503, "database_outdated", "The database is not updated to 1.10.0. Run migrate.py on Central.")
        except (psycopg.Error, RuntimeError, OSError):
            logger.exception("Workspace request failed")
            return rbac.deny(503, "unavailable", "The service is temporarily unavailable.")
        now = datetime.now(UTC)
        return {
            "success": True,
            "user": {
                "public_id": str(public_id),
                "username": user[1],
                "display_name": display_name or user[1],
                "email": email or "",
                "is_super_admin": access.is_super,
            },
            "workspace": workspace_of(access),
            "roles": [describe_role(role, now) for role in sorted(access.roles, key=lambda role: role.rank)],
            "permissions": sorted(access.permissions),
            "scope": access.summary(),
            "sections": sections_of(access),
            "viewer_sections": viewer_sections_of(access),
            "read_only": rbac.is_read_only(access),
            "no_role_reason": ended,
        }

    # ------------------------------------------------------------------
    # Catalog and directory
    # ------------------------------------------------------------------

    @app.get("/api/v1/admin/roles")
    def role_catalog(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "users.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT r.code, r.name, r.description, r.infrastructure_domain, r.workspace_rank, r.max_days,
                          ARRAY(SELECT p.code FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id
                                WHERE rp.role_id=r.id ORDER BY p.code)
                   FROM roles r WHERE r.organization_id IS NULL AND r.archived_at IS NULL
                   ORDER BY r.workspace_rank, r.name"""
            )
            roles = [
                {
                    "code": code,
                    "name": name,
                    "description": description or "",
                    "domain": domain,
                    "max_days": max_days,
                    "workspace": WORKSPACES.get(code, ("", ""))[0],
                    "permissions": list(permissions),
                    "system": code in registry.SYSTEM_ROLES,
                }
                for code, name, description, domain, _, max_days, permissions in cur.fetchall()
            ]
            cur.execute("SELECT code, name, description, scoped FROM permissions ORDER BY code")
            permissions = [
                {"code": code, "name": name, "description": description or "", "scoped": scoped}
                for code, name, description, scoped in cur.fetchall()
            ]
        return {"success": True, "roles": roles, "permissions": permissions}

    @app.get("/api/v1/admin/users")
    def directory(
        search: str | None = Query(default=None, max_length=128),
        role: str | None = Query(default=None, max_length=64),
        status: str | None = Query(default=None, pattern=r"^(active|blocked|pending|disabled)$"),
        authorization: str | None = Header(default=None),
    ):
        access, denied = authorize(authorization, "users.view")
        if denied:
            return denied
        pattern = f"%{(search or '').strip().lower()}%"
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT u.id, u.public_id, u.username, u.first_name, u.last_name, u.email, u.status, u.is_active,
                          u.is_super_admin, u.blocked_at, u.block_reason, u.last_login_at,
                          (SELECT MAX(s.last_activity_at) FROM sessions s WHERE s.user_id=u.id),
                          (SELECT COUNT(*) FROM admin_access_grants a WHERE a.user_id=u.id),
                          EXISTS (SELECT 1 FROM admin_access_grants a WHERE a.user_id=u.id AND a.scope_type='global'),
                          u.must_change_password
                   FROM users u WHERE u.deleted_at IS NULL
                     AND (%(any)s OR LOWER(u.username) LIKE %(search)s OR LOWER(u.email) LIKE %(search)s
                          OR LOWER(CONCAT_WS(' ', u.first_name, u.last_name)) LIKE %(search)s)
                   ORDER BY u.is_super_admin DESC, u.last_name, u.first_name, u.username""",
                {"search": pattern, "any": not (search or "").strip()},
            )
            people = cur.fetchall()
            cur.execute(
                """SELECT ur.user_id, r.code, r.name, ur.public_id, ur.starts_at, ur.expires_at
                   FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE sg_role_is_valid(ur)
                   ORDER BY r.workspace_rank"""
            )
            valid: dict[int, list[dict[str, Any]]] = {}
            for user_id, code, name, assignment, starts_at, expires_at in cur.fetchall():
                valid.setdefault(user_id, []).append(
                    {"code": code, "name": name, "assignment": str(assignment), "starts_at": _moment(starts_at),
                     "expires_at": _moment(expires_at)}
                )
        result = []
        for (user_id, public_id, username, first, last, email, state, active, is_super, blocked_at, block_reason,
             last_login, last_activity, grants, global_grant, pending) in people:
            roles = ([{"code": "super_admin", "name": "Super Administrator", "assignment": None, "starts_at": None,
                       "expires_at": None}] if is_super else []) + valid.get(user_id, [])
            shown_status = ("blocked" if blocked_at else "pending" if pending else
                            "active" if active and state == "active" else "disabled")
            if role and role not in {item["code"] for item in roles}:
                continue
            if status and status != shown_status:
                continue
            result.append({
                "public_id": str(public_id),
                "username": username,
                "first_name": first or "",
                "last_name": last or "",
                "email": email or "",
                "status": shown_status,
                "blocked_at": _moment(blocked_at),
                "block_reason": block_reason or "",
                "last_login_at": _moment(last_login),
                "last_activity_at": _moment(last_activity),
                "roles": roles,
                "everything": bool(is_super or global_grant),
                "grants": grants,
                "is_self": user_id == access.user_id,
            })
        return {"success": True, "users": result}

    @app.get("/api/v1/admin/administrators/{admin_public_id}/roles")
    def role_history(admin_public_id: UUID, authorization: str | None = Header(default=None)):
        _, denied = authorize(authorization, "users.view")
        if denied:
            return denied
        now = datetime.now(UTC)
        with get_database_connection() as conn, conn.cursor() as cur:
            try:
                target, _ = target_of(cur, admin_public_id)
            except LookupError:
                return answer_refusal("not_found", "The administrator was not found.")
            cur.execute(
                """SELECT ur.public_id, r.code, r.name, r.max_days, ur.assigned_at, a.username, ur.starts_at,
                          ur.expires_at, ur.reason, ur.comment, ur.revoked_at, v.username, ur.revoke_reason
                   FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                   LEFT JOIN users a ON a.id=ur.assigned_by LEFT JOIN users v ON v.id=ur.revoked_by
                   WHERE ur.user_id=%s ORDER BY ur.assigned_at DESC, ur.id DESC""",
                (target,),
            )
            rows = cur.fetchall()
            hidden = registry.retired_words(cur)
            history = [
                {
                    "assignment": str(assignment),
                    "role_code": code,
                    "role_name": name,
                    "assigned_at": _moment(assigned_at),
                    "assigned_by": assigned_by or "",
                    "starts_at": _moment(starts_at),
                    "expires_at": _moment(expires_at),
                    "reason": reason or "",
                    "comment": comment or "",
                    "revoked_at": _moment(revoked_at),
                    "revoked_by": revoked_by or "",
                    "revoke_reason": revoke_reason or "",
                    "state": assignment_state(revoked_at, starts_at, expires_at, max_days is not None, now),
                }
                for (assignment, code, name, max_days, assigned_at, assigned_by, starts_at, expires_at, reason,
                     comment, revoked_at, revoked_by, revoke_reason) in rows
                if code not in hidden  # a retired role is not shown, not even in the history
            ]
        return {"success": True, "assignments": history}

    # ------------------------------------------------------------------
    # Changes (database functions; password confirmation, see operation_policy.py)
    # ------------------------------------------------------------------

    @app.post("/api/v1/admin/administrators/{admin_public_id}/roles")
    def assign_role(admin_public_id: UUID, data: RoleAssignRequest, authorization: str | None = Header(default=None)):
        def change(cur, payload, access):
            target, username = target_of(cur, admin_public_id)
            cur.execute("SELECT max_days FROM roles WHERE code=%s AND organization_id IS NULL", (data.role_code,))
            limited = cur.fetchone()
            if limited and limited[0] is not None:
                cur.execute(
                    "SELECT 1 FROM admin_access_grants WHERE user_id=%s AND scope_type='global'", (target,)
                )
                if cur.fetchone():
                    raise Refused(422, "scope_denied", "A role limited in time cannot have access to everything.")
            cur.execute(
                "SELECT sg_role_assign(%s,%s,%s,%s,%s,%s,%s)",
                (payload["sid"], str(admin_public_id), data.role_code, data.starts_at, data.expires_at,
                 data.reason, data.comment),
            )
            assignment = cur.fetchone()[0]
            record_event(
                cur, "role_assigned", "medium", "Назначена роль", user_id=access.user_id,
                details={"username": access.username, "administrator": username, "role": data.role_code,
                         "expires_at": _moment(data.expires_at), "recipient_ids": [target]},
            )
            return {"assignment": str(assignment)}

        return database_change(authorization, "users.roles.manage", change)

    @app.post("/api/v1/admin/role-assignments/{assignment}/revoke")
    def revoke_role(assignment: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        def change(cur, payload, access):
            cur.execute(
                """SELECT u.id, u.username, r.code FROM user_roles ur JOIN users u ON u.id=ur.user_id
                   JOIN roles r ON r.id=ur.role_id WHERE ur.public_id=%s""",
                (str(assignment),),
            )
            row = cur.fetchone()
            if row is None:
                raise LookupError
            cur.execute("SELECT sg_role_revoke(%s,%s,%s)", (payload["sid"], str(assignment), data.reason))
            record_event(
                cur, "role_revoked", "medium", "Роль отозвана", user_id=access.user_id,
                details={"username": access.username, "administrator": row[1], "role": row[2],
                         "recipient_ids": [row[0]]},
            )
            return {}

        return database_change(authorization, "users.roles.manage", change)

    def blocking(admin_public_id: UUID, data: ReasonRequest, authorization: str | None, block: bool):
        def change(cur, payload, access):
            _, username = target_of(cur, admin_public_id)
            function = "sg_user_block" if block else "sg_user_unblock"
            cur.execute(f"SELECT {function}(%s,%s,%s)", (payload["sid"], str(admin_public_id), data.reason))
            record_event(
                cur, "administrator_blocked" if block else "administrator_unblocked", "high" if block else "medium",
                "Учётная запись заблокирована" if block else "Учётная запись разблокирована",
                user_id=access.user_id,
                details={"username": access.username, "administrator": username},
            )
            return {}

        return database_change(authorization, "users.block", change)

    @app.post("/api/v1/admin/administrators/{admin_public_id}/block")
    def block_administrator(admin_public_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        return blocking(admin_public_id, data, authorization, True)

    @app.post("/api/v1/admin/administrators/{admin_public_id}/unblock")
    def unblock_administrator(
        admin_public_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)
    ):
        return blocking(admin_public_id, data, authorization, False)
