#!/usr/bin/env python3
"""Access control API of 1.13.0 (docs/access-control-plan.md, §6).

* GET  /api/v1/access/permissions              the Permission Registry (any role)
* GET  /api/v1/access/check                     may I do p on this object? (any role)
* GET  /api/v1/access/explain                   why may X (not) do p on it (access.bindings.view)
* GET  /api/v1/admin/administrators/{id}/bindings          bindings with history (access.bindings.view)
* POST /api/v1/admin/administrators/{id}/bindings          add an allow or a deny (access.bindings.manage)
* POST /api/v1/admin/bindings/{id}/revoke                  revoke (access.bindings.manage)
* POST /api/v1/admin/roles                      create a custom role (roles.custom.manage)
* PUT  /api/v1/admin/roles/{code}               change a custom role (roles.custom.manage)
* POST /api/v1/admin/roles/{code}/archive       archive it (roles.custom.manage)

The answers of /check and /explain are information for the client: they open
nothing. Every route checks again (rbac.authorizer and Access.allows).

Nobody gives more than they have (decision В3): an allow binding needs the
permissions it gives on its node in the giver's own access
(access_model.check_delegation). A deny only takes away. An allow on
everything (global) stays a protected operation (the trigger of 1.7.0).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Query
from psycopg.types.json import Jsonb
from pydantic import AwareDatetime, BaseModel, Field

import access_model as model
import audit_trail
import permission_registry as registry
import rbac
from protected_operations import answer_refusal, refusal

logger = logging.getLogger("serverguard.access")

# Scope levels with a table that has public ids. The database levels come with
# the registry of databases (stage 10).
LEVEL_TABLES = {
    "organization": "organizations",
    "data_center": "data_centers",
    "network_zone": "network_zones",
    "subnet": "network_subnets",
    "server_group": "server_groups",
    "server": "servers",
}
Level = Literal["global", "organization", "data_center", "network_zone", "subnet", "server_group", "server",
                "database_instance", "database", "database_schema"]


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.answer = rbac.deny(status, code, message)


class Target(BaseModel):
    permission: str = Field(min_length=2, max_length=160)
    scope_type: Level = "global"
    target_id: UUID | None = None


class ExplainRequest(Target):
    administrator: UUID


class BindingRequest(BaseModel):
    scope_type: Level
    target_id: UUID | None = None
    effect: Literal["allow", "deny"] = "allow"
    assignment: UUID | None = None  # None: for every role of the administrator
    permissions: list[str] | None = Field(default=None, max_length=100)
    conditions: dict[str, Any] = Field(default_factory=dict)
    starts_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None
    reason: str = Field(min_length=1, max_length=1000)


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


class CustomRoleRequest(BaseModel):
    code: str = Field(min_length=3, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    domain: Literal["all", "it", "ot"] = "all"
    max_days: int | None = Field(default=None, ge=1, le=365)
    permissions: list[str] = Field(min_length=1, max_length=200)


def describe_permission(permission: registry.Permission) -> dict[str, Any]:
    return {
        "code": permission.code,
        "name": permission.name,
        "category": permission.category,
        "action": permission.action,
        "scoped": permission.scoped,
        "levels": list(permission.levels),
        "risk": permission.risk,
        "read_only": permission.read_only,
        "dangerous": permission.dangerous,
        "introduced": permission.introduced,
    }


def describe_decision(decision: model.Decision) -> dict[str, Any]:
    binding = decision.binding
    return {
        "allowed": decision.allowed,
        "code": decision.code,
        "role": decision.role,
        "reason": decision.reason,
        "binding": None if binding is None else {
            "id": binding.ident,
            "scope_type": binding.node[0],
            "effect": binding.effect,
            "assignment": binding.assignment,
        },
    }


def node_of(cur, level: str, public_id: UUID | None) -> model.Node:
    """The internal node of a level and public id. Unknown objects are 404."""
    if level == "global":
        if public_id is not None:
            raise Refused(422, "invalid_target", "Access to everything names no object.")
        return model.GLOBAL
    if level in ("database_instance", "database", "database_schema"):
        if public_id is None:
            raise Refused(422, "invalid_target", "Name the object.")
        try:
            with cur.connection.transaction():
                if level == "database_instance":
                    cur.execute("SELECT id FROM managed_databases WHERE public_id=%s AND deleted_at IS NULL",
                                (str(public_id),))
                else:
                    cur.execute("SELECT id FROM managed_database_objects WHERE public_id=%s AND kind=%s "
                                "AND deleted_at IS NULL",
                                (str(public_id), "database" if level == "database" else "schema"))
                row = cur.fetchone()
        except psycopg.errors.UndefinedTable as error:
            raise Refused(422, "level_not_available", "This level has no objects yet.") from error
        if row is None:
            raise Refused(404, "not_found", "The object was not found.")
        return (level, row[0])
    table = LEVEL_TABLES.get(level)
    if table is None:
        raise Refused(422, "level_not_available", "This level has no objects yet.")
    if public_id is None:
        raise Refused(422, "invalid_target", "Name the object.")
    deleted = "" if table in ("network_subnets", "organizations") else " AND deleted_at IS NULL"
    cur.execute(f"SELECT id FROM {table} WHERE public_id=%s{deleted}", (str(public_id),))
    row = cur.fetchone()
    if row is None:
        raise Refused(404, "not_found", "The object was not found.")
    return (level, row[0])


def _moment(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def register_access_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def answer(work: Callable[[], dict]):
        try:
            return {"success": True, **work()}
        except Refused as refused:
            return refused.answer
        except LookupError:
            return rbac.deny(404, "not_found", "The administrator was not found.")
        except psycopg.Error as error:
            found = refusal(error)
            if found:
                audit_trail.note_refusal(found[0])
                return answer_refusal(*found)
            logger.exception("Access request failed")
            return answer_refusal("unavailable", "Access control is temporarily unavailable.")

    def person(cur, public_id: UUID) -> tuple[int, str, bool]:
        cur.execute(
            "SELECT id, username, is_super_admin FROM users WHERE public_id=%s AND deleted_at IS NULL",
            (str(public_id),),
        )
        row = cur.fetchone()
        if row is None:
            raise LookupError
        return row[0], row[1], bool(row[2])

    def access_of(cur, public_id: UUID) -> rbac.Access:
        user_id, username, is_super = person(cur, public_id)
        return rbac.build_access(cur, user_id, username, is_super)

    # ------------------------------------------------------------------ registry

    @app.get("/api/v1/access/permissions")
    def permission_registry(authorization: str | None = Header(default=None)):
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")
        with get_database_connection() as conn, conn.cursor() as cur:
            user = rbac.load_user(cur, int(payload["sub"]))
            if user is None:
                return rbac.deny(401, "account_inactive")
        return {
            "success": True,
            "levels": list(model.LEVELS),
            "conditions": sorted(model.CONDITION_CHECKS),
            "permissions": [describe_permission(p) for p in registry.PERMISSIONS],
        }

    # ------------------------------------------------------------------ decisions

    @app.get("/api/v1/access/check")
    def check(
        permission: str = Query(min_length=2, max_length=160),
        scope_type: Level = "global",
        target_id: UUID | None = None,
        authorization: str | None = Header(default=None),
    ):
        data = Target(permission=permission, scope_type=scope_type, target_id=target_id)
        payload = verify_token(authorization)
        if payload is None:
            return rbac.deny(401, "authentication_required")

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                user = rbac.load_user(cur, int(payload["sub"]))
                if user is None:
                    raise Refused(401, "account_inactive", "User is no longer active.")
                access = rbac.build_access(cur, *user, confirmed=bool(payload.get("confirmed")))
                node = node_of(cur, data.scope_type, data.target_id)
                decision = access.decide(data.permission, node[0], node[1])
                if not decision.allowed and decision.code == "scope_denied" and not access.allows(
                        "infrastructure.view", node[0], node[1]):
                    raise Refused(404, "not_found", "The object was not found.")  # nothing about others' objects
            return {"decision": {"allowed": decision.allowed, "code": decision.code, "role": decision.role}}

        return answer(work)

    @app.get("/api/v1/access/explain")
    def explain(
        administrator: UUID,
        permission: str = Query(min_length=2, max_length=160),
        scope_type: Level = "global",
        target_id: UUID | None = None,
        authorization: str | None = Header(default=None),
    ):
        data = ExplainRequest(administrator=administrator, permission=permission, scope_type=scope_type,
                              target_id=target_id)
        access, denied = authorize(authorization, "access.bindings.view")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                other = access_of(cur, data.administrator)
                node = node_of(cur, data.scope_type, data.target_id)
                if node != model.GLOBAL and not access.allows("infrastructure.view", *node):
                    raise Refused(404, "not_found", "The object was not found.")
                decision = other.decide(data.permission, node[0], node[1])
            return {"decision": describe_decision(decision),
                    "roles": [{"code": r.code, "assignment": r.assignment} for r in other.roles]}

        return answer(work)

    @app.get("/api/v1/access/who")
    def who_has_access(
        permission: str = Query(min_length=2, max_length=160),
        scope_type: Level = "server",
        target_id: UUID | None = None,
        authorization: str | None = Header(default=None),
    ):
        """Who may do this on this object now, and through which role: for audits (stage 11)."""
        access, denied = authorize(authorization, "access.bindings.view")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                node = node_of(cur, scope_type, target_id)
                if node != model.GLOBAL and not access.allows("infrastructure.view", *node):
                    raise Refused(404, "not_found", "The object was not found.")
                cur.execute("""SELECT id, public_id, username, is_super_admin FROM users
                               WHERE deleted_at IS NULL AND is_active AND status='active' ORDER BY username""")
                people = cur.fetchall()
                result = []
                for user_id, public_id, username, is_super in people:
                    other = rbac.build_access(cur, user_id, username, is_super)
                    decision = other.decide(permission, node[0], node[1])
                    if decision.allowed:
                        binding = decision.binding
                        result.append({"administrator": {"id": str(public_id), "username": username},
                                       "role": decision.role,
                                       "through": None if binding is None else binding.node[0],
                                       "until": None if binding is None or binding.expires_at is None
                                       else _moment(binding.expires_at)})
            return {"permission": permission, "administrators": result}

        return answer(work)

    # ------------------------------------------------------------------ bindings

    @app.get("/api/v1/admin/administrators/{admin_public_id}/bindings")
    def bindings(admin_public_id: UUID, authorization: str | None = Header(default=None)):
        _access, denied = authorize(authorization, "access.bindings.view")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                user_id, _, _ = person(cur, admin_public_id)
                cur.execute(
                    """SELECT g.public_id, g.scope_type, g.target_id, g.effect, g.permissions, ur.public_id,
                              r.code, g.conditions, g.starts_at, g.expires_at, g.reason, g.created_at,
                              c.username, g.revoked_at, v.username, g.revoke_reason
                       FROM admin_access_grants g
                       LEFT JOIN user_roles ur ON ur.id = g.user_role_id
                       LEFT JOIN roles r ON r.id = ur.role_id
                       LEFT JOIN users c ON c.id = g.created_by
                       LEFT JOIN users v ON v.id = g.revoked_by
                       WHERE g.user_id = %s ORDER BY g.created_at, g.id""",
                    (user_id,),
                )
                rows = cur.fetchall()
                names = _names(cur, [(row[1], row[2]) for row in rows])
                hidden = registry.retired_words(cur)
            now = datetime.now(UTC)
            items = []
            for (ident, scope, target, effect, permissions, assignment, role, conditions, starts_at, expires_at,
                 reason, created_at, creator, revoked_at, revoker, revoke_reason) in rows:
                state = ("revoked" if revoked_at else "expired" if expires_at and expires_at <= now
                         else "scheduled" if starts_at and starts_at > now else "active")
                if role in hidden:  # a binding of a retired role: revoked by 1.19.0, never shown
                    continue
                items.append({
                    "id": str(ident), "scope_type": scope, "target": names.get((scope, target)),
                    "effect": effect, "permissions": permissions, "assignment": str(assignment) if assignment else None,
                    "role": role, "conditions": conditions, "starts_at": _moment(starts_at),
                    "expires_at": _moment(expires_at), "reason": reason or "", "created_at": _moment(created_at),
                    "created_by": creator, "revoked_at": _moment(revoked_at), "revoked_by": revoker,
                    "revoke_reason": revoke_reason, "state": state,
                })
            return {"bindings": items}

        return answer(work)

    def _names(cur, nodes: list[tuple[str, Any]]) -> dict[tuple[str, Any], dict[str, Any]]:
        found: dict[tuple[str, Any], dict[str, Any]] = {}
        for level, table in LEVEL_TABLES.items():
            ids = [target for scope, target in nodes if scope == level]
            if not ids:
                continue
            column = "name" if table != "network_subnets" else "name || ' (' || cidr::text || ')'"
            cur.execute(f"SELECT id, public_id, {column} FROM {table} WHERE id = ANY(%s)", (ids,))
            for ident, public_id, name in cur.fetchall():
                found[(level, ident)] = {"id": str(public_id), "name": name}
        return found

    @app.post("/api/v1/admin/administrators/{admin_public_id}/bindings")
    def add_binding(admin_public_id: UUID, data: BindingRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "access.bindings.manage")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                user_id, username, is_super = person(cur, admin_public_id)
                if user_id == access.user_id:
                    raise Refused(403, "own_account", "You cannot change your own access.")
                other = rbac.build_access(cur, user_id, username, is_super)
                node = node_of(cur, data.scope_type, data.target_id)
                if node != model.GLOBAL and not access.allows("infrastructure.view", *node):
                    raise Refused(404, "not_found", "The object was not found.")
                assignment_id = None
                if data.assignment is not None:
                    cur.execute("SELECT id FROM user_roles WHERE public_id=%s AND user_id=%s",
                                (str(data.assignment), user_id))
                    row = cur.fetchone()
                    if row is None:
                        raise Refused(404, "not_found", "The role assignment was not found.")
                    assignment_id = row[0]
                permissions = sorted({registry.canonical(p) for p in data.permissions}) if data.permissions else None
                binding = model.Binding(node, data.effect, frozenset(permissions) if permissions else None,
                                        str(data.assignment) if data.assignment else None, data.conditions,
                                        data.starts_at, data.expires_at)
                try:
                    model.validate_binding(other.subject, binding, other.hierarchy)
                except ValueError as error:
                    raise Refused(422, "invalid_binding", str(error)) from error
                if data.effect == "allow":
                    if node == model.GLOBAL and not access.is_super:
                        raise Refused(409, "protected_operation_required",
                                      "Access to everything is given by a protected operation.")
                    given = permissions or sorted(
                        set().union(*(r.permissions for r in other.roles
                                      if data.assignment is None or r.assignment == str(data.assignment))))
                    problems = model.check_delegation(access.subject, given, [node], access.hierarchy,
                                                      access.context, "access.bindings.manage")
                    if problems:
                        raise Refused(403, "delegation_denied", "You cannot give more than you have: " +
                                      "; ".join(problems[:5]))
                cur.execute(
                    """INSERT INTO admin_access_grants (user_id, scope_type, target_id, created_by, user_role_id,
                                                        effect, permissions, conditions, starts_at, expires_at, reason)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING public_id""",
                    (user_id, node[0], node[1], access.user_id, assignment_id, data.effect, permissions,
                     Jsonb(data.conditions), data.starts_at, data.expires_at, data.reason.strip()),
                )
                ident = cur.fetchone()[0]
                audit_trail.record(
                    cur, access.user_id, f"access.binding.{data.effect}", "administrator", str(admin_public_id), access=access,
                    details={"binding": str(ident), "scope_type": node[0], "target": node[1],
                             "permissions": permissions, "conditions": data.conditions,
                             "assignment": str(data.assignment) if data.assignment else None,
                             "starts_at": _moment(data.starts_at), "expires_at": _moment(data.expires_at),
                             "reason": data.reason.strip()},
                )
            return {"binding": str(ident)}

        return answer(work)

    @app.post("/api/v1/admin/bindings/{binding_id}/revoke")
    def revoke_binding(binding_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "access.bindings.manage")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    """SELECT g.id, g.user_id, u.public_id, g.revoked_at, g.scope_type, g.target_id, g.effect
                       FROM admin_access_grants g JOIN users u ON u.id = g.user_id WHERE g.public_id=%s FOR UPDATE""",
                    (str(binding_id),),
                )
                row = cur.fetchone()
                if row is None:
                    raise Refused(404, "not_found", "The binding was not found.")
                ident, user_id, owner, revoked_at, scope, target, effect = row
                if user_id == access.user_id:
                    raise Refused(403, "own_account", "You cannot change your own access.")
                if revoked_at is not None:
                    raise Refused(409, "already_revoked", "The binding was already revoked.")
                if scope != "global" and not access.allows("infrastructure.view", scope, target):
                    raise Refused(404, "not_found", "The binding was not found.")
                cur.execute(
                    "UPDATE admin_access_grants SET revoked_at=NOW(), revoked_by=%s, revoke_reason=%s WHERE id=%s",
                    (access.user_id, data.reason.strip(), ident),
                )
                audit_trail.record(cur, access.user_id, "access.binding.revoke", "administrator", str(owner), access=access,
                                   details={"binding": str(binding_id), "effect": effect, "scope_type": scope,
                                            "target": target, "reason": data.reason.strip()})
            return {}

        return answer(work)

    # ------------------------------------------------------------------ custom roles

    def save_role(code: str, data: CustomRoleRequest, authorization: str | None, creating: bool):
        _access, denied = authorize(authorization, "roles.custom.manage")
        if denied:
            return denied
        payload = verify_token(authorization)

        def work():
            try:
                permissions = registry.validate_custom_role(code, data.permissions, data.domain, data.max_days)
            except registry.RoleDefinitionError as error:
                raise Refused(422, error.code, str(error)) from error
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT is_system FROM roles WHERE code=%s AND organization_id IS NULL", (code,))
                row = cur.fetchone()
                if creating and row is not None:
                    raise Refused(409, "role_exists", "A role with this code exists.")
                if not creating and row is None:
                    raise Refused(404, "unknown_role", "This role does not exist.")
                cur.execute(
                    "SELECT sg_custom_role_save(%s,%s,%s,%s,%s,%s,%s)",
                    (payload["sid"], code, data.name, data.description, data.domain, data.max_days,
                     sorted(permissions)),
                )
                saved = cur.fetchone()[0]
            dangerous = sorted(p for p in permissions if registry.get(p).dangerous)
            return {"role": saved, "dangerous": dangerous}

        return answer(work)

    @app.post("/api/v1/admin/roles")
    def create_role(data: CustomRoleRequest, authorization: str | None = Header(default=None)):
        return save_role(data.code.strip().lower(), data, authorization, True)

    @app.put("/api/v1/admin/roles/{code}")
    def update_role(code: str, data: CustomRoleRequest, authorization: str | None = Header(default=None)):
        if data.code.strip().lower() != code.lower():
            return rbac.deny(422, "invalid_role_code", "The code of a role cannot be changed.")
        return save_role(code.lower(), data, authorization, False)

    @app.post("/api/v1/admin/roles/{code}/archive")
    def archive_role(code: str, data: ReasonRequest, authorization: str | None = Header(default=None)):
        _access, denied = authorize(authorization, "roles.custom.manage")
        if denied:
            return denied
        payload = verify_token(authorization)

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT sg_custom_role_archive(%s,%s,%s)", (payload["sid"], code.lower(), data.reason))
                ended = cur.fetchone()[0]
            return {"ended_assignments": ended}

        return answer(work)
