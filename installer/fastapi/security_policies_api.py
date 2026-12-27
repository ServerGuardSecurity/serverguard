#!/usr/bin/env python3
"""Security policies and their violations.

Two kinds, both checked against what agents already report:

  allowed_ports      {"allowed": [{"protocol": "tcp", "port": 22}, ...],
                      "exposures": ["network", "internet", "all"]}
                     A port open to one of these exposures and not in the list
                     is a violation (ports reported by the ports module).
  required_modules   {"modules": ["ssh", "users", ...]}
                     A module that is missing, turned off or failing is one.

  GET   /api/v1/security/policies                  policies one may see
  POST  /api/v1/security/policies                  create (security.policies.manage)
  GET   /api/v1/security/policies/{id}             with every version
  PATCH /api/v1/security/policies/{id}             new version: name, rules, enabled
  POST  /api/v1/security/policies/{id}/archive     no longer in force, kept
  GET   /api/v1/security/violations                what breaks policies now

A policy covers the whole organization, a data center, a network, a group or a
server. Creating or changing one needs security.policies.manage on that very
object; seeing its violations, the access to each server.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any, Literal
from uuid import UUID

from fastapi import FastAPI, Header
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, field_validator

import audit_trail
import rbac
from anchors import Refused, answer, moment
from notifications import record_event

logger = logging.getLogger("serverguard.policies")

Kind = Literal["allowed_ports", "required_modules"]
Scope = Literal["global", "data_center", "network_zone", "server_group", "server"]
TABLES = {"data_center": "data_centers", "network_zone": "network_zones", "server_group": "server_groups",
          "server": "servers"}
EXPOSURES = {"local", "network", "internet", "all"}


class Port(BaseModel):
    protocol: Literal["tcp", "udp"]
    port: int = Field(ge=1, le=65535)


class PortRules(BaseModel):
    allowed: list[Port] = Field(default_factory=list, max_length=500)
    exposures: list[Literal["local", "network", "internet", "all"]] = Field(
        default_factory=lambda: ["network", "internet", "all"], min_length=1)


class ModuleRules(BaseModel):
    modules: list[str] = Field(min_length=1, max_length=64)

    @field_validator("modules")
    @classmethod
    def names(cls, value: list[str]) -> list[str]:
        for name in value:
            if not name or len(name) > 64 or not name.replace("_", "").replace("-", "").isalnum():
                raise ValueError("A module name has letters, digits, - and _ only.")
        return sorted(set(value))


def clean_rules(kind: str, rules: dict[str, Any]) -> dict[str, Any]:
    model = PortRules if kind == "allowed_ports" else ModuleRules
    return model.model_validate(rules).model_dump()


class PolicyCreate(BaseModel):
    name: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=5000)
    kind: Kind
    scope: Scope
    target: UUID | None = None
    rules: dict[str, Any]
    enabled: bool = True


class PolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    rules: dict[str, Any] | None = None
    enabled: bool | None = None
    reason: str = Field(min_length=1, max_length=2000)


class Reason(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)


COLUMNS = """p.id, p.public_id, p.name, p.description, p.kind, p.scope_type, p.target_id, p.rules, p.enabled,
    p.version, c.username, e.username, p.created_at, p.updated_at, p.archived_at"""
FROM = "security_policies p LEFT JOIN users c ON c.id=p.created_by LEFT JOIN users e ON e.id=p.updated_by"


def register_policy_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def run(authorization, permission, action):
        return answer(get_database_connection, authorize, authorization, permission, action,
                      "Security policies are temporarily unavailable.")

    def covers(access: rbac.Access, permission: str, scope: str, target: int | None) -> bool:
        if scope == "global":
            return access.global_scope and access.full and access.can(permission)
        return access.allows(permission, scope, target)

    def target_name(cur, scope: str, target: int | None) -> dict[str, Any] | None:
        if scope == "global" or target is None:
            return None
        cur.execute(f"SELECT public_id, name FROM {TABLES[scope]} WHERE id=%s", (target,))  # noqa: S608
        row = cur.fetchone()
        return {"public_id": str(row[0]), "name": row[1]} if row else None

    def describe(cur, row: tuple[Any, ...]) -> dict[str, Any]:
        (_, public_id, name, description, kind, scope, target, rules, enabled, version, creator, editor, created,
         updated, archived) = row
        return {"public_id": str(public_id), "name": name, "description": description, "kind": kind,
                "scope": scope, "target": target_name(cur, scope, target), "rules": rules, "enabled": enabled,
                "version": version, "created_by": creator, "updated_by": editor, "created_at": moment(created),
                "updated_at": moment(updated), "archived_at": moment(archived)}

    def load(cur, access: rbac.Access, policy: UUID, permission: str, lock: bool = False) -> tuple[Any, ...]:
        cur.execute(f"SELECT {COLUMNS} FROM {FROM} WHERE p.public_id=%s {'FOR UPDATE OF p' if lock else ''}",
                    (str(policy),))
        row = cur.fetchone()
        if row is None or not covers_visible(access, row[5], row[6]):
            raise Refused(404, "not_found", "The policy was not found.")
        if not covers(access, permission, row[5], row[6]):
            raise Refused(403, "scope_denied", "This policy is outside your access.")
        return row

    def covers_visible(access: rbac.Access, scope: str, target: int | None) -> bool:
        # A policy of the whole organization is seen by everyone who sees policies.
        return scope == "global" or access.allows("security.policies.view", scope, target)

    def version(cur, row_id: int, number: int, name: str, rules, enabled: bool, archived: bool, actor: int,
                reason: str) -> None:
        cur.execute(
            """INSERT INTO security_policy_versions (policy_id, version, name, rules, enabled, archived, changed_by, reason)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
            (row_id, number, name, Jsonb(rules), enabled, archived, actor, reason),
        )

    # ------------------------------------------------------------------

    @app.get("/api/v1/security/policies")
    def list_policies(authorization: str | None = Header(default=None)):
        def action(cur, access):
            cur.execute(f"SELECT {COLUMNS} FROM {FROM} ORDER BY p.archived_at IS NOT NULL, p.kind, p.name")
            rows = [row for row in cur.fetchall() if covers_visible(access, row[5], row[6])]
            return {"policies": [describe(cur, row) for row in rows],
                    "can_manage": access.can("security.policies.manage")}

        return run(authorization, "security.policies.view", action)

    @app.post("/api/v1/security/policies")
    def create_policy(data: PolicyCreate, authorization: str | None = Header(default=None)):
        def action(cur, access):
            try:
                rules = clean_rules(data.kind, data.rules)
            except ValueError as error:
                raise Refused(422, "invalid", f"The rules are not valid: {error}") from None
            target = None
            if data.scope != "global":
                if data.target is None:
                    raise Refused(422, "invalid", "Choose the object the policy covers.")
                cur.execute(f"SELECT id FROM {TABLES[data.scope]} WHERE public_id=%s AND deleted_at IS NULL",  # noqa: S608
                            (str(data.target),))
                found = cur.fetchone()
                if found is None:
                    raise Refused(404, "not_found", "The object was not found.")
                target = found[0]
            if not covers(access, "security.policies.manage", data.scope, target):
                raise Refused(403, "scope_denied", "This object is outside your access.")
            cur.execute("SELECT id FROM organizations WHERE deleted_at IS NULL ORDER BY id LIMIT 1")
            organization = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO security_policies (organization_id, name, description, kind, scope_type, target_id,
                       rules, enabled, created_by, updated_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   RETURNING id, public_id""",
                (organization, data.name.strip(), data.description, data.kind, data.scope, target, Jsonb(rules),
                 data.enabled, access.user_id, access.user_id),
            )
            row_id, public_id = cur.fetchone()
            version(cur, row_id, 1, data.name.strip(), rules, data.enabled, False, access.user_id, "Created")
            audit_trail.record(cur, access.user_id, "policy.create", "security_policy", str(public_id),
                               {"kind": data.kind, "scope": data.scope}, access=access)
            record_event(cur, "security_policy_changed", "low", "Создана политика безопасности",
                         user_id=access.user_id, details={"username": access.username, "policy": data.name.strip()})
            return {"policy": {"public_id": str(public_id)}}

        return run(authorization, "security.policies.manage", action)

    @app.get("/api/v1/security/policies/{policy}")
    def get_policy(policy: UUID, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, policy, "security.policies.view")
            cur.execute(
                """SELECT v.version, v.name, v.rules, v.enabled, v.archived, u.username, v.changed_at, v.reason
                   FROM security_policy_versions v LEFT JOIN users u ON u.id=v.changed_by
                   WHERE v.policy_id=%s ORDER BY v.version DESC""",
                (row[0],),
            )
            versions = [{"version": number, "name": name, "rules": rules, "enabled": enabled, "archived": archived,
                         "changed_by": by, "changed_at": moment(at), "reason": reason}
                        for number, name, rules, enabled, archived, by, at, reason in cur.fetchall()]
            return {"policy": describe(cur, row), "versions": versions,
                    "can_manage": row[14] is None and covers(access, "security.policies.manage", row[5], row[6])}

        return run(authorization, "security.policies.view", action)

    @app.patch("/api/v1/security/policies/{policy}")
    def update_policy(policy: UUID, data: PolicyUpdate, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, policy, "security.policies.manage", lock=True)
            if row[14] is not None:
                raise Refused(409, "policy_archived", "An archived policy cannot be changed.")
            try:
                rules = clean_rules(row[4], data.rules) if data.rules is not None else row[7]
            except ValueError as error:
                raise Refused(422, "invalid", f"The rules are not valid: {error}") from None
            name = data.name.strip() if data.name else row[2]
            enabled = row[8] if data.enabled is None else data.enabled
            description = row[3] if data.description is None else data.description
            if (name, rules, enabled, description) == (row[2], row[7], row[8], row[3]):
                return {"version": row[9]}
            number = row[9] + 1
            cur.execute(
                """UPDATE security_policies SET name=%s, description=%s, rules=%s, enabled=%s, version=%s,
                       updated_by=%s, updated_at=NOW() WHERE id=%s""",
                (name, description, Jsonb(rules), enabled, number, access.user_id, row[0]),
            )
            version(cur, row[0], number, name, rules, enabled, False, access.user_id, data.reason.strip())
            audit_trail.record(cur, access.user_id, "policy.update", "security_policy", str(policy),
                               {"version": number, "enabled": enabled, "reason": data.reason.strip()}, access=access)
            record_event(cur, "security_policy_changed", "low", "Изменена политика безопасности",
                         user_id=access.user_id, details={"username": access.username, "policy": name,
                                                          "version": number})
            return {"version": number}

        return run(authorization, "security.policies.manage", action)

    @app.post("/api/v1/security/policies/{policy}/archive")
    def archive_policy(policy: UUID, data: Reason, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, policy, "security.policies.manage", lock=True)
            if row[14] is not None:
                raise Refused(409, "policy_archived", "The policy is archived already.")
            number = row[9] + 1
            cur.execute(
                """UPDATE security_policies SET enabled=FALSE, version=%s, updated_by=%s, updated_at=NOW(),
                       archived_at=NOW() WHERE id=%s""",
                (number, access.user_id, row[0]),
            )
            version(cur, row[0], number, row[2], row[7], False, True, access.user_id, data.reason.strip())
            audit_trail.record(cur, access.user_id, "policy.archive", "security_policy", str(policy),
                               {"reason": data.reason.strip()}, access=access)
            return {"version": number}

        return run(authorization, "security.policies.manage", action)

    @app.get("/api/v1/security/violations")
    def violations(authorization: str | None = Header(default=None)):
        def action(cur, access):
            return {"violations": find_violations(cur, access)}

        return run(authorization, "security.policies.view", action)


def policy_servers(cur, scope: str, target: int | None) -> list[int]:
    if scope == "global":
        cur.execute("SELECT id FROM servers WHERE deleted_at IS NULL")
    elif scope == "server":
        cur.execute("SELECT id FROM servers WHERE id=%s AND deleted_at IS NULL", (target,))
    elif scope == "server_group":
        cur.execute("SELECT id FROM servers WHERE server_group_id=%s AND deleted_at IS NULL", (target,))
    elif scope == "network_zone":
        cur.execute("SELECT id FROM servers WHERE network_zone_id=%s AND deleted_at IS NULL", (target,))
    else:
        cur.execute("SELECT id FROM servers WHERE data_center_id=%s AND deleted_at IS NULL", (target,))
    return [row[0] for row in cur.fetchall()]


def find_violations(cur, access: rbac.Access, limit: int = 2000) -> list[dict[str, Any]]:
    """Every server one may see, checked against every policy in force over it."""
    cur.execute("SELECT id, public_id, name, kind, scope_type, target_id, rules FROM security_policies "
                "WHERE enabled AND archived_at IS NULL")
    policies = cur.fetchall()
    found: list[dict[str, Any]] = []
    for _, policy_public, policy_name, kind, scope, target, rules in policies:
        servers = [server for server in policy_servers(cur, scope, target)
                   if access.allows("security.policies.view", "server", server)]
        if not servers:
            continue
        cur.execute(
            """SELECT s.id, s.public_id, s.name, t.network->'ports', a.metadata->'state'->'modules', a.last_heartbeat_at
               FROM servers s LEFT JOIN server_telemetry_latest t ON t.server_id=s.id
               LEFT JOIN server_agents a ON a.server_id=s.id AND a.agent_status <> 'revoked'
               WHERE s.id = ANY(%s)""",
            (servers,),
        )
        for _, server_public, server_name, ports, modules, heartbeat in cur.fetchall():
            if heartbeat is None:
                continue  # no agent has reported: nothing to check against
            problems = (port_problems(rules, ports) if kind == "allowed_ports" else module_problems(rules, modules))
            for problem in problems:
                found.append({"policy": {"public_id": str(policy_public), "name": policy_name, "kind": kind},
                              "server": {"public_id": str(server_public), "name": server_name}, **problem})
                if len(found) >= limit:
                    return found
    return found


def port_problems(rules: dict[str, Any], snapshot: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not snapshot:
        return []
    allowed = {(item["protocol"], item["port"]) for item in rules.get("allowed", [])}
    exposures = set(rules.get("exposures") or ["network", "internet", "all"]) & EXPOSURES
    problems = []
    for port in snapshot.get("ports", []) if isinstance(snapshot, dict) else []:
        key = (port.get("protocol"), port.get("port"))
        if port.get("exposure") in exposures and key not in allowed:
            problems.append({"kind": "port_not_allowed", "detail": f"{key[0]}/{key[1]}",
                             "exposure": port.get("exposure"), "program": port.get("program") or ""})
    return problems


def module_problems(rules: dict[str, Any], modules: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    reported = {module.get("name"): module for module in (modules or []) if isinstance(module, dict)}
    problems = []
    for name in rules.get("modules", []):
        module = reported.get(name)
        if module is None:
            problems.append({"kind": "module_missing", "detail": name})
        elif not module.get("enabled"):
            problems.append({"kind": "module_disabled", "detail": name})
        elif module.get("error"):
            problems.append({"kind": "module_failing", "detail": name, "error": str(module["error"])[:200]})
    return problems
