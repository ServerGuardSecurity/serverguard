#!/usr/bin/env python3
"""Editing infrastructure objects: names, descriptions and properties.

  PATCH /api/v1/infrastructure/data-centers/{id}
  PATCH /api/v1/infrastructure/networks/{id}
  PATCH /api/v1/infrastructure/server-groups/{id}
  PATCH /api/v1/infrastructure/servers/{id}

What an object belongs to (organization, data center, network type, group) is
not changed here: moving an object between an IT and an OT network would move
it from one administrator to another. The database lets the API change only
the columns below (migration 1.10.0).

Needs infrastructure.update on the object through a role whose part of the
infrastructure contains it. A data center belongs to both parts, so only a
role over all of it or over IT may change one; the OT administrator sees it.
Every change is recorded with old and new values.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable
from typing import Any, Literal
from uuid import UUID

from fastapi import FastAPI, Header
from pydantic import BaseModel, Field, field_validator

import audit_trail
import rbac
from anchors import Refused, answer

logger = logging.getLogger("serverguard.infrastructure_edit")

ServerType = Literal["general", "database", "application", "web", "iot", "industrial", "virtual", "physical", "other"]


class DataCenterUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    location: str | None = Field(default=None, max_length=255)
    timezone: str | None = Field(default=None, max_length=64)


class NetworkUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    security_level: Literal["low", "standard", "high", "critical"] | None = None


class GroupUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=5000)


class ServerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    server_type: ServerType | None = None
    criticality: Literal["low", "normal", "high", "critical"] | None = None
    management_ip: str | None = Field(default=None, max_length=64)
    public_ip: str | None = Field(default=None, max_length=64)
    management_port: int | None = Field(default=None, ge=1, le=65535)
    management_url: str | None = Field(default=None, min_length=1, max_length=1024)
    management_username: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("management_ip", "public_ip")
    @classmethod
    def address(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return value
        return str(ipaddress.ip_address(value.strip()))


# table, scope kind, editable columns, columns that only a role with connection rights may change
OBJECTS: dict[str, tuple[str, str, type[BaseModel]]] = {
    "data-centers": ("data_centers", "data_center", DataCenterUpdate),
    "networks": ("network_zones", "network_zone", NetworkUpdate),
    "server-groups": ("server_groups", "server_group", GroupUpdate),
    "servers": ("servers", "server", ServerUpdate),
}
CONNECTION_FIELDS = {"management_ip", "public_ip", "management_port", "management_url", "management_username"}


def editable(access: rbac.Access, kind: str, node_id: int) -> bool:
    if kind == "data_center":
        return access.in_scope(kind, node_id) and any(
            "infrastructure.update" in role.permissions and role.domain in ("all", "it") for role in access.roles)
    return access.allows("infrastructure.update", kind, node_id)


def register_infrastructure_edit_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def edit(path: str, public_id: UUID, data: BaseModel, authorization: str | None):
        table, kind, _ = OBJECTS[path]
        changes_asked = data.model_dump(exclude_unset=True)

        def action(cur, access):
            columns = list(changes_asked)
            if not columns:
                return {"changed": []}
            cur.execute(
                f"SELECT id, {', '.join(columns)} FROM {table} WHERE public_id=%s AND deleted_at IS NULL FOR UPDATE",  # noqa: S608 - names are fixed above
                (str(public_id),),
            )
            row = cur.fetchone()
            if row is None or not access.in_scope(kind, row[0]):
                raise Refused(404, "not_found", "The object was not found.")
            if not editable(access, kind, row[0]):
                raise Refused(403, "permission_denied", "Your role does not permit changing this object.")
            if CONNECTION_FIELDS & set(columns) and not access.allows("infrastructure.connection.view", kind, row[0]):
                raise Refused(403, "permission_denied", "Your role does not permit changing connection details.")
            old = {column: _plain(value) for column, value in zip(columns, row[1:], strict=True)}
            changes = {key: value for key, value in changes_asked.items() if value != old[key]}
            if "name" in changes and not (changes["name"] or "").strip():
                raise Refused(422, "invalid", "The name cannot be empty.")
            if not changes:
                return {"changed": []}
            assignments = ", ".join(f"{column}=%({column})s" for column in changes)
            cur.execute(f"UPDATE {table} SET {assignments}, updated_at=NOW() WHERE id=%(id)s",  # noqa: S608
                        {**changes, "id": row[0]})
            audit_trail.record(
                cur, access.user_id, f"{kind}.update", kind, str(public_id),
                {"changes": {key: [old[key], value] for key, value in changes.items()}},
                access=access, permission="infrastructure.update",
            )
            return {"changed": sorted(changes)}

        return answer(get_database_connection, authorize, authorization, "infrastructure.update", action,
                      "The object could not be changed.")

    @app.patch("/api/v1/infrastructure/data-centers/{public_id}")
    def update_data_center(public_id: UUID, data: DataCenterUpdate, authorization: str | None = Header(default=None)):
        return edit("data-centers", public_id, data, authorization)

    @app.patch("/api/v1/infrastructure/networks/{public_id}")
    def update_network(public_id: UUID, data: NetworkUpdate, authorization: str | None = Header(default=None)):
        return edit("networks", public_id, data, authorization)

    @app.patch("/api/v1/infrastructure/server-groups/{public_id}")
    def update_group(public_id: UUID, data: GroupUpdate, authorization: str | None = Header(default=None)):
        return edit("server-groups", public_id, data, authorization)

    @app.patch("/api/v1/infrastructure/servers/{public_id}")
    def update_server(public_id: UUID, data: ServerUpdate, authorization: str | None = Header(default=None)):
        return edit("servers", public_id, data, authorization)


def _plain(value: Any) -> Any:
    return value if value is None or isinstance(value, (str, int, float, bool)) else str(value)
