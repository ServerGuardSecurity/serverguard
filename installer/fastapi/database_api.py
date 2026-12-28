#!/usr/bin/env python3
"""Databases on servers (stage 10, 1.17.0).

* GET  /api/v1/databases?server=        database servers, databases and schemas this administrator may see
                                        (databases.view on each of them)
* POST /api/v1/databases                register a database server (PostgreSQL) on a server (databases.manage)
* POST /api/v1/databases/{id}/archive   take it out of the registry (databases.manage)

Databases and schemas come into the registry from the operations db_list and
db_schemas (server_operations.py): the result of such a run is read here.
Every operation on a database is decided on its node (database_instance ->
database -> database_schema), so a deny on one database keeps it closed
inside an allowed server.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header
from pydantic import BaseModel, Field

import audit_trail
import rbac
from protected_operations import answer_refusal, refusal

logger = logging.getLogger("serverguard.databases")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_$-]{0,254}$")
# Kept out of the registry: they are not databases of the company.
SYSTEM_SCHEMAS = {"information_schema", "pg_catalog", "pg_toast"}


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.answer = rbac.deny(status, code, message)


class DatabaseServerRequest(BaseModel):
    server: UUID
    name: str = Field(min_length=1, max_length=255)
    port: int = Field(default=5432, ge=1, le=65535)


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


def discover(cur, server_id: int, operation: str, parameters: dict, output: str) -> int:
    """Databases or schemas named in the output of a run: added to the registry. Returns how many are new."""
    cur.execute("SELECT id FROM managed_databases WHERE server_id=%s AND deleted_at IS NULL ORDER BY id LIMIT 1",
                (server_id,))
    row = cur.fetchone()
    if row is None:
        return 0  # no database server registered here: nothing to add to
    instance = row[0]
    names = [line.strip() for line in output.splitlines() if NAME.fullmatch(line.strip())]
    parent = None
    kind = "database"
    if operation == "db_schemas":
        kind = "schema"
        cur.execute("""SELECT id FROM managed_database_objects WHERE managed_database_id=%s AND kind='database'
                       AND name=%s AND deleted_at IS NULL""", (instance, parameters.get("database")))
        found = cur.fetchone()
        if found is None:
            return 0
        parent = found[0]
        names = [name for name in names if name not in SYSTEM_SCHEMAS and not name.startswith("pg_")]
    added = 0
    for name in names[:1000]:
        cur.execute(
            """INSERT INTO managed_database_objects (managed_database_id, parent_id, kind, name)
               VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id""",
            (instance, parent, kind, name),
        )
        added += cur.fetchone() is not None
    return added


def register_database_routes(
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
            logger.exception("Database registry request failed")
            return answer_refusal("unavailable", "The registry of databases is temporarily unavailable.")

    @app.get("/api/v1/databases")
    def databases(server: UUID | None = None, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "databases.view")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    f"""SELECT d.id, d.public_id, d.name, d.engine, d.port, v.public_id, v.name
                        FROM managed_databases d JOIN servers v ON v.id = d.server_id
                        WHERE d.deleted_at IS NULL AND v.deleted_at IS NULL {'AND v.public_id=%s' if server else ''}
                        ORDER BY v.name, d.name""",
                    (str(server),) if server else (),
                )
                instances = cur.fetchall()
                cur.execute("""SELECT id, public_id, managed_database_id, parent_id, kind, name
                               FROM managed_database_objects WHERE deleted_at IS NULL ORDER BY kind, name""")
                objects = cur.fetchall()
            items = []
            for ident, public_id, name, engine, port, server_public, server_name in instances:
                if not access.allows("databases.view", "database_instance", ident):
                    continue
                databases_here = []
                for oid, opublic, instance, _parent, kind, oname in objects:
                    if instance != ident or kind != "database" or not access.allows("databases.view", "database", oid):
                        continue
                    schemas = [{"id": str(spublic), "name": sname} for sid, spublic, _, sparent, skind, sname in objects
                               if skind == "schema" and sparent == oid
                               and access.allows("databases.view", "database_schema", sid)]
                    databases_here.append({
                        "id": str(opublic), "name": oname, "schemas": schemas,
                        "can_read": access.allows("databases.query.read", "database", oid),
                        "can_backup": access.allows("databases.manage", "database", oid),
                        "can_restore": access.allows("databases.restore", "database", oid)})
                items.append({"id": str(public_id), "name": name, "engine": engine, "port": port,
                              "server": {"id": str(server_public), "name": server_name}, "databases": databases_here,
                              "can_manage": access.allows("databases.manage", "database_instance", ident)})
            return {"databases": items}

        return answer(work)

    @app.post("/api/v1/databases")
    def register_database_server(data: DatabaseServerRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "databases.manage")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT id, organization_id FROM servers WHERE public_id=%s AND deleted_at IS NULL",
                            (str(data.server),))
                row = cur.fetchone()
                if row is None or not access.allows("infrastructure.view", "server", row[0]):
                    raise Refused(404, "not_found", "Server was not found.")
                if not access.allows("databases.manage", "server", row[0]):
                    raise Refused(403, "scope_denied", "You may not register databases on this server.")
                cur.execute(
                    """INSERT INTO managed_databases (organization_id, server_id, port, name, created_by)
                       VALUES (%s,%s,%s,%s,%s) RETURNING public_id""",
                    (row[1], row[0], data.port, data.name.strip(), access.user_id),
                )
                ident = cur.fetchone()[0]
                audit_trail.record(cur, access.user_id, "database.register", "server", str(data.server), access=access,
                                   details={"database_server": str(ident), "port": data.port, "name": data.name})
            return {"database_server": str(ident)}

        return answer(work)

    @app.post("/api/v1/databases/{database_id}/archive")
    def archive_database_server(database_id: UUID, data: ReasonRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "databases.manage")
        if denied:
            return denied

        def work():
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT id FROM managed_databases WHERE public_id=%s AND deleted_at IS NULL FOR UPDATE",
                            (str(database_id),))
                row = cur.fetchone()
                if row is None or not access.allows("databases.view", "database_instance", row[0]):
                    raise Refused(404, "not_found", "The database server was not found.")
                if not access.allows("databases.manage", "database_instance", row[0]):
                    raise Refused(403, "scope_denied", "You may not change this database server.")
                cur.execute("UPDATE managed_databases SET deleted_at=NOW() WHERE id=%s", (row[0],))
                cur.execute("UPDATE managed_database_objects SET deleted_at=NOW() WHERE managed_database_id=%s "
                            "AND deleted_at IS NULL", (row[0],))
                audit_trail.record(cur, access.user_id, "database.archive", "database_server", str(database_id),
                                   access=access, details={"reason": data.reason.strip()})
            return {}

        return answer(work)
