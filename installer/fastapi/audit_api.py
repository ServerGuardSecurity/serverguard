#!/usr/bin/env python3
"""Reading the audit log: for those with audit.view, and the history of an
object for those who may see it. Retired roles are never shown (1.19.0).

  GET /api/v1/audit/logs                          the log with filters (audit.view)
  GET /api/v1/audit/logs/export                   the same as CSV (audit.export)
  GET /api/v1/audit/history/{type}/{public_id}    who changed this object, and when
                                                  (audit.view, or audit.history.view
                                                  inside one's own access)
  GET /api/v1/audit/me                            own actions and refusals

Nothing here writes to the log, except the record that an export was made.
The API has no right to change or delete a record (migration 1.7.0).
"""

from __future__ import annotations

import csv
import io
import json
import logging
from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Query
from fastapi.responses import Response
from pydantic import AwareDatetime

import audit_trail
import permission_registry as registry
import rbac
from anchors import Refused, answer, moment

logger = logging.getLogger("serverguard.audit")

MAX_EXPORT = 50000
# Object types of the infrastructure, as audit records name them, and their tables.
OBJECTS = {
    "data_center": ("data_centers", "data_center"),
    "network_zone": ("network_zones", "network_zone"),
    "server_group": ("server_groups", "server_group"),
    "server": ("servers", "server"),
    "user": ("users", None),
    "incident": ("security_incidents", None),
    "maintenance_task": ("maintenance_tasks", None),
    "security_policy": ("security_policies", None),
}

Result = Literal["success", "failure", "denied"]

SELECT = """SELECT a.id, a.occurred_at, a.actor_user_id, u.username, a.action, a.resource_type, a.resource_id,
       a.result, host(a.source_ip), a.user_agent, a.details
  FROM audit_logs a LEFT JOIN users u ON u.id = a.actor_user_id"""


def describe(row: tuple[Any, ...], hidden: frozenset[str] = frozenset()) -> dict[str, Any]:
    """One record; `hidden` (registry.retired_words) are the retired roles, never shown."""
    number, at, _, username, action, kind, resource, result, ip, agent, details = row
    details = registry.hide_retired(details or {}, hidden)
    if resource in hidden:
        resource = None
    return {
        "id": number,
        "at": moment(at),
        "user": username or ("system" if row[2] is None else ""),
        "roles": details.get("roles", []),
        "permission": details.get("permission", ""),
        "action": action,
        "resource_type": kind,
        "resource_id": resource or "",
        "result": result,
        "ip": ip or "",
        "user_agent": agent or "",
        "request_id": details.get("request_id", ""),
        "reason": details.get("reason", ""),
        "details": details,
    }


def register_audit_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def run(authorization, permission, action):
        return answer(get_database_connection, authorize, authorization, permission, action,
                      "The audit log is temporarily unavailable.")

    def site_resources(cur, site: UUID) -> list[str]:
        """Public ids of a data center and of everything in it."""
        cur.execute(
            """SELECT d.public_id::text FROM data_centers d WHERE d.public_id=%(site)s
               UNION ALL SELECT z.public_id::text FROM network_zones z JOIN data_centers d ON d.id=z.data_center_id
                         WHERE d.public_id=%(site)s
               UNION ALL SELECT g.public_id::text FROM server_groups g JOIN network_zones z ON z.id=g.network_zone_id
                         JOIN data_centers d ON d.id=z.data_center_id WHERE d.public_id=%(site)s
               UNION ALL SELECT s.public_id::text FROM servers s JOIN data_centers d ON d.id=s.data_center_id
                         WHERE d.public_id=%(site)s""",
            {"site": str(site)},
        )
        return [row[0] for row in cur.fetchall()]

    def query(cur, filters: dict[str, Any], limit: int, offset: int) -> tuple[list[tuple[Any, ...]], int]:
        where = ["TRUE"]
        values: dict[str, Any] = {}
        if filters.get("user"):
            where.append("(LOWER(u.username) = %(user)s OR u.public_id::text = %(user)s)")
            values["user"] = filters["user"].strip().lower()
        if filters.get("role"):
            # The role recorded with the action; older records: a role the person ever had.
            where.append("""(a.details->'roles' ? %(role)s OR (NOT a.details ? 'roles' AND (
                EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                        WHERE ur.user_id=a.actor_user_id AND r.code=%(role)s)
                OR (%(role)s='super_admin' AND u.is_super_admin))))""")
            values["role"] = filters["role"]
        if filters.get("action"):
            where.append("a.action LIKE %(action)s")
            values["action"] = filters["action"].strip().replace("%", "").replace("*", "%") + (
                "" if "*" in filters["action"] else "%")
        if filters.get("resource_type"):
            where.append("a.resource_type = %(rtype)s")
            values["rtype"] = filters["resource_type"]
        if filters.get("resource_id"):
            where.append("a.resource_id = %(rid)s")
            values["rid"] = filters["resource_id"]
        if filters.get("result"):
            where.append("a.result = %(result)s")
            values["result"] = filters["result"]
        if filters.get("ip"):
            where.append("host(a.source_ip) = %(ip)s")
            values["ip"] = filters["ip"]
        if filters.get("since"):
            where.append("a.occurred_at >= %(since)s")
            values["since"] = filters["since"]
        if filters.get("until"):
            where.append("a.occurred_at < %(until)s")
            values["until"] = filters["until"]
        if filters.get("site"):
            where.append("a.resource_id = ANY(%(site_ids)s)")
            values["site_ids"] = site_resources(cur, filters["site"])
        if filters.get("actor_id"):
            where.append("a.actor_user_id = %(actor)s")
            values["actor"] = filters["actor_id"]
        if filters.get("resources"):
            where.append("a.resource_id = ANY(%(resources)s)")
            values["resources"] = filters["resources"]
        condition = " AND ".join(where)
        cur.execute(f"SELECT COUNT(*) FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_user_id WHERE {condition}",
                    values)
        total = cur.fetchone()[0]
        cur.execute(f"{SELECT} WHERE {condition} ORDER BY a.occurred_at DESC, a.id DESC LIMIT %(limit)s OFFSET %(offset)s",
                    {**values, "limit": limit, "offset": offset})
        return cur.fetchall(), total

    def filters_of(user, role, action, resource_type, resource_id, result, ip, since, until, site) -> dict[str, Any]:
        return {"user": user, "role": role, "action": action, "resource_type": resource_type,
                "resource_id": resource_id, "result": result, "ip": ip, "since": since, "until": until, "site": site}

    @app.get("/api/v1/audit/logs")
    def audit_log(
        user: str | None = Query(default=None, max_length=128),
        role: str | None = Query(default=None, max_length=64, pattern=r"^[a-z_]+$"),
        action: str | None = Query(default=None, max_length=128),
        resource_type: str | None = Query(default=None, max_length=64),
        resource_id: str | None = Query(default=None, max_length=128),
        result: Result | None = None,
        ip: str | None = Query(default=None, max_length=64),
        since: AwareDatetime | None = None,
        until: AwareDatetime | None = None,
        site: UUID | None = None,
        page: int = Query(default=1, ge=1, le=100000),
        page_size: int = Query(default=100, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ):
        def run_query(cur, access):
            rows, total = query(cur, filters_of(user, role, action, resource_type, resource_id, result, ip, since,
                                                 until, site), page_size, (page - 1) * page_size)
            return {
                "records": [describe(row, registry.retired_words(cur)) for row in rows],
                "pagination": {"total": total, "page": page, "page_size": page_size},
                "can_export": access.can("audit.export"),
            }

        return run(authorization, "audit.view", run_query)

    @app.get("/api/v1/audit/logs/export")
    def export_log(
        user: str | None = Query(default=None, max_length=128),
        role: str | None = Query(default=None, max_length=64, pattern=r"^[a-z_]+$"),
        action: str | None = Query(default=None, max_length=128),
        resource_type: str | None = Query(default=None, max_length=64),
        resource_id: str | None = Query(default=None, max_length=128),
        result: Result | None = None,
        ip: str | None = Query(default=None, max_length=64),
        since: AwareDatetime | None = None,
        until: AwareDatetime | None = None,
        site: UUID | None = None,
        format: Literal["csv", "json"] = "csv",
        authorization: str | None = Header(default=None),
    ):
        access, denied = authorize(authorization, "audit.export")
        if denied:
            return denied
        if not access.can("audit.view"):
            return rbac.deny(403, "permission_denied")
        filters = filters_of(user, role, action, resource_type, resource_id, result, ip, since, until, site)
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                rows, total = query(cur, filters, MAX_EXPORT, 0)
                hidden = registry.retired_words(cur)
                # The export itself is an action that the audit has to show.
                audit_trail.record(cur, access.user_id, "audit.export", "audit_log", None,
                                   {"filters": {key: str(value) for key, value in filters.items() if value},
                                    "records": len(rows), "format": format}, access=access)
        except psycopg.Error:
            logger.exception("Audit export failed")
            return rbac.deny(503, "unavailable", "The audit log is temporarily unavailable.")
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        records = [describe(row, hidden) for row in rows]
        if format == "json":
            body = json.dumps({"records": records, "total": total, "truncated": total > len(rows)},
                              ensure_ascii=False, indent=1)
            return Response(body, media_type="application/json",
                            headers={"Content-Disposition": f'attachment; filename="audit-{stamp}.json"'})
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        columns = ["id", "at", "user", "roles", "permission", "action", "resource_type", "resource_id", "result",
                   "reason", "ip", "request_id", "user_agent"]
        writer.writerow(columns)
        for record in records:
            writer.writerow([";".join(record[c]) if c == "roles" else _cell(record[c]) for c in columns])
        return Response("\ufeff" + buffer.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="audit-{stamp}.csv"'})

    @app.get("/api/v1/audit/history/{object_type}/{public_id}")
    def object_history(
        object_type: str,
        public_id: UUID,
        page: int = Query(default=1, ge=1, le=100000),
        page_size: int = Query(default=100, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ):
        if object_type not in OBJECTS:
            return rbac.deny(404, "not_found", "Unknown object type.")
        table, scope = OBJECTS[object_type]

        def history(cur, access):
            if not access.can("audit.view"):
                # Only objects of the infrastructure inside one's own access.
                if scope is None:
                    raise Refused(403, "permission_denied", "Your role does not permit this action.")
                cur.execute(f"SELECT id FROM {table} WHERE public_id=%s", (str(public_id),))  # noqa: S608 - fixed names
                row = cur.fetchone()
                if row is None or not access.allows("audit.history.view", scope, row[0]):
                    raise Refused(404, "not_found", "The object was not found.")
            rows, total = query(cur, {"resources": [str(public_id)]}, page_size, (page - 1) * page_size)
            hidden = registry.retired_words(cur)
            return {"records": [describe(row, hidden) for row in rows],
                    "pagination": {"total": total, "page": page, "page_size": page_size}}

        return run(authorization, "audit.history.view", history)

    @app.get("/api/v1/audit/me")
    def own_history(
        page: int = Query(default=1, ge=1, le=100000),
        page_size: int = Query(default=100, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ):
        def mine(cur, access):
            rows, total = query(cur, {"actor_id": access.user_id}, page_size, (page - 1) * page_size)
            hidden = registry.retired_words(cur)
            return {"records": [describe(row, hidden) for row in rows],
                    "pagination": {"total": total, "page": page, "page_size": page_size}}

        return run(authorization, "infrastructure.view", mine)


def _cell(value: Any) -> str:
    """A CSV cell that a spreadsheet does not run as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
