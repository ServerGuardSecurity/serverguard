#!/usr/bin/env python3
"""Maintenance: requests of operators and tasks for the support staff.

  GET  /api/v1/maintenance/tasks                 tasks one may see (filters: status, mine)
  POST /api/v1/maintenance/tasks                 a request (maintenance.request) or, with an
                                                 assignee, a task (maintenance.assign)
  GET  /api/v1/maintenance/tasks/{id}            details and history
  POST /api/v1/maintenance/tasks/{id}/assign     give it to somebody who may carry it out
  POST /api/v1/maintenance/tasks/{id}/start      the assignee starts
  POST /api/v1/maintenance/tasks/{id}/complete   the assignee reports and finishes
  POST /api/v1/maintenance/tasks/{id}/cancel     who assigns, or who asked for an open request
  POST /api/v1/maintenance/tasks/{id}/comments

Every task is about one server. Its assignee needs maintenance.work on that
server, which a Maintenance / Support account has only while its role lasts:
when the role ends, the task stays, but its assignee can no longer act on it.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any, Literal
from uuid import UUID

from fastapi import FastAPI, Header, Query
from pydantic import AwareDatetime, BaseModel, Field

import audit_trail
import rbac
from anchors import Anchor, Refused, answer, moment, person, resolve_anchor
from notifications import record_event

logger = logging.getLogger("serverguard.maintenance")

Priority = Literal["low", "normal", "high", "urgent"]
STATUSES = ("open", "assigned", "in_progress", "done", "cancelled")

COLUMNS = """t.id, t.public_id, t.kind, t.title, t.description, t.priority, t.status, t.server_id, s.public_id,
    s.name, z.name, t.requested_by, r.username, t.assignee_id, a.public_id, a.username, t.due_at, t.report,
    t.created_at, t.updated_at, t.started_at, t.completed_at, i.public_id"""
FROM = """maintenance_tasks t JOIN servers s ON s.id=t.server_id
    LEFT JOIN network_zones z ON z.id=s.network_zone_id LEFT JOIN users r ON r.id=t.requested_by
    LEFT JOIN users a ON a.id=t.assignee_id LEFT JOIN security_incidents i ON i.id=t.incident_id"""


class TaskCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=20000)
    server: UUID
    priority: Priority = "normal"
    due_at: AwareDatetime | None = None
    assignee: UUID | None = None
    incident: UUID | None = None


class TaskAssign(BaseModel):
    assignee: UUID
    due_at: AwareDatetime | None = None
    comment: str = Field(default="", max_length=20000)


class TaskComplete(BaseModel):
    report: str = Field(min_length=3, max_length=50000)


class Reason(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)


class Comment(BaseModel):
    body: str = Field(min_length=1, max_length=20000)


def eligible(cur, permission: str, kind: str, node: int) -> list[dict[str, Any]]:
    """Active administrators who have the permission on this object now."""
    cur.execute("""SELECT id, public_id, username, first_name, last_name, is_super_admin FROM users
                   WHERE is_active AND status='active' AND deleted_at IS NULL ORDER BY last_name, first_name, username""")
    people = []
    for person_id, public_id, username, first, last, is_super in cur.fetchall():
        access = rbac.build_access(cur, person_id, username, bool(is_super))
        if access.allows(permission, kind, node):
            primary = access.primary_role()
            ending = min((role.expires_at for role in access.roles if role.expires_at), default=None)
            people.append({"public_id": str(public_id), "username": username,
                           "name": " ".join(part for part in (first, last) if part) or username,
                           "role": primary.code if primary else "", "access_ends_at": moment(ending)})
    return people


def describe(row: tuple[Any, ...], me: int) -> dict[str, Any]:
    (_, public_id, kind, title, description, priority, status, _, server_public, server_name, zone_name,
     requested_by, requester, assignee_id, assignee_public, assignee_name, due_at, report, created_at,
     updated_at, started_at, completed_at, incident) = row
    return {
        "public_id": str(public_id),
        "reference": f"MT-{row[0]:06d}",
        "kind": kind,
        "title": title,
        "description": description,
        "priority": priority,
        "status": status,
        "server": {"public_id": str(server_public), "name": server_name, "network": zone_name},
        "requested_by": requester,
        "assignee": {"public_id": str(assignee_public), "username": assignee_name} if assignee_public else None,
        "mine": assignee_id == me,
        "requested_by_me": requested_by == me,
        "due_at": moment(due_at),
        "report": report,
        "created_at": moment(created_at),
        "updated_at": moment(updated_at),
        "started_at": moment(started_at),
        "completed_at": moment(completed_at),
        "incident": str(incident) if incident else None,
    }


def register_maintenance_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def run(authorization, permission, action):
        return answer(get_database_connection, authorize, authorization, permission, action,
                      "Maintenance is temporarily unavailable.")

    def visible(access: rbac.Access, row: tuple[Any, ...]) -> bool:
        return row[13] == access.user_id or row[11] == access.user_id or access.allows(
            "maintenance.view", "server", row[7])

    def load(cur, access: rbac.Access, task: UUID, lock: bool = False) -> tuple[Any, ...]:
        cur.execute(f"SELECT {COLUMNS} FROM {FROM} WHERE t.public_id=%s {'FOR UPDATE OF t' if lock else ''}",
                    (str(task),))
        row = cur.fetchone()
        if row is None or not visible(access, row):
            raise Refused(404, "not_found", "The task was not found.")
        return row

    def history(cur, task_id: int, kind: str, actor: int, body: str = "", old: Any = None, new: Any = None):
        cur.execute(
            """INSERT INTO maintenance_task_events (task_id, kind, actor_id, from_value, to_value, body)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            (task_id, kind, actor, None if old is None else str(old), None if new is None else str(new), body),
        )

    def check_assignee(cur, assignee: UUID, server_id: int) -> tuple[int, str]:
        assignee_id, name, is_super = person(cur, assignee)
        theirs = rbac.build_access(cur, assignee_id, name, is_super)
        if not theirs.allows("maintenance.work", "server", server_id):
            raise Refused(422, "assignee_not_permitted",
                          "This administrator cannot carry out maintenance on this server (role, access or its end).")
        return assignee_id, name

    def finished(row: tuple[Any, ...]) -> None:
        if row[6] in ("done", "cancelled"):
            raise Refused(409, "task_finished", "Finished maintenance work cannot be changed.")

    # ------------------------------------------------------------------

    @app.get("/api/v1/maintenance/tasks")
    def list_tasks(
        status: str | None = Query(default=None, max_length=100),
        mine: bool = False,
        authorization: str | None = Header(default=None),
    ):
        statuses = [part for part in (status or "").split(",") if part]
        if any(part not in STATUSES for part in statuses):
            return rbac.deny(422, "invalid", "Unknown status.")

        def action(cur, access):
            cur.execute(
                f"""SELECT {COLUMNS} FROM {FROM} WHERE (%(any)s OR t.status = ANY(%(statuses)s))
                      AND (NOT %(mine)s OR t.assignee_id=%(me)s)
                    ORDER BY t.status IN ('done','cancelled'), CASE t.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1
                             WHEN 'normal' THEN 2 ELSE 3 END, COALESCE(t.due_at, t.created_at)""",
                {"any": not statuses, "statuses": statuses, "mine": mine, "me": access.user_id},
            )
            rows = [row for row in cur.fetchall() if visible(access, row)][:500]
            return {
                "tasks": [describe(row, access.user_id) for row in rows],
                "can": {
                    "request": access.can("maintenance.request"),
                    "assign": access.can("maintenance.assign"),
                    "work": access.can("maintenance.work"),
                },
            }

        return run(authorization, "maintenance.view", action)

    @app.post("/api/v1/maintenance/tasks")
    def create_task(data: TaskCreate, authorization: str | None = Header(default=None)):
        permission = "maintenance.assign" if data.assignee else "maintenance.request"

        def action(cur, access):
            anchor: Anchor = resolve_anchor(cur, data.server, None, None)
            if not access.allows(permission, "server", anchor.server_id):
                raise Refused(403, "scope_denied", "This server is outside your access.")
            incident_id = None
            if data.incident is not None:
                cur.execute("SELECT id, server_id FROM security_incidents WHERE public_id=%s", (str(data.incident),))
                found = cur.fetchone()
                if found is None or not access.can("security.incidents.view") or found[1] not in (None, anchor.server_id):
                    raise Refused(404, "not_found", "The incident was not found.")
                incident_id = found[0]
            assignee_id, name = (None, None)
            if data.assignee:
                assignee_id, name = check_assignee(cur, data.assignee, anchor.server_id)
            cur.execute(
                """INSERT INTO maintenance_tasks (organization_id, kind, title, description, priority, status,
                       server_id, incident_id, requested_by, assignee_id, assigned_by, due_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id, public_id""",
                (anchor.organization_id, "task" if assignee_id else "request", data.title.strip(), data.description,
                 data.priority, "assigned" if assignee_id else "open", anchor.server_id, incident_id,
                 access.user_id, assignee_id, access.user_id if assignee_id else None, data.due_at),
            )
            number, public_id = cur.fetchone()
            history(cur, number, "created", access.user_id, new="assigned" if assignee_id else "open")
            if assignee_id:
                history(cur, number, "assigned", access.user_id, new=name)
                record_event(cur, "maintenance_task_assigned", "medium", "Вам назначена задача обслуживания",
                             user_id=access.user_id, server_id=anchor.server_id,
                             details={"username": access.username, "task": f"MT-{number:06d}",
                                      "title": data.title.strip(), "recipient_ids": [assignee_id]})
            audit_trail.record(cur, access.user_id, "maintenance.create", "maintenance_task", str(public_id),
                               {"kind": "task" if assignee_id else "request", "assignee": name}, access=access,
                               permission=permission)
            return {"task": {"public_id": str(public_id), "reference": f"MT-{number:06d}"}}

        return run(authorization, permission, action)

    @app.get("/api/v1/maintenance/assignees")
    def assignees(server: UUID, authorization: str | None = Header(default=None)):
        """Who may carry out maintenance on this server now (for the assignment form)."""
        def action(cur, access):
            anchor = resolve_anchor(cur, server, None, None)
            if not access.allows("maintenance.assign", "server", anchor.server_id):
                raise Refused(403, "scope_denied", "This server is outside your access.")
            return {"assignees": eligible(cur, "maintenance.work", "server", anchor.server_id)}

        return run(authorization, "maintenance.assign", action)

    @app.get("/api/v1/maintenance/tasks/{task}")
    def get_task(task: UUID, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, task)
            cur.execute(
                """SELECT e.kind, u.username, e.from_value, e.to_value, e.body, e.occurred_at
                   FROM maintenance_task_events e LEFT JOIN users u ON u.id=e.actor_id
                   WHERE e.task_id=%s ORDER BY e.occurred_at, e.id""",
                (row[0],),
            )
            events = [{"kind": kind, "actor": actor or "", "from": old, "to": new, "body": body, "at": moment(at)}
                      for kind, actor, old, new, body, at in cur.fetchall()]
            open_task = row[6] not in ("done", "cancelled")
            mine = row[13] == access.user_id and access.allows("maintenance.work", "server", row[7])
            return {
                "task": describe(row, access.user_id),
                "history": events,
                "can": {
                    "assign": open_task and access.allows("maintenance.assign", "server", row[7]),
                    "start": mine and row[6] == "assigned",
                    "complete": mine and row[6] in ("assigned", "in_progress"),
                    "cancel": open_task and (access.allows("maintenance.assign", "server", row[7])
                                             or (row[11] == access.user_id and row[6] == "open")),
                    "comment": open_task and (mine or access.allows("maintenance.comment", "server", row[7])),
                },
            }

        return run(authorization, "maintenance.view", action)

    @app.post("/api/v1/maintenance/tasks/{task}/assign")
    def assign_task(task: UUID, data: TaskAssign, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, task, lock=True)
            finished(row)
            if not access.allows("maintenance.assign", "server", row[7]):
                raise Refused(403, "scope_denied", "This server is outside your access.")
            assignee_id, name = check_assignee(cur, data.assignee, row[7])
            cur.execute(
                """UPDATE maintenance_tasks SET kind='task', status='assigned', assignee_id=%s, assigned_by=%s,
                       due_at=COALESCE(%s, due_at), started_at=NULL, updated_at=NOW() WHERE id=%s""",
                (assignee_id, access.user_id, data.due_at, row[0]),
            )
            history(cur, row[0], "assigned", access.user_id, body=data.comment, old=row[15], new=name)
            record_event(cur, "maintenance_task_assigned", "medium", "Вам назначена задача обслуживания",
                         user_id=access.user_id, server_id=row[7],
                         details={"username": access.username, "task": f"MT-{row[0]:06d}", "title": row[3],
                                  "recipient_ids": [assignee_id]})
            audit_trail.record(cur, access.user_id, "maintenance.assign", "maintenance_task", str(task),
                               {"assignee": name}, access=access)
            return {"assignee": name}

        return run(authorization, "maintenance.assign", action)

    def own_step(task: UUID, authorization: str | None, step: str, report: str | None = None):
        def action(cur, access):
            row = load(cur, access, task, lock=True)
            finished(row)
            if row[13] != access.user_id or not access.allows("maintenance.work", "server", row[7]):
                raise Refused(403, "not_assignee", "Only the assignee can do this, while their access lasts.")
            if step == "start":
                if row[6] != "assigned":
                    raise Refused(409, "invalid_transition", "Only an assigned task can be started.")
                cur.execute("UPDATE maintenance_tasks SET status='in_progress', started_at=NOW(), updated_at=NOW() "
                            "WHERE id=%s", (row[0],))
                history(cur, row[0], "status", access.user_id, old=row[6], new="in_progress")
            else:
                cur.execute(
                    """UPDATE maintenance_tasks SET status='done', report=%s, completed_at=NOW(),
                           started_at=COALESCE(started_at, NOW()), updated_at=NOW() WHERE id=%s""",
                    (report.strip(), row[0]),
                )
                history(cur, row[0], "report", access.user_id, body=report.strip())
                history(cur, row[0], "status", access.user_id, old=row[6], new="done")
                record_event(cur, "maintenance_task_finished", "low", "Задача обслуживания выполнена",
                             user_id=access.user_id, server_id=row[7],
                             details={"username": access.username, "task": f"MT-{row[0]:06d}", "title": row[3],
                                      "recipient_ids": [row[11]]})
            audit_trail.record(cur, access.user_id, f"maintenance.{step}", "maintenance_task", str(task), {},
                               access=access)
            return {"status": "in_progress" if step == "start" else "done"}

        return run(authorization, "maintenance.work", action)

    @app.post("/api/v1/maintenance/tasks/{task}/start")
    def start_task(task: UUID, authorization: str | None = Header(default=None)):
        return own_step(task, authorization, "start")

    @app.post("/api/v1/maintenance/tasks/{task}/complete")
    def complete_task(task: UUID, data: TaskComplete, authorization: str | None = Header(default=None)):
        return own_step(task, authorization, "complete", data.report)

    @app.post("/api/v1/maintenance/tasks/{task}/cancel")
    def cancel_task(task: UUID, data: Reason, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, task, lock=True)
            finished(row)
            own_request = row[11] == access.user_id and row[6] == "open"
            if not (own_request or access.allows("maintenance.assign", "server", row[7])):
                raise Refused(403, "permission_denied", "Your role does not permit this action.")
            cur.execute("UPDATE maintenance_tasks SET status='cancelled', updated_at=NOW() WHERE id=%s", (row[0],))
            history(cur, row[0], "status", access.user_id, body=data.reason.strip(), old=row[6], new="cancelled")
            audit_trail.record(cur, access.user_id, "maintenance.cancel", "maintenance_task", str(task),
                               {"reason": data.reason.strip()}, access=access)
            return {"status": "cancelled"}

        return run(authorization, "maintenance.view", action)

    @app.post("/api/v1/maintenance/tasks/{task}/comments")
    def comment_task(task: UUID, data: Comment, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, task, lock=True)
            finished(row)
            mine = row[13] == access.user_id and access.allows("maintenance.work", "server", row[7])
            if not (mine or access.allows("maintenance.comment", "server", row[7])):
                raise Refused(403, "permission_denied", "Your role does not permit this action.")
            history(cur, row[0], "comment", access.user_id, body=data.body.strip())
            cur.execute("UPDATE maintenance_tasks SET updated_at=NOW() WHERE id=%s", (row[0],))
            return {}

        return run(authorization, "maintenance.comment", action)
