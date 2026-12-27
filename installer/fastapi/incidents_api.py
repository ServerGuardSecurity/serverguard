#!/usr/bin/env python3
"""Security incidents: registered, analysed, responded to, resolved and closed.

  GET  /api/v1/security/incidents                    list, with filters
  POST /api/v1/security/incidents                    register
  GET  /api/v1/security/incidents/{id}               details, history, linked events
  PATCH /api/v1/security/incidents/{id}              title, description, type, severity,
                                                     investigation, recommendations
  POST /api/v1/security/incidents/{id}/status        next step of the life cycle
  POST /api/v1/security/incidents/{id}/assign        who is responsible
  POST /api/v1/security/incidents/{id}/comments      a comment
  POST /api/v1/security/incidents/{id}/events        link security events

An incident belongs to a server, a network or a data center (or to the whole
organization): who may see and work on it follows from the access to that
object. Every change is a row of security_incident_events, which nobody can
change; a closed incident cannot be changed at all (triggers of 1.10.0).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from fastapi import FastAPI, Header, Query
from psycopg.types.json import Jsonb
from pydantic import AwareDatetime, BaseModel, Field

import audit_trail
import rbac
from anchors import Anchor, Refused, allows, answer, moment, person, resolve_anchor
from notifications import record_event

logger = logging.getLogger("serverguard.incidents")

Status = Literal["detected", "registered", "analyzing", "response_required", "remediation", "resolved", "closed"]
Severity = Literal["low", "medium", "high", "critical"]

# The life cycle: from each status the next ones.
TRANSITIONS: dict[str, set[str]] = {
    "detected": {"registered", "analyzing"},
    "registered": {"analyzing", "response_required", "resolved"},
    "analyzing": {"response_required", "remediation", "resolved"},
    "response_required": {"remediation", "analyzing", "resolved"},
    "remediation": {"resolved", "analyzing"},
    "resolved": {"closed", "analyzing"},
    "closed": set(),
}
INCIDENT_TYPES = (
    "unauthorized_access", "brute_force", "malware", "suspicious_connection", "policy_violation",
    "account_compromise", "data_leak", "configuration_change", "service_outage", "ot_process_anomaly", "other",
)

COLUMNS = """i.id, i.public_id, i.title, i.description, i.incident_type, i.severity, i.status, i.source,
    i.server_id, i.network_zone_id, i.data_center_id, s.public_id, s.name, z.name, d.name,
    a.public_id, a.username, c.username, i.detected_at, i.created_at, i.updated_at, i.resolved_at, i.closed_at,
    i.investigation, i.recommendations, i.resolution"""
FROM = """security_incidents i
    LEFT JOIN servers s ON s.id=i.server_id LEFT JOIN network_zones z ON z.id=i.network_zone_id
    LEFT JOIN data_centers d ON d.id=i.data_center_id LEFT JOIN users a ON a.id=i.assignee_id
    LEFT JOIN users c ON c.id=i.created_by"""


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=20000)
    incident_type: str = Field(default="other", pattern=r"^[a-z][a-z0-9_]{1,63}$")
    severity: Severity = "medium"
    server: UUID | None = None
    network: UUID | None = None
    data_center: UUID | None = None
    detected_at: AwareDatetime | None = None
    security_events: list[UUID] = Field(default_factory=list, max_length=100)


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=20000)
    incident_type: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]{1,63}$")
    severity: Severity | None = None
    investigation: str | None = Field(default=None, max_length=50000)
    recommendations: str | None = Field(default=None, max_length=20000)


class StatusChange(BaseModel):
    status: Status
    comment: str = Field(default="", max_length=20000)
    resolution: str | None = Field(default=None, max_length=20000)


class Assignment(BaseModel):
    assignee: UUID | None = None
    comment: str = Field(default="", max_length=20000)


class Comment(BaseModel):
    body: str = Field(min_length=1, max_length=20000)


class EventLinks(BaseModel):
    security_events: list[UUID] = Field(min_length=1, max_length=100)


def reference(number: int) -> str:
    return f"INC-{number:06d}"


def describe(row: tuple[Any, ...]) -> dict[str, Any]:
    (number, public_id, title, description, kind, severity, status, source, _server, _zone, _dc, server_public,
     server_name, zone_name, dc_name, assignee_public, assignee_name, created_by, detected_at, created_at,
     updated_at, resolved_at, closed_at, investigation, recommendations, resolution) = row
    return {
        "public_id": str(public_id),
        "reference": reference(number),
        "title": title,
        "description": description,
        "incident_type": kind,
        "severity": severity,
        "status": status,
        "source": source,
        "server": {"public_id": str(server_public), "name": server_name} if server_public else None,
        "network": zone_name,
        "data_center": dc_name,
        "assignee": {"public_id": str(assignee_public), "username": assignee_name} if assignee_public else None,
        "created_by": created_by,
        "detected_at": moment(detected_at),
        "created_at": moment(created_at),
        "updated_at": moment(updated_at),
        "resolved_at": moment(resolved_at),
        "closed_at": moment(closed_at),
        "investigation": investigation,
        "recommendations": recommendations,
        "resolution": resolution,
    }


def anchor_of(row: tuple[Any, ...]) -> Anchor:
    return Anchor(server_id=row[8], network_zone_id=row[9], data_center_id=row[10])


def register_incident_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def run(authorization, permission, action, failure="Incidents are temporarily unavailable."):
        return answer(get_database_connection, authorize, authorization, permission, action, failure)

    def load(cur, access: rbac.Access, incident: UUID, permission: str, lock: bool = False) -> tuple[Any, ...]:
        cur.execute(f"SELECT {COLUMNS} FROM {FROM} WHERE i.public_id=%s {'FOR UPDATE OF i' if lock else ''}",
                    (str(incident),))
        row = cur.fetchone()
        if row is None or not allows(access, "security.incidents.view", anchor_of(row)):
            raise Refused(404, "not_found", "The incident was not found.")  # not even that it exists
        if not allows(access, permission, anchor_of(row)):
            raise Refused(403, "scope_denied", "This incident is outside your access.")
        return row

    def history(cur, incident_id: int, kind: str, actor: int, body: str = "", old: Any = None, new: Any = None,
                details: dict[str, Any] | None = None) -> None:
        cur.execute(
            """INSERT INTO security_incident_events (incident_id, kind, actor_id, from_value, to_value, body, details)
               VALUES (%s,%s,%s,%s,%s,%s,%s)""",
            (incident_id, kind, actor, None if old is None else str(old), None if new is None else str(new),
             body, Jsonb(details or {})),
        )

    def link_events(cur, access: rbac.Access, incident_id: int, anchor: Anchor, events: list[UUID]) -> int:
        if not events:
            return 0
        cur.execute("SELECT id, server_id FROM security_events WHERE public_id = ANY(%s::uuid[])",
                    ([str(event) for event in events],))
        found = cur.fetchall()
        if len(found) != len(set(events)):
            raise Refused(404, "not_found", "A security event was not found.")
        for event_id, server_id in found:
            # Only events one may see, and only those of the incident's own server.
            if not (access.full or (server_id is not None and access.server_ok(server_id))):
                raise Refused(403, "scope_denied", "A security event is outside your access.")
            if anchor.server_id is not None and server_id not in (None, anchor.server_id):
                raise Refused(422, "invalid", "A security event belongs to another server.")
            cur.execute(
                """INSERT INTO security_incident_links (incident_id, security_event_id, linked_by)
                   VALUES (%s,%s,%s) ON CONFLICT DO NOTHING""",
                (incident_id, event_id, access.user_id),
            )
            if cur.rowcount:
                history(cur, incident_id, "event_linked", access.user_id, new=event_id)
        return len(found)

    def notify(cur, access: rbac.Access, event_type: str, title: str, row_or_id, details: dict[str, Any],
               server_id: int | None, recipients: list[int]) -> None:
        record_event(
            cur, event_type, "medium", title, user_id=access.user_id, server_id=server_id,
            details={"username": access.username, **details, "recipient_ids": recipients},
        )

    # ------------------------------------------------------------------

    @app.get("/api/v1/security/incidents")
    def list_incidents(
        status: str | None = Query(default=None, max_length=200),
        severity: Severity | None = None,
        assignee: Literal["me", "nobody"] | None = None,
        search: str | None = Query(default=None, max_length=128),
        page: int = Query(default=1, ge=1, le=100000),
        page_size: int = Query(default=50, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ):
        statuses = [part for part in (status or "").split(",") if part]
        if any(part not in TRANSITIONS for part in statuses):
            return rbac.deny(422, "invalid", "Unknown status.")

        def action(cur, access):
            cur.execute(
                f"""SELECT {COLUMNS} FROM {FROM}
                    WHERE (%(any_status)s OR i.status = ANY(%(statuses)s))
                      AND (%(severity)s::text IS NULL OR i.severity=%(severity)s)
                      AND (%(assignee)s::text IS NULL OR (%(assignee)s='me' AND i.assignee_id=%(me)s)
                           OR (%(assignee)s='nobody' AND i.assignee_id IS NULL))
                      AND (%(search)s::text IS NULL OR LOWER(i.title) LIKE %(search)s)
                    ORDER BY (i.status='closed'), CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                             WHEN 'medium' THEN 2 ELSE 3 END, i.detected_at DESC""",
                {"any_status": not statuses, "statuses": statuses, "severity": severity, "assignee": assignee,
                 "me": access.user_id, "search": f"%{search.strip().lower()}%" if search and search.strip() else None},
            )
            visible = [row for row in cur.fetchall() if allows(access, "security.incidents.view", anchor_of(row))]
            start = (page - 1) * page_size
            counts: dict[str, int] = {}
            for row in visible:
                counts[row[6]] = counts.get(row[6], 0) + 1
            return {
                "incidents": [describe(row) for row in visible[start:start + page_size]],
                "counts": counts,
                "pagination": {"total": len(visible), "page": page, "page_size": page_size},
                "types": list(INCIDENT_TYPES),
                "can_create": access.can("security.incidents.create"),
            }

        return run(authorization, "security.incidents.view", action)

    @app.post("/api/v1/security/incidents")
    def create_incident(data: IncidentCreate, authorization: str | None = Header(default=None)):
        def action(cur, access):
            anchor = resolve_anchor(cur, data.server, data.network, data.data_center)
            if not allows(access, "security.incidents.create", anchor):
                raise Refused(403, "scope_denied", "This object is outside your access.")
            cur.execute(
                """INSERT INTO security_incidents (organization_id, title, description, incident_type, severity,
                       status, source, data_center_id, network_zone_id, server_id, created_by, detected_at)
                   VALUES (%s,%s,%s,%s,%s,'registered',%s,%s,%s,%s,%s,COALESCE(%s,NOW()))
                   RETURNING id, public_id""",
                (anchor.organization_id, data.title.strip(), data.description, data.incident_type, data.severity,
                 "security_event" if data.security_events else "manual", anchor.data_center_id,
                 anchor.network_zone_id, anchor.server_id, access.user_id, data.detected_at),
            )
            number, public_id = cur.fetchone()
            history(cur, number, "created", access.user_id, new="registered",
                    details={"severity": data.severity, "type": data.incident_type})
            linked = link_events(cur, access, number, anchor, data.security_events)
            audit_trail.record(cur, access.user_id, "incident.create", "incident", str(public_id),
                               {"reference": reference(number), "severity": data.severity, "events": linked},
                               access=access)
            notify(cur, access, "incident_registered", "Зарегистрирован инцидент",
                   number, {"incident": reference(number), "title": data.title.strip()}, anchor.server_id, [])
            return {"incident": {"public_id": str(public_id), "reference": reference(number)}}

        return run(authorization, "security.incidents.create", action)

    @app.get("/api/v1/security/incidents/{incident}")
    def get_incident(incident: UUID, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, incident, "security.incidents.view")
            cur.execute(
                """SELECT e.kind, u.username, e.from_value, e.to_value, e.body, e.details, e.occurred_at
                   FROM security_incident_events e LEFT JOIN users u ON u.id=e.actor_id
                   WHERE e.incident_id=%s ORDER BY e.occurred_at, e.id""",
                (row[0],),
            )
            events = [
                {"kind": kind, "actor": actor or "", "from": old, "to": new, "body": body, "details": details,
                 "at": moment(at)}
                for kind, actor, old, new, body, details, at in cur.fetchall()
            ]
            cur.execute(
                """SELECT l.security_event_id, e.public_id, e.event_type, e.severity, e.title, e.occurred_at
                   FROM security_incident_links l LEFT JOIN security_events e ON e.id=l.security_event_id
                   WHERE l.incident_id=%s ORDER BY l.linked_at""",
                (row[0],),
            )
            linked = [
                {"public_id": str(public_id) if public_id else None, "event_type": kind, "severity": severity,
                 "title": title or "(removed by the retention rules)", "occurred_at": moment(at)}
                for _, public_id, kind, severity, title, at in cur.fetchall()
            ]
            anchor = anchor_of(row)
            return {
                "incident": describe(row),
                "history": events,
                "security_events": linked,
                "next_statuses": sorted(TRANSITIONS[row[6]]),
                "can": {
                    "update": row[6] != "closed" and allows(access, "security.incidents.update", anchor),
                    "assign": row[6] != "closed" and allows(access, "security.incidents.assign", anchor),
                    "close": row[6] == "resolved" and allows(access, "security.incidents.close", anchor),
                },
            }

        return run(authorization, "security.incidents.view", action)

    @app.get("/api/v1/security/incidents/{incident}/assignees")
    def incident_assignees(incident: UUID, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, incident, "security.incidents.assign")
            anchor = anchor_of(row)
            cur.execute("""SELECT id, public_id, username, first_name, last_name, is_super_admin FROM users
                           WHERE is_active AND status='active' AND deleted_at IS NULL
                           ORDER BY last_name, first_name, username""")
            people = []
            for person_id, public_id, username, first, last, is_super in cur.fetchall():
                theirs = rbac.build_access(cur, person_id, username, bool(is_super))
                if allows(theirs, "security.incidents.update", anchor):
                    people.append({"public_id": str(public_id), "username": username,
                                   "name": " ".join(part for part in (first, last) if part) or username})
            return {"assignees": people}

        return run(authorization, "security.incidents.assign", action)

    @app.patch("/api/v1/security/incidents/{incident}")
    def update_incident(incident: UUID, data: IncidentUpdate, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, incident, "security.incidents.update", lock=True)
            if row[6] == "closed":
                raise Refused(409, "incident_closed", "A closed incident cannot be changed.")
            current = {"title": row[2], "description": row[3], "incident_type": row[4], "severity": row[5],
                       "investigation": row[23], "recommendations": row[24]}
            changes = {key: value for key, value in data.model_dump(exclude_none=True).items()
                       if value != current[key]}
            if not changes:
                return {"changed": []}
            assignments = ", ".join(f"{key}=%({key})s" for key in changes)
            cur.execute(f"UPDATE security_incidents SET {assignments}, updated_at=NOW() WHERE id=%(id)s",
                        {**changes, "id": row[0]})
            for key, value in changes.items():
                if key in ("investigation", "recommendations"):
                    history(cur, row[0], key, access.user_id, body=value)
                else:
                    history(cur, row[0], "updated", access.user_id, old=current[key], new=value,
                            details={"field": key})
            audit_trail.record(cur, access.user_id, "incident.update", "incident", str(incident),
                               {"fields": sorted(changes)}, access=access)
            return {"changed": sorted(changes)}

        return run(authorization, "security.incidents.update", action)

    @app.post("/api/v1/security/incidents/{incident}/status")
    def change_status(incident: UUID, data: StatusChange, authorization: str | None = Header(default=None)):
        permission = "security.incidents.close" if data.status == "closed" else "security.incidents.update"

        def action(cur, access):
            row = load(cur, access, incident, permission, lock=True)
            old = row[6]
            if data.status not in TRANSITIONS[old]:
                raise Refused(409, "invalid_transition", f"An incident cannot go from {old} to {data.status}.")
            resolution = (data.resolution if data.resolution is not None else row[25]).strip()
            if data.status == "closed" and not resolution:
                raise Refused(422, "resolution_required", "Describe the result before the incident is closed.")
            cur.execute(
                """UPDATE security_incidents SET status=%(status)s::text, updated_at=NOW(), resolution=%(resolution)s,
                       resolved_at=CASE WHEN %(status)s::text='resolved' THEN NOW()
                                        WHEN %(status)s::text='closed' THEN resolved_at ELSE NULL END,
                       closed_at=CASE WHEN %(status)s::text='closed' THEN NOW() END,
                       closed_by=CASE WHEN %(status)s::text='closed' THEN %(me)s::bigint END
                   WHERE id=%(id)s""",
                {"status": data.status, "resolution": resolution, "me": access.user_id, "id": row[0]},
            )
            history(cur, row[0], "closed" if data.status == "closed" else "status", access.user_id,
                    body=data.comment, old=old, new=data.status)
            audit_trail.record(cur, access.user_id, "incident.status", "incident", str(incident),
                               {"from": old, "to": data.status}, access=access, permission=permission)
            cur.execute("SELECT assignee_id, created_by FROM security_incidents WHERE id=%s", (row[0],))
            people = [person_id for person_id in cur.fetchone() if person_id and person_id != access.user_id]
            notify(cur, access, "incident_status_changed", "Изменён статус инцидента", row[0],
                   {"incident": reference(row[0]), "from": old, "to": data.status}, row[8], people)
            return {"status": data.status}

        return run(authorization, permission, action)

    @app.post("/api/v1/security/incidents/{incident}/assign")
    def assign_incident(incident: UUID, data: Assignment, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, incident, "security.incidents.assign", lock=True)
            if row[6] == "closed":
                raise Refused(409, "incident_closed", "A closed incident cannot be changed.")
            assignee_id = None
            name = None
            if data.assignee is not None:
                assignee_id, name, is_super = person(cur, data.assignee)
                theirs = rbac.build_access(cur, assignee_id, name, is_super)
                # Responsible only somebody who can see and work on it.
                if not allows(theirs, "security.incidents.update", anchor_of(row)):
                    raise Refused(422, "assignee_not_permitted",
                                  "This administrator cannot work on incidents of this object.")
            cur.execute("UPDATE security_incidents SET assignee_id=%s, updated_at=NOW() WHERE id=%s",
                        (assignee_id, row[0]))
            history(cur, row[0], "assigned", access.user_id, body=data.comment, old=row[16], new=name)
            audit_trail.record(cur, access.user_id, "incident.assign", "incident", str(incident),
                               {"assignee": name}, access=access)
            if assignee_id and assignee_id != access.user_id:
                notify(cur, access, "incident_assigned", "Вам назначен инцидент", row[0],
                       {"incident": reference(row[0]), "title": row[2]}, row[8], [assignee_id])
            return {"assignee": name}

        return run(authorization, "security.incidents.assign", action)

    @app.post("/api/v1/security/incidents/{incident}/comments")
    def comment_incident(incident: UUID, data: Comment, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, incident, "security.incidents.update", lock=True)
            if row[6] == "closed":
                raise Refused(409, "incident_closed", "A closed incident cannot be changed.")
            history(cur, row[0], "comment", access.user_id, body=data.body.strip())
            cur.execute("UPDATE security_incidents SET updated_at=NOW() WHERE id=%s", (row[0],))
            return {"at": moment(datetime.now(UTC))}

        return run(authorization, "security.incidents.update", action)

    @app.post("/api/v1/security/incidents/{incident}/events")
    def link_incident_events(incident: UUID, data: EventLinks, authorization: str | None = Header(default=None)):
        def action(cur, access):
            row = load(cur, access, incident, "security.incidents.update", lock=True)
            if row[6] == "closed":
                raise Refused(409, "incident_closed", "A closed incident cannot be changed.")
            linked = link_events(cur, access, row[0], anchor_of(row), data.security_events)
            audit_trail.record(cur, access.user_id, "incident.link_events", "incident", str(incident),
                               {"events": linked}, access=access)
            return {"linked": linked}

        return run(authorization, "security.incidents.update", action)
