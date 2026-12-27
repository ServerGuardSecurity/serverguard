#!/usr/bin/env python3
"""Notifications: who has to know about which event, and how.

    security_events -> worker (category, grouping, recipients) -> queue -> client

* An event is stored before it is processed, so a restart loses nothing.
* The worker has its own thread: agents and the API never wait for it.
* Repeated events join one notification; it is pushed once, and once more
  only if it becomes more serious.
* The only channel is the desktop client. It collects its queue and confirms
  what it has shown; unconfirmed messages are offered again a few times.

Global rules are in system_settings ("notification_policy"), personal ones in
notification_preferences.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, UTC
from typing import Any, Literal
from collections.abc import Callable
from uuid import UUID
from zoneinfo import ZoneInfo

import psycopg
from fastapi import FastAPI, Header, Query
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from rbac import Access, build_access
import lifecycle

logger = logging.getLogger("serverguard.notifications")

Level = Literal["low", "medium", "high", "critical"]
Category = Literal["security", "connections", "servers", "controllers", "administration", "system"]
LEVELS = ["low", "medium", "high", "critical"]
CATEGORIES = ["security", "connections", "servers", "controllers", "administration", "system"]

POLICY_KEY = "notification_policy"
WORKER_SECONDS = 3
BATCH = 200
# A lost server may turn out to be part of a lost controller a moment later.
HOLD_SECONDS = 30
# Even when events never stop, a new notification starts after this time.
MAX_GROUP_HOURS = 24
# Minutes until a message that was not confirmed is offered again.
RETRY_MINUTES = (1, 5, 15, 60)
MAX_ATTEMPTS = len(RETRY_MINUTES) + 1

# Types that are not listed come from the security modules of the agent.
EVENT_CATEGORIES: dict[str, str] = {
    "connection_warning": "connections",
    "connection_restored": "connections",
    "central_unreachable": "connections",
    "central_outage_log": "connections",
    "server_lost": "servers",
    "server_back": "servers",
    "disk_high": "servers",
    "disk_critical": "servers",
    "disk_ok": "servers",
    "memory_high": "servers",
    "memory_ok": "servers",
    "controller_lost": "controllers",
    "controller_replaced": "controllers",
    "controller_restored": "controllers",
    "administrator_created": "administration",
    "administrator_deleted": "administration",
    "administrator_access_changed": "administration",
    "administrator_registered": "administration",
    "invitation_recreated": "administration",
    "agent_settings_changed": "administration",
    "agent_revoked": "administration",
    "sessions_revoked": "administration",
    "protected_operation_bypass": "administration",
    "super_admin_appointed": "administration",
    "map_settings_changed": "administration",
    "notification_policy_changed": "administration",
    "central_started": "system",
    "agent_module_failed": "system",
    "agent_module_ok": "system",
}

# A viewer never gets security and administration messages.
VIEWER_CATEGORIES = {"connections", "servers", "controllers"}
# What each role is told about. Several roles: everything of each of them.
# Where (which servers) is decided by the access of the recipient, so an OT
# Administrator hears only of OT servers.
ROLE_CATEGORIES: dict[str, set[str]] = {
    "super_admin": set(CATEGORIES),
    "infrastructure_admin": {"connections", "servers", "controllers", "security", "system"},
    "security_admin": {"security", "administration", "system"},
    "ot_admin": {"connections", "servers", "controllers", "security", "system"},
    "operator": {"connections", "servers", "controllers", "security", "system"},
    "maintenance_support": {"connections", "servers", "system"},
    "auditor": {"administration", "security"},
    "viewer": VIEWER_CATEGORIES,
}
EVENT_CATEGORIES.update({
    "incident_registered": "security",
    "incident_assigned": "security",
    "incident_status_changed": "security",
    "maintenance_task_assigned": "servers",
    "maintenance_task_finished": "servers",
    "role_assigned": "administration",
    "role_revoked": "administration",
    "administrator_blocked": "administration",
    "administrator_unblocked": "administration",
    "security_policy_changed": "security",
})


def categories_of(access: Access) -> set[str]:
    return set().union(*(ROLE_CATEGORIES.get(role.code, set()) for role in access.roles)) if access.roles else set()


# ==========================================================================
# Settings
# ==========================================================================


class Preferences(BaseModel):
    in_app: bool = True
    push: bool = True
    categories: list[Category] = Field(default=list(CATEGORIES), max_length=20)
    levels: list[Level] = Field(default=list(LEVELS), max_length=10)
    push_levels: list[Level] = Field(default=["high", "critical"], max_length=10)
    # With all_servers off only events of these servers and groups count.
    all_servers: bool = True
    servers: list[UUID] = Field(default=[], max_length=1000)
    groups: list[UUID] = Field(default=[], max_length=1000)
    quiet: bool = False
    quiet_from: str = Field(default="22:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    quiet_to: str = Field(default="07:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    digest: Literal["off", "daily", "interval"] = "off"
    digest_time: str = Field(default="09:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    digest_hours: int = Field(default=4, ge=1, le=24)
    timezone: str = Field(default="UTC", max_length=64)


class Policy(BaseModel):
    """Global rules, changed only by a Super Administrator."""

    # Critical notifications of these categories cannot be switched off.
    mandatory_critical: bool = True
    mandatory_categories: list[Category] = Field(default=list(CATEGORIES), max_length=20)
    group_minutes: int = Field(default=10, ge=1, le=1440)
    retention_days: int = Field(default=180, ge=7, le=3650)
    disk_high: int = Field(default=90, ge=50, le=99)
    disk_critical: int = Field(default=95, ge=51, le=100)
    memory_high: int = Field(default=95, ge=50, le=100)
    memory_minutes: int = Field(default=10, ge=1, le=1440)


class PushConfirmation(BaseModel):
    ids: list[UUID] = Field(min_length=1, max_length=100)


@dataclass
class Recipient:
    id: int
    username: str
    access: Access
    categories: set[str]
    is_super: bool = False
    preferences: Preferences = field(default_factory=Preferences)


@dataclass
class Event:
    id: int
    type: str
    level: str
    category: str
    source: str
    title: str
    occurred_at: datetime
    server_id: int | None = None
    server: str | None = None  # public id
    group: str | None = None  # public id of the server group
    zone: int | None = None
    controller: int | None = None  # the server that controls this one
    user_id: int | None = None
    details: dict[str, Any] = field(default_factory=dict)


# ==========================================================================
# Rules (no database)
# ==========================================================================


def category_of(event_type: str) -> str:
    if event_type.startswith(("operation_", "security_key_")):
        return "administration"
    return EVENT_CATEGORIES.get(event_type, "security")


def is_about_operation(event: Event) -> bool:
    """News about protected operations and security keys. Nobody can switch them off."""
    return event.source == "central" and event.type.startswith(("operation_", "protected_operation_", "security_key_"))


def level_of(severity: str, event_type: str, criticality: str | None) -> str:
    if event_type == "server_lost" and criticality == "critical":
        return "critical"
    return severity if severity in LEVELS else "low"


def group_keys(event: Event) -> list[str]:
    """Keys of notifications this event may join, best first.

    The last one is used for a new notification.
    """
    if event.type in ("server_lost", "server_back"):
        own = f"{event.type}:zone:{event.zone}"
        # Servers that disappear together with their controller belong to it.
        if event.type == "server_lost" and event.controller:
            return [f"controller_lost:{event.controller}", own]
        return [own]
    if event.type == "connection_warning" and event.controller:
        return [f"controller_lost:{event.controller}", f"connection_warning:{event.controller}"]
    if event.server_id is not None:
        return [f"{event.type}:{event.server_id}"]
    subject = event.details.get("operation_id") or event.details.get("key_id")
    if subject and is_about_operation(event):
        return [f"{event.type}:{subject}"]  # every operation and every key counts
    # Without a server: repeated actions of, or attempts on, the same account.
    return [f"{event.type}:{str(event.details.get('username') or '')[:128]}"]


def is_allowed(recipient: Recipient, event: Event) -> bool:
    """What the user may know about, whatever the personal settings are."""
    if event.category not in recipient.categories or not recipient.access.can("infrastructure.view"):
        return False
    if event.server_id is not None:
        return recipient.access.server_ok(event.server_id)
    if is_about_operation(event) and event.details.get("initiator_id") == recipient.id:
        return True
    # Work given to somebody by name (an incident, a maintenance task, a role).
    if recipient.id in (event.details.get("recipient_ids") or ()):
        return True
    return recipient.access.full


def is_mandatory(policy: Policy, event_level: str, category: str) -> bool:
    return policy.mandatory_critical and event_level == "critical" and category in policy.mandatory_categories


def local_time(moment: datetime, name: str) -> datetime:
    try:
        return moment.astimezone(ZoneInfo(name))
    except (KeyError, ValueError, OSError):
        return moment.astimezone(UTC)


def is_quiet(preferences: Preferences, now: datetime) -> bool:
    if not preferences.quiet:
        return False
    clock = local_time(now, preferences.timezone).strftime("%H:%M")
    start, end = preferences.quiet_from, preferences.quiet_to
    return start <= clock < end if start <= end else clock >= start or clock < end


def decide(recipient: Recipient, event: Event, policy: Policy, now: datetime) -> tuple[bool, str | None]:
    """(show in the notification center, push: "pending", "suppressed" or None)."""
    if not is_allowed(recipient, event):
        return False, None
    if is_mandatory(policy, event.level, event.category) or is_about_operation(event):
        return True, "pending"

    wanted = recipient.preferences
    if event.category not in wanted.categories or event.level not in wanted.levels:
        return False, None
    if (
        not wanted.all_servers
        and event.server_id is not None
        and event.server not in {str(i) for i in wanted.servers}
        and event.group not in {str(i) for i in wanted.groups}
    ):
        return False, None
    push = None
    if wanted.push and event.level in wanted.push_levels:
        push = "suppressed" if is_quiet(wanted, now) else "pending"
    return wanted.in_app, push


def digest_due(preferences: Preferences, last: datetime, now: datetime) -> bool:
    if preferences.digest == "interval":
        return now - last >= timedelta(hours=preferences.digest_hours)
    if preferences.digest != "daily":
        return False
    local = local_time(now, preferences.timezone)
    planned = datetime.combine(local.date(), time.fromisoformat(preferences.digest_time), local.tzinfo)
    if local < planned:
        planned -= timedelta(days=1)
    return last < planned


def percent(values: Any) -> float | None:
    try:
        return 100 * float(values["used_bytes"]) / float(values["total_bytes"])
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return None


def check_health(
    old: dict[str, Any],
    disk: float | None,
    memory: float | None,
    failed_modules: dict[str, str],
    policy: Policy,
    now: float,
) -> tuple[dict[str, Any], list[tuple[str, str, str, dict[str, Any]]]]:
    """Compare the last telemetry with the known state of a server.

    Returns (new state, [(event type, severity, title, details)]). Only
    changes are events. A value must fall a little below its limit before the
    problem is over, so that it does not come and go all the time.
    """
    state = dict(old)
    events = []

    if disk is not None:
        before = state.get("disk", "ok")
        margin = {"ok": (0, 0), "high": (3, 0), "critical": (3, 3)}[before]
        current = (
            "critical"
            if disk >= policy.disk_critical - margin[1]
            else "high"
            if disk >= policy.disk_high - margin[0]
            else "ok"
        )
        details = {"used_percent": round(disk, 1)}
        if current != before:
            if current == "critical":
                events.append(("disk_critical", "critical", "Диск почти заполнен", details))
            elif current == "high" and before == "ok":
                events.append(("disk_high", "high", "Заканчивается место на диске", details))
            elif current == "ok":
                events.append(("disk_ok", "info", "На диске снова достаточно места", details))
        state["disk"] = current

    if memory is not None:
        details = {"used_percent": round(memory, 1)}
        if memory >= policy.memory_high - (5 if state.get("memory") else 0):
            since = state.setdefault("memory_since", now)
            if not state.get("memory") and now - since >= policy.memory_minutes * 60:
                state["memory"] = True
                events.append(("memory_high", "medium", "Память почти заполнена", details))
        else:
            state.pop("memory_since", None)
            if state.pop("memory", False):
                events.append(("memory_ok", "info", "Память снова свободна", details))

    known = set(state.get("modules", []))
    new = {name: text for name, text in failed_modules.items() if name not in known}
    if new:
        events.append(
            (
                "agent_module_failed",
                "medium",
                "Сбой модуля агента",
                {"modules": ", ".join(sorted(new)), "error": "; ".join(new.values())[:500]},
            )
        )
    elif known and not failed_modules:
        events.append(
            ("agent_module_ok", "info", "Модули агента снова работают", {"modules": ", ".join(sorted(known))})
        )
    state["modules"] = sorted(failed_modules)
    return state, events


# ==========================================================================
# Database
# ==========================================================================


def record_event(
    cur,
    event_type: str,
    severity: str,
    title: str,
    *,
    user_id: int | None = None,
    server_id: int | None = None,
    ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Store an event found by Central itself, in the caller's transaction."""
    try:
        address = str(ipaddress.ip_address(ip or ""))
    except ValueError:
        address = None
    cur.execute(
        """INSERT INTO security_events
                   (organization_id, user_id, server_id, event_type, severity, source, source_ip, title, details)
                   VALUES ((SELECT organization_id FROM servers WHERE id=%s),%s,%s,%s,%s,'central',%s,%s,%s)""",
        (server_id, user_id, server_id, event_type, severity, address, title, Jsonb(details or {})),
    )


def record_login(
    connect: Callable[[], Any], *, success: bool, username: str, ip: str | None, user_id: int | None = None
) -> None:
    """Never raises: signing in must not depend on notifications."""
    try:
        with connect() as conn, conn.cursor() as cur:
            if not success:
                # Password guessing must not fill the database.
                cur.execute("""SELECT COUNT(*) FROM security_events WHERE event_type='login_failed'
                               AND occurred_at > NOW() - INTERVAL '10 minutes'""")
                if cur.fetchone()[0] >= 200:
                    return
            username = username.replace("\x00", "")
            record_event(
                cur,
                "login_success" if success else "login_failed",
                "info" if success else "low",
                "Вход в ServerGuard" if success else "Неудачный вход в ServerGuard",
                user_id=user_id,
                ip=ip,
                details={"username": username},
            )
    except Exception:
        logger.exception("Login event was not stored")


def load_policy(cur) -> Policy:
    cur.execute(
        "SELECT setting_value FROM system_settings WHERE organization_id IS NULL AND setting_key=%s", (POLICY_KEY,)
    )
    row = cur.fetchone()
    try:
        return Policy(**row[0]) if row else Policy()
    except (TypeError, ValueError):
        return Policy()


def load_recipients(cur, user_id: int | None = None) -> list[Recipient]:
    cur.execute(
        """SELECT u.id, u.username, u.is_super_admin, p.settings,
                     ARRAY(SELECT LOWER(r.code) FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                           WHERE ur.user_id=u.id AND sg_role_is_valid(ur))
                   FROM users u LEFT JOIN notification_preferences p ON p.user_id=u.id
                   WHERE u.is_active AND u.status='active' AND u.deleted_at IS NULL
                     AND (%(user)s::bigint IS NULL OR u.id=%(user)s::bigint)""",
        {"user": user_id},
    )
    result = []
    for number, username, is_super, settings, roles in cur.fetchall():
        try:
            preferences = Preferences(**(settings or {}))
        except (TypeError, ValueError):
            preferences = Preferences()
        access = build_access(cur, number, username, bool(is_super))
        result.append(
            Recipient(
                id=number,
                username=username,
                is_super=bool(is_super),
                preferences=preferences,
                access=access,
                categories=categories_of(access),
            )
        )
    return result


def process_events(cur, now: datetime) -> int:
    """Turn waiting events into notifications. Returns how many were handled."""
    cur.execute(
        """SELECT e.id, e.event_type, e.severity, e.source, e.title, e.occurred_at, e.server_id,
                     s.public_id, g.public_id, s.network_zone_id, s.metadata->'connection'->>'parent',
                     s.criticality, e.user_id, e.details
                   FROM security_events e
                   LEFT JOIN servers s ON s.id=e.server_id
                   LEFT JOIN server_groups g ON g.id=s.server_group_id
                   WHERE e.notified_at IS NULL
                     AND (e.event_type <> 'server_lost' OR e.occurred_at < %s)
                   ORDER BY (e.event_type='controller_lost') DESC, e.id LIMIT %s""",
        (now - timedelta(seconds=HOLD_SECONDS), BATCH),
    )
    rows = cur.fetchall()
    if not rows:
        return 0
    policy = load_policy(cur)
    recipients = load_recipients(cur)
    for (
        number,
        kind,
        severity,
        source,
        title,
        occurred_at,
        server_id,
        server,
        group,
        zone,
        parent,
        criticality,
        user_id,
        details,
    ) in rows:
        event = Event(
            id=number,
            type=kind,
            level=level_of(severity, kind, criticality),
            category=category_of(kind),
            source=source,
            title=title,
            occurred_at=occurred_at,
            server_id=server_id,
            server=str(server) if server else None,
            group=str(group) if group else None,
            zone=zone,
            controller=int(parent) if parent else None,
            user_id=user_id,
            details=details or {},
        )
        try:
            with cur.connection.transaction():  # one bad event must not stop the others
                _process(cur, event, recipients, policy, now)
        except psycopg.OperationalError:
            raise
        except Exception:
            logger.exception("Event %s was not turned into a notification", event.id)
        cur.execute("UPDATE security_events SET notified_at=NOW(), category=%s WHERE id=%s", (event.category, event.id))
    return len(rows)


def _process(cur, event: Event, recipients: list[Recipient], policy: Policy, now: datetime) -> None:
    chosen = [(r, *decide(r, event, policy, now)) for r in recipients]
    chosen = [(r, in_app, push) for r, in_app, push in chosen if in_app or push]
    if not chosen:
        return  # it stays in the event journal

    keys = group_keys(event)
    cur.execute(
        """SELECT id, level FROM notifications
                   WHERE group_key = ANY(%s) AND updated_at > %s AND created_at > %s
                   ORDER BY array_position(%s::text[], group_key::text), id DESC LIMIT 1 FOR UPDATE""",
        (keys, now - timedelta(minutes=policy.group_minutes), now - timedelta(hours=MAX_GROUP_HOURS), keys),
    )
    found = cur.fetchone()
    if found:
        notification, level = found
        raised = LEVELS.index(event.level) > LEVELS.index(level)
        level = event.level if raised else level
        cur.execute(
            """UPDATE notifications SET level=%s, first_at=LEAST(first_at,%s),
                         last_at=GREATEST(last_at,%s), updated_at=%s WHERE id=%s""",
            (level, event.occurred_at, event.occurred_at, now, notification),
        )
    else:
        raised, level = False, event.level
        cur.execute(
            """INSERT INTO notifications (group_key, category, level, event_type, source, title,
                         first_at, last_at, created_at, updated_at)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
            (
                keys[-1],
                event.category,
                level,
                event.type,
                event.source,
                event.title,
                event.occurred_at,
                event.occurred_at,
                now,
                now,
            ),
        )
        notification = cur.fetchone()[0]
    cur.execute(
        "INSERT INTO notification_events (notification_id, event_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",
        (notification, event.id),
    )
    affected = [i for i in event.details.get("affected_server_ids") or [] if isinstance(i, int)]
    cur.execute(
        """INSERT INTO notification_servers (notification_id, server_id)
                   SELECT %s, id FROM servers WHERE id = ANY(%s::bigint[]) ON CONFLICT DO NOTHING""",
        (notification, affected + ([event.server_id] if event.server_id is not None else [])),
    )

    for recipient, in_app, push in chosen:
        # A new event makes the notification unread again; an acknowledged
        # one needs a new confirmation only when it became more serious.
        cur.execute(
            """INSERT INTO notification_recipients (notification_id, user_id, in_app)
                       VALUES (%s,%s,%s) ON CONFLICT (notification_id, user_id) DO UPDATE SET
                         in_app = notification_recipients.in_app OR EXCLUDED.in_app, read_at=NULL,
                         acknowledged_at = CASE WHEN %s THEN NULL ELSE notification_recipients.acknowledged_at END""",
            (notification, recipient.id, in_app, raised),
        )
        if push:
            add_push(cur, notification, recipient.id, event.level, push, now)


def add_push(cur, notification: int, user_id: int, level: str, status: str, now: datetime) -> None:
    """Queue one push per level. One held back by quiet hours may still go out."""
    # Critical messages wait for the next sign-in, the others become old news.
    expires = now + (timedelta(days=7) if level == "critical" else timedelta(days=1))
    cur.execute(
        """INSERT INTO notification_deliveries
                     (notification_id, user_id, level, status, created_at, next_attempt_at, expires_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT ON CONSTRAINT notification_deliveries_once DO UPDATE SET
                     status='pending', next_attempt_at=EXCLUDED.next_attempt_at, expires_at=EXCLUDED.expires_at
                   WHERE notification_deliveries.status='suppressed' AND EXCLUDED.status='pending'""",
        (notification, user_id, level, status, now, now, expires),
    )


def check_servers(cur, now: datetime) -> None:
    """Find servers that run out of disk or memory, and failing agent modules."""
    policy = load_policy(cur)
    cur.execute("""SELECT s.id, s.metadata->'health', t.memory, t.storage, a.metadata->'state'->'modules'
                   FROM servers s
                   JOIN server_telemetry_latest t ON t.server_id=s.id
                   LEFT JOIN server_agents a ON a.server_id=s.id
                   WHERE s.deleted_at IS NULL AND t.received_at > NOW() - INTERVAL '5 minutes'
                   ORDER BY s.id""")
    for server_id, old, memory, storage, modules in cur.fetchall():
        failed = {m["name"]: m["error"] for m in modules or [] if m.get("enabled") and m.get("error")}
        state, events = check_health(old or {}, percent(storage), percent(memory), failed, policy, now.timestamp())
        for event_type, severity, title, details in events:
            record_event(cur, event_type, severity, title, server_id=server_id, details=details)
        if state != (old or {}):
            cur.execute(
                "UPDATE servers SET metadata = metadata || %s WHERE id=%s", (Jsonb({"health": state}), server_id)
            )


def send_digests(cur, now: datetime) -> None:
    cur.execute("""SELECT p.user_id, p.settings, p.last_digest_at FROM notification_preferences p
                   JOIN users u ON u.id=p.user_id
                   WHERE p.settings->>'digest' <> 'off' AND u.is_active AND u.status='active'
                     AND u.deleted_at IS NULL""")
    for user_id, settings, last in cur.fetchall():
        try:
            preferences = Preferences(**settings)
        except (TypeError, ValueError):
            continue
        if not digest_due(preferences, last, now):
            continue
        cur.execute("UPDATE notification_preferences SET last_digest_at=%s WHERE user_id=%s", (now, user_id))
        cur.execute(
            """SELECT n.level, n.category, COUNT(*), COUNT(*) FILTER (WHERE r.read_at IS NULL)
                       FROM notification_recipients r JOIN notifications n ON n.id=r.notification_id
                       WHERE r.user_id=%s AND n.updated_at > %s AND n.event_type <> 'digest'
                       GROUP BY n.level, n.category""",
            (user_id, last),
        )
        rows = cur.fetchall()
        if not rows:
            continue
        details = {
            "from": last.timestamp(),
            "to": now.timestamp(),
            "total": sum(row[2] for row in rows),
            "unread": sum(row[3] for row in rows),
            "levels": {level: sum(row[2] for row in rows if row[0] == level) for level in LEVELS},
            "categories": {c: sum(row[2] for row in rows if row[1] == c) for c in CATEGORIES},
        }
        cur.execute(
            """INSERT INTO notifications (group_key, category, level, event_type, source, title, details,
                         first_at, last_at, created_at, updated_at)
                       VALUES (%s,'system','low','digest','central','Сводка уведомлений',%s,%s,%s,%s,%s)
                       RETURNING id""",
            (f"digest:{user_id}:{int(now.timestamp())}", Jsonb(details), last, now, now, now),
        )
        notification = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO notification_recipients (notification_id, user_id) VALUES (%s,%s)", (notification, user_id)
        )
        if preferences.push:
            add_push(cur, notification, user_id, "low", "suppressed" if is_quiet(preferences, now) else "pending", now)


def clean_up(cur) -> None:
    cur.execute("UPDATE notification_deliveries SET status='expired' WHERE status='pending' AND expires_at < NOW()")
    cur.execute(
        "DELETE FROM notifications WHERE updated_at < NOW() - make_interval(days => %s)",
        (load_policy(cur).retention_days,),
    )


class Worker:
    def __init__(self, connect: Callable[[], Any]) -> None:
        self.connect = connect
        self.stopping = threading.Event()
        self.last_error = ""
        self.started = False
        self.due: dict[str, datetime] = {}

    def start(self) -> None:
        threading.Thread(target=self._loop, name="notifications", daemon=True).start()

    def _loop(self) -> None:
        while not self.stopping.is_set():
            handled = 0
            try:
                handled = self.run_once()
                self.last_error = ""
            except Exception as error:  # the database may be restarting
                if type(error).__name__ != self.last_error:  # do not repeat it every cycle
                    self.last_error = type(error).__name__
                    logger.exception("Notifications are not processed")
            if handled < BATCH:
                self.stopping.wait(WORKER_SECONDS)

    def run_once(self) -> int:
        with self.connect() as conn, conn.cursor() as cur:
            # Only one of several API processes works at a time.
            cur.execute("SELECT pg_try_advisory_xact_lock(hashtext('serverguard.notifications')), NOW()")
            locked, now = cur.fetchone()
            if not locked:
                return 0
            handled = process_events(cur, now)
            if not self.started:
                record_event(cur, "central_started", "info", "ServerGuard Central запущен")
            if self._is_due("servers", now, 60):
                check_servers(cur, now)
                send_digests(cur, now)
            if self._is_due("clean_up", now, 600):
                clean_up(cur)
        self.started = True
        return handled

    def _is_due(self, name: str, now: datetime, seconds: int) -> bool:
        if name in self.due and now < self.due[name]:
            return False
        self.due[name] = now + timedelta(seconds=seconds)
        return True


# ==========================================================================
# Queries for the client
# ==========================================================================

# Rights may have been taken away since the notification was sent.
VISIBLE = """(r.user_id=%(user)s AND n.category = ANY(%(categories)s) AND (
    n.event_type='digest' OR %(full)s OR n.event_type ~ '^(operation|security_key)_' OR EXISTS (
        SELECT 1 FROM notification_servers ns
        WHERE ns.notification_id=n.id AND ns.server_id = ANY(%(servers)s::bigint[]))))"""
# Other people's servers in the same notification stay hidden.
EVENT_VISIBLE = """(%(full)s OR e.event_type ~ '^(operation|security_key)_'
    OR e.server_id = ANY(%(servers)s::bigint[]))"""


def scope(user: Recipient) -> dict[str, Any]:
    categories = user.categories | {"system"}  # summaries; VISIBLE checks the rest
    return {
        "user": user.id,
        "categories": sorted(categories),
        "full": user.access.full,
        "servers": sorted(user.access.acc_server),
    }


def count_unread(cur, user: Recipient) -> dict[str, int]:
    cur.execute(
        f"""SELECT COUNT(*) FILTER (WHERE r.read_at IS NULL),
                      COUNT(*) FILTER (WHERE n.level='critical' AND r.acknowledged_at IS NULL)
                    FROM notification_recipients r JOIN notifications n ON n.id=r.notification_id
                    WHERE r.in_app AND (r.read_at IS NULL OR r.acknowledged_at IS NULL) AND {VISIBLE}""",
        scope(user),
    )
    unread, waiting = cur.fetchone()
    return {"unread": unread, "unacknowledged": waiting}


NOTIFICATION_COLUMNS = f"""n.public_id, n.category, n.level, n.event_type, n.source, n.title, n.details,
    n.first_at, n.last_at, r.read_at, r.acknowledged_at,
    (SELECT COUNT(*) FROM notification_events ne JOIN security_events e ON e.id=ne.event_id
     WHERE ne.notification_id=n.id AND {EVENT_VISIBLE}),
    ARRAY(SELECT s.name FROM notification_servers ns JOIN servers s ON s.id=ns.server_id
          WHERE ns.notification_id=n.id AND (%(full)s OR s.id = ANY(%(servers)s::bigint[])) ORDER BY s.name),
    (SELECT COALESCE(e.details->>'username', '') FROM notification_events ne
     JOIN security_events e ON e.id=ne.event_id WHERE ne.notification_id=n.id AND {EVENT_VISIBLE}
     ORDER BY e.id DESC LIMIT 1)"""


def describe(row: tuple[Any, ...]) -> dict[str, Any]:
    (
        public_id,
        category,
        level,
        event_type,
        source,
        title,
        details,
        first_at,
        last_at,
        read_at,
        acknowledged_at,
        count,
        servers,
        username,
    ) = row
    return {
        "id": str(public_id),
        "category": category,
        "level": level,
        "event_type": event_type,
        "source": source,
        "title": title,
        "message": summarize(event_type, details or {}, servers, username),
        "details": details or {},
        "count": count,
        "servers": servers,
        "first_at": first_at.timestamp(),
        "last_at": last_at.timestamp(),
        "read": read_at is not None,
        "acknowledged": acknowledged_at is not None,
        # Names used by desktop versions before the notification center.
        "public_id": str(public_id),
        "is_read": read_at is not None,
        "created_at": last_at.isoformat(),
    }


def summarize(event_type: str, details: dict[str, Any], servers: list[str], username: str | None) -> str:
    if event_type == "digest":
        levels = details.get("levels", {})
        return (
            f"Уведомлений: {details.get('total', 0)}, критических: {levels.get('critical', 0)}, "
            f"не прочитано: {details.get('unread', 0)}"
        )
    if servers:
        more = len(servers) - 3
        return ", ".join(servers[:3]) + (f" и ещё {more}" if more > 0 else "")
    return f"Пользователь: {username}" if username else ""


# ==========================================================================
# Routes
# ==========================================================================


def _error(status: int, message: str):
    return JSONResponse(status_code=status, content={"success": False, "message": message})


class Denied(Exception):
    def __init__(self, status: int, message: str) -> None:
        self.answer = _error(status, message)


def register_notification_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> Worker:
    worker = Worker(get_database_connection)
    lifecycle.on_startup(app, worker.start)
    lifecycle.on_shutdown(app, worker.stopping.set)

    def answer(authorization: str | None, action: Callable[[Any, Recipient], Any]):
        """Run ``action(cursor, user)`` for the signed-in user in one transaction."""
        payload = verify_token(authorization)
        if payload is None:
            return _error(401, "Authentication token is missing or expired.")
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                found = load_recipients(cur, int(payload["sub"]))
                if not found:
                    raise Denied(401, "User is no longer active.")
                if not found[0].access.can("infrastructure.view"):
                    raise Denied(403, "Your role does not permit this action.")
                return {"success": True, **action(cur, found[0])}
        except Denied as denied:  # raised through the transaction: nothing is saved
            return denied.answer
        except (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedColumn):
            return _error(503, "The database is not updated to 1.5.0. Run migrate.py on Central.")
        except psycopg.Error:
            logger.exception("Notification request failed")
            return _error(503, "Notifications are temporarily unavailable.")

    def mark(cur, user: Recipient, assignment: str, notification: UUID | None) -> dict[str, Any]:
        condition = "" if notification is None else "AND n.public_id=%(id)s"
        cur.execute(
            f"""UPDATE notification_recipients SET {assignment}
                        WHERE user_id=%(user)s AND notification_id IN (
                          SELECT n.id FROM notifications n JOIN notification_recipients r ON r.notification_id=n.id
                          WHERE {VISIBLE} {condition})""",
            {**scope(user), "id": notification},
        )
        if notification is not None and cur.rowcount == 0:
            raise Denied(404, "Notification was not found.")
        return count_unread(cur, user)

    @app.get("/api/v1/admin/notifications")  # desktop versions before the notification center
    @app.get("/api/v1/notifications")
    def list_notifications(
        level: list[Level] = Query(default=[]),
        category: list[Category] = Query(default=[]),
        server: UUID | None = None,
        since: float | None = Query(default=None, ge=0, le=253402300799),
        until: float | None = Query(default=None, ge=0, le=253402300799),
        unread_only: bool = False,
        unacknowledged: bool = False,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        authorization: str | None = Header(default=None),
    ):
        def action(cur, user: Recipient):
            conditions = [VISIBLE, "r.in_app"]
            if level:
                conditions.append("n.level = ANY(%(level)s)")
            if category:
                conditions.append("n.category = ANY(%(category)s)")
            if since is not None:
                conditions.append("n.last_at >= to_timestamp(%(since)s)")
            if until is not None:
                conditions.append("n.last_at <= to_timestamp(%(until)s)")
            if unread_only:
                conditions.append("r.read_at IS NULL")
            if unacknowledged:
                conditions.append("n.level='critical' AND r.acknowledged_at IS NULL")
            if server is not None:
                conditions.append("""EXISTS (SELECT 1 FROM notification_servers ns
                    JOIN servers s ON s.id=ns.server_id
                    WHERE ns.notification_id=n.id AND s.public_id=%(server)s
                      AND (%(full)s OR s.id = ANY(%(servers)s::bigint[])))""")
            values = {
                **scope(user),
                "level": list(level),
                "category": list(category),
                "since": since,
                "until": until,
                "server": server,
                "limit": limit,
                "offset": offset,
            }
            source = f"""FROM notification_recipients r JOIN notifications n ON n.id=r.notification_id
                         WHERE {" AND ".join(conditions)}"""
            cur.execute(f"SELECT COUNT(*) {source}", values)
            total = cur.fetchone()[0]
            cur.execute(
                f"""SELECT {NOTIFICATION_COLUMNS} {source}
                            ORDER BY n.last_at DESC, n.id DESC LIMIT %(limit)s OFFSET %(offset)s""",
                values,
            )
            return {
                "notifications": [describe(row) for row in cur.fetchall()],
                "total": total,
                **count_unread(cur, user),
            }

        return answer(authorization, action)

    @app.post("/api/v1/notifications/push")
    def collect_push(authorization: str | None = Header(default=None)):
        """Messages to show now. Each is offered again until it is confirmed."""

        def action(cur, user: Recipient):
            cur.execute(
                """UPDATE notification_deliveries SET status='failed'
                           WHERE user_id=%s AND status='pending' AND attempts >= %s AND next_attempt_at <= NOW()""",
                (user.id, MAX_ATTEMPTS),
            )
            cur.execute(
                f"""SELECT d.id, d.public_id, {NOTIFICATION_COLUMNS}
                            FROM notification_deliveries d
                            JOIN notifications n ON n.id=d.notification_id
                            JOIN notification_recipients r ON r.notification_id=n.id AND r.user_id=d.user_id
                            WHERE d.user_id=%(user)s AND d.status='pending' AND d.next_attempt_at <= NOW()
                              AND d.expires_at > NOW() AND {VISIBLE}
                            ORDER BY (d.level='critical') DESC, d.id LIMIT 20 FOR UPDATE OF d SKIP LOCKED""",
                scope(user),
            )
            messages = []
            for number, public_id, *row in cur.fetchall():
                cur.execute(
                    """UPDATE notification_deliveries SET attempts=attempts+1, next_attempt_at=NOW() +
                                 make_interval(mins => (%s::int[])[LEAST(attempts+1, %s)]) WHERE id=%s""",
                    (list(RETRY_MINUTES), len(RETRY_MINUTES), number),
                )
                messages.append({**describe(tuple(row)), "delivery_id": str(public_id)})
            return {"messages": messages, **count_unread(cur, user)}

        return answer(authorization, action)

    @app.post("/api/v1/notifications/push/confirm")
    def confirm_push(data: PushConfirmation, authorization: str | None = Header(default=None)):
        def action(cur, user: Recipient):
            cur.execute(
                """UPDATE notification_deliveries SET status='delivered', delivered_at=NOW()
                           WHERE user_id=%s AND public_id = ANY(%s) AND status IN ('pending','failed')""",
                (user.id, data.ids),
            )
            return {"confirmed": cur.rowcount}

        return answer(authorization, action)

    @app.get("/api/v1/notifications/preferences")
    def get_preferences(authorization: str | None = Header(default=None)):
        def action(cur, user: Recipient):
            policy = load_policy(cur)
            where = "AND (%(full)s OR s.id = ANY(%(servers)s::bigint[]))"
            values = {"full": user.access.full, "servers": sorted(user.access.acc_server)}
            cur.execute(
                f"""SELECT s.public_id, s.name FROM servers s
                            WHERE s.deleted_at IS NULL {where} ORDER BY s.name""",
                values,
            )
            servers = [{"id": str(row[0]), "name": row[1]} for row in cur.fetchall()]
            cur.execute(
                f"""SELECT DISTINCT g.public_id, g.name FROM server_groups g
                            JOIN servers s ON s.server_group_id=g.id
                            WHERE g.deleted_at IS NULL AND s.deleted_at IS NULL {where} ORDER BY g.name""",
                values,
            )
            groups = [{"id": str(row[0]), "name": row[1]} for row in cur.fetchall()]
            return {
                "preferences": user.preferences.model_dump(mode="json"),
                "policy": policy.model_dump(mode="json"),
                "can_edit_policy": user.is_super,
                "available": {
                    "servers": servers,
                    "groups": groups,
                    "categories": [c for c in CATEGORIES if c in user.categories],
                },
            }

        return answer(authorization, action)

    @app.put("/api/v1/notifications/preferences")
    def set_preferences(data: Preferences, authorization: str | None = Header(default=None)):
        def action(cur, user: Recipient):
            try:
                ZoneInfo(data.timezone)
            except (KeyError, ValueError, OSError):
                raise Denied(422, "Unknown time zone.") from None
            # The first summary covers the time from now on.
            cur.execute(
                """INSERT INTO notification_preferences (user_id, settings) VALUES (%s,%s)
                           ON CONFLICT (user_id) DO UPDATE SET settings=EXCLUDED.settings, updated_at=NOW(),
                             last_digest_at = CASE
                               WHEN notification_preferences.settings->>'digest' IS DISTINCT FROM
                                    EXCLUDED.settings->>'digest'
                               THEN NOW() ELSE notification_preferences.last_digest_at END""",
                (user.id, Jsonb(data.model_dump(mode="json"))),
            )
            return {"preferences": data.model_dump(mode="json")}

        return answer(authorization, action)

    @app.put("/api/v1/notifications/policy")
    def set_policy(data: Policy, authorization: str | None = Header(default=None)):
        def action(cur, user: Recipient):
            if not user.is_super:
                raise Denied(403, "Only a Super Administrator may change the notification policy.")
            if data.disk_critical <= data.disk_high:
                raise Denied(422, "disk_critical must be greater than disk_high.")
            old = load_policy(cur)
            if data != old:
                cur.execute(
                    """INSERT INTO system_settings (setting_key, setting_value, description, updated_by)
                               VALUES (%s,%s,'Global notification rules.',%s)
                               ON CONFLICT (setting_key) WHERE organization_id IS NULL
                               DO UPDATE SET setting_value=EXCLUDED.setting_value,
                                 updated_by=EXCLUDED.updated_by, updated_at=NOW()""",
                    (POLICY_KEY, Jsonb(data.model_dump(mode="json")), user.id),
                )
                # Weaker rules for critical messages must not go unnoticed.
                weaker = (old.mandatory_critical and not data.mandatory_critical) or bool(
                    set(old.mandatory_categories) - set(data.mandatory_categories)
                )
                record_event(
                    cur,
                    "notification_policy_changed",
                    "high" if weaker else "info",
                    "Изменены общие правила уведомлений",
                    user_id=user.id,
                    details={
                        "username": user.username,
                        "old": old.model_dump(mode="json"),
                        "new": data.model_dump(mode="json"),
                    },
                )
                cur.execute(
                    "SELECT sg_audit(%s::bigint,'notifications.configure','settings',%s,'success',%s)",
                    (
                        user.id,
                        POLICY_KEY,
                        Jsonb({"old": old.model_dump(mode="json"), "new": data.model_dump(mode="json")}),
                    ),
                )
            return {"policy": data.model_dump(mode="json")}

        return answer(authorization, action)

    @app.post("/api/v1/admin/notifications/read-all")
    @app.post("/api/v1/notifications/read-all")
    def read_all(authorization: str | None = Header(default=None)):
        return answer(authorization, lambda cur, user: mark(cur, user, "read_at=COALESCE(read_at,NOW())", None))

    @app.post("/api/v1/admin/notifications/{notification}/read")
    @app.post("/api/v1/notifications/{notification}/read")
    def read_one(notification: UUID, authorization: str | None = Header(default=None)):
        return answer(authorization, lambda cur, user: mark(cur, user, "read_at=COALESCE(read_at,NOW())", notification))

    @app.post("/api/v1/notifications/{notification}/ack")
    def acknowledge(notification: UUID, authorization: str | None = Header(default=None)):
        def action(cur, user: Recipient):
            # Acknowledging says "I am handling it": not for those who only look.
            if not user.access.can("notifications.acknowledge"):
                raise Denied(403, "Your role does not permit this action.")
            return mark(
                cur,
                user,
                "read_at=COALESCE(read_at,NOW()), acknowledged_at=COALESCE(acknowledged_at,NOW())",
                notification,
            )

        return answer(authorization, action)

    @app.get("/api/v1/notifications/{notification}")
    def get_notification(notification: UUID, authorization: str | None = Header(default=None)):
        def action(cur, user: Recipient):
            values = {**scope(user), "id": notification}
            cur.execute(
                f"""SELECT {NOTIFICATION_COLUMNS} FROM notification_recipients r
                            JOIN notifications n ON n.id=r.notification_id
                            WHERE {VISIBLE} AND n.public_id=%(id)s""",
                values,
            )
            row = cur.fetchone()
            if row is None:
                raise Denied(404, "Notification was not found.")
            cur.execute(
                f"""SELECT e.public_id, e.event_type, e.title, e.source, host(e.source_ip), e.details,
                              e.occurred_at, s.name
                            FROM notifications n JOIN notification_events ne ON ne.notification_id=n.id
                            JOIN security_events e ON e.id=ne.event_id LEFT JOIN servers s ON s.id=e.server_id
                            WHERE n.public_id=%(id)s AND {EVENT_VISIBLE}
                            ORDER BY e.occurred_at DESC, e.id DESC LIMIT 100""",
                values,
            )
            events = []
            for public_id, event_type, title, source, address, details, occurred_at, server in cur.fetchall():
                details = {k: v for k, v in (details or {}).items() if k not in ("affected_server_ids", "initiator_id")}
                events.append(
                    {
                        "id": str(public_id),
                        "event_type": event_type,
                        "title": title,
                        "source": source,
                        "ip": address,
                        "details": details,
                        "occurred_at": occurred_at.timestamp(),
                        "server": server,
                    }
                )
            return {"notification": {**describe(row), "events": events}}

        return answer(authorization, action)

    @app.get("/api/v1/notifications/{notification}/deliveries")
    def get_deliveries(notification: UUID, authorization: str | None = Header(default=None)):
        """Who got, read and confirmed it. Others than the user: only for Super Administrators."""

        def action(cur, user: Recipient):
            cur.execute(
                f"""SELECT u.username, r.read_at, r.acknowledged_at, d.status, d.attempts, d.level,
                              d.created_at, d.delivered_at
                            FROM notifications n JOIN notification_recipients r ON r.notification_id=n.id
                            JOIN users u ON u.id=r.user_id
                            LEFT JOIN notification_deliveries d ON d.notification_id=n.id AND d.user_id=r.user_id
                            WHERE n.public_id=%(id)s AND (%(super)s OR {VISIBLE})
                            ORDER BY u.username, d.id""",
                {**scope(user), "id": notification, "super": user.is_super},
            )

            def moment(value):
                return value.timestamp() if value else None

            return {
                "deliveries": [
                    {
                        "username": name,
                        "read_at": moment(read_at),
                        "acknowledged_at": moment(acknowledged_at),
                        "push": status,
                        "attempts": attempts,
                        "level": level,
                        "created_at": moment(created_at),
                        "delivered_at": moment(delivered_at),
                    }
                    for name, read_at, acknowledged_at, status, attempts, level, created_at, delivered_at in cur.fetchall()
                ]
            }

        return answer(authorization, action)

    return worker
