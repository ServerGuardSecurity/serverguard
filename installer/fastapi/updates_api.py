#!/usr/bin/env python3
"""Updates of Central, agents and the desktop: what is there, who gets it and how it goes.

  GET  /api/v1/updates/overview              present and available versions
  GET  /api/v1/updates/releases              releases of one stream
  GET  /api/v1/updates/servers               versions of the agents
  GET  /api/v1/updates/plans[/{id}]          rollouts
  GET  /api/v1/updates/desktop-policy        channel and limits for the desktop, for everybody signed in
  POST /api/v1/updates/check                 look for new releases now
  PUT  /api/v1/updates/settings              password
  POST /api/v1/updates/plans                 draft; then start it:
  POST /api/v1/updates/plans/{id}/start      one server, password
  POST /api/v1/operations                    several servers or Central: update.agents, update.central
  POST /api/v1/updates/plans/{id}/{pause|resume|cancel}
  POST /api/v1/agents/update-status          the installer on a server reports
  GET  /api/v1/agents/updates/{metadata|targets}/...   the files, passed on from the cache

Central plans and delivers, but is not trusted with what is genuine: the cache is
filled and verified by serverguard-update-fetch, and every installer verifies
again. Only Super Administrators change anything; the functions of the database
(migration_1.8.0_updates.sql) check that a second time.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Literal
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, Query
from fastapi.responses import FileResponse, JSONResponse
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, field_validator

if not (Path(__file__).resolve().parent / "sg_trust").is_dir():  # in the repository it lies beside this directory
    sys.path.append(str(Path(__file__).resolve().parent.parent))

from sg_trust import TrustError, canonical, release as releases, versions  # noqa: E402

from protected_operations import answer_refusal, refusal  # noqa: E402
from version import VERSION  # noqa: E402

logger = logging.getLogger("serverguard.updates")

CACHE = Path("/var/lib/serverguard-updates")
REQUEST = Path("/run/serverguard-api/check-updates")  # watched by systemd, see serverguard-update-fetch.path
TICK_SECONDS = 5
METADATA = re.compile(r"[1-9][0-9]{0,9}\.(root|snapshot|targets|agent-stable|agent-beta)\.json|timestamp\.json")
TARGETS = re.compile(r"(trust|agent|packages/agent/(stable|beta)/[0-9a-z.-]+)/[0-9a-f]{64}\.[A-Za-z0-9._-]+")
CRITICALITY = {"low": 0, "normal": 1, "medium": 1, "high": 2, "critical": 3}


class Settings(BaseModel):
    central_channel: Literal["stable", "beta"]
    agent_channel: Literal["stable", "beta"]
    desktop_channel: Literal["stable", "beta"]
    desktop_pinned_version: str | None = Field(default=None, max_length=64)
    desktop_minimum_version: str | None = Field(default=None, max_length=64)

    @field_validator("desktop_pinned_version", "desktop_minimum_version")
    @classmethod
    def check_version(cls, value: str | None) -> str | None:
        if not value:
            return None
        try:
            versions.parse(value)
        except TrustError:
            raise ValueError("A version looks like 1.3.0.") from None
        return value


class Target(BaseModel):
    type: Literal["servers", "server_group", "network_zone", "data_center"]
    ids: list[UUID] = Field(min_length=1, max_length=5000)


class Wave(BaseModel):
    count: int | None = Field(default=None, ge=1, le=100000)
    percent: int | None = Field(default=None, ge=1, le=100)


class PlanRequest(BaseModel):
    product: Literal["central", "agent"]
    kind: Literal["install", "rollback"] = "install"
    release_ids: list[str] = Field(default=[], max_length=20)
    target: Target | None = None
    waves: list[Wave] = Field(default=[Wave(count=1), Wave(percent=10), Wave(percent=50), Wave(percent=100)], min_length=1, max_length=20)
    soak_seconds: int = Field(default=600, ge=0, le=604800)
    failure_percent: int = Field(default=5, ge=0, le=50)
    deadline_hours: int = Field(default=168, ge=1, le=720)
    name: str = Field(default="", max_length=200)


class ControlRequest(BaseModel):
    reason: str = Field(default="", max_length=1000)


class StatusReport(BaseModel):
    job_id: UUID
    status: Literal["DOWNLOADING", "VERIFYING", "INSTALLING", "CHECKING", "SUCCEEDED", "FAILED", "ROLLED_BACK"]
    progress: int = Field(default=0, ge=0, le=100)
    error_code: str | None = Field(default=None, max_length=64)
    error_text: str | None = Field(default=None, max_length=2000)
    set_id: str | None = Field(default=None, max_length=64)


class Unavailable(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _time(value) -> float | None:
    return value.timestamp() if value else None


def read_catalog() -> dict[str, Any]:
    """Written by serverguard-update-fetch after verification."""
    try:
        return json.loads((CACHE / "catalog.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"checked_at": None, "expires": None, "error": "not_configured", "manifests": {}}


def store_catalog(cur, catalog: dict[str, Any]) -> int:
    """Copies the releases of verified manifests into the database. Returns the number of new ones."""
    new = 0
    for manifest in catalog.get("manifests", {}).values():
        for entry in manifest["releases"]:
            release = entry["release"]
            cur.execute("""INSERT INTO update_releases (release_id, product, component, version, channel, release, release_sha256, published_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (release_id) DO NOTHING""",
                        (release["release_id"], release["product"], release["component"], release["version"], release["channel"],
                         Jsonb(release), hashlib.sha256(canonical.dumps(release)).hexdigest(), entry["published_at"]))
            new += cur.rowcount
        for item in manifest["revoked"]:
            cur.execute("""UPDATE update_releases SET revoked_at=%s, revoke_reason=%s WHERE release_id=%s AND revoked_at IS NULL""",
                        (item["revoked_at"], item["reason"], item["release_id"]))
    return new


def newest(cur, product: str, component: str, channel: str) -> dict[str, Any] | None:
    """The newest usable release. A beta user also gets newer stable ones."""
    cur.execute("""SELECT release FROM update_releases WHERE product=%s AND component=%s AND revoked_at IS NULL AND channel = ANY(%s)""",
                (product, component, ["stable", "beta"] if channel == "beta" else ["stable"]))
    return max((row[0] for row in cur.fetchall()), key=lambda item: versions.parse(item["version"]), default=None)


def brief(release: dict[str, Any] | None) -> dict[str, Any] | None:
    if release is None:
        return None
    return {name: release.get(name) for name in ("release_id", "component", "version", "channel", "released_at", "severity", "mandatory",
                                                 "requires", "dependencies", "migration")} | {"changelog": release["info"]["changelog"]}


def newer(release: dict[str, Any] | None, installed: str | None) -> bool:
    if release is None:
        return False
    try:
        return installed is None or versions.parse(release["version"]) > versions.parse(installed)
    except TrustError:
        return False


def assign_waves(count: int, waves: list[Wave]) -> list[int]:
    """The wave of each of ``count`` servers, in order. Shares are of all servers: 1, 10 %, 50 %, 100 %."""
    result, done = [], 0
    for number, wave in enumerate(waves):
        until = min(count, wave.count if wave.count is not None else -(-count * (wave.percent or 100) // 100))
        if number == len(waves) - 1:
            until = count
        result += [number] * max(0, until - done)
        done = max(done, until)
    used = sorted(set(result))  # few servers do not need all waves
    return [used.index(number) for number in result]


def problem(chosen: list[dict[str, Any]], state: dict[str, Any] | None) -> str | None:
    """Why this agent cannot take these releases, None if it can, "" if it has them already."""
    update = (state or {}).get("update")
    if not update:
        return "agent_too_old"
    present = {"updater": update["updater_version"], "python": update["python"], "openssl": update.get("openssl") or "0.0.0", "central": VERSION}
    components = {"core": update["core"], "updater": update["updater_version"], **{f"module:{name}": version for name, version in update["modules"].items()}}
    needed = False
    try:
        for release in sorted(chosen, key=lambda item: item["component"] != "core"):
            releases.check_requirements(release, present)
            installed = components.get(release["component"])
            if installed and versions.parse(installed) > versions.parse(release["version"]):
                return "newer_installed"
            needed = needed or installed != release["version"]
            components[release["component"]] = release["version"]
            components |= {f"module:{name}": version for name, version in release.get("provides", {}).get("modules", {}).items()}
            releases.check_dependencies(release, components)
    except TrustError as error:
        return error.code
    return None if needed else ""


class UpdateWorker:
    """Takes over new releases and moves the rollouts on. Its only memory is the database."""

    def __init__(self, connect: Callable[[], Any]) -> None:
        self.connect = connect
        self.stopping = threading.Event()
        self.last_error = ""
        self.seen: float | None = None

    def start(self) -> None:
        threading.Thread(target=self._loop, name="updates", daemon=True).start()

    def _loop(self) -> None:
        while not self.stopping.wait(TICK_SECONDS):
            try:
                self.run_once()
                self.last_error = ""
            except Exception as error:  # the database may be restarting
                if type(error).__name__ != self.last_error:
                    self.last_error = type(error).__name__
                    logger.exception("Updates are not processed")

    def run_once(self) -> None:
        path = CACHE / "catalog.json"
        changed = path.stat().st_mtime if path.is_file() else None
        with self.connect() as conn, conn.cursor() as cur:
            if changed != self.seen:
                store_catalog(cur, read_catalog())
                self.seen = changed
            cur.execute("SELECT sg_update_tick()")


def register_update_routes(app: FastAPI, *, get_database_connection: Callable[[], Any], authorize: Callable,
                           verify_token: Callable[[str | None], Any], agent_from_token: Callable) -> UpdateWorker:
    worker = UpdateWorker(get_database_connection)
    app.on_event("startup")(worker.start)
    app.on_event("shutdown")(worker.stopping.set)

    def answer(authorization: str | None, action: Callable[[Any, Any, dict[str, Any]], dict[str, Any]], change: bool = False):
        """action(cursor, access, token) in one transaction. Changes only for Super Administrators."""
        access, denied = authorize(authorization, "view")
        if denied:
            return denied
        if change and not access.is_super:
            return answer_refusal("not_permitted", "Only a Super Administrator can do this.")
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                return {"success": True, **action(cur, access, verify_token(authorization))}
        except Unavailable as error:
            return answer_refusal(error.code, str(error))
        except LookupError:
            return answer_refusal("not_found", "The requested object was not found.")
        except (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedFunction):
            return answer_refusal("unavailable", "The database is not updated to 1.8.0. Run migrate.py on Central.")
        except psycopg.Error as error:
            found = refusal(error)
            if found:
                return answer_refusal(*found)
            logger.exception("Request failed")
            return answer_refusal("unavailable", "Updates are temporarily unavailable.")

    def load_settings(cur) -> dict[str, Any]:
        names = tuple(Settings.model_fields)
        cur.execute(f"SELECT {', '.join(names)} FROM update_settings")
        return dict(zip(names, cur.fetchone()))

    # ----------------------------------------------------------------------
    # Reading
    # ----------------------------------------------------------------------

    def load_agents(cur, access) -> list[dict[str, Any]]:
        cur.execute("""SELECT v.id, v.public_id, v.name, v.criticality, z.name, g.name, a.agent_version, a.metadata->'state',
                         a.last_heartbeat_at > NOW() - INTERVAL '90 seconds', a.agent_status, a.metadata->'state'->'update',
                         v.server_group_id, v.network_zone_id, v.data_center_id, g.public_id, z.public_id, d.public_id
                       FROM servers v JOIN server_agents a ON a.server_id=v.id LEFT JOIN network_zones z ON z.id=v.network_zone_id
                       LEFT JOIN server_groups g ON g.id=v.server_group_id LEFT JOIN data_centers d ON d.id=v.data_center_id
                       WHERE v.deleted_at IS NULL ORDER BY v.name, v.id""")
        rows = []
        for row in cur.fetchall():
            if not access.server_ok(row[0]):
                continue
            state = dict(row[7] or {})
            if state.get("update"):
                state["update"] = {**state["update"], "core": row[6]}
            rows.append({"internal": row[0], "id": str(row[1]), "name": row[2], "criticality": row[3], "network": row[4], "group": row[5],
                         "version": row[6], "state": state, "online": bool(row[8]), "status": row[9],
                         "places": {"server_group": str(row[14]), "network_zone": str(row[15]), "data_center": str(row[16])}})
        return rows

    @app.get("/api/v1/updates/overview")
    def overview(authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            settings, catalog = load_settings(cur), read_catalog()
            cur.execute("SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1")
            database = cur.fetchone()[0]
            central = newest(cur, "central", "api", settings["central_channel"])
            updater = newest(cur, "central", "updater", settings["central_channel"])
            core = newest(cur, "agent", "core", settings["agent_channel"])
            counts: dict[str, int] = {}
            for agent in load_agents(cur, access):
                if agent["status"] == "active":
                    counts[agent["version"] or "?"] = counts.get(agent["version"] or "?", 0) + 1
            cur.execute("SELECT status, public_id, status_reason FROM update_plans WHERE product='central' AND status <> 'DRAFT' ORDER BY id DESC LIMIT 1")
            last = cur.fetchone()
            installed = catalog.get("central_updater")
            return {"settings": settings, "can_manage": access.is_super, "checked_at": catalog.get("checked_at"), "expires": catalog.get("expires"),
                    "error": catalog.get("error"),
                    "central": {"version": VERSION, "database": database, "available": brief(central) if newer(central, VERSION) else None,
                                "updater_version": installed, "updater_available": brief(updater) if installed and newer(updater, installed) else None,
                                "updater_ready": installed is not None, "last_plan": {"status": last[0], "id": str(last[1]), "reason": last[2]} if last else None},
                    "agents": {"versions": counts, "available": brief(core)}}
        return answer(authorization, action)

    @app.get("/api/v1/updates/releases")
    def list_releases(product: Literal["desktop", "central", "agent"], authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            channel = load_settings(cur)[f"{product}_channel"]
            cur.execute("""SELECT release, published_at, revoked_at, revoke_reason FROM update_releases WHERE product=%s AND channel = ANY(%s)""",
                        (product, ["stable", "beta"] if channel == "beta" else ["stable"]))
            rows = sorted(cur.fetchall(), key=lambda row: (row[0]["component"], versions.parse(row[0]["version"])), reverse=True)
            return {"channel": channel, "releases": [brief(row[0]) | {"published_at": _time(row[1]), "revoked_at": _time(row[2]),
                                                                      "revoke_reason": row[3]} for row in rows]}
        return answer(authorization, action)

    @app.get("/api/v1/updates/servers")
    def list_servers(authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            core = newest(cur, "agent", "core", load_settings(cur)["agent_channel"])
            cur.execute("""SELECT DISTINCT ON (server_id) server_id, status, error_code, updated_at FROM update_jobs
                           WHERE server_id IS NOT NULL AND status <> 'PLANNED' ORDER BY server_id, id DESC""")
            jobs = {row[0]: row[1:] for row in cur.fetchall()}
            result = []
            for agent in load_agents(cur, access):
                job = jobs.get(agent["internal"])
                update = agent["state"].get("update") or {}
                result.append({key: agent[key] for key in ("id", "name", "network", "group", "version", "online", "status")} | {
                    "modules": update.get("modules", {}), "set_id": update.get("set_id"), "updater_version": update.get("updater_version"),
                    "can_roll_back": bool(update.get("previous_set_id")), "problem": problem([core], agent["state"]) if core else None,
                    "job": {"status": job[0], "error": job[1], "updated_at": _time(job[2])} if job else None})
            return {"servers": result, "available": brief(core)}
        return answer(authorization, action)

    PLAN = """p.public_id, p.product, p.kind, p.name, p.channel, p.waves, p.current_wave, p.status, p.status_reason, u.username,
              p.created_at, p.started_at, p.deadline, p.finished_at, p.id, o.public_id, o.status, p.soak_seconds, p.failure_percent"""

    def describe_plan(cur, access, row) -> dict[str, Any] | None:
        cur.execute("""SELECT j.public_id, j.server_id, v.public_id, v.name, j.wave, j.status, j.progress, j.error_code, j.error_text, j.started_at,
                         j.finished_at FROM update_jobs j LEFT JOIN servers v ON v.id=j.server_id WHERE j.plan_id=%s ORDER BY j.wave, v.name, j.id""", (row[14],))
        jobs = [{"id": str(job[0]), "server_id": str(job[2]) if job[2] else None, "server": job[3] or "ServerGuard Central", "wave": job[4], "status": job[5],
                 "progress": job[6], "error": job[7], "explanation": job[8], "started_at": _time(job[9]), "finished_at": _time(job[10])}
                for job in cur.fetchall() if access.is_super or (job[1] is not None and access.server_ok(job[1]))]
        if not jobs:
            return None  # nothing in it concerns this person
        counts: dict[str, int] = {}
        for job in jobs:
            counts[job["status"]] = counts.get(job["status"], 0) + 1
        cur.execute("SELECT r.release FROM update_plan_releases x JOIN update_releases r ON r.id=x.release_id WHERE x.plan_id=%s ORDER BY r.release_id", (row[14],))
        return {"id": str(row[0]), "product": row[1], "kind": row[2], "name": row[3], "channel": row[4], "waves": row[5], "current_wave": row[6],
                "status": row[7], "reason": row[8], "created_by": row[9], "created_at": _time(row[10]), "started_at": _time(row[11]),
                "deadline": _time(row[12]), "finished_at": _time(row[13]), "operation": {"id": str(row[15]), "status": row[16]} if row[15] else None,
                "soak_seconds": row[17], "failure_percent": row[18], "releases": [brief(item[0]) for item in cur.fetchall()], "counts": counts, "jobs": jobs}

    @app.get("/api/v1/updates/plans")
    def list_plans(limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=1_000_000), open_only: bool = False,
                   authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            condition = "p.status IN ('ACTIVE','PAUSED','RECOVERY_REQUIRED')" if open_only else "p.status <> 'DRAFT'"
            cur.execute(f"""SELECT {PLAN} FROM update_plans p JOIN users u ON u.id=p.created_by LEFT JOIN protected_operations o ON o.id=p.operation_id
                            WHERE {condition} ORDER BY p.id DESC LIMIT %s OFFSET %s""", (limit, offset))
            plans = [plan for row in cur.fetchall() if (plan := describe_plan(cur, access, row))]
            for plan in plans:
                del plan["jobs"]
            return {"plans": plans}
        return answer(authorization, action)

    def load_plan(cur, access, plan: UUID) -> dict[str, Any]:
        cur.execute(f"""SELECT {PLAN} FROM update_plans p JOIN users u ON u.id=p.created_by LEFT JOIN protected_operations o ON o.id=p.operation_id
                        WHERE p.public_id=%s""", (plan,))
        row = cur.fetchone()
        found = row and describe_plan(cur, access, row)
        if not found:
            raise LookupError
        return found

    @app.get("/api/v1/updates/plans/{plan}")
    def get_plan(plan: UUID, authorization: str | None = Header(default=None)):
        return answer(authorization, lambda cur, access, payload: {"plan": load_plan(cur, access, plan)})

    @app.get("/api/v1/updates/desktop-policy")
    def desktop_policy(authorization: str | None = Header(default=None)):
        """No role is needed: every desktop has to know what it may install."""
        if verify_token(authorization) is None:
            return answer_refusal("session_ended", "The session has ended. Sign in again.")
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                settings = load_settings(cur)
        except psycopg.errors.UndefinedTable:
            return answer_refusal("unavailable", "The database is not updated to 1.8.0. Run migrate.py on Central.")
        return {"success": True, "channel": settings["desktop_channel"], "pinned_version": settings["desktop_pinned_version"],
                "minimum_version": settings["desktop_minimum_version"], "central_version": VERSION}

    # ----------------------------------------------------------------------
    # Changing
    # ----------------------------------------------------------------------

    @app.post("/api/v1/updates/check")
    def check_now(authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            if not REQUEST.parent.is_dir():
                raise Unavailable("unavailable", "The update service is not installed on Central.")
            REQUEST.touch()  # empty on purpose: nothing can be passed on
            return {"requested_at": time.time()}
        return answer(authorization, action, change=True)

    @app.put("/api/v1/updates/settings")
    def configure(data: Settings, authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            cur.execute("SELECT sg_update_configure(%s,%s)", (payload["sid"], Jsonb(data.model_dump())))
            return {"settings": load_settings(cur)}
        return answer(authorization, action, change=True)

    @app.post("/api/v1/updates/plans")
    def create_plan(data: PlanRequest, authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            cur.execute("SELECT release, revoked_at FROM update_releases WHERE release_id = ANY(%s) AND product=%s", (data.release_ids, data.product))
            rows = cur.fetchall()
            chosen = [row[0] for row in rows if row[1] is None]
            if len(chosen) != len(set(data.release_ids)) or (data.kind == "install") != bool(chosen):
                raise Unavailable("release_unavailable", "A release is unknown or was revoked.")
            channels = {item["channel"] for item in chosen} or {load_settings(cur)["agent_channel"]}
            if len(channels) != 1:
                raise Unavailable("release_unavailable", "Stable and beta cannot be mixed in one plan.")
            plan = {"product": data.product, "kind": data.kind, "channel": channels.pop(), "releases": sorted(set(data.release_ids)),
                    "soak_seconds": data.soak_seconds, "failure_percent": data.failure_percent, "deadline_hours": data.deadline_hours}
            skipped: list[dict[str, str]] = []
            if data.product == "central":
                check_central(cur, chosen)
                plan |= {"servers": [], "waves": 1, "name": data.name or f"ServerGuard Central {chosen[0]['version']}", "deadline_hours": min(data.deadline_hours, 24)}
            else:
                servers, skipped = choose_servers(cur, access, data, chosen)
                waves = assign_waves(len(servers), data.waves)
                title = ", ".join(f"{item['component'].removeprefix('module:')} {item['version']}" for item in chosen) or "Возврат к прежней версии"
                plan |= {"servers": [{"id": server["id"], "wave": wave} for server, wave in zip(servers, waves)], "waves": max(waves) + 1,
                         "name": data.name or title}
            cur.execute("SELECT sg_update_plan_create(%s,%s)", (payload["sid"], Jsonb(plan)))
            created = load_plan(cur, access, cur.fetchone()[0])
            single = data.product == "agent" and len(created["jobs"]) == 1
            return {"plan": created, "skipped": skipped, "confirmation": {"type": "password"} if single else {
                "type": "operation", "action": "update.central" if data.product == "central" else "update.agents", "object_type": "update_plan"}}
        return answer(authorization, action, change=True)

    def check_central(cur, chosen: list[dict[str, Any]]) -> None:
        installed = read_catalog().get("central_updater")
        if installed is None:
            raise Unavailable("updater_missing", "The updater is not installed on Central. Install it once over SSH.")
        if len(chosen) != 1:
            raise Unavailable("release_unavailable", "Central and its updater are updated one after the other.")
        release = chosen[0]
        if not newer(release, VERSION if release["component"] == "api" else installed):
            raise Unavailable("downgrade", "This version is not newer than the installed one.")
        cur.execute("SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1")
        database = cur.fetchone()[0]
        if "migration" in release and database not in release["migration"]["schema_from"]:
            raise Unavailable("incompatible", f"This release cannot update a database of version {database}. Install the versions in between first.")
        try:
            releases.check_requirements({"requires": {name: value for name, value in release["requires"].items() if name in ("central", "updater")}},
                                        {"central": VERSION, "updater": installed})
        except TrustError as error:
            raise Unavailable(error.code, error.detail) from None

    def choose_servers(cur, access, data: PlanRequest, chosen: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        if data.target is None:
            raise Unavailable("no_servers", "Choose the servers.")
        wanted = {str(item) for item in data.target.ids}
        servers, skipped = [], []
        for agent in load_agents(cur, access):
            if (agent["id"] if data.target.type == "servers" else agent["places"][data.target.type]) not in wanted:
                continue
            update = agent["state"].get("update") or {}
            if agent["status"] != "active":
                why = "no_agent"
            elif data.kind == "rollback":
                why = None if update.get("previous_set_id") else "no_previous"
            else:
                why = problem(chosen, agent["state"])
            if why is None:
                servers.append(agent)
            elif why:
                skipped.append({"server": agent["name"], "reason": why})
            else:
                skipped.append({"server": agent["name"], "reason": "up_to_date"})
        if not servers:
            raise Unavailable("no_servers", "None of the chosen servers can take this update: " +
                              (", ".join(sorted({item["reason"] for item in skipped})) or "no agents") + ".")
        # What matters least goes first, and servers that can be reached before the others.
        servers.sort(key=lambda item: (not item["online"], CRITICALITY.get(item["criticality"], 1), item["name"]))
        return servers, skipped

    @app.post("/api/v1/updates/plans/{plan}/start")
    def start_plan(plan: UUID, authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            cur.execute("SELECT sg_update_plan_start_single(%s,%s)", (payload["sid"], plan))
            return {"plan": load_plan(cur, access, plan)}
        return answer(authorization, action, change=True)

    @app.post("/api/v1/updates/plans/{plan}/{command}")
    def control_plan(plan: UUID, command: Literal["pause", "resume", "cancel"], data: ControlRequest, authorization: str | None = Header(default=None)):
        def action(cur, access, payload):
            cur.execute("SELECT sg_update_plan_control(%s,%s,%s,%s)", (payload["sid"], plan, command, data.reason.replace("\x00", "")))
            return {"plan": load_plan(cur, access, plan)}
        return answer(authorization, action, change=True)

    # ----------------------------------------------------------------------
    # Agents
    # ----------------------------------------------------------------------

    def with_agent(authorization: str | None, action: Callable[[Any, int], Any]):
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                agent = agent_from_token(cur, authorization)
                if not agent:
                    return JSONResponse(status_code=401, content={"success": False, "message": "Agent token is invalid or revoked."})
                return action(cur, agent[1])
        except psycopg.Error as error:
            found = refusal(error)
            if found:
                return answer_refusal(*found)
            raise

    @app.post("/api/v1/agents/update-status")
    def update_status(data: StatusReport, authorization: str | None = Header(default=None)):
        def action(cur, server):
            text = (data.error_text or "").replace("\x00", "") or None
            cur.execute("SELECT sg_update_report(%s,%s,%s,%s,%s,%s,%s)",
                        (server, data.job_id, data.status, data.progress, data.set_id, data.error_code, text))
            return {"success": True, "continue": cur.fetchone()[0]}
        return with_agent(authorization, action)

    @app.get("/api/v1/agents/updates/{kind}/{path:path}")
    def update_file(kind: Literal["metadata", "targets"], path: str, authorization: str | None = Header(default=None)):
        def action(cur, server):
            allowed = (METADATA if kind == "metadata" else TARGETS).fullmatch(path) and ".." not in path
            file = CACHE / "repository" / kind / path
            if not allowed or not file.is_file():
                return JSONResponse(status_code=404, content={"success": False, "message": "This file is not there."})
            return FileResponse(file, media_type="application/octet-stream")
        return with_agent(authorization, action)

    return worker


def offer(cur, server_id: int, state: Any) -> dict[str, Any] | None:
    """The job for the answer to a heartbeat. Agents without the updater get none."""
    if state is None or not getattr(state, "update", None):
        return None
    cur.execute("SELECT sg_update_offer(%s)", (server_id,))
    return cur.fetchone()[0]

