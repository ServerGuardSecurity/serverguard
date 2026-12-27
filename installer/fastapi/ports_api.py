"""Open ports of the managed servers: the snapshot of the agent and its view.

The agent module security.ports sends a full snapshot on every pass. Only the
last one is kept, in server_telemetry_latest.network; changes and dangers are
ordinary security events. Whatever a server sends is limited in size and form:
it may have been taken over.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, UTC
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import FastAPI, Header
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from rbac import outside

MODULE = "security.ports"
MAX_PORTS = 500
# A snapshot is old after three missed passes, but not before this time.
MIN_STALE_SECONDS = 90

Count = Annotated[int, Field(ge=0, le=10_000_000)]
Code = Annotated[str, Field(max_length=32, pattern=r"^[a-z0-9_]+$")]
# The last date Python and the client can show.
Timestamp = Annotated[float, Field(ge=0, le=253402300799)]


class OpenPort(BaseModel):
    protocol: Literal["tcp", "udp"]
    port: int = Field(ge=0, le=65535)
    addresses: list[Annotated[str, Field(max_length=64)]] = Field(max_length=16)
    exposure: Literal["local", "network", "internet", "all"]
    program: str | None = Field(default=None, max_length=64)
    path: str | None = Field(default=None, max_length=512)
    pid: int | None = Field(default=None, ge=0)
    processes: Count = 0
    user: str = Field(default="", max_length=255)
    unit: str | None = Field(default=None, max_length=255)
    service: str | None = Field(default=None, max_length=64)
    purpose: Code | None = None
    purpose_source: Literal["program", "port"] | None = None
    temporary: bool = False
    connections: Count = 0
    clients: Count = 0
    risks: list[Code] = Field(default_factory=list, max_length=16)
    since: Timestamp | None = None


class ConnectionTotals(BaseModel):
    tcp: Count = 0
    udp: Count = 0
    established: Count = 0
    incoming: Count = 0
    outgoing: Count = 0
    half_open: Count = 0
    time_wait: Count = 0
    close_wait: Count = 0


class PortSnapshot(BaseModel):
    collected_at: Timestamp
    interval: int = Field(ge=1, le=86400)
    count: Count
    totals: ConnectionTotals
    ports: list[OpenPort] = Field(max_length=MAX_PORTS)


def module_status(agent: dict[str, Any], snapshot: dict[str, Any] | None, now: float) -> tuple[str, str | None]:
    """Why the ports are or are not up to date: (code for the client, error of the module)."""
    if agent["status"] in ("disabled", "revoked"):
        return "no_agent", None
    if not agent["online"]:
        return "offline", None
    reported = (agent["metadata"].get("state") or {}).get("modules") or []
    modules = {module["name"]: module for module in reported}
    if MODULE not in modules:
        return "unsupported", None
    if not all(modules.get(name, {}).get("enabled", True) for name in ("security", MODULE)):
        return "disabled", None
    if error := modules[MODULE].get("error"):
        return "failed", error
    if snapshot is None:
        return "waiting", None
    if now - snapshot["received_at"] > max(MIN_STALE_SECONDS, 3 * snapshot["interval"]):
        return "stale", None
    return "ok", None


def register_port_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable,
    authorize: Callable,
    agent_from_token: Callable,
    load_agent: Callable,
    error: Callable,
    storable: Callable,
) -> None:
    @app.post("/api/v1/agents/ports")
    def agent_ports(data: PortSnapshot, authorization: str | None = Header(default=None)):
        with get_database_connection() as conn, conn.cursor() as cur:
            agent = agent_from_token(cur, authorization)
            if not agent:
                return error(401, "Agent token is invalid or revoked.")
            agent_id, server_id = agent
            # The clock of the server may be wrong, so Central adds its own time.
            snapshot = {**storable(data.model_dump()), "received_at": time.time()}
            cur.execute(
                """INSERT INTO server_telemetry_latest (server_id, agent_id, collected_at, network)
                VALUES (%s,%s,NOW(),%s)
                ON CONFLICT (server_id) DO UPDATE
                SET network = server_telemetry_latest.network || EXCLUDED.network""",
                (server_id, agent_id, Jsonb({"ports": snapshot})),
            )
        return {"success": True}

    @app.get("/api/v1/infrastructure/servers/{server_public_id}/ports")
    def get_server_ports(server_public_id: UUID, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "security.ports.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            agent, failure = load_agent(cur, access, server_public_id)
            if failure:
                return failure
            if not access.allows("security.ports.view", "server", agent["server_id"]):
                return outside("server")
            cur.execute(
                "SELECT network->'ports' FROM server_telemetry_latest WHERE server_id=%s", (agent["server_id"],)
            )
            row = cur.fetchone()
        snapshot = row[0] if row else None
        status, reason = module_status(agent, snapshot, time.time())
        answer: dict[str, Any] = {"success": True, "status": status, "error": reason, "snapshot": None}
        if snapshot:
            received = datetime.fromtimestamp(snapshot["received_at"], UTC).isoformat(timespec="seconds")
            answer["snapshot"] = {**snapshot, "received_at": received}
        return answer
