#!/usr/bin/env python3
"""Reports of servers that cannot reach Central, brought by their neighbours.

The agent of the neighbour delivers them with its own token; what was said is
proven by the key of the reporting server, and each server on the way signs
its own entry (sg_agent/core/relay.py).

A report never counts as a sign of life: only the server's own agent does.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any
from uuid import UUID

from fastapi import FastAPI, Header
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, ValidationError

from audit_logger import audit

logger = logging.getLogger("serverguard.relay")

REPORT_FOLDER = "outage-reports"
MAX_HOPS = 4  # as in sg_agent/core/relay.py
MESH_KEY_SETTING = "relay_mesh_key"
# The same trouble is one event, although the agent repeats its report.
REPEAT_EVENT_MINUTES = 30
CLOCK_TOLERANCE = 24 * 3600

STAGES = {
    "dns": "имя Central не находится (DNS)",
    "timeout": "Central не отвечает, соединение обрывается по времени",
    "refused": "Central отклоняет соединение: служба или порт не работают",
    "unreachable": "нет сетевого маршрута до Central",
    "network": "ошибка сети",
    "certificate": "сертификат Central не подтверждён",
    "no_response": "соединение есть, но Central не отвечает на запрос",
}


# The same signatures as sg_agent/core/relay.py: Central does not have the
# agent's code. tests/test_relay.py keeps the two alike.
def sign(key: str, value: object) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hmac.new(bytes.fromhex(key), text.encode("ascii"), hashlib.sha256).hexdigest()


def verified(key: str, value: object, mac: object) -> bool:
    return isinstance(mac, str) and mac.isascii() and hmac.compare_digest(sign(key, value), mac)


class RelayReport(BaseModel):
    id: UUID
    server: UUID
    sent_at: int = Field(ge=0, le=253402300799)
    since: int = Field(ge=0, le=253402300799)
    stage: str = Field(pattern="^(" + "|".join(STAGES) + ")$")
    error: str = Field(default="", max_length=200)


class RelayedPacket(BaseModel):
    # Plain dictionaries: the signatures cover exactly what was sent.
    report: dict[str, Any]
    mac: str = Field(max_length=64)
    hops: list[dict[str, Any]] = Field(min_length=1, max_length=MAX_HOPS)


def write_report(title: str, lines: list[str]) -> None:
    """Append one entry to the report file of the day. Never raises."""
    try:
        audit.start()
        folder = audit.root_dir / REPORT_FOLDER
        folder.mkdir(mode=0o700, exist_ok=True)
        now = datetime.now().astimezone()
        # Values come from managed servers: no line of theirs may look like an entry.
        clean = [line.replace("\r", " ").replace("\n", " ") for line in (title, *lines)]
        entry = f"=== {now:%Y-%m-%d %H:%M:%S %z} | {clean[0]}\n" + "".join(f"    {line}\n" for line in clean[1:])
        descriptor = os.open(folder / f"{now:%Y-%m-%d}.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
            stream.write(entry)
    except (OSError, RuntimeError, ValueError):
        logger.exception("The outage report was not written")


def mesh_key(cur) -> str:
    """One key of this installation: agents drop packets of anybody else."""
    query = "SELECT setting_value FROM system_settings WHERE organization_id IS NULL AND setting_key=%s"
    cur.execute(query, (MESH_KEY_SETTING,))
    row = cur.fetchone()
    if not row:
        cur.execute(
            """INSERT INTO system_settings (setting_key, setting_value, description)
               VALUES (%s,%s,'Key of the relay between agents.')
               ON CONFLICT (setting_key) WHERE organization_id IS NULL DO NOTHING""",
            (MESH_KEY_SETTING, Jsonb({"key": secrets.token_hex(32)})),
        )
        cur.execute(query, (MESH_KEY_SETTING,))
        row = cur.fetchone()
    return row[0]["key"]


def agent_configuration(cur, agent_id: int, assigned: tuple[int, str, list] | None) -> dict[str, Any]:
    """What the heartbeat tells an agent about the relay; None: it is off."""
    if assigned is None:
        return {"enabled": False}
    port, server, peers = assigned
    cur.execute("SELECT metadata->>'relay_key' FROM server_agents WHERE id=%s FOR UPDATE", (agent_id,))
    key = cur.fetchone()[0]
    if not key:
        key = secrets.token_hex(32)
        cur.execute(
            "UPDATE server_agents SET metadata = metadata || %s WHERE id=%s", (Jsonb({"relay_key": key}), agent_id)
        )
    return {"enabled": True, "port": port, "server": server, "key": key, "mesh_key": mesh_key(cur), "peers": peers}


def _agent_of(cur, server_public_id: str):
    cur.execute(
        """SELECT s.id, s.organization_id, s.name, a.id, a.metadata->>'relay_key'
           FROM servers s JOIN server_agents a ON a.server_id=s.id
           WHERE s.public_id=%s AND s.deleted_at IS NULL AND a.agent_status NOT IN ('disabled','revoked')
           FOR UPDATE OF s""",
        (server_public_id,),
    )
    return cur.fetchone()


def register_relay_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable[[], Any],
    agent_from_token: Callable[[Any, str | None], Any],
    error: Callable[[int, str], Any],
) -> None:
    @app.post("/api/v1/agents/relay")
    def relayed_report(data: RelayedPacket, authorization: str | None = Header(default=None)):
        with get_database_connection() as conn, conn.cursor() as cur:
            carrier = agent_from_token(cur, authorization)
            if not carrier:
                return error(401, "Agent token is invalid or revoked.")
            try:
                report = RelayReport(**data.report)
                hop_ids = [str(UUID(str(hop["server"]))) for hop in data.hops]
            except (ValidationError, KeyError, ValueError, TypeError):
                return error(422, "The relayed report is damaged.")
            origin = _agent_of(cur, str(report.server))
            cur.execute("SELECT organization_id, public_id FROM servers WHERE id=%s", (carrier[1],))
            organization, carrier_public_id = cur.fetchone()
            if (
                not origin
                or not origin[4]
                or origin[1] != organization
                or not verified(origin[4], data.report, data.mac)
            ):
                logger.warning("A relayed report brought by server %s is not authentic", carrier[1])
                return error(403, "The relayed report is not authentic.")
            server_id, _, name, agent_id, _ = origin
            if abs(time.time() - report.sent_at) > CLOCK_TOLERANCE:
                return error(403, "The relayed report is too old.")

            # Every server on the way has to prove that it was there, in this order.
            previous, names, problems = data.mac, [], []
            for number, hop in enumerate(data.hops):
                found = _agent_of(cur, hop_ids[number])
                problem = hop.get("problem")
                if (
                    not found
                    or not found[4]
                    or found[1] != organization
                    or not verified(
                        found[4], {"server": hop["server"], "problem": problem, "previous": previous}, hop.get("mac")
                    )
                ):
                    logger.warning("The way of a report about server %s is not authentic", server_id)
                    return error(403, "The way of the relayed report is not authentic.")
                previous = hop["mac"]
                names.append(found[2])
                if isinstance(problem, dict):
                    problems.append(f"{found[2]}: {STAGES.get(problem.get('stage'), 'ошибка сети')}")
            if hop_ids[-1] != str(carrier_public_id) or len(set(hop_ids)) != len(hop_ids):
                return error(403, "The way of the relayed report is not authentic.")

            chain = " → ".join([name, *names, "Central"])
            details = {
                "chain": chain,
                "cause": STAGES[report.stage],
                "error": report.error,
                "no_answer_since": report.since,
            }
            if problems:
                details["neighbours_also_failed"] = problems
            cur.execute(
                """SELECT 1 FROM security_events WHERE server_id=%s AND event_type='central_unreachable'
                   AND details->>'cause'=%s AND received_at > NOW() - make_interval(mins => %s)""",
                (server_id, STAGES[report.stage], REPEAT_EVENT_MINUTES),
            )
            stored = 0
            if not cur.fetchone():
                cur.execute(
                    """INSERT INTO security_events
                       (public_id, organization_id, server_id, agent_id, event_type, severity, source, title, details)
                       VALUES (%s,%s,%s,%s,'central_unreachable','critical','relay',
                               'Сервер не может связаться с Central',%s)
                       ON CONFLICT (public_id) DO NOTHING""",
                    (report.id, organization, server_id, agent_id, Jsonb(details)),
                )
                stored = cur.rowcount
            route = {"path": hop_ids, "stage": report.stage, "at": time.time(), "sent_at": report.sent_at}
            cur.execute(
                """UPDATE servers SET metadata = metadata || %s WHERE id=%s
                   AND COALESCE((metadata->'relay'->>'sent_at')::bigint, 0) <= %s""",
                (Jsonb({"relay": route}), server_id, report.sent_at),
            )
        if stored:
            write_report(
                f"Сервер «{name}» не может связаться с Central",
                [
                    f"Причина: {details['cause']}",
                    f"Ошибка агента: {report.error}",
                    f"Нет связи с: {datetime.fromtimestamp(report.since).astimezone():%Y-%m-%d %H:%M:%S %z}",
                    f"Цепочка: {chain}",
                    *(f"Тоже не смог: {problem}" for problem in problems),
                ],
            )
        return {"success": True, "stored": stored}


def write_outage_log(server: str, details: dict[str, Any]) -> None:
    """What the server itself tried while it was cut off, once it is back."""
    attempts = details.get("attempts") if isinstance(details.get("attempts"), list) else []
    write_report(
        f"Сервер «{server}» снова на связи, журнал за время без Central",
        [
            f"Без связи: {details.get('seconds', '?')} с",
            *(json.dumps(attempt, ensure_ascii=False)[:600] for attempt in attempts[:10]),
        ],
    )
