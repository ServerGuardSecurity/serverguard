#!/usr/bin/env python3
"""A server that lost Central: why, and the log of the outage once it is back.

Agent Relay v2 brings the cause in the relay_status of the server's agent
(relay_v2_api.py); the server's own agent sends central_outage_log when the
direct way works again (infrastructure_api.py). Both are also written to a
file of the day in the journal folder (outage-reports/).
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from typing import Any

from audit_logger import audit

logger = logging.getLogger("serverguard.outages")

REPORT_FOLDER = "outage-reports"
# The same trouble is one event, although the agent repeats its report.
REPEAT_EVENT_MINUTES = 30

STAGES = {
    "dns": "имя Central не находится (DNS)",
    "timeout": "Central не отвечает, соединение обрывается по времени",
    "refused": "Central отклоняет соединение: служба или порт не работают",
    "unreachable": "нет сетевого маршрута до Central",
    "network": "ошибка сети",
    "certificate": "сертификат Central не подтверждён",
    "no_response": "соединение есть, но Central не отвечает на запрос",
}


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
