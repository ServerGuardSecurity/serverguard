"""The small part the agent has in its own updates.

It tells Central what is installed, passes a job on to the updater and notes
that a heartbeat was accepted. Checking and installing is done by the separate
program serverguard_agent_updater.py, which also brings back the former agent
when this one does not work.
"""

from __future__ import annotations

import functools
import json
import os
import platform
import re
import subprocess
import time
from pathlib import Path

from sg_agent.core import storage

HOME = Path("/usr/local/lib/serverguard-agent")
UPDATER_STATE = Path("/var/lib/serverguard-agent-updater")
HEALTH = Path("/run/serverguard-agent/health.json")
# This code lies in sets/<id>/sg_agent/core. Elsewhere it runs from a source directory.
OWN_SET = Path(__file__).resolve().parents[2]


@functools.lru_cache(maxsize=1)
def openssl_version() -> str | None:
    try:
        text = subprocess.run(["openssl", "version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=10).stdout.decode()
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.match(r"OpenSSL (\d+\.\d+\.\d+)", text)
    return match[1] if match else None


def own_description() -> dict:
    description = storage.read_json(OWN_SET / "installed.json")
    return description if isinstance(description, dict) else {}


def state() -> dict | None:
    """None when the updater is missing: Central then offers no updates."""
    updater = HOME / "updater/current"
    description = own_description()
    if not updater.is_dir() or not description:
        return None
    previous = HOME / "previous"
    return {
        "updater_version": updater.resolve().name,
        "set_id": OWN_SET.name,
        "previous_set_id": previous.resolve().name if previous.is_dir() else None,
        "python": platform.python_version(),
        "openssl": openssl_version(),
        "modules": {name: module["version"] for name, module in description.get("modules", {}).items()},
    }


def note_heartbeat(loaded: set[str]) -> None:
    """The proof the updater waits for."""
    if own_description():
        missing = sorted(own_description().get("modules", {}).keys() - loaded)
        storage.write_json(HEALTH, {"set_id": OWN_SET.name, "pid": os.getpid(), "heartbeat_at": time.time(),
                                    "missing_modules": missing}, directory_mode=0o755)


def accept(job: object) -> None:
    """Leave a job for the updater. Only known fields are passed on, it checks them again."""
    if not isinstance(job, dict) or not own_description():
        return
    pending = UPDATER_STATE / "jobs/pending.json"
    last = UPDATER_STATE / "jobs/last"
    name = str(job.get("job_id"))
    if not re.fullmatch(r"[0-9a-f-]{36}", name) or pending.exists():
        return
    if last.exists() and last.read_text(encoding="ascii") == name:
        return  # Central has not heard of the result yet
    pending.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    last.write_text(name, encoding="ascii")
    storage.write_json(pending, {key: job.get(key) for key in ("job_id", "kind", "channel", "release_ids")})


def send_report(central) -> None:
    """A result the updater could not deliver itself."""
    path = UPDATER_STATE / "report.json"
    if not path.is_file() or time.time() - path.stat().st_mtime < 60:
        return
    report = json.loads(path.read_text(encoding="utf-8"))
    central.call("/api/v1/agents/update-status", report)
    path.unlink(missing_ok=True)
