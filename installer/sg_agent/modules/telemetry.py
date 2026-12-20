"""Operating system, memory and root storage telemetry."""

from __future__ import annotations

import os
import platform
import shutil
import socket
import time
from pathlib import Path

from sg_agent import VERSION
from sg_agent.core.module import Module


def read_memory() -> dict:
    values = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition(":")
            if separator and value.split():
                values[key] = int(value.split()[0]) * 1024
    except (OSError, ValueError):
        values = {}
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", values.get("MemFree", 0))
    return {"total_bytes": total, "used_bytes": max(total - available, 0), "available_bytes": available}


def read_operating_system() -> dict:
    release = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator:
                release[key] = value.strip().strip('"')
    except OSError:
        pass
    return {
        "name": release.get("NAME", platform.system()),
        "pretty_name": release.get("PRETTY_NAME", platform.platform()),
        "version": release.get("VERSION_ID", platform.release()),
        "kernel": platform.release(),
    }


class Telemetry(Module):
    title = "Память, диск и система"
    interval_key = "interval_seconds"
    interval_default = 5
    interval_minimum = 2

    def run(self) -> None:
        total, used, free = shutil.disk_usage("/")
        self.context.central.call(
            "/api/v1/agents/telemetry",
            {
                "agent_version": VERSION,
                "collected_at": time.time(),
                "hostname": socket.gethostname(),
                "operating_system": read_operating_system(),
                "memory": read_memory(),
                "storage": {"path": "/", "total_bytes": total, "used_bytes": used, "free_bytes": free},
                "system_info": {"cpu_count": os.cpu_count() or 1, "architecture": platform.machine()},
            },
        )
