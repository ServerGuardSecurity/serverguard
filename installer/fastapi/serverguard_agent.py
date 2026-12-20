#!/usr/bin/env python3
"""Minimal ServerGuard Agent for managed Linux servers (replaced by sg_agent).

The agent is installed by the Qt client over SSH. It keeps only its Central
URL and the one-time exchanged agent token in a root-readable config file.
It sends non-secret operating system, RAM and root-storage telemetry.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import time
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "1.0.0"
DEFAULT_INTERVAL_SECONDS = 5
CONFIG_PATH = Path("/etc/serverguard-agent/config.json")


def load_config() -> dict:
    with CONFIG_PATH.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def api_call(config: dict, path: str, payload: dict) -> dict:
    url = config["central_api_url"].rstrip("/") + path
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if config.get("agent_token"):
        headers["Authorization"] = "Bearer " + config["agent_token"]
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    # This old single-file agent cannot check the certificate fingerprint of a
    # self-signed Central. sg_agent can: install the agent again from the client.
    with urllib.request.urlopen(request, timeout=10) as response:
        raw = response.read().decode("utf-8")
        result = json.loads(raw)
        if not result.get("success", False):
            raise RuntimeError(result.get("message", "Central rejected the request."))
        return result


def collect_telemetry() -> dict:
    memory = {}
    try:
        meminfo = Path("/proc/meminfo").read_text(encoding="utf-8").splitlines()
        values = {}
        for line in meminfo:
            if ":" in line:
                key, value = line.split(":", 1)
                parts = value.strip().split()
                if parts:
                    values[key] = int(parts[0]) * 1024
        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", values.get("MemFree", 0))
        memory = {"total_bytes": total, "used_bytes": max(total - available, 0), "available_bytes": available}
    except (OSError, ValueError):
        memory = {"total_bytes": 0, "used_bytes": 0, "available_bytes": 0}

    total, used, free = shutil.disk_usage("/")
    os_release = {}
    release_path = Path("/etc/os-release")
    if release_path.is_file():
        for line in release_path.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                os_release[key] = value.strip().strip('"')

    return {
        "agent_version": VERSION,
        "collected_at": time.time(),
        "hostname": socket.gethostname(),
        "operating_system": {
            "name": os_release.get("NAME", platform.system()),
            "pretty_name": os_release.get("PRETTY_NAME", platform.platform()),
            "version": os_release.get("VERSION_ID", platform.release()),
            "kernel": platform.release(),
        },
        "memory": memory,
        "storage": {"path": "/", "total_bytes": total, "used_bytes": used, "free_bytes": free},
        "system_info": {"cpu_count": os.cpu_count() or 1, "architecture": platform.machine()},
    }


def save_config(config: dict) -> None:
    CONFIG_PATH.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    temporary = CONFIG_PATH.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(config, stream, separators=(",", ":"))
        stream.write("\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, CONFIG_PATH)


def enroll_if_needed(config: dict) -> dict:
    if config.get("agent_token"):
        return config
    result = api_call(
        config,
        "/api/v1/agents/enroll",
        {
            "token": config["enrollment_token"],
            "agent_version": VERSION,
            "hostname": socket.gethostname(),
        },
    )
    config["agent_token"] = result["agent_token"]
    config.pop("enrollment_token", None)
    save_config(config)
    return config


def run() -> None:
    config = enroll_if_needed(load_config())
    interval = max(2, int(config.get("interval_seconds", DEFAULT_INTERVAL_SECONDS)))
    while True:
        try:
            telemetry = collect_telemetry()
            api_call(config, "/api/v1/agents/telemetry", telemetry)
            api_call(
                config,
                "/api/v1/agents/heartbeat",
                {
                    "token": "agent-heartbeat",
                    "agent_version": VERSION,
                    "hostname": telemetry["hostname"],
                },
            )
        except (OSError, ValueError, KeyError, RuntimeError, urllib.error.URLError):
            # The next cycle retries without exposing credentials in logs.
            pass
        time.sleep(interval)


if __name__ == "__main__":
    run()
