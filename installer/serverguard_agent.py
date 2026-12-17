
#!/usr/bin/env python3
"""
ServerGuard Agent

Responsibilities:
    1. Collect server telemetry.
    2. Enroll the agent with ServerGuard Central.
    3. Send periodic heartbeat messages.
    4. Monitor Linux user account changes.
    5. Monitor SSH authorized_keys changes.

Security model:
    - Passive monitoring only.
    - Never creates or deletes users.
    - Never modifies SSH configuration.
    - Never blocks SSH connections.
    - Never reads /etc/shadow or private SSH keys.
    - Never sends complete public keys to Central.
    - Stores monitoring state locally.
    - Queues security events if Central is unavailable.

Requirements:
    Python 3.10+
    Linux
    Root privileges recommended for complete monitoring.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import pwd
import shutil
import socket
import time
import urllib.error
import urllib.request
import uuid

from pathlib import Path
from typing import Any


# ============================================================
# VERSION AND CONFIGURATION
# ============================================================

VERSION = "1.1.0"

DEFAULT_INTERVAL_SECONDS = 5
DEFAULT_SECURITY_SCAN_INTERVAL = 15

CONFIG_PATH = Path("/etc/serverguard-agent/config.json")

STATE_DIRECTORY = Path("/var/lib/serverguard-agent")
SECURITY_STATE_PATH = STATE_DIRECTORY / "security-state.json"

MAX_PENDING_EVENTS = 5000
MAX_EVENTS_PER_REQUEST = 100

USER_FIELDS = ("uid", "gid", "home", "shell")

SSH_AUTHORIZED_FILES = (
    ".ssh/authorized_keys",
    ".ssh/authorized_keys2",
)


# ============================================================
# CONFIGURATION
# ============================================================

def load_config() -> dict:
    with CONFIG_PATH.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def save_config(config: dict) -> None:
    CONFIG_PATH.parent.mkdir(
        mode=0o750,
        parents=True,
        exist_ok=True,
    )

    temporary = CONFIG_PATH.with_suffix(".tmp")

    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(
            config,
            stream,
            separators=(",", ":"),
        )
        stream.write("\n")

    os.chmod(temporary, 0o600)
    os.replace(temporary, CONFIG_PATH)


# ============================================================
# CENTRAL API
# ============================================================

def api_call(
    config: dict,
    path: str,
    payload: dict,
) -> dict:

    url = config["central_api_url"].rstrip("/") + path

    body = json.dumps(payload).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    if config.get("agent_token"):
        headers["Authorization"] = (
            "Bearer " + config["agent_token"]
        )

    request = urllib.request.Request(
        url,
        data=body,
        headers=headers,
        method="POST",
    )

    context = None

    # Compatibility with existing configurations.
    #
    # tls_verify=False disables certificate verification and is
    # insecure. It should not be used in production.
    if config.get("tls_verify", True) is False:
        import ssl

        context = ssl._create_unverified_context()

    with urllib.request.urlopen(
        request,
        timeout=10,
        context=context,
    ) as response:

        raw = response.read().decode("utf-8")

        result = json.loads(raw)

        if not result.get("success", False):
            raise RuntimeError(
                result.get(
                    "message",
                    "Central rejected the request.",
                )
            )

        return result


# ============================================================
# AGENT ENROLLMENT
# ============================================================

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


# ============================================================
# TELEMETRY
# ============================================================

def collect_telemetry() -> dict:

    memory = {}

    try:
        meminfo = Path("/proc/meminfo").read_text(
            encoding="utf-8"
        ).splitlines()

        values = {}

        for line in meminfo:

            if ":" not in line:
                continue

            key, value = line.split(":", 1)

            parts = value.strip().split()

            if parts:
                values[key] = int(parts[0]) * 1024

        total = values.get("MemTotal", 0)

        available = values.get(
            "MemAvailable",
            values.get("MemFree", 0),
        )

        memory = {
            "total_bytes": total,
            "used_bytes": max(total - available, 0),
            "available_bytes": available,
        }

    except (OSError, ValueError):

        memory = {
            "total_bytes": 0,
            "used_bytes": 0,
            "available_bytes": 0,
        }

    total, used, free = shutil.disk_usage("/")

    os_release = {}

    release_path = Path("/etc/os-release")

    if release_path.is_file():

        for line in release_path.read_text(
            encoding="utf-8"
        ).splitlines():

            if "=" not in line:
                continue

            key, value = line.split("=", 1)

            os_release[key] = value.strip().strip('"')

    return {
        "agent_version": VERSION,
        "collected_at": time.time(),
        "hostname": socket.gethostname(),

        "operating_system": {
            "name": os_release.get(
                "NAME",
                platform.system(),
            ),

            "pretty_name": os_release.get(
                "PRETTY_NAME",
                platform.platform(),
            ),

            "version": os_release.get(
                "VERSION_ID",
                platform.release(),
            ),

            "kernel": platform.release(),
        },

        "memory": memory,

        "storage": {
            "path": "/",
            "total_bytes": total,
            "used_bytes": used,
            "free_bytes": free,
        },

        "system_info": {
            "cpu_count": os.cpu_count() or 1,
            "architecture": platform.machine(),
        },
    }


# ============================================================
# SECURITY STATE STORAGE
# ============================================================

def save_security_state(state: dict) -> None:

    STATE_DIRECTORY.mkdir(
        mode=0o700,
        parents=True,
        exist_ok=True,
    )

    temporary = SECURITY_STATE_PATH.with_suffix(".tmp")

    with temporary.open("w", encoding="utf-8") as stream:

        json.dump(
            state,
            stream,
            separators=(",", ":"),
        )

        stream.write("\n")

    os.chmod(temporary, 0o600)

    os.replace(
        temporary,
        SECURITY_STATE_PATH,
    )


def load_security_state() -> dict | None:

    if not SECURITY_STATE_PATH.is_file():
        return None

    try:

        with SECURITY_STATE_PATH.open(
            "r",
            encoding="utf-8",
        ) as stream:

            state = json.load(stream)

        if not isinstance(state, dict):
            return None

        if not isinstance(state.get("users"), dict):
            return None

        if not isinstance(state.get("ssh_keys"), dict):
            return None

        if not isinstance(state.get("pending_events"), list):
            return None

        return state

    except (OSError, ValueError, TypeError):

        return None


# ============================================================
# SECURITY EVENT CREATION
# ============================================================

def create_security_event(
    event_type: str,
    category: str,
    details: dict,
) -> dict:

    return {
        "event_id": str(uuid.uuid4()),

        "event_type": event_type,

        "category": category,

        "hostname": socket.gethostname(),

        "agent_version": VERSION,

        "detected_at": time.time(),

        "details": details,
    }


# ============================================================
# USER ACCOUNT MONITORING
# ============================================================

def collect_users() -> dict:

    users = {}

    for entry in pwd.getpwall():

        username = entry.pw_name

        users[username] = {
            "username": username,
            "uid": entry.pw_uid,
            "gid": entry.pw_gid,
            "home": entry.pw_dir,
            "shell": entry.pw_shell,
        }

    return users


def compare_users(
    old_users: dict,
    new_users: dict,
) -> list[dict]:

    events = []

    old_names = set(old_users.keys())
    new_names = set(new_users.keys())

    # --------------------------------------------------------
    # New users
    # --------------------------------------------------------

    for username in sorted(new_names - old_names):

        user = new_users[username]

        events.append(
            create_security_event(
                "user_created",
                "user_management",
                {
                    "username": username,
                    "uid": user["uid"],
                    "gid": user["gid"],
                    "home": user["home"],
                    "shell": user["shell"],
                },
            )
        )

    # --------------------------------------------------------
    # Deleted users
    # --------------------------------------------------------

    for username in sorted(old_names - new_names):

        user = old_users[username]

        events.append(
            create_security_event(
                "user_deleted",
                "user_management",
                {
                    "username": username,
                    "uid": user["uid"],
                    "gid": user["gid"],
                    "home": user["home"],
                    "shell": user["shell"],
                },
            )
        )

    # --------------------------------------------------------
    # Changed users
    # --------------------------------------------------------

    for username in sorted(old_names & new_names):

        old_user = old_users[username]
        new_user = new_users[username]

        changes = {}

        for field in USER_FIELDS:

            old_value = old_user.get(field)
            new_value = new_user.get(field)

            if old_value != new_value:

                changes[field] = {
                    "old": old_value,
                    "new": new_value,
                }

        if changes:

            events.append(
                create_security_event(
                    "user_modified",
                    "user_management",
                    {
                        "username": username,
                        "changes": changes,
                    },
                )
            )

    return events


# ============================================================
# SSH PUBLIC KEY FINGERPRINT
# ============================================================

def calculate_ssh_fingerprint(
    encoded_key: str,
) -> str | None:

    try:

        key_blob = base64.b64decode(
            encoded_key.encode("ascii"),
            validate=True,
        )

        if not key_blob:
            return None

        digest = hashlib.sha256(key_blob).digest()

        fingerprint = base64.b64encode(
            digest
        ).decode("ascii").rstrip("=")

        return "SHA256:" + fingerprint

    except (
        ValueError,
        UnicodeEncodeError,
    ):

        return None


# ============================================================
# SSH AUTHORIZED_KEYS MONITORING
# ============================================================

def parse_authorized_keys(
    file_path: Path,
    username: str,
) -> dict:

    keys = {}

    if not file_path.exists():
        return keys

    # An unreadable existing file is not treated as empty.
    # This prevents false key-deletion events.
    content = file_path.read_text(
        encoding="utf-8",
        errors="strict",
    )

    for line_number, raw_line in enumerate(
        content.splitlines(),
        start=1,
    ):

        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        parts = line.split()

        if len(parts) < 2:
            continue

        # authorized_keys can contain options before the key type.
        key_index = -1

        for index, part in enumerate(parts):

            if (
                part.startswith("ssh-")
                or part.startswith("ecdsa-")
                or part.startswith("sk-")
                or part.startswith("rsa-sha2-")
            ):

                key_index = index
                break

        if key_index < 0:
            continue

        if key_index + 1 >= len(parts):
            continue

        key_type = parts[key_index]

        encoded_key = parts[key_index + 1]

        fingerprint = calculate_ssh_fingerprint(
            encoded_key
        )

        if not fingerprint:
            continue

        identity = (
            str(file_path)
            + "|"
            + fingerprint
        )

        keys[identity] = {
            "username": username,
            "key_type": key_type,
            "fingerprint": fingerprint,
            "file": str(file_path),
            "line": line_number,
        }

    return keys


def collect_ssh_keys() -> dict:

    keys = {}

    users = collect_users()

    for username, user in users.items():

        home = user.get("home", "")

        if not home:
            continue

        home_path = Path(home)

        for relative_path in SSH_AUTHORIZED_FILES:

            authorized_file = (
                home_path / relative_path
            )

            file_keys = parse_authorized_keys(
                authorized_file,
                username,
            )

            keys.update(file_keys)

    return keys


def compare_ssh_keys(
    old_keys: dict,
    new_keys: dict,
) -> list[dict]:

    events = []

    old_identities = set(old_keys.keys())
    new_identities = set(new_keys.keys())

    # --------------------------------------------------------
    # New SSH keys
    # --------------------------------------------------------

    for identity in sorted(
        new_identities - old_identities
    ):

        key = new_keys[identity]

        events.append(
            create_security_event(
                "ssh_key_added",
                "ssh_access",
                {
                    "username": key["username"],
                    "key_type": key["key_type"],
                    "fingerprint": key["fingerprint"],
                    "file": key["file"],
                    "line": key["line"],
                },
            )
        )

    # --------------------------------------------------------
    # Removed SSH keys
    # --------------------------------------------------------

    for identity in sorted(
        old_identities - new_identities
    ):

        key = old_keys[identity]

        events.append(
            create_security_event(
                "ssh_key_removed",
                "ssh_access",
                {
                    "username": key["username"],
                    "key_type": key["key_type"],
                    "fingerprint": key["fingerprint"],
                    "file": key["file"],
                },
            )
        )

    return events


# ============================================================
# SECURITY MONITOR INITIALIZATION
# ============================================================

def initialize_security_monitor() -> dict:

    old_state = load_security_state()

    if old_state is not None:
        return old_state

    # First start:
    # Build a baseline without reporting existing accounts
    # and keys as newly created.
    #
    # This prevents a flood of false security events after
    # installing the agent on an already-running server.

    state = {
        "users": collect_users(),
        "ssh_keys": collect_ssh_keys(),
        "pending_events": [],
        "initialized_at": time.time(),
    }

    save_security_state(state)

    return state


# ============================================================
# SECURITY MONITOR SCAN
# ============================================================

def scan_security_changes(state: dict) -> dict:

    # Collect both snapshots before changing the stored state.
    # If a scan fails, the previous state remains intact.

    new_users = collect_users()
    new_ssh_keys = collect_ssh_keys()

    old_users = state.get("users", {})
    old_ssh_keys = state.get("ssh_keys", {})

    events = []

    events.extend(
        compare_users(
            old_users,
            new_users,
        )
    )

    events.extend(
        compare_ssh_keys(
            old_ssh_keys,
            new_ssh_keys,
        )
    )

    pending = state.get("pending_events", [])

    pending.extend(events)

    # Avoid unlimited disk usage if Central remains unavailable.
    if len(pending) > MAX_PENDING_EVENTS:

        pending = pending[-MAX_PENDING_EVENTS:]

    updated_state = {
        "users": new_users,
        "ssh_keys": new_ssh_keys,
        "pending_events": pending,
        "initialized_at": state.get(
            "initialized_at",
            time.time(),
        ),
        "last_scan_at": time.time(),
    }

    save_security_state(updated_state)

    return updated_state


# ============================================================
# SEND QUEUED SECURITY EVENTS
# ============================================================

def send_security_events(
    config: dict,
    state: dict,
) -> dict:

    pending = state.get("pending_events", [])

    if not pending:
        return state

    batch = pending[:MAX_EVENTS_PER_REQUEST]

    try:

        result = api_call(
            config,
            "/api/v1/agents/security-events",
            {
                "agent_version": VERSION,
                "hostname": socket.gethostname(),
                "events": batch,
            },
        )

        # Only remove events after Central confirms success.
        #
        # event_id should be used by Central for idempotency:
        # the same event may be resent if a network connection
        # breaks after the server has already received it.

        if result.get("success", False):

            state["pending_events"] = pending[len(batch):]

            save_security_state(state)

    except (
        OSError,
        ValueError,
        KeyError,
        RuntimeError,
        urllib.error.URLError,
    ):
        # Keep events in the local queue.
        # Telemetry and heartbeat must continue independently.
        pass

    return state


# ============================================================
# HEARTBEAT
# ============================================================

def send_heartbeat(
    config: dict,
    hostname: str,
) -> None:

    api_call(
        config,
        "/api/v1/agents/heartbeat",
        {
            "token": "agent-heartbeat",
            "agent_version": VERSION,
            "hostname": hostname,
        },
    )


# ============================================================
# MAIN LOOP
# ============================================================

def run() -> None:

    config = load_config()

    config = enroll_if_needed(config)

    interval = max(
        2,
        int(
            config.get(
                "interval_seconds",
                DEFAULT_INTERVAL_SECONDS,
            )
        ),
    )

    security_interval = max(
        5,
        int(
            config.get(
                "security_scan_interval",
                DEFAULT_SECURITY_SCAN_INTERVAL,
            )
        ),
    )

    # Establish baseline before the monitoring loop.
    security_state = initialize_security_monitor()

    last_security_scan = time.monotonic()

    while True:

        hostname = socket.gethostname()

        # ----------------------------------------------------
        # Telemetry
        # ----------------------------------------------------

        try:

            telemetry = collect_telemetry()

            api_call(
                config,
                "/api/v1/agents/telemetry",
                telemetry,
            )

        except (
            OSError,
            ValueError,
            KeyError,
            RuntimeError,
            urllib.error.URLError,
        ):
            pass

        # ----------------------------------------------------
        # Heartbeat
        # ----------------------------------------------------

        try:

            send_heartbeat(
                config,
                hostname,
            )

        except (
            OSError,
            ValueError,
            KeyError,
            RuntimeError,
            urllib.error.URLError,
        ):
            pass

        # ----------------------------------------------------
        # Security monitoring
        # ----------------------------------------------------

        current_time = time.monotonic()

        if (
            current_time - last_security_scan
            >= security_interval
        ):

            try:

                security_state = scan_security_changes(
                    security_state
                )

                last_security_scan = current_time

            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
            ):
                # Do not overwrite the previous state when
                # the security scan fails.
                pass

        # ----------------------------------------------------
        # Send pending events
        # ----------------------------------------------------

        try:

            security_state = send_security_events(
                config,
                security_state,
            )

        except (
            OSError,
            ValueError,
            KeyError,
            RuntimeError,
            urllib.error.URLError,
        ):
            pass

        time.sleep(interval)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    run()
