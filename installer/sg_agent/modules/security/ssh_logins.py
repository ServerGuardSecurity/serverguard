"""Reports successful and failed SSH logins from the systemd journal."""

from __future__ import annotations

import json
import re
import subprocess
import time
from typing import ClassVar

from sg_agent.core.module import Module

MAX_ENTRIES = 5000
MAX_USERNAMES = 20

# The user name is chosen by the client and may contain " from ... port ...",
# so it is matched greedily and only the last address in the line is trusted.
ACCEPTED = re.compile(r"^Accepted (\S+) for (.*) from (\S+) port (\d+)(?: ssh2)?(?:: (.*))?$")
FAILED = re.compile(r"^Failed (\S+) for (?:invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?$")
# Servers with password login disabled log only that the client gave up.
ABANDONED = re.compile(
    r"^(?:Connection (?:closed|reset) by|Disconnected from) "
    r"(?:authenticating|invalid) user (.*) (\S+) port (\d+)(?: \[preauth\])?$"
)


def parse(entries: list[dict]) -> tuple[list[dict], list[dict]]:
    """Return (successful logins, failed logins grouped by address)."""
    successful, failures, abandoned = [], [], []
    for entry in entries:
        message = entry.get("MESSAGE")
        if isinstance(message, list):  # journald encodes non-UTF-8 text as bytes
            message = bytes(message).decode("utf-8", errors="replace")
        if not isinstance(message, str):
            continue
        at = int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000
        if match := ACCEPTED.match(message):
            method, username, address, port, key = match.groups()
            login = {"username": username, "source_ip": address, "port": int(port), "method": method, "occurred_at": at}
            if key:
                login["key"] = key
            successful.append(login)
        elif match := FAILED.match(message):
            method, username, address, port = match.groups()
            failures.append((address, port, username, method, at))
        elif match := ABANDONED.match(message):
            username, address, port = match.groups()
            abandoned.append((address, port, username, "none", at))

    # A connection with an explicit failure also logs its closing: count it once.
    reported = {(address, port) for address, port, *_ in failures}
    failures += [item for item in abandoned if item[:2] not in reported]

    groups: dict[str, dict] = {}
    for address, _, username, method, at in failures:
        group = groups.setdefault(
            address,
            {"source_ip": address, "attempts": 0, "usernames": [], "methods": [], "first_at": at, "last_at": at},
        )
        group["attempts"] += 1
        group["first_at"] = min(group["first_at"], at)
        group["last_at"] = max(group["last_at"], at)
        if username not in group["usernames"] and len(group["usernames"]) < MAX_USERNAMES:
            group["usernames"].append(username)
        if method not in group["methods"]:
            group["methods"].append(method)
    return successful, list(groups.values())


def read_journal(position: list[str]) -> list[dict]:
    # _UID=0: an ordinary user can write fake "sshd" lines with logger(1).
    command = [
        "journalctl",
        "--output=json",
        "--no-pager",
        "--quiet",
        "--identifier=sshd",
        "--identifier=sshd-session",
        *position,
        "_UID=0",
    ]
    entries = []
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        for line in process.stdout:
            entries.append(json.loads(line))
            if len(entries) >= MAX_ENTRIES:  # the rest is read on the next pass
                process.kill()
                return entries
    if process.returncode != 0:
        raise RuntimeError(f"journalctl exited with code {process.returncode}")
    return entries


class SshLogins(Module):
    title = "Входы по SSH"
    options: ClassVar[dict[str, str]] = {"successful": "Удачные входы", "failed": "Неудачные входы"}

    def run(self) -> None:
        state = self.load_state()
        if not isinstance(state, dict) or "since" not in state:
            # First run: report only what happens from now on.
            self.save_state({"since": time.time(), "cursor": None})
            return
        since = [f"--since=@{state['since']:.6f}"]
        if state.get("cursor"):
            try:
                entries = read_journal([f"--after-cursor={state['cursor']}"])
            except RuntimeError:  # the journal was rotated or cleared
                entries = read_journal(since)
        else:
            entries = read_journal(since)
        if not entries:
            return

        successful, failed = parse(entries)
        events = []
        if self.option("successful"):
            events += [("ssh_login_success", login) for login in successful]
        if self.option("failed"):
            events += [("ssh_login_failed", group) for group in failed]
        self.context.events.add("ssh_access", events)
        self.save_state(
            {
                "since": int(entries[-1]["__REALTIME_TIMESTAMP"]) / 1_000_000 + 0.000001,
                "cursor": entries[-1]["__CURSOR"],
            }
        )
