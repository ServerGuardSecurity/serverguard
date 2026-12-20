"""Reports added and removed keys in authorized_keys.

Only fingerprints are stored and sent, never complete keys.
"""

from __future__ import annotations

import base64
import hashlib
import pwd
from pathlib import Path

from sg_agent.core.module import Module

KEY_FILES = (".ssh/authorized_keys", ".ssh/authorized_keys2")
KEY_PREFIXES = ("ssh-", "ecdsa-", "sk-", "rsa-sha2-")


def fingerprint(encoded_key: str) -> str | None:
    try:
        blob = base64.b64decode(encoded_key.encode("ascii"), validate=True)
    except ValueError:
        return None
    if not blob:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def parse(path: Path, username: str) -> dict[str, dict]:
    keys = {}
    if not path.is_file():
        return keys
    # A stray non-UTF-8 byte must not hide the remaining keys.
    content = path.read_text(encoding="utf-8", errors="replace")
    for number, line in enumerate(content.splitlines(), start=1):
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        # Options may precede the key type.
        index = next((i for i, part in enumerate(parts) if part.startswith(KEY_PREFIXES)), None)
        if index is None or index + 1 >= len(parts):
            continue
        value = fingerprint(parts[index + 1])
        if value:
            keys[f"{path}|{value}"] = {
                "username": username,
                "key_type": parts[index],
                "fingerprint": value,
                "file": str(path),
                "line": number,
            }
    return keys


def collect(previous: dict) -> dict[str, dict]:
    keys = {}
    for entry in pwd.getpwall():
        if not entry.pw_dir:
            continue
        for relative in KEY_FILES:
            path = Path(entry.pw_dir) / relative
            try:
                keys.update(parse(path, entry.pw_name))
            except OSError:
                # Unreadable is not the same as empty: keep what was known.
                keys.update({identity: key for identity, key in previous.items() if key["file"] == str(path)})
    return keys


def compare(old: dict, new: dict) -> list[tuple[str, dict]]:
    events = [("ssh_key_added", new[key]) for key in sorted(new.keys() - old.keys())]
    events += [("ssh_key_removed", old[key]) for key in sorted(old.keys() - new.keys())]
    return events


class SshKeys(Module):
    title = "Изменения SSH-ключей"

    def run(self) -> None:
        previous = self.load_state()
        known = previous if isinstance(previous, dict) else {}
        current = collect(known)
        if isinstance(previous, dict):  # otherwise this run is the baseline
            self.context.events.add("ssh_access", compare(known, current))
        if current != previous:
            self.save_state(current)
