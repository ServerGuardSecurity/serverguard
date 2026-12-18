"""File locations and atomic JSON storage."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

CONFIG_DIRECTORY = Path("/etc/serverguard-agent")
STATE_DIRECTORY = Path("/var/lib/serverguard-agent")


def config_path() -> Path:
    return CONFIG_DIRECTORY / "config.json"


def switches_path() -> Path:
    # Separate from config.json, so a reinstall keeps the chosen switches.
    return CONFIG_DIRECTORY / "modules.json"


def state_path(name: str) -> Path:
    return STATE_DIRECTORY / f"{name}.json"


def read_json(path: Path) -> Any:
    """Return the parsed file, or None if it is missing or damaged."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def write_json(path: Path, value: Any, directory_mode: int = 0o700, indent: int | None = None) -> None:
    path.parent.mkdir(mode=directory_mode, parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=indent)
        stream.write("\n")
    os.replace(temporary, path)
