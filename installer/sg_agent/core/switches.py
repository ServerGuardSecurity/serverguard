"""On/off switches stored in /etc/serverguard-agent/modules.json.

Example: {"security.ssh_logins.successful": false}
Anything not listed is on. A switch works only if all its parents are on.
"""

from __future__ import annotations

import sys

from sg_agent.core import storage


class Switches:
    def __init__(self) -> None:
        self.values: dict[str, bool] = {}
        self._stamp: tuple | None = None
        self.reload()

    def reload(self) -> None:
        """Re-read the file if it changed. A damaged file keeps the old values."""
        try:
            info = storage.switches_path().stat()
            stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
        except FileNotFoundError:
            self.values, self._stamp = {}, None
            return
        if stamp == self._stamp:
            return
        self._stamp = stamp
        values = storage.read_json(storage.switches_path())
        if not isinstance(values, dict) or not all(isinstance(v, bool) for v in values.values()):
            print(f"{storage.switches_path()} is not valid; keeping previous switches.",
                  file=sys.stderr, flush=True)
            return
        self.values = values

    def is_enabled(self, name: str) -> bool:
        parts = name.split(".")
        return all(self.values.get(".".join(parts[:i]), True) for i in range(1, len(parts) + 1))

    def update(self, changes: dict[str, bool]) -> None:
        values = {**self.values, **changes}
        storage.write_json(storage.switches_path(), dict(sorted(values.items())),
                           directory_mode=0o750, indent=2)
        self.reload()
