"""Main loop: runs every enabled module on its own schedule."""

from __future__ import annotations

import sys
import time
from typing import Callable

from sg_agent.core import storage, updates
from sg_agent.core.central import Central
from sg_agent.core.events import EventQueue
from sg_agent.core.module import Context, discover
from sg_agent.core.switches import Switches

TICK_SECONDS = 1
EVENT_INTERVAL = 5
EVENT_RETRY_INTERVAL = 60
# Also the longest delay before a change made in the client is applied.
MAX_HEARTBEAT_INTERVAL = 30
# Limits for config.json values that Central may change.
INTERVAL_MINIMUMS = {"interval_seconds": 2, "security_scan_interval": 5}
INTERVAL_DEFAULTS = {"interval_seconds": 5, "security_scan_interval": 15}
MAX_INTERVAL = 3600


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


class Runner:
    def __init__(self, central: Central) -> None:
        migrate_old_state()
        self.central = central
        self.switches = Switches()
        self.events = EventQueue()
        context = Context(central, self.events, self.switches.is_enabled)
        classes, self.titles = discover()
        self.modules = [cls(name, context) for name, cls in classes.items()]
        self.active: dict[str, bool] = {}
        self.due: dict[str, float] = {}
        self.errors: dict[str, str] = {}
        saved = storage.read_json(storage.state_path("agent"))
        self.version = saved.get("configuration_version", 0) if isinstance(saved, dict) else 0

    def attempt(self, name: str, action: Callable[[], None]) -> bool:
        """Run one action; a failure never affects the others."""
        try:
            action()
        except Exception as error:
            text = f"{type(error).__name__}: {error}"
            if self.errors.get(name) != text:  # do not repeat it every cycle
                log(f"{name} failed: {text}")
                self.errors[name] = text
            return False
        if self.errors.pop(name, None):
            log(f"{name} recovered")
        return True

    def tick(self) -> None:
        self.switches.reload()
        for module in self.modules:
            enabled = self.switches.is_enabled(module.name)
            if self.active.get(module.name) != enabled:
                log(f"{module.name}: {'on' if enabled else 'off'}")
                self.active[module.name] = enabled
                self.due.pop(module.name, None)
                if not enabled:
                    self.attempt(module.name, module.forget_state)
            if enabled and self._is_due(module.name):
                self.attempt(module.name, module.run)
                self.due[module.name] = time.monotonic() + module.interval()

        # Not a module: without it Central would show the server as offline.
        if self._is_due("heartbeat"):
            self.attempt("heartbeat", self.heartbeat)
            self.due["heartbeat"] = time.monotonic() + min(
                self._interval("interval_seconds"), MAX_HEARTBEAT_INTERVAL)
        if self._is_due("events"):
            sent = self.attempt("events", lambda: self.events.send(self.central))
            self.due["events"] = time.monotonic() + (EVENT_INTERVAL if sent else EVENT_RETRY_INTERVAL)

    def _is_due(self, name: str) -> bool:
        return time.monotonic() >= self.due.get(name, 0.0)

    def _interval(self, key: str) -> int:
        return max(INTERVAL_MINIMUMS[key], int(self.central.config.get(key, INTERVAL_DEFAULTS[key])))

    def state(self) -> dict:
        """What Central shows to administrators."""
        return {
            "configuration_version": self.version,
            "modules": [{"name": name, "title": title[:255],
                         "enabled": self.switches.values.get(name, True),
                         "error": self.errors.get(name, "")[:500] or None}
                        for name, title in sorted(self.titles.items())],
            **{key: self._interval(key) for key in INTERVAL_DEFAULTS},
            "update": updates.state(),
        }

    def heartbeat(self) -> None:
        answer = self.central.heartbeat(self.state())
        self.attempt("updates", lambda: self.update(answer.get("update")))
        configuration = answer.get("configuration")
        if not configuration:
            return
        self.apply(configuration)
        self.central.heartbeat(self.state())  # confirm at once
        if configuration.get("restart") is True:
            log("Restart requested by Central")
            raise SystemExit(0)  # systemd starts the agent again

    def update(self, job: object) -> None:
        updates.note_heartbeat({module.name for module in self.modules})
        updates.accept(job)
        updates.send_report(self.central)

    def apply(self, configuration: dict) -> None:
        """Apply changes made in the client. Anything unknown is ignored."""
        switches = {name: enabled for name, enabled in (configuration.get("modules") or {}).items()
                    if name in self.titles and isinstance(enabled, bool)}
        if switches:
            self.switches.update(switches)
        intervals = {key: min(max(configuration[key], minimum), MAX_INTERVAL)
                     for key, minimum in INTERVAL_MINIMUMS.items()
                     if type(configuration.get(key)) is int}
        if intervals:
            self.central.config.update(intervals)
            self.central.save_config()
            self.due.clear()
        # Saved last: if anything above fails, Central offers the changes again.
        self.version = int(configuration["version"])
        storage.write_json(storage.state_path("agent"), {"configuration_version": self.version})
        log(f"Applied configuration {self.version} from Central")


def migrate_old_state() -> None:
    """Split the single state file of agent 1.1.0 into per-module files."""
    old_path = storage.state_path("security-state")
    old = storage.read_json(old_path)
    if not isinstance(old, dict):
        return
    for name, key, kind in (("security.users", "users", dict),
                            ("security.ssh_keys", "ssh_keys", dict),
                            ("events", "pending_events", list)):
        if isinstance(old.get(key), kind) and not storage.state_path(name).exists():
            storage.write_json(storage.state_path(name), old[key])
    old_path.unlink()


def run() -> None:
    central = Central()
    central.enroll_if_needed()
    runner = Runner(central)
    while True:
        runner.tick()
        time.sleep(TICK_SECONDS)
