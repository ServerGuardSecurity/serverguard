"""Base class for modules and their automatic discovery."""

from __future__ import annotations

import importlib
import inspect
import logging
import pkgutil
from dataclasses import dataclass
from typing import Any, ClassVar
from collections.abc import Callable

from sg_agent.core import storage
from sg_agent.core.central import Central
from sg_agent.core.events import EventQueue

logger = logging.getLogger("sg_agent.modules")


@dataclass
class Context:
    central: Central
    events: EventQueue
    is_enabled: Callable[[str], bool]


class Module:
    # Shown to administrators in the client.
    title = ""
    # Extra switches inside the module: {"failed": "Неудачные входы"}.
    options: ClassVar[dict[str, str]] = {}
    # config.json key and default for the number of seconds between runs.
    interval_key = "security_scan_interval"
    interval_default = 15
    interval_minimum = 5

    def __init__(self, name: str, context: Context) -> None:
        self.name = name
        self.context = context

    def run(self) -> None:
        """Do one pass. Called every interval while the module is on."""
        raise NotImplementedError

    def interval(self) -> int:
        value = self.context.central.config.get(self.interval_key, self.interval_default)
        return max(self.interval_minimum, int(value))

    def option(self, option: str) -> bool:
        return self.context.is_enabled(f"{self.name}.{option}")

    def load_state(self) -> Any:
        return storage.read_json(storage.state_path(self.name))

    def save_state(self, state: Any) -> None:
        storage.write_json(storage.state_path(self.name), state)

    def forget_state(self) -> None:
        """Called when switched off, so switching on starts a new baseline."""
        storage.state_path(self.name).unlink(missing_ok=True)


def discover() -> tuple[dict[str, type[Module]], dict[str, str]]:
    """Return ({module name: class}, {switch name: title}) for sg_agent.modules."""
    from sg_agent import modules as package

    classes: dict[str, type[Module]] = {}
    switches: dict[str, str] = {}
    prefix = package.__name__ + "."
    for info in pkgutil.walk_packages(package.__path__, prefix, onerror=lambda name: None):
        name = info.name[len(prefix) :]
        try:
            imported = importlib.import_module(info.name)
        except Exception:  # one broken module must not stop the agent
            logger.exception("Module %s was not loaded", name)
            continue
        if info.ispkg:
            switches[name] = getattr(imported, "TITLE", name)
            continue
        for _, member in inspect.getmembers(imported, inspect.isclass):
            if issubclass(member, Module) and member.__module__ == info.name:
                classes[name] = member
                switches[name] = member.title or name
                for option, title in member.options.items():
                    switches[f"{name}.{option}"] = title
                break
    return classes, switches
