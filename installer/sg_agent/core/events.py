"""Queue of security events waiting for Central.

The interface is the one modules have always used (add) and the runner
(send); the events themselves are kept by core/outbox.py.
"""

from __future__ import annotations

import socket
import time
import uuid

from sg_agent import VERSION
from sg_agent.core.central import Central
from sg_agent.core.outbox import Outbox

MAX_PER_REQUEST = 100


def make_event(category: str, event_type: str, details: dict) -> dict:
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "category": category,
        "hostname": socket.gethostname(),
        "agent_version": VERSION,
        "detected_at": time.time(),
        "details": details,
    }


class EventQueue:
    def __init__(self) -> None:
        self.outbox = Outbox()
        # Agent Relay v2 turns this off where the policy of Central forbids the direct way.
        self.direct_allowed = True

    @property
    def pending(self) -> list[dict]:
        """Every event still waiting, in the order they are sent."""
        return self.outbox.events()

    def add(self, category: str, events: list[tuple[str, dict]]) -> None:
        """Queue (event_type, details) pairs; they are on disk when this returns."""
        if events:
            self.outbox.add(make_event(category, event_type, details) for event_type, details in events)

    def send(self, central: Central) -> None:
        """Send one batch. Events leave the queue only after Central confirms.

        A batch can arrive twice if the connection breaks after delivery, so
        Central treats event_id as unique. Every event carries its "seq", so
        Central can tell missing numbers from those that went this way.
        """
        if not self.direct_allowed:
            return
        batch = self.outbox.take(MAX_PER_REQUEST, lambda event_type, details: make_event("agent", event_type, details))
        if not batch:
            return
        central.call(
            "/api/v1/agents/security-events",
            {"agent_version": VERSION, "hostname": socket.gethostname(), "events": batch},
        )
        self.outbox.confirm(event["event_id"] for event in batch)
