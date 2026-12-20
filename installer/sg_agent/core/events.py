"""Disk-backed queue of security events waiting for Central."""

from __future__ import annotations

import socket
import time
import uuid

from sg_agent import VERSION
from sg_agent.core import storage
from sg_agent.core.central import Central

MAX_PENDING = 5000
MAX_PER_REQUEST = 100


class EventQueue:
    def __init__(self) -> None:
        saved = storage.read_json(storage.state_path("events"))
        self.pending: list[dict] = saved if isinstance(saved, list) else []

    def add(self, category: str, events: list[tuple[str, dict]]) -> None:
        """Queue (event_type, details) pairs and store them on disk."""
        if not events:
            return
        self.pending.extend(
            {
                "event_id": str(uuid.uuid4()),
                "event_type": event_type,
                "category": category,
                "hostname": socket.gethostname(),
                "agent_version": VERSION,
                "detected_at": time.time(),
                "details": details,
            }
            for event_type, details in events
        )
        # Bound disk usage while Central is unavailable.
        del self.pending[:-MAX_PENDING]
        self._save()

    def send(self, central: Central) -> None:
        """Send one batch. Events leave the queue only after Central confirms.

        A batch can arrive twice if the connection breaks after delivery, so
        Central should treat event_id as unique.
        """
        if not self.pending:
            return
        batch = self.pending[:MAX_PER_REQUEST]
        central.call(
            "/api/v1/agents/security-events",
            {"agent_version": VERSION, "hostname": socket.gethostname(), "events": batch},
        )
        del self.pending[: len(batch)]
        self._save()

    def _save(self) -> None:
        storage.write_json(storage.state_path("events"), self.pending)
