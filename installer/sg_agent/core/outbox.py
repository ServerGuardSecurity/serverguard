"""Events waiting for Central, kept in SQLite (/var/lib/serverguard-agent/outbox.sqlite3).

An event is saved once its transaction is committed (WAL, synchronous=FULL),
so it survives a crash or a reboot of the server, and it leaves the queue
only when Central has confirmed it (confirm()).

Limits and what happens when they are reached:

* Above the soft limit (SOFT_EVENTS events or SOFT_BYTES) the oldest routine
  events make room: those Central itself keeps only for a while, see
  is_routine(). If there is nothing routine left, a new routine event is not
  stored.
* Any other event is stored up to HARD_BYTES, far beyond the soft limit.
* Every event that was dropped or not stored is counted. The count becomes
  one "agent_queue_overflow" event (outside the limits, sent first), so
  Central learns what is missing. Nothing is lost silently.

A write that fails (full disk) raises: the module did not save its own state
either, so it notices the same change again on its next run.

Columns state, next_attempt and carrier are for the relay (stage 3 of
docs/02-architecture/agent-relay.md); here every event is "pending".
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from sg_agent.core import storage

logger = logging.getLogger("sg_agent.outbox")

FILE_NAME = "outbox.sqlite3"
SCHEMA_VERSION = 2
# Relay v2 (stage 3): someone else's envelopes held here, at most so much.
TRANSIT_EVENTS = 20_000
TRANSIT_BYTES = 32 * 1024 * 1024
TRANSIT_SHARE = 0.25  # of TRANSIT_EVENTS for one source
SEEN_SECONDS = 24 * 3600
# For the relay only: never sent to /api/v1/agents/security-events.
SERVICE_TYPES = ("relay_status", "relay_cert_renew")
SOFT_EVENTS = 50_000
SOFT_BYTES = 64 * 1024 * 1024
HARD_BYTES = 256 * 1024 * 1024
OVERFLOW_EVENT = "agent_queue_overflow"

# The same rules as Central: sg_event_is_routine() in the database schema and
# the severities in fastapi/infrastructure_api.py (_event_row). tests/test_outbox.py
# keeps them alike.
ROUTINE_TYPES = frozenset(
    {"login_success", "login_failed", "ssh_login_success", "port_closed", "disk_ok", "memory_ok", "agent_module_ok"}
)
FAILED_LOGIN_WARNING_ATTEMPTS = 10

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS own (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,   -- never reused, also after deletion
    event_id     TEXT NOT NULL UNIQUE,
    event_type   TEXT NOT NULL,
    body         TEXT NOT NULL,                       -- the event exactly as sent to Central
    size         INTEGER NOT NULL,
    routine      INTEGER NOT NULL CHECK (routine IN (0, 1)),
    priority     INTEGER NOT NULL DEFAULT 1,          -- 0 goes first
    state        TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'in_custody')),
    next_attempt REAL NOT NULL DEFAULT 0,
    carrier      TEXT,
    created_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS own_routine ON own (routine, seq);
CREATE INDEX IF NOT EXISTS own_sending ON own (state, priority, seq);
-- Schema 2, Agent Relay v2: envelopes of other servers on their way to Central.
CREATE TABLE IF NOT EXISTS transit (
    event_id     TEXT PRIMARY KEY,
    source       TEXT NOT NULL,                       -- public id of the agent that sealed it
    envelope     TEXT NOT NULL,                       -- with this agent's own hop entry already added
    size         INTEGER NOT NULL,
    from_agent   TEXT NOT NULL,                       -- the neighbour that handed it over
    received_at  REAL NOT NULL,
    next_attempt REAL NOT NULL DEFAULT 0,
    attempts     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS transit_sending ON transit (next_attempt, received_at);
CREATE TABLE IF NOT EXISTS seen (                     -- what passed here, and from whom: loops, receipts
    event_id   TEXT PRIMARY KEY,
    from_agent TEXT NOT NULL,
    at         REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (                 -- receipts of Central for neighbours downstream
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    route_to  TEXT NOT NULL,
    body      TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS receipts_route ON receipts (route_to, id);
"""


def is_routine(event_type: str, details: Any) -> bool:
    """True for events Central stores as info/low and deletes after a while."""
    if event_type in ROUTINE_TYPES:
        return True
    details = details if isinstance(details, dict) else {}
    if event_type == "ssh_login_failed":
        attempts = details.get("attempts")
        return not (isinstance(attempts, int) and attempts >= FAILED_LOGIN_WARNING_ATTEMPTS)
    if event_type == "port_opened":
        return details.get("exposure") == "local"
    return False


def path() -> Path:
    return storage.STATE_DIRECTORY / FILE_NAME


def _sealed_at(envelope: Any) -> float:
    try:
        return float(envelope["header"]["sealed_at"])
    except (KeyError, TypeError, ValueError):
        return 0.0


def _encode(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class Outbox:
    def __init__(self, location: Path | None = None) -> None:
        self.location = location or path()
        self.lock = threading.RLock()
        self.connection = self._open()
        self._import_events_json()

    # ------------------------------------------------------------------ opening

    def _open(self) -> sqlite3.Connection:
        self.location.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            return self._connect()
        except sqlite3.DatabaseError as error:  # not a database, damaged beyond use
            damaged = self.location.with_name(f"{self.location.name}.damaged-{int(time.time())}")
            logger.error(
                "Event queue %s is damaged (%s); kept as %s, starting a new one", self.location, error, damaged
            )
            for suffix in ("", "-wal", "-shm"):
                source = Path(str(self.location) + suffix)
                if source.exists():
                    source.replace(Path(str(damaged) + suffix))
            return self._connect()

    def _connect(self) -> sqlite3.Connection:
        # Created by us with 0600; SQLite gives -wal and -shm the same mode.
        os.close(os.open(self.location, os.O_RDWR | os.O_CREAT, 0o600))
        connection = sqlite3.connect(self.location, timeout=30, isolation_level=None, check_same_thread=False)
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA foreign_keys=ON")
            if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise sqlite3.DatabaseError("quick_check failed")
            connection.executescript(SCHEMA)
            connection.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),)
            )
        except sqlite3.DatabaseError:
            connection.close()
            raise
        return connection

    def _import_events_json(self) -> None:
        """Take over the queue of agents before this one (a JSON list)."""
        old = storage.state_path("events")
        if not old.exists():
            return
        saved = storage.read_json(old)
        if not isinstance(saved, list):
            logger.error("%s is not a list of events; kept as %s.damaged", old, old)
            old.replace(old.with_name(old.name + ".damaged"))
            return
        # Queues of agent 1.1.0 may hold events without an identifier: give them one.
        events = [
            {**event, "event_id": event.get("event_id") or str(uuid.uuid4())}
            for event in saved
            if isinstance(event, dict)
        ]
        with self._transaction() as cursor:
            for event in events:  # their limit was 5000: no need to apply ours
                self._insert(cursor, event)
        # A crash before this line imports them again next time: INSERT OR IGNORE.
        old.replace(old.with_name(old.name + ".migrated"))
        logger.info("Moved %d queued events from %s to %s", len(events), old, self.location)

    def close(self) -> None:
        with self.lock:
            self.connection.close()

    # ------------------------------------------------------------- transactions

    class _Transaction:
        def __init__(self, outbox: Outbox) -> None:
            self.outbox = outbox

        def __enter__(self) -> sqlite3.Cursor:
            self.outbox.lock.acquire()
            try:
                self.outbox.connection.execute("BEGIN IMMEDIATE")
            except BaseException:
                self.outbox.lock.release()
                raise
            return self.outbox.connection.cursor()

        def __exit__(self, kind, value, traceback) -> None:
            try:
                self.outbox.connection.execute("ROLLBACK" if kind else "COMMIT")
            finally:
                self.outbox.lock.release()

    def _transaction(self) -> Outbox._Transaction:
        return Outbox._Transaction(self)

    @staticmethod
    def _insert(cursor: sqlite3.Cursor, event: dict, priority: int = 1) -> int:
        body = _encode(event)
        event_type = str(event.get("event_type", ""))
        cursor.execute(
            """INSERT OR IGNORE INTO own (event_id, event_type, body, size, routine, priority, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                str(event["event_id"]),
                event_type,
                body,
                len(body.encode("utf-8")),
                int(is_routine(event_type, event.get("details"))),
                priority,
                time.time(),
            ),
        )
        return cursor.rowcount

    # ------------------------------------------------------------------- adding

    def add(self, events: Iterable[dict]) -> None:
        """Store events in one transaction, applying the limits."""
        events = list(events)
        if not events:
            return
        lost: dict[str, int] = {}
        with self._transaction() as cursor:
            # The report of lost events is outside the limits: it must not push anything out.
            count, size = cursor.execute(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM own WHERE event_type<>?", (OVERFLOW_EVENT,)
            ).fetchone()
            for event in events:
                event_type = str(event.get("event_type", ""))
                needed = len(_encode(event).encode("utf-8"))
                routine = is_routine(event_type, event.get("details"))
                while count + 1 > SOFT_EVENTS or size + needed > SOFT_BYTES:
                    oldest = cursor.execute(
                        "SELECT seq, event_type, size FROM own WHERE routine=1 ORDER BY seq LIMIT 1"
                    ).fetchone()
                    if oldest is None:
                        break
                    cursor.execute("DELETE FROM own WHERE seq=?", (oldest[0],))
                    count, size = count - 1, size - oldest[2]
                    lost[oldest[1]] = lost.get(oldest[1], 0) + 1
                over_soft = count + 1 > SOFT_EVENTS or size + needed > SOFT_BYTES
                if (over_soft and routine) or size + needed > HARD_BYTES:
                    lost[event_type] = lost.get(event_type, 0) + 1
                    continue
                if self._insert(cursor, event):
                    count, size = count + 1, size + needed
            if lost:
                self._count_lost(cursor, lost)
        if lost:
            logger.error(
                "Event queue is full (%d events, %d bytes): %s not kept; Central will be told",
                count,
                size,
                ", ".join(f"{number} × {name}" for name, number in sorted(lost.items())),
            )

    @staticmethod
    def _count_lost(cursor: sqlite3.Cursor, lost: dict[str, int]) -> None:
        row = cursor.execute("SELECT value FROM meta WHERE key='lost'").fetchone()
        record = json.loads(row[0]) if row else {"types": {}, "first_at": time.time()}
        for name, number in lost.items():
            record["types"][name] = record["types"].get(name, 0) + number
        record["last_at"] = time.time()
        cursor.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('lost', ?)", (_encode(record),))

    def _report_lost(self, cursor: sqlite3.Cursor, make_event) -> None:
        """Turn the count of lost events into one event, unless one is still waiting."""
        row = cursor.execute("SELECT value FROM meta WHERE key='lost'").fetchone()
        if not row:
            return
        waiting = cursor.execute("SELECT 1 FROM own WHERE event_type=? LIMIT 1", (OVERFLOW_EVENT,)).fetchone()
        if waiting:
            return  # it is counted on and reported after this one was confirmed
        record = json.loads(row[0])
        count, size = cursor.execute("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM own").fetchone()
        details = {
            "lost": dict(sorted(record["types"].items())),
            "total": sum(record["types"].values()),
            "first_at": record["first_at"],
            "last_at": record["last_at"],
            "queue_events": count,
            "queue_bytes": size,
        }
        self._insert(cursor, make_event(OVERFLOW_EVENT, details), priority=0)
        cursor.execute("DELETE FROM meta WHERE key='lost'")

    # ------------------------------------------------------------------ sending

    def take(self, limit: int, make_event, service: bool = False) -> list[dict]:
        """The next events to send, the report of lost events first, each with its "seq".

        make_event(event_type, details) builds an event like the modules' ones.
        Events of the relay itself (SERVICE_TYPES) only with service=True.
        """
        marks = ",".join("?" * len(SERVICE_TYPES))
        with self._transaction() as cursor:
            self._report_lost(cursor, make_event)
            rows = cursor.execute(
                f"""SELECT seq, body FROM own WHERE state='pending' AND next_attempt <= ?
                    {"" if service else f"AND event_type NOT IN ({marks})"}
                    ORDER BY priority, seq LIMIT ?""",
                (time.time(), *(() if service else SERVICE_TYPES), limit),
            ).fetchall()
        return [{**json.loads(body), "seq": seq} for seq, body in rows]

    def confirm(self, event_ids: Iterable[str]) -> None:
        """Central has stored these events: forget them."""
        identifiers = [(str(event_id),) for event_id in event_ids]
        with self._transaction() as cursor:
            cursor.executemany("DELETE FROM own WHERE event_id=?", identifiers)

    # ------------------------------------------------------------------ reading

    # -------------------------------------------------- relay v2 (stage 3)

    def add_service(self, event: dict) -> None:
        """An event of the relay itself: outside the limits, never dropped."""
        with self._transaction() as cursor:
            self._insert(cursor, event, priority=0)

    def hand_over(self, event_ids: Iterable[str], carrier: str, until: float) -> None:
        """A neighbour has stored them. Not delivered yet: they wait for the receipt of Central."""
        with self._transaction() as cursor:
            cursor.executemany(
                "UPDATE own SET state='in_custody', carrier=?, next_attempt=? WHERE event_id=?",
                [(carrier, until, str(event_id)) for event_id in event_ids],
            )

    def back_to_pending(self, now: float | None = None) -> int:
        """Events whose receipt did not come in time go out again, by any way."""
        with self._transaction() as cursor:
            cursor.execute(
                "UPDATE own SET state='pending', carrier=NULL WHERE state='in_custody' AND next_attempt <= ?",
                (now if now is not None else time.time(),),
            )
            return cursor.rowcount

    def postpone(self, event_ids: Iterable[str], until: float) -> None:
        with self._transaction() as cursor:
            cursor.executemany("UPDATE own SET next_attempt=? WHERE event_id=?", [(until, str(e)) for e in event_ids])

    def own_ids(self, event_ids: Iterable[str]) -> list[str]:
        identifiers = [str(e) for e in event_ids]
        with self.lock:
            return (
                [
                    row[0]
                    for row in self.connection.execute(
                        f"SELECT event_id FROM own WHERE event_id IN ({','.join('?' * len(identifiers))})", identifiers
                    ).fetchall()
                ]
                if identifiers
                else []
            )

    def accept_transit(self, event_id: str, source: str, envelope: dict, from_agent: str) -> str:
        """stored / duplicate / busy. The envelope is kept byte for byte as given.

        "duplicate" only while it is held here: one passed on earlier is taken
        again when its source sends it once more (its receipt did not come);
        loops are stopped by the hop list and max_hops, not here.
        """
        text = _encode(envelope)
        size = len(text.encode("utf-8"))
        now = time.time()
        with self._transaction() as cursor:
            cursor.execute("DELETE FROM seen WHERE at < ?", (now - SEEN_SECONDS,))
            held = cursor.execute("SELECT envelope FROM transit WHERE event_id=?", (event_id,)).fetchone()
            if held:
                # The source sealed it again (a new key after a compromise): the newer one replaces it.
                if _sealed_at(envelope) <= _sealed_at(json.loads(held[0])):
                    return "duplicate"
                cursor.execute(
                    "UPDATE transit SET envelope=?, size=?, from_agent=?, next_attempt=0 WHERE event_id=?",
                    (text, size, from_agent, event_id),
                )
                cursor.execute(
                    "INSERT OR REPLACE INTO seen (event_id, from_agent, at) VALUES (?,?,?)", (event_id, from_agent, now)
                )
                return "stored"
            count, total = cursor.execute("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM transit").fetchone()
            mine = cursor.execute("SELECT COUNT(*) FROM transit WHERE source=?", (source,)).fetchone()[0]
            if (
                count + 1 > TRANSIT_EVENTS
                or total + size > TRANSIT_BYTES
                or mine + 1 > max(1, int(TRANSIT_EVENTS * TRANSIT_SHARE))
            ):
                return "busy"  # the sender keeps it: nothing is lost
            cursor.execute(
                """INSERT INTO transit (event_id, source, envelope, size, from_agent, received_at)
                   VALUES (?,?,?,?,?,?)""",
                (event_id, source, text, size, from_agent, now),
            )
            cursor.execute(
                "INSERT OR REPLACE INTO seen (event_id, from_agent, at) VALUES (?,?,?)", (event_id, from_agent, now)
            )
        return "stored"

    def transit_take(self, limit: int, now: float | None = None) -> list[dict]:
        with self.lock:
            rows = self.connection.execute(
                """SELECT envelope FROM transit WHERE next_attempt <= ? ORDER BY received_at LIMIT ?""",
                (now if now is not None else time.time(), limit),
            ).fetchall()
        return [json.loads(text) for (text,) in rows]

    def transit_done(self, event_ids: Iterable[str]) -> None:
        with self._transaction() as cursor:
            cursor.executemany("DELETE FROM transit WHERE event_id=?", [(str(e),) for e in event_ids])

    def transit_retry(self, event_ids: Iterable[str], delay: float) -> None:
        with self._transaction() as cursor:
            cursor.executemany(
                "UPDATE transit SET attempts=attempts+1, next_attempt=? WHERE event_id=?",
                [(time.time() + delay, str(e)) for e in event_ids],
            )

    def transit_count(self) -> int:
        with self.lock:
            return self.connection.execute("SELECT COUNT(*) FROM transit").fetchone()[0]

    def came_from(self, event_ids: Iterable[str]) -> set[str]:
        """The neighbours that handed these events over (receipts go back to them)."""
        identifiers = [str(e) for e in event_ids]
        if not identifiers:
            return set()
        with self.lock:
            rows = self.connection.execute(
                f"SELECT DISTINCT from_agent FROM seen WHERE event_id IN ({','.join('?' * len(identifiers))})",
                identifiers,
            ).fetchall()
        return {row[0] for row in rows}

    def keep_receipt(self, route_to: str, receipt: dict) -> None:
        with self._transaction() as cursor:
            cursor.execute(
                "INSERT INTO receipts (route_to, body, created_at) VALUES (?,?,?)",
                (route_to, _encode(receipt), time.time()),
            )
            cursor.execute("DELETE FROM receipts WHERE created_at < ?", (time.time() - SEEN_SECONDS,))

    def receipts_for(self, agent: str, limit: int = 50) -> list[tuple[int, dict]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT id, body FROM receipts WHERE route_to=? ORDER BY id LIMIT ?", (agent, limit)
            ).fetchall()
        return [(number, json.loads(body)) for number, body in rows]

    def receipts_delivered(self, numbers: Iterable[int]) -> None:
        with self._transaction() as cursor:
            cursor.executemany("DELETE FROM receipts WHERE id=?", [(n,) for n in numbers])

    def drop_transit(self) -> None:
        """Registered again after a compromise: nothing others left here is trusted any
        more, and own events handed to neighbours go out again, signed with the new key."""
        with self._transaction() as cursor:
            cursor.execute("DELETE FROM transit")
            cursor.execute("DELETE FROM receipts")
            cursor.execute("UPDATE own SET state='pending', carrier=NULL, next_attempt=0 WHERE state='in_custody'")

    def events(self) -> list[dict]:
        with self.lock:
            rows = self.connection.execute("SELECT body FROM own ORDER BY priority, seq").fetchall()
        return [json.loads(body) for (body,) in rows]

    def summary(self) -> dict[str, Any]:
        with self.lock:
            count, size, routine = self.connection.execute(
                "SELECT COUNT(*), COALESCE(SUM(size), 0), COALESCE(SUM(routine), 0) FROM own"
            ).fetchone()
            row = self.connection.execute("SELECT value FROM meta WHERE key='lost'").fetchone()
            last_seq = self.connection.execute("SELECT seq FROM sqlite_sequence WHERE name='own'").fetchone()
            transit, in_custody = self.connection.execute(
                "SELECT (SELECT COUNT(*) FROM transit), (SELECT COUNT(*) FROM own WHERE state='in_custody')"
            ).fetchone()
        return {
            "events": count,
            "bytes": size,
            "routine": routine,
            "important": count - routine,
            "lost_not_reported": json.loads(row[0])["types"] if row else {},
            "last_seq": last_seq[0] if last_seq else 0,
            "in_custody": in_custody,
            "transit": transit,
            "path": str(self.location),
        }
