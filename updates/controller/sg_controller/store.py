"""What the Controller has seen and decided. Every step is kept in a chain of hashes.

States: DISCOVERED, VERIFIED (beta), AWAITING_SIGNATURE (stable), PUBLISHED, REVOKED,
REJECTED, DUPLICATE (the same release came from another source).
"""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
CREATE TABLE IF NOT EXISTS releases (
    id INTEGER PRIMARY KEY,
    provider TEXT NOT NULL,
    source_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    state TEXT NOT NULL,
    reason TEXT,
    release_id TEXT,
    product TEXT,
    channel TEXT,
    component TEXT,
    version TEXT,
    entry TEXT,
    UNIQUE (provider, source_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS releases_accepted ON releases(release_id) WHERE state NOT IN ('REJECTED', 'DUPLICATE');
CREATE TABLE IF NOT EXISTS revocations (
    release_id TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    revoked_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    line TEXT NOT NULL
);
"""


def stamp(moment: datetime | None = None) -> str:
    return (moment or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def event(self, name: str, **details) -> None:
        last = self.db.execute("SELECT line FROM events ORDER BY id DESC LIMIT 1").fetchone()
        previous = hashlib.sha256(last["line"].encode()).hexdigest() if last else "0" * 64
        line = json.dumps({"at": stamp(), "event": name, **details, "previous": previous}, ensure_ascii=False, sort_keys=True)
        self.db.execute("INSERT INTO events (line) VALUES (?)", (line,))

    def audit_lines(self) -> list[str]:
        return [row["line"] for row in self.db.execute("SELECT line FROM events ORDER BY id")]

    def discover(self, provider: str, source_id: str, tag: str) -> sqlite3.Row:
        self.db.execute("INSERT INTO releases (provider, source_id, tag, state) VALUES (?, ?, ?, 'DISCOVERED')"
                        " ON CONFLICT DO NOTHING", (provider, source_id, tag))
        return self.db.execute("SELECT * FROM releases WHERE provider = ? AND source_id = ?", (provider, source_id)).fetchone()

    def rows(self, *states: str) -> list[sqlite3.Row]:
        condition = f"WHERE state IN ({','.join('?' * len(states))})" if states else ""
        return self.db.execute(f"SELECT * FROM releases {condition} ORDER BY id", states).fetchall()

    def accepted(self, release_id: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM releases WHERE release_id = ? AND state NOT IN ('REJECTED', 'DUPLICATE')",
                               (release_id,)).fetchone()

    def accept(self, row: sqlite3.Row, state: str, entry: dict) -> None:
        release = entry["release"]
        fields = [release[name] for name in ("release_id", "product", "channel", "component", "version")]
        self.db.execute("UPDATE releases SET state = ?, entry = ?, release_id = ?, product = ?, channel = ?, component = ?,"
                        " version = ? WHERE id = ?", (state, json.dumps(entry, ensure_ascii=False), *fields, row["id"]))
        self.event(state.lower(), release_id=release["release_id"], provider=row["provider"], source_id=row["source_id"])

    def refuse(self, row: sqlite3.Row, state: str, reason: str) -> None:
        self.db.execute("UPDATE releases SET state = ?, reason = ? WHERE id = ?", (state, reason, row["id"]))
        self.event(state.lower(), provider=row["provider"], source_id=row["source_id"], tag=row["tag"], reason=reason)

    def set_state(self, row: sqlite3.Row, state: str) -> None:
        self.db.execute("UPDATE releases SET state = ? WHERE id = ?", (state, row["id"]))
        self.event(state.lower(), release_id=row["release_id"])

    def revoke(self, release_id: str, reason: str) -> None:
        self.db.execute("INSERT INTO revocations VALUES (?, ?, ?)", (release_id, reason, stamp()))
        self.event("revocation_requested", release_id=release_id, reason=reason)

    def revocations(self) -> list[dict]:
        return [dict(row) for row in self.db.execute("SELECT * FROM revocations ORDER BY revoked_at, release_id")]
