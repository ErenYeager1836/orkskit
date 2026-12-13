"""Key storage with a transactional outbox.

A store keeps :class:`~orkskit.model.KeyRecord` objects by key digest and an
outbox of :class:`~orkskit.model.Event` objects. A state change and the event
that tells the owner about it are written in the same transaction, so a crash
between the two cannot lose the notification that section 6.2 requires.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, replace
from typing import Any, Protocol

from orkskit.model import Event, EventType, KeyRecord, KeyState, Report

__all__ = ["KeyStore", "MemoryStore", "SQLiteStore", "Transaction"]


class Transaction(Protocol):
    def get(self, digest: str) -> KeyRecord | None: ...
    def put(self, record: KeyRecord) -> None: ...
    def enqueue(self, event: Event) -> None: ...


class KeyStore(Protocol):
    def transaction(self) -> Any:
        """Context manager yielding a :class:`Transaction`; commits on clean exit."""
        ...

    def get(self, digest: str) -> KeyRecord | None: ...

    def pending_events(self, limit: int = 100) -> Sequence[Event]:
        """Undelivered outbox events, oldest first."""
        ...

    def mark_delivered(self, event_ids: Sequence[int]) -> None: ...

    def quarantined_due(self, now: float, limit: int = 100) -> Sequence[KeyRecord]:
        """Quarantined records whose hard revoke time has passed (for the sweeper)."""
        ...


class _MemoryTx:
    def __init__(self, store: MemoryStore) -> None:
        self._store = store
        self._records: dict[str, KeyRecord] = {}
        self._events: list[Event] = []

    def get(self, digest: str) -> KeyRecord | None:
        return self._records.get(digest) or self._store._records.get(digest)

    def put(self, record: KeyRecord) -> None:
        self._records[record.digest] = record

    def enqueue(self, event: Event) -> None:
        self._events.append(event)


class MemoryStore:
    """Thread-safe in-memory store, for tests and single-process demos."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._records: dict[str, KeyRecord] = {}
        self._outbox: dict[int, Event] = {}
        self._next_id = 1

    @contextmanager
    def transaction(self) -> Iterator[_MemoryTx]:
        with self._lock:
            tx = _MemoryTx(self)
            yield tx
            self._records.update(tx._records)
            for event in tx._events:
                self._outbox[self._next_id] = replace(event, id=self._next_id)
                self._next_id += 1

    def get(self, digest: str) -> KeyRecord | None:
        with self._lock:
            return self._records.get(digest)

    def pending_events(self, limit: int = 100) -> list[Event]:
        with self._lock:
            return [self._outbox[i] for i in sorted(self._outbox)[:limit]]

    def mark_delivered(self, event_ids: Sequence[int]) -> None:
        with self._lock:
            for i in event_ids:
                self._outbox.pop(i, None)

    def quarantined_due(self, now: float, limit: int = 100) -> list[KeyRecord]:
        with self._lock:
            due = [
                r
                for r in self._records.values()
                if r.state is KeyState.QUARANTINED
                and r.hard_revoke_at is not None
                and r.hard_revoke_at <= now
            ]
            return due[:limit]


_SCHEMA = """
CREATE TABLE IF NOT EXISTS orks_keys (
    digest          TEXT PRIMARY KEY,
    owner_id        TEXT NOT NULL,
    state           TEXT NOT NULL,
    hard_revoke_at  REAL,
    data            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS orks_keys_quarantine
    ON orks_keys (hard_revoke_at) WHERE state = 'quarantined';
CREATE TABLE IF NOT EXISTS orks_outbox (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    data  TEXT NOT NULL
);
"""


def _record_to_json(record: KeyRecord) -> str:
    d = asdict(record)
    d["state"] = record.state.value
    return json.dumps(d, separators=(",", ":"))


def _record_from_json(text: str) -> KeyRecord:
    d = json.loads(text)
    d["state"] = KeyState(d["state"])
    d["scopes"] = tuple(d["scopes"])
    if d["last_report"] is not None:
        d["last_report"] = Report(**d["last_report"])
    return KeyRecord(**d)


def _event_to_json(event: Event) -> str:
    d = asdict(event)
    d["type"] = event.type.value
    d.pop("id")
    return json.dumps(d, separators=(",", ":"))


def _event_from_row(event_id: int, text: str) -> Event:
    d = json.loads(text)
    d["type"] = EventType(d["type"])
    return Event(id=event_id, **d)


class _SQLiteTx:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def get(self, digest: str) -> KeyRecord | None:
        row = self._conn.execute(
            "SELECT data FROM orks_keys WHERE digest = ?", (digest,)
        ).fetchone()
        return None if row is None else _record_from_json(row[0])

    def put(self, record: KeyRecord) -> None:
        self._conn.execute(
            "INSERT INTO orks_keys (digest, owner_id, state, hard_revoke_at, data)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(digest) DO UPDATE SET owner_id = excluded.owner_id,"
            " state = excluded.state, hard_revoke_at = excluded.hard_revoke_at,"
            " data = excluded.data",
            (
                record.digest,
                record.owner_id,
                record.state.value,
                record.hard_revoke_at,
                _record_to_json(record),
            ),
        )

    def enqueue(self, event: Event) -> None:
        self._conn.execute("INSERT INTO orks_outbox (data) VALUES (?)", (_event_to_json(event),))


class SQLiteStore:
    """SQLite-backed store. Safe for multiple threads and processes on one host.

    Each transaction takes SQLite's write lock up front (``BEGIN IMMEDIATE``),
    so two concurrent revocations of the same key serialize cleanly.
    """

    def __init__(self, path: str) -> None:
        self._path = path
        self._local = threading.local()
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self._path, isolation_level=None, timeout=30)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=30000")
            self._local.conn = conn
        return conn

    @contextmanager
    def transaction(self) -> Iterator[_SQLiteTx]:
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield _SQLiteTx(conn)
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")

    def get(self, digest: str) -> KeyRecord | None:
        return _SQLiteTx(self._connect()).get(digest)

    def pending_events(self, limit: int = 100) -> list[Event]:
        rows = (
            self._connect()
            .execute("SELECT id, data FROM orks_outbox ORDER BY id LIMIT ?", (limit,))
            .fetchall()
        )
        return [_event_from_row(i, d) for i, d in rows]

    def mark_delivered(self, event_ids: Sequence[int]) -> None:
        conn = self._connect()
        conn.executemany("DELETE FROM orks_outbox WHERE id = ?", [(i,) for i in event_ids])

    def quarantined_due(self, now: float, limit: int = 100) -> list[KeyRecord]:
        rows = (
            self._connect()
            .execute(
                "SELECT data FROM orks_keys WHERE state = 'quarantined' AND hard_revoke_at <= ?"
                " ORDER BY hard_revoke_at LIMIT ?",
                (now, limit),
            )
            .fetchall()
        )
        return [_record_from_json(r[0]) for r in rows]

    def close(self) -> None:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None
