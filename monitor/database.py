"""SQLite-backed storage for events and alerts.

Two tables:

* ``events`` — raw observations from collectors (one row per observation).
* ``alerts`` — higher-level findings produced by the rule engine.

Both have a ``timestamp`` column (ISO 8601 string in UTC) and a free-form
``data`` JSON blob so the schema can evolve without migrations.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from config import DATABASE_PATH, MAX_ALERTS, MAX_EVENTS


_LOCK = threading.Lock()


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source    TEXT NOT NULL,
    kind      TEXT NOT NULL,
    summary   TEXT NOT NULL,
    data      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);

CREATE TABLE IF NOT EXISTS alerts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    severity  TEXT NOT NULL,
    rule      TEXT NOT NULL,
    title     TEXT NOT NULL,
    detail    TEXT NOT NULL,
    data      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
"""


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def _connect():
    # check_same_thread=False because the scheduler thread and Flask request
    # threads both touch the DB; we serialize writes with _LOCK.
    conn = sqlite3.connect(str(DATABASE_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    with _LOCK, _connect() as conn:
        conn.executescript(SCHEMA)


def record_event(source: str, kind: str, summary: str, data: dict[str, Any] | None = None) -> None:
    payload = json.dumps(data or {}, default=str)
    with _LOCK, _connect() as conn:
        conn.execute(
            "INSERT INTO events (timestamp, source, kind, summary, data) VALUES (?, ?, ?, ?, ?)",
            (_utcnow_iso(), source, kind, summary, payload),
        )
        _prune(conn, "events", MAX_EVENTS)


def record_alert(severity: str, rule: str, title: str, detail: str, data: dict[str, Any] | None = None) -> None:
    payload = json.dumps(data or {}, default=str)
    with _LOCK, _connect() as conn:
        conn.execute(
            "INSERT INTO alerts (timestamp, severity, rule, title, detail, data) VALUES (?, ?, ?, ?, ?, ?)",
            (_utcnow_iso(), severity, rule, title, detail, payload),
        )
        _prune(conn, "alerts", MAX_ALERTS)


def _prune(conn: sqlite3.Connection, table: str, keep: int) -> None:
    # Keep only the most recent `keep` rows. Cheaper than DELETE ... WHERE id NOT IN (...).
    row = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()
    if row["c"] <= keep:
        return
    cutoff = conn.execute(
        f"SELECT id FROM {table} ORDER BY id DESC LIMIT 1 OFFSET ?", (keep,)
    ).fetchone()
    if cutoff is not None:
        conn.execute(f"DELETE FROM {table} WHERE id <= ?", (cutoff["id"],))


def recent_events(limit: int = 100, source: str | None = None) -> list[dict[str, Any]]:
    with _LOCK, _connect() as conn:
        if source:
            rows = conn.execute(
                "SELECT * FROM events WHERE source = ? ORDER BY id DESC LIMIT ?",
                (source, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
    return [_row_to_dict(r) for r in rows]


def recent_alerts(limit: int = 100, severity: str | None = None) -> list[dict[str, Any]]:
    with _LOCK, _connect() as conn:
        if severity:
            rows = conn.execute(
                "SELECT * FROM alerts WHERE severity = ? ORDER BY id DESC LIMIT ?",
                (severity, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
    return [_row_to_dict(r) for r in rows]


def alert_counts_by_severity() -> dict[str, int]:
    with _LOCK, _connect() as conn:
        rows = conn.execute(
            "SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity"
        ).fetchall()
    return {r["severity"]: r["c"] for r in rows}


def event_counts_by_source() -> dict[str, int]:
    with _LOCK, _connect() as conn:
        rows = conn.execute(
            "SELECT source, COUNT(*) AS c FROM events GROUP BY source"
        ).fetchall()
    return {r["source"]: r["c"] for r in rows}


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    if "data" in d and isinstance(d["data"], str):
        try:
            d["data"] = json.loads(d["data"])
        except json.JSONDecodeError:
            pass
    return d


def bulk_record_events(items: Iterable[tuple[str, str, str, dict[str, Any]]]) -> None:
    """Insert many events at once. Each item: (source, kind, summary, data)."""
    ts = _utcnow_iso()
    rows = [(ts, src, kind, summary, json.dumps(data or {}, default=str))
            for src, kind, summary, data in items]
    if not rows:
        return
    with _LOCK, _connect() as conn:
        conn.executemany(
            "INSERT INTO events (timestamp, source, kind, summary, data) VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        _prune(conn, "events", MAX_EVENTS)
