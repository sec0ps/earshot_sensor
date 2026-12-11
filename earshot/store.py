#!/usr/bin/env python3
# =============================================================================
# Location: earshot/store.py
#
# Author: Keith Pachulski
# Company: Red Cell Security, LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License: This software is licensed under the MIT License.
#          You are free to use, modify, and distribute this software
#          in accordance with the terms of the license.
#
# Purpose: Local SQLite store. Holds the event history, the outbound spool and
#          a small key value table for sensor state.
#
#          Every event is written here before anything else happens to it. A
#          sequence number is allocated and the row inserted under one lock, so
#          sequence numbers reach the spool in order. That ordering is what
#          makes the console's ack_seq safe, since deleting everything at or
#          below the acknowledged number can never remove an event that has
#          not yet been sent.
#
#          The spool has a size ceiling. When it fills, emission updates are
#          dropped first, then the oldest emission and anomaly events. Sensor
#          events are never dropped. One spool overflow event records how many
#          were lost and which sequence range they covered.
#
# =============================================================================

"""SQLite event history, outbound spool and sensor state."""

import json
import logging
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

LOG = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    seq         INTEGER NOT NULL,
    type        TEXT NOT NULL,
    observed_at REAL NOT NULL,
    body        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_time ON history(observed_at);

CREATE TABLE IF NOT EXISTS spool (
    seq      INTEGER PRIMARY KEY,
    priority INTEGER NOT NULL,
    created  REAL NOT NULL,
    body     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dead_letter (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    created REAL NOT NULL,
    reason  TEXT NOT NULL,
    body    TEXT NOT NULL
);
"""

# Drop order under spool pressure, lowest first.
PRIORITY_UPDATE = 0
PRIORITY_EVENT = 1
PRIORITY_SENSOR = 2

DEFAULT_SPOOL_MAX_BYTES = 512 * 1024 * 1024


def _priority(event) -> int:
    kind = getattr(event, "type", "")
    if kind == "sensor":
        return PRIORITY_SENSOR
    phase = getattr(event, "phase", None)
    if phase is not None and getattr(phase, "value", phase) == "update":
        return PRIORITY_UPDATE
    return PRIORITY_EVENT


class Store:
    """Thread safe store behind a single connection and lock."""

    def __init__(self, path: str):
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()
        self.spool_max_bytes = DEFAULT_SPOOL_MAX_BYTES
        self.upstream_enabled = False
        self._spool_bytes = self._measure_spool()

    def close(self) -> None:
        with self._lock:
            self._conn.commit()
            self._conn.close()

    # -- key value -------------------------------------------------------------

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return default if row is None else json.loads(row[0])

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)))
            self._conn.commit()

    def delete(self, key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM kv WHERE key = ?", (key,))
            self._conn.commit()

    # -- events ----------------------------------------------------------------

    def last_seq(self) -> int:
        return int(self.get("last_seq", 0))

    def emit(self, build: Callable[[int], Any], upstream: bool = True):
        """Allocate the next sequence number, build the event with it, store it.

        build receives the sequence number and returns a protocol event model.
        Allocation and insertion happen under one lock, which is what keeps the
        spool in sequence order.
        """
        with self._lock:
            # Only events bound for the console consume a sequence number, since
            # the console reads a gap in the sequence as lost events. An event
            # kept for local history only carries the current number unchanged.
            spooled = upstream and self.upstream_enabled
            seq = self.last_seq() + 1 if spooled else max(1, self.last_seq())
            event = build(seq)
            body = event.model_dump_json()
            observed = event.observed_at.timestamp()
            if spooled:
                self._conn.execute(
                    "INSERT INTO kv (key, value) VALUES ('last_seq', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (json.dumps(seq),))
            self._conn.execute(
                "INSERT INTO history (seq, type, observed_at, body) VALUES (?, ?, ?, ?)",
                (seq, event.type, observed, body))
            if spooled:
                self._conn.execute(
                    "INSERT INTO spool (seq, priority, created, body) VALUES (?, ?, ?, ?)",
                    (seq, _priority(event), time.time(), body))
                self._spool_bytes += len(body)
            self._conn.commit()
            if self._spool_bytes > self.spool_max_bytes:
                self._shed()
        return event

    def _measure_spool(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(SUM(LENGTH(body)), 0) FROM spool").fetchone()
        return int(row[0])

    def _shed(self) -> None:
        """Drop lowest priority, oldest events until the spool is under 90 percent."""
        target = int(self.spool_max_bytes * 0.9)
        dropped = 0
        first = None
        last = None
        for priority in (PRIORITY_UPDATE, PRIORITY_EVENT):
            while self._spool_bytes > target:
                rows = self._conn.execute(
                    "SELECT seq, LENGTH(body) FROM spool WHERE priority = ? "
                    "ORDER BY seq LIMIT 500", (priority,)).fetchall()
                if not rows:
                    break
                for seq, size in rows:
                    self._conn.execute("DELETE FROM spool WHERE seq = ?", (seq,))
                    self._spool_bytes -= int(size)
                    dropped += 1
                    first = seq if first is None else min(first, seq)
                    last = seq if last is None else max(last, seq)
                    if self._spool_bytes <= target:
                        break
            if self._spool_bytes <= target:
                break
        self._conn.commit()
        if dropped:
            total = int(self.get("spool_dropped_total", 0)) + dropped
            self.set("spool_dropped_total", total)
            self.set("spool_overflow_pending",
                     {"dropped": dropped, "first_seq": first, "last_seq": last})
            LOG.warning("outbound spool full, dropped %d events (seq %s to %s)",
                        dropped, first, last)

    def take_overflow_notice(self) -> Optional[Dict]:
        """The pending overflow record, cleared once read, for the sensor event."""
        with self._lock:
            notice = self.get("spool_overflow_pending")
            if notice is not None:
                self.delete("spool_overflow_pending")
        return notice

    def spool_batch(self, limit: int) -> List[Tuple[int, str]]:
        with self._lock:
            return self._conn.execute(
                "SELECT seq, body FROM spool ORDER BY seq LIMIT ?", (int(limit),)).fetchall()

    def spool_ack(self, ack_seq: int) -> int:
        with self._lock:
            sizes = self._conn.execute(
                "SELECT COALESCE(SUM(LENGTH(body)), 0), COUNT(*) FROM spool WHERE seq <= ?",
                (int(ack_seq),)).fetchone()
            self._conn.execute("DELETE FROM spool WHERE seq <= ?", (int(ack_seq),))
            self._conn.commit()
            self._spool_bytes -= int(sizes[0])
            return int(sizes[1])

    def spool_dead_letter(self, seqs: List[int], reason: str) -> None:
        """Move events the console refused as a whole batch out of the spool."""
        with self._lock:
            for seq in seqs:
                row = self._conn.execute("SELECT body FROM spool WHERE seq = ?", (seq,)).fetchone()
                if row is None:
                    continue
                self._conn.execute(
                    "INSERT INTO dead_letter (created, reason, body) VALUES (?, ?, ?)",
                    (time.time(), reason[:500], row[0]))
                self._conn.execute("DELETE FROM spool WHERE seq = ?", (seq,))
                self._spool_bytes -= len(row[0])
            self._conn.commit()

    def spool_clear(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM spool")
            self._conn.commit()
            self._spool_bytes = 0

    def spool_stats(self) -> Dict:
        with self._lock:
            depth, oldest = self._conn.execute(
                "SELECT COUNT(*), MIN(created) FROM spool").fetchone()
        return {"depth": int(depth), "oldest": oldest,
                "dropped_total": int(self.get("spool_dropped_total", 0)),
                "last_seq": self.last_seq(), "bytes": self._spool_bytes}

    def recent(self, since: float, kinds: Optional[List[str]] = None) -> List[Dict]:
        query = "SELECT body FROM history WHERE observed_at >= ?"
        values: List[Any] = [float(since)]
        if kinds:
            query += " AND type IN ({0})".format(",".join("?" * len(kinds)))
            values += list(kinds)
        with self._lock:
            rows = self._conn.execute(query + " ORDER BY id", values).fetchall()
        return [json.loads(r[0]) for r in rows]

    def purge_history(self, retention_days: int) -> int:
        cutoff = time.time() - retention_days * 86400.0
        with self._lock:
            cursor = self._conn.execute("DELETE FROM history WHERE observed_at < ?", (cutoff,))
            self._conn.commit()
            return int(cursor.rowcount)

    def reset_sequence(self) -> None:
        """Start numbering again from one. Only on unenroll."""
        with self._lock:
            self._conn.execute("DELETE FROM kv WHERE key IN ('last_seq', 'spool_dropped_total')")
            self._conn.execute("DELETE FROM spool")
            self._conn.commit()
            self._spool_bytes = 0
