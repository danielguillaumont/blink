"""Roll-up storage for real-user reports: one row per unique tuple, with a count.

Storage is bounded three ways:

- **Retention:** rows not seen for ``window_days`` (``collect.window_days``) are pruned, in
  batches of :data:`PRUNE_BATCH` on every write, so the window that scans read is also the
  window that's kept.
- **Quota:** at most ``max_unique`` tuples per target in the window. Beyond it, a tuple is
  still stored if its novelty (kind, directive, and the origin of the blocked URL or script)
  wasn't seen in the window, up to a reserve of :func:`reserve_for` more rows. That's the hard
  cap. Everything else is dropped and counted as ``quota``.
- **Drop counters:** one row per (target, reason, day); rows older than the window are pruned.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from ..store import Store
from . import KEYWORD_BLOCKED, RumReport, origin

PRUNE_BATCH = 500
DEFAULT_WINDOW_DAYS = 7


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _since(days: int) -> str:
    since = (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")
    return since.replace("+00:00", "Z")


def reserve_for(max_unique: int) -> int:
    """Extra rows a target may use, past its quota, for reports of a never-seen origin."""
    return max(10, max_unique // 10)


def prune(store: Store, target: str, *, days: int) -> int:
    """Delete up to :data:`PRUNE_BATCH` stale rows of ``target``; returns how many."""
    with store.db.transaction() as conn:
        return _prune(conn, target, _since(days))


def _prune(conn: sqlite3.Connection, target: str, since: str) -> int:
    cursor = conn.execute(
        "DELETE FROM rum_reports WHERE rowid IN (SELECT rowid FROM rum_reports "
        "WHERE target = ? AND last_seen < ? LIMIT ?)",
        (target, since, PRUNE_BATCH),
    )
    return int(cursor.rowcount)


def _novelty(kind: str, directive: str, blocked: str, source: str) -> tuple[str, str, str]:
    url = source if kind == "csp-hash" else blocked
    return (kind, directive, url if url in KEYWORD_BLOCKED else origin(url))


def _novelties(conn: sqlite3.Connection, target: str, since: str) -> set[tuple[str, str, str]]:
    rows = conn.execute(
        "SELECT kind, directive, blocked, source FROM rum_reports "
        "WHERE target = ? AND last_seen >= ?",
        (target, since),
    )
    return {_novelty(*row) for row in rows}


def record_reports(
    store: Store,
    target: str,
    reports: Iterable[RumReport],
    *,
    max_unique: int,
    window_days: int = DEFAULT_WINDOW_DAYS,
) -> tuple[int, int]:
    """Add reports to the roll-up. Returns ``(stored, dropped_for_quota)``.

    Quota drops are counted in ``rum_dropped`` in the same transaction.
    """
    now = _now()
    since = _since(window_days)
    hard_cap = max_unique + reserve_for(max_unique)
    stored = dropped = 0
    with store.db.transaction() as conn:
        _prune(conn, target, since)
        unique = int(
            conn.execute(
                "SELECT COUNT(*) FROM rum_reports WHERE target = ? AND last_seen >= ?",
                (target, since),
            ).fetchone()[0]
        )
        seen: set[tuple[str, str, str]] | None = None
        for report in reports:
            key = (target, *report.key)
            updated = conn.execute(
                "UPDATE rum_reports SET count = count + 1, last_seen = ? WHERE target = ? AND "
                "kind = ? AND directive = ? AND document = ? AND blocked = ? AND source = ? AND "
                "hash = ? AND disposition = ? AND last_seen >= ?",
                (now, *key, since),
            ).rowcount
            if updated:
                stored += 1
                continue
            novelty = _novelty(report.kind, report.directive, report.blocked, report.source)
            if unique >= max_unique:
                if seen is None:
                    seen = _novelties(conn, target, since)
                if unique >= hard_cap or novelty in seen:
                    dropped += 1
                    continue
            # A row older than the window can still hold this key until pruning reaches it:
            # it starts over, as a new tuple.
            conn.execute(
                "INSERT INTO rum_reports (target, kind, directive, document, blocked, source, "
                "hash, disposition, count, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?) "
                "ON CONFLICT(target, kind, directive, document, blocked, source, hash, "
                "disposition) DO UPDATE SET count = 1, first_seen = excluded.first_seen, "
                "last_seen = excluded.last_seen",
                (*key, now, now),
            )
            if seen is not None:
                seen.add(novelty)
            unique += 1
            stored += 1
        if dropped:
            _add_dropped(conn, [(target, "quota", now[:10], dropped)])
    return stored, dropped


def _add_dropped(conn: sqlite3.Connection, rows: list[tuple[str, str, str, int]]) -> None:
    conn.executemany(
        "INSERT INTO rum_dropped (target, reason, day, count) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(target, reason, day) DO UPDATE SET count = count + excluded.count",
        [(target, reason[:40], day, count) for target, reason, day, count in rows],
    )


def count_dropped(store: Store, target: str, reason: str, count: int = 1) -> None:
    """Count dropped reports straight into the store (one transaction)."""
    with store.db.transaction() as conn:
        _add_dropped(conn, [(target, reason, _now()[:10], count)])


class DropCounter:
    """Drop counters kept in memory and written in one transaction, at most every ``interval``.

    The collector counts rejected requests here, so a flood of them costs no disk writes. The
    store lags by up to ``interval`` seconds; :meth:`flush` writes what's pending (the collector
    flushes on shutdown).
    """

    def __init__(
        self,
        store: Store,
        *,
        clock: Callable[[], float],
        interval: float = 5.0,
        retention_days: int = DEFAULT_WINDOW_DAYS,
    ) -> None:
        self.store = store
        self.clock = clock
        self.interval = interval
        self.retention_days = retention_days
        self._pending: dict[tuple[str, str, str], int] = {}
        self._lock = threading.Lock()
        self._last_flush = float(clock())

    def add(self, target: str, reason: str, count: int = 1) -> None:
        key = (target, reason[:40], _now()[:10])
        with self._lock:
            self._pending[key] = self._pending.get(key, 0) + count

    @property
    def pending(self) -> dict[tuple[str, str, str], int]:
        with self._lock:
            return dict(self._pending)

    def due(self) -> bool:
        with self._lock:
            return bool(self._pending) and self.clock() - self._last_flush >= self.interval

    def flush(self) -> int:
        """Write pending counters; returns how many (target, reason, day) rows were written."""
        with self._lock:
            pending, self._pending = self._pending, {}
            self._last_flush = float(self.clock())
        if not pending:
            return 0
        cutoff = (datetime.now(UTC) - timedelta(days=self.retention_days + 1)).date().isoformat()
        try:
            with self.store.db.transaction() as conn:
                _add_dropped(conn, [(t, r, d, n) for (t, r, d), n in pending.items()])
                conn.execute("DELETE FROM rum_dropped WHERE day < ?", (cutoff,))
        except sqlite3.Error:
            with self._lock:  # keep the counts for the next flush
                for key, n in pending.items():
                    self._pending[key] = self._pending.get(key, 0) + n
            raise
        return len(pending)


def recent(store: Store, target: str, *, days: int) -> list[dict[str, Any]]:
    rows = store.db.query(
        "SELECT kind, directive, document, blocked, source, hash, disposition, count, "
        "first_seen, last_seen FROM rum_reports WHERE target = ? AND last_seen >= ? "
        "ORDER BY kind, directive, blocked, source",
        (target, _since(days)),
    )
    return [dict(row) for row in rows]


def dropped(store: Store, target: str, *, days: int) -> dict[str, int]:
    since = (datetime.now(UTC) - timedelta(days=days)).date().isoformat()
    rows = store.db.query(
        "SELECT reason, SUM(count) AS n FROM rum_dropped WHERE target = ? AND day >= ? "
        "GROUP BY reason",
        (target, since),
    )
    return {row["reason"]: int(row["n"]) for row in rows}
