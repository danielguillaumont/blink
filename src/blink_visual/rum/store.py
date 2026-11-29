"""Roll-up storage for real-user reports: one row per unique tuple, with a count."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from ..store import Store
from . import RumReport


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def record_reports(
    store: Store, target: str, reports: Iterable[RumReport], *, max_unique: int
) -> tuple[int, int]:
    """Add reports to the roll-up. Returns ``(stored, dropped_for_quota)``."""
    now = _now()
    stored = dropped = 0
    with store.db.transaction() as conn:
        unique = int(
            conn.execute("SELECT COUNT(*) FROM rum_reports WHERE target = ?", (target,)).fetchone()[
                0
            ]
        )
        for report in reports:
            key = (target, *report.key)
            updated = conn.execute(
                "UPDATE rum_reports SET count = count + 1, last_seen = ? WHERE target = ? AND "
                "kind = ? AND directive = ? AND document = ? AND blocked = ? AND source = ? AND "
                "hash = ? AND disposition = ?",
                (now, *key),
            ).rowcount
            if updated:
                stored += 1
                continue
            if unique >= max_unique:
                dropped += 1
                continue
            conn.execute(
                "INSERT INTO rum_reports (target, kind, directive, document, blocked, source, "
                "hash, disposition, count, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (*key, now, now),
            )
            unique += 1
            stored += 1
    if dropped:
        count_dropped(store, target, "quota", dropped)
    return stored, dropped


def count_dropped(store: Store, target: str, reason: str, count: int = 1) -> None:
    day = _now()[:10]
    with store.db.transaction() as conn:
        conn.execute(
            "INSERT INTO rum_dropped (target, reason, day, count) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(target, reason, day) DO UPDATE SET count = count + excluded.count",
            (target, reason[:40], day, count),
        )


def recent(store: Store, target: str, *, days: int) -> list[dict[str, Any]]:
    since = (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")
    since = since.replace("+00:00", "Z")
    rows = store.db.query(
        "SELECT kind, directive, document, blocked, source, hash, disposition, count, "
        "first_seen, last_seen FROM rum_reports WHERE target = ? AND last_seen >= ? "
        "ORDER BY kind, directive, blocked, source",
        (target, since),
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
