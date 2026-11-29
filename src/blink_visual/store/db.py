"""SQLite index (stdlib ``sqlite3``) with forward-only, numbered migrations."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ..errors import StoreError

MIGRATIONS: list[str] = [
    # 1: targets, blobs and snapshots
    """
    CREATE TABLE targets (
        name TEXT PRIMARY KEY,
        url TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE blobs (
        sha256 TEXT PRIMARY KEY,
        size INTEGER NOT NULL,
        media_type TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE snapshots (
        id TEXT PRIMARY KEY,
        target TEXT NOT NULL REFERENCES targets(name),
        profile TEXT NOT NULL,
        captured_at TEXT NOT NULL,
        manifest_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
        dom_hash TEXT NOT NULL,
        status INTEGER
    );
    CREATE INDEX snapshots_by_target ON snapshots(target, profile, captured_at);
    CREATE TABLE snapshot_blobs (
        snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
        role TEXT NOT NULL,
        sha256 TEXT NOT NULL REFERENCES blobs(sha256),
        PRIMARY KEY (snapshot_id, role)
    );
    """,
    # 2: baselines, runs and findings
    """
    CREATE TABLE baselines (
        target TEXT NOT NULL,
        profile TEXT NOT NULL,
        snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
        set_at TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (target, profile)
    );
    CREATE TABLE runs (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL,
        status TEXT NOT NULL,
        max_severity INTEGER,
        report_sha256 TEXT REFERENCES blobs(sha256)
    );
    CREATE INDEX runs_by_time ON runs(started_at);
    CREATE TABLE run_results (
        run_id TEXT NOT NULL REFERENCES runs(id),
        target TEXT NOT NULL,
        profile TEXT NOT NULL,
        status TEXT NOT NULL,
        baseline_snapshot TEXT,
        current_snapshot TEXT,
        error TEXT,
        PRIMARY KEY (run_id, target, profile)
    );
    CREATE TABLE findings (
        run_id TEXT NOT NULL REFERENCES runs(id),
        fingerprint TEXT NOT NULL,
        target TEXT NOT NULL,
        profile TEXT NOT NULL,
        detector TEXT NOT NULL,
        change_type TEXT NOT NULL,
        severity INTEGER NOT NULL,
        title TEXT NOT NULL,
        payload TEXT NOT NULL,
        PRIMARY KEY (run_id, fingerprint)
    );
    CREATE INDEX findings_by_fingerprint ON findings(fingerprint);
    """,
    # 3: tamper-evident ledger and alert state
    """
    CREATE TABLE ledger (
        seq INTEGER PRIMARY KEY,
        at TEXT NOT NULL,
        kind TEXT NOT NULL,
        payload TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        hash TEXT NOT NULL
    );
    CREATE TABLE ledger_head (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        seq INTEGER NOT NULL,
        hash TEXT NOT NULL,
        signature TEXT NOT NULL,
        public_key TEXT NOT NULL,
        signed_at TEXT NOT NULL
    );
    CREATE TABLE alerts (
        fingerprint TEXT PRIMARY KEY,
        id TEXT NOT NULL UNIQUE,
        target TEXT NOT NULL,
        profile TEXT NOT NULL,
        detector TEXT NOT NULL,
        change_type TEXT NOT NULL,
        subject TEXT NOT NULL,
        title TEXT NOT NULL,
        why TEXT NOT NULL,
        severity INTEGER NOT NULL,
        state TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        first_run_id TEXT NOT NULL,
        last_run_id TEXT NOT NULL,
        occurrences INTEGER NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX alerts_by_state ON alerts(state, severity);
    CREATE TABLE alert_events (
        id INTEGER PRIMARY KEY,
        fingerprint TEXT NOT NULL REFERENCES alerts(fingerprint),
        at TEXT NOT NULL,
        from_state TEXT,
        to_state TEXT NOT NULL,
        actor TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        run_id TEXT
    );
    CREATE INDEX alert_events_by_alert ON alert_events(fingerprint, id);
    """,
    # 3: real-user CSP reports (blink collect), rolled up per unique tuple, never raw.
    """
    CREATE TABLE rum_reports (
        target TEXT NOT NULL,
        kind TEXT NOT NULL,
        directive TEXT NOT NULL,
        document TEXT NOT NULL,
        blocked TEXT NOT NULL,
        source TEXT NOT NULL,
        hash TEXT NOT NULL,
        disposition TEXT NOT NULL,
        count INTEGER NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        PRIMARY KEY (target, kind, directive, document, blocked, source, hash, disposition)
    );
    CREATE INDEX rum_reports_by_seen ON rum_reports(target, last_seen);
    CREATE TABLE rum_dropped (
        target TEXT NOT NULL,
        reason TEXT NOT NULL,
        day TEXT NOT NULL,
        count INTEGER NOT NULL,
        PRIMARY KEY (target, reason, day)
    );
    """,
]


class Database:
    def __init__(
        self, path: Path, migrations: Sequence[str] = MIGRATIONS, *, read_only: bool = False
    ) -> None:
        """Open (and migrate) the database. ``read_only`` opens an existing file with SQLite's
        ``mode=ro`` and ``query_only``: no migration, no journal-mode change, no writes."""
        self.path = path
        self.read_only = read_only
        self._lock = threading.RLock()
        try:
            if read_only:
                if not path.is_file():
                    raise StoreError(f"database {path} does not exist")
                uri = path.resolve().as_uri() + "?mode=ro"
                self._conn = sqlite3.connect(
                    uri, uri=True, timeout=30, check_same_thread=False, isolation_level=None
                )
            else:
                self._conn = sqlite3.connect(
                    path, timeout=30, check_same_thread=False, isolation_level=None
                )
        except sqlite3.Error as exc:
            raise StoreError(f"cannot open database {path}: {exc}") from None
        self._conn.row_factory = sqlite3.Row
        if read_only:
            self._conn.execute("PRAGMA query_only = ON")
            self._check_version(migrations)
            return
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._migrate(migrations)

    def _check_version(self, migrations: Sequence[str]) -> None:
        current = self.schema_version
        if current != len(migrations):
            newer = current > len(migrations)
            raise StoreError(
                f"database {self.path} has schema {current}; this Blink expects "
                f"{len(migrations)} and opens it read-only, so it won't migrate it",
                hint="upgrade Blink to read this store"
                if newer
                else "run any other blink command (for example `blink doctor`) to upgrade it",
            )

    def _migrate(self, migrations: Sequence[str]) -> None:
        with self._lock:
            current = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            if current > len(migrations):
                raise StoreError(
                    f"database {self.path} was created by a newer Blink (schema {current})",
                    hint="upgrade Blink to read this store",
                )
            for number, script in enumerate(migrations[current:], start=current + 1):
                # executescript issues its own COMMIT; run the version bump inside the script.
                self._conn.executescript(
                    f"BEGIN;\n{script}\nPRAGMA user_version = {number};\nCOMMIT;"
                )

    @property
    def schema_version(self) -> int:
        return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params).fetchall())

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()
