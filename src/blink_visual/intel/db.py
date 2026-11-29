"""The intel cache (``.blink/intel.db``). It's a rebuildable cache, not evidence."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..store.db import Database

INTEL_MIGRATIONS: list[str] = [
    """
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE library_versions (
        library TEXT NOT NULL,
        version TEXT NOT NULL,
        files INTEGER NOT NULL,
        fetched_at TEXT NOT NULL,
        PRIMARY KEY (library, version)
    );
    CREATE TABLE library_files (
        sha256 TEXT NOT NULL,          -- base64, as in SRI and the jsDelivr API
        library TEXT NOT NULL,
        version TEXT NOT NULL,
        file TEXT NOT NULL,
        PRIMARY KEY (sha256, library, version, file)
    );
    CREATE INDEX library_files_by_library ON library_files (library, version);
    CREATE TABLE vuln_checks (
        library TEXT NOT NULL,
        version TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        PRIMARY KEY (library, version)
    );
    CREATE TABLE vulns (
        library TEXT NOT NULL,
        version TEXT NOT NULL,
        osv_id TEXT NOT NULL,
        PRIMARY KEY (library, version, osv_id)
    );
    CREATE TABLE vuln_details (
        osv_id TEXT PRIMARY KEY,
        summary TEXT NOT NULL,
        severity TEXT NOT NULL,
        aliases TEXT NOT NULL,         -- JSON list
        fixed TEXT NOT NULL,           -- JSON {library: [versions]}
        published TEXT NOT NULL
    );
    CREATE TABLE domain_records (
        domain TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        status TEXT NOT NULL,          -- ok | not_found | error
        registered TEXT,
        registrar TEXT,
        nameservers TEXT NOT NULL,     -- JSON sorted list
        PRIMARY KEY (domain, first_seen)
    );
    CREATE TABLE iocs (
        kind TEXT NOT NULL,            -- domain | ip | url | sha256 | sha384
        value TEXT NOT NULL,
        source TEXT NOT NULL,
        description TEXT NOT NULL,
        imported_at TEXT NOT NULL,
        PRIMARY KEY (kind, value, source)
    );
    """,
]

SEVERITY_ORDER = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def parse_time(value: str) -> datetime:
    """An ISO 8601 timestamp (``Z`` or an offset; naive means UTC) as an aware datetime."""
    try:
        moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


@dataclass(frozen=True)
class DomainRecord:
    domain: str
    first_seen: str
    last_seen: str
    status: str
    registered: str | None
    registrar: str | None
    nameservers: tuple[str, ...]

    def same_owner(self, other: DomainRecord) -> bool:
        return (self.registered, self.registrar, self.nameservers) == (
            other.registered,
            other.registrar,
            other.nameservers,
        )

    def age_days(self, now: datetime) -> int | None:
        if not self.registered:
            return None
        registered = parse_time(self.registered)
        if registered.year == 1:
            return None
        return max(0, (now - registered).days)

    def to_dict(self) -> dict[str, Any]:
        return {
            "registered": self.registered,
            "registrar": self.registrar,
            "nameservers": list(self.nameservers),
            "status": self.status,
            "seen": f"{self.first_seen} .. {self.last_seen}",
        }


@dataclass(frozen=True)
class Vuln:
    osv_id: str
    summary: str
    severity: str
    aliases: tuple[str, ...]
    fixed: tuple[str, ...]
    published: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.osv_id,
            "summary": self.summary,
            "severity": self.severity,
            "aliases": list(self.aliases),
            "fixed_in": list(self.fixed),
            "url": f"https://osv.dev/vulnerability/{self.osv_id}",
        }


@dataclass(frozen=True)
class Ioc:
    kind: str
    value: str
    source: str
    description: str


class IntelDB:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.db = Database(path, INTEL_MIGRATIONS)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> IntelDB:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # -- meta -------------------------------------------------------------------------------

    def set_meta(self, key: str, value: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    def meta(self, key: str) -> str | None:
        row = self.db.query_one("SELECT value FROM meta WHERE key = ?", (key,))
        return None if row is None else str(row["value"])

    # -- library fingerprints ---------------------------------------------------------------

    def has_version(self, library: str, version: str) -> bool:
        sql = "SELECT 1 FROM library_versions WHERE library = ? AND version = ?"
        return self.db.query_one(sql, (library, version)) is not None

    def add_version(self, library: str, version: str, files: Iterable[tuple[str, str]]) -> int:
        """Store ``(file, sha256-base64)`` pairs for one published version; returns the count."""
        rows = [(digest, library, version, name) for name, digest in files]
        with self.db.transaction() as conn:
            conn.executemany("INSERT OR IGNORE INTO library_files VALUES (?, ?, ?, ?)", rows)
            conn.execute(
                "INSERT OR REPLACE INTO library_versions VALUES (?, ?, ?, ?)",
                (library, version, len(rows), _now()),
            )
        return len(rows)

    def libraries(self) -> set[str]:
        return {
            str(r["library"])
            for r in self.db.query("SELECT DISTINCT library FROM library_versions")
        }

    def versions(self) -> list[tuple[str, str]]:
        sql = "SELECT library, version FROM library_versions ORDER BY library, version"
        return [(str(r["library"]), str(r["version"])) for r in self.db.query(sql)]

    def files_for(self, sha256_b64: str) -> list[tuple[str, str, str]]:
        """Published ``(library, version, file)`` whose content has this SHA-256."""
        sql = (
            "SELECT library, version, file FROM library_files WHERE sha256 = ? "
            "ORDER BY library, version, file"
        )
        return [
            (str(r["library"]), str(r["version"]), str(r["file"]))
            for r in self.db.query(sql, (sha256_b64,))
        ]

    def file_names(self, library: str, version: str) -> list[str]:
        """Every published script path of one version (``/dist/jquery.min.js``...)."""
        sql = "SELECT file FROM library_files WHERE library = ? AND version = ? ORDER BY file"
        return [str(r["file"]) for r in self.db.query(sql, (library, version))]

    # -- vulnerabilities --------------------------------------------------------------------

    def vuln_checked_at(self, library: str, version: str) -> str | None:
        sql = "SELECT checked_at FROM vuln_checks WHERE library = ? AND version = ?"
        row = self.db.query_one(sql, (library, version))
        return None if row is None else str(row["checked_at"])

    def set_vulns(self, library: str, version: str, osv_ids: Iterable[str]) -> None:
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM vulns WHERE library = ? AND version = ?", (library, version))
            conn.executemany(
                "INSERT OR IGNORE INTO vulns VALUES (?, ?, ?)",
                [(library, version, i) for i in osv_ids],
            )
            conn.execute(
                "INSERT OR REPLACE INTO vuln_checks VALUES (?, ?, ?)", (library, version, _now())
            )

    def has_vuln_detail(self, osv_id: str) -> bool:
        sql = "SELECT 1 FROM vuln_details WHERE osv_id = ?"
        return self.db.query_one(sql, (osv_id,)) is not None

    def add_vuln_detail(self, vuln: Vuln, fixed: dict[str, list[str]]) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO vuln_details VALUES (?, ?, ?, ?, ?, ?)",
                (
                    vuln.osv_id,
                    vuln.summary,
                    vuln.severity,
                    json.dumps(list(vuln.aliases)),
                    json.dumps(fixed, sort_keys=True),
                    vuln.published,
                ),
            )

    def vulns_for(self, library: str, version: str) -> list[Vuln]:
        sql = (
            "SELECT d.* FROM vulns v JOIN vuln_details d ON d.osv_id = v.osv_id "
            "WHERE v.library = ? AND v.version = ? ORDER BY d.osv_id"
        )
        out = []
        for row in self.db.query(sql, (library, version)):
            fixed = json.loads(row["fixed"]).get(library, [])
            out.append(
                Vuln(
                    osv_id=str(row["osv_id"]),
                    summary=str(row["summary"]),
                    severity=str(row["severity"]),
                    aliases=tuple(json.loads(row["aliases"])),
                    fixed=tuple(fixed),
                    published=str(row["published"]),
                )
            )
        return out

    # -- domains ----------------------------------------------------------------------------

    def domain_history(self, domain: str) -> list[DomainRecord]:
        sql = "SELECT * FROM domain_records WHERE domain = ? ORDER BY first_seen"
        return [
            DomainRecord(
                domain=str(r["domain"]),
                first_seen=str(r["first_seen"]),
                last_seen=str(r["last_seen"]),
                status=str(r["status"]),
                registered=r["registered"],
                registrar=r["registrar"],
                nameservers=tuple(json.loads(r["nameservers"])),
            )
            for r in self.db.query(sql, (domain,))
        ]

    def latest_domain(self, domain: str) -> DomainRecord | None:
        history = self.domain_history(domain)
        return history[-1] if history else None

    def domain_at(self, domain: str, moment: str) -> DomainRecord | None:
        """The record that was current at ``moment``, else the oldest one."""
        history = self.domain_history(domain)
        at = parse_time(moment)
        before = [r for r in history if parse_time(r.first_seen) <= at]
        return before[-1] if before else (history[0] if history else None)

    def record_domain(
        self,
        domain: str,
        *,
        status: str,
        registered: str | None = None,
        registrar: str | None = None,
        nameservers: Iterable[str] = (),
        at: str | None = None,
    ) -> bool:
        """Record a lookup. Returns True when the registration differs from the last one."""
        at = at or _now()
        record = DomainRecord(
            domain, at, at, status, registered, registrar, tuple(sorted(set(nameservers)))
        )
        latest = self.latest_domain(domain)
        with self.db.transaction() as conn:
            if latest is not None and (status == "error" or latest.same_owner(record)):
                conn.execute(
                    "UPDATE domain_records SET last_seen = ? WHERE domain = ? AND first_seen = ?",
                    (at, domain, latest.first_seen),
                )
                return False
            conn.execute(
                "INSERT OR REPLACE INTO domain_records VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    domain,
                    at,
                    at,
                    status,
                    registered,
                    registrar,
                    json.dumps(list(record.nameservers)),
                ),
            )
        return latest is not None

    # -- indicators of compromise -----------------------------------------------------------

    def add_iocs(self, iocs: Iterable[Ioc]) -> int:
        rows = [(i.kind, i.value, i.source, i.description, _now()) for i in iocs]
        with self.db.transaction() as conn:
            before = conn.total_changes
            conn.executemany("INSERT OR REPLACE INTO iocs VALUES (?, ?, ?, ?, ?)", rows)
            return conn.total_changes - before

    def iocs(self, kind: str | None = None) -> list[Ioc]:
        if kind:
            rows = self.db.query("SELECT * FROM iocs WHERE kind = ? ORDER BY value", (kind,))
        else:
            rows = self.db.query("SELECT * FROM iocs ORDER BY kind, value")
        return [
            Ioc(str(r["kind"]), str(r["value"]), str(r["source"]), str(r["description"]))
            for r in rows
        ]

    def ioc_lookup(self, kind: str, values: Iterable[str]) -> list[Ioc]:
        values = list(dict.fromkeys(values))
        if not values:
            return []
        marks = ",".join("?" * len(values))
        # Only "?" placeholders are interpolated; the values are bound parameters.
        sql = f"SELECT * FROM iocs WHERE kind = ? AND value IN ({marks}) ORDER BY value"  # noqa: S608  # nosec B608
        return [
            Ioc(str(r["kind"]), str(r["value"]), str(r["source"]), str(r["description"]))
            for r in self.db.query(sql, (kind, *values))
        ]

    def clear_iocs(self, source: str | None = None) -> int:
        with self.db.transaction() as conn:
            if source is None:
                return conn.execute("DELETE FROM iocs").rowcount
            return conn.execute("DELETE FROM iocs WHERE source = ?", (source,)).rowcount

    # -- summary ----------------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        def count(sql: str) -> int:
            row = self.db.query_one(sql)
            return 0 if row is None else int(row[0])

        return {
            "path": str(self.path),
            "updated_at": self.meta("updated_at"),
            "libraries": count("SELECT COUNT(DISTINCT library) FROM library_versions"),
            "library_versions": count("SELECT COUNT(*) FROM library_versions"),
            "library_files": count("SELECT COUNT(*) FROM library_files"),
            "vulnerable_versions": count(
                "SELECT COUNT(DISTINCT library || '@' || version) FROM vulns"
            ),
            "vulnerabilities": count("SELECT COUNT(*) FROM vuln_details"),
            "domains": count("SELECT COUNT(DISTINCT domain) FROM domain_records"),
            "domain_changes": count("SELECT COUNT(*) - COUNT(DISTINCT domain) FROM domain_records"),
            "iocs": count("SELECT COUNT(*) FROM iocs"),
        }


def intel_path(store_dir: Path, name: str) -> Path:
    return store_dir / name


@contextmanager
def open_intel(path: Path, *, create: bool = False) -> Iterator[IntelDB | None]:
    """Open the cache; yields ``None`` when it doesn't exist and ``create`` is False."""
    if not create and not path.exists():
        yield None
        return
    intel = IntelDB(path)
    try:
        yield intel
    finally:
        intel.close()
