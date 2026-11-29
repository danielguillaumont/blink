"""Known vulnerabilities from OSV.dev for fingerprinted ``library@version`` pairs."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from .db import IntelDB, Vuln
from .fetch import Fetcher, IntelFetchError

BATCH = 500
SEVERITY = {
    "LOW": "low",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}


def parse_vuln(data: Any) -> tuple[Vuln, dict[str, list[str]]] | None:
    """An OSV record -> (vuln, fixed versions per npm package)."""
    if not isinstance(data, dict) or not isinstance(data.get("id"), str):
        return None
    specific = data.get("database_specific")
    raw_severity = specific.get("severity") if isinstance(specific, dict) else None
    severity = SEVERITY.get(str(raw_severity).upper(), "unknown")
    fixed: dict[str, list[str]] = {}
    for affected in data.get("affected", []) or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        if package.get("ecosystem") != "npm" or not isinstance(package.get("name"), str):
            continue
        versions = fixed.setdefault(package["name"], [])
        for rng in affected.get("ranges", []) or []:
            for event in (rng or {}).get("events", []) or []:
                value = (event or {}).get("fixed")
                if isinstance(value, str) and value not in versions:
                    versions.append(value)
    aliases = tuple(a for a in data.get("aliases", []) or [] if isinstance(a, str))
    vuln = Vuln(
        osv_id=data["id"],
        summary=str(data.get("summary") or data["id"])[:300],
        severity=severity,
        aliases=aliases,
        fixed=(),
        published=str(data.get("published") or ""),
    )
    return vuln, fixed


def update_vulns(
    intel: IntelDB,
    fetcher: Fetcher,
    base: str,
    refresh_days: int,
    errors: list[str],
    *,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Query OSV for every fingerprinted version not checked in ``refresh_days``.

    Returns ``(versions checked, vulnerabilities fetched)``.
    """
    now = now or datetime.now(UTC)
    cutoff = (now - timedelta(days=refresh_days)).isoformat(timespec="seconds")
    due = []
    for library, version in intel.versions():
        checked = intel.vuln_checked_at(library, version)
        if checked is None or checked < cutoff or refresh_days == 0:
            due.append((library, version))
    checked_count = fetched = 0
    for start in range(0, len(due), BATCH):
        chunk = due[start : start + BATCH]
        queries = [
            {"package": {"name": lib, "ecosystem": "npm"}, "version": ver} for lib, ver in chunk
        ]
        try:
            data = fetcher.post_json(f"{base}/querybatch", {"queries": queries})
        except IntelFetchError as exc:
            errors.append(f"osv: {exc}")
            return checked_count, fetched
        results = data.get("results", []) if isinstance(data, dict) else []
        if len(results) != len(chunk):
            errors.append("osv: querybatch returned an unexpected number of results")
            return checked_count, fetched
        for (library, version), result in zip(chunk, results, strict=True):
            ids = [
                v["id"]
                for v in (result or {}).get("vulns", []) or []
                if isinstance(v, dict) and isinstance(v.get("id"), str)
            ]
            for osv_id in ids:
                if intel.has_vuln_detail(osv_id):
                    continue
                try:
                    parsed = parse_vuln(fetcher.get_json(f"{base}/vulns/{osv_id}"))
                except IntelFetchError as exc:
                    errors.append(f"osv: {osv_id}: {exc}")
                    continue
                if parsed is not None:
                    intel.add_vuln_detail(*parsed)
                    fetched += 1
            intel.set_vulns(library, version, [i for i in ids if intel.has_vuln_detail(i)])
            checked_count += 1
    return checked_count, fetched
