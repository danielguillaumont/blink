"""``blink intel update``: fill the cache from jsDelivr, OSV.dev and RDAP."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..capture.models import Snapshot
from ..config import IntelConfig
from ..project import Project
from ..store import Store
from . import intel_domain
from .db import IntelDB
from .fetch import Fetcher
from .libraries import update_libraries
from .osv import update_vulns
from .rdap import update_domains

SOURCES = ("libraries", "osv", "rdap")
SNAPSHOTS_PER_PROFILE = 3
"""How many of the latest snapshots per target and profile supply domains to look up."""


@dataclass
class UpdateSummary:
    offline: bool = False
    versions_added: int = 0
    files_added: int = 0
    vuln_versions_checked: int = 0
    vulns_fetched: int = 0
    domains_checked: int = 0
    domains_changed: list[str] = field(default_factory=list)
    requests: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def snapshot_domains(snapshot: Snapshot, aliases: dict[str, str]) -> dict[str, set[str]]:
    """Third-party registrable domain -> roles (script, destination, form, iframe)."""
    page = intel_domain(snapshot.final_url or snapshot.url, aliases)
    found: dict[str, set[str]] = {}

    def add(url: str | None, role: str) -> None:
        if not url:
            return
        domain = intel_domain(url, aliases)
        if domain and domain != page:
            found.setdefault(domain, set()).add(role)

    for script in snapshot.scripts:
        if not script.inline:
            add(script.url, "script")
    for request in snapshot.requests:
        add(request.url, "destination")
    for form in snapshot.forms:
        add(form.action, "form")
    for iframe in snapshot.iframes:
        add(iframe.src, "iframe")
    return found


def observed_domains(project: Project, store: Store) -> set[str]:
    """Domains from every baseline and the latest snapshots of every target."""
    aliases = project.config.intel.host_aliases
    ids: set[str] = set()
    for target in project.config.targets:
        for profile in target.profiles:
            baseline = store.baseline_id(target.name, profile)
            if baseline:
                ids.add(baseline)
            ids.update(store.snapshot_ids(target.name, profile)[-SNAPSHOTS_PER_PROFILE:])
    domains: set[str] = set()
    for snapshot_id in sorted(ids):
        domains.update(snapshot_domains(store.load_snapshot(snapshot_id), aliases))
    return domains


def update_intel(
    project: Project,
    store: Store,
    intel: IntelDB,
    fetcher: Fetcher,
    *,
    sources: tuple[str, ...] = SOURCES,
    offline: bool = False,
    force: bool = False,
    now: datetime | None = None,
) -> UpdateSummary:
    config: IntelConfig = project.config.intel
    summary = UpdateSummary(offline=offline)
    if offline:
        return summary
    now = now or datetime.now(UTC)
    refresh = 0 if force else config.refresh_days
    if "libraries" in sources:
        summary.versions_added, summary.files_added = update_libraries(
            intel,
            fetcher,
            config.jsdelivr_url,
            [(lib.name, lib.versions) for lib in config.libraries],
            summary.errors,
        )
    if "osv" in sources:
        summary.vuln_versions_checked, summary.vulns_fetched = update_vulns(
            intel, fetcher, config.osv_url, refresh, summary.errors, now=now
        )
    if "rdap" in sources:
        summary.domains_checked, summary.domains_changed = update_domains(
            intel,
            fetcher,
            observed_domains(project, store),
            bootstrap_url=config.rdap_bootstrap_url,
            rdap_url=config.rdap_url,
            refresh_days=refresh,
            errors=summary.errors,
            now=now,
        )
    summary.requests = int(getattr(fetcher, "requests", 0))
    intel.set_meta("updated_at", now.isoformat(timespec="seconds"))
    return summary
