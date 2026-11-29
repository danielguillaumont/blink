"""Domain registration (RDAP): age, registrar and nameservers, with change history."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .db import IntelDB
from .fetch import Fetcher, IntelFetchError


@dataclass(frozen=True)
class Registration:
    registered: str | None
    registrar: str | None
    nameservers: tuple[str, ...]


def parse_rdap(data: Any) -> Registration:
    if not isinstance(data, dict):
        raise ValueError("RDAP response is not an object")
    registered = None
    for event in data.get("events", []) or []:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            date = event.get("eventDate")
            registered = date if isinstance(date, str) else None
    registrar = None
    for entity in data.get("entities", []) or []:
        if not isinstance(entity, dict) or "registrar" not in (entity.get("roles") or []):
            continue
        registrar = _vcard_name(entity.get("vcardArray")) or entity.get("handle")
        break
    nameservers = tuple(
        sorted(
            {
                str(ns["ldhName"]).lower().rstrip(".")
                for ns in data.get("nameservers", []) or []
                if isinstance(ns, dict) and isinstance(ns.get("ldhName"), str)
            }
        )
    )
    return Registration(registered, registrar if isinstance(registrar, str) else None, nameservers)


def _vcard_name(vcard: Any) -> str | None:
    if not (isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list)):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
            return str(item[3])[:200]
    return None


def bootstrap(fetcher: Fetcher, url: str) -> dict[str, str]:
    """TLD -> RDAP base URL, from the IANA bootstrap file (HTTPS servers preferred)."""
    data = fetcher.get_json(url)
    out: dict[str, str] = {}
    for service in data.get("services", []) if isinstance(data, dict) else []:
        if not (isinstance(service, list) and len(service) == 2):
            continue
        tlds, urls = service
        urls = [u for u in urls if isinstance(u, str)]
        chosen = next((u for u in urls if u.startswith("https://")), urls[0] if urls else None)
        if chosen:
            for tld in tlds:
                out[str(tld).lower()] = chosen.rstrip("/")
    return out


def update_domains(
    intel: IntelDB,
    fetcher: Fetcher,
    domains: Iterable[str],
    *,
    bootstrap_url: str,
    rdap_url: str | None,
    refresh_days: int,
    errors: list[str],
    now: datetime | None = None,
) -> tuple[int, list[str]]:
    """Look up each domain not checked in ``refresh_days``. Returns (checked, changed domains)."""
    now = now or datetime.now(UTC)
    cutoff = (now - timedelta(days=refresh_days)).isoformat(timespec="seconds")
    due = []
    for domain in sorted(set(domains)):
        latest = intel.latest_domain(domain)
        if latest is None or refresh_days == 0 or latest.last_seen < cutoff:
            due.append(domain)
    if not due:
        return 0, []
    servers: dict[str, str] = {}
    if rdap_url is None:
        try:
            servers = bootstrap(fetcher, bootstrap_url)
        except IntelFetchError as exc:
            errors.append(f"rdap: bootstrap: {exc}")
            return 0, []
    checked, changed = 0, []
    at = now.isoformat(timespec="seconds")
    for domain in due:
        base = rdap_url or servers.get(domain.rsplit(".", 1)[-1])
        if base is None:
            errors.append(f"rdap: {domain}: no RDAP server for .{domain.rsplit('.', 1)[-1]}")
            continue
        try:
            registration = parse_rdap(fetcher.get_json(f"{base.rstrip('/')}/domain/{domain}"))
        except IntelFetchError as exc:
            if exc.status == 404:
                intel.record_domain(domain, status="not_found", at=at)
                checked += 1
            else:
                errors.append(f"rdap: {domain}: {exc}")
            continue
        except ValueError as exc:
            errors.append(f"rdap: {domain}: {exc}")
            continue
        if intel.record_domain(
            domain,
            status="ok",
            registered=registration.registered,
            registrar=registration.registrar,
            nameservers=registration.nameservers,
            at=at,
        ):
            changed.append(domain)
        checked += 1
    return checked, changed
