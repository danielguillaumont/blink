"""Threat intel findings and severity enrichment, from the local intel cache only.

- ``provenance_mismatch``: the URL names a fingerprinted ``library@version`` but the content
  matches no file published for it.
- ``vulnerable_library``: the content is a published library version with OSV advisories.
- ``new_domain`` / ``domain_changed``: a third-party script host or data destination was
  registered recently, or its registrar or nameservers changed since the baseline.
- ``ioc_match``: a destination, script URL or script hash is on an imported IoC list.
"""

from __future__ import annotations

import ipaddress
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..capture.models import ScriptRecord, Snapshot
from ..findings import Finding
from ..intel import hex_to_b64, intel_domain
from ..intel.context import IntelContext
from ..intel.db import SEVERITY_ORDER
from ..intel.libraries import Claim, claimed_library
from ..intel.update import snapshot_domains
from .base import DetectionContext

ROLE_ORDER = ("script", "form", "destination", "iframe")


def _role(roles: set[str]) -> str:
    return next(r for r in ROLE_ORDER if r in roles)


def provenance(intel: IntelContext, script: ScriptRecord) -> tuple[str, str, str] | None:
    """``(library, version, file)`` of the published file this script's content is."""
    if script.inline or not script.sha256 or not script.url:
        return None
    files = intel.db.files_for(hex_to_b64(script.sha256))
    if not files:
        return None
    claim = claimed_library(script.url, intel.libraries)
    if claim is not None:
        for item in files:
            if item[0] == claim.library and claim.version in (None, item[1]):
                return item
    return files[0]


class IntelDetector:
    name = "intel"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        intel = ctx.intel
        if intel is None:
            return []
        current = ctx.current
        findings = self._libraries(ctx, intel)
        findings += self._domains(ctx, intel)
        findings += ioc_findings(intel, current)
        return findings

    def _libraries(self, ctx: DetectionContext, intel: IntelContext) -> list[Finding]:
        findings: list[Finding] = []
        for script in ctx.current.scripts:
            if script.inline or not script.url or not script.sha256 or not script.loaded:
                continue
            found = provenance(intel, script)
            if found is not None:
                findings += self._vulnerable(intel, script, found)
                continue
            claim = claimed_library(script.url, intel.libraries)
            if claim is None or claim.version is None:
                continue
            if not intel.db.has_version(claim.library, claim.version):
                continue  # outside the fingerprinted window: no verdict
            if _pinned(ctx, script):
                continue
            findings.append(_mismatch(script, claim))
        return findings

    def _vulnerable(
        self, intel: IntelContext, script: ScriptRecord, found: tuple[str, str, str]
    ) -> list[Finding]:
        library, version, file = found
        vulns = intel.db.vulns_for(library, version)
        if not vulns:
            return []
        worst = max((v.severity for v in vulns), key=lambda s: SEVERITY_ORDER.get(s, 0))
        names = [next((a for a in v.aliases if a.startswith("CVE-")), v.osv_id) for v in vulns]
        fixed = sorted({f for v in vulns for f in v.fixed})
        return [
            Finding(
                detector=self.name,
                change_type="vulnerable_library",
                subject=f"{script.key}#{library}@{version}",
                title=f"{library}@{version} has {len(vulns)} known "
                f"vulnerabilit{'y' if len(vulns) == 1 else 'ies'} ({', '.join(names[:5])})",
                attributes={
                    "library": library,
                    "version": version,
                    "vuln_count": len(vulns),
                    "vuln_severity": worst,
                },
                evidence={
                    "script": script.url,
                    "published_file": f"{library}@{version}{file}",
                    "vulnerabilities": [v.to_dict() for v in vulns],
                    "fixed_in": fixed,
                },
            )
        ]

    def _domains(self, ctx: DetectionContext, intel: IntelContext) -> list[Finding]:
        findings: list[Finding] = []
        domains = snapshot_domains(ctx.current, intel.config.host_aliases)
        for domain, roles in sorted(domains.items()):
            latest = intel.db.latest_domain(domain)
            if latest is None or latest.status != "ok":
                continue
            role = _role(roles)
            age = latest.age_days(ctx.now)
            if age is not None and age < intel.config.new_domain_days:
                findings.append(
                    Finding(
                        detector=self.name,
                        change_type="new_domain",
                        subject=domain,
                        title=f"{domain} was registered {age} day{'s' * (age != 1)} ago "
                        f"(used as a {role})",
                        attributes={
                            "domain_age_days": age,
                            "role": role,
                            "domain_registrar": latest.registrar or "",
                        },
                        evidence={"roles": sorted(roles), "registration": latest.to_dict()},
                    )
                )
            before = intel.db.domain_at(domain, ctx.baseline.captured_at)
            if before is not None and before.status == "ok" and not before.same_owner(latest):
                changes = [
                    name
                    for name, a, b in (
                        ("registrar", before.registrar, latest.registrar),
                        ("nameservers", before.nameservers, latest.nameservers),
                        ("registration date", before.registered, latest.registered),
                    )
                    if a != b
                ]
                findings.append(
                    Finding(
                        detector=self.name,
                        change_type="domain_changed",
                        subject=domain,
                        title=f"The registration of {domain} changed since the baseline "
                        f"({', '.join(changes)}; used as a {role})",
                        attributes={
                            "role": role,
                            "registrar_changed": before.registrar != latest.registrar,
                            "nameservers_changed": before.nameservers != latest.nameservers,
                            "reregistered": before.registered != latest.registered,
                            "domain_registrar": latest.registrar or "",
                        },
                        evidence={
                            "roles": sorted(roles),
                            "before": before.to_dict(),
                            "after": latest.to_dict(),
                        },
                    )
                )
        return findings


def _pinned(ctx: DetectionContext, script: ScriptRecord) -> bool:
    """Approved in the inventory with this exact content pinned."""
    if ctx.inventory is None:
        return False
    entry = ctx.inventory.match(script)
    return bool(entry and entry.approved and entry.expected_hash == script.sha384)


def _mismatch(script: ScriptRecord, claim: Claim) -> Finding:
    return Finding(
        detector="intel",
        change_type="provenance_mismatch",
        subject=script.key,
        title=f"{script.url} claims to be {claim.library}@{claim.version} but matches no file "
        "published for that version",
        attributes={"library": claim.library, "version": claim.version or ""},
        evidence={
            "script": script.url,
            "sha256": script.sha256,
            "sha384": script.sha384,
            "claimed": f"{claim.library}@{claim.version}",
        },
    )


def _clean(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        if not parts.hostname:
            return None
        netloc = parts.hostname + (f":{parts.port}" if parts.port else "")
    except ValueError:
        return None
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", "", ""))


def _suffixes(host: str) -> list[str]:
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def ioc_findings(intel: IntelContext, snapshot: Snapshot) -> list[Finding]:
    """Destinations, script URLs and script hashes that appear on an imported IoC list."""
    where: dict[tuple[str, str], set[str]] = {}
    urls: list[tuple[str, str]] = []
    for script in snapshot.scripts:
        if script.url and not script.inline:
            urls.append((script.url, "script"))
        if script.sha256:
            where.setdefault(("sha256", script.sha256), set()).add(script.url or "inline script")
        if script.sha384:
            where.setdefault(("sha384", script.sha384), set()).add(script.url or "inline script")
    urls += [(r.url, "destination") for r in snapshot.requests]
    urls += [(f.action, "form") for f in snapshot.forms if f.action]
    urls += [(i.src, "iframe") for i in snapshot.iframes if i.src]
    for url, _role_name in urls:
        clean = _clean(url)
        if clean is None:
            continue
        where.setdefault(("url", clean), set()).add(clean)
        host = urlsplit(clean).hostname or ""
        try:
            where.setdefault(("ip", str(ipaddress.ip_address(host))), set()).add(clean)
        except ValueError:
            for suffix in _suffixes(host):
                where.setdefault(("domain", suffix), set()).add(clean)
    findings: list[Finding] = []
    by_kind: dict[str, list[str]] = {}
    for kind, value in where:
        by_kind.setdefault(kind, []).append(value)
    for kind, values in sorted(by_kind.items()):
        hits: dict[str, list[Any]] = {}
        for ioc in intel.db.ioc_lookup(kind, values):
            hits.setdefault(ioc.value, []).append(ioc)
        for value, iocs in sorted(hits.items()):
            sources = sorted({i.source for i in iocs})
            notes = sorted({i.description for i in iocs if i.description})
            findings.append(
                Finding(
                    detector="intel",
                    change_type="ioc_match",
                    subject=f"{kind}:{value}",
                    title=f"{kind} {value} is a known indicator of compromise "
                    f"({', '.join(sources)})",
                    attributes={"ioc_kind": kind, "ioc_source": sources[0]},
                    evidence={
                        "seen_in": sorted(where[(kind, value)]),
                        "sources": sources,
                        "descriptions": notes[:10],
                    },
                )
            )
    return findings


def _finding_url(finding: Finding) -> str | None:
    for value in (finding.subject, finding.evidence.get("url"), finding.evidence.get("after")):
        if isinstance(value, str) and value.startswith(("http://", "https://", "ws://", "wss://")):
            return value
    return None


def enrich(findings: list[Finding], ctx: DetectionContext) -> list[Finding]:
    """Add intel attributes (``domain_age_days``, ``domain_registrar``, ``library``) to other
    detectors' findings so rules can use them."""
    intel = ctx.intel
    if intel is None:
        return findings
    scripts = {s.key: s for s in ctx.current.scripts}
    out = []
    for finding in findings:
        if finding.detector == "intel":
            out.append(finding)
            continue
        extra: dict[str, Any] = {}
        url = _finding_url(finding)
        if url is not None:
            domain = intel_domain(url, intel.config.host_aliases)
            record = intel.db.latest_domain(domain) if domain else None
            if record is not None and record.status == "ok":
                age = record.age_days(ctx.now)
                if age is not None:
                    extra["domain_age_days"] = age
                extra["domain_registrar"] = record.registrar or ""
        script = scripts.get(finding.subject.split("#", 1)[0])
        if script is not None:
            found = provenance(intel, script)
            if found is not None:
                extra["library"], extra["library_version"] = found[0], found[1]
        extra = {k: v for k, v in extra.items() if k not in finding.attributes}
        out.append(
            replace(finding, attributes={**finding.attributes, **extra}) if extra else finding
        )
    return out
