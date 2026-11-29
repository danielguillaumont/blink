"""Turn rolled-up real-user reports into findings (detector ``rum``) during ``blink scan``.

- ``rum.new_destination``: real browsers tried to reach an origin (``connect-src``,
  ``form-action``, ``img-src``...) that no baseline of the target ever contacted.
- ``rum.script_unknown``: real browsers loaded (``csp-hash``) or were blocked from loading
  (``script-src``) a script that is neither in a baseline nor approved in the inventory.
- ``rum.hash_mismatch``: ``csp-hash`` reports for a known script URL with another hash than
  the baseline's, and the script isn't approved as ``dynamic``. One finding per script, with a
  sample of the reported hashes.
- ``rum.reports_dropped``: reports were dropped because the storage quota was full or the
  target's rate limit was hit, so the operator may be missing reports.

Forged reports are possible (the collector can't authenticate browsers), so each change type
yields at most :data:`MAX_FINDINGS_PER_TYPE` findings, the ones with the most reports, plus one
summary finding for the rest.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..capture.models import ScriptRecord, Snapshot, origin_of
from ..config import TargetConfig
from ..dataflow import strip_query
from ..findings import Finding
from ..store import Store
from . import KEYWORD_BLOCKED, origin
from .store import dropped, recent

if TYPE_CHECKING:
    from ..inventory import Inventory

DETECTOR = "rum"
PROFILE = "real-users"
SCRIPT_DIRECTIVES = frozenset({"script-src", "script-src-elem", "script-src-attr"})
MAX_FINDINGS_PER_TYPE = 50
MAX_HASH_SAMPLES = 5
BLINDING_REASONS = ("quota", "rate_target")


@dataclass
class _Group:
    change_type: str
    subject: str
    title: str
    attributes: dict[str, Any]
    evidence: dict[str, Any]
    documents: set[str] = field(default_factory=set)
    hashes: dict[str, int] = field(default_factory=dict)
    count: int = 0
    first_seen: str = ""
    last_seen: str = ""

    def add(self, row: dict[str, Any]) -> None:
        self.count += int(row["count"])
        if len(self.documents) < 100:
            self.documents.add(str(row["document"]))
        if self.change_type == "hash_mismatch":
            reported = str(row["hash"])
            self.hashes[reported] = self.hashes.get(reported, 0) + int(row["count"])
        first, last = str(row["first_seen"]), str(row["last_seen"])
        self.first_seen = min(self.first_seen or first, first)
        self.last_seen = max(self.last_seen, last)

    def finding(self, target: str) -> Finding:
        evidence = dict(self.evidence)
        if self.hashes:
            ranked = sorted(self.hashes.items(), key=lambda item: (-item[1], item[0]))
            evidence["reported"] = ranked[0][0]
            evidence["reported_hashes"] = [h for h, _ in ranked[:MAX_HASH_SAMPLES]]
            evidence["distinct_hashes"] = len(ranked)
        return Finding(
            detector=DETECTOR,
            change_type=self.change_type,
            subject=self.subject,
            title=self.title,
            target=target,
            profile=PROFILE,
            attributes={**self.attributes, "reports": self.count},
            evidence={
                **evidence,
                "reports": self.count,
                "documents": sorted(self.documents)[:20],
                "first_seen": self.first_seen,
                "last_seen": self.last_seen,
            },
        )


def _capped(groups: list[_Group], target: str) -> list[Finding]:
    """At most :data:`MAX_FINDINGS_PER_TYPE` findings per change type, plus one for the rest."""
    by_type: dict[str, list[_Group]] = {}
    for g in groups:
        by_type.setdefault(g.change_type, []).append(g)
    out: list[Finding] = []
    for change_type, members in by_type.items():
        members.sort(key=lambda g: (-g.count, g.subject))
        out.extend(g.finding(target) for g in members[:MAX_FINDINGS_PER_TYPE])
        rest = members[MAX_FINDINGS_PER_TYPE:]
        if rest:
            out.append(
                Finding(
                    detector=DETECTOR,
                    change_type=change_type,
                    subject=f"{change_type}:more",
                    title=(
                        f"{len(rest)} more {change_type.replace('_', ' ')} reports from real "
                        "users' browsers, not listed one by one"
                    ),
                    target=target,
                    profile=PROFILE,
                    attributes={"more": len(rest), "reports": sum(g.count for g in rest)},
                    evidence={"subjects": [g.subject for g in rest[:20]], "more": len(rest)},
                )
            )
    return out


def _dropped_findings(store: Store, target: str, days: int) -> list[Finding]:
    counts = dropped(store, target, days=days)
    out = []
    for reason in BLINDING_REASONS:
        n = counts.get(reason, 0)
        if not n:
            continue
        why = "storage quota was full" if reason == "quota" else "target's rate limit was hit"
        out.append(
            Finding(
                detector=DETECTOR,
                change_type="reports_dropped",
                subject=f"dropped:{reason}",
                title=f"{n} real-user report(s) dropped in {days} days: the {why}",
                target=target,
                profile=PROFILE,
                attributes={"reason": reason, "dropped": n},
                evidence={"reason": reason, "dropped": n, "window_days": days, "by_reason": counts},
            )
        )
    return out


def _sri_sha256(hex_digest: str | None) -> str | None:
    if not hex_digest:
        return None
    return "sha256-" + base64.b64encode(bytes.fromhex(hex_digest)).decode("ascii")


def rum_findings(
    store: Store,
    target: TargetConfig,
    baselines: list[Snapshot],
    *,
    days: int,
    inventory: Inventory | None = None,
) -> list[Finding]:
    rows = recent(store, target.name, days=days)
    blind = _dropped_findings(store, target.name, days)
    if not rows:
        return blind
    page = origin(target.url)
    known_destinations = {page}
    known_scripts: dict[str, ScriptRecord] = {}
    for snap in baselines:
        known_destinations.add(origin_of(snap.final_url or snap.url) or page)
        known_destinations.update(r.origin for r in snap.requests if r.origin)
        known_destinations.update(s.origin for s in snap.scripts if s.origin)
        known_destinations.update(origin_of(f.action) or "" for f in snap.forms if f.action)
        known_destinations.update(origin_of(i.src) or "" for i in snap.iframes if i.src)
        for script in snap.scripts:
            if not script.inline and script.url:
                known_scripts.setdefault(strip_query(script.url), script)

    def approval(url: str) -> tuple[bool, bool]:
        """(approved, approved_dynamic) for a script URL."""
        if inventory is None:
            return False, False
        entry = inventory.match(ScriptRecord(url=url, inline=False, frame_url=target.url))
        return bool(entry and entry.approved), bool(entry and entry.approved and not entry.pinned)

    groups: dict[tuple[str, str], _Group] = {}

    def group(change_type: str, subject: str, title: str, **facts: Any) -> _Group:
        key = (change_type, subject)
        if key not in groups:
            groups[key] = _Group(change_type, subject, title, dict(facts), dict(facts))
        return groups[key]

    for row in rows:
        if row["kind"] == "csp-violation":
            blocked = str(row["blocked"])
            directive = str(row["directive"])
            if not blocked or blocked in KEYWORD_BLOCKED:
                continue  # inline/eval: not attributable, often browser extensions
            if directive in SCRIPT_DIRECTIVES:
                script_url = strip_query(blocked)
                if script_url in known_scripts or approval(script_url)[0]:
                    continue
                group(
                    "script_unknown",
                    f"script:{script_url}",
                    f"Real users' browsers met an unknown script: {script_url[:120]}",
                    directive=directive,
                    script=script_url,
                    via="csp-violation",
                    disposition=str(row["disposition"]),
                ).add(row)
                continue
            destination = origin(blocked)
            if not destination or destination in known_destinations:
                continue
            group(
                "new_destination",
                f"{directive}:{destination}",
                f"Real users' browsers tried to reach {destination} ({directive})",
                directive=directive,
                destination=destination,
                disposition=str(row["disposition"]),
            ).add(row)
        elif row["kind"] == "csp-hash":
            script_url = str(row["source"])
            reported = str(row["hash"])
            approved, dynamic = approval(script_url)
            known = known_scripts.get(script_url)
            if known is None:
                if approved:
                    continue
                group(
                    "script_unknown",
                    f"script:{script_url}",
                    f"Real users' browsers loaded an unknown script: {script_url[:120]}",
                    script=script_url,
                    via="csp-hash",
                ).add(row)
                continue
            expected = _sri_sha256(known.sha256)
            if dynamic or expected is None or not reported.startswith("sha256-"):
                continue
            if reported != expected:
                group(
                    "hash_mismatch",
                    f"script:{script_url}",
                    f"Real users received different content for {script_url[:120]}",
                    script=script_url,
                    expected=expected,
                    approved=approved,
                ).add(row)
    return [*_capped(list(groups.values()), target.name), *blind]
