"""Turn rolled-up real-user reports into findings (detector ``rum``) during ``blink scan``.

- ``rum.new_destination``: real browsers tried to reach an origin (``connect-src``,
  ``form-action``, ``img-src``...) that no baseline of the target ever contacted.
- ``rum.script_unknown``: real browsers loaded (``csp-hash``) or were blocked from loading
  (``script-src``) a script that is neither in a baseline nor approved in the inventory.
- ``rum.hash_mismatch``: a ``csp-hash`` report for a known script URL with another hash than
  the baseline's, and the script isn't approved as ``dynamic``.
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
from .store import recent

if TYPE_CHECKING:
    from ..inventory import Inventory

DETECTOR = "rum"
PROFILE = "real-users"
SCRIPT_DIRECTIVES = frozenset({"script-src", "script-src-elem", "script-src-attr"})


@dataclass
class _Group:
    change_type: str
    subject: str
    title: str
    attributes: dict[str, Any]
    evidence: dict[str, Any]
    documents: set[str] = field(default_factory=set)
    count: int = 0
    first_seen: str = ""
    last_seen: str = ""

    def add(self, row: dict[str, Any]) -> None:
        self.count += int(row["count"])
        self.documents.add(str(row["document"]))
        first, last = str(row["first_seen"]), str(row["last_seen"])
        self.first_seen = min(self.first_seen or first, first)
        self.last_seen = max(self.last_seen, last)

    def finding(self, target: str) -> Finding:
        return Finding(
            detector=DETECTOR,
            change_type=self.change_type,
            subject=self.subject,
            title=self.title,
            target=target,
            profile=PROFILE,
            attributes={**self.attributes, "reports": self.count},
            evidence={
                **self.evidence,
                "reports": self.count,
                "documents": sorted(self.documents)[:20],
                "first_seen": self.first_seen,
                "last_seen": self.last_seen,
            },
        )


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
    if not rows:
        return []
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
                    f"script:{script_url}#{reported}",
                    f"Real users received different content for {script_url[:120]}",
                    script=script_url,
                    expected=expected,
                    reported=reported,
                    approved=approved,
                ).add(row)
    return [g.finding(target.name) for g in groups.values()]
