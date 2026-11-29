"""Cloaking: what some browser profiles get and others don't, within the same run.

The per-profile detectors compare each profile with its *own* baseline, so a skimmer that has
been served only to iPhones since before the baseline is invisible to them. This detector
compares the profiles of one target *with each other*: a script, destination, form or iframe
present for some profiles but not others becomes ``cloaking.divergence``.

Scripts approved in the inventory and items matching ``cloaking.ignore`` don't count, because
some sites legitimately serve device-specific code.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import TYPE_CHECKING

from ..capture.models import Snapshot, origin_of
from ..config import TargetConfig
from ..dataflow import strip_query
from ..findings import Finding

if TYPE_CHECKING:
    from ..inventory import Inventory

NAME = "cloaking"
KIND_LABEL = {
    "script": "script",
    "inline_script": "inline script",
    "destination": "network destination",
    "form": "form",
    "iframe": "iframe",
}


def _items(snapshot: Snapshot, inventory: Inventory | None) -> dict[tuple[str, str], str]:
    """``(kind, key) -> detail`` for one profile's snapshot."""
    page = origin_of(snapshot.final_url or snapshot.url)
    items: dict[tuple[str, str], str] = {}
    for script in snapshot.scripts:
        if inventory is not None:
            entry = inventory.match(script)
            if entry is not None and entry.approved:
                continue
        if script.inline or script.url is None:
            items[("inline_script", script.key)] = script.frame_url
        else:
            items[("script", strip_query(script.url))] = script.frame_url
    for request in snapshot.requests:
        origin = request.origin
        if origin and origin != page:
            items.setdefault(("destination", origin), request.resource_type)
    for form in snapshot.forms:
        if form.orphan:
            continue
        action = strip_query(form.action) if form.action else "(no action)"
        items[("form", f"{form.method.upper()} {action}")] = form.frame_url
    for iframe in snapshot.iframes:
        if iframe.src:
            items[("iframe", strip_query(iframe.src))] = iframe.frame_url
    return items


def divergence_findings(
    target: TargetConfig,
    snapshots: Mapping[str, Snapshot],
    *,
    inventory: Inventory | None = None,
) -> list[Finding]:
    """Cross-profile divergence for one target. ``snapshots`` maps profile -> snapshot."""
    if len(snapshots) < 2 or not target.cloaking.enabled:
        return []
    ignore = [re.compile(p) for p in target.cloaking.ignore]
    order = [p for p in target.profiles if p in snapshots] + sorted(
        p for p in snapshots if p not in target.profiles
    )
    per_profile = {name: _items(snapshots[name], inventory) for name in order}
    every = sorted({item for items in per_profile.values() for item in items})
    findings = []
    for kind, key in every:
        present = [p for p in order if (kind, key) in per_profile[p]]
        absent = [p for p in order if p not in present]
        if not absent or any(r.search(key) for r in ignore):
            continue
        first = present[0]
        label = KIND_LABEL[kind]
        findings.append(
            Finding(
                detector=NAME,
                change_type="divergence",
                subject=f"{kind}:{key}",
                title=f"Cloaking: {label} served only to {', '.join(present)}: {key[:120]}",
                target=target.name,
                profile=first,
                attributes={
                    "kind": kind,
                    "present_count": len(present),
                    "absent_count": len(absent),
                },
                evidence={
                    "kind": kind,
                    "key": key,
                    "present_in": present,
                    "absent_in": absent,
                    "detail": per_profile[first][(kind, key)],
                    "user_agents": {p: snapshots[p].user_agent for p in order},
                    "snapshots": {p: snapshots[p].id for p in order},
                },
            )
        )
    return findings
