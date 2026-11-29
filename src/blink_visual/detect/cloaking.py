"""Cloaking: what some browser profiles get and others don't, within the same run.

The per-profile detectors compare each profile with its *own* baseline, so a skimmer that has
been served only to iPhones since before the baseline is invisible to them. This detector
compares the profiles of one target *with each other*: a script, destination, form or iframe
present for some profiles but not others becomes ``cloaking.divergence``. So does a script URL
that several profiles load but whose **content** differs between them (kind
``script_content``): server-side cloaking serves the skimmer and the clean file at one URL.

Scripts approved in the inventory and items matching ``cloaking.ignore`` don't count for
presence, because some sites legitimately serve device-specific code. For content, only
approved scripts with a pinned hash are skipped (the inventory check verifies each profile's
copy against the pin); an approved ``dynamic`` script still diverges, at a lower severity.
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
    "script_content": "different script content",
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


def _content_findings(
    target: TargetConfig,
    snapshots: Mapping[str, Snapshot],
    order: list[str],
    inventory: Inventory | None,
    ignore: list[re.Pattern[str]],
) -> list[Finding]:
    """The same external script (URL without query) with different content across profiles."""
    hashes: dict[str, dict[str, str]] = {}
    dynamic: dict[str, bool] = {}
    for name in order:
        for script in snapshots[name].scripts:
            if script.inline or not script.url or not script.sha384:
                continue
            key = strip_query(script.url)
            entry = inventory.match(script) if inventory is not None else None
            if entry is not None and entry.approved and entry.pinned:
                continue
            hashes.setdefault(key, {}).setdefault(name, script.sha384)
            approved = entry is not None and entry.approved
            dynamic[key] = dynamic.get(key, True) and approved
    findings = []
    for key, per_profile in sorted(hashes.items()):
        groups: dict[str, list[str]] = {}
        for name in order:
            if name in per_profile:
                groups.setdefault(per_profile[name], []).append(name)
        if len(groups) < 2 or any(r.search(key) for r in ignore):
            continue
        variants = sorted(groups.values(), key=lambda g: (-len(g), order.index(g[0])))
        majority, minority = variants[0], [p for g in variants[1:] for p in g]
        findings.append(
            Finding(
                detector=NAME,
                change_type="divergence",
                subject=f"script_content:{key}",
                title=(
                    f"Cloaking: {', '.join(minority)} received different content for {key[:120]}"
                ),
                target=target.name,
                profile=minority[0],
                attributes={
                    "kind": "script_content",
                    "variants": len(groups),
                    "approved_dynamic": dynamic.get(key, False),
                    # Every profile got its own copy: more like per-request content (a nonce or
                    # a timestamp in the file) than like cloaking, which serves two versions.
                    "all_distinct": len(per_profile) > 2 and len(groups) == len(per_profile),
                },
                evidence={
                    "kind": "script_content",
                    "key": key,
                    "variants": [{"sha384": per_profile[g[0]], "profiles": g} for g in variants],
                    "present_in": minority,
                    "absent_in": majority,
                    "user_agents": {p: snapshots[p].user_agent for p in order},
                    "snapshots": {p: snapshots[p].id for p in order},
                },
            )
        )
    return findings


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
    findings.extend(_content_findings(target, snapshots, order, inventory, ignore))
    return findings
