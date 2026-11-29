"""Dataflow detector (Phase 16): canary exfiltration, payment-field reads and correlated sends.

Like the inventory detector, this is a policy check on the current snapshot. It turns
"something changed" into "script X read the card field and sent it to Y":

- ``exfiltration`` (critical): a canary value reached a destination that isn't approved
  (``dataflow.data_destinations`` in ``blink.yaml``, or an inventory entry's
  ``data_destinations`` for the sending script).
- ``field_read`` (high): a script read a payment field without being authorized to
  (``reads_payment_fields: true`` in the inventory, or ``dataflow.field_readers``).
- ``correlated`` (high): an unauthorized script that read a payment field, and a script from
  the same source, sent data to a new, unapproved destination with no canary match. That's
  what an encrypted or hashed exfiltration looks like.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from ..capture.models import DataflowRecord, FieldRead, ScriptRecord, origin_of
from ..findings import Finding
from ..inventory import Inventory, InventoryEntry
from .base import DetectionContext


def _prefix_match(url: str, prefixes: Iterable[str], page_origin: str | None) -> bool:
    origin = origin_of(url)
    for prefix in prefixes:
        if prefix == "self":
            if origin is not None and origin == page_origin:
                return True
        elif url == prefix or url.startswith(prefix.rstrip("/") + "/") or origin == prefix:
            return True
    return False


class _Policy:
    def __init__(self, ctx: DetectionContext) -> None:
        self.ctx = ctx
        self.config = ctx.target.dataflow
        page = ctx.current.final_url or ctx.current.url
        self.page_origin = origin_of(page)
        self.inventory: Inventory | None = ctx.inventory
        self.scripts: dict[str, ScriptRecord] = {
            s.url.split("?")[0].split("#")[0]: s for s in ctx.current.scripts if s.url
        }

    def entry(self, url: str) -> InventoryEntry | None:
        if self.inventory is None:
            return None
        script = self.scripts.get(url) or ScriptRecord(url=url, inline=False, frame_url="")
        entry = self.inventory.match(script)
        return entry if entry is not None and entry.approved else None

    def is_inline(self, url: str, frame_url: str) -> bool:
        return url == frame_url or url not in self.scripts

    def reader_allowed(self, url: str) -> bool:
        if _prefix_match(url, self.config.field_readers, self.page_origin):
            return True
        entry = self.entry(url)
        return entry is not None and entry.reads_payment_fields

    def read_authorized(self, read: FieldRead) -> bool:
        """A read is authorized when an authorized reader is on the call stack **and** every
        other script on it is approved (or an authorized reader itself).

        So jQuery's ``val()`` called by an approved checkout script is fine, but a skimmer
        calling an approved reader (or jQuery) to read the field for it is not: the skimmer's
        own frame is on the stack. An empty stack (unattributed) is never authorized.
        """
        known = all(self.reader_allowed(u) or self.entry(u) is not None for u in read.scripts)
        return known and any(map(self.reader_allowed, read.scripts))

    def destination_allowed(self, destination: str, scripts: Sequence[str]) -> bool:
        if _prefix_match(destination, self.config.data_destinations, self.page_origin):
            return True
        for url in scripts:
            entry = self.entry(url)
            if entry is not None and _prefix_match(destination, entry.data_destinations, None):
                return True
        return False

    def attribute(self, scripts: Sequence[str]) -> str:
        """The script to blame: the first on the stack that isn't approved, else the first."""
        for url in scripts:
            if self.entry(url) is None:
                return url
        return scripts[0] if scripts else "unknown"

    def blame_read(self, scripts: Sequence[str]) -> str:
        """The script to blame for a read: the first that is neither approved nor an
        authorized reader, else the first."""
        for url in scripts:
            if self.entry(url) is None and not self.reader_allowed(url):
                return url
        return scripts[0] if scripts else "unknown"


def _confidence(read_scripts: Sequence[str], evaluated: bool, inline: bool) -> str:
    if evaluated or not read_scripts:
        return "low"
    if inline or len(read_scripts) > 1:
        return "medium"
    return "high"


def _source(url: str, page_origin: str | None) -> str:
    """Correlation key: the script URL for first-party code, the origin for third-party."""
    origin = origin_of(url)
    return url if origin is None or origin == page_origin else origin


class DataflowDetector:
    name = "dataflow"

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        record: DataflowRecord | None = ctx.current.dataflow
        if record is None:
            return []
        policy = _Policy(ctx)
        findings = self._exfiltration(record, policy)
        unauthorized = [r for r in record.reads if r.payment and not policy.read_authorized(r)]
        findings += self._field_reads(unauthorized, policy)
        findings += self._correlated(record, unauthorized, policy)
        return findings

    @staticmethod
    def _exfiltration(record: DataflowRecord, policy: _Policy) -> list[Finding]:
        findings: list[Finding] = []
        grouped: dict[tuple[str, str], list[int]] = {}
        for index, match in enumerate(record.matches):
            if policy.destination_allowed(match.destination, match.scripts):
                continue
            grouped.setdefault((match.origin or match.destination, match.field), []).append(index)
        for (origin, field), indexes in sorted(grouped.items()):
            matches = [record.matches[i] for i in indexes]
            first = matches[0]
            script = policy.attribute(first.scripts) if first.scripts else None
            findings.append(
                Finding(
                    detector="dataflow",
                    change_type="exfiltration",
                    subject=f"{origin}#{field}",
                    title=(
                        f"Canary {field} sent to {origin}"
                        + (f" by {script}" if script else "")
                        + f" ({(first.chain and ' → '.join(first.chain)) or 'raw'})"
                    ),
                    attributes={
                        "field": field,
                        "payment": field == "pan",
                        "encoded": bool(first.chain),
                        "attributed": script is not None,
                    },
                    evidence={
                        "destination": first.destination,
                        "script": script,
                        "matches": [
                            {
                                "destination": m.destination,
                                "location": m.location,
                                "chain": list(m.chain),
                                "method": m.method,
                                "resource_type": m.resource_type,
                                "scripts": list(m.scripts),
                            }
                            for m in matches[:10]
                        ],
                    },
                )
            )
        return findings

    @staticmethod
    def _field_reads(reads: list[FieldRead], policy: _Policy) -> list[Finding]:
        by_script: dict[str, list[FieldRead]] = {}
        for read in reads:
            by_script.setdefault(policy.blame_read(read.scripts), []).append(read)
        findings: list[Finding] = []
        for script, group in sorted(by_script.items()):
            kinds = sorted({r.kind for r in group})
            first = group[0]
            inline = policy.is_inline(script, first.frame_url)
            findings.append(
                Finding(
                    detector="dataflow",
                    change_type="field_read",
                    subject=f"{script}#{'+'.join(kinds)}",
                    title=f"Unapproved script read payment field(s) {', '.join(kinds)}: {script}",
                    attributes={
                        "kinds": kinds,
                        "inline": inline,
                        "confidence": _confidence(first.scripts, first.evaluated, inline),
                        "third_party": origin_of(script) not in {None, policy.page_origin},
                    },
                    evidence={
                        "script": script,
                        "reads": [
                            {
                                "field": r.field,
                                "kind": r.kind,
                                "via": r.via,
                                "stack": list(r.scripts),
                                "count": r.count,
                                "at_ms": r.at_ms,
                            }
                            for r in group[:10]
                        ],
                        "approve": "blink approve ID --reads-payment-fields "
                        '--justification "..." --owner "..."',
                    },
                )
            )
        return findings

    @staticmethod
    def _correlated(
        record: DataflowRecord, reads: list[FieldRead], policy: _Policy
    ) -> list[Finding]:
        if not reads:
            return []
        seen = {r.origin for r in policy.ctx.baseline.requests if r.origin}
        matched = {m.origin for m in record.matches}
        readers: dict[str, str] = {}
        for read in reads:
            script = policy.blame_read(read.scripts)
            readers.setdefault(_source(script, policy.page_origin), script)
        findings: list[Finding] = []
        reported: set[tuple[str, str]] = set()
        for send in record.sends:
            origin = send.origin
            if origin is None or origin in seen or origin in matched:
                continue
            if origin == policy.page_origin:
                continue
            if policy.destination_allowed(send.destination, send.scripts):
                continue
            for sender in send.scripts:
                source = _source(sender, policy.page_origin)
                if source not in readers or (source, origin) in reported:
                    continue
                reported.add((source, origin))
                findings.append(
                    Finding(
                        detector="dataflow",
                        change_type="correlated",
                        subject=f"{source}->{origin}",
                        title=(
                            f"A script that read a payment field and a script from the same "
                            f"source sent data to a new destination {origin}: encrypted "
                            "exfiltration suspected"
                        ),
                        attributes={
                            "same_script": sender == readers[source],
                            "api": send.api,
                        },
                        evidence={
                            "reader": readers[source],
                            "sender": sender,
                            "destination": send.destination,
                            "api": send.api,
                            "canary_found": False,
                        },
                    )
                )
                break
        return findings
