"""Canary data-flow tracing (BUILD_PLAN_2X Phase 16).

One :class:`DataflowSession` per capture:

1. installs the in-page hooks (:mod:`.hooks`) before any page script runs;
2. records every outgoing request (URL, headers, body) and WebSocket frame at the network
   layer, in memory only;
3. fills recognised payment and personal-data fields with the run's canary values and
   watches the page for a while;
4. searches the recorded traffic for the canary (:mod:`.matcher`), then drops the bodies.

Recording is bounded: identical requests are kept once, each destination origin keeps at most
``MAX_PER_DESTINATION`` requests and the capture at most ``MAX_ITEMS``; a body longer than
``MAX_BODY`` keeps its head and its tail (padding in front of a payload doesn't hide it).
The search shares one work budget per capture. Whatever these bounds skip is written in the
record's notes, so a partial inspection is never silent.

Only descriptions are kept in the snapshot: which field kinds were filled, which scripts read
which fields, which APIs sent to which destinations (without query strings) and where a canary
was found, through which transforms. Field values, canary values and bodies are never stored.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from ..canary import Canary
from ..capture.models import CanaryMatch, DataflowRecord, DataSend, FieldRead
from .hooks import CANARY_FOR_KIND, PAYMENT_KINDS, fields_script, hooks_script
from .matcher import Budget, find_canaries

if TYPE_CHECKING:
    from playwright.sync_api import BrowserContext, Locator, Page

    from ..config import DataflowConfig

__all__ = ["PAYMENT_KINDS", "DataflowSession", "strip_query"]

MAX_BODY = 512 * 1024
"""Bytes kept from the head of a body, and again from its tail when it is longer."""
MAX_ITEMS = 2000
MAX_PER_DESTINATION = 200
"""Requests kept per destination origin, so junk sent to one host can't use up ``MAX_ITEMS``."""


def strip_query(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


@dataclass
class _Outgoing:
    url: str
    method: str
    resource_type: str
    headers: dict[str, str]
    body: bytes | None
    tail: bytes | None = None
    """The last ``MAX_BODY`` bytes of a body longer than ``MAX_BODY`` (``body`` is the head)."""


def _destination_key(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


@dataclass
class DataflowSession:
    config: DataflowConfig
    canary: Canary
    key: str = field(default_factory=lambda: f"__b{secrets.token_hex(6)}")
    outgoing: list[_Outgoing] = field(default_factory=list)
    filled: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    budget_seconds: float | None = 30.0
    """Wall-clock budget for searching all of this capture's traffic for the canary."""
    _seen: set[bytes] = field(default_factory=set, repr=False)
    _per_destination: dict[str, int] = field(default_factory=dict, repr=False)
    _dropped: dict[str, int] = field(default_factory=dict, repr=False)
    _truncated: int = 0

    # -- setup ----------------------------------------------------------------------------
    def install(self, context: BrowserContext) -> None:
        extra = [(f.selector, f.kind) for f in self.config.fields]
        context.add_init_script(hooks_script(self.key, extra))

    def on_request(self, request: Any) -> None:
        try:
            body = request.post_data_buffer
        except Exception:  # some requests have no readable body
            body = None
        try:
            headers = dict(request.headers)
        except Exception:
            headers = {}
        self._keep(request.url, request.method, request.resource_type, headers, body)

    def on_websocket(self, websocket: Any) -> None:
        url = websocket.url

        def sent(payload: str | bytes) -> None:
            data = payload.encode("utf-8") if isinstance(payload, str) else payload
            self._keep(url, "SEND", "websocket", {}, data)

        websocket.on("framesent", sent)

    def _keep(
        self,
        url: str,
        method: str,
        resource_type: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> None:
        digest = hashlib.blake2b(digest_size=16)
        for part in (url, method, json.dumps(sorted(headers.items()))):
            digest.update(part.encode("utf-8", errors="replace") + bytes(1))
        digest.update(body or b"")
        fingerprint = digest.digest()
        if fingerprint in self._seen:
            return  # an identical request was already recorded: nothing new to search
        destination = _destination_key(url)
        kept = self._per_destination.get(destination, 0)
        if len(self.outgoing) >= MAX_ITEMS or kept >= MAX_PER_DESTINATION:
            self._dropped[destination] = self._dropped.get(destination, 0) + 1
            return
        self._seen.add(fingerprint)
        self._per_destination[destination] = kept + 1
        tail = None
        if body and len(body) > MAX_BODY:
            tail, body = body[-MAX_BODY:], body[:MAX_BODY]
            self._truncated += 1
        self.outgoing.append(_Outgoing(url, method, resource_type, headers, body or None, tail))

    # -- during capture ---------------------------------------------------------------------
    def autofill(self, page: Page, timeout_ms: float) -> list[Locator]:
        """Type canary values into the main frame's recognised fields; return their locators."""
        if not self.config.autofill:
            return []
        extra = [{"selector": f.selector, "kind": f.kind} for f in self.config.fields]
        try:
            fields: list[dict[str, Any]] = page.evaluate(fields_script(), extra)
        except Exception as exc:
            self.notes.append(f"could not list fields to fill: {str(exc).splitlines()[0]}")
            return []
        values = self.canary.values()
        filled: list[Locator] = []
        all_fields = page.locator("input, textarea")
        for item in fields:
            canary_field = CANARY_FOR_KIND.get(str(item.get("kind")))
            if not canary_field or not item.get("visible"):
                continue
            if item.get("disabled") or item.get("readonly"):
                continue
            locator = all_fields.nth(int(item["index"]))
            try:
                locator.fill(values[canary_field], timeout=min(2000.0, timeout_ms))
                locator.blur(timeout=min(1000.0, timeout_ms))
            except Exception:
                self.notes.append(f"could not fill {item.get('field')}")
                continue
            filled.append(locator)
            self.filled.append(str(item["kind"]))
        return filled

    def observe(self, page: Page, timeout_ms: float) -> None:
        wait = min(float(self.config.observe_ms), max(0.0, timeout_ms - 500))
        if wait > 0:
            page.wait_for_timeout(wait)

    # -- results ----------------------------------------------------------------------------
    def _logs(self, page: Page) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        reads: list[dict[str, Any]] = []
        sends: list[dict[str, Any]] = []
        expression = f"() => (typeof window[{json.dumps(self.key)}] === 'function') ? window[{json.dumps(self.key)}]() : null"  # noqa: E501
        for frame in page.frames:
            if frame.is_detached():
                continue
            try:
                raw = frame.evaluate(expression)
            except Exception:  # a frame that navigated away or was detached meanwhile
                raw = None
            if not raw:
                continue
            try:
                data = json.loads(raw)
            except (TypeError, ValueError):
                continue
            reads.extend(r for r in data.get("reads", []) if isinstance(r, dict))
            sends.extend(s for s in data.get("sends", []) if isinstance(s, dict))
        return reads, sends

    def record(self, page: Page, aliases: Mapping[str, str] | None = None) -> DataflowRecord:
        """Build the record; ``aliases`` maps raw script URLs (``blob:`` UUIDs) to their stable
        keys, so stack frames name the same script as the inventory does."""
        raw_reads, raw_sends = self._logs(page)
        reads = _merge_reads(raw_reads, aliases or {})
        sends = _merge_sends(raw_sends, aliases or {})
        callers: dict[str, set[str]] = defaultdict(set)
        for send in sends:
            callers[send.destination].update(send.scripts)
        matches = self._matches(callers, str(getattr(page, "url", "") or ""))
        self.outgoing.clear()  # bodies never outlive the capture
        self._seen.clear()
        return DataflowRecord(
            instrumented=True,
            filled=tuple(sorted(set(self.filled))),
            reads=reads,
            sends=sends,
            matches=matches,
            inspected=self._inspected,
            notes=tuple(self.notes),
        )

    _inspected: int = 0

    def _bounds_notes(self) -> None:
        if self._dropped:
            total = sum(self._dropped.values())
            busiest = sorted(self._dropped.items(), key=lambda d: (-d[1], d[0]))[:3]
            self.notes.append(
                f"{total} outgoing request(s) not inspected: more than {MAX_ITEMS} in the capture"
                f" or {MAX_PER_DESTINATION} to one destination (most to "
                + ", ".join(f"{d} ({n})" for d, n in busiest)
                + ")"
            )
        if self._truncated:
            self.notes.append(
                f"{self._truncated} body(ies) longer than {MAX_BODY} bytes: only the first and"
                f" last {MAX_BODY} bytes were searched"
            )

    def _matches(self, callers: dict[str, set[str]], page_url: str = "") -> tuple[CanaryMatch, ...]:
        values = self.canary.values()
        found: dict[tuple[str, str, str], CanaryMatch] = {}
        self._inspected = 0
        self._bounds_notes()
        budget = Budget(seconds=self.budget_seconds)
        page = _destination_key(page_url) if page_url else ""
        # Other destinations first: if the budget runs out, it runs out on first-party traffic.
        ordered = sorted(self.outgoing, key=lambda o: _destination_key(o.url) == page)
        for item in ordered:
            if budget.exhausted:
                break
            self._inspected += 1
            destination = strip_query(item.url)
            places: list[tuple[str, str | bytes]] = [("url", item.url)]
            places += [(f"header:{k.lower()}", v) for k, v in item.headers.items()]
            where = "websocket" if item.resource_type == "websocket" else "body"
            if item.body:
                places.append((where, item.body))
            if item.tail:
                places.append((where, item.tail))
            for location, haystack in places:
                for match in find_canaries(haystack, values, budget):
                    key = (match.field, destination, location)
                    if key in found:
                        continue
                    found[key] = CanaryMatch(
                        field=match.field,
                        destination=destination,
                        location=location,
                        chain=match.chain,
                        method=item.method,
                        resource_type=item.resource_type,
                        scripts=tuple(sorted(callers.get(destination, ()))),
                    )
        if budget.exhausted:
            self.notes.append(
                f"canary search stopped at its work budget after {self._inspected} of"
                f" {len(self.outgoing)} recorded request(s); the rest were not searched"
            )
        return tuple(sorted(found.values(), key=lambda m: (m.destination, m.field, m.location)))


def _strings(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(str(v) for v in value if isinstance(v, str))[:6]


def _stack(value: Any, aliases: Mapping[str, str]) -> tuple[str, ...]:
    return tuple(aliases.get(u) or strip_query(u) for u in _strings(value))


def _merge_reads(raw: list[dict[str, Any]], aliases: Mapping[str, str]) -> tuple[FieldRead, ...]:
    merged: dict[tuple[str, str, str, tuple[str, ...], str, bool], FieldRead] = {}
    for item in raw:
        kind = str(item.get("kind") or "")
        if not kind:
            continue
        read = FieldRead(
            field=str(item.get("field") or "input")[:200],
            kind=kind,
            scripts=_stack(item.get("scripts"), aliases),
            via=str(item.get("via") or "value"),
            frame_url=strip_query(str(item.get("frame") or "")),
            evaluated=bool(item.get("evaluated")),
            count=int(item.get("count") or 1),
            at_ms=int(item.get("t") or 0),
        )
        key = (read.field, read.kind, read.via, read.scripts, read.frame_url, read.evaluated)
        if key in merged:
            old = merged[key]
            read = FieldRead(**{**old.__dict__, "count": old.count + read.count})
        merged[key] = read
    return tuple(sorted(merged.values(), key=lambda r: (r.at_ms, r.field)))


def _merge_sends(raw: list[dict[str, Any]], aliases: Mapping[str, str]) -> tuple[DataSend, ...]:
    merged: dict[tuple[str, str, tuple[str, ...]], DataSend] = {}
    for item in raw:
        url = str(item.get("url") or "")
        destination = url if url in {"*", "/"} else strip_query(url)
        send = DataSend(
            api=str(item.get("api") or "other"),
            destination=destination[:500],
            scripts=_stack(item.get("scripts"), aliases),
            frame_url=strip_query(str(item.get("frame") or "")),
            evaluated=bool(item.get("evaluated")),
            count=int(item.get("count") or 1),
            at_ms=int(item.get("t") or 0),
        )
        key = (send.api, send.destination, send.scripts)
        if key in merged:
            old = merged[key]
            send = DataSend(**{**old.__dict__, "count": old.count + send.count})
        merged[key] = send
    return tuple(sorted(merged.values(), key=lambda s: (s.at_ms, s.destination)))
