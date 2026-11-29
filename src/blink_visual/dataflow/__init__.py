"""Canary data-flow tracing (BUILD_PLAN_2X Phase 16).

One :class:`DataflowSession` per capture:

1. installs the in-page hooks (:mod:`.hooks`) before any page script runs;
2. records every outgoing request (URL, headers, body) and WebSocket frame at the network
   layer, in memory only;
3. fills recognised payment and personal-data fields with the run's canary values and
   watches the page for a while;
4. searches the recorded traffic for the canary (:mod:`.matcher`), then drops the bodies.

Only descriptions are kept in the snapshot: which field kinds were filled, which scripts read
which fields, which APIs sent to which destinations (without query strings) and where a canary
was found, through which transforms. Field values, canary values and bodies are never stored.
"""

from __future__ import annotations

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
from .matcher import find_canaries

if TYPE_CHECKING:
    from playwright.sync_api import BrowserContext, Locator, Page

    from ..config import DataflowConfig

__all__ = ["PAYMENT_KINDS", "DataflowSession", "strip_query"]

MAX_BODY = 512 * 1024
MAX_ITEMS = 2000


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


@dataclass
class DataflowSession:
    config: DataflowConfig
    canary: Canary
    key: str = field(default_factory=lambda: f"__b{secrets.token_hex(6)}")
    outgoing: list[_Outgoing] = field(default_factory=list)
    filled: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # -- setup ----------------------------------------------------------------------------
    def install(self, context: BrowserContext) -> None:
        extra = [(f.selector, f.kind) for f in self.config.fields]
        context.add_init_script(hooks_script(self.key, extra))

    def on_request(self, request: Any) -> None:
        if len(self.outgoing) >= MAX_ITEMS:
            return
        try:
            body = request.post_data_buffer
        except Exception:  # some requests have no readable body
            body = None
        try:
            headers = dict(request.headers)
        except Exception:
            headers = {}
        self.outgoing.append(
            _Outgoing(
                url=request.url,
                method=request.method,
                resource_type=request.resource_type,
                headers=headers,
                body=body[:MAX_BODY] if body else None,
            )
        )

    def on_websocket(self, websocket: Any) -> None:
        url = websocket.url

        def sent(payload: str | bytes) -> None:
            if len(self.outgoing) >= MAX_ITEMS:
                return
            data = payload.encode("utf-8") if isinstance(payload, str) else payload
            self.outgoing.append(_Outgoing(url, "SEND", "websocket", {}, data[:MAX_BODY]))

        websocket.on("framesent", sent)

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
        matches = self._matches(callers)
        self.outgoing.clear()  # bodies never outlive the capture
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

    def _matches(self, callers: dict[str, set[str]]) -> tuple[CanaryMatch, ...]:
        values = self.canary.values()
        found: dict[tuple[str, str, str], CanaryMatch] = {}
        self._inspected = len(self.outgoing)
        for item in self.outgoing:
            destination = strip_query(item.url)
            places: list[tuple[str, str | bytes]] = [("url", item.url)]
            places += [(f"header:{k.lower()}", v) for k, v in item.headers.items()]
            if item.body:
                places.append(
                    ("websocket" if item.resource_type == "websocket" else "body", item.body)
                )
            for location, haystack in places:
                for match in find_canaries(haystack, values):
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
