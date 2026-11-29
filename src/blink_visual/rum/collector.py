"""The Reporting API collector: ``POST /r/{target}`` for CSP reports from real browsers.

This is the one Blink component meant to face the internet (behind TLS, see
``examples/caddy``). Browsers can't authenticate reports, so the abuse controls are:

- a 64 KB body cap, enforced while reading (``Content-Length`` is not trusted);
- per-IP and per-target token buckets;
- strict parsing (unknown report types and malformed entries are ignored and counted);
- an allowlist: only configured targets, and only reports whose page is the target's origin
  or a listed ``collect.allowed_origins`` origin;
- a storage quota: reports roll up into one row per unique tuple, and new tuples beyond
  ``collect.max_unique_per_target`` are dropped and counted.

Nothing a report contains is ever reflected back in a response.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from ..config import CollectConfig
from ..project import Project
from ..store import Store
from . import MAX_BODY_BYTES, ReportRejected, origin, parse_reports
from .store import count_dropped, record_reports

if TYPE_CHECKING:
    from fastapi import FastAPI

MAX_BUCKETS = 10_000


class TokenBucket:
    """Per-key token buckets: ``rate`` tokens per minute, up to ``burst``. Thread-safe, LRU."""

    def __init__(
        self, rate_per_minute: float, burst: int, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.rate = rate_per_minute / 60.0
        self.burst = float(burst)
        self.clock = clock
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = float(self.clock())
        with self._lock:
            tokens, last = self._buckets.pop(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            allowed = tokens >= 1.0
            if allowed:
                tokens -= 1.0
            self._buckets[key] = (tokens, now)
            while len(self._buckets) > MAX_BUCKETS:
                self._buckets.popitem(last=False)
            return allowed


CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
}


def create_collector_app(project: Project, store: Store, *, clock: Any = time.monotonic) -> FastAPI:
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse, Response

    config: CollectConfig = project.config.collect
    targets = {t.name: t for t in project.config.targets}
    allowed = {name: {origin(t.url), *config.allowed_origins} for name, t in targets.items()}
    per_ip = TokenBucket(config.rate_per_ip, config.burst_per_ip, clock=clock)
    per_target = TokenBucket(config.rate_per_target, config.burst_per_target, clock=clock)
    app = FastAPI(title="Blink collector", docs_url=None, redoc_url=None, openapi_url=None)

    def reply(status: int, message: str | None = None) -> Response:
        if message is None:
            return Response(status_code=status, headers=CORS)
        return JSONResponse({"error": message}, status_code=status, headers=CORS)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.options("/r/{target}")
    def preflight(target: str) -> Response:
        return reply(204 if target in targets else 404)

    @app.post("/r/{target}")
    async def collect(target: str, request: Request) -> Response:
        if target not in targets:
            return reply(404, "unknown target")
        client = request.client.host if request.client else "?"
        if not per_ip.allow(client):
            count_dropped(store, target, "rate_ip")
            return reply(429, "rate limited")
        if not per_target.allow(target):
            count_dropped(store, target, "rate_target")
            return reply(429, "rate limited")
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
            count_dropped(store, target, "too_large")
            return reply(413, "body too large")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_BODY_BYTES:
                count_dropped(store, target, "too_large")
                return reply(413, "body too large")
        try:
            reports, ignored = parse_reports(request.headers.get("content-type", ""), bytes(body))
        except ReportRejected as exc:
            count_dropped(store, target, "invalid")
            return reply(exc.status, exc.reason)
        accepted = [r for r in reports if origin(r.document) in allowed[target]]
        foreign = len(reports) - len(accepted)
        if foreign:
            count_dropped(store, target, "origin", foreign)
        if ignored:
            count_dropped(store, target, "ignored", ignored)
        if accepted:
            record_reports(store, target, accepted, max_unique=config.max_unique_per_target)
        return reply(204)

    return app
