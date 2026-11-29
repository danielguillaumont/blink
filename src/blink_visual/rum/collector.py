"""The Reporting API collector: ``POST /r/{target}`` for CSP reports from real browsers.

Needs the ``[server]`` extra. This is the one Blink component meant to face the internet
(behind TLS, see ``examples/caddy``). Browsers can't authenticate reports, so the abuse controls
are:

- a 64 KB body cap, enforced while reading (``Content-Length`` is not trusted), and at most
  100 report entries per request;
- token buckets per client (IPv4 address, or IPv6 /64) and per target, charged per report
  entry; the target bucket is only charged for requests that parse;
- strict parsing (unknown report types, unknown directives and malformed entries are ignored
  and counted);
- an allowlist: only configured targets, and only reports whose page is the target's origin
  or a listed ``collect.allowed_origins`` origin;
- a storage quota with a small reserve for never-seen origins, and retention of
  ``collect.window_days`` (see :mod:`blink_visual.rum.store`).

Rejected requests are counted in memory and written at most every few seconds, and database
writes run in a worker thread, never on the event loop. Nothing a request contains is ever
reflected back in a response.
"""

from __future__ import annotations

import contextlib
import ipaddress
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from ..config import CollectConfig
from ..project import Project
from ..store import Store
from . import MAX_BODY_BYTES, MAX_REPORTS_PER_POST, ReportRejected, origin, parse_reports
from .store import DropCounter, record_reports

MAX_BUCKETS = 10_000
FLUSH_INTERVAL = 5.0


class TokenBucket:
    """Per-key token buckets: ``rate`` tokens per minute, up to ``burst``. Thread-safe, LRU.

    A request is allowed while the balance is at least one token; it then costs ``cost``
    tokens, and the balance may go into debt down to ``-max_debt`` (default: ``burst``). So a
    request carrying many reports is let through once, and the client then waits until the
    debt is repaid. With ``max_debt`` at least the largest cost, every token is paid for.
    """

    def __init__(
        self,
        rate_per_minute: float,
        burst: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_debt: float | None = None,
    ) -> None:
        self.rate = rate_per_minute / 60.0
        self.burst = float(burst)
        self.max_debt = float(burst if max_debt is None else max_debt)
        self.clock = clock
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def _update(self, key: str, cost: float, *, check: bool) -> bool:
        now = float(self.clock())
        with self._lock:
            tokens, last = self._buckets.pop(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            allowed = tokens >= 1.0 or not check
            if allowed:
                tokens = max(-self.max_debt, tokens - cost)
            self._buckets[key] = (tokens, now)
            while len(self._buckets) > MAX_BUCKETS:
                self._buckets.popitem(last=False)
            return allowed

    def allow(self, key: str, cost: float = 1.0) -> bool:
        return self._update(key, cost, check=True)

    def charge(self, key: str, cost: float) -> None:
        """Take ``cost`` more tokens from ``key`` (down to ``-max_debt``) without a check."""
        if cost > 0:
            self._update(key, cost, check=False)


Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def client_key(host: str) -> str:
    """The rate-limit key for a client address: the IPv4 address, or the IPv6 /64.

    One IPv6 subscriber usually gets a whole /64, so keying on the full address would hand an
    attacker 2^64 buckets.
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host[:64]
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.IPv6Network(f"{address}/64", strict=False))
    return str(address)


def client_address(peer: str, forwarded_for: str | None, trusted: Sequence[Network]) -> str:
    """The client IP: ``peer``, unless ``peer`` is a trusted proxy that sent ``X-Forwarded-For``.

    Then the right-most ``X-Forwarded-For`` entry that isn't itself a trusted proxy (entries
    further left are whatever the client chose to send).
    """

    def is_trusted(value: str) -> bool:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(address in network for network in trusted)

    if not forwarded_for or not is_trusted(peer):
        return peer
    hops = [hop.strip() for hop in forwarded_for.split(",")[-20:] if hop.strip()]
    for hop in reversed(hops):
        if not is_trusted(hop):
            return hop
    return hops[0] if hops else peer


CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
}


def create_collector_app(
    project: Project,
    store: Store,
    *,
    clock: Any = time.monotonic,
    flush_interval: float = FLUSH_INTERVAL,
) -> FastAPI:
    """The collector app. ``app.state.flush()`` writes pending drop counters to the store."""
    config: CollectConfig = project.config.collect
    targets = {t.name: t for t in project.config.targets}
    allowed = {name: {origin(t.url), *config.allowed_origins} for name, t in targets.items()}
    trusted = [ipaddress.ip_network(p) for p in config.trusted_proxies]
    # A request costs up to MAX_REPORTS_PER_POST tokens; allowing that much debt means a client
    # pays for every entry, however it batches them.
    debt = max(MAX_REPORTS_PER_POST, 1)
    per_ip = TokenBucket(config.rate_per_ip, config.burst_per_ip, clock=clock, max_debt=debt)
    per_target = TokenBucket(
        config.rate_per_target, config.burst_per_target, clock=clock, max_debt=debt
    )
    drops = DropCounter(
        store, clock=clock, interval=flush_interval, retention_days=config.window_days
    )
    app = FastAPI(title="Blink collector", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.drops = drops
    app.state.flush = drops.flush

    def reply(status: int, message: str | None = None) -> Response:
        if message is None:
            return Response(status_code=status, headers=CORS)
        return JSONResponse({"error": message}, status_code=status, headers=CORS)

    async def drop(target: str, reason: str, count: int = 1) -> None:
        drops.add(target, reason, count)
        if drops.due():
            # On a database error the counts stay pending and go out with the next flush.
            with contextlib.suppress(sqlite3.Error):
                await run_in_threadpool(drops.flush)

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
        peer = request.client.host if request.client else "?"
        client = client_key(client_address(peer, request.headers.get("x-forwarded-for"), trusted))
        if not per_ip.allow(client):
            await drop(target, "rate_ip")
            return reply(429, "rate limited")
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
            await drop(target, "too_large")
            return reply(413, "body too large")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_BODY_BYTES:
                await drop(target, "too_large")
                return reply(413, "body too large")
        try:
            reports, ignored = parse_reports(request.headers.get("content-type", ""), bytes(body))
        except ReportRejected as exc:
            await drop(target, "invalid")
            return reply(exc.status, exc.reason)
        entries = max(1, len(reports) + ignored)
        per_ip.charge(client, entries - 1)
        if not per_target.allow(target, entries):
            await drop(target, "rate_target", entries)
            return reply(429, "rate limited")
        accepted = [r for r in reports if origin(r.document) in allowed[target]]
        foreign = len(reports) - len(accepted)
        if foreign:
            await drop(target, "origin", foreign)
        if ignored:
            await drop(target, "ignored", ignored)
        if accepted:
            try:
                await run_in_threadpool(
                    record_reports,
                    store,
                    target,
                    accepted,
                    max_unique=config.max_unique_per_target,
                    window_days=config.window_days,
                )
            except sqlite3.Error:
                await drop(target, "store_busy", len(accepted))
                return reply(503, "try again later")
        return reply(204)

    return app
