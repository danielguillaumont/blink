"""The lab shop (FastAPI): a checkout page, a simulated third-party CDN and a localhost sink.

Three apps are served on three loopback ports so that the CDN and sink are genuinely
cross-origin relative to the shop.
"""

from __future__ import annotations

import base64
import secrets
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from string import Template
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

from ..canary import TEST_BIN, luhn_valid
from .fixtures import INLINE_CONFIG, asset, sri
from .scenarios import DEFAULT_LAB_CANARY, DEFAULT_SCENARIO, MOBILE_UA_MARKERS, SCENARIOS

PROMOS = (
    "Free shipping on orders over EUR 50 this week only.",
    "Members save 10 percent today. Sign in at checkout.",
    "New notebooks in stock. Limited colours available.",
)
INJECTED_INLINE = (
    "/* LAB FIXTURE: inert injected inline script */ window.__blinkLabInjected = true;"
)
OVERLAY = (
    '<div class="lab-overlay"><form action="#" class="lab-overlay-form">'
    "<p>Verify your card to continue</p>"
    '<input name="card_number" autocomplete="cc-number" placeholder="4242 4242 4242 4242">'
    '<input name="card_cvc" autocomplete="cc-csc" placeholder="123">'
    '<button type="button">Continue</button></form></div>'
)
# Lab-only credentials for /staging/checkout (not secrets: they protect nothing real).
LAB_BASIC_USER = "lab"
LAB_BASIC_PASSWORD = "lab-staging-pass"  # nosec B105
LAB_TOKEN_HEADER = "X-Lab-Token"  # nosec B105
LAB_TOKEN = "lab-staging-token"  # nosec B105
AUTH_HEADERS = ("authorization", LAB_TOKEN_HEADER.lower())
# A transparent 1x1 GIF.
PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")


@dataclass
class LabState:
    """Mutable lab state shared by the three apps."""

    shop_origin: str
    cdn_origin: str
    sink_origin: str
    scenario: str = DEFAULT_SCENARIO
    leaked_auth: list[str] = field(default_factory=list)
    """Auth headers that reached the CDN or sink (they must only ever go to the shop)."""
    carts: dict[str, dict[str, bool]] = field(default_factory=dict)
    """Multi-step shop sessions: cart id -> progress flags. Never any customer data."""
    canary: str = DEFAULT_LAB_CANARY
    """The constant test card number the canary scenarios send (set by the test harness)."""
    report_endpoint: str | None = None
    """A loopback ``blink collect`` endpoint the checkout's report-only CSP reports to."""
    report_mode: str = "uri"
    """``uri`` (legacy report-uri), ``to`` (Reporting API) or ``both``."""
    run_canaries: OrderedDict[str, str] = field(default_factory=OrderedDict, repr=False)
    """Per-run canaries handed over by a journey (``GET /__lab/canary``): random run token ->
    test card number. Bounded; the token, never the number, is what the browser holds."""
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def set_reporting(self, endpoint: str | None, mode: str = "uri") -> None:
        if mode not in REPORT_MODES:
            raise ValueError(f"unknown report mode '{mode}'; use one of {', '.join(REPORT_MODES)}")
        if endpoint is not None:
            parts = urlsplit(endpoint)
            if parts.scheme != "http" or parts.hostname not in {"127.0.0.1", "localhost"}:
                raise ValueError("the lab reports only to a loopback http:// collector")
        with self._lock:
            self.report_endpoint = endpoint
            self.report_mode = mode

    def set_scenario(self, name: str, canary: str | None = None) -> None:
        if name not in SCENARIOS:
            raise ValueError(f"unknown scenario '{name}'")
        if canary is not None:
            check_lab_canary(canary)
        with self._lock:
            self.scenario = name
            self.canary = canary or DEFAULT_LAB_CANARY

    def register_run_canary(self, canary: str) -> str:
        """Remember ``canary`` for one scan's browser session; returns the session's token."""
        check_lab_canary(canary)
        token = secrets.token_urlsafe(16)
        with self._lock:
            self.run_canaries[token] = canary
            while len(self.run_canaries) > MAX_RUN_CANARIES:
                self.run_canaries.popitem(last=False)
        return token

    def canary_for(self, token: str | None) -> str:
        """The canary of the run holding ``token``, else the harness-set (or default) one."""
        with self._lock:
            return self.run_canaries.get(token or "", self.canary)


MAX_RUN_CANARIES = 256
RUN_COOKIE = "blink_lab_run"
RUN_CANARY_NEXT = ("/checkout", "/shop", "/shop/checkout", "/staging/checkout", "/")
"""Where ``/__lab/canary`` may send the browser next: the lab's own pages, nothing else."""


def check_lab_canary(value: str) -> None:
    """Only Luhn-valid test numbers in Blink's ``411111`` canary range are accepted."""
    if not (
        value.isdigit() and len(value) == 16 and value.startswith(TEST_BIN) and luhn_valid(value)
    ):
        raise ValueError(
            f"the lab canary must be a 16-digit, Luhn-valid test number starting {TEST_BIN}"
        )


REPORT_MODES = ("uri", "to", "both")


def _report_only(state: LabState) -> dict[str, str]:
    """Report-only CSP sent to a local collector (Phase 18 e2e); empty when not configured."""
    endpoint = state.report_endpoint
    if endpoint is None:
        return {}
    inline = f"'{sri(INLINE_CONFIG, 'sha256')}'"
    policy = (
        f"script-src 'self' {state.cdn_origin} {inline} 'report-sha256'; "
        "connect-src 'self'; form-action 'self'"
    )
    headers = {}
    if state.report_mode in {"uri", "both"}:
        policy += f"; report-uri {endpoint}"
    if state.report_mode in {"to", "both"}:
        policy += "; report-to blink"
        headers["Reporting-Endpoints"] = f'blink="{endpoint}"'
    headers["Content-Security-Policy-Report-Only"] = policy
    return headers


def _csp(state: LabState, scenario: str) -> str | None:
    if scenario == "csp_removed":
        return None
    sources = ["'self'", state.cdn_origin, f"'{sri(INLINE_CONFIG, 'sha256')}'"]
    if scenario == "csp_weakened_unsafe_inline":
        sources.append("'unsafe-inline'")
    return (
        f"script-src {' '.join(sources)}; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'"
    )


def _security_headers(state: LabState, scenario: str) -> dict[str, str]:
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "payment=(self), camera=(), microphone=(), geolocation=()",
        "Cache-Control": "no-store",
    }
    csp = _csp(state, scenario)
    if csp is not None:
        headers["Content-Security-Policy"] = csp
    headers.update(_report_only(state))
    return headers


def render_checkout(state: LabState, scenario: str, user_agent: str = "") -> str:
    extra_head = payment_extra = body_extra = ""
    form_action = "/pay"
    stylesheet = "style.css"
    if scenario == "new_third_party_script":
        extra_head = f'<script src="{state.cdn_origin}/lib/analytics.js" defer></script>'
    elif scenario == "inline_script_injected":
        payment_extra = f"<script>{INJECTED_INLINE}</script>"
    elif scenario == "form_action_changed":
        form_action = f"{state.sink_origin}/pay"
    elif scenario == "hidden_iframe_added":
        body_extra = (
            f'<iframe src="{state.sink_origin}/frame" width="1" height="1" title="lab" '
            'style="position:absolute;left:-9999px;top:0;border:0"></iframe>'
        )
    elif scenario == "overlay_form_added":
        payment_extra = OVERLAY
    elif scenario == "visual_payment_area_changed":
        stylesheet = "style_changed.css"
    elif scenario == "cloaked_by_user_agent":
        if any(marker in user_agent for marker in MOBILE_UA_MARKERS):
            extra_head = f'<script src="{state.cdn_origin}/lib/cloaked.js" defer></script>'
    elif scenario == "obfuscated_inert_script":
        extra_head = f'<script src="{state.cdn_origin}/lib/obfuscated.js" defer></script>'
    elif scenario in DATAFLOW_SCRIPTS:
        extra_head = "".join(
            f'<script src="{state.cdn_origin}/lib/{name}" defer></script>'
            for name in DATAFLOW_SCRIPTS[scenario]
        )
    # A same-origin pixel exists in every scenario; noise_only rotates its cache-buster.
    cache_buster = secrets.token_hex(8) if scenario == "noise_only" else "0"
    body_extra += f'<img class="lab-pixel" alt="" src="/static/pixel.gif?cb={cache_buster}">'
    csrf = secrets.token_hex(16)
    return Template(asset("checkout.html")).substitute(
        csrf=csrf,
        stylesheet=stylesheet,
        inline_config=INLINE_CONFIG,
        cdn=state.cdn_origin,
        widget_integrity=sri(asset("widget.js")),
        extra_head=extra_head,
        render_id=secrets.token_hex(6),
        timestamp=datetime.now(UTC).isoformat(timespec="microseconds"),
        promo=secrets.choice(PROMOS),
        form_action=form_action,
        payment_extra=payment_extra,
        body_extra=body_extra,
    )


DATAFLOW_SCRIPTS = {
    "canary_beacon_base64": ("beacon.js",),
    "canary_ws_hex": ("socket.js",),
    "field_read_only": ("reader.js",),
    "correlated_read_and_beacon": ("reader.js", "ping.js"),
}
CART_COOKIE = "lab_cart"
PRODUCT = """<section class="summary" id="product">
<h2>Lab notebook</h2><p>A5, dotted, 120 pages. EUR 30.00</p>
<form action="/shop/cart/add" method="post"><button id="add-to-cart" type="submit">Add to cart</button></form>
</section>"""
CART = """<section class="summary" id="cart">
<h2>Your cart</h2>
<div id="cart-items"><div class="line"><span>Lab notebook</span><span>EUR 30.00</span></div></div>
<a id="go-to-details" class="button" href="/shop/details">Checkout</a>
</section>"""
CART_EMPTY = """<section class="summary" id="cart">
<h2>Your cart</h2><p id="cart-empty">Your cart is empty.</p><a href="/shop">Continue shopping</a>
</section>"""
DETAILS = """<section class="summary" id="details">
<h2>Guest details</h2>
<form id="details-form" action="/shop/details" method="post">
<label>E-mail<input id="email" name="email" type="email" autocomplete="email"></label>
<label>Full name<input id="full-name" name="name" autocomplete="name"></label>
<label>Postcode<input id="postcode" name="postcode" autocomplete="postal-code"></label>
<label>Country<select id="country" name="country"><option value="NL">Netherlands</option>
<option value="GB">United Kingdom</option><option value="DE">Germany</option></select></label>
<label><input id="terms" type="checkbox" name="terms"> I accept the lab terms</label>
<button id="continue-to-payment" type="submit">Continue to payment</button>
</form>
</section>"""


def render_shop_page(title: str, content: str) -> str:
    return Template(asset("shop_page.html")).substitute(title=title, content=content)


def _js(content: str, *, cors: bool = False) -> Response:
    headers = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
    if cors:
        headers["Access-Control-Allow-Origin"] = "*"
    return Response(content, media_type="application/javascript", headers=headers)


def _bare_app(title: str) -> FastAPI:
    return FastAPI(title=title, docs_url=None, redoc_url=None, openapi_url=None)


def _watch_for_auth(app: FastAPI, state: LabState, origin: str) -> None:
    """Record (by header name only) any auth header sent to a third-party lab origin."""

    @app.middleware("http")
    async def watch(request: Request, call_next: Any) -> Response:
        for name in AUTH_HEADERS:
            if name in request.headers:
                state.leaked_auth.append(f"{origin}{request.url.path} {name}")
        response: Response = await call_next(request)
        return response


def _authorized(request: Request) -> bool:
    expected = "Basic " + base64.b64encode(
        f"{LAB_BASIC_USER}:{LAB_BASIC_PASSWORD}".encode()
    ).decode("ascii")
    return secrets.compare_digest(
        request.headers.get("authorization", ""), expected
    ) or secrets.compare_digest(request.headers.get(LAB_TOKEN_HEADER, ""), LAB_TOKEN)


def build_shop(state: LabState) -> FastAPI:
    app = _bare_app("Blink lab shop")

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return '<!doctype html><title>Blink lab</title><a href="/checkout">Checkout</a>'

    @app.get("/checkout")
    def checkout(request: Request) -> Response:
        scenario = state.scenario
        headers = _security_headers(state, scenario)
        if scenario == "noise_only":
            headers["X-Request-Id"] = secrets.token_hex(8)
            headers["ETag"] = f'"{secrets.token_hex(8)}"'
        user_agent = request.headers.get("user-agent", "")
        response = HTMLResponse(render_checkout(state, scenario, user_agent), headers=headers)
        # Cookie values rotate; Blink records only names and flags, never values.
        response.set_cookie("lab_session", secrets.token_hex(12), httponly=True, samesite="lax")
        return response

    # -- multi-step flow: product -> cart -> guest details -> payment ----------------------------
    def cart_of(request: Request) -> dict[str, bool] | None:
        return state.carts.get(request.cookies.get(CART_COOKIE, ""))

    def page(title: str, content: str) -> HTMLResponse:
        headers = dict(_security_headers(state, "clean"))
        return HTMLResponse(render_shop_page(title, content), headers=headers)

    @app.get("/shop")
    def shop() -> HTMLResponse:
        return page("Product", PRODUCT)

    @app.post("/shop/cart/add")
    def cart_add(request: Request) -> Response:
        cart_id = request.cookies.get(CART_COOKIE, "")
        if cart_id not in state.carts:
            cart_id = secrets.token_hex(12)
        with state._lock:
            state.carts[cart_id] = {"items": True, "details": False}
        response = RedirectResponse("/shop/cart", status_code=303)
        response.set_cookie(CART_COOKIE, cart_id, httponly=True, samesite="lax")
        return response

    @app.get("/shop/cart")
    def cart(request: Request) -> HTMLResponse:
        current = cart_of(request)
        return page("Cart", CART if current and current["items"] else CART_EMPTY)

    @app.get("/shop/details")
    def details(request: Request) -> Response:
        current = cart_of(request)
        if not current or not current["items"]:
            return RedirectResponse("/shop/cart?empty=1", status_code=303)
        return page("Details", DETAILS)

    @app.post("/shop/details")
    def details_done(request: Request) -> Response:
        # The body is never read: the lab only records that this step happened.
        current = cart_of(request)
        if not current or not current["items"]:
            return RedirectResponse("/shop/cart?empty=1", status_code=303)
        with state._lock:
            current["details"] = True
        return RedirectResponse("/shop/checkout", status_code=303)

    @app.get("/shop/checkout")
    def shop_checkout(request: Request) -> Response:
        """The payment page, reachable only with a cart and guest details (like a real store)."""
        current = cart_of(request)
        if not current or not current["items"]:
            return RedirectResponse("/shop/cart?empty=1", status_code=302)
        if not current["details"]:
            return RedirectResponse("/shop/details", status_code=302)
        return checkout(request)

    @app.get("/staging/checkout")
    def staging_checkout(request: Request) -> Response:
        """The same checkout behind basic auth or a header token (``auth:`` in blink.yaml)."""
        if not _authorized(request):
            return PlainTextResponse(
                "authentication required",
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="blink-lab"'},
            )
        return checkout(request)

    @app.get("/static/app.js")
    def app_js() -> Response:
        name = "app_modified.js" if state.scenario == "modified_approved_script" else "app.js"
        return _js(asset(name))

    @app.get("/static/{name}.css")
    def stylesheet(name: str) -> Response:
        if name not in {"style", "style_changed"}:
            raise HTTPException(404)
        return Response(asset(f"{name}.css"), media_type="text/css")

    @app.get("/static/pixel.gif")
    def pixel() -> Response:
        return Response(PIXEL, media_type="image/gif", headers={"Cache-Control": "no-store"})

    @app.get("/api/config")
    def config() -> JSONResponse:
        data: dict[str, str] = {"currency": "EUR"}
        if state.scenario == "new_beacon_destination":
            data["beacon_url"] = f"{state.sink_origin}/collect"
        return JSONResponse(data, headers={"Cache-Control": "no-store"})

    @app.post("/pay")
    def pay() -> PlainTextResponse:
        # Never read or store the request body: the lab does not process payments.
        return PlainTextResponse("The Blink lab does not process payments.")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "scenario": state.scenario}

    @app.get("/__admin/scenario")
    def get_scenario() -> dict[str, object]:
        return {"scenario": state.scenario, "scenarios": list(SCENARIOS)}

    @app.post("/__admin/scenario")
    def set_scenario(scenario: str, canary: str | None = None) -> dict[str, object]:
        try:
            state.set_scenario(scenario, canary)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        return {"scenario": state.scenario, "scenarios": list(SCENARIOS)}

    @app.get("/__lab/canary")
    def run_canary(pan: str, next_path: str = Query("/checkout", alias="next")) -> Response:
        # A journey hands the lab its run's canary: `goto: /__lab/canary?pan={{canary.pan}}`.
        # Only Luhn-valid 411111 test numbers are accepted, and only redirects to the lab's own
        # pages. The browser gets a random run token; the CDN's canary fixtures send this run's
        # number as their constant. Nothing here reads a form field.
        location = next(
            (path for path in RUN_CANARY_NEXT if path == next_path),
            None,  # never echo input
        )
        if location is None:
            raise HTTPException(400, f"next must be one of {', '.join(RUN_CANARY_NEXT)}")
        try:
            token = state.register_run_canary(pan)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        response = RedirectResponse(
            location, status_code=303, headers={"Cache-Control": "no-store"}
        )
        response.set_cookie(RUN_COOKIE, token, httponly=True, samesite="lax")
        return response

    @app.get("/__admin/rdap/domain/{name}")
    def rdap_domain(name: str) -> JSONResponse:
        # A simulated registry (RDAP, RFC 9083) for `blink intel update` in the lab only.
        return JSONResponse(
            rdap_record(name.lower(), state.scenario),
            media_type="application/rdap+json",
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/__admin/reporting")
    def set_reporting(endpoint: str | None = None, mode: str = "uri") -> dict[str, object]:
        try:
            state.set_reporting(endpoint, mode)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        return {"endpoint": state.report_endpoint, "mode": state.report_mode}

    return app


LAB_REGISTRARS = {
    "before": ("Lab Registrar One, Inc.", ("ns1.lab-dns.example", "ns2.lab-dns.example")),
    "after": ("Lab Registrar Two Ltd.", ("ns1.new-owner.example", "ns2.new-owner.example")),
}


def rdap_record(domain: str, scenario: str) -> dict[str, Any]:
    """An RDAP domain object. ``cdn_domain_changed_owner`` moves the domain to a new registrar
    and nameservers, as when a CDN domain is sold (polyfill.io, 2024)."""
    changed = scenario == "cdn_domain_changed_owner"
    registrar, nameservers = LAB_REGISTRARS["after" if changed else "before"]
    last_changed = (
        datetime.now(UTC).isoformat(timespec="seconds") if changed else "2025-03-02T10:00:00+00:00"
    )
    return {
        "objectClassName": "domain",
        "ldhName": domain,
        "rdapConformance": ["rdap_level_0"],
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2019-04-02T09:30:00Z"},
            {"eventAction": "last changed", "eventDate": last_changed},
        ],
        "entities": [
            {
                "objectClassName": "entity",
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [["version", {}, "text", "4.0"], ["fn", {}, "text", registrar]],
                ],
            }
        ],
        "nameservers": [{"objectClassName": "nameserver", "ldhName": ns} for ns in nameservers],
    }


def build_cdn(state: LabState) -> FastAPI:
    app = _bare_app("Blink lab CDN")
    _watch_for_auth(app, state, state.cdn_origin)

    @app.get("/lib/widget.js")
    def widget() -> Response:
        if state.scenario == "cdn_domain_changed_owner":
            return _js(asset("widget_new_owner.js"), cors=True)
        return _js(asset("widget.js"), cors=True)

    @app.get("/lib/analytics.js")
    def analytics() -> Response:
        return _js(asset("analytics.js"), cors=True)

    @app.get("/lib/{name}.js")
    def dataflow_fixture(name: str, request: Request) -> Response:
        if name not in {"reader", "ping", "beacon", "socket", "cloaked", "obfuscated"}:
            raise HTTPException(404)
        sink_ws = "ws" + state.sink_origin.removeprefix("http")
        script = Template(asset(f"{name}.js")).safe_substitute(
            sink=state.sink_origin,
            sink_ws=sink_ws,
            # The lab and its CDN share a host (only the port differs), so the shop's run cookie
            # reaches the CDN: each scan's browser gets its own canary as the constant.
            constant=state.canary_for(request.cookies.get(RUN_COOKIE)),
        )
        return _js(script, cors=True)

    return app


def build_sink(state: LabState) -> FastAPI:
    app = _bare_app("Blink lab sink")
    _watch_for_auth(app, state, state.sink_origin)
    cors = {"Access-Control-Allow-Origin": "*"}

    @app.post("/collect")
    def collect(request: Request) -> Response:
        # The body is deliberately never read: fixtures only ever send {"ping":1}.
        return Response(status_code=204, headers=cors)

    @app.post("/pay")
    def pay() -> PlainTextResponse:
        return PlainTextResponse("lab sink", headers=cors)

    @app.get("/frame", response_class=HTMLResponse)
    def frame() -> str:
        return asset("frame.html")

    @app.websocket("/ws")
    async def socket(websocket: WebSocket) -> None:
        # Frames are received and discarded: fixtures only ever send constants.
        await websocket.accept()
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            return

    return app
