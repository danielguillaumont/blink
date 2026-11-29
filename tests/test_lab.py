"""Lab shop behaviour and the section 5 safety rules, without a browser."""

import re
from importlib.resources import files

import pytest

from blink_visual.jsanalysis.deobfuscate import deobfuscate

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from blink_visual.errors import BlinkError
from blink_visual.lab import SCENARIOS, lab_target
from blink_visual.lab.app import LabState, build_cdn, build_shop, build_sink, sri
from blink_visual.lab.server import Lab

ASSETS = files("blink_visual.lab") / "assets"


@pytest.fixture
def state():
    return LabState("http://127.0.0.1:1", "http://127.0.0.1:2", "http://127.0.0.1:3")


@pytest.fixture
def shop(state):
    return TestClient(build_shop(state))


def checkout(shop, state, scenario):
    state.set_scenario(scenario)
    return shop.get("/checkout")


def test_clean_checkout_has_security_headers_and_test_placeholders(shop, state):
    response = checkout(shop, state, "clean")
    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    assert "script-src 'self' http://127.0.0.1:2 'sha256-" in csp
    assert "'unsafe-inline'" not in csp
    for header in ("strict-transport-security", "x-frame-options", "x-content-type-options"):
        assert header in response.headers
    html = response.text
    assert "4242 4242 4242 4242" in html
    assert 'action="/pay"' in html
    assert f'integrity="{sri(ASSETS.joinpath("widget.js").read_text("utf-8"))}"' in html


def test_noise_rotates_but_structure_does_not(shop, state):
    a, b = checkout(shop, state, "clean").text, checkout(shop, state, "clean").text
    assert a != b
    token = re.compile(r'(content|value)="[0-9a-f]{32}"')
    strip = re.compile(r"Rendered [^<]+|data-render-id=\"\w+\"|<div class=\"promo\">[^<]+")
    assert strip.sub("", token.sub("", a)) == strip.sub("", token.sub("", b))


@pytest.mark.parametrize(
    ("scenario", "needle"),
    [
        ("new_third_party_script", "/lib/analytics.js"),
        ("inline_script_injected", "__blinkLabInjected"),
        ("form_action_changed", 'action="http://127.0.0.1:3/pay"'),
        ("hidden_iframe_added", 'src="http://127.0.0.1:3/frame"'),
        ("overlay_form_added", "lab-overlay"),
        ("visual_payment_area_changed", "style_changed.css"),
    ],
)
def test_html_scenarios(shop, state, scenario, needle):
    assert needle not in checkout(shop, state, "clean").text
    assert needle in checkout(shop, state, scenario).text


def test_header_scenarios(shop, state):
    assert "content-security-policy" not in checkout(shop, state, "csp_removed").headers
    weakened = checkout(shop, state, "csp_weakened_unsafe_inline")
    assert "'unsafe-inline'" in weakened.headers["content-security-policy"]


def test_script_and_config_scenarios(shop, state):
    state.set_scenario("clean")
    clean_js = shop.get("/static/app.js").text
    assert "beacon_url" not in shop.get("/api/config").json()
    state.set_scenario("modified_approved_script")
    assert shop.get("/static/app.js").text != clean_js
    state.set_scenario("new_beacon_destination")
    assert shop.get("/api/config").json()["beacon_url"] == "http://127.0.0.1:3/collect"


def test_admin_endpoint_switches_scenarios(shop, state):
    assert shop.get("/__admin/scenario").json()["scenario"] == "clean"
    assert shop.post("/__admin/scenario?scenario=csp_removed").json()["scenario"] == "csp_removed"
    assert state.scenario == "csp_removed"
    assert shop.post("/__admin/scenario?scenario=nope").status_code == 400
    assert shop.get("/healthz").json()["status"] == "ok"
    assert shop.post("/pay", data={"cardnumber": "4242"}).status_code == 200


def test_cdn_and_sink(state):
    cdn = TestClient(build_cdn(state))
    widget = cdn.get("/lib/widget.js")
    assert widget.headers["access-control-allow-origin"] == "*"
    assert cdn.get("/lib/analytics.js").status_code == 200
    sink = TestClient(build_sink(state))
    assert sink.post("/collect", content=b'{"ping":1}').status_code == 204
    assert sink.get("/frame").status_code == 200
    assert sink.post("/pay").status_code == 200


def test_a_journey_hands_the_lab_its_run_canary(state):
    from blink_visual.canary import Canary
    from blink_visual.lab.app import MAX_RUN_CANARIES, RUN_COOKIE

    shop = TestClient(build_shop(state))

    def beacon(token=None):
        cdn = TestClient(build_cdn(state))
        if token is not None:
            cdn.cookies.set(RUN_COOKIE, token)
        return cdn.get("/lib/beacon.js").text

    state.set_scenario("canary_beacon_base64")
    pan = Canary.generate().pan
    reply = shop.get(f"/__lab/canary?pan={pan}&next=/checkout", follow_redirects=False)
    assert reply.status_code == 303 and reply.headers["location"] == "/checkout"
    token = reply.cookies[RUN_COOKIE]
    assert pan not in token and pan not in reply.headers["set-cookie"]
    # The CDN shares the shop's host, so the browser sends it the run cookie.
    assert pan in beacon(token)
    # Another browser (another profile, another scan) keeps its own number or the default.
    assert pan not in beacon()
    assert state.canary in beacon("unknown")
    other = Canary.generate().pan
    second = shop.get(f"/__lab/canary?pan={other}", follow_redirects=False).cookies[RUN_COOKIE]
    assert other in beacon(second)
    assert pan in beacon(token)
    for _ in range(MAX_RUN_CANARIES + 5):
        state.register_run_canary(Canary.generate().pan)
    assert len(state.run_canaries) == MAX_RUN_CANARIES


@pytest.mark.parametrize(
    "query",
    [
        "pan=4242424242424242",  # a real test-range number, not a Blink canary
        "pan=4111110000000001",  # not Luhn-valid
        "pan=abc",
        "pan={pan}&next=https://evil.example/",
        "pan={pan}&next=//evil.example/",
        "pan={pan}&next=/%5Cevil.example",  # a backslash, as browsers treat it like /
    ],
)
def test_the_run_canary_endpoint_rejects_anything_else(shop, state, query):
    from blink_visual.canary import Canary

    reply = shop.get("/__lab/canary?" + query.format(pan=Canary.generate().pan))
    assert reply.status_code == 400
    assert state.run_canaries == {}


def test_init_lab_target_hands_over_the_canary():
    from blink_visual.config import TargetConfig
    from blink_visual.lab import lab_demo_target

    target = TargetConfig.model_validate(lab_demo_target("http://127.0.0.1:8780"))
    assert target.url == "http://127.0.0.1:8780/checkout"
    assert target.dataflow.enabled
    assert target.journey[0].url == "/__lab/canary?pan={{canary.pan}}&next=/checkout"
    assert not target.test_mode


def test_every_scenario_renders(shop, state):
    for name in SCENARIOS:
        assert checkout(shop, state, name).status_code == 200


def test_lab_refuses_non_loopback_and_unknown_scenarios():
    with pytest.raises(BlinkError, match="loopback"):
        Lab(host="0.0.0.0")
    with pytest.raises(BlinkError, match="unknown scenario"):
        Lab(scenario="nope")


def test_lab_target_matches_lab_noise():
    target = lab_target("http://127.0.0.1:8780/checkout")
    assert target["masks"] == [".timestamp", ".promo"]
    assert target["payment_region"] == "#payment"


# --- BUILD_PLAN.md section 5: fixtures must never be functional skimmers ---------------

FORBIDDEN_JS = [
    r"\.value\b",
    r"FormData",
    r"querySelector[^;]*input",
    r"addEventListener\(\s*['\"](input|change|keydown|keyup|keypress|submit)",
    r"XMLHttpRequest",
    r"WebSocket",
    r"new\s+Image",
    r"\beval\b",
    r"document\.cookie",
    r"localStorage",
]


INERT = [
    "app.js",
    "app_modified.js",
    "widget.js",
    "widget_new_owner.js",
    "analytics.js",
    "cloaked.js",
    "obfuscated.js",
]


@pytest.mark.parametrize("name", INERT)
def test_lab_scripts_are_not_skimmers(name):
    raw = ASSETS.joinpath(name).read_text("utf-8")
    # Obfuscated fixtures are checked as written and as Blink deobfuscates them.
    for source in (raw, deobfuscate(raw).text):
        for pattern in FORBIDDEN_JS:
            assert not re.search(pattern, source), f"{name} matches forbidden pattern {pattern}"
    for beacon in re.findall(r"sendBeacon\(([^)]*)\)", raw):
        assert beacon.endswith("'{\"ping\":1}'"), "beacons must send only the constant payload"


# BUILD_PLAN_2X.md section 4: the dataflow fixtures, under the narrower amended rules.
READ_AND_DISCARD = {"reader.js"}
CONSTANT_SENDERS = {"ping.js", "beacon.js", "socket.js"}
TRANSMIT_JS = [
    r"fetch\(",
    r"XMLHttpRequest",
    r"sendBeacon",
    r"WebSocket",
    r"new\s+Image",
    r"\.src\s*=",
    r"\.submit\(",
    r"postMessage",
    r"\beval\b",
    r"document\.cookie",
    r"localStorage",
    r"sessionStorage",
]
FIELD_ACCESS_JS = [
    r"\.value\b",
    r"FormData",
    r"querySelector",
    r"getElementById",
    r"\.elements\b",
    r"addEventListener",
]


def _code(name: str) -> str:
    source = ASSETS.joinpath(name).read_text("utf-8")
    return "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("//"))


def test_every_lab_script_has_a_safety_policy():
    names = {p.name for p in ASSETS.iterdir() if p.name.endswith(".js")}
    assert names == set(INERT) | READ_AND_DISCARD | CONSTANT_SENDERS


@pytest.mark.parametrize("name", sorted(READ_AND_DISCARD))
def test_field_reading_fixture_never_transmits_or_keeps_the_value(name):
    code = _code(name)
    for pattern in TRANSMIT_JS:
        assert not re.search(pattern, code), f"{name} matches forbidden pattern {pattern}"
    reads = re.findall(r"var (\w+) = \w+\.value;", code)
    assert reads, "the fixture should read a field (that is what it tests)"
    for variable in reads:
        assert f"{variable} = null;" in code, "the value must be discarded at once"
        assert len(re.findall(rf"\b{variable}\b", code)) == 2, "the value must not be used"


@pytest.mark.parametrize("name", sorted(CONSTANT_SENDERS))
def test_sending_fixtures_never_touch_form_fields(name):
    code = _code(name)
    for pattern in FIELD_ACCESS_JS:
        assert not re.search(pattern, code), f"{name} matches forbidden pattern {pattern}"
    # They send only constants or the harness-chosen test value, and only to the lab sink.
    assert set(re.findall(r"\$\{(\w+)\}", code)) <= {"sink", "sink_ws", "constant"}
    assert "http" not in code.replace("${sink}", "").replace("${sink_ws}", "")


def test_lab_html_uses_only_published_test_card_numbers(shop, state):
    for name in SCENARIOS:
        html = checkout(shop, state, name).text
        for digits in re.findall(r"\b(?:\d[ -]?){13,19}\b", html):
            assert re.sub(r"\D", "", digits) == "4242424242424242"


def test_shop_flow_needs_cart_and_details(shop, state):
    empty = shop.get("/shop/checkout", follow_redirects=False)
    assert (empty.status_code, empty.headers["location"]) == (302, "/shop/cart?empty=1")
    assert "Your cart is empty" in shop.get("/shop/cart").text
    assert shop.get("/shop/details", follow_redirects=False).status_code == 303
    added = shop.post("/shop/cart/add", follow_redirects=False)
    assert added.status_code == 303 and "lab_cart" in added.cookies
    assert 'id="cart-items"' in shop.get("/shop/cart").text
    assert shop.get("/shop/checkout", follow_redirects=False).headers["location"] == "/shop/details"
    # The details step is recorded without reading the body; then payment is reachable.
    done = shop.post("/shop/details", data={"email": "x@example.com"}, follow_redirects=False)
    assert done.headers["location"] == "/shop/checkout"
    payment = shop.get("/shop/checkout")
    assert payment.status_code == 200 and 'id="checkout-form"' in payment.text
    assert all(set(flags) == {"items", "details"} for flags in state.carts.values())


def test_shop_pages_have_no_scripts(shop):
    for path in ("/shop", "/shop/cart"):
        assert "<script" not in shop.get(path).text


def test_staging_checkout_requires_auth(shop):
    import base64

    assert shop.get("/staging/checkout").status_code == 401
    basic = base64.b64encode(b"lab:lab-staging-pass").decode()
    assert (
        shop.get("/staging/checkout", headers={"Authorization": f"Basic {basic}"}).status_code
        == 200
    )
    assert (
        shop.get("/staging/checkout", headers={"X-Lab-Token": "lab-staging-token"}).status_code
        == 200
    )
    assert shop.get("/staging/checkout", headers={"X-Lab-Token": "wrong"}).status_code == 401


def test_cdn_and_sink_record_leaked_auth_header_names(state):
    cdn = TestClient(build_cdn(state))
    cdn.get("/lib/widget.js", headers={"X-Lab-Token": "secret-value"})
    assert state.leaked_auth == [f"{state.cdn_origin}/lib/widget.js x-lab-token"]


# --- Phase 18: report-only CSP to a loopback collector -------------------------------------


def test_lab_reporting_modes(shop, state):
    assert "content-security-policy-report-only" not in checkout(shop, state, "clean").headers
    state.set_reporting("http://127.0.0.1:8787/r/lab-checkout", "uri")
    headers = checkout(shop, state, "clean").headers
    policy = headers["content-security-policy-report-only"]
    assert policy.endswith("report-uri http://127.0.0.1:8787/r/lab-checkout")
    assert "'report-sha256'" in policy and "connect-src 'self'" in policy
    assert "reporting-endpoints" not in headers
    state.set_reporting("http://127.0.0.1:8787/r/lab-checkout", "to")
    headers = checkout(shop, state, "clean").headers
    assert headers["reporting-endpoints"] == 'blink="http://127.0.0.1:8787/r/lab-checkout"'
    assert headers["content-security-policy-report-only"].endswith("report-to blink")
    state.set_reporting(None)
    assert "content-security-policy-report-only" not in checkout(shop, state, "clean").headers


def test_lab_reports_only_to_loopback(shop, state):
    for endpoint in ("https://reports.example/r/x", "http://10.0.0.1/r/x", "ftp://127.0.0.1/"):
        with pytest.raises(ValueError, match="loopback"):
            state.set_reporting(endpoint)
    with pytest.raises(ValueError, match="report mode"):
        state.set_reporting(None, "carrier-pigeon")
    response = shop.post("/__admin/reporting", params={"endpoint": "https://reports.example/"})
    assert response.status_code == 400
    ok = shop.post(
        "/__admin/reporting", params={"endpoint": "http://127.0.0.1:1/r/t", "mode": "both"}
    )
    assert ok.json() == {"endpoint": "http://127.0.0.1:1/r/t", "mode": "both"}
