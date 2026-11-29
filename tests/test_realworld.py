"""Phase 22: the real-world WooCommerce stack (deploy/realworld) and the bugs it found.

Unit tests cover the validation harness and the safety of every fixture in the stack. The
browser tests reproduce, on routed pages, the two Blink bugs the store exposed: a ``blob:``
Worker script with a fresh random URL on every load (WordPress's emoji loader), and
WooCommerce's ``type="tel"`` CVC input being typed as a phone field.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

from blink_visual.capture.models import origin_of, stable_script_url
from blink_visual.config import parse_config

ROOT = Path(__file__).resolve().parents[1]
STACK = ROOT / "deploy" / "realworld"


def _harness():
    spec = importlib.util.spec_from_file_location("realworld_validate", STACK / "validate.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


validate = _harness()


# -- blob: script identity ---------------------------------------------------------------
def test_blob_urls_have_their_creators_origin():
    assert origin_of("blob:http://127.0.0.1:8090/2f1c-uuid") == "http://127.0.0.1:8090"
    assert origin_of("blob:https://shop.example:443/x") == "https://shop.example"
    assert origin_of("blob:null/abc") is None


def test_blob_script_urls_are_identified_by_content():
    body = b"self.onmessage = () => {};"
    first = stable_script_url("blob:http://127.0.0.1:8090/7a1e-1", body)
    second = stable_script_url("blob:http://127.0.0.1:8090/90cf-2", body)
    assert first == second
    assert first.startswith("blob:http://127.0.0.1:8090/sha256-")
    assert stable_script_url("blob:http://127.0.0.1:8090/90cf-2", b"other") != first
    assert stable_script_url("blob:http://127.0.0.1:8090/x", None).endswith("/unloaded")
    assert stable_script_url("https://cdn.example/a.js?v=1", body) == "https://cdn.example/a.js?v=1"


# Like WordPress's wp-emoji-loader: a Worker from a fresh blob: URL on every page load.
BLOB_WORKER_PAGE = """<!doctype html><html><head><title>blob</title></head><body>
<form id="pay"><input id="n" autocomplete="cc-number"></form>
<script>
  var code = "self.postMessage(1);";
  var url = URL.createObjectURL(new Blob([code], {type: "text/javascript"}));
  new Worker(url);
</script></body></html>"""


@pytest.fixture
def blob_site():
    """A loopback HTTP server for the blob page (routed pages get no Worker responses)."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = BLOB_WORKER_PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.browser
def test_blob_worker_script_is_one_stable_first_party_script(capturer, blob_site, tmp_path):
    from blink_visual.project import Project
    from blink_visual.scan import establish_baseline, scan

    target = {"name": "blob", "url": f"{blob_site}/", "profiles": ["desktop-chrome"]}
    (tmp_path / "blink.yaml").write_text(yaml.safe_dump({"targets": [target]}), "utf-8")
    project = Project.load(tmp_path / "blink.yaml")
    with project.open_store() as store:
        (baseline,) = establish_baseline(project, store, project.config.targets[0], capturer)
        blobs = [s for s in baseline.scripts if s.url and s.url.startswith("blob:")]
        assert len(blobs) == 1, [s.key for s in baseline.scripts]
        assert blobs[0].url.startswith(f"blob:{blob_site}/sha256-")
        assert blobs[0].origin == blob_site  # first-party, like the page that created it
        report = scan(project, store, project.config.targets[0:1], capturer)
        changed = [f for f in report.findings if f.detector in {"scripts", "inventory"}]
        assert not [f for f in changed if f.change_type in {"added", "removed"}], changed


# -- field classification ----------------------------------------------------------------
# WooCommerce's WC_Payment_Gateway_CC::form() markup (names dropped, as in the test gateway).
WOO_CARD_FORM = """<!doctype html><html><body><form class="checkout">
<input id="billing_phone" type="tel" autocomplete="section-billing billing tel">
<input id="g-card-number" type="tel" autocomplete="cc-number" inputmode="numeric">
<input id="g-card-expiry" type="tel" autocomplete="cc-exp">
<input id="g-card-cvc" type="tel" autocomplete="off" maxlength="4">
<input id="mobile" type="tel">
</form></body></html>"""


@pytest.mark.browser
def test_tel_typed_card_fields_are_not_phone_fields(capturer):
    from blink_visual.dataflow.hooks import fields_script

    context = capturer.browser.new_context()
    try:
        page = context.new_page()
        page.route(
            "http://shop.test/",
            lambda r: r.fulfill(body=WOO_CARD_FORM, content_type="text/html"),
        )
        page.goto("http://shop.test/")
        fields = page.evaluate(fields_script(), [])
        kinds = {f["field"].split("#")[-1]: f["kind"] for f in fields}
        by_index = [f["kind"] for f in sorted(fields, key=lambda f: f["index"])]
        assert by_index == ["phone", "pan", "expiry", "cvc", "phone"], kinds
    finally:
        context.close()


# -- harness -----------------------------------------------------------------------------
def _finding(profile, severity, detector, change_type):
    return {
        "profile": profile,
        "severity": severity,
        "detector": detector,
        "change_type": change_type,
        "title": f"{detector}.{change_type}",
    }


def _both(severity, detector, change_type):
    return [_finding(p, severity, detector, change_type) for p in validate.PROFILES]


def test_detection_needs_the_expected_finding_on_every_profile():
    sample = validate.Sample("canary_beacon", 1, 9.0, _both("critical", "dataflow", "exfiltration"))
    assert sample.detected()
    desktop_only = [_finding("desktop-chrome", "critical", "dataflow", "exfiltration")]
    one = validate.Sample("canary_beacon", 1, 9.0, desktop_only)
    assert not one.detected()
    weak = validate.Sample("csp_weakened", 1, 9.0, _both("medium", "headers", "csp_weakened"))
    assert not weak.detected()
    errored = validate.Sample("csp_weakened", 1, 9.0, _both("high", "headers", "csp_weakened"))
    errored.error = "capture failed"
    assert not errored.detected()


def test_posture_findings_are_not_false_positives():
    posture = _both("low", "headers", "header_missing") + _both("low", "scripts", "sri_missing")
    clean = validate.Sample("clean", 1, 9.0, posture)
    noisy = validate.Sample("clean", 2, 9.0, posture + _both("high", "cloaking", "divergence"))
    hit = validate.Sample("form_overlay", 1, 9.0, _both("critical", "forms", "form_added"))
    result = validate.Result(2, "2026-11-29T00:00:00Z", {}, {}, [clean, noisy, hit])
    assert result.false_positives() == [noisy]
    assert result.misses() == []
    problems = validate.check(result)
    assert len(problems) == 1 and "cloaking.divergence" in problems[0]


def test_render_and_json_round_trip(tmp_path):
    samples = [
        validate.Sample("clean", 1, 10.0, _both("low", "headers", "header_missing")),
        validate.Sample("canary_beacon", 1, 12.0, _both("critical", "dataflow", "exfiltration")),
        validate.Sample("csp_weakened", 1, 11.0, []),
    ]
    env = {"blink": "2.6.0", "woocommerce": "11.3.1", "wordpress": "7.1.5"}
    result = validate.Result(1, "2026-11-29T00:00:00Z", env, {"learn_s": 40.0}, samples)
    again = validate.Result.from_json(result.to_json())
    assert again == result
    text = validate.render(result)
    assert text.startswith(validate.START) and text.endswith(validate.END)
    assert "| `clean` | 1 | no false positives |" in text
    assert "| `canary_beacon` | 1 | detected 1/1 |" in text
    assert "detected 0/1 ⚠" in text
    assert "low `headers.header_missing`" in text  # posture, listed apart
    doc = tmp_path / "doc.md"
    doc.write_text(f"# t\n\n{validate.START}\nold\n{validate.END}\n\nafter\n", "utf-8")
    validate.write_doc(result, doc)
    written = doc.read_text("utf-8")
    assert "old" not in written and "detected 1/1" in written and written.endswith("after\n")


def test_validation_doc_has_a_generated_block():
    text = (ROOT / "docs" / "realworld-validation.md").read_text("utf-8")
    assert validate.START in text and validate.END in text


# -- the stack's configuration and fixtures ----------------------------------------------
def test_store_config_is_a_valid_journey_that_never_places_an_order():
    data = yaml.safe_load((STACK / "blink.yaml").read_text("utf-8"))
    config = parse_config(data)
    (target,) = config.targets
    assert not target.test_mode
    assert target.dataflow.enabled
    assert all(step.action != "submit" for step in target.journey)
    assert not any("place_order" in (step.selector or "") for step in target.journey)
    assert target.url.startswith("http://127.0.0.1:")


def test_every_published_port_is_loopback_only():
    compose = yaml.safe_load((STACK / "docker-compose.yml").read_text("utf-8"))
    published = [
        port for service in compose["services"].values() for port in service.get("ports", [])
    ]
    assert published, "the stack publishes the store, cdn and attacker ports"
    for port in published:
        assert str(port).startswith("127.0.0.1:"), port


FIXTURE_JS = STACK / "thirdparty"
FORBIDDEN_JS = [
    r"\.value\b",
    r"FormData",
    r"querySelector",
    r"getElementById",
    r"\.elements\b",
    r"addEventListener",
    r"XMLHttpRequest",
    r"WebSocket",
    r"new\s+Image",
    r"\beval\b",
    r"document\.cookie",
    r"localStorage",
    r"sessionStorage",
]
TRANSMIT_JS = [r"fetch\(", r"sendBeacon", r"\.src\s*=", r"\.submit\(", r"postMessage"]


def _code(path: Path) -> str:
    text = path.read_text("utf-8")
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))


def test_every_stack_script_has_a_safety_policy():
    names = {p.relative_to(FIXTURE_JS).as_posix() for p in FIXTURE_JS.rglob("*.js")}
    assert names == {"cdn/analytics.js", "attacker/widget.js", "attacker/beacon.js"}


@pytest.mark.parametrize("name", ["cdn/analytics.js", "attacker/widget.js"])
def test_inert_stack_scripts_read_and_send_nothing(name):
    code = _code(FIXTURE_JS / name)
    for pattern in FORBIDDEN_JS + TRANSMIT_JS:
        assert not re.search(pattern, code), f"{name} matches {pattern}"


def test_stack_beacon_sends_only_the_harness_constant_to_its_own_origin():
    code = _code(FIXTURE_JS / "attacker" / "beacon.js")
    for pattern in FORBIDDEN_JS:
        assert not re.search(pattern, code), f"beacon.js matches {pattern}"
    # The only input is its own script tag's data-constant attribute (set by the harness).
    assert re.findall(r"dataset\.(\w+)", code) == ["constant"]
    assert "http" not in code  # the sink is new URL("/collect", script.src): its own origin
    assert len(re.findall(r"sendBeacon\(", code)) == 1


MU_PLUGIN = STACK / "mu-plugins" / "blink-lab-tamper.php"
GATEWAY = STACK / "plugins" / "blink-test-gateway" / "blink-test-gateway.php"
PHP_INPUT = re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input")
PHP_NETWORK = re.compile(
    r"wp_remote_|wp_safe_remote_|curl_|fsockopen|file_get_contents\(\s*['\"]http"
)


@pytest.mark.parametrize("path", [MU_PLUGIN, GATEWAY], ids=["mu-plugin", "gateway"])
def test_php_fixtures_read_no_request_input_and_make_no_network_calls(path):
    code = path.read_text("utf-8")
    assert not PHP_INPUT.search(code), "fixtures never read request input"
    assert not PHP_NETWORK.search(code), "fixtures never make network calls"


def test_mu_plugin_only_beacons_a_validated_test_number_to_loopback():
    code = MU_PLUGIN.read_text("utf-8")
    assert "preg_match( '/^411111\\d{10}$/'" in code  # 411111 test range only
    assert "$sum % 10 === 0" in code  # and Luhn-valid
    assert "array( '127.0.0.1', 'localhost' )" in code  # loopback origins only
    assert "'pre_wp_mail', '__return_false'" in code  # the lab never sends mail
    overlay = code[code.index("blink-lab-overlay") :]
    assert 'type="button"' in overlay and 'onsubmit="return false"' in overlay
    assert "name=" not in overlay.split("</form>")[0], "overlay inputs are never submitted"


def test_test_gateway_never_submits_card_inputs_or_accepts_an_order():
    code = GATEWAY.read_text("utf-8")
    assert re.search(r"function field_name\( \$name \) \{\s*return '';", code)
    payment = code[code.index("function process_payment") :]
    assert "'result' => 'failure'" in payment.split("}")[0]
    assert "$_POST" not in code and "get_post_meta" not in code


def test_wpcli_scenarios_match_the_mu_plugin_and_harness():
    shell = (STACK / "wpcli.sh").read_text("utf-8")
    listed = re.search(r'^SCENARIOS="([^"]+)"', shell, re.MULTILINE).group(1).split()
    php = re.search(r"BLINK_LAB_SCENARIOS = array\(([^)]*)\)", MU_PLUGIN.read_text("utf-8"))
    in_php = re.findall(r"'(\w+)'", php.group(1))
    assert listed == in_php == ["clean", *validate.SCENARIOS]
    assert set(validate.EXPECTED) == set(validate.SCENARIOS)


def test_harness_results_json_shape(tmp_path):
    sample = validate.Sample("clean", 1, 1.0)
    data = json.loads(validate.Result(1, "t", {}, {}, [sample]).to_json())
    assert set(data) == {"n", "started_at", "environment", "setup", "samples"}
