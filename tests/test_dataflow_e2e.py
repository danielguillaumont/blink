"""Phase 16 acceptance against the localhost lab: canary tracing and field-access attribution.

The harness controls the canary: the capturer's canary factory returns a known per-test
canary, and the lab receives its PAN as a query parameter (the only way a fixture may send a
canary-shaped value). Each canary scenario must produce its dataflow detector, and ``clean``
and every v2.0 scenario must produce none.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
import yaml

from blink_visual.canary import Canary
from blink_visual.dataflow.hooks import hooks_script
from blink_visual.findings import Severity
from blink_visual.lab import lab_target
from blink_visual.lab.scenarios import DATAFLOW_SCENARIOS, V2_0_SCENARIOS
from blink_visual.project import Project
from blink_visual.scan import establish_baseline, scan

pytestmark = [pytest.mark.browser, pytest.mark.integration]

PROFILES = ["desktop-chrome", "mobile-safari-ish"]
EXPECTED = {
    "canary_beacon_base64": {"exfiltration"},
    "canary_ws_hex": {"exfiltration"},
    "field_read_only": {"field_read"},
    "correlated_read_and_beacon": {"field_read", "correlated"},
}


@pytest.fixture(scope="module")
def canary():
    return Canary.generate()


@pytest.fixture(scope="module")
def traced(lab, capturer, canary, tmp_path_factory):
    original = capturer.canary_factory
    capturer.canary_factory = lambda: canary
    lab.set_scenario("clean", canary=canary.pan)
    root = tmp_path_factory.mktemp("dataflow")
    target = {**lab_target(lab.checkout_url), "dataflow": {"enabled": True, "observe_ms": 1200}}
    (root / "blink.yaml").write_text(yaml.safe_dump({"targets": [target]}), encoding="utf-8")
    project = Project.load(root / "blink.yaml")
    try:
        with project.open_store() as store:
            establish_baseline(project, store, project.config.targets[0], capturer)
            yield project, store, project.config.targets[0], capturer
    finally:
        capturer.canary_factory = original
        lab.set_scenario("clean")


def _scan(traced, lab, canary, scenario, profile):
    project, store, target, capturer = traced
    lab.set_scenario(scenario, canary=canary.pan)
    try:
        report = scan(project, store, [target], capturer, profiles=[profile])
    finally:
        lab.set_scenario("clean", canary=canary.pan)
    (result,) = report.results
    assert result.status == "ok", result.error
    snapshot = store.load_snapshot(result.current_snapshot)
    return report, snapshot


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("scenario", DATAFLOW_SCENARIOS)
def test_canary_scenarios(traced, lab, canary, scenario, profile):
    report, snap = _scan(traced, lab, canary, scenario, profile)
    found = {f.change_type: f for f in report.findings if f.detector == "dataflow"}
    detail = "\n".join(
        f"{f.severity.label} {f.detector}.{f.change_type} {f.title}" for f in report.findings
    )
    assert set(found) == EXPECTED[scenario], detail
    assert snap.dataflow is not None
    assert set(snap.dataflow.filled) >= {"pan", "cvc", "expiry", "cardholder"}
    if scenario == "canary_beacon_base64":
        finding = found["exfiltration"]
        assert finding.severity == Severity.CRITICAL
        assert finding.evidence["script"].endswith("/lib/beacon.js")
        assert finding.evidence["matches"][0]["chain"] == ["base64"]
        assert finding.evidence["matches"][0]["location"] == "body"
    elif scenario == "canary_ws_hex":
        finding = found["exfiltration"]
        assert finding.evidence["matches"][0]["chain"] == ["hex"]
        assert finding.evidence["matches"][0]["location"] == "websocket"
        assert finding.evidence["script"].endswith("/lib/socket.js")
    elif scenario == "field_read_only":
        finding = found["field_read"]
        assert finding.severity == Severity.HIGH
        assert finding.evidence["script"].endswith("/lib/reader.js")
        assert finding.attributes["confidence"] == "high"
    else:
        assert found["correlated"].severity == Severity.HIGH
        assert found["correlated"].evidence["reader"].endswith("/lib/reader.js")
        assert found["correlated"].evidence["sender"].endswith("/lib/ping.js")
    # Neither values nor the canary are ever stored in the snapshot.
    stored = json.dumps(snap.dataflow.__dict__, default=str)
    for value in (canary.pan, canary.email, canary.name):
        assert value not in stored


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("scenario", V2_0_SCENARIOS)
def test_v2_scenarios_have_no_dataflow_findings(traced, lab, canary, scenario, profile):
    report, snap = _scan(traced, lab, canary, scenario, profile)
    dataflow = [f for f in report.findings if f.detector == "dataflow"]
    assert dataflow == [], [f.title for f in dataflow]
    assert snap.dataflow is not None and snap.dataflow.reads == ()
    if scenario in {"clean", "noise_only"}:
        assert [f for f in report.findings if f.severity >= Severity.LOW] == []


def test_approving_the_reader_and_destination_silences_findings(traced, lab, canary, tmp_path):
    from blink_visual.inventory import Inventory, InventoryEntry, approve, save_inventory

    project = traced[0]
    cdn = lab.state.cdn_origin
    entries = [
        approve(
            InventoryEntry(id=name, type="third-party", url=f"{cdn}/lib/{name}.js"),
            justification="lab",
            owner="qa",
            approved_by="tester",
            reads_payment_fields=name == "reader",
            data_destinations=[lab.state.sink_origin] if name == "beacon" else None,
        )
        for name in ("reader", "beacon")
    ]
    save_inventory(project.inventory_path, Inventory(scripts=entries))
    try:
        for scenario in ("field_read_only", "canary_beacon_base64"):
            report, _snap = _scan(traced, lab, canary, scenario, "desktop-chrome")
            assert [f for f in report.findings if f.detector == "dataflow"] == [], scenario
    finally:
        project.inventory_path.unlink()


# --- the hooks themselves ------------------------------------------------------------------


HOOKED_PAGE = """<!doctype html><html><body>
<form id="f"><input id="cc" name="cardnumber" autocomplete="cc-number">
<input name="email" type="email"><input name="note"></form>
<script src="https://lab.test/reader.js"></script>
</body></html>"""
READER = """
document.getElementById('cc').value;
new FormData(document.getElementById('f'));
document.querySelector('[name=note]').value;
eval("document.getElementById('cc').value");
fetch('https://dest.test/a?x=1').catch(() => {});
navigator.sendBeacon('https://dest.test/b', 'x');
const x = new XMLHttpRequest(); x.open('POST', 'https://dest.test/c'); x.send('x');
new Image().src = 'https://dest.test/d?q=1';
const s = document.createElement('script'); s.setAttribute('src', 'https://dest.test/e.js');
try { new WebSocket('wss://dest.test/f').send('x'); } catch (e) {}
window.postMessage('x', '*');
window.__toString = fetch.toString();
window.__keys = Object.keys(window).filter((k) => k.startsWith('__b')).length;
"""


def test_hooks_record_reads_and_sends_with_callers(capturer):
    context = capturer.browser.new_context()
    try:
        context.add_init_script(hooks_script("__btest", [("[name=note]", "address")]))
        page = context.new_page()
        page.route(
            "https://lab.test/reader.js",
            lambda route: route.fulfill(body=READER, content_type="application/javascript"),
        )
        page.route("https://dest.test/**", lambda route: route.fulfill(status=204))
        page.route(
            "https://lab.test/",
            lambda route: route.fulfill(body=HOOKED_PAGE, content_type="text/html"),
        )
        page.goto("https://lab.test/")
        page.wait_for_timeout(300)
        log = json.loads(page.evaluate("() => window.__btest()"))
        reads = {(r["kind"], r["via"], r["evaluated"]) for r in log["reads"]}
        assert ("pan", "value", False) in reads
        assert ("pan", "FormData", False) in reads
        assert ("email", "FormData", False) in reads
        assert ("address", "value", False) in reads  # a configured extra field
        assert ("pan", "value", True) in reads  # eval'd code, attributed to its evaluator
        assert all(r["scripts"] == ["https://lab.test/reader.js"] for r in log["reads"])
        apis = {s["api"]: s for s in log["sends"]}
        assert set(apis) >= {
            "fetch",
            "sendBeacon",
            "xhr",
            "img.src",
            "script.src",
            "websocket",
            "postMessage",
        }
        assert apis["fetch"]["url"] == "https://dest.test/a?x=1"
        assert apis["fetch"]["scripts"] == ["https://lab.test/reader.js"]
        assert "[native code]" in page.evaluate("() => window.__toString")
        assert page.evaluate("() => window.__keys") == 0
        assert "value" not in json.dumps(log["reads"]).replace('"via": "value"', "")
    finally:
        context.close()


def test_lab_journey_with_dataflow_sends_canary_only_to_self(lab, capturer, canary, tmp_path):
    from blink_visual.lab import lab_journey_target

    original = capturer.canary_factory
    capturer.canary_factory = lambda: replace(canary)
    lab.set_scenario("clean")
    target = {
        **lab_journey_target(lab.shop_origin),
        "dataflow": {"enabled": True, "observe_ms": 300},
    }
    (tmp_path / "blink.yaml").write_text(yaml.safe_dump({"targets": [target]}), "utf-8")
    project = Project.load(tmp_path / "blink.yaml")
    try:
        with project.open_store() as store:
            t = project.config.targets[0]
            establish_baseline(project, store, t, capturer, profiles=["desktop-chrome"])
            report = scan(project, store, [t], capturer, profiles=["desktop-chrome"])
            snap = store.load_snapshot(report.results[0].current_snapshot)
    finally:
        capturer.canary_factory = original
    # The guest-details step posts the canary name to the shop itself: approved as 'self'.
    assert any(m.field == "name" and m.origin == lab.shop_origin for m in snap.dataflow.matches)
    assert [f for f in report.findings if f.detector == "dataflow"] == []


def test_dashboard_dataflow_tab(traced, lab, canary):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from blink_visual.server import create_app

    report, _snap = _scan(traced, lab, canary, "canary_beacon_base64", "desktop-chrome")
    project = traced[0]
    client = TestClient(create_app(project, token="t" * 32))
    page = client.get(f"/runs/{report.run_id}/dataflow")
    assert page.status_code == 200
    assert "<svg" in page.text and "canary base64" in page.text
    assert "/lib/beacon.js" in page.text
    assert canary.pan not in page.text
    assert f'href="/runs/{report.run_id}/dataflow"' in client.get(f"/runs/{report.run_id}").text
    data = client.get(f"/api/runs/{report.run_id}/dataflow").json()
    (section,) = data["sections"]
    assert section["record"]["matches"][0]["chain"] == ["base64"]
