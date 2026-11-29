"""Phase 18 end to end: real Chromium sends CSP reports from the lab checkout to a local
``blink collect``, and Blink turns them into findings. Also ``blink csp simulate``.

Everything is on loopback: the lab, the collector and the browser.
"""

from __future__ import annotations

import time

import pytest
import yaml

from blink_visual.cli import main
from blink_visual.findings import Severity
from blink_visual.lab import lab_target
from blink_visual.project import Project
from blink_visual.rum.store import recent
from blink_visual.scan import establish_baseline, scan

pytestmark = [pytest.mark.browser, pytest.mark.integration]
pytest.importorskip("fastapi")

PROFILE = "desktop-chrome"


@pytest.fixture
def collecting(lab, tmp_path):
    from blink_visual.rum.server import CollectorServer

    (tmp_path / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [{**lab_target(lab.checkout_url), "profiles": [PROFILE]}]}),
        encoding="utf-8",
    )
    project = Project.load(tmp_path / "blink.yaml")
    target = project.config.targets[0]
    with project.open_store() as store, CollectorServer(project, store) as collector:
        yield project, store, target, collector
    lab.set_reporting(None)
    lab.set_scenario("clean")


def _visit(capturer, url: str, *, args: tuple[str, ...] = (), hold_ms: int = 500) -> None:
    """A customer's visit: a plain browser page, not a Blink capture. With ``args``, a separate
    browser; it stays on the page for ``hold_ms``, then navigates away and closes the page, which
    gives queued reports every chance to be flushed."""
    if args:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(args=list(args))
            page = browser.new_page()
            page.goto(url, wait_until="load")
            page.wait_for_timeout(hold_ms)
            page.goto("about:blank")
            page.wait_for_timeout(1000)
            page.close()
            browser.close()
        return
    context = capturer.browser.new_context()
    try:
        page = context.new_page()
        page.goto(url, wait_until="load")
        page.wait_for_timeout(500)
    finally:
        context.close()


def _wait_for(store, target: str, kind: str, seconds: float) -> list[dict]:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        rows = [r for r in recent(store, target, days=1) if r["kind"] == kind]
        if rows:
            return rows
        time.sleep(0.25)
    return []


def test_real_browser_reports_become_findings(lab, capturer, collecting):
    project, store, target, collector = collecting
    lab.set_reporting(collector.endpoint(target.name), "uri")
    lab.set_scenario("clean")
    establish_baseline(project, store, target, capturer, reason="clean")

    # A customer gets the beacon to a new origin; the scanner, later, sees a clean page.
    lab.set_scenario("new_beacon_destination")
    _visit(capturer, lab.checkout_url)
    rows = _wait_for(store, target.name, "csp-violation", 10)
    assert any(r["directive"] == "connect-src" for r in rows), rows
    lab.set_scenario("clean")

    report = scan(project, store, [target], capturer)
    rum = [f for f in report.findings if f.detector == "rum"]
    (finding,) = rum
    assert finding.change_type == "new_destination"
    sink = lab.state.sink_origin
    assert finding.subject == f"connect-src:{sink}"
    assert finding.severity == Severity.HIGH
    assert finding.profile == "real-users"
    assert finding.evidence["documents"] == [lab.checkout_url]
    # Per profile, the page itself is clean now.
    assert [f for f in report.findings if f.detector != "rum" and f.severity >= Severity.LOW] == []
    assert report.exit_code == 1

    from datetime import UTC, datetime, timedelta

    from blink_visual.report import Period, build_report, render_html

    now = datetime.now(UTC)
    period = Period(now - timedelta(days=1), now + timedelta(minutes=1))
    html = render_html(build_report(project, store, period=period))
    assert "Real-user telemetry" in html and sink in html


# Reporting API (report-to) uploads. Retried in Phase 23 (docs/review-2026-11.md): through CDP
# (Network.enableReportingApi) the bundled Chromium 159 *generates* csp-violation and csp-hash
# reports for the lab's Reporting-Endpoints header, then cycles them between Queued and
# Pending with zero completed attempts and never sends a request, not even a CORS preflight.
# That held in every combination tried: headless shell, new headless (channel="chromium") and
# headed; --short-reporting-delay; 8 s holds, navigating away and closing the page; http and
# self-signed https endpoints; same-origin and cross-origin endpoints; Reporting-Endpoints and
# the older Report-To header; an http and an https document. Headed mode under xvfb therefore
# can't help, so delivery stays xfail and test_chromium_generates_reporting_api_reports covers
# everything up to the upload.
DELIVERY_XFAIL = (
    "Chromium 159 queues Reporting API reports but never uploads them in this environment "
    "(any headless or headed mode, http or https, same- or cross-origin); see "
    "docs/review-2026-11.md. Legacy report-uri delivery and both formats' parsing are covered"
)


@pytest.mark.xfail(reason=DELIVERY_XFAIL, strict=False)
def test_reporting_api_delivery(lab, capturer, collecting):
    _project, store, target, collector = collecting
    lab.set_reporting(collector.endpoint(target.name), "to")
    lab.set_scenario("new_beacon_destination")
    _visit(capturer, lab.checkout_url, args=("--short-reporting-delay",), hold_ms=8000)
    assert _wait_for(store, target.name, "csp-violation", 15)


@pytest.mark.xfail(reason=DELIVERY_XFAIL, strict=False)
def test_csp_hash_reports(lab, capturer, collecting):
    _project, store, target, collector = collecting
    lab.set_reporting(collector.endpoint(target.name), "to")
    _visit(capturer, lab.checkout_url, args=("--short-reporting-delay",), hold_ms=8000)
    rows = _wait_for(store, target.name, "csp-hash", 15)
    assert any(r["source"].endswith("/static/app.js") for r in rows)


def test_chromium_generates_reporting_api_reports(lab, capturer, collecting):
    """The lab's Reporting-Endpoints + report-to policy makes Chromium queue both report types
    for the collector's endpoint group (what the delivery tests above can't observe)."""
    _project, _store, target, collector = collecting
    lab.set_reporting(collector.endpoint(target.name), "to")
    lab.set_scenario("new_beacon_destination")
    context = capturer.browser.new_context()
    reports: list[dict] = []
    try:
        page = context.new_page()
        cdp = context.new_cdp_session(page)
        cdp.on("Network.reportingApiReportAdded", lambda event: reports.append(event["report"]))
        cdp.send("Network.enable")
        cdp.send("Network.enableReportingApi", {"enable": True})
        page.goto(lab.checkout_url, wait_until="load")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and {"csp-violation", "csp-hash"} - {
            r["type"] for r in reports
        }:
            page.wait_for_timeout(250)
    finally:
        context.close()
    assert {r["type"] for r in reports} >= {"csp-violation", "csp-hash"}, reports
    assert {r["destination"] for r in reports} == {"blink"}
    violation = next(r for r in reports if r["type"] == "csp-violation")
    assert violation["body"]["effectiveDirective"] == "connect-src"
    assert violation["initiatorUrl"] == lab.checkout_url
    hashes = [r["body"] for r in reports if r["type"] == "csp-hash"]
    assert any(str(h.get("hash", "")).startswith("sha256-") for h in hashes), hashes


def test_csp_simulate_catches_a_blocked_inline_script(clean_lab, capturer, tmp_path, capsys):
    from blink_visual.csp_simulate import simulate

    (tmp_path / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [lab_target(clean_lab.checkout_url)]}), encoding="utf-8"
    )
    project = Project.load(tmp_path / "blink.yaml")
    target = project.config.targets[0]
    cdn = clean_lab.state.cdn_origin
    strict = f"script-src 'self' {cdn}; connect-src 'self'"
    with project.open_store() as store:
        result, snap = simulate(
            target, PROFILE, project.config.profile(PROFILE), capturer, store, strict
        )
    blocked = {(v.directive, v.blocked) for v in result.would_block}
    assert ("script-src-elem", "inline") in blocked  # the lab's inline config script
    assert all(v.document == clean_lab.checkout_url for v in result.would_block)
    assert snap.id == result.snapshot_id
    assert capturer.context_hooks == []

    # The lab's own policy allows the inline script by hash: nothing would be blocked.
    from blink_visual.lab.app import _csp

    own = _csp(clean_lab.state, "clean")
    with project.open_store() as store:
        allowed, _ = simulate(
            target, PROFILE, project.config.profile(PROFILE), capturer, store, own
        )
    assert allowed.would_block == []

    policy = tmp_path / "policy.txt"
    policy.write_text(strict, "utf-8")
    header = tmp_path / "header.txt"
    args = ["csp", "simulate", target.name, "-c", str(project.config_path)]
    code = main([*args, "--policy", str(policy), "--write-header", str(header)])
    assert code == 1
    out = capsys.readouterr().out
    assert "would be blocked" in out and "inline" in out
    assert header.read_text("utf-8").startswith("Content-Security-Policy-Report-Only: script-src")
