"""Phase 18: the Reporting API collector, report parsing and real-user findings (no browser)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from helpers import PAGE, script, snapshot
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from blink_visual.capture.models import RequestRecord
from blink_visual.cli import main
from blink_visual.findings import Severity
from blink_visual.inventory import Inventory, approve, entry_for
from blink_visual.project import Project
from blink_visual.rules import RuleEngine
from blink_visual.rum import (
    MAX_BODY_BYTES,
    MAX_FIELD,
    ReportRejected,
    RumReport,
    clean_url,
    parse_reports,
)
from blink_visual.rum.collector import TokenBucket
from blink_visual.rum.findings import rum_findings
from blink_visual.rum.store import dropped, recent, record_reports

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from blink_visual.rum.collector import create_collector_app  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures" / "reports"
REPORTS = "application/reports+json"
LEGACY = "application/csp-report"
EMPTY_SHA256 = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
OTHER_SHA256 = "sha256-" + "A" * 43 + "="


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


# -- contract: hand-written payloads from the specs -----------------------------------------


def test_reporting_api_violations():
    reports, ignored = parse_reports(REPORTS, _fixture("violation.reports.json"))
    assert ignored == 0
    assert reports == [
        RumReport(
            kind="csp-violation",
            document="https://shop.example/checkout",
            directive="connect-src",
            blocked="https://collect.evil.example/c",
            source="https://shop.example/static/app.js",
            disposition="report",
        ),
        RumReport(
            kind="csp-violation",
            document="https://shop.example/checkout",
            directive="script-src-elem",
            blocked="https://cdn.unknown.example/lib/x.js",
            disposition="enforce",
        ),
    ]


def test_csp_hash_reports_keep_scripts_only():
    reports, ignored = parse_reports(REPORTS + "; charset=utf-8", _fixture("hash.reports.json"))
    assert ignored == 1  # the stylesheet
    assert reports == [
        RumReport(
            kind="csp-hash",
            document="https://shop.example/checkout",
            source="https://cdn.example/lib/widget.js",
            hash=EMPTY_SHA256,
        )
    ]


def test_legacy_csp_report():
    (report,), ignored = parse_reports(LEGACY, _fixture("legacy.csp-report.json"))
    assert ignored == 0
    assert report == RumReport(
        kind="csp-violation",
        document="https://shop.example/checkout",
        directive="script-src-elem",
        blocked="inline",
        source="https://shop.example/checkout",
        disposition="report",
    )


def test_unknown_and_malformed_entries_are_ignored():
    reports, ignored = parse_reports(REPORTS, _fixture("mixed.reports.json"))
    assert ignored == 5
    assert [(r.directive, r.blocked) for r in reports] == [
        ("form-action", "https://pay.evil.example/submit")
    ]


@pytest.mark.parametrize(
    ("content_type", "body", "status"),
    [
        ("text/plain", b"[]", 415),
        (REPORTS, b"{nope", 400),
        (REPORTS, b'{"not": "a list"}', 400),
        (REPORTS, b"\xff\xfe", 400),
        (REPORTS, json.dumps([{}] * 101).encode(), 413),
        (REPORTS, b" " * (MAX_BODY_BYTES + 1), 413),
    ],
)
def test_unusable_requests_are_rejected(content_type, body, status):
    with pytest.raises(ReportRejected) as info:
        parse_reports(content_type, body)
    assert info.value.status == status


def test_clean_url_drops_queries_and_odd_schemes():
    assert clean_url("https://a.example:8443/p/q?x=1#f") == "https://a.example:8443/p/q"
    assert clean_url("HTTPS://A.example") == "https://a.example/"
    assert clean_url("inline") == "inline"
    assert clean_url("chrome-extension://abc/x.js") == ""
    assert clean_url("javascript:alert(1)") == ""
    assert clean_url("http://[::1]:99999/") == ""
    assert clean_url(42) == ""


# -- fuzzing ----------------------------------------------------------------------------------

JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=80),
    lambda children: (
        st.lists(children, max_size=6)
        | st.dictionaries(
            st.sampled_from(
                [
                    "type",
                    "body",
                    "documentURL",
                    "blockedURL",
                    "effectiveDirective",
                    "sourceFile",
                    "subresourceURL",
                    "hash",
                    "destination",
                    "csp-report",
                    "document-uri",
                    "blocked-uri",
                    "violated-directive",
                    "disposition",
                    "x",
                ]
            ),
            children,
            max_size=8,
        )
    ),
    max_leaves=40,
)
REPORT_TYPES = st.sampled_from(["csp-violation", "csp-hash", "deprecation", 7])


@st.composite
def report_like(draw):
    body = draw(
        st.dictionaries(
            st.sampled_from(
                [
                    "documentURL",
                    "blockedURL",
                    "effectiveDirective",
                    "sourceFile",
                    "subresourceURL",
                    "hash",
                    "destination",
                    "disposition",
                ]
            ),
            st.text(max_size=3000)
            | st.sampled_from(
                [
                    "https://shop.example/checkout?a=1",
                    "inline",
                    "connect-src",
                    EMPTY_SHA256,
                    "script",
                ]
            ),
            max_size=8,
        )
    )
    return {"type": draw(REPORT_TYPES), "body": body}


def _check(reports: list[RumReport]) -> None:
    for report in reports:
        assert report.kind in {"csp-violation", "csp-hash"}
        for value in report.key:
            assert isinstance(value, str) and len(value) <= MAX_FIELD
        for url in (report.document, report.blocked, report.source):
            assert "?" not in url and "#" not in url


@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
@given(data=JSON)
def test_parser_never_crashes_on_arbitrary_json(data):
    body = json.dumps(data).encode()
    for content_type in (REPORTS, LEGACY):
        try:
            reports, ignored = parse_reports(content_type, body)
        except ReportRejected as exc:
            statuses = {400, 413, 415}
            assert exc.status in statuses  # noqa: PT017
            continue
        assert ignored >= 0
        _check(reports)


@settings(max_examples=200)
@given(entries=st.lists(report_like(), max_size=20))
def test_parser_bounds_report_like_input(entries):
    reports, ignored = parse_reports(REPORTS, json.dumps(entries).encode())
    assert len(reports) + ignored == len(entries)
    _check(reports)


@settings(max_examples=100)
@given(raw=st.binary(max_size=2048))
def test_parser_rejects_or_parses_arbitrary_bytes(raw):
    try:
        reports, _ = parse_reports(REPORTS, raw)
    except ReportRejected:
        return
    _check(reports)


# -- abuse controls ---------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_token_bucket_refills_over_time():
    clock = Clock()
    bucket = TokenBucket(60, 3, clock=clock)
    assert [bucket.allow("a") for _ in range(4)] == [True, True, True, False]
    assert bucket.allow("b")
    clock.now = 1.0  # 60/min = one token per second
    assert bucket.allow("a") and not bucket.allow("a")


@pytest.fixture
def project(tmp_path):
    config = {
        "targets": [{"name": "checkout", "url": "https://shop.example/checkout"}],
        "collect": {
            "burst_per_ip": 5,
            "rate_per_ip": 60,
            "burst_per_target": 8,
            "rate_per_target": 0.01,
            "max_unique_per_target": 10,
            "allowed_origins": ["https://www.shop.example/anything"],
        },
    }
    (tmp_path / "blink.yaml").write_text(yaml.safe_dump(config), "utf-8")
    return Project.load(tmp_path / "blink.yaml")


@pytest.fixture
def collector(project):
    with project.open_store() as store:
        clock = Clock()
        client = TestClient(create_collector_app(project, store, clock=clock))
        yield client, store, clock


def _violation(blocked: str, document: str = "https://shop.example/checkout") -> bytes:
    return json.dumps(
        [
            {
                "type": "csp-violation",
                "body": {
                    "documentURL": document,
                    "effectiveDirective": "connect-src",
                    "blockedURL": blocked,
                },
            }
        ]
    ).encode()


def _post(client, body, content_type=REPORTS, target="checkout", ip=None):
    headers = {"content-type": content_type}
    if ip:
        headers["x-forwarded-for"] = ip
    return client.post(f"/r/{target}", content=body, headers=headers)


def test_collector_accepts_and_rolls_up(collector):
    client, store, _ = collector
    for _ in range(3):
        response = _post(client, _violation("https://evil.example/c?x=1"))
        assert response.status_code == 204
        assert response.content == b""
        assert response.headers["access-control-allow-origin"] == "*"
    (row,) = recent(store, "checkout", days=1)
    assert (row["blocked"], row["count"]) == ("https://evil.example/c", 3)
    assert _post(client, _fixture("legacy.csp-report.json"), LEGACY).status_code == 204


def test_collector_rejections(collector):
    client, store, _ = collector
    assert _post(client, _violation("https://e.example/"), target="nope").status_code == 404
    assert _post(client, b"[]", "text/html").status_code == 415
    response = _post(client, b"{oops")
    assert response.status_code == 400
    assert "oops" not in response.text  # nothing from the request is reflected
    assert dropped(store, "checkout", days=1) == {"invalid": 2}


def test_collector_size_cap(collector):
    client, store, _ = collector
    big = b"[" + b" " * MAX_BODY_BYTES + b"]"
    assert _post(client, big).status_code == 413

    def chunks():
        for _ in range(80):
            yield b" " * 1024

    response = client.post(
        "/r/checkout", content=chunks(), headers={"content-type": REPORTS}
    )  # streamed, no Content-Length
    assert response.status_code == 413
    assert dropped(store, "checkout", days=1)["too_large"] == 2


def test_collector_rate_limits_per_ip_and_target(collector):
    client, store, clock = collector
    body = _violation("https://a.example/")
    assert [_post(client, body).status_code for _ in range(6)] == [204] * 5 + [429]
    clock.now += 10  # the IP bucket (60/min) refills; the target bucket (8 burst) barely does
    assert [_post(client, body).status_code for _ in range(4)] == [204] * 3 + [429]
    assert dropped(store, "checkout", days=1) == {"rate_ip": 1, "rate_target": 1}


def test_collector_origin_allowlist_and_quota(collector):
    client, store, _ = collector
    foreign = _violation("https://a.example/", document="https://elsewhere.example/checkout")
    assert _post(client, foreign).status_code == 204  # accepted on the wire, not stored
    www = _violation("https://b.example/", document="https://www.shop.example/checkout")
    assert _post(client, www).status_code == 204
    assert [r["blocked"] for r in recent(store, "checkout", days=1)] == ["https://b.example/"]
    assert dropped(store, "checkout", days=1) == {"origin": 1}
    stored, over = record_reports(
        store,
        "checkout",
        [
            RumReport(
                "csp-violation", "https://shop.example/checkout", "img-src", f"https://{i}.x/"
            )
            for i in range(20)
        ],
        max_unique=10,
    )
    assert (stored, over) == (9, 11)
    assert len(recent(store, "checkout", days=1)) == 10
    assert dropped(store, "checkout", days=1)["quota"] == 11


def test_collector_preflight_and_health(collector):
    client, _, _ = collector
    response = client.options("/r/checkout")
    assert response.status_code == 204
    assert "POST" in response.headers["access-control-allow-methods"]
    assert client.options("/r/unknown").status_code == 404
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/docs").status_code == 404


# -- real-user findings -----------------------------------------------------------------------


def _rows(store, *reports):
    record_reports(store, "checkout", reports, max_unique=1000)


def test_rum_findings(tmp_path):
    from blink_visual.config import TargetConfig
    from blink_visual.store import Store

    target = TargetConfig(name="checkout", url=PAGE)
    widget_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    baseline = snapshot(
        scripts=(
            script("https://shop.example/app.js", "sha384-APP"),
            script("https://cdn.example/w.js?v=1", "sha384-W", sha256=widget_sha),
        ),
        requests=(RequestRecord("https://api.psp.example/tokens", "POST", "fetch"),),
    )
    doc = PAGE
    with Store(tmp_path / ".blink") as store:
        _rows(
            store,
            RumReport("csp-violation", doc, "connect-src", "https://evil.example/c"),
            RumReport("csp-violation", doc, "connect-src", "https://api.psp.example/tokens"),
            RumReport("csp-violation", doc, "form-action", "https://pay.evil.example/x"),
            RumReport("csp-violation", doc, "img-src", "https://pixel.example/p.gif"),
            RumReport("csp-violation", doc, "script-src-elem", "inline"),
            RumReport("csp-violation", doc, "script-src-elem", "https://cdn.example/w.js"),
            RumReport("csp-violation", doc, "script-src-elem", "https://bad.example/s.js"),
            RumReport("csp-hash", doc, source="https://cdn.example/w.js", hash=EMPTY_SHA256),
            RumReport(
                "csp-hash",
                doc,
                source="https://shop.example/app.js",
                hash="sha256-" + "A" * 43 + "=",
            ),
            RumReport("csp-hash", doc, source="https://cdn.example/new.js", hash=EMPTY_SHA256),
        )
        found = RuleEngine().grade_all(rum_findings(store, target, [baseline], days=7))
        graded = {(f.change_type, f.subject): f.severity for f in found}
        assert graded == {
            ("new_destination", "connect-src:https://evil.example"): Severity.HIGH,
            ("new_destination", "form-action:https://pay.evil.example"): Severity.CRITICAL,
            ("new_destination", "img-src:https://pixel.example"): Severity.MEDIUM,
            ("script_unknown", "script:https://bad.example/s.js"): Severity.HIGH,
            ("script_unknown", "script:https://cdn.example/new.js"): Severity.HIGH,
        }
        # The app.js hash can't be compared: the baseline has no sha256 for it.
        assert all(f.profile == "real-users" and f.detector == "rum" for f in found)

        changed = snapshot(
            scripts=(script("https://cdn.example/w.js", "sha384-W", sha256="00" * 32),),
        )
        mismatch = rum_findings(store, target, [changed], days=7)
        (hash_finding,) = [f for f in mismatch if f.change_type == "hash_mismatch"]
        assert RuleEngine().grade(hash_finding).severity == Severity.CRITICAL
        assert hash_finding.evidence["reported"] == EMPTY_SHA256

        entry = approve(
            entry_for(script("https://cdn.example/w.js", "sha384-W"), PAGE),
            justification="PSP widget",
            owner="web",
            approved_by="alice",
            dynamic=True,
        )
        silenced = rum_findings(
            store, target, [changed], days=7, inventory=Inventory(scripts=[entry])
        )
        assert not [f for f in silenced if f.change_type == "hash_mismatch"]


def test_no_reports_no_findings(tmp_path):
    from blink_visual.config import TargetConfig
    from blink_visual.store import Store

    with Store(tmp_path / ".blink") as store:
        assert rum_findings(store, TargetConfig(name="c", url=PAGE), [], days=7) == []


# -- commands -----------------------------------------------------------------------------------


def test_collect_snippet(project, capsys, tmp_path):
    policy = tmp_path / "policy.txt"
    policy.write_text("script-src 'self' https://cdn.example;\nconnect-src 'self'", "utf-8")
    args = ["collect", "snippet", "checkout", "-c", str(project.config_path)]
    args += ["--policy", str(policy)]
    assert main(args) == 2  # no collector URL
    assert "collect.public_url" in capsys.readouterr().err
    assert main([*args, "--endpoint", "https://reports.shop.example"]) == 0
    out = capsys.readouterr().out
    assert 'Reporting-Endpoints: blink="https://reports.shop.example/r/checkout"' in out
    assert (
        "Content-Security-Policy-Report-Only: script-src 'self' https://cdn.example "
        "'report-sha256'; connect-src 'self'; report-uri https://reports.shop.example/r/checkout;"
        " report-to blink"
    ) in out


def test_simulate_needs_a_policy_source(project, capsys):
    code = main(["csp", "simulate", "checkout", "-c", str(project.config_path)])
    assert code == 2
    assert "no inventory" in capsys.readouterr().err


def test_collect_config_validation(tmp_path):
    from pydantic import ValidationError

    from blink_visual.config import CollectConfig

    assert CollectConfig(public_url="https://r.example/").public_url == "https://r.example"
    assert CollectConfig(allowed_origins=["https://w.example/x"]).allowed_origins == [
        "https://w.example"
    ]
    with pytest.raises(ValidationError):
        CollectConfig(rate_per_ip=0)
