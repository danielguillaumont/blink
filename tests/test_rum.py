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


def _dropped(client, store) -> dict[str, int]:
    client.app.state.flush()
    return dropped(store, "checkout", days=1)


def test_collector_rejections(collector):
    client, store, _ = collector
    assert _post(client, _violation("https://e.example/"), target="nope").status_code == 404
    response = _post(client, b"[]", "text/x-evil-marker")
    assert response.status_code == 415
    assert "evil-marker" not in response.text  # not even the content type is echoed
    response = _post(client, b"{oops")
    assert response.status_code == 400
    assert "oops" not in response.text  # nothing from the request is reflected
    assert _dropped(client, store) == {"invalid": 2}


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
    assert _dropped(client, store)["too_large"] == 2


def test_collector_rate_limits_per_ip_and_target(collector):
    client, store, clock = collector
    body = _violation("https://a.example/")
    assert [_post(client, body).status_code for _ in range(6)] == [204] * 5 + [429]
    clock.now += 10  # the IP bucket (60/min) refills; the target bucket (8 burst) barely does
    assert [_post(client, body).status_code for _ in range(4)] == [204] * 3 + [429]
    assert _dropped(client, store) == {"rate_ip": 1, "rate_target": 1}


def test_collector_origin_allowlist_and_quota(collector):
    client, store, _ = collector
    foreign = _violation("https://a.example/", document="https://elsewhere.example/checkout")
    assert _post(client, foreign).status_code == 204  # accepted on the wire, not stored
    www = _violation("https://b.example/", document="https://www.shop.example/checkout")
    assert _post(client, www).status_code == 204
    assert [r["blocked"] for r in recent(store, "checkout", days=1)] == ["https://b.example/"]
    assert _dropped(client, store) == {"origin": 1}
    stored, over = record_reports(
        store,
        "checkout",
        [
            RumReport(
                "csp-violation", "https://shop.example/checkout", "img-src", f"https://x.y/{i}"
            )
            for i in range(20)
        ],
        max_unique=10,
    )
    assert (stored, over) == (9, 11)  # past the quota, only never-seen origins are kept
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


# -- review fixes (Phase 23): quota, retention, rate limits, client keys, findings caps ----------


def _app(tmp_path, collect=None, *, url="https://shop.example/checkout", peer="testclient"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    config = {"targets": [{"name": "checkout", "url": url}], "collect": collect or {}}
    (tmp_path / "blink.yaml").write_text(yaml.safe_dump(config), "utf-8")
    project = Project.load(tmp_path / "blink.yaml")
    store = project.open_store()
    clock = Clock()
    app = create_collector_app(project, store, clock=clock)
    return TestClient(app, client=(peer, 50000)), store, clock


def _many(n: int, *, document: str = "https://shop.example/checkout") -> bytes:
    return json.dumps(
        [
            {
                "type": "csp-violation",
                "body": {
                    "documentURL": document,
                    "effectiveDirective": "img-src",
                    "blockedURL": f"https://p.example/{i}",
                },
            }
            for i in range(n)
        ]
    ).encode()


def test_clean_document_rolls_up_ids():
    from blink_visual.rum import clean_document

    order = "https://shop.example/checkout/order-received/12345/"
    assert clean_document(order + "?key=wc_order_abc") == (
        "https://shop.example/checkout/order-received/{id}/"
    )
    uuid = "https://shop.example/pay/0b6f2a3c-1d2e-4f50-8a9b-0c1d2e3f4a5b/confirm"
    assert clean_document(uuid) == "https://shop.example/pay/{id}/confirm"
    assert clean_document("https://shop.example/s/deadbeefdeadbeef00/x") == (
        "https://shop.example/s/{id}/x"
    )
    token = "https://shop.example/t/Ab3dEfGhIjKlMnOpQrStUvWx9z"
    assert clean_document(token) == "https://shop.example/t/{id}"
    assert clean_document("https://shop.example/v2/checkout") == "https://shop.example/v2/checkout"
    deep = clean_document("https://shop.example/" + "/".join("abcdefghijkl"))
    assert deep == "https://shop.example/a/b/c/d/e/f/g/h"
    (report,), _ = parse_reports(REPORTS, _violation("https://e.example/", document=order))
    assert report.document == "https://shop.example/checkout/order-received/{id}/"


def test_unknown_directives_are_ignored():
    body = json.dumps(
        [
            {
                "type": "csp-violation",
                "body": {
                    "documentURL": "https://shop.example/checkout",
                    "effectiveDirective": directive,
                    "blockedURL": "https://e.example/",
                },
            }
            for directive in ("zz-src", "connect-src", "frame-ancestors", "made-up")
        ]
    ).encode()
    reports, ignored = parse_reports(REPORTS, body)
    assert [r.directive for r in reports] == ["connect-src", "frame-ancestors"]
    assert ignored == 2


def test_origin_normalization():
    from blink_visual.config import CollectConfig
    from blink_visual.rum import origin

    assert origin("HTTPS://Shop.Example:443/checkout") == "https://shop.example"
    assert origin("http://shop.example:8080/x") == "http://shop.example:8080"
    assert origin("https://[::1]:443/") == "https://[::1]"
    assert origin("chrome-extension://abc/") == ""
    assert origin("https://a.example:99999/") == ""
    allowed = CollectConfig(allowed_origins=["HTTPS://WWW.Shop.Example:443/x"]).allowed_origins
    assert allowed == ["https://www.shop.example"]


def test_collector_normalizes_the_target_origin(tmp_path):
    client, store, _ = _app(tmp_path, url="https://Shop.Example:443/checkout")
    with store:
        assert _post(client, _violation("https://e.example/")).status_code == 204
        assert len(recent(store, "checkout", days=1)) == 1
        assert _dropped(client, store) == {}


def _age(store, days: int) -> None:
    from datetime import UTC, datetime, timedelta

    old = (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")
    with store.db.transaction() as conn:
        conn.execute("UPDATE rum_reports SET last_seen = ?", (old.replace("+00:00", "Z"),))


def _img(i: int, host: str = "x.y") -> RumReport:
    return RumReport("csp-violation", PAGE, "img-src", f"https://{host}/{i}")


def test_quota_counts_the_window_and_old_rows_are_pruned(tmp_path):
    from blink_visual.rum.store import PRUNE_BATCH, prune
    from blink_visual.store import Store

    with Store(tmp_path / ".blink") as store:
        first = record_reports(store, "checkout", [_img(i) for i in range(10)], max_unique=10)
        assert first == (10, 0)
        assert record_reports(store, "checkout", [_img(99)], max_unique=10) == (0, 1)
        _age(store, 8)  # older than window_days=7
        stored, over = record_reports(
            store, "checkout", [_img(i) for i in range(100, 105)], max_unique=10, window_days=7
        )
        assert (stored, over) == (5, 0)
        assert store.db.query_one("SELECT COUNT(*) AS n FROM rum_reports")["n"] == 5
        # A pruned (or merely stale) key starts over as a new tuple.
        assert record_reports(store, "checkout", [_img(0)], max_unique=10) == (1, 0)
        (row,) = [r for r in recent(store, "checkout", days=1) if r["blocked"].endswith("/0")]
        assert row["count"] == 1
        # Pruning is bounded per call.
        many = [_img(i, "z.y") for i in range(600)]
        assert record_reports(store, "checkout", many, max_unique=1000) == (600, 0)
        _age(store, 30)
        assert prune(store, "checkout", days=7) == PRUNE_BATCH
        assert prune(store, "checkout", days=7) == 606 - PRUNE_BATCH


def test_stale_rows_restart_their_count(tmp_path):
    from blink_visual.store import Store

    with Store(tmp_path / ".blink") as store:
        record_reports(store, "checkout", [_img(1)] * 3, max_unique=10)
        _age(store, 3)
        record_reports(store, "checkout", [_img(1)], max_unique=10, window_days=2)
        (row,) = recent(store, "checkout", days=1)
        assert row["count"] == 1


def test_quota_reserve_keeps_never_seen_origins(tmp_path):
    from blink_visual.rum.store import reserve_for
    from blink_visual.store import Store

    assert reserve_for(10) == 10
    assert reserve_for(5000) == 500
    with Store(tmp_path / ".blink") as store:
        # Path variety fills the quota...
        paths = [_img(i) for i in range(30)]
        assert record_reports(store, "checkout", paths, max_unique=10) == (10, 20)
        # ...but a skimmer's new origin is still stored, from the reserve,
        skimmer = RumReport("csp-violation", PAGE, "connect-src", "https://evil.example/c")
        assert record_reports(store, "checkout", [skimmer], max_unique=10) == (1, 0)
        # once per (kind, directive, origin),
        again = RumReport("csp-violation", PAGE, "connect-src", "https://evil.example/d")
        assert record_reports(store, "checkout", [again], max_unique=10) == (0, 1)
        # and the reserve is a hard cap.
        hosts = [_img(0, f"h{i}.example") for i in range(20)]
        assert record_reports(store, "checkout", hosts, max_unique=10) == (9, 11)
        assert len(recent(store, "checkout", days=1)) == 20


def test_quota_drops_become_a_finding(tmp_path):
    from blink_visual.config import TargetConfig
    from blink_visual.rum.store import count_dropped
    from blink_visual.store import Store

    target = TargetConfig(name="checkout", url=PAGE)
    with Store(tmp_path / ".blink") as store:
        count_dropped(store, "checkout", "quota", 7)
        count_dropped(store, "checkout", "rate_ip", 3)
        (finding,) = RuleEngine().grade_all(rum_findings(store, target, [], days=7))
        assert finding.change_type == "reports_dropped"
        assert finding.subject == "dropped:quota"
        assert finding.severity == Severity.MEDIUM
        assert finding.evidence["by_reason"] == {"quota": 7, "rate_ip": 3}
        count_dropped(store, "checkout", "rate_target", 2)
        subjects = {f.subject for f in rum_findings(store, target, [], days=7)}
        assert subjects == {"dropped:quota", "dropped:rate_target"}


def test_token_bucket_debt_is_bounded():
    clock = Clock()
    bucket = TokenBucket(60, 5, clock=clock)
    assert bucket.allow("a", cost=100)  # allowed once, debt capped at -burst
    assert not bucket.allow("a")
    clock.now = 5.0  # +5 tokens: back to 0, still short of one
    assert not bucket.allow("a")
    clock.now = 6.0
    assert bucket.allow("a")
    bucket.charge("b", 3)
    assert [bucket.allow("b") for _ in range(3)] == [True, True, False]
    deep = TokenBucket(60, 5, clock=clock, max_debt=100)
    assert deep.allow("c", cost=100)  # 5 - 100 = -95: every token is paid for
    clock.now += 95
    assert not deep.allow("c")
    clock.now += 1
    assert deep.allow("c")


def test_rate_limits_charge_per_report(tmp_path):
    collect = {"burst_per_ip": 5, "burst_per_target": 1000, "rate_per_target": 60_000}
    client, store, clock = _app(tmp_path, collect)
    with store:
        assert _post(client, _many(20)).status_code == 204  # 20 reports: 5 - 20 = -15 tokens
        assert _post(client, _many(1)).status_code == 429
        clock.now += 15  # one token per second: back to 0, still short of one
        assert _post(client, _many(1)).status_code == 429
        clock.now += 1
        assert _post(client, _many(1)).status_code == 204
        assert _post(client, _many(1)).status_code == 429


def test_target_bucket_charged_per_report_and_only_for_parsed_requests(tmp_path):
    collect = {"burst_per_ip": 1000, "burst_per_target": 10, "rate_per_target": 0.01}
    client, store, _ = _app(tmp_path, collect)
    with store:
        for _ in range(30):  # junk doesn't drain the target's budget
            assert _post(client, b"[]", "text/plain").status_code == 415
            assert _post(client, b"{nope").status_code == 400
        assert _post(client, _many(10)).status_code == 204
        assert _post(client, _many(1)).status_code == 429
        assert _dropped(client, store) == {"invalid": 60, "rate_target": 1}


def test_client_key_groups_ipv6_by_64():
    from blink_visual.rum.collector import client_key

    assert client_key("203.0.113.7") == "203.0.113.7"
    assert client_key("2001:db8:1:2:aaaa::1") == "2001:db8:1:2::/64"
    assert client_key("2001:db8:1:2:ffff::9") == "2001:db8:1:2::/64"
    assert client_key("::ffff:203.0.113.7") == "203.0.113.7"
    assert client_key("testclient") == "testclient"


def test_ipv6_clients_share_a_bucket_per_64(tmp_path):
    collect = {"burst_per_ip": 2, "burst_per_target": 1000, "rate_per_target": 60_000}
    client, store, _ = _app(tmp_path, collect, peer="2001:db8::1")
    with store:
        assert [_post(client, _many(1)).status_code for _ in range(2)] == [204, 204]
        same_64 = TestClient(client.app, client=("2001:db8::ffff", 1))
        assert _post(same_64, _many(1)).status_code == 429
        other_64 = TestClient(client.app, client=("2001:db8:0:1::1", 1))
        assert _post(other_64, _many(1)).status_code == 204


def test_forwarded_for_only_from_trusted_proxies(tmp_path):
    import ipaddress

    from blink_visual.rum.collector import client_address

    trusted = [ipaddress.ip_network("127.0.0.1/32")]
    assert client_address("127.0.0.1", "198.51.100.1", trusted) == "198.51.100.1"
    assert client_address("127.0.0.1", "6.6.6.6, 198.51.100.1", trusted) == "198.51.100.1"
    assert client_address("127.0.0.1", "198.51.100.1, 127.0.0.1", trusted) == "198.51.100.1"
    assert client_address("203.0.113.9", "198.51.100.1", trusted) == "203.0.113.9"
    assert client_address("127.0.0.1", None, trusted) == "127.0.0.1"

    collect = {"burst_per_ip": 1, "burst_per_target": 1000, "rate_per_target": 60_000}
    proxy, store, _ = _app(tmp_path, collect, peer="127.0.0.1")
    with store:
        # Behind the proxy, each forwarded client has its own bucket.
        assert _post(proxy, _many(1), ip="198.51.100.1").status_code == 204
        assert _post(proxy, _many(1), ip="198.51.100.2").status_code == 204
        assert _post(proxy, _many(1), ip="198.51.100.1").status_code == 429
        # A direct client can't pick its bucket with X-Forwarded-For.
        direct = TestClient(proxy.app, client=("203.0.113.9", 1))
        assert _post(direct, _many(1), ip="198.51.100.3").status_code == 204
        assert _post(direct, _many(1), ip="198.51.100.4").status_code == 429


def test_trusted_proxies_config():
    from pydantic import ValidationError

    from blink_visual.config import CollectConfig

    assert CollectConfig().trusted_proxies == ["127.0.0.1/32"]
    proxies = CollectConfig(trusted_proxies=["10.0.0.0/8", "::1"]).trusted_proxies
    assert proxies == ["10.0.0.0/8", "::1/128"]
    with pytest.raises(ValidationError):
        CollectConfig(trusted_proxies=["proxy.example"])


def test_drop_counters_are_kept_in_memory_and_flushed(tmp_path):
    client, store, clock = _app(tmp_path, {"burst_per_ip": 1})
    with store:
        assert _post(client, _many(1)).status_code == 204
        assert [_post(client, _many(1)).status_code for _ in range(3)] == [429] * 3
        assert dropped(store, "checkout", days=1) == {}  # nothing written yet
        assert client.app.state.drops.pending
        clock.now += 5.0  # the flush interval: the next drop writes everything
        assert _post(client, _many(1)).status_code == 204  # refilled
        assert _post(client, _many(1)).status_code == 429
        assert dropped(store, "checkout", days=1) == {"rate_ip": 4}
        assert not client.app.state.drops.pending


def test_drop_counter_keeps_counts_when_the_store_fails(tmp_path):
    import sqlite3

    from blink_visual.rum.store import DropCounter
    from blink_visual.store import Store

    class Broken:
        def transaction(self):
            raise sqlite3.OperationalError("database is locked")

    with Store(tmp_path / ".blink") as store:
        counter = DropCounter(store, clock=Clock())
        counter.add("checkout", "invalid", 2)
        real, store.db = store.db, Broken()
        try:
            with pytest.raises(sqlite3.OperationalError):
                counter.flush()
        finally:
            store.db = real
        assert counter.flush() == 1
        assert dropped(store, "checkout", days=1) == {"invalid": 2}


def test_store_errors_give_503(tmp_path, monkeypatch):
    import sqlite3

    import blink_visual.rum.collector as collector_module

    def locked(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(collector_module, "record_reports", locked)
    client, store, _ = _app(tmp_path)
    with store:
        assert _post(client, _many(2)).status_code == 503
        assert _dropped(client, store) == {"store_busy": 2}


def test_hash_mismatch_groups_by_script(tmp_path):
    from blink_visual.config import TargetConfig
    from blink_visual.rum.findings import MAX_HASH_SAMPLES
    from blink_visual.store import Store

    target = TargetConfig(name="checkout", url=PAGE)
    known = snapshot(
        scripts=(script("https://cdn.example/w.js", "sha384-W", sha256="00" * 32),),
    )
    with Store(tmp_path / ".blink") as store:
        forged = [
            RumReport("csp-hash", PAGE, source="https://cdn.example/w.js", hash=f"sha256-{i:043d}=")
            for i in range(20)
        ]
        _rows(store, *forged, forged[3])
        (finding,) = rum_findings(store, target, [known], days=7)
        assert finding.change_type == "hash_mismatch"
        assert finding.subject == "script:https://cdn.example/w.js"
        assert finding.evidence["distinct_hashes"] == 20
        assert finding.evidence["reported"] == forged[3].hash  # the most reported
        assert len(finding.evidence["reported_hashes"]) == MAX_HASH_SAMPLES
        assert finding.attributes["reports"] == 21


def test_findings_are_capped_per_change_type(tmp_path):
    from blink_visual.config import TargetConfig
    from blink_visual.rum.findings import MAX_FINDINGS_PER_TYPE
    from blink_visual.store import Store

    target = TargetConfig(name="checkout", url=PAGE)
    with Store(tmp_path / ".blink") as store:
        reports = [
            RumReport("csp-violation", PAGE, "img-src", f"https://h{i}.example/p")
            for i in range(MAX_FINDINGS_PER_TYPE + 10)
        ]
        _rows(store, *reports, reports[-1])  # the last one has the most reports
        found = rum_findings(store, target, [], days=7)
        assert len(found) == MAX_FINDINGS_PER_TYPE + 1
        listed = {f.subject for f in found}
        assert f"img-src:https://h{MAX_FINDINGS_PER_TYPE + 9}.example" in listed
        (rest,) = [f for f in found if f.subject == "new_destination:more"]
        assert rest.attributes["more"] == 10
        assert RuleEngine().grade(rest).severity == Severity.MEDIUM


def test_report_lists_top_scripts_and_counts_the_rest(project):
    from blink_visual.report import REAL_USER_ROWS, _real_users

    target = project.config.targets[0]
    with project.open_store() as store:
        reports = [
            RumReport("csp-hash", PAGE, source=f"https://cdn.example/{i}.js", hash=EMPTY_SHA256)
            for i in range(REAL_USER_ROWS + 5)
        ]
        _rows(store, *reports, reports[7], reports[7])
        rum = _real_users(project, store, target)
        assert rum is not None
        assert len(rum["scripts"]) == REAL_USER_ROWS
        assert rum["scripts_more"] == 5
        assert rum["scripts"][0] == {
            "url": "https://cdn.example/7.js",
            "reports": 3,
            "approved": False,
        }
        assert rum["destinations_more"] == 0
