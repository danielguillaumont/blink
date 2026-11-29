"""Phase 19: threat intel and provenance. No network: every source is a recorded fixture."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml
from helpers import PAGE, script, snapshot

from blink_visual.capture.models import FormRecord, RequestRecord
from blink_visual.cli import main
from blink_visual.config import IntelConfig
from blink_visual.detect.base import DetectionContext
from blink_visual.detect.intel import IntelDetector, enrich, ioc_findings, provenance
from blink_visual.findings import Finding, Severity
from blink_visual.intel import hex_to_b64, intel_domain, registrable_domain, sri_to_hex
from blink_visual.intel.context import IntelContext
from blink_visual.intel.db import IntelDB, Ioc
from blink_visual.intel.fetch import HttpFetcher, IntelFetchError, OfflineFetcher, _allowed
from blink_visual.intel.iocs import IocFormatError, classify, parse_iocs
from blink_visual.intel.libraries import Claim, claimed_library, update_libraries
from blink_visual.intel.osv import parse_vuln, update_vulns
from blink_visual.intel.rdap import parse_rdap, update_domains
from blink_visual.intel.update import snapshot_domains, update_intel
from blink_visual.inventory import Inventory, approve, entry_for
from blink_visual.project import Project
from blink_visual.rules import RuleEngine

FIXTURES = Path(__file__).parent / "fixtures" / "intel"
CORPUS = Path(__file__).parent / ".cache" / "js-corpus"
JSDELIVR = "https://data.jsdelivr.com/v1"
OSV = "https://api.osv.dev/v1"
BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
JQUERY_371_MIN = "/JqT3SQfawRcv/BIHPThkBvs0OEvtFFmqPF/lYI/Cxo="
"""jquery@3.7.1 /dist/jquery.min.js as published (also code.jquery.com's SRI value)."""
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)


def _load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text("utf-8"))


class FakeFetcher:
    """Serves recorded responses by URL; anything else is a 404. Records every call."""

    def __init__(self, routes: dict[str, Any] | None = None) -> None:
        self.routes = {
            f"{JSDELIVR}/packages/npm/jquery": _load("jsdelivr.jquery.json"),
            f"{JSDELIVR}/packages/npm/jquery@3.7.1?structure=flat": _load(
                "jsdelivr.jquery@3.7.1.json"
            ),
            f"{JSDELIVR}/packages/npm/jquery@3.4.1?structure=flat": _load(
                "jsdelivr.jquery@3.4.1.json"
            ),
            f"{OSV}/vulns/GHSA-gxr4-xjj5-5px2": _load("osv.GHSA-gxr4-xjj5-5px2.json"),
            f"{OSV}/vulns/GHSA-jpcq-cgw6-v4j6": _load("osv.GHSA-jpcq-cgw6-v4j6.json"),
            BOOTSTRAP: _load("rdap.bootstrap.json"),
            "https://rdap.verisign.com/com/v1/domain/jsdelivr.com": _load("rdap.jsdelivr.com.json"),
            **(routes or {}),
        }
        self.calls: list[str] = []
        self.posts: list[Any] = []
        self.requests = 0

    def get_json(self, url: str) -> Any:
        self.calls.append(url)
        self.requests += 1
        if url not in self.routes:
            raise IntelFetchError(f"{url}: HTTP 404", status=404)
        value = self.routes[url]
        if isinstance(value, Exception):
            raise value
        return value

    def post_json(self, url: str, payload: Any) -> Any:
        self.calls.append(url)
        self.posts.append(payload)
        self.requests += 1
        assert url == f"{OSV}/querybatch"
        wanted = [(q["package"]["name"], q["version"]) for q in payload["queries"]]
        recorded = {("jquery", "3.4.1"): 0, ("jquery", "3.7.1"): 1}
        results = _load("osv.querybatch.json")["results"]
        return {"results": [results[recorded[w]] if w in recorded else {} for w in wanted]}


class Exploding:
    requests = 0

    def get_json(self, url: str) -> Any:
        raise AssertionError(f"network call to {url}")

    def post_json(self, url: str, payload: Any) -> Any:
        raise AssertionError(f"network call to {url}")


@pytest.fixture
def intel(tmp_path):
    with IntelDB(tmp_path / "intel.db") as db:
        yield db


def _ctx(db: IntelDB, **config: Any) -> IntelContext:
    return IntelContext(db, IntelConfig(**config))


def _hex(b64: str) -> str:
    return base64.b64decode(b64).hex()


# -- domains, hashes, claims --------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "domain"),
    [
        ("cdn.jsdelivr.net", "jsdelivr.net"),
        ("www.shop.co.uk", "shop.co.uk"),
        ("a.b.example.com.au", "example.com.au"),
        ("Polyfill.IO.", "polyfill.io"),
        ("127.0.0.1", None),
        ("[::1]", None),
        ("localhost", None),
        ("cdn.localhost", None),
        ("intranet", None),
        ("bad_label.example", None),
    ],
)
def test_registrable_domain(host, domain):
    assert registrable_domain(host) == domain


def test_intel_domain_and_aliases():
    assert intel_domain("https://cdn.example.com:8443/x.js") == "example.com"
    assert intel_domain("wss://ws.evil.example/s") == "evil.example"
    assert intel_domain("data:text/javascript,1") is None
    assert intel_domain("http://127.0.0.1:9000/a.js") is None
    aliases = {"127.0.0.1:9000": "cdn.lab.example", "10.0.0.5": "assets.shop.example"}
    assert intel_domain("http://127.0.0.1:9000/a.js", aliases) == "lab.example"
    assert intel_domain("http://10.0.0.5/a.js", aliases) == "shop.example"
    assert intel_domain("http://[bad/", aliases) is None


def test_hash_conversions():
    digest = hashlib.sha256(b"").hexdigest()
    assert hex_to_b64(digest) == "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    assert sri_to_hex("sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=") == ("sha256", digest)
    assert sri_to_hex("sha512-AAAA") is None
    assert sri_to_hex("sha256-!!!") is None
    assert sri_to_hex("sha256-AAAA") is None  # wrong length


LIBS = ["jquery", "jquery-ui", "jquery-migrate", "react-dom", "react", "@popperjs/core"]


@pytest.mark.parametrize(
    ("url", "claim"),
    [
        ("https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js", Claim("jquery", "3.7.1")),
        ("https://unpkg.com/react-dom@18.3.1/umd/react-dom.production.min.js", Claim("react-dom", "18.3.1")),  # noqa: E501
        ("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js", Claim("jquery", "3.4.1")),  # noqa: E501
        ("https://code.jquery.com/jquery-3.7.1.min.js", Claim("jquery", "3.7.1", "filename")),
        ("https://code.jquery.com/jquery-3.7.1.slim.min.js", Claim("jquery", "3.7.1", "filename")),
        ("https://code.jquery.com/ui/1.13.2/jquery-ui.min.js", Claim("jquery-ui", None, "filename")),  # noqa: E501
        ("https://shop.example/js/jquery-migrate-3.4.1.min.js", Claim("jquery-migrate", "3.4.1", "filename")),  # noqa: E501
        ("https://shop.example/static/jquery.min.js?v=2", Claim("jquery", None, "filename")),
        ("https://cdn.jsdelivr.net/npm/@popperjs/core@2.11.8/dist/umd/popper.min.js", Claim("@popperjs/core", "2.11.8")),  # noqa: E501
        ("https://shop.example/static/app.js", None),
        ("https://shop.example/jquery-plugins/carousel.js", None),
        ("https://shop.example/", None),
    ],
)  # fmt: skip
def test_claimed_library(url, claim):
    assert claimed_library(url, LIBS) == claim


# -- library fingerprints (recorded jsDelivr responses) ----------------------------------------


def test_fingerprints_from_recorded_jsdelivr(intel):
    fetcher, errors = FakeFetcher(), []
    versions, files = update_libraries(intel, fetcher, JSDELIVR, [("jquery", 4)], errors)
    # 4.1.0 and 3.7.0 were not recorded (404 here): reported, and the rest still cached.
    assert (versions, files) == (2, 9)
    assert [e.split(":")[0] for e in errors] == ["libraries", "libraries"]
    assert intel.files_for(JQUERY_371_MIN) == [("jquery", "3.7.1", "/dist/jquery.min.js")]
    assert intel.versions() == [("jquery", "3.4.1"), ("jquery", "3.7.1")]
    # Published versions are immutable: a second run fetches only the version list again.
    fetcher.calls.clear()
    update_libraries(intel, fetcher, JSDELIVR, [("jquery", 4)], [])
    assert not [c for c in fetcher.calls if "3.7.1" in c or "3.4.1" in c]


def test_provenance_of_the_real_published_jquery(intel):
    """Fingerprint the published jQuery 3.7.1 (recorded API response) and identify the real
    file, fetched from npm into the test cache like the JS corpus check."""
    path = CORPUS / "jquery.min.js"
    if not path.exists():
        pytest.skip("JS corpus not fetched; run `python scripts/fetch_js_corpus.py` (needs npm)")
    update_libraries(intel, FakeFetcher(), JSDELIVR, [("jquery", 4)], [])
    real = path.read_bytes()
    ctx = _ctx(intel)
    for url in (
        "https://code.jquery.com/jquery-3.7.1.min.js",
        "https://shop.example/vendor/jquery.min.js",
        "https://shop.example/static/bundle-a1b2.js",
    ):
        record = script(url, "sha384-X", sha256=hashlib.sha256(real).hexdigest())
        assert provenance(ctx, record) == ("jquery", "3.7.1", "/dist/jquery.min.js")
    # The same file with a few bytes appended (how skimmers hide in libraries).
    tampered = real + b"\n;(function(){})();"
    found = IntelDetector().detect(
        _detection(
            ctx,
            snapshot(
                scripts=(
                    script(
                        "https://code.jquery.com/jquery-3.7.1.min.js",
                        "sha384-T",
                        sha256=hashlib.sha256(tampered).hexdigest(),
                    ),
                )
            ),
        )
    )
    (mismatch,) = found
    assert mismatch.change_type == "provenance_mismatch"
    assert mismatch.attributes == {"library": "jquery", "version": "3.7.1", "basis": "filename"}
    # Only the file name names the version: graded below the paging gate.
    assert RuleEngine().grade(mismatch).severity == Severity.MEDIUM


def _detection(intel: IntelContext, current, baseline=None, inventory=None) -> DetectionContext:
    from blink_visual.config import TargetConfig

    return DetectionContext(
        baseline=baseline or snapshot(),
        current=current,
        target=TargetConfig(name="checkout", url=PAGE),
        store=None,  # type: ignore[arg-type]
        now=NOW,
        inventory=inventory,
        intel=intel,
    )


def test_mismatch_needs_a_fingerprinted_version_and_respects_pinned_approvals(intel):
    intel.add_version("jquery", "3.7.1", [("/dist/jquery.min.js", JQUERY_371_MIN)])
    ctx = _ctx(intel)
    odd = "ab" * 32
    unknown_version = script("https://code.jquery.com/jquery-1.0.0.min.js", "sha384-A", sha256=odd)
    no_version = script("https://shop.example/jquery.min.js", "sha384-B", sha256=odd)
    not_loaded = script("https://code.jquery.com/jquery-3.7.1.min.js", "sha384-C", sha256=odd)
    not_loaded = type(not_loaded)(**{**not_loaded.__dict__, "loaded": False})
    current = snapshot(scripts=(unknown_version, no_version, not_loaded))
    assert IntelDetector().detect(_detection(ctx, current)) == []

    patched = script("https://shop.example/js/jquery-3.7.1.min.js", "sha384-PATCHED", sha256=odd)
    entry = approve(
        entry_for(patched, PAGE), justification="patched build", owner="web", approved_by="alice"
    )
    inventory = Inventory(scripts=[entry])
    current = snapshot(scripts=(patched,))
    assert IntelDetector().detect(_detection(ctx, current, inventory=inventory)) == []
    assert len(IntelDetector().detect(_detection(ctx, current))) == 1


def _b64(seed: bytes) -> str:
    return base64.b64encode(hashlib.sha256(seed).digest()).decode()


def test_mismatch_basis_downgrades_and_unpublished_file_names(intel):
    new_min, new_full, old_min = _b64(b"3.7.1 min"), _b64(b"3.7.1 full"), _b64(b"3.4.1 min")
    intel.add_version(
        "jquery", "3.7.1", [("/dist/jquery.min.js", new_min), ("/dist/jquery.js", new_full)]
    )
    intel.add_version("jquery", "3.4.1", [("/dist/jquery.min.js", old_min)])
    ctx, engine = _ctx(intel), RuleEngine()
    odd = "cd" * 32

    def detect(url: str, sha256: str) -> list[Finding]:
        record = script(url, "sha384-X", sha256=sha256)
        return [
            f
            for f in IntelDetector().detect(_detection(ctx, snapshot(scripts=(record,))))
            if f.change_type == "provenance_mismatch"
        ]

    jsdelivr = "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/"
    # A CDN path naming the release, content matching nothing it published: high.
    (tampered,) = detect(jsdelivr + "jquery.min.js", odd)
    assert tampered.attributes["basis"] == "path"
    assert engine.grade(tampered).severity == Severity.HIGH
    # The bytes of an older release served under the 3.7.1 URL: a downgrade, high.
    (downgrade,) = detect(jsdelivr + "jquery.min.js", _hex(old_min))
    assert downgrade.attributes["basis"] == "content"
    assert downgrade.evidence["published_file"] == "jquery@3.4.1/dist/jquery.min.js"
    assert "its content is jquery@3.4.1" in downgrade.title
    assert engine.grade(downgrade).severity == Severity.HIGH
    # The genuine file: nothing.
    assert detect(jsdelivr + "jquery.min.js", _hex(new_min)) == []
    # A file name the release doesn't publish (jsDelivr's auto-minified copies, cdnjs builds):
    # its content can't be compared, so no verdict rather than a false one.
    assert detect(jsdelivr + "jquery.slim.min.js", odd) == []
    assert detect("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js", odd)
    # Only the file name names the version (a self-hosted copy): medium, below the gate.
    (named,) = detect("https://shop.example/js/jquery-3.7.1.min.js", odd)
    assert named.attributes["basis"] == "filename"
    assert engine.grade(named).severity == Severity.MEDIUM
    # ... unless the content is positively another release.
    (renamed,) = detect("https://shop.example/js/jquery-3.7.1.min.js", _hex(old_min))
    assert renamed.attributes["basis"] == "content"
    assert engine.grade(renamed).severity == Severity.HIGH


# -- vulnerabilities (recorded OSV responses) ---------------------------------------------------


def test_osv_vulnerabilities(intel):
    fetcher = FakeFetcher()
    update_libraries(intel, fetcher, JSDELIVR, [("jquery", 4)], [])
    errors: list[str] = []
    assert update_vulns(intel, fetcher, OSV, 7, errors, now=NOW) == (2, 2)
    assert errors == []
    vuln_a, _ = intel.vulns_for("jquery", "3.4.1")
    assert vuln_a.osv_id == "GHSA-gxr4-xjj5-5px2" and "CVE-2020-11022" in vuln_a.aliases
    assert (vuln_a.severity, vuln_a.fixed) == ("medium", ("3.5.0",))
    assert intel.vulns_for("jquery", "3.7.1") == []
    # Checked recently: nothing is due.
    assert update_vulns(intel, Exploding(), OSV, 7, [], now=NOW + timedelta(days=1)) == (0, 0)

    old = next(
        f
        for f in _load("jsdelivr.jquery@3.4.1.json")["files"]
        if f["name"] == "/dist/jquery.min.js"
    )
    record = script(
        "https://code.jquery.com/jquery-3.4.1.min.js", "sha384-OLD", sha256=_hex(old["hash"])
    )
    (finding,) = IntelDetector().detect(_detection(_ctx(intel), snapshot(scripts=(record,))))
    assert finding.change_type == "vulnerable_library"
    assert finding.attributes == {
        "library": "jquery",
        "version": "3.4.1",
        "vuln_count": 2,
        "vuln_severity": "medium",
    }
    assert finding.evidence["fixed_in"] == ["3.5.0"]
    assert "CVE-2020-11022" in finding.title
    assert RuleEngine().grade(finding).severity == Severity.MEDIUM
    critical = Finding(
        **{**finding.__dict__, "attributes": {**finding.attributes, "vuln_severity": "critical"}}
    )
    assert RuleEngine().grade(critical).severity == Severity.HIGH


def test_osv_failures_are_reported(intel):
    intel.add_version("jquery", "3.4.1", [])
    errors: list[str] = []
    fetcher = FakeFetcher({f"{OSV}/vulns/GHSA-jpcq-cgw6-v4j6": IntelFetchError("timeout")})
    # One advisory couldn't be fetched: the version is not marked checked, so the advisory
    # isn't silently missing until refresh_days have passed.
    assert update_vulns(intel, fetcher, OSV, 7, errors, now=NOW) == (0, 1)
    assert errors == ["osv: GHSA-jpcq-cgw6-v4j6: timeout"]
    assert intel.vuln_checked_at("jquery", "3.4.1") is None
    # The next update, well inside refresh_days, retries and completes the version.
    errors = []
    later = NOW + timedelta(hours=1)
    assert update_vulns(intel, FakeFetcher(), OSV, 7, errors, now=later) == (1, 1)
    assert errors == []
    assert [v.osv_id for v in intel.vulns_for("jquery", "3.4.1")] == [
        "GHSA-gxr4-xjj5-5px2",
        "GHSA-jpcq-cgw6-v4j6",
    ]
    assert intel.vuln_checked_at("jquery", "3.4.1") is not None

    class Down(FakeFetcher):
        def post_json(self, url: str, payload: Any) -> Any:
            raise IntelFetchError("api.osv.dev: connection refused")

    errors = []
    assert update_vulns(intel, Down(), OSV, 0, errors, now=NOW) == (0, 0)
    assert errors == ["osv: api.osv.dev: connection refused"]
    assert parse_vuln({"no": "id"}) is None


# -- domains (recorded RDAP responses) ----------------------------------------------------------


def test_parse_recorded_rdap():
    registration = parse_rdap(_load("rdap.jsdelivr.com.json"))
    assert registration.registered == "2012-05-16T21:34:58Z"
    assert registration.registrar == "Amazon Registrar, Inc."
    assert registration.nameservers == ("pedro.ns.cloudflare.com", "saanvi.ns.cloudflare.com")
    with pytest.raises(ValueError):
        parse_rdap([])


def test_rdap_lookups_and_history(intel):
    fetcher, errors = FakeFetcher(), []
    domains = ["jsdelivr.com", "unknown-tld.zz", "gone.com"]
    checked, changed = update_domains(
        intel, fetcher, domains, bootstrap_url=BOOTSTRAP, rdap_url=None,
        refresh_days=7, errors=errors, now=NOW,
    )  # fmt: skip
    assert (checked, changed) == (2, [])  # gone.com: 404 -> recorded as not_found
    assert errors == ["rdap: unknown-tld.zz: no RDAP server for .zz"]
    assert intel.latest_domain("gone.com").status == "not_found"
    record = intel.latest_domain("jsdelivr.com")
    assert record.registrar == "Amazon Registrar, Inc." and record.age_days(NOW) > 5000
    # Fresh records aren't looked up again within refresh_days.
    assert update_domains(
        intel, Exploding(), ["jsdelivr.com"], bootstrap_url=BOOTSTRAP, rdap_url=None,
        refresh_days=7, errors=[], now=NOW + timedelta(days=1),
    ) == (0, [])  # fmt: skip
    sold = _load("rdap.jsdelivr.com.json")
    sold["entities"][0]["vcardArray"][1][1][3] = "Funnull Registrar Ltd."
    fetcher = FakeFetcher({"https://rdap.verisign.com/com/v1/domain/jsdelivr.com": sold})
    later = NOW + timedelta(days=30)
    assert update_domains(
        intel, fetcher, ["jsdelivr.com"], bootstrap_url=BOOTSTRAP, rdap_url=None,
        refresh_days=7, errors=[], now=later,
    ) == (1, ["jsdelivr.com"])  # fmt: skip
    history = intel.domain_history("jsdelivr.com")
    assert [r.registrar for r in history] == ["Amazon Registrar, Inc.", "Funnull Registrar Ltd."]
    assert intel.domain_at("jsdelivr.com", NOW.isoformat()).registrar == "Amazon Registrar, Inc."
    assert intel.domain_at("jsdelivr.com", "2000-01-01").registrar == "Amazon Registrar, Inc."
    assert intel.domain_at("jsdelivr.com", later.isoformat()).registrar.startswith("Funnull")


def test_rdap_bootstrap_failure(intel):
    errors: list[str] = []
    fetcher = FakeFetcher({BOOTSTRAP: IntelFetchError("down")})
    assert update_domains(
        intel, fetcher, ["a.com"], bootstrap_url=BOOTSTRAP, rdap_url=None,
        refresh_days=7, errors=errors,
    ) == (0, [])  # fmt: skip
    assert errors == ["rdap: bootstrap: down"]


def _domain(intel, domain, registrar, at, registered="2019-01-01T00:00:00Z", ns=("ns1.a.example",)):
    intel.record_domain(
        domain, status="ok", registered=registered, registrar=registrar, nameservers=ns, at=at
    )


def test_domain_findings_and_enrichment(intel):
    ctx = _ctx(intel)
    _domain(
        intel,
        "fresh-cdn.example",
        "R1",
        "2026-11-20T00:00:00+00:00",
        registered="2026-11-24T00:00:00Z",
    )
    _domain(intel, "sold-cdn.example", "Old Registrar", "2026-01-01T00:00:00+00:00")
    _domain(
        intel,
        "sold-cdn.example",
        "New Registrar",
        "2026-11-28T00:00:00+00:00",
        ns=("ns.new.example",),
    )
    _domain(intel, "steady.example", "R", "2026-01-01T00:00:00+00:00")
    baseline = snapshot(captured_at="2026-06-01T00:00:00+00:00")
    current = snapshot(
        scripts=(
            script("https://cdn.sold-cdn.example/w.js", "sha384-W"),
            script("https://steady.example/s.js", "sha384-S"),
        ),
        requests=(RequestRecord("https://api.fresh-cdn.example/c", "POST", "fetch"),),
        forms=(FormRecord(action="https://shop.example/pay", method="post", frame_url=PAGE),),
    )
    found = IntelDetector().detect(_detection(ctx, current, baseline=baseline))
    graded = {(f.change_type, f.subject): RuleEngine().grade(f) for f in found}
    assert set(graded) == {
        ("new_domain", "fresh-cdn.example"),
        ("domain_changed", "sold-cdn.example"),
    }
    new = graded[("new_domain", "fresh-cdn.example")]
    assert new.severity == Severity.HIGH
    assert new.attributes["domain_age_days"] == 5 and new.attributes["role"] == "destination"
    changed = graded[("domain_changed", "sold-cdn.example")]
    assert changed.severity == Severity.CRITICAL  # it serves a script
    assert changed.attributes["registrar_changed"] and changed.attributes["nameservers_changed"]
    assert changed.evidence["before"]["registrar"] == "Old Registrar"
    assert "registrar, nameservers" in changed.title

    # After re-baselining, the new owner is the reference.
    later = snapshot(captured_at="2026-11-29T00:00:00+00:00")
    again = IntelDetector().detect(_detection(ctx, current, baseline=later))
    assert [f.change_type for f in again] == ["new_domain"]

    destination = Finding(
        detector="network",
        change_type="new_destination",
        subject="https://api.fresh-cdn.example",
        title="New network destination",
    )
    (enriched,) = enrich([destination], _detection(ctx, current, baseline=baseline))
    assert enriched.attributes == {"domain_age_days": 5, "domain_registrar": "R1"}
    graded_destination = RuleEngine().grade(enriched)
    assert graded_destination.severity == Severity.CRITICAL
    assert graded_destination.rule_id == "network.new-destination.new-domain"
    assert enrich([destination], _detection(None, current)) == [destination]  # type: ignore[arg-type]


def test_snapshot_domains_roles():
    current = snapshot(
        scripts=(
            script("https://cdn.vendor.example/a.js", "sha384-A"),
            script(None, "sha384-I"),
        ),
        requests=(
            RequestRecord("https://cdn.vendor.example/pixel", "GET", "image"),
            RequestRecord(PAGE, "GET", "document"),
        ),
    )
    assert snapshot_domains(current, {}) == {"vendor.example": {"script", "destination"}}


# -- indicators of compromise -----------------------------------------------------------------


def test_classify_indicators():
    sha256 = hashlib.sha256(b"x").hexdigest()
    assert classify("hxxps://evil[.]example/c?d=1#x") == ("url", "https://evil.example/c")
    assert classify("Evil.Example.") == ("domain", "evil.example")
    assert classify("*.evil.example") == ("domain", "evil.example")
    assert classify("203.0.113.7") == ("ip", "203.0.113.7")
    assert classify(sha256.upper()) == ("sha256", sha256)
    assert classify("sha256-" + base64.b64encode(bytes.fromhex(sha256)).decode()) == (
        "sha256",
        sha256,
    )
    sha384 = hashlib.sha384(b"x")
    assert classify(sha384.hexdigest()) == (
        "sha384",
        "sha384-" + base64.b64encode(sha384.digest()).decode(),
    )
    assert classify("evil.example", "ip") is None
    assert classify("not an indicator") is None
    assert classify("") is None


def test_classify_normalizes_urls_and_rejects_unusable_indicators():
    # Trailing dots, default ports and IPv6 hosts normalize the way scanned URLs do.
    assert classify("https://EVIL.example.:443/s.js?x=1") == ("url", "https://evil.example/s.js")
    assert classify("http://[2001:db8::1]:8080/a") == ("url", "http://[2001:db8::1]:8080/a")
    # An invalid port is one skipped entry, not a crash of the whole import.
    assert classify("http://evil.example:99999/x") is None
    result = parse_iocs(b"http://evil.example:99999/x\nevil.example\n", source="f")
    assert [(i.kind, i.value) for i in result.iocs] == [("domain", "evil.example")]
    assert result.skipped == 1
    # A public suffix would match every site under it.
    for suffix in ("co.uk", "com.au", "*.co.uk", "co.uk."):
        assert classify(suffix) is None, suffix
    assert classify("shop.co.uk") == ("domain", "shop.co.uk")


def test_parse_text_csv_and_misp():
    text = b"# skimmer domains\nevil.example\nhxxps://cdn.evil[.]example/s.js  # loader\n\n???\n"
    result = parse_iocs(text, source="feed")
    assert [(i.kind, i.value) for i in result.iocs] == [
        ("domain", "evil.example"),
        ("url", "https://cdn.evil.example/s.js"),
    ]
    assert result.skipped == 1

    csv_data = (
        b"type,value,comment\ndomain,pay-evil.example,exfil\nip-dst,198.51.100.9,c2\nfoo,??,x\n"
    )
    result = parse_iocs(csv_data, source="csv", filename="iocs.csv")
    assert [(i.kind, i.value, i.description) for i in result.iocs] == [
        ("domain", "pay-evil.example", "exfil"),
        ("ip", "198.51.100.9", "c2"),
    ]
    assert result.skipped == 1
    headerless = parse_iocs(b"a-evil.example,x\nb-evil.example,y\n", fmt="csv", source="h")
    assert [i.value for i in headerless.iocs] == ["a-evil.example", "b-evil.example"]

    misp = {
        "response": [
            {
                "Event": {
                    "info": "Magecart campaign (test data)",
                    "Attribute": [
                        {"type": "domain", "value": "mage-evil.example", "to_ids": True},
                        {"type": "domain|ip", "value": "c2-evil.example|192.0.2.10"},
                        {"type": "comment", "value": "ignored"},
                        {
                            "type": "url",
                            "value": "https://mage-evil.example/gate",
                            "comment": "gate",
                        },
                    ],
                    "Object": [
                        {
                            "name": "file",
                            "Attribute": [
                                {"type": "sha256", "value": "a" * 64},
                                {"type": "filename|sha256", "value": "s.js|" + "b" * 64},
                            ],
                        }
                    ],
                }
            }
        ]
    }
    result = parse_iocs(json.dumps(misp).encode(), source="misp", filename="event.json")
    assert sorted((i.kind, i.value) for i in result.iocs) == [
        ("domain", "c2-evil.example"),
        ("domain", "mage-evil.example"),
        ("ip", "192.0.2.10"),
        ("sha256", "a" * 64),
        ("sha256", "b" * 64),
        ("url", "https://mage-evil.example/gate"),
    ]
    assert {i.description for i in result.iocs} == {"Magecart campaign (test data)", "gate"}
    with pytest.raises(IocFormatError, match="not valid JSON"):
        parse_iocs(b"{oops", fmt="misp", source="x")
    with pytest.raises(IocFormatError, match="not UTF-8"):
        parse_iocs(b"\xff\xfe\xfa", source="x")
    with pytest.raises(IocFormatError, match="unknown IoC format"):
        parse_iocs(b"", fmt="stix", source="x")


def test_ioc_matches(intel):
    loader = b"/* loader */"
    sha256 = hashlib.sha256(loader).hexdigest()
    intel.add_iocs(
        [
            Ioc("domain", "evil.example", "feed", "skimmer"),
            Ioc("url", "https://cdn.other.example/s.js", "feed", ""),
            Ioc("sha256", sha256, "misp", "loader"),
            Ioc("ip", "203.0.113.7", "feed", ""),
            Ioc("domain", "unrelated.example", "feed", ""),
        ]
    )
    current = snapshot(
        scripts=(
            script("https://cdn.other.example/s.js?v=2", "sha384-O"),
            script(None, "sha384-I", sha256=sha256),
        ),
        requests=(
            RequestRecord("https://collect.evil.example/c", "POST", "fetch"),
            RequestRecord("http://203.0.113.7/p.gif", "GET", "image"),
        ),
    )
    found = ioc_findings(_ctx(intel), current)
    assert sorted(f.subject for f in found) == [
        "domain:evil.example",
        "ip:203.0.113.7",
        f"sha256:{sha256}",
        "url:https://cdn.other.example/s.js",
    ]
    assert "domain:unrelated.example" not in {f.subject for f in found}
    assert all(RuleEngine().grade(f).severity == Severity.CRITICAL for f in found)
    by_subject = {f.subject: f for f in found}
    assert by_subject["domain:evil.example"].evidence["seen_in"] == [
        "https://collect.evil.example/c"
    ]
    assert by_subject[f"sha256:{sha256}"].evidence["descriptions"] == ["loader"]
    assert intel.clear_iocs("misp") == 1
    assert len(intel.iocs()) == 4 and len(intel.iocs("domain")) == 2


def test_ioc_matches_survive_host_spelling_tricks(intel):
    intel.add_iocs(
        [
            Ioc("domain", "evil.example", "feed", ""),
            Ioc("url", "https://cdn.other.example/s.js", "feed", ""),
            Ioc("ip", "2001:db8::7", "feed", ""),
            Ioc("domain", "example", "old-import", ""),  # a bare label never matches
            Ioc("domain", "co.uk", "old-import", ""),  # nor does a public suffix
        ]
    )
    current = snapshot(
        scripts=(script("https://CDN.other.example.:443/s.js", "sha384-O"),),
        requests=(
            RequestRecord("https://collect.evil.example./c", "POST", "fetch"),
            RequestRecord("http://[2001:db8::7]:8080/p.gif", "GET", "image"),
            RequestRecord("https://shop.co.uk/x", "GET", "fetch"),
            RequestRecord("https://notevil.example/x", "GET", "fetch"),
        ),
    )
    found = {f.subject: f for f in ioc_findings(_ctx(intel), current)}
    assert sorted(found) == [
        "domain:evil.example",
        "ip:2001:db8::7",
        "url:https://cdn.other.example/s.js",
    ]
    assert found["domain:evil.example"].evidence["seen_in"] == ["https://collect.evil.example/c"]


# -- offline, fetching and the CLI ----------------------------------------------------------------


@pytest.fixture
def project(tmp_path):
    config = {
        "targets": [{"name": "checkout", "url": "https://shop.example/checkout"}],
        "intel": {"libraries": [{"name": "jquery", "versions": 4}]},
    }
    (tmp_path / "blink.yaml").write_text(yaml.safe_dump(config), "utf-8")
    return Project.load(tmp_path / "blink.yaml")


def test_update_and_offline_scan(project, monkeypatch):
    from blink_visual.intel.context import intel_context
    from blink_visual.scan import compare_snapshots

    target = project.config.targets[0]
    with project.open_store() as store:
        base = snapshot(
            target="checkout",
            scripts=(script("https://www.jsdelivr.com/s.js", "sha384-J"),),
        )
        store.save_snapshot(base)
        store.set_baseline("checkout", "desktop-chrome", base.id, reason="test")
        with intel_context(project, create=True) as intel:
            summary = update_intel(project, store, intel.db, FakeFetcher(), now=NOW)
            assert (summary.versions_added, summary.vuln_versions_checked) == (2, 2)
            assert (summary.domains_checked, summary.domains_changed) == (1, [])
            assert summary.requests > 0
            offline = update_intel(project, store, intel.db, Exploding(), offline=True)
            assert offline.offline and offline.requests == 0

        # Scans read the cache only: any network access fails the test.
        def no_network(*args, **kwargs):
            raise AssertionError("scan reached the network")

        monkeypatch.setattr("urllib.request.urlopen", no_network)
        monkeypatch.setattr("blink_visual.intel.fetch._OPENER.open", no_network)
        old = next(
            f
            for f in _load("jsdelivr.jquery@3.4.1.json")["files"]
            if f["name"] == "/dist/jquery.min.js"
        )
        current = snapshot(
            target="checkout",
            scripts=(
                script("https://www.jsdelivr.com/s.js", "sha384-J"),
                script(
                    "https://code.jquery.com/jquery-3.4.1.min.js",
                    "sha384-Q",
                    sha256=_hex(old["hash"]),
                ),
            ),
        )
        found = compare_snapshots(project, store, target, base, current, now=NOW)
    kinds = {(f.detector, f.change_type) for f in found}
    assert ("intel", "vulnerable_library") in kinds
    added = next(f for f in found if f.detector == "scripts" and f.change_type == "added")
    assert (
        added.attributes["library"] == "jquery" and added.attributes["library_version"] == "3.4.1"
    )


def test_intel_can_be_disabled(project, tmp_path):
    from blink_visual.intel.context import intel_context

    with intel_context(project) as intel:
        assert intel is None  # never updated: no cache file is created by reading
    assert not (project.store_dir / "intel.db").exists()
    data = yaml.safe_load(project.config_path.read_text("utf-8"))
    data["intel"]["enabled"] = False
    project.config_path.write_text(yaml.safe_dump(data), "utf-8")
    with intel_context(Project.load(project.config_path)) as intel:
        assert intel is None


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://api.osv.dev/v1/querybatch", True),
        ("http://127.0.0.1:8000/rdap/domain/x", True),
        ("http://localhost/x", True),
        ("http://api.osv.dev/v1/x", False),
        ("file:///etc/passwd", False),
        ("ftp://127.0.0.1/x", False),
    ],
)
def test_fetcher_scheme_policy(url, ok):
    if ok:
        _allowed(url)
    else:
        with pytest.raises(IntelFetchError, match="https://"):
            _allowed(url)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {
            "/ok": (200, b'{"a": 1}'),
            "/bad": (200, b"not json"),
            "/missing": (404, b"{}"),
            "/redirect": (302, b""),
        }
        status, body = routes.get(self.path, (500, b""))
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "http://example.com/elsewhere")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        body = self.rfile.read(length)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(
            json.dumps({"echo": json.loads(body), "ua": self.headers["User-Agent"]}).encode()
        )

    def log_message(self, *args):
        pass


def test_http_fetcher_against_a_loopback_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        fetcher = HttpFetcher(timeout=5)
        assert fetcher.get_json(f"{base}/ok") == {"a": 1}
        echoed = fetcher.post_json(f"{base}/post", {"q": [1]})
        assert echoed["echo"] == {"q": [1]} and echoed["ua"].startswith("blink-intel/")
        with pytest.raises(IntelFetchError, match="not JSON"):
            fetcher.get_json(f"{base}/bad")
        with pytest.raises(IntelFetchError) as info:
            fetcher.get_json(f"{base}/missing")
        assert info.value.status == 404
        with pytest.raises(IntelFetchError, match="https://"):
            fetcher.get_json(f"{base}/redirect")  # a redirect off loopback to plain http
        assert fetcher.requests == 5
    finally:
        server.shutdown()
    with pytest.raises(IntelFetchError):
        HttpFetcher(timeout=1).get_json(f"{base}/ok")  # nothing listens any more
    with pytest.raises(IntelFetchError, match="offline"):
        OfflineFetcher().get_json("https://api.osv.dev/v1/x")


def test_intel_cli(project, tmp_path, capsys):
    cfg = ["-c", str(project.config_path)]
    assert main(["intel", "status", *cfg]) == 0
    assert "no intel cache yet" in capsys.readouterr().out
    feed = tmp_path / "skimmers.txt"
    feed.write_text("evil.example\n203.0.113.7\nnope nope\n", "utf-8")
    assert main(["intel", "import", str(feed), *cfg]) == 0
    out = capsys.readouterr().out
    assert "imported 2 indicators from skimmers.txt (1 domain, 1 ip)" in out
    assert "skipped 1" in out
    feed.write_text("evil.example\n", "utf-8")
    assert main(["intel", "import", str(feed), "--replace", *cfg]) == 0
    assert "1 indicators in the cache" in capsys.readouterr().out
    assert main(["intel", "update", "--offline", *cfg]) == 0
    assert "offline: no network calls made" in capsys.readouterr().out
    assert main(["intel", "status", "--json", *cfg]) == 0
    assert json.loads(capsys.readouterr().out)["cache"]["iocs"] == 1
    assert main(["intel", "import", str(tmp_path / "missing.txt"), *cfg]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_intel_config_validation():
    from pydantic import ValidationError

    config = IntelConfig(
        host_aliases={"127.0.0.1:9000": "CDN.Lab.Example"}, rdap_url="http://127.0.0.1:1/r/"
    )
    assert config.host_aliases == {"127.0.0.1:9000": "cdn.lab.example"}
    assert config.rdap_url == "http://127.0.0.1:1/r"
    assert "jquery" in {lib.name for lib in IntelConfig().libraries}
    with pytest.raises(ValidationError):
        IntelConfig(host_aliases={"x": "not a domain"})
    with pytest.raises(ValidationError):
        IntelConfig(libraries=[{"name": "Bad Name"}])
