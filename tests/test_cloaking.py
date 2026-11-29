"""Phase 17: cross-profile divergence (``cloaking.divergence``)."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
import yaml
from helpers import PAGE, script, snapshot
from pydantic import ValidationError

from blink_visual.capture.models import IframeRecord, RequestRecord
from blink_visual.config import CloakingConfig, TargetConfig
from blink_visual.detect.cloaking import divergence_findings
from blink_visual.findings import Severity
from blink_visual.inventory import Inventory, approve, entry_for
from blink_visual.lab import lab_target
from blink_visual.project import Project
from blink_visual.rules import RuleEngine
from blink_visual.scan import establish_baseline, scan

PROFILES = ["desktop-chrome", "mobile-safari-ish"]
TARGET = TargetConfig(name="checkout", url=PAGE, profiles=PROFILES)
EXTRA = "https://cdn.example/promo.js"


def _pair(**mobile_overrides):
    desktop = snapshot(id="snap-d", profile="desktop-chrome")
    mobile = replace(snapshot(id="snap-m", profile="mobile-safari-ish"), **mobile_overrides)
    return {"desktop-chrome": desktop, "mobile-safari-ish": mobile}


def _graded(snaps, target=TARGET, inventory=None):
    return RuleEngine().grade_all(divergence_findings(target, snaps, inventory=inventory))


def test_identical_profiles_do_not_diverge():
    assert _graded(_pair()) == []


def test_script_served_to_one_profile_is_high():
    base = snapshot()
    (finding,) = _graded(_pair(scripts=(*base.scripts, script(EXTRA, "sha384-P"))))
    assert finding.detector == "cloaking" and finding.change_type == "divergence"
    assert finding.subject == f"script:{EXTRA}"
    assert finding.severity == Severity.HIGH
    assert finding.target == "checkout" and finding.profile == "mobile-safari-ish"
    assert finding.evidence["present_in"] == ["mobile-safari-ish"]
    assert finding.evidence["absent_in"] == ["desktop-chrome"]
    assert finding.evidence["snapshots"] == {
        "desktop-chrome": "snap-d",
        "mobile-safari-ish": "snap-m",
    }


def test_destinations_forms_and_iframes():
    base = snapshot()
    snaps = _pair(
        requests=(*base.requests, RequestRecord("https://collect.example/p", "POST", "fetch")),
        forms=(replace(base.forms[0], action="https://evil.example/pay"),),
        iframes=(IframeRecord(src="https://frame.example/x?id=1", frame_url=PAGE),),
    )
    found = {f.subject: f.severity for f in _graded(snaps)}
    assert found == {
        "destination:https://collect.example": Severity.MEDIUM,
        "form:POST https://evil.example/pay": Severity.HIGH,
        "form:POST https://shop.example/pay": Severity.HIGH,
        "iframe:https://frame.example/x": Severity.HIGH,
    }


def test_query_strings_ignore_list_and_approved_scripts():
    base = snapshot()
    rotating = (script("https://shop.example/app.js?v=2", "sha384-APP"), *base.scripts[1:])
    assert _graded(_pair(scripts=rotating)) == []

    extra = _pair(scripts=(*base.scripts, script(EXTRA, "sha384-P")))
    ignoring = TARGET.model_copy(update={"cloaking": CloakingConfig(ignore=[r"/promo\.js$"])})
    assert _graded(extra, ignoring) == []
    disabled = TARGET.model_copy(update={"cloaking": CloakingConfig(enabled=False)})
    assert _graded(extra, disabled) == []

    entry = approve(
        entry_for(script(EXTRA, "sha384-P"), PAGE),
        justification="Mobile promo banner",
        owner="web-team",
        approved_by="alice",
        dynamic=True,
    )
    assert _graded(extra, inventory=Inventory(scripts=[entry])) == []


def _app_variant(sha: str, url: str = "https://shop.example/app.js?v=2"):
    base = snapshot()
    return (script(url, sha), *base.scripts[1:])


def test_same_url_with_different_content_is_cloaking():
    # Server-side cloaking: one URL, the skimmer for iPhones and the clean file for the rest.
    (finding,) = _graded(_pair(scripts=_app_variant("sha384-SKIM")))
    assert finding.subject == "script_content:https://shop.example/app.js"
    assert finding.severity == Severity.HIGH
    assert finding.profile == "mobile-safari-ish"
    assert finding.evidence["variants"] == [
        {"sha384": "sha384-APP", "profiles": ["desktop-chrome"]},
        {"sha384": "sha384-SKIM", "profiles": ["mobile-safari-ish"]},
    ]
    ignoring = TARGET.model_copy(update={"cloaking": CloakingConfig(ignore=[r"/app\.js$"])})
    assert _graded(_pair(scripts=_app_variant("sha384-SKIM")), ignoring) == []


def test_content_divergence_of_approved_scripts():
    app = script("https://shop.example/app.js", "sha384-APP")
    snaps = _pair(scripts=_app_variant("sha384-SKIM", app.url or ""))
    common = {"justification": "Checkout UI", "owner": "web-team", "approved_by": "alice"}
    dynamic = approve(entry_for(app, PAGE), dynamic=True, **common)
    (finding,) = _graded(snaps, inventory=Inventory(scripts=[dynamic]))
    assert finding.attributes["approved_dynamic"] is True
    assert finding.severity == Severity.MEDIUM
    # A pinned approval is checked against its hash per profile by the inventory detector.
    pinned = approve(entry_for(app, PAGE), **common)
    assert pinned.pinned
    assert _graded(snaps, inventory=Inventory(scripts=[pinned])) == []


def test_every_profile_with_its_own_copy_looks_per_request():
    profiles = ["desktop-chrome", "mobile-safari-ish", "tablet"]
    target = TARGET.model_copy(update={"profiles": profiles})
    snaps = {
        name: snapshot(id=f"snap-{n}", profile=name, scripts=_app_variant(f"sha384-V{n}"))
        for n, name in enumerate(profiles)
    }
    (finding,) = _graded(snaps, target)
    assert finding.attributes["all_distinct"] is True
    assert finding.severity == Severity.LOW
    # Two profiles agreeing against a third is the cloaking shape again.
    snaps["tablet"] = snapshot(id="snap-t", profile="tablet", scripts=_app_variant("sha384-V0"))
    (finding,) = _graded(snaps, target)
    assert finding.attributes["all_distinct"] is False
    assert finding.severity == Severity.HIGH
    assert finding.evidence["present_in"] == ["mobile-safari-ish"]


def test_ignore_patterns_match_the_key_without_the_kind():
    # The documented example: an origin pattern, not "destination:<origin>".
    base = snapshot()
    snaps = _pair(
        requests=(*base.requests, RequestRecord("https://m.analytics.example/p", "GET", "image"))
    )
    documented = CloakingConfig(ignore=[r"^https://m\.analytics\.example$"])
    assert _graded(snaps, TARGET.model_copy(update={"cloaking": documented})) == []
    prefixed = CloakingConfig(ignore=[r"^destination:https://m\.analytics\.example$"])
    assert len(_graded(snaps, TARGET.model_copy(update={"cloaking": prefixed}))) == 1


def test_needs_two_profiles():
    assert divergence_findings(TARGET, {"desktop-chrome": snapshot()}) == []


def test_ignore_patterns_must_compile():
    with pytest.raises(ValidationError, match="invalid regex"):
        CloakingConfig(ignore=["("])


# -- end to end: the lab serves an inert script only to mobile user agents ----------------


def _project(tmp_path, url, **config):
    target = {**lab_target(url), "profiles": PROFILES}
    (tmp_path / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [target], **config}), encoding="utf-8"
    )
    return Project.load(tmp_path / "blink.yaml")


@pytest.mark.browser
@pytest.mark.integration
def test_cloaked_script_is_found_only_by_cross_profile_divergence(lab, capturer, tmp_path):
    lab.set_scenario("cloaked_by_user_agent")
    try:
        project = _project(tmp_path, lab.checkout_url)
        target = project.config.targets[0]
        with project.open_store() as store:
            # The cloaking was already active when the baselines were taken.
            establish_baseline(project, store, target, capturer, reason="cloaked from the start")
            report = scan(project, store, [target], capturer)
    finally:
        lab.set_scenario("clean")
    detail = "\n".join(
        f"{f.severity.label} {f.detector}.{f.change_type} {f.subject}" for f in report.findings
    )
    assert all(r.status == "ok" for r in report.results)
    # Per profile nothing changed: the cloaked script was in each profile's own baseline.
    per_profile = [f for f in report.findings if f.detector != "cloaking"]
    assert [f for f in per_profile if f.severity >= Severity.MEDIUM] == [], detail
    assert not [f for f in per_profile if f.change_type in {"added", "hash_changed"}], detail
    (finding,) = [f for f in report.findings if f.detector == "cloaking"]
    assert finding.detector == "cloaking", detail
    assert finding.subject.startswith("script:") and finding.subject.endswith("/lib/cloaked.js")
    assert finding.severity == Severity.HIGH
    assert finding.evidence["present_in"] == ["mobile-safari-ish"]
    assert "iPhone" in finding.evidence["user_agents"]["mobile-safari-ish"]
    assert report.exit_code == 1


@pytest.mark.browser
@pytest.mark.integration
def test_clean_lab_does_not_diverge_across_profiles(clean_lab, capturer, tmp_path):
    project = _project(tmp_path, clean_lab.checkout_url)
    target = project.config.targets[0]
    with project.open_store() as store:
        establish_baseline(project, store, target, capturer, reason="clean")
        report = scan(project, store, [target], capturer)
    assert [f for f in report.findings if f.detector == "cloaking"] == []
    assert report.exit_code == 0


@pytest.mark.browser
@pytest.mark.integration
def test_returning_visitor_profile_visits_twice(clean_lab, capturer, tmp_path):
    profile = {
        "viewport": {"width": 1280, "height": 900},
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64) BlinkLabReturning/1.0",
        "locale": "nl-NL",
        "timezone": "Europe/Amsterdam",
        "returning_visitor": True,
    }
    project = _project(tmp_path, clean_lab.checkout_url, profiles={"returning": profile})
    target = project.config.targets[0].model_copy(update={"profiles": ["returning"]})
    with project.open_store() as store:
        snap = capturer.capture(target, "returning", project.config.profile("returning"), store)
        har = json.loads(store.get_blob(snap.blobs["har"]))
    pages = [e for e in har["log"]["entries"] if e["request"]["url"] == clean_lab.checkout_url]
    assert len(pages) == 2
    assert "lab_session" in {c.name for c in snap.cookies}
