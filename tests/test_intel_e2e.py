"""Phase 19 end to end: the lab's CDN domain "changes owner" (simulated RDAP registry) and its
widget changes. ``blink intel update`` talks only to the loopback lab here."""

from __future__ import annotations

import pytest
import yaml

from blink_visual.findings import Severity
from blink_visual.intel.context import intel_context
from blink_visual.intel.fetch import HttpFetcher
from blink_visual.intel.update import update_intel
from blink_visual.lab import lab_intel, lab_target
from blink_visual.project import Project
from blink_visual.scan import establish_baseline, scan

pytestmark = [pytest.mark.browser, pytest.mark.integration]

PROFILE = "desktop-chrome"


@pytest.fixture
def intel_project(lab, tmp_path):
    config = {
        "targets": [{**lab_target(lab.checkout_url), "profiles": [PROFILE]}],
        "intel": lab_intel(lab.state.shop_origin, lab.state.cdn_origin),
    }
    (tmp_path / "blink.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
    yield Project.load(tmp_path / "blink.yaml")
    lab.set_scenario("clean")


def _update(project, store) -> list[str]:
    with intel_context(project, create=True) as intel:
        summary = update_intel(project, store, intel.db, HttpFetcher(timeout=5))
    assert summary.errors == []
    return summary.domains_changed


def test_cdn_domain_changed_owner(lab, capturer, intel_project):
    project = intel_project
    target = project.config.targets[0]
    with project.open_store() as store:
        lab.set_scenario("clean")
        establish_baseline(project, store, target, capturer, reason="clean")
        assert _update(project, store) == []  # first sight of the CDN domain

        lab.set_scenario("cdn_domain_changed_owner")
        assert _update(project, store) == ["blink-lab.example"]
        report = scan(project, store, [target], capturer)
        found = {(f.detector, f.change_type): f for f in report.findings}
        changed = found[("intel", "domain_changed")]
        assert changed.subject == "blink-lab.example"
        assert changed.severity == Severity.CRITICAL  # the domain serves a payment-page script
        assert changed.evidence["before"]["registrar"] == "Lab Registrar One, Inc."
        assert changed.evidence["after"]["registrar"] == "Lab Registrar Two Ltd."
        assert found[("scripts", "sri_mismatch")].severity == Severity.CRITICAL
        assert report.exit_code == 1

        # Back to the original owner: the registration matches the baseline again.
        lab.set_scenario("clean")
        assert _update(project, store) == ["blink-lab.example"]
        report = scan(project, store, [target], capturer)
        assert [f for f in report.findings if f.severity >= Severity.LOW] == []
