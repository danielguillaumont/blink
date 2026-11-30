"""The Docker demo's path without a test harness: the target ``blink init --lab`` writes hands
the lab its own per-run canary through the journey, so a daemon-style scan (default canary
factory, nothing set on the lab) gets the critical ``dataflow.exfiltration`` finding.

Everything runs on loopback (the lab).
"""

from __future__ import annotations

import json

import pytest
import yaml

from blink_visual.findings import Severity
from blink_visual.lab import lab_demo_target
from blink_visual.lab.scenarios import DEFAULT_LAB_CANARY
from blink_visual.project import Project
from blink_visual.scan import establish_baseline, scan

pytestmark = [pytest.mark.browser, pytest.mark.integration]


def test_daemon_style_scan_gets_critical_exfiltration_without_a_harness(
    clean_lab, capturer, tmp_path
):
    target = lab_demo_target(clean_lab.state.shop_origin)
    (tmp_path / "blink.yaml").write_text(yaml.safe_dump({"targets": [target]}), encoding="utf-8")
    project = Project.load(tmp_path / "blink.yaml")
    target_config = project.config.targets[0]
    with project.open_store() as store:
        establish_baseline(project, store, target_config, capturer)
        clean_lab.set_scenario("canary_beacon_base64")  # no canary: as `blink lab --scenario`
        report = scan(project, store, [target_config], capturer)
        exfil = [
            f
            for f in report.findings
            if f.detector == "dataflow" and f.change_type == "exfiltration"
        ]
        assert {f.profile for f in exfil} == set(target_config.profiles), report.findings
        assert all(f.severity == Severity.CRITICAL for f in exfil)
        # Each profile's browser got its own run token; the lab never fell back to its default.
        assert len(clean_lab.state.run_canaries) >= 2 * len(target_config.profiles)
        assert DEFAULT_LAB_CANARY not in clean_lab.state.run_canaries.values()

        # The canary that went through the lab's URL is not kept in what Blink stores.
        pans = set(clean_lab.state.run_canaries.values())
        for result in report.results:
            assert result.current_snapshot is not None
            snap = store.load_snapshot(result.current_snapshot)
            urls = [r.url for r in snap.requests]
            assert any("/__lab/canary?pan=" in u for u in urls)
            assert not any(pan in u for u in urls for pan in pans)
            har = store.get_blob(snap.blobs["har"]).decode("utf-8")
            assert not any(pan in har for pan in pans)
            json.loads(har)


def test_journey_targets_hash_scripts_that_load_on_several_pages(clean_lab, capturer, tmp_path):
    """The demo journey loads the checkout twice (the page itself, then via ``/__lab/canary``).
    Scripts must be hashed from the last load: the body of the first page's response is gone
    once the journey navigates, which left every script unhashed and a changed script unseen."""
    target = lab_demo_target(clean_lab.state.shop_origin)
    (tmp_path / "blink.yaml").write_text(yaml.safe_dump({"targets": [target]}), encoding="utf-8")
    project = Project.load(tmp_path / "blink.yaml")
    target_config = project.config.targets[0]
    with project.open_store() as store:
        baseline = establish_baseline(project, store, target_config, capturer)
        for snap in baseline:
            external = [s for s in snap.scripts if not s.inline]
            assert external, snap.scripts
            assert all(s.sha384 for s in external), [(s.url, s.sha384) for s in external]
        clean_lab.set_scenario("modified_approved_script")
        report = scan(project, store, [target_config], capturer)
        changed = [f for f in report.findings if f.change_type == "hash_changed"]
        assert {f.profile for f in changed} == set(target_config.profiles), report.findings
        assert all(f.subject.endswith("/static/app.js") for f in changed)
