"""Phase 17 end to end: an obfuscated inert lab script is deobfuscated, YARA-clean, and shown
side by side with its raw source in the dashboard."""

from __future__ import annotations

import pytest
import yaml

from blink_visual.lab import lab_target
from blink_visual.project import Project
from blink_visual.scan import establish_baseline, scan

pytestmark = [pytest.mark.browser, pytest.mark.integration]


def test_obfuscated_script_is_deobfuscated_and_shown(lab, capturer, tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from blink_visual.server import create_app

    (tmp_path / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [lab_target(lab.checkout_url)]}), encoding="utf-8"
    )
    project = Project.load(tmp_path / "blink.yaml")
    target = project.config.targets[0]
    lab.set_scenario("clean")
    with project.open_store() as store:
        establish_baseline(
            project, store, target, capturer, reason="clean", profiles=["desktop-chrome"]
        )
        lab.set_scenario("obfuscated_inert_script")
        try:
            report = scan(project, store, [target], capturer, profiles=["desktop-chrome"])
        finally:
            lab.set_scenario("clean")
    (added,) = [
        f for f in report.findings if f.change_type == "added" and "obfuscated.js" in f.subject
    ]
    deob = added.evidence["deobfuscation"]
    assert "string_array" in deob["steps"] and deob["strings_resolved"] >= 10
    assert added.attributes["deobfuscated"] is True
    assert [f for f in report.findings if f.change_type == "yara_match"] == []

    client = TestClient(create_app(project, token="t" * 32))
    page = client.get(f"/findings/{report.run_id}/{added.id}")
    assert page.status_code == 200
    assert "Deobfuscated source" in page.text
    assert "Thanks for shopping at the Blink lab" in page.text
    assert "setAttribute(&#34;data-lab-badge&#34;" in page.text or (
        'setAttribute("data-lab-badge"' in page.text
    )
