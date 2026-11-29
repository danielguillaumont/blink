"""Phase 15 acceptance against the localhost lab: ``blink baseline --learn``.

- With an **empty** normalize config (no masks, no hand-written rules), ``clean`` and
  ``noise_only`` produce zero findings after learning from three captures.
- Every tamper scenario is still detected at its expected severity.
- A script injected while learning is never learned as noise: it is reported as a structural
  difference and still flagged as unapproved by the inventory.
"""

from __future__ import annotations

import json

import pytest
import yaml
from test_scan_e2e import EXPECTED, PROFILES, expected

from blink_visual.cli import main
from blink_visual.findings import Severity
from blink_visual.inventory import load_inventory
from blink_visual.learn import load_learned
from blink_visual.project import Project
from blink_visual.scan import learn_baseline, scan

pytestmark = [pytest.mark.browser, pytest.mark.integration]


def bare_target(checkout_url: str, name: str = "lab-bare") -> dict:
    """The lab checkout with no masks and no normalize rules at all."""
    return {
        "name": name,
        "url": checkout_url,
        "profiles": list(PROFILES),
        "payment_region": "#payment",
        "wait_for": "#checkout-form",
        "timeout_s": 30,
    }


def _project(root, checkout_url) -> Project:
    (root / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [bare_target(checkout_url)]}), encoding="utf-8"
    )
    return Project.load(root / "blink.yaml")


@pytest.fixture(scope="module")
def learned(lab, capturer, tmp_path_factory):
    lab.set_scenario("clean")
    root = tmp_path_factory.mktemp("learn")
    project = _project(root, lab.checkout_url)
    with project.open_store() as store:
        _snaps, rules = learn_baseline(
            project, store, project.config.targets[0], capturer, captures=3
        )
        assert rules.structural == []
        # Reload so the learned rules apply, as the CLI does on its next run.
        project = Project.load(root / "blink.yaml")
        yield project, store, project.config.targets[0]
    lab.set_scenario("clean")


def test_without_learning_the_bare_target_is_noisy(lab, capturer, tmp_path):
    """The control: the same bare target without --learn raises noise findings."""
    from blink_visual.scan import establish_baseline

    lab.set_scenario("clean")
    project = _project(tmp_path, lab.checkout_url)
    target = project.config.targets[0]
    with project.open_store() as store:
        establish_baseline(project, store, target, capturer, profiles=["desktop-chrome"])
        report = scan(project, store, [target], capturer, profiles=["desktop-chrome"])
    assert report.findings, "the lab rotates tokens, so an unlearned bare target must be noisy"


def test_learned_rules_file(learned):
    project, _store, target = learned
    rules = load_learned(project.learned_path).targets[target.name]
    assert rules.captures == 3
    assert rules.profiles == sorted(PROFILES)
    attributes = {a for rule in rules.normalize.volatile_attributes for a in rule.attributes}
    assert {"value", "content", "data-render-id"} <= attributes
    assert any("timestamp" in s for s in rules.normalize.volatile_text)
    assert any("promo" in s for s in rules.normalize.volatile_text)


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("scenario", list(EXPECTED))
def test_learned_baseline_matrix(learned, lab, capturer, scenario, profile):
    project, store, target = learned
    lab.set_scenario(scenario)
    try:
        report = scan(project, store, [target], capturer, profiles=[profile])
    finally:
        lab.set_scenario("clean")
    (result,) = report.results
    assert result.status == "ok", result.error
    found = {(f.detector, f.change_type): f.severity for f in report.findings}
    detail = "\n".join(
        f"{f.severity.label} {f.detector}.{f.change_type} {f.subject}" for f in report.findings
    )
    wanted = expected(scenario, profile)
    if not wanted:
        assert report.findings == [] or report.findings == (), detail
        return
    for detector, change_type, minimum in wanted:
        assert (detector, change_type) in found, f"missing {detector}.{change_type}:\n{detail}"
        assert found[(detector, change_type)] >= minimum, detail


def test_learning_on_a_noisy_page(lab, capturer, tmp_path):
    """Learning while the page rotates a cache-buster learns it as a query value only."""
    lab.set_scenario("noise_only")
    project = _project(tmp_path, lab.checkout_url)
    target = project.config.targets[0]
    try:
        with project.open_store() as store:
            _snaps, rules = learn_baseline(
                project, store, target, capturer, captures=3, profiles=["desktop-chrome"]
            )
            assert any(q.params == ["cb"] for q in rules.normalize.volatile_query), rules
            assert any(q.params == ["cb"] for q in rules.query_params), rules
            project = Project.load(tmp_path / "blink.yaml")
            for scenario in ("noise_only", "clean"):
                lab.set_scenario(scenario)
                report = scan(
                    project, store, project.config.targets, capturer, profiles=["desktop-chrome"]
                )
                assert list(report.findings) == [], scenario
    finally:
        lab.set_scenario("clean")


def test_script_injected_while_learning_is_still_unapproved(
    lab, capturer, write_project, monkeypatch, capsys
):
    """The guardrail: a script that appears during learning is never learned as noise."""
    path = write_project([bare_target(lab.checkout_url)])
    monkeypatch.chdir(path.parent)
    lab.set_scenario("clean")
    try:
        # Approve the clean page's scripts first.
        assert main(["baseline", "--profile", "desktop-chrome"]) == 0
        assert main(["inventory", "--sync", "--profile", "desktop-chrome"]) == 0
        project = Project.load(path)
        inventory = load_inventory(project.inventory_path)
        ids = [e.id for e in inventory.scripts]
        assert main(["approve", *ids, "--justification", "lab", "--owner", "qa"]) == 0
        capsys.readouterr()

        # An attacker's script appears from the second learning capture on.
        def inject(index: int) -> None:
            lab.set_scenario("new_third_party_script" if index >= 1 else "clean")

        project = Project.load(path)
        with project.open_store() as store:
            _snaps, rules = learn_baseline(
                project,
                store,
                project.config.targets[0],
                capturer,
                captures=3,
                profiles=["desktop-chrome"],
                before_capture=inject,
            )
        assert any("analytics.js" in line for line in rules.structural), rules.structural
        learned_values = rules.model_dump_json(exclude={"structural"})
        assert "analytics" not in learned_values

        # The script is in the learned baseline (so no scripts.added), yet every scan still
        # flags it as unapproved.
        assert main(["scan", "--profile", "desktop-chrome", "--json", "--fail-on", "medium"]) == 1
        report = json.loads(capsys.readouterr().out)
        unapproved = [
            f
            for f in report["findings"]
            if f["change_type"] == "unapproved" and "analytics.js" in f["subject"]
        ]
        assert unapproved, report["findings"]
        assert Severity.parse(unapproved[0]["severity"]) >= Severity.MEDIUM
        assert unapproved[0]["attributes"]["in_baseline"] is True
    finally:
        lab.set_scenario("clean")


def test_cli_baseline_learn(lab, capturer, write_project, monkeypatch, capsys):
    path = write_project([bare_target(lab.checkout_url)])
    monkeypatch.chdir(path.parent)
    lab.set_scenario("clean")
    code = main(
        ["baseline", "--learn", "2", "--learn-interval", "0s", "--profile", "desktop-chrome"]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "Learned from 2 captures of lab-bare" in out
    assert "blink.learned.yaml (review and commit it)" in out
    assert (path.parent / "blink.learned.yaml").exists()
    project = Project.load(path)
    assert "lab-bare" in project.learned
    with project.open_store() as store:
        (record,) = store.ledger.records({"baseline.learned"})
        assert record.payload["captures"] == 2
        assert len(record.payload["snapshots"]["desktop-chrome"]) == 2
    assert main(["scan", "--profile", "desktop-chrome", "--fail-on", "low"]) == 0
    with pytest.raises(SystemExit):
        main(["baseline", "--learn", "1"])


def test_learn_interval_sleeps_between_captures(lab, capturer, tmp_path):
    lab.set_scenario("clean")
    project = _project(tmp_path, lab.checkout_url)
    pauses: list[float] = []
    with project.open_store() as store:
        learn_baseline(
            project,
            store,
            project.config.targets[0],
            capturer,
            captures=3,
            interval_s=30,
            profiles=["desktop-chrome"],
            sleep=pauses.append,
        )
    assert pauses == [30, 30]
