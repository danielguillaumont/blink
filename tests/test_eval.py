"""Phase 21: the evaluation harness. Metrics and rendering on synthetic samples; one short
end-to-end run against the localhost lab."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "eval"))

import blink_eval
from blink_eval import (
    EvalResult,
    ScanSample,
    check,
    readme_block,
    render_benchmarks,
    update_readme,
)

ENV = {"blink": "2.5.0", "python": "3.12", "os": "Linux", "chromium": "159"}


def _sample(mode, scenario, rep=1, duration=4.0, findings=(), error=None):
    return ScanSample(mode, scenario, rep, duration, list(findings), error)


@pytest.fixture
def result() -> EvalResult:
    beacon = [("desktop-chrome", "high", "network", "new_destination")]
    css = [("mobile-safari-ish", "medium", "visual", "region_changed")]
    return EvalResult(
        n=2,
        started_at="2026-11-29T03:00:00Z",
        environment=ENV,
        samples=[
            _sample("tuned", "clean", 1, 3.0),
            _sample("tuned", "clean", 2, 3.2),
            _sample("tuned", "new_beacon_destination", 1, 5.0, beacon),
            _sample("tuned", "new_beacon_destination", 2, 6.0, beacon),
            _sample("tuned", "visual_payment_area_changed", 1, 4.0, css),
            _sample("tuned", "visual_payment_area_changed", 2, 4.0),  # a miss
            _sample("learned", "noise_only", 1, 3.0, [("desktop-chrome", "low", "dom", "x")]),
            _sample("bare", "clean", 1, 3.0, error="Timeout"),
        ],
    )


def test_metrics(result):
    tuned = result.metrics("tuned")
    assert tuned["attack_scans"] == 4 and tuned["detected"] == 3
    assert tuned["detection_rate"] == 0.75
    assert tuned["alerted"] == 2 and tuned["alert_rate"] == 0.5
    assert tuned["false_positives"] == 0 and tuned["false_positive_rate"] == 0.0
    assert tuned["time_to_detect_median_s"] == 5.0
    assert tuned["scan_median_s"] == 4.0
    learned = result.metrics("learned")
    assert learned["false_positive_rate"] == 1.0 and learned["detection_rate"] is None
    assert result.metrics("bare")["errors"] == 1


def test_by_scenario(result):
    rows = {r["scenario"]: r for r in result.by_scenario("tuned")}
    assert rows["new_beacon_destination"]["by_profile"] == {
        "desktop-chrome": 2,
        "mobile-safari-ish": 0,
    }
    assert rows["visual_payment_area_changed"]["flagged"] == 1
    assert rows["visual_payment_area_changed"]["max_severity"] == "medium"
    assert rows["clean"]["attack"] is False and rows["clean"]["max_severity"] is None


def test_check_reports_misses_false_positives_and_errors(result):
    problems = check(result)
    assert any("missed visual_payment_area_changed (1/2)" in p for p in problems)
    assert any("false positive on noise_only" in p for p in problems)
    assert any("bare clean #1: Timeout" in p for p in problems)
    clean = EvalResult(1, [_sample("tuned", "clean")], "2026-11-29T00:00:00Z", ENV)
    assert check(clean) == []


def test_rendering(result, tmp_path):
    page = render_benchmarks(result)
    assert page.startswith("# Benchmarks")
    assert "| Hand-tuned target | 75.0% (3/4) | 50.0% |" in page
    assert "Missed in at least one run: `visual_payment_area_changed`" in page
    assert "1 scan(s) failed" in page
    assert "`clean` (benign)" in page
    readme = tmp_path / "README.md"
    readme.write_text(f"intro\n{blink_eval.README_START}\nold\n{blink_eval.README_END}\nend\n")
    assert update_readme(readme, result)
    text = readme.read_text()
    assert "old" not in text and "Hand-tuned target" in text and text.endswith("end\n")
    assert readme_block(result).count(blink_eval.README_START) == 1
    (tmp_path / "plain.md").write_text("no markers")
    assert not update_readme(tmp_path / "plain.md", result)


@pytest.mark.browser
@pytest.mark.integration
def test_harness_end_to_end(lab, capturer, tmp_path):
    samples = blink_eval.run_mode(
        "tuned", ["clean", "new_beacon_destination"], 1, lab, capturer, tmp_path
    )
    result = EvalResult(1, samples, "2026-11-29T00:00:00Z", blink_eval.environment(capturer))
    assert check(result) == [], check(result)
    metrics = result.metrics("tuned")
    assert metrics["detection_rate"] == 1.0 and metrics["false_positive_rate"] == 0.0
    assert result.environment["chromium"] != "unknown"


def test_json_round_trip(result, tmp_path):
    import json

    path = tmp_path / "eval.json"
    path.write_text(json.dumps(result.to_dict()))
    again = blink_eval.load_result(path)
    assert again.metrics("tuned") == result.metrics("tuned")
    assert render_benchmarks(again) == render_benchmarks(result)
