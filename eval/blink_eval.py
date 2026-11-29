"""Blink's evaluation harness: every lab scenario, N times, in three configurations.

    python eval/blink_eval.py --n 5 --write          # docs/benchmarks.md + the README table
    python eval/blink_eval.py --n 1 --check          # CI: fail on any regression

Each repetition switches the localhost lab to a scenario and runs one ``blink scan`` of both
profiles (desktop and mobile), exactly as the daemon would. A scan **detects** an attack when it
produces at least one finding at ``low`` or above, and it **alerts** when one is at the default
gate, ``high``. On ``clean`` and ``noise_only``, any finding at ``low`` or above is a **false
positive**. The three configurations:

- ``tuned``: the lab target with hand-written masks and normalisation, data-flow tracing on.
- ``learned``: the bare target (no masks, no rules) after ``blink baseline --learn 3``.
- ``bare``: the bare target with a single plain baseline; benign scenarios only. It shows the
  noise that learning removes.

Only the localhost lab is ever scanned.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import statistics
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
BENIGN = ("clean", "noise_only")
PROFILES = ("desktop-chrome", "mobile-safari-ish")
MODES = ("tuned", "learned", "bare")
README_START, README_END = "<!-- benchmarks:start -->", "<!-- benchmarks:end -->"
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


# -- results -----------------------------------------------------------------------------
@dataclass
class ScanSample:
    """One scan of one scenario in one configuration."""

    mode: str
    scenario: str
    repetition: int
    duration_s: float
    """Wall-clock time of the scan (every profile), from scenario switch to recorded report."""
    findings: list[tuple[str, str, str, str]] = field(default_factory=list)
    """``(profile, severity, detector, change_type)`` for findings at ``low`` or above."""
    error: str | None = None

    @property
    def attack(self) -> bool:
        return self.scenario not in BENIGN

    def flagged(self, profile: str | None = None, minimum: str = "low") -> bool:
        floor = SEVERITY_ORDER.index(minimum)
        return any(
            SEVERITY_ORDER.index(sev) >= floor and (profile is None or prof == profile)
            for prof, sev, _det, _ct in self.findings
        )

    @property
    def max_severity(self) -> str | None:
        levels = [SEVERITY_ORDER.index(sev) for _p, sev, _d, _c in self.findings]
        return SEVERITY_ORDER[max(levels)] if levels else None


@dataclass
class EvalResult:
    n: int
    samples: list[ScanSample]
    started_at: str
    environment: dict[str, str]

    def of(self, mode: str, attack: bool | None = None) -> list[ScanSample]:
        return [
            s
            for s in self.samples
            if s.mode == mode and s.error is None and (attack is None or s.attack == attack)
        ]

    def metrics(self, mode: str) -> dict[str, Any]:
        attacks, benign = self.of(mode, True), self.of(mode, False)
        detected = [s for s in attacks if s.flagged()]
        durations = [s.duration_s for s in self.of(mode)]
        return {
            "mode": mode,
            "attack_scans": len(attacks),
            "detected": len(detected),
            "detection_rate": _rate(len(detected), len(attacks)),
            "alerted": sum(1 for s in attacks if s.flagged(minimum="high")),
            "alert_rate": _rate(sum(1 for s in attacks if s.flagged(minimum="high")), len(attacks)),
            "benign_scans": len(benign),
            "false_positives": sum(1 for s in benign if s.flagged()),
            "false_positive_rate": _rate(sum(1 for s in benign if s.flagged()), len(benign)),
            "time_to_detect_median_s": _median([s.duration_s for s in detected]),
            "time_to_detect_p95_s": _p95([s.duration_s for s in detected]),
            "scan_median_s": _median(durations),
            "scan_p95_s": _p95(durations),
            "errors": sum(1 for s in self.samples if s.mode == mode and s.error),
        }

    def by_scenario(self, mode: str) -> list[dict[str, Any]]:
        rows = []
        for scenario in dict.fromkeys(s.scenario for s in self.samples if s.mode == mode):
            runs = [s for s in self.of(mode) if s.scenario == scenario]
            if not runs:
                continue
            kinds = sorted({f"{d}.{c}" for s in runs for _p, _sev, d, c in s.findings})
            worst = [s.max_severity for s in runs if s.max_severity]
            rows.append(
                {
                    "scenario": scenario,
                    "attack": runs[0].attack,
                    "runs": len(runs),
                    "flagged": sum(1 for s in runs if s.flagged()),
                    "by_profile": {p: sum(1 for s in runs if s.flagged(p)) for p in PROFILES},
                    "max_severity": max(worst, key=SEVERITY_ORDER.index) if worst else None,
                    "findings": kinds,
                }
            )
        return rows

    def to_dict(self) -> dict[str, Any]:
        modes = [m for m in MODES if any(s.mode == m for s in self.samples)]
        return {
            "n": self.n,
            "started_at": self.started_at,
            "environment": self.environment,
            "metrics": {m: self.metrics(m) for m in modes},
            "scenarios": {m: self.by_scenario(m) for m in modes},
            "samples": [asdict(s) for s in self.samples],
        }


def load_result(path: Path) -> EvalResult:
    """An :class:`EvalResult` from ``--json`` output (re-render without re-running)."""
    data = json.loads(path.read_text("utf-8"))
    samples = [
        ScanSample(
            s["mode"],
            s["scenario"],
            s["repetition"],
            s["duration_s"],
            [tuple(f) for f in s["findings"]],  # type: ignore[misc]
            s.get("error"),
        )
        for s in data["samples"]
    ]
    return EvalResult(data["n"], samples, data["started_at"], data["environment"])


def _rate(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _median(values: Sequence[float]) -> float | None:
    return round(statistics.median(values), 2) if values else None


def _p95(values: Sequence[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))], 2)


# -- running -----------------------------------------------------------------------------
def bare_target(checkout_url: str) -> dict[str, Any]:
    return {
        "name": "lab-bare",
        "url": checkout_url,
        "profiles": list(PROFILES),
        "payment_region": "#payment",
        "wait_for": "#checkout-form",
        "timeout_s": 30,
        "dataflow": {"enabled": True, "observe_ms": 1200},
    }


def _target_for(mode: str, checkout_url: str) -> dict[str, Any]:
    from blink_visual.lab import lab_target

    if mode == "tuned":
        return {**lab_target(checkout_url), "dataflow": {"enabled": True, "observe_ms": 1200}}
    return bare_target(checkout_url)


def run_mode(
    mode: str,
    scenarios: Sequence[str],
    n: int,
    lab: Any,
    capturer: Any,
    workdir: Path,
    progress: Callable[[str], None] = lambda _msg: None,
) -> list[ScanSample]:
    """Baseline once for ``mode`` (on ``clean``), then scan each scenario ``n`` times."""
    from blink_visual.canary import Canary
    from blink_visual.findings import Severity
    from blink_visual.project import Project
    from blink_visual.scan import establish_baseline, learn_baseline, scan

    root = workdir / mode
    root.mkdir(parents=True, exist_ok=True)
    (root / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [_target_for(mode, lab.checkout_url)]}), "utf-8"
    )
    project = Project.load(root / "blink.yaml")
    samples: list[ScanSample] = []
    with project.open_store() as store:
        lab.set_scenario("clean")
        target = project.config.targets[0]
        if mode == "learned":
            learn_baseline(project, store, target, capturer, captures=3, reason="eval")
            project = Project.load(root / "blink.yaml")  # apply the learned rules
            target = project.config.targets[0]
        else:
            establish_baseline(project, store, target, capturer, reason="eval")
        for scenario in scenarios:
            for repetition in range(1, n + 1):
                # A fresh canary per scan, handed to the lab the way the tests do (a lab query
                # parameter), so canary scenarios beacon this run's test card number.
                canary = Canary.generate()
                capturer.canary_factory = lambda c=canary: c
                lab.set_scenario(scenario, canary=canary.pan)
                start = time.perf_counter()
                try:
                    report = scan(project, store, [target], capturer)
                    elapsed = time.perf_counter() - start
                except Exception as exc:  # recorded, not fatal: a broken run is a result too
                    samples.append(
                        ScanSample(
                            mode,
                            scenario,
                            repetition,
                            time.perf_counter() - start,
                            error=f"{type(exc).__name__}: {exc}",
                        )
                    )
                    continue
                finally:
                    lab.set_scenario("clean")
                    capturer.canary_factory = Canary.generate
                errors = [r.error for r in report.results if r.status != "ok"]
                samples.append(
                    ScanSample(
                        mode,
                        scenario,
                        repetition,
                        round(elapsed, 3),
                        findings=[
                            (f.profile, f.severity.label, f.detector, f.change_type)
                            for f in report.findings
                            if f.severity >= Severity.LOW
                        ],
                        error="; ".join(str(e) for e in errors) or None,
                    )
                )
                progress(f"{mode} {scenario} #{repetition}: {samples[-1].max_severity or '-'}")
    return samples


def environment(capturer: Any) -> dict[str, str]:
    from blink_visual._meta import dist_version

    try:
        chromium = str(capturer.browser.version)
    except Exception:  # an unstarted capturer only loses the version line
        chromium = "unknown"
    return {
        "blink": dist_version(),
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "chromium": chromium,
    }


def run_eval(
    n: int,
    modes: Iterable[str] = MODES,
    scenarios: Sequence[str] | None = None,
    progress: Callable[[str], None] = lambda _msg: None,
) -> EvalResult:
    from blink_visual.capture.browser import Capturer
    from blink_visual.lab import SCENARIOS
    from blink_visual.lab.server import Lab

    chosen = list(scenarios or SCENARIOS)
    started = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    samples: list[ScanSample] = []
    with Lab() as lab, Capturer() as capturer, tempfile.TemporaryDirectory() as tmp:
        env = environment(capturer)
        for mode in modes:
            wanted = [s for s in chosen if s in BENIGN] if mode == "bare" else chosen
            samples += run_mode(mode, wanted, n, lab, capturer, Path(tmp), progress)
    return EvalResult(n=n, samples=samples, started_at=started, environment=env)


# -- reporting ---------------------------------------------------------------------------
def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _secs(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1f} s"


MODE_LABEL = {
    "tuned": "Hand-tuned target",
    "learned": "Bare target + `--learn 3`",
    "bare": "Bare target, plain baseline",
}


def summary_table(result: EvalResult) -> str:
    lines = [
        "| Configuration | Detection | Alerted at `high` | False positives "
        "| Time to detect (median / p95) | Scan, 2 profiles (median) |",
        "|---|---|---|---|---|---|",
    ]
    for mode in MODES:
        if not any(s.mode == mode for s in result.samples):
            continue
        m = result.metrics(mode)
        detection = (
            f"{_pct(m['detection_rate'])} ({m['detected']}/{m['attack_scans']})"
            if m["attack_scans"]
            else "not measured"
        )
        alerted = _pct(m["alert_rate"]) if m["attack_scans"] else "n/a"
        ttd = (
            f"{_secs(m['time_to_detect_median_s'])} / {_secs(m['time_to_detect_p95_s'])}"
            if m["attack_scans"]
            else "n/a"
        )
        lines.append(
            f"| {MODE_LABEL[mode]} | {detection} | {alerted} | "
            f"{_pct(m['false_positive_rate'])} ({m['false_positives']}/{m['benign_scans']}) | "
            f"{ttd} | {_secs(m['scan_median_s'])} |"
        )
    return "\n".join(lines)


def scenario_table(result: EvalResult, mode: str) -> str:
    lines = [
        "| Scenario | Flagged | Desktop | Mobile | Highest severity | Findings |",
        "|---|---|---|---|---|---|",
    ]
    for row in result.by_scenario(mode):
        kind = "" if row["attack"] else " (benign)"
        lines.append(
            f"| `{row['scenario']}`{kind} | {row['flagged']}/{row['runs']} | "
            f"{row['by_profile']['desktop-chrome']}/{row['runs']} | "
            f"{row['by_profile']['mobile-safari-ish']}/{row['runs']} | "
            f"{row['max_severity'] or '–'} | "
            f"{', '.join(f'`{k}`' for k in row['findings']) or '–'} |"
        )
    return "\n".join(lines)


def render_benchmarks(result: EvalResult) -> str:
    env = result.environment
    misses = [
        row["scenario"]
        for mode in ("tuned", "learned")
        for row in result.by_scenario(mode)
        if row["attack"] and row["flagged"] < row["runs"]
    ]
    errors = sum(1 for s in result.samples if s.error)
    parts = [
        "# Benchmarks",
        "",
        "Generated by `python eval/blink_eval.py --n "
        f"{result.n} --write` on {result.started_at[:10]}. Don't edit by hand; rerun the "
        "harness instead. CI runs the same harness with `--n 1 --check` on every pull request "
        "and fails on any missed attack or false positive.",
        "",
        f"Environment: Blink {env.get('blink')}, Python {env.get('python')}, Chromium "
        f"{env.get('chromium')}, {env.get('os')}. All numbers come from the localhost lab "
        "(`blink lab`), never a third-party site.",
        "",
        "## Summary",
        "",
        summary_table(result),
        "",
        "## Method",
        "",
        f"- Every lab scenario is run **{result.n}×** per configuration. Each run switches the "
        "lab to the scenario and performs one `blink scan` of both profiles "
        "(`desktop-chrome`, `mobile-safari-ish`), exactly as the daemon does.",
        "- **Detection**: the scan produced at least one finding at `low` or above. "
        "**Alerted at `high`**: at least one finding at the default gate (`--fail-on high`), "
        "which is what pages someone.",
        "- **False positive**: any finding at `low` or above on `clean` (the known-good page "
        "with rotating tokens, timestamps and promos) or `noise_only` (extra benign churn).",
        "- **Time to detect** is the wall-clock time from the change appearing to the scan "
        "that reports it being recorded. Every attack here is caught by the first scan after "
        "it appears, so in production add the schedule interval (default 15 minutes, plus "
        "jitter) to get the worst case.",
        "- **Configurations**: *hand-tuned* is the lab target with masks and normalisation "
        "written for it (`blink.lab.lab_target`), with data-flow tracing on. *Learned* is the "
        "same page with **no** masks or rules, baselined with `blink baseline --learn 3`. "
        "*Plain* is that bare page with a single ordinary baseline, measured on the benign "
        "scenarios only to show the noise that learning removes.",
        "",
        "## Per scenario: hand-tuned target",
        "",
        scenario_table(result, "tuned"),
        "",
    ]
    if any(s.mode == "learned" for s in result.samples):
        parts += ["## Per scenario: learned baseline", "", scenario_table(result, "learned"), ""]
    if any(s.mode == "bare" for s in result.samples):
        parts += ["## Bare target without learning", "", scenario_table(result, "bare"), ""]
    parts += [
        "## Reading these numbers honestly",
        "",
        "- The lab scenarios are Blink's own test set, so a 100% detection rate on them is a "
        "regression guard, not a claim about unseen attacks. Real skimmers are written to "
        "evade exactly this kind of tool; see the [threat model](threat-model.md) for what "
        "Blink doesn't cover.",
        "- `cloaked_by_user_agent` serves its script to the mobile profile only. Blink "
        "catches it because it scans both profiles in one run and compares them. A skimmer "
        "that cloaks against every profile Blink uses would not be seen.",
        "- Scan time covers two Chromium page loads plus the data-flow observation window "
        "(1.2 s per profile here) and the comparison.",
    ]
    below_gate = sorted(
        row["scenario"]
        for row in result.by_scenario("tuned")
        if row["attack"] and row["flagged"] and row["max_severity"] in ("low", "medium")
    )
    if below_gate:
        parts.append(
            "- Detected, but graded below the `high` gate (no page by default): "
            + ", ".join(f"`{name}`" for name in below_gate)
            + "."
        )
    bare = [s for s in result.of("bare") if s.flagged()]
    if bare:
        kinds = sorted({f"{d}.{c}" for s in bare for _p, _sev, d, c in s.findings})
        worst = max((s.max_severity or "low" for s in bare), key=SEVERITY_ORDER.index)
        parts.append(
            f"- Without learning or masks, the bare page produced "
            f"{', '.join(f'`{k}`' for k in kinds)} (up to `{worst}`) on {len(bare)} of "
            f"{len(result.of('bare'))} benign scans: rotating tokens and timestamps. "
            "`--learn` removes that noise without hand-written rules."
        )
    if misses:
        parts.append(
            "- Missed in at least one run: "
            + ", ".join(f"`{m}`" for m in sorted(set(misses)))
            + "."
        )
    if errors:
        parts.append(f"- {errors} scan(s) failed and are excluded from the rates.")
    return "\n".join(parts) + "\n"


def readme_block(result: EvalResult) -> str:
    return (
        f"{README_START}\n"
        f"Measured by the [evaluation harness](docs/benchmarks.md) on every lab scenario × 2 "
        f"profiles, {result.n} runs each ({result.started_at[:10]}):\n\n"
        f"{summary_table(result)}\n"
        f"{README_END}"
    )


def update_readme(readme: Path, result: EvalResult) -> bool:
    text = readme.read_text("utf-8")
    pattern = re.compile(re.escape(README_START) + ".*?" + re.escape(README_END), re.DOTALL)
    if not pattern.search(text):
        return False
    readme.write_bytes(pattern.sub(lambda _m: readme_block(result), text).encode("utf-8"))
    return True


def check(result: EvalResult) -> list[str]:
    """Regressions: any failed scan, missed attack or false positive in tuned/learned."""
    problems = [
        f"{s.mode} {s.scenario} #{s.repetition}: {s.error}" for s in result.samples if s.error
    ]
    for mode in ("tuned", "learned"):
        for row in result.by_scenario(mode):
            if row["attack"] and row["flagged"] < row["runs"]:
                problems.append(
                    f"{mode}: missed {row['scenario']} ({row['flagged']}/{row['runs']})"
                )
            if not row["attack"] and row["flagged"]:
                problems.append(
                    f"{mode}: false positive on {row['scenario']}: {', '.join(row['findings'])}"
                )
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--n", type=int, default=5, help="runs per scenario and configuration")
    parser.add_argument("--mode", action="append", choices=MODES, help="default: all three")
    parser.add_argument("--scenario", action="append", help="default: every lab scenario")
    parser.add_argument("--write", action="store_true", help="write docs/benchmarks.md and README")
    parser.add_argument("--json", type=Path, help="also write the raw results as JSON")
    parser.add_argument("--check", action="store_true", help="exit 1 on any regression")
    parser.add_argument("--from-json", type=Path, help="re-render saved results; scan nothing")
    args = parser.parse_args(argv)
    if args.n < 1:
        parser.error("--n must be at least 1")
    if args.from_json:
        result = load_result(args.from_json)
    else:
        result = run_eval(
            args.n,
            modes=args.mode or MODES,
            scenarios=args.scenario,
            progress=lambda msg: print(msg, file=sys.stderr, flush=True),
        )
    print(summary_table(result))
    if args.json and not args.from_json:
        args.json.write_text(json.dumps(result.to_dict(), indent=2), "utf-8")
    if args.write:
        (ROOT / "docs" / "benchmarks.md").write_bytes(render_benchmarks(result).encode("utf-8"))
        if not update_readme(ROOT / "README.md", result):
            print(f"README has no {README_START} block; table not written", file=sys.stderr)
    if args.check:
        problems = check(result)
        for problem in problems:
            print(f"REGRESSION: {problem}", file=sys.stderr)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))
    raise SystemExit(main())
