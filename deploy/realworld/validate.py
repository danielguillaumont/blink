"""Real-world validation (Phase 22): Blink against a local WordPress + WooCommerce store.

    python deploy/realworld/validate.py --n 3 --write   # full run; regenerate the results
    python deploy/realworld/validate.py --n 1 --check   # CI: fail on a miss or a false positive

Steps, all against the loopback stack in ``deploy/realworld`` (nothing else is contacted, apart
from wordpress.org downloads of the pinned plugin and theme during provisioning):

1. ``docker compose up`` and WP-CLI provisioning (skip with ``--no-up``).
2. A fresh Blink project: ``blink init``, then ``deploy/realworld/blink.yaml``.
3. ``blink baseline --learn N`` on the clean store; ``blink inventory --sync``; ``blink approve``
   for every script the clean store loads, with ``--reads-payment-fields`` for WooCommerce's
   own checkout and card-form scripts (what an operator does after reviewing the Data flow tab).
4. ``--n`` scans of the clean store (false positives), then ``--n`` scans of each tamper
   scenario, switched through the WP-CLI mu-plugin. Each scan gets a fresh canary; for
   ``canary_beacon`` the harness stores that run's test card number with WP-CLI, so the
   inert beacon sends a constant the harness chose (CLAUDE.md safety rules).

Findings are split into *posture* (true, pre-existing facts about the store, such as a missing
HSTS header on plain http) and *changes*. A false positive is a change reported on the clean
store; a detection is the scenario's expected finding, at its expected severity, on every
profile.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
COMPOSE_FILE = HERE / "docker-compose.yml"
DOC = ROOT / "docs" / "realworld-validation.md"
START, END = "<!-- realworld:start -->", "<!-- realworld:end -->"
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
PROFILES = ("desktop-chrome", "mobile-safari-ish")
TARGET = "woo-checkout"
STORE_URL = "http://127.0.0.1:8090"

SCENARIOS = ("new_third_party_script", "csp_weakened", "form_overlay", "canary_beacon")
EXPECTED: dict[str, tuple[tuple[str, str, str], ...]] = {
    # (detector, change_type, minimum severity): any one of them, on every profile.
    "new_third_party_script": (("scripts", "added", "high"), ("inventory", "unapproved", "high")),
    "csp_weakened": (("headers", "csp_weakened", "high"),),
    "form_overlay": (("forms", "form_added", "high"), ("forms", "payment_input_added", "high")),
    "canary_beacon": (("dataflow", "exfiltration", "critical"),),
}
# True statements about the store that every scan repeats (they are not changes).
POSTURE = {
    ("headers", "header_missing"),
    ("headers", "csp_weakness"),
    ("headers", "csp_missing"),
    ("scripts", "sri_missing"),
}
# WooCommerce's own scripts that legitimately read the card fields (checkout serialization and
# jquery.payment formatting). An operator approves them after reviewing the Data flow tab.
CARD_READERS = (
    "/wp-content/plugins/woocommerce/assets/js/frontend/checkout.min.js",
    "/wp-content/plugins/woocommerce/assets/js/frontend/credit-card-form.min.js",
    "/wp-content/plugins/woocommerce/assets/js/jquery-payment/jquery.payment.min.js",
)


# -- results -----------------------------------------------------------------------------
@dataclass
class Sample:
    scenario: str
    repetition: int
    duration_s: float
    findings: list[dict[str, str]] = field(default_factory=list)
    """``{profile, severity, detector, change_type, title}`` for findings at ``low`` or above."""
    error: str | None = None

    def changes(self) -> list[dict[str, str]]:
        return [f for f in self.findings if (f["detector"], f["change_type"]) not in POSTURE]

    def posture(self) -> list[dict[str, str]]:
        return [f for f in self.findings if (f["detector"], f["change_type"]) in POSTURE]

    def detected(self) -> bool:
        wanted = EXPECTED.get(self.scenario, ())
        if self.error or not wanted:
            return False
        for profile in PROFILES:
            if not any(
                f["profile"] == profile
                and (f["detector"], f["change_type"]) == (det, change)
                and SEVERITY_ORDER.index(f["severity"]) >= SEVERITY_ORDER.index(minimum)
                for f in self.findings
                for det, change, minimum in wanted
            ):
                return False
        return True

    def max_severity(self) -> str | None:
        levels = [SEVERITY_ORDER.index(f["severity"]) for f in self.findings]
        return SEVERITY_ORDER[max(levels)] if levels else None


@dataclass
class Result:
    n: int
    started_at: str
    environment: dict[str, str]
    setup: dict[str, Any]
    samples: list[Sample]

    def of(self, scenario: str) -> list[Sample]:
        return [s for s in self.samples if s.scenario == scenario]

    def false_positives(self) -> list[Sample]:
        return [s for s in self.of("clean") if s.error or s.changes()]

    def misses(self) -> list[Sample]:
        return [s for s in self.samples if s.scenario != "clean" and not s.detected()]

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    @classmethod
    def from_json(cls, text: str) -> Result:
        data = json.loads(text)
        data["samples"] = [Sample(**s) for s in data["samples"]]
        return cls(**data)


# -- stack -------------------------------------------------------------------------------
def run(cmd: Sequence[str], *, cwd: Path | None = None, check: bool = True) -> str:
    env = {**os.environ, "MSYS_NO_PATHCONV": "1", "PYTHONUTF8": "1"}
    proc = subprocess.run(  # noqa: S603 - fixed local commands (docker, blink)
        list(cmd), cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8"
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd)} exited {proc.returncode}:\n{proc.stdout[-2000:]}{proc.stderr[-4000:]}"
        )
    return proc.stdout


def compose(*args: str, check: bool = True) -> str:
    return run(["docker", "compose", "-f", str(COMPOSE_FILE), *args], check=check)


def wpcli(*args: str) -> str:
    return compose("run", "--rm", "-T", "wpcli", *args)


def set_scenario(name: str, canary: str | None = None) -> None:
    wpcli("scenario", name, *([canary] if canary else []))


def blink(*args: str, cwd: Path) -> str:
    return run([sys.executable, "-m", "blink_visual", *args], cwd=cwd)


def store_versions() -> dict[str, str]:
    versions = {}
    for label, cmd in (
        ("wordpress", ("wp", "core", "version")),
        ("woocommerce", ("wp", "plugin", "get", "woocommerce", "--field=version")),
        ("storefront", ("wp", "theme", "get", "storefront", "--field=version")),
    ):
        try:
            versions[label] = wpcli(*cmd).strip().splitlines()[-1]
        except (RuntimeError, IndexError):
            versions[label] = "unknown"
    return versions


# -- the run -----------------------------------------------------------------------------
def prepare_project(workdir: Path) -> Path:
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)
    blink("init", cwd=workdir)
    shutil.copyfile(HERE / "blink.yaml", workdir / "blink.yaml")
    return workdir


def approve_clean_inventory(workdir: Path) -> dict[str, int]:
    rows = json.loads(blink("inventory", "--sync", "--json", cwd=workdir))["scripts"]
    ids = [r["id"] for r in rows if not r["approved"]]
    readers = [r["id"] for r in rows if any(p in r["script"] for p in CARD_READERS)]
    if ids:
        blink(
            "approve",
            *ids,
            "--justification",
            "Loaded by the clean WooCommerce store (validation baseline)",
            "--owner",
            "realworld-validation",
            cwd=workdir,
        )
    if readers:
        blink(
            "approve",
            *readers,
            "--reads-payment-fields",
            "--justification",
            "WooCommerce checkout serialization and card-form formatting",
            "--owner",
            "realworld-validation",
            cwd=workdir,
        )
    kinds: dict[str, int] = {}
    for row in rows:
        kinds[row["type"]] = kinds.get(row["type"], 0) + 1
    return {"scripts": len(rows), "card_readers": len(readers), **kinds}


def learned_summary(workdir: Path) -> dict[str, int]:
    import yaml

    data = yaml.safe_load((workdir / "blink.learned.yaml").read_text("utf-8")) or {}
    target = (data.get("targets") or {}).get(TARGET) or {}
    normalize = target.get("normalize") or {}
    return {
        "volatile_attributes": len(normalize.get("volatile_attributes") or []),
        "volatile_text": len(normalize.get("volatile_text") or []),
        "volatile_query": len(normalize.get("volatile_query") or []),
        "rotating_inline_scripts": len(target.get("inline_scripts") or []),
        "script_query_params": len(target.get("query_params") or []),
        "visual_masks": len(target.get("visual_masks") or []),
        "structural_not_learned": len(target.get("structural") or []),
    }


def scan_once(
    project_dir: Path, scenario: str, repetition: int, capturer: Any, use_canary: bool
) -> Sample:
    from blink_visual.canary import Canary
    from blink_visual.findings import Severity
    from blink_visual.project import Project
    from blink_visual.scan import scan

    canary = Canary.generate()
    capturer.canary_factory = lambda c=canary: c
    set_scenario(scenario, canary.pan if use_canary else None)
    project = Project.load(project_dir / "blink.yaml")
    start = time.perf_counter()
    try:
        with project.open_store() as store:
            report = scan(project, store, [project.config.target(TARGET)], capturer)
    except Exception as exc:  # a broken run is a result too
        return Sample(scenario, repetition, round(time.perf_counter() - start, 2), error=str(exc))
    finally:
        capturer.canary_factory = Canary.generate
    elapsed = round(time.perf_counter() - start, 2)
    errors = [str(r.error) for r in report.results if r.status != "ok"]
    return Sample(
        scenario,
        repetition,
        elapsed,
        findings=[
            {
                "profile": f.profile,
                "severity": f.severity.label,
                "detector": f.detector,
                "change_type": f.change_type,
                "title": f.title[:200],
            }
            for f in report.findings
            if f.severity >= Severity.LOW
        ],
        error="; ".join(errors) or None,
    )


def run_validation(
    n: int,
    workdir: Path,
    *,
    up: bool = True,
    learn: int = 3,
    scenarios: Sequence[str] = SCENARIOS,
    progress: Callable[[str], None] = print,
) -> Result:
    from blink_visual._meta import dist_version
    from blink_visual.capture.browser import Capturer

    started = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    setup: dict[str, Any] = {}
    if up:
        progress("docker compose up")
        t = time.perf_counter()
        compose("up", "-d", "--wait", "--wait-timeout", "300")
        setup["stack_up_s"] = round(time.perf_counter() - t, 1)
        progress("provisioning WordPress and WooCommerce (WP-CLI)")
        t = time.perf_counter()
        wpcli("provision")
        setup["provision_s"] = round(time.perf_counter() - t, 1)
    set_scenario("clean")
    project_dir = prepare_project(workdir)
    progress(f"blink baseline --learn {learn}")
    t = time.perf_counter()
    blink("baseline", "--learn", str(learn), cwd=project_dir)
    setup["learn_s"] = round(time.perf_counter() - t, 1)
    setup["learned"] = learned_summary(project_dir)
    t = time.perf_counter()
    setup["inventory"] = approve_clean_inventory(project_dir)
    setup["approve_s"] = round(time.perf_counter() - t, 1)
    samples: list[Sample] = []
    with Capturer() as capturer:
        chromium = str(capturer.browser.version)
        for scenario in ("clean", *scenarios):
            for repetition in range(1, n + 1):
                sample = scan_once(
                    project_dir, scenario, repetition, capturer, scenario == "canary_beacon"
                )
                samples.append(sample)
                set_scenario("clean")
                verdict = (
                    ("FALSE POSITIVE" if sample.changes() or sample.error else "clean")
                    if scenario == "clean"
                    else ("detected" if sample.detected() else "MISSED")
                )
                progress(f"{scenario} #{repetition}: {verdict} ({sample.duration_s:.1f}s)")
    environment = {
        "blink": dist_version(),
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "chromium": chromium,
        **store_versions(),
    }
    return Result(n, started, environment, setup, samples)


# -- rendering ---------------------------------------------------------------------------
def _median(values: Sequence[float]) -> float | None:
    import statistics

    return round(statistics.median(values), 1) if values else None


def _counts(findings: list[dict[str, str]]) -> str:
    seen: dict[tuple[str, str, str], int] = {}
    for f in findings:
        key = (f["severity"], f["detector"], f["change_type"])
        seen[key] = seen.get(key, 0) + 1
    order = sorted(seen, key=lambda k: (-SEVERITY_ORDER.index(k[0]), k[1], k[2]))
    return ", ".join(f"{sev} `{det}.{ct}`" for sev, det, ct in order) or "none"


def render(result: Result) -> str:
    env = result.environment
    lines = [
        START,
        "",
        f"Generated by `python deploy/realworld/validate.py --n {result.n} --write` on "
        f"{result.started_at[:10]}: Blink {env.get('blink')}, WordPress {env.get('wordpress')}, "
        f"WooCommerce {env.get('woocommerce')}, Storefront {env.get('storefront')}, "
        f"Chromium {env.get('chromium')}, Python {env.get('python')}, {env.get('os')}. "
        f"Every scan covers both profiles ({', '.join(PROFILES)}).",
        "",
        "| Scenario | Scans | Result | Expected | Median scan time | Findings (low and above) |",
        "|---|---|---|---|---|---|",
    ]
    for scenario in ("clean", *SCENARIOS):
        samples = result.of(scenario)
        if not samples:
            continue
        if scenario == "clean":
            bad = [s for s in samples if s.error or s.changes()]
            verdict = "no false positives" if not bad else f"**{len(bad)} false positive scan(s)**"
            expected = "no change findings"
            findings = [f for s in samples for f in s.changes()]
        else:
            hits = sum(1 for s in samples if s.detected())
            verdict = f"detected {hits}/{len(samples)}" + ("" if hits == len(samples) else " ⚠")
            expected = " or ".join(f"{d}.{c} ≥ {m}" for d, c, m in EXPECTED[scenario])
            findings = [f for s in samples for f in s.changes()]
        median = _median([s.duration_s for s in samples if not s.error])
        lines.append(
            f"| `{scenario}` | {len(samples)} | {verdict} | {expected} | "
            f"{median if median is not None else '-'} s | {_counts(findings)} |"
        )
    posture = [f for s in result.of("clean") for f in s.posture()]
    setup = result.setup
    learned = setup.get("learned", {})
    inventory = setup.get("inventory", {})
    lines += [
        "",
        "Posture findings repeated on every scan (true statements about the store, not changes): "
        f"{_counts(posture)}.",
        "",
        f"Setup: stack up {setup.get('stack_up_s', '-')} s, provisioning "
        f"{setup.get('provision_s', '-')} s, `blink baseline --learn 3` {setup.get('learn_s')} s "
        f"(learned {learned.get('volatile_attributes', 0)} volatile attribute, "
        f"{learned.get('volatile_text', 0)} volatile text, "
        f"{learned.get('volatile_query', 0)} volatile query, "
        f"{learned.get('rotating_inline_scripts', 0)} rotating inline script and "
        f"{learned.get('visual_masks', 0)} visual mask rule(s); "
        f"{learned.get('structural_not_learned', 0)} structural difference(s) not learned), "
        f"inventory of {inventory.get('scripts')} scripts "
        f"({inventory.get('first-party', 0)} first-party, "
        f"{inventory.get('third-party', 0)} third-party, {inventory.get('inline', 0)} inline; "
        f"{inventory.get('card_readers', 0)} approved to read card fields).",
        "",
        END,
    ]
    return "\n".join(lines)


def write_doc(result: Result, path: Path = DOC) -> None:
    text = path.read_text("utf-8")
    block = render(result)
    pattern = re.compile(re.escape(START) + r".*?" + re.escape(END), re.DOTALL)
    if not pattern.search(text):
        raise SystemExit(f"{path} has no {START} ... {END} block")
    path.write_text(pattern.sub(lambda _m: block, text), "utf-8", newline="\n")


def check(result: Result) -> list[str]:
    problems = [
        f"false positive on the clean store (scan {s.repetition}): "
        + (s.error or _counts(s.changes()))
        for s in result.false_positives()
    ]
    problems += [
        f"{s.scenario} #{s.repetition} not detected: " + (s.error or _counts(s.changes()))
        for s in result.misses()
    ]
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--n", type=int, default=3, help="scans per scenario (default 3)")
    parser.add_argument("--learn", type=int, default=3, help="learning captures (default 3)")
    parser.add_argument("--no-up", action="store_true", help="the stack is already provisioned")
    parser.add_argument("--down", action="store_true", help="docker compose down -v at the end")
    parser.add_argument(
        "--workdir", type=Path, default=HERE / ".work", help="Blink project directory (recreated)"
    )
    parser.add_argument("--json", type=Path, help="write the raw results here")
    parser.add_argument("--from-json", type=Path, help="render saved results instead of running")
    parser.add_argument("--write", action="store_true", help=f"update the results in {DOC.name}")
    parser.add_argument("--check", action="store_true", help="exit 1 on a miss or false positive")
    parser.add_argument("--scenario", action="append", choices=SCENARIOS, help="limit scenarios")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # the tables use ≥ and ⚠ (a Windows console is cp1252)
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")
    if args.from_json:
        result = Result.from_json(args.from_json.read_text("utf-8"))
    else:
        try:
            result = run_validation(
                args.n,
                args.workdir,
                up=not args.no_up,
                learn=args.learn,
                scenarios=args.scenario or SCENARIOS,
            )
        finally:
            if args.down:
                compose("down", "-v", "--remove-orphans", check=False)
    if args.json:
        args.json.write_text(result.to_json(), "utf-8")
    print(render(result))
    if args.write:
        write_doc(result)
    if args.check:
        problems = check(result)
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
