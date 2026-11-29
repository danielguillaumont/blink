"""Baselines and scans: capture, compare with the baseline, grade and persist findings."""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from .alerts import AlertManager, Notification
from .capture.browser import Capturer, new_snapshot_id
from .capture.models import Snapshot
from .config import TargetConfig
from .detect import DetectionContext, run_detectors
from .errors import (
    EXIT_CAPTURE,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_USAGE,
    CaptureError,
    JourneyStepError,
)
from .findings import Finding, Severity
from .inventory import Inventory, load_inventory
from .journey import step_failed_finding
from .project import Project
from .rules import RuleEngine
from .store import Store, utc_now

REPORT_SCHEMA_VERSION = 2

if TYPE_CHECKING:
    from .jsanalysis.yara_scan import YaraRules
    from .learn import LearnedTarget

STATUS_OK = "ok"
STATUS_NO_BASELINE = "no_baseline"
STATUS_CAPTURE_FAILED = "capture_failed"


def blink_version() -> str:
    from ._meta import dist_version

    return dist_version()


@dataclass(frozen=True)
class TargetResult:
    target: str
    profile: str
    status: str
    baseline_snapshot: str | None = None
    current_snapshot: str | None = None
    error: str | None = None
    findings: int = 0


@dataclass(frozen=True)
class ScanReport:
    run_id: str
    started_at: str
    finished_at: str
    fail_on: Severity | None
    results: tuple[TargetResult, ...]
    findings: tuple[Finding, ...]
    blink_version: str = field(default_factory=blink_version)
    notifications: tuple[Notification, ...] = field(default=(), compare=False, repr=False)
    """Alerts opened, reopened or escalated by this run (not part of the JSON report)."""

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    @property
    def gate_failed(self) -> bool:
        return self.fail_on is not None and any(f.severity >= self.fail_on for f in self.findings)

    @property
    def exit_code(self) -> int:
        statuses = {r.status for r in self.results}
        if STATUS_CAPTURE_FAILED in statuses:
            return EXIT_CAPTURE
        if STATUS_NO_BASELINE in statuses:
            return EXIT_USAGE
        return EXIT_FINDINGS if self.gate_failed else EXIT_OK

    def to_dict(self) -> dict[str, Any]:
        counts = Counter(f.severity.label for f in self.findings)
        statuses = Counter(r.status for r in self.results)
        gate = "skipped" if self.fail_on is None else ("failed" if self.gate_failed else "passed")
        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "kind": "blink.scan",
            "run_id": self.run_id,
            "blink_version": self.blink_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "fail_on": None if self.fail_on is None else self.fail_on.label,
            "gate": gate,
            "summary": {
                "findings": len(self.findings),
                "by_severity": {s.label: counts.get(s.label, 0) for s in Severity},
                "max_severity": None if self.max_severity is None else self.max_severity.label,
                "targets": len(self.results),
                "capture_failed": statuses.get(STATUS_CAPTURE_FAILED, 0),
                "no_baseline": statuses.get(STATUS_NO_BASELINE, 0),
            },
            "targets": [
                {
                    "target": r.target,
                    "profile": r.profile,
                    "status": r.status,
                    "baseline_snapshot": r.baseline_snapshot,
                    "current_snapshot": r.current_snapshot,
                    "error": r.error,
                    "findings": r.findings,
                }
                for r in self.results
            ],
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, allow_nan=False) + "\n"


def target_profiles(target: TargetConfig, profiles: Sequence[str] | None) -> list[str]:
    """The target's profiles, limited to ``profiles`` when given."""
    return _profiles(target, profiles)


def _profiles(target: TargetConfig, profiles: Sequence[str] | None) -> list[str]:
    return [p for p in target.profiles if p in profiles] if profiles else list(target.profiles)


def establish_baseline(
    project: Project,
    store: Store,
    target: TargetConfig,
    capturer: Capturer,
    *,
    profiles: Sequence[str] | None = None,
    reason: str = "",
) -> list[Snapshot]:
    """Capture ``target`` and mark each snapshot as the known-good baseline."""
    snapshots: list[Snapshot] = []
    for name in _profiles(target, profiles):
        snapshot = capturer.capture(target, name, project.config.profile(name), store)
        store.save_snapshot(snapshot)
        store.set_baseline(target.name, name, snapshot.id, reason=reason)
        snapshots.append(snapshot)
    return snapshots


def learn_baseline(
    project: Project,
    store: Store,
    target: TargetConfig,
    capturer: Capturer,
    *,
    captures: int = 3,
    interval_s: float = 0.0,
    profiles: Sequence[str] | None = None,
    reason: str = "",
    sleep: Callable[[float], None] = time.sleep,
    before_capture: Callable[[int], None] | None = None,
) -> tuple[list[Snapshot], LearnedTarget]:
    """Capture ``target`` ``captures`` times, learn what varies, keep the last as the baseline.

    Captures use the target exactly as configured in ``blink.yaml`` (without previously
    learned rules), so re-learning sees every volatile value again. The learned rules for
    this target replace the previous ones in ``blink.learned.yaml``.
    """
    from .config import load_config
    from .learn import learn_target, load_learned, save_learned

    raw = load_config(project.config_path).target(target.name) if project.exists else target
    names = _profiles(raw, profiles)
    runs: dict[str, list[Snapshot]] = {name: [] for name in names}
    for index in range(captures):
        if index and interval_s > 0:
            sleep(interval_s)
        if before_capture is not None:
            before_capture(index)
        for name in names:
            snapshot = capturer.capture(raw, name, project.config.profile(name), store)
            store.save_snapshot(snapshot)
            runs[name].append(snapshot)
    learned = learn_target(runs, store)
    why = reason or f"learned from {captures} captures"
    for name, snapshots in runs.items():
        store.set_baseline(target.name, name, snapshots[-1].id, reason=why)
    file = load_learned(project.learned_path)
    save_learned(
        project.learned_path,
        file.model_copy(update={"targets": {**file.targets, target.name: learned}}),
    )
    store.ledger.append(
        "baseline.learned",
        {
            "target": target.name,
            "profiles": names,
            "captures": captures,
            "snapshots": {name: [s.id for s in snaps] for name, snaps in runs.items()},
            "rules": learned.rule_count,
            "structural": len(learned.structural),
        },
        at=utc_now(),
    )
    return [snaps[-1] for snaps in runs.values()], learned


def compare_snapshots(
    project: Project,
    store: Store,
    target: TargetConfig,
    baseline: Snapshot,
    current: Snapshot,
    *,
    engine: RuleEngine | None = None,
    inventory: Inventory | None = None,
    now: datetime | None = None,
) -> list[Finding]:
    from .detect.intel import enrich
    from .intel.context import intel_context
    from .learn import canonical_snapshot

    learned = project.learned.get(target.name)
    engine = engine or rule_engine(project)
    with intel_context(project) as intel:
        ctx = DetectionContext(
            baseline=canonical_snapshot(baseline, learned, store),
            current=canonical_snapshot(current, learned, store),
            target=target,
            store=store,
            now=now or datetime.now(UTC),
            inventory=inventory,
            learned=learned,
            yara=yara_rules(project),
            intel=intel,
        )
        graded = engine.grade_all(enrich(run_detectors(ctx), ctx))
    return sorted(graded, key=lambda f: (-f.severity, f.detector, f.change_type, f.subject))


def cloaking_findings(
    project: Project,
    store: Store,
    target: TargetConfig,
    snapshots: dict[str, Snapshot],
    engine: RuleEngine,
    inventory: Inventory | None,
) -> list[Finding]:
    """Graded cross-profile divergence findings for one target's snapshots of one run."""
    from .detect.cloaking import divergence_findings
    from .learn import canonical_snapshot

    if len(snapshots) < 2:
        return []
    learned = project.learned.get(target.name)
    canonical = {name: canonical_snapshot(s, learned, store) for name, s in snapshots.items()}
    found = divergence_findings(target, canonical, inventory=inventory)
    return sorted(engine.grade_all(found), key=lambda f: (-f.severity, f.subject))


def real_user_findings(
    project: Project,
    store: Store,
    target: TargetConfig,
    engine: RuleEngine,
    inventory: Inventory | None,
) -> list[Finding]:
    """Graded findings from CSP reports that real browsers sent to ``blink collect``."""
    from .rum.findings import rum_findings

    config = project.config.collect
    if not config.enabled:
        return []
    baselines = []
    for profile in target.profiles:
        snapshot_id = store.baseline_id(target.name, profile)
        if snapshot_id is not None:
            baselines.append(store.load_snapshot(snapshot_id))
    found = rum_findings(store, target, baselines, days=config.window_days, inventory=inventory)
    return sorted(engine.grade_all(found), key=lambda f: (-f.severity, f.subject))


def yara_rules(project: Project) -> YaraRules | None:
    """The project's compiled YARA rules; ``None`` when disabled or yara-python is missing."""
    from .jsanalysis.yara_scan import YaraRules

    config = project.config.yara
    if not config.enabled:
        return None
    dirs = [project.root / d for d in config.rule_dirs]
    return YaraRules.load(dirs, bundled=config.bundled)


def rule_engine(project: Project) -> RuleEngine:
    path = project.root / project.config.rules if project.config.rules else None
    return RuleEngine.for_file(path)


def scan(
    project: Project,
    store: Store,
    targets: Sequence[TargetConfig],
    capturer: Capturer,
    *,
    profiles: Sequence[str] | None = None,
    fail_on: Severity | None = Severity.HIGH,
    now: datetime | None = None,
) -> ScanReport:
    """Capture every target/profile, compare with its baseline and record the run."""
    started = datetime.now(UTC)
    engine = rule_engine(project)
    inventory = load_inventory(project.inventory_path)
    results: list[TargetResult] = []
    findings: list[Finding] = []
    for target in targets:
        captured: dict[str, Snapshot] = {}
        for name in _profiles(target, profiles):
            baseline_id = store.baseline_id(target.name, name)
            try:
                current = capturer.capture(target, name, project.config.profile(name), store)
            except JourneyStepError as exc:
                failed = engine.grade(step_failed_finding(target.name, name, exc))
                findings.append(failed)
                results.append(
                    TargetResult(
                        target.name, name, STATUS_CAPTURE_FAILED, baseline_id, None, str(exc), 1
                    )
                )
                continue
            except CaptureError as exc:
                results.append(
                    TargetResult(
                        target.name, name, STATUS_CAPTURE_FAILED, baseline_id, None, str(exc)
                    )
                )
                continue
            store.save_snapshot(current)
            captured[name] = current
            if baseline_id is None:
                results.append(
                    TargetResult(
                        target.name,
                        name,
                        STATUS_NO_BASELINE,
                        None,
                        current.id,
                        f"no baseline for {target.name} [{name}]; "
                        f"run `blink baseline {target.name}`",
                    )
                )
                continue
            baseline = store.load_snapshot(baseline_id)
            found = compare_snapshots(
                project,
                store,
                target,
                baseline,
                current,
                engine=engine,
                inventory=inventory,
                now=now,
            )
            findings.extend(found)
            results.append(
                TargetResult(
                    target.name, name, STATUS_OK, baseline_id, current.id, None, len(found)
                )
            )
        findings.extend(cloaking_findings(project, store, target, captured, engine, inventory))
        findings.extend(real_user_findings(project, store, target, engine, inventory))
    finished = datetime.now(UTC)
    report = ScanReport(
        run_id=f"run-{new_snapshot_id(started)}",
        started_at=_iso(started),
        finished_at=_iso(finished),
        fail_on=fail_on,
        results=tuple(results),
        findings=tuple(findings),
    )
    return _record(store, report, kind="scan")


def _record(store: Store, report: ScanReport, *, kind: str) -> ScanReport:
    store.record_scan(report, kind=kind)
    notifications = AlertManager(store).ingest(
        report.run_id, report.findings, at=report.finished_at
    )
    return replace(report, notifications=tuple(notifications))


def record_findings(
    project: Project,
    store: Store,
    findings: Sequence[Finding],
    *,
    kind: str = "schedule",
    now: datetime | None = None,
) -> ScanReport:
    """Grade and record findings Blink raises about itself (missed runs, failed captures)."""
    moment = now or datetime.now(UTC)
    graded = rule_engine(project).grade_all(findings)
    report = ScanReport(
        run_id=f"run-{new_snapshot_id(moment)}",
        started_at=_iso(moment),
        finished_at=_iso(moment),
        fail_on=None,
        results=(),
        findings=tuple(sorted(graded, key=lambda f: (-f.severity, f.subject))),
    )
    return _record(store, report, kind=kind)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


__all__ = [
    "ScanReport",
    "TargetResult",
    "compare_snapshots",
    "establish_baseline",
    "record_findings",
    "scan",
    "utc_now",
]
