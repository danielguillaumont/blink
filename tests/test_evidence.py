"""Phase 20: signed forensic evidence bundles; every kind of tampering fails verification."""

from __future__ import annotations

import json
import zipfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from helpers import PAGE, script, snapshot

from blink_visual.cli import main
from blink_visual.evidence import EvidenceError, export_bundle, manifest_of, verify_bundle
from blink_visual.findings import Severity
from blink_visual.project import Project
from blink_visual.scan import ScanReport, TargetResult, _record, compare_snapshots
from blink_visual.store.ledger import generate_key


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


@pytest.fixture
def project(tmp_path):
    (tmp_path / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [{"name": "checkout", "url": PAGE}]}), "utf-8"
    )
    project = Project.load(tmp_path / "blink.yaml")
    with project.open_store() as store:
        store.ensure_target("checkout", PAGE)
        shot = store.put_blob(b"\x89PNG fake screenshot", "image/png")
        body = store.put_blob(b"var a = 2;\n", "text/javascript")
        base = snapshot(id="snap-base", blobs={"screenshot": shot})
        current = replace(
            base,
            id="snap-current",
            scripts=(
                *base.scripts,
                script("https://cdn.evil.example/s.js", "sha384-E", sha256=body),
            ),
        )
        store.save_snapshot(base)
        store.save_snapshot(current)
        store.set_baseline("checkout", "desktop-chrome", base.id)
        for run_id, day in (("run-1", 1), ("run-2", 4)):
            at = datetime(2026, 11, day, 12, tzinfo=UTC)
            findings = compare_snapshots(project, store, project.config.targets[0], base, current)
            report = ScanReport(
                run_id=run_id,
                started_at=_iso(at - timedelta(seconds=5)),
                finished_at=_iso(at),
                fail_on=Severity.HIGH,
                results=(
                    TargetResult(
                        "checkout", "desktop-chrome", "ok", base.id, current.id, None, len(findings)
                    ),
                ),
                findings=tuple(findings),
            )
            _record(store, report, kind="scan")
    return project


@pytest.fixture
def bundle(project, tmp_path) -> Path:
    out = tmp_path / "bundle.zip"
    with project.open_store() as store:
        result = export_bundle(store, out, run_id="run-2", exported_by="dana")
    assert result.runs == ["run-2"]
    return out


def test_export_contents_and_custody(project, bundle):
    with zipfile.ZipFile(bundle) as archive:
        names = set(archive.namelist())
        custody = json.loads(archive.read("CUSTODY.json"))
        ledger = archive.read("ledger.jsonl").decode().splitlines()
    assert {"MANIFEST.json", "MANIFEST.sig", "CUSTODY.json", "ledger.jsonl"} <= names
    assert {"runs/run-2.json", "snapshots/snap-base.json", "snapshots/snap-current.json"} <= names
    assert any(n.startswith("blobs/") for n in names)
    assert "runs/run-1.json" not in names
    assert custody[0]["by"] == "dana" and custody[0]["action"] == "exported"
    assert custody[0]["host"] and custody[0]["tool"].startswith("blink ")
    assert [json.loads(line)["kind"] for line in ledger] == ["run.scan"]
    manifest = manifest_of(bundle)
    assert manifest["schema"] == "blink.evidence.v1"
    screenshot = next(k for k, v in manifest["files"].items() if v.get("media_type") == "image/png")
    assert screenshot.startswith("blobs/")
    with project.open_store() as store:
        (exported,) = store.ledger.records({"evidence.exported"})
        assert exported.payload["runs"] == ["run-2"] and exported.payload["by"] == "dana"
        assert store.ledger.verify().ok


def test_a_clean_bundle_verifies(project, bundle):
    result = verify_bundle(bundle)
    assert result.ok, result.problems
    assert result.runs == ["run-2"] and result.files >= 6
    pub = (project.store_dir / "keys" / "ledger_ed25519.pub").read_text("ascii").strip()
    assert verify_bundle(bundle, public_key=pub).ok


def _rewrite(src: Path, dst: Path, *, change=None, drop=None, add=None) -> Path:
    with zipfile.ZipFile(src) as old, zipfile.ZipFile(dst, "w") as new:
        for name in old.namelist():
            if name == drop:
                continue
            data = old.read(name)
            if change and name == change[0]:
                data = change[1](data)
            new.writestr(name, data)
        if add:
            new.writestr(*add)
    return dst


def test_a_tampered_bundle_fails(project, bundle, tmp_path):
    manifest = manifest_of(bundle)
    blob = next(k for k in manifest["files"] if k.startswith("blobs/"))
    cases = {
        "modified file": dict(change=(blob, lambda d: d + b"x")),
        "modified report": dict(
            change=("runs/run-2.json", lambda d: d.replace(b'"high"', b'"low"'))
        ),
        "removed file": dict(drop="snapshots/snap-current.json"),
        "added file": dict(add=("blobs/extra", b"planted")),
        "edited manifest": dict(
            change=("MANIFEST.json", lambda d: d.replace(b'"run-2"', b'"run-9"'))
        ),
        "removed signature": dict(drop="MANIFEST.sig"),
        "edited ledger": dict(
            change=("ledger.jsonl", lambda d: d.replace(b"run.scan", b"run.xxxx"))
        ),
    }
    for label, how in cases.items():
        tampered = _rewrite(bundle, tmp_path / f"{label.replace(' ', '_')}.zip", **how)
        result = verify_bundle(tampered)
        assert not result.ok, label
        assert result.problems, label
    other_key = generate_key(tmp_path / "other")[1]
    pinned = verify_bundle(bundle, public_key=other_key)
    assert not pinned.ok
    assert "different key" in pinned.problems[0]
    (tmp_path / "junk.zip").write_bytes(b"not a zip")
    assert not verify_bundle(tmp_path / "junk.zip").ok


def test_period_selection_and_errors(project, tmp_path):
    with project.open_store() as store:
        result = export_bundle(
            store, tmp_path / "period.zip", start="2026-11-01", end="2026-11-30T00:00:00Z"
        )
        assert result.runs == ["run-1", "run-2"]
        with pytest.raises(EvidenceError, match="unknown run"):
            export_bundle(store, tmp_path / "x.zip", run_id="nope")
        with pytest.raises(EvidenceError, match="no runs"):
            export_bundle(store, tmp_path / "x.zip", start="2020-01-01", end="2020-02-01")
        with pytest.raises(EvidenceError, match="before"):
            export_bundle(store, tmp_path / "x.zip", start="2026-12-01", end="2026-11-01")
        with pytest.raises(EvidenceError, match="ISO 8601"):
            export_bundle(store, tmp_path / "x.zip", start="yesterday", end="2026-11-01")
        with pytest.raises(EvidenceError, match="--run"):
            export_bundle(store, tmp_path / "x.zip")
    assert verify_bundle(tmp_path / "period.zip").ok


def test_evidence_cli(project, tmp_path, capsys):
    cfg = ["-c", str(project.config_path)]
    out = tmp_path / "cli.zip"
    assert main(["evidence", "export", "--run", "run-1", "--out", str(out), *cfg]) == 0
    assert "verify with: blink evidence verify" in capsys.readouterr().out
    assert main(["evidence", "verify", str(out), *cfg]) == 0
    assert capsys.readouterr().out.startswith("OK: ")
    pub = project.store_dir / "keys" / "ledger_ed25519.pub"
    assert main(["evidence", "verify", str(out), "--public-key", str(pub), "--json", *cfg]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    bad = _rewrite(out, tmp_path / "bad.zip", drop="CUSTODY.json")
    assert main(["evidence", "verify", str(bad), *cfg]) == 1
    assert "CUSTODY.json is listed in the manifest but missing" in capsys.readouterr().out
    assert main(["evidence", "export", "--from", "2026-11-01", *cfg]) == 2
    assert "--from needs --to" in capsys.readouterr().err
