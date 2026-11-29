"""Phase 20: signed forensic evidence bundles; every kind of tampering fails verification."""

from __future__ import annotations

import base64
import hashlib
import json
import zipfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from helpers import PAGE, script, snapshot

from blink_visual.cli import main
from blink_visual.evidence import (
    EvidenceError,
    _signed_message,
    export_bundle,
    manifest_of,
    verify_bundle,
)
from blink_visual.findings import Severity
from blink_visual.project import Project
from blink_visual.scan import ScanReport, TargetResult, _record, compare_snapshots
from blink_visual.store.ledger import generate_key, key_fingerprint, load_private_key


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
    # Intact, but checked only against the key the bundle carries: not "ok".
    assert (result.status, result.key_source, result.pinned) == ("unpinned", "bundle", False)
    pub = (project.store_dir / "keys" / "ledger_ed25519.pub").read_text("ascii").strip()
    pinned = verify_bundle(bundle, public_key=pub)
    assert (pinned.ok, pinned.status, pinned.key_source) == (True, "ok", "pinned")
    local = verify_bundle(bundle, store_key=pub)
    assert (local.status, local.key_source) == ("ok", "store")
    assert local.to_dict()["status"] == "ok"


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


def _forge(src: Path, dst: Path, key_dir: Path) -> Path:
    """Rebuild a bundle with an edited report, a fresh manifest and someone else's key."""
    with zipfile.ZipFile(src) as old:
        files = {
            n: old.read(n) for n in old.namelist() if n not in ("MANIFEST.json", "MANIFEST.sig")
        }
        manifest = json.loads(old.read("MANIFEST.json"))
    files["runs/run-2.json"] = files["runs/run-2.json"].replace(b'"high"', b'"low"')
    files["ledger_head.json"] = b"null"  # a forger drops (or re-signs) the ledger head too
    key_file, public = generate_key(key_dir)
    key = load_private_key(key_file)
    manifest["public_key"], manifest["public_key_fingerprint"] = public, key_fingerprint(public)
    manifest["files"] = {
        n: {"sha256": hashlib.sha256(d).hexdigest(), "size": len(d)} for n, d in files.items()
    }
    raw = json.dumps(manifest, indent=2, sort_keys=True).encode()
    with zipfile.ZipFile(dst, "w") as new:
        for name, data in files.items():
            new.writestr(name, data)
        new.writestr("MANIFEST.json", raw)
        new.writestr("MANIFEST.sig", base64.b64encode(key.sign(_signed_message(raw))) + b"\n")
    return dst


def test_a_re_signed_bundle_is_never_reported_as_ok(project, bundle, tmp_path):
    forged = _forge(bundle, tmp_path / "forged.zip", tmp_path / "attacker")
    pub = (project.store_dir / "keys" / "ledger_ed25519.pub").read_text("ascii").strip()
    # Internally consistent, so integrity passes, but nothing vouches for the signer.
    unpinned = verify_bundle(forged)
    assert unpinned.ok and unpinned.status == "unpinned"
    local = verify_bundle(forged, store_key=pub)
    assert local.status == "unpinned"
    assert "not signed with this store's ledger key" in local.notes[0]
    pinned = verify_bundle(forged, public_key=pub)
    assert pinned.status == "failed" and "different key" in pinned.problems[0]


def test_a_corrupt_member_fails_cleanly(bundle, tmp_path):
    stored = tmp_path / "stored.zip"
    with zipfile.ZipFile(bundle) as old, zipfile.ZipFile(stored, "w", zipfile.ZIP_STORED) as new:
        for name in old.namelist():
            new.writestr(name, old.read(name))
    raw = bytearray(stored.read_bytes())
    at = raw.find(b"var a = 2;")
    assert at > 0
    raw[at] ^= 0xFF  # one flipped byte: the CRC no longer matches
    stored.write_bytes(bytes(raw))
    result = verify_bundle(stored)  # must not raise
    assert result.status == "failed"
    assert any("corrupt" in p for p in result.problems), result.problems
    # Malformed manifests and ledgers are failures too, never tracebacks.
    weird = _rewrite(
        bundle,
        tmp_path / "weird.zip",
        change=("ledger.jsonl", lambda d: b'{"seq": "1", "hash": 5}\n'),
    )
    assert verify_bundle(weird).status == "failed"
    not_dicts = _rewrite(
        bundle,
        tmp_path / "files.zip",
        change=("MANIFEST.json", lambda d: b'{"files": {"a": 1}, "public_key": "x"}'),
    )
    assert "not a Blink evidence manifest" in verify_bundle(not_dicts).problems[0]


def test_blobs_missing_from_the_store_are_listed_as_omitted(project, tmp_path):
    with project.open_store() as store:
        snap = store.load_snapshot("snap-current")
        digest = next(s.sha256 for s in snap.scripts if s.sha256)
        store.blobs.path(digest).unlink()  # pruned by retention
        result = export_bundle(store, tmp_path / "partial.zip", run_id="run-2")
    assert result.omitted_blobs == [digest]
    manifest = manifest_of(tmp_path / "partial.zip")
    assert manifest["omitted_blobs"] == [digest]
    assert f"blobs/{digest}" not in manifest["files"]
    assert verify_bundle(tmp_path / "partial.zip").omitted_blobs == [digest]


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
    # On the exporting host the store's own ledger key is the pin.
    assert main(["evidence", "verify", str(out), *cfg]) == 0
    printed = capsys.readouterr().out
    assert printed.startswith("OK: ") and "this store's ledger key" in printed
    # Elsewhere, without --public-key, an intact bundle is UNPINNED (exit 2), not OK.
    elsewhere = ["-c", str(tmp_path / "elsewhere" / "blink.yaml")]
    assert main(["evidence", "verify", str(out), *elsewhere]) == 2
    printed = capsys.readouterr().out
    assert printed.startswith("UNPINNED: ") and "--public-key" in printed
    assert main(["evidence", "verify", str(out), "--allow-unpinned", *elsewhere]) == 0
    assert "accepted: --allow-unpinned" in capsys.readouterr().out
    assert main(["evidence", "verify", str(out), "--json", *elsewhere]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "unpinned"
    assert not (tmp_path / "elsewhere").exists()  # verifying never creates a store
    pub = project.store_dir / "keys" / "ledger_ed25519.pub"
    assert main(["evidence", "verify", str(out), "--public-key", str(pub), "--json", *cfg]) == 0
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["ok"] is True and verdict["status"] == "ok"
    assert verdict["key_source"] == "pinned"
    bad = _rewrite(out, tmp_path / "bad.zip", drop="CUSTODY.json")
    assert main(["evidence", "verify", str(bad), *cfg]) == 1
    assert "CUSTODY.json is listed in the manifest but missing" in capsys.readouterr().out
    assert main(["evidence", "export", "--from", "2026-11-01", *cfg]) == 2
    assert "--from needs --to" in capsys.readouterr().err
