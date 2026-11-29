"""Forensic evidence bundles: ``blink evidence export`` and ``blink evidence verify``.

A bundle is a zip of everything behind a set of runs, with a signed manifest:

- ``runs/<run>.json``: the scan reports, findings included
- ``snapshots/<id>.json``: the baseline and current snapshot manifests
- ``blobs/<sha256>``: screenshots, DOM, HAR and script bodies those reference
- ``ledger.jsonl`` and ``ledger_head.json``: the ledger records in the period and the signed head
- ``CUSTODY.json``: who exported it, when, from which host, with which tool
- ``MANIFEST.json``: SHA-256 and size of every file above, the selection, the public key
- ``MANIFEST.sig``: an ed25519 signature of the manifest with the ledger key

``verify`` rechecks every hash, refuses missing and extra files, checks the signature and
recomputes the ledger slice's hash chain. The signature only proves who signed the bundle when
the key is pinned (``--public-key``, or the verifying store's own key); against the copy inside
the bundle it proves internal consistency only, and the result says so (``unpinned``).
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import io
import json
import socket
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature

from ._meta import dist_version
from .errors import BlinkError
from .serde import dumps
from .store import Store, utc_now
from .store.ledger import (
    _head_message,
    key_fingerprint,
    key_path,
    load_private_key,
    load_public_key,
    public_key_text,
    record_hash,
)

SCHEMA = "blink.evidence.v1"
SIGNATURE_CONTEXT = b"blink-evidence-manifest:v1:"
MANIFEST = "MANIFEST.json"
SIGNATURE = "MANIFEST.sig"
MAX_BUNDLE_FILES = 100_000
MAX_MEMBER_BYTES = 512 * 1024 * 1024


class EvidenceError(BlinkError):
    pass


def _parse(value: str) -> datetime:
    try:
        moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise EvidenceError(f"'{value}' is not an ISO 8601 date or time") from None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _signed_message(manifest: bytes) -> bytes:
    return SIGNATURE_CONTEXT + hashlib.sha256(manifest).hexdigest().encode("ascii")


@dataclass(frozen=True)
class ExportResult:
    path: Path
    runs: list[str]
    files: int
    manifest_sha256: str
    public_key_fingerprint: str
    omitted_blobs: list[str] = field(default_factory=list)
    """Referenced blobs the store no longer holds (listed in the manifest, not bundled)."""


def select_runs(
    store: Store, *, run_id: str | None, start: str | None, end: str | None
) -> list[dict[str, Any]]:
    rows = [dict(r) for r in store.db.query("SELECT * FROM runs ORDER BY started_at, id")]
    if run_id is not None:
        chosen = [r for r in rows if r["id"] == run_id]
        if not chosen:
            raise EvidenceError(f"unknown run '{run_id}'", hint="list runs with `blink alerts`")
        return chosen
    if start is None or end is None:
        raise EvidenceError("choose --run ID, or --from and --to")
    lo, hi = _parse(start), _parse(end)
    if lo >= hi:
        raise EvidenceError("--from must be before --to")
    chosen = [r for r in rows if lo <= _parse(r["started_at"]) <= hi]
    if not chosen:
        raise EvidenceError(f"no runs started between {start} and {end}")
    return chosen


def _blob_refs(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, str) and key.endswith("_blob") and len(item) == 64:
                found.add(item)
            else:
                found |= _blob_refs(item)
    elif isinstance(value, list):
        for item in value:
            found |= _blob_refs(item)
    return found


def export_bundle(
    store: Store,
    out: Path,
    *,
    run_id: str | None = None,
    start: str | None = None,
    end: str | None = None,
    exported_by: str | None = None,
) -> ExportResult:
    runs = select_runs(store, run_id=run_id, start=start, end=end)
    files: dict[str, bytes] = {}
    media: dict[str, str] = {}
    snapshot_ids: set[str] = set()
    blob_ids: set[str] = set()
    for run in runs:
        report = store.run_report(run["id"])
        files[f"runs/{run['id']}.json"] = json.dumps(report, indent=2, sort_keys=True).encode()
        blob_ids |= _blob_refs(report.get("findings", []))
        for result in store.db.query(
            "SELECT baseline_snapshot, current_snapshot FROM run_results WHERE run_id = ?",
            (run["id"],),
        ):
            snapshot_ids |= {s for s in (result[0], result[1]) if s}
    for snapshot_id in sorted(snapshot_ids):
        snapshot = store.load_snapshot(snapshot_id)
        files[f"snapshots/{snapshot_id}.json"] = dumps(snapshot).encode("utf-8")
        blob_ids |= set(snapshot.blobs.values())
        blob_ids |= {s.sha256 for s in snapshot.scripts if s.sha256}
    omitted: list[str] = []
    for digest in sorted(blob_ids):
        if not store.blobs.exists(digest):
            omitted.append(digest)  # pruned by retention, or never stored: say so
            continue
        files[f"blobs/{digest}"] = store.get_blob(digest)
        row = store.db.query_one("SELECT media_type FROM blobs WHERE sha256 = ?", (digest,))
        if row is not None:
            media[f"blobs/{digest}"] = str(row["media_type"])

    first = min(_parse(r["started_at"]) for r in runs)
    last = max(_parse(r["finished_at"]) for r in runs)
    ledger = [
        {
            "seq": int(row["seq"]),
            "at": row["at"],
            "kind": row["kind"],
            "payload": row["payload"],
            "prev_hash": row["prev_hash"],
            "hash": row["hash"],
        }
        for row in store.db.query("SELECT * FROM ledger ORDER BY seq")
        if first <= _parse(row["at"]) <= last
    ]
    files["ledger.jsonl"] = "".join(json.dumps(r, sort_keys=True) + "\n" for r in ledger).encode()
    head = store.db.query_one("SELECT seq, hash, signature, public_key, signed_at FROM ledger_head")
    files["ledger_head.json"] = json.dumps(dict(head) if head else None, indent=2).encode()

    key = load_private_key(key_path(store.root))
    public = public_key_text(key.public_key())
    now = utc_now()
    custody = [
        {
            "action": "exported",
            "at": now,
            "by": exported_by or _user(),
            "host": socket.gethostname(),
            "tool": f"blink {dist_version()}",
            "store": str(store.root),
        }
    ]
    files["CUSTODY.json"] = json.dumps(custody, indent=2).encode()
    selection = {"run": run_id} if run_id else {"from": start, "to": end}
    manifest_data = {
        "schema": SCHEMA,
        "created_at": now,
        "selection": selection,
        "runs": [r["id"] for r in runs],
        "public_key": public,
        "public_key_fingerprint": key_fingerprint(public),
        "omitted_blobs": omitted,
        "files": {
            path: {
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                **({"media_type": media[path]} if path in media else {}),
            }
            for path, data in sorted(files.items())
        },
    }
    manifest = json.dumps(manifest_data, indent=2, sort_keys=True).encode("utf-8")
    signature = base64.b64encode(key.sign(_signed_message(manifest)))
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, data in sorted(files.items()):
            archive.writestr(path, data)
        archive.writestr(MANIFEST, manifest)
        archive.writestr(SIGNATURE, signature + b"\n")
    digest = hashlib.sha256(manifest).hexdigest()
    store.ledger.append(
        "evidence.exported",
        {
            "manifest_sha256": digest,
            "runs": [r["id"] for r in runs],
            "files": len(files),
            "by": custody[0]["by"],
            "host": custody[0]["host"],
        },
        at=now,
    )
    return ExportResult(
        out, [r["id"] for r in runs], len(files), digest, key_fingerprint(public), omitted
    )


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


KEY_SOURCES = ("pinned", "store", "bundle")
"""Where the key that checked the signature came from: ``--public-key``, the verifying store's
own ledger key (it matched the bundle's), or only the copy inside the bundle."""


@dataclass
class BundleVerification:
    ok: bool = True
    """Every integrity check passed (hashes, file set, signature, ledger chain)."""
    files: int = 0
    runs: list[str] = field(default_factory=list)
    public_key_fingerprint: str | None = None
    key_source: str = "bundle"
    custody: list[dict[str, Any]] = field(default_factory=list)
    omitted_blobs: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def fail(self, problem: str) -> None:
        self.ok = False
        if problem not in self.problems:
            self.problems.append(problem)

    @property
    def pinned(self) -> bool:
        return self.key_source != "bundle"

    @property
    def status(self) -> str:
        """``ok`` (intact and signed by a pinned key), ``unpinned`` (intact, but checked only
        against the key the bundle carries, which anyone can replace) or ``failed``."""
        if not self.ok:
            return "failed"
        return "ok" if self.pinned else "unpinned"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "files": self.files,
            "runs": self.runs,
            "public_key_fingerprint": self.public_key_fingerprint,
            "key_source": self.key_source,
            "custody": self.custody,
            "omitted_blobs": self.omitted_blobs,
            "problems": self.problems,
            "notes": self.notes,
        }


_UNREADABLE = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    zlib.error,
    EOFError,
    OSError,
    NotImplementedError,  # an unsupported compression method
    RuntimeError,  # an encrypted member
)


def _read(archive: zipfile.ZipFile, name: str, result: BundleVerification) -> bytes | None:
    """A member's bytes, or ``None`` after recording why it can't be read (never raises)."""
    try:
        info = archive.getinfo(name)
        if info.file_size > MAX_MEMBER_BYTES:
            result.fail(f"{name} is larger than {MAX_MEMBER_BYTES // 2**20} MB")
            return None
        return archive.read(info)
    except (KeyError, *_UNREADABLE) as exc:
        result.fail(f"{name} is unreadable or corrupt ({type(exc).__name__}: {exc})")
        return None


def verify_bundle(
    path: Path, *, public_key: str | None = None, store_key: str | None = None
) -> BundleVerification:
    """Check a bundle. ``public_key`` pins the expected key. ``store_key`` is the verifying
    store's own ledger key: it counts as the pin when it is the key that signed the bundle.
    Without either, an intact bundle is ``unpinned``, not ``ok``."""
    result = BundleVerification()
    try:
        archive = zipfile.ZipFile(path)
    except (*_UNREADABLE, ValueError) as exc:
        result.fail(f"not a readable zip file: {exc}")
        return result
    with archive:
        _verify_archive(archive, result, public_key=public_key, store_key=store_key)
    return result


def _choose_key(
    result: BundleVerification, bundled_key: str, public_key: str | None, store_key: str | None
) -> str:
    if public_key:
        result.key_source = "pinned"
        if public_key != bundled_key:
            result.fail("the bundle was signed with a different key than the pinned one")
        return public_key
    if store_key and store_key == bundled_key:
        result.key_source = "store"
        return store_key
    result.key_source = "bundle"
    if store_key:
        result.notes.append("the bundle was not signed with this store's ledger key")
    return bundled_key


def _verify_archive(
    archive: zipfile.ZipFile,
    result: BundleVerification,
    *,
    public_key: str | None,
    store_key: str | None,
) -> None:
    names = archive.namelist()
    if len(names) > MAX_BUNDLE_FILES:
        result.fail("too many files in the bundle")
        return
    if len(set(names)) != len(names):
        result.fail("the bundle contains duplicate file names")
    if MANIFEST not in names or SIGNATURE not in names:
        result.fail("MANIFEST.json or MANIFEST.sig is missing")
        return
    manifest_bytes = _read(archive, MANIFEST, result)
    if manifest_bytes is None:
        return
    try:
        manifest = json.loads(manifest_bytes)
        listed: dict[str, dict[str, Any]] = manifest["files"]
        bundled_key = str(manifest["public_key"])
        if not isinstance(listed, dict) or not all(isinstance(m, dict) for m in listed.values()):
            raise TypeError("files")
    except (ValueError, KeyError, TypeError):
        result.fail("MANIFEST.json is not a Blink evidence manifest")
        return
    if manifest.get("schema") != SCHEMA:
        result.fail(f"unknown manifest schema {manifest.get('schema')!r}")
    runs, omitted = manifest.get("runs", []), manifest.get("omitted_blobs", [])
    result.runs = [str(r) for r in runs] if isinstance(runs, list) else []
    result.omitted_blobs = [str(o) for o in omitted] if isinstance(omitted, list) else []
    key = _choose_key(result, bundled_key, public_key, store_key)
    result.public_key_fingerprint = _fingerprint(key)
    raw_signature = _read(archive, SIGNATURE, result)
    try:
        if raw_signature is None:
            raise ValueError("unreadable signature")
        signature = base64.b64decode(raw_signature.strip(), validate=True)
        load_public_key(key).verify(signature, _signed_message(manifest_bytes))
    except (InvalidSignature, ValueError, BlinkError):
        result.fail("the manifest signature is invalid (the manifest was changed)")

    present = set(names) - {MANIFEST, SIGNATURE}
    for name in sorted(present - set(listed)):
        result.fail(f"{name} is not listed in the manifest (added after export)")
    for name, meta in sorted(listed.items()):
        if name not in present:
            result.fail(f"{name} is listed in the manifest but missing")
            continue
        data = _read(archive, name, result)
        if data is None:
            continue
        if hashlib.sha256(data).hexdigest() != meta.get("sha256") or len(data) != meta.get("size"):
            result.fail(f"{name} was modified (hash mismatch)")
    result.files = len(listed)

    def member(name: str) -> bytes | None:
        return _read(archive, name, result) if name in present else None

    if (ledger := member("ledger.jsonl")) is not None:
        _verify_ledger(ledger, result)
    if (head := member("ledger_head.json")) is not None:
        _verify_head(head, bundled_key, result)
    if (custody := member("CUSTODY.json")) is not None:
        _read_custody(custody, result)


def _read_custody(data: bytes, result: BundleVerification) -> None:
    try:
        custody = json.loads(data)
        if not isinstance(custody, list):
            raise TypeError("custody")
    except (ValueError, TypeError):
        result.fail("CUSTODY.json is unreadable")
        return
    result.custody = [c for c in custody if isinstance(c, dict)]


def _fingerprint(key: str) -> str | None:
    try:
        return key_fingerprint(key)
    except ValueError:
        return None


def _verify_ledger(data: bytes, result: BundleVerification) -> None:
    previous: dict[str, Any] | None = None
    for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), start=1):
        try:
            record = json.loads(line)
            if not isinstance(record, dict) or not isinstance(record.get("seq"), int):
                raise TypeError("record")
            if not isinstance(record.get("hash"), str):
                raise TypeError("hash")
            digest = record_hash(
                record["seq"],
                record["at"],
                record["kind"],
                record["payload"],
                record["prev_hash"],
            )
        except (ValueError, KeyError, TypeError):
            result.fail(f"ledger.jsonl line {number} is unreadable")
            return
        if digest != record["hash"]:
            result.fail(f"ledger record {record['seq']} was modified (hash mismatch)")
        if previous is not None and (
            record["seq"] != previous["seq"] + 1 or record["prev_hash"] != previous["hash"]
        ):
            result.fail(f"ledger record {record['seq']} does not follow record {previous['seq']}")
        previous = record


def _verify_head(data: bytes, bundled_key: str, result: BundleVerification) -> None:
    try:
        head = json.loads(data)
    except ValueError:
        result.fail("ledger_head.json is unreadable")
        return
    if head is None:
        return
    if not isinstance(head, dict):
        result.fail("ledger_head.json is unreadable")
        return
    try:
        if head["public_key"] != bundled_key:
            result.fail("the ledger head was signed with a different key than the manifest")
        load_public_key(head["public_key"]).verify(
            base64.b64decode(head["signature"]), _head_message(int(head["seq"]), head["hash"])
        )
    except (InvalidSignature, ValueError, KeyError, TypeError, BlinkError):
        result.fail("the ledger head signature is invalid")


def manifest_of(path: Path) -> dict[str, Any]:
    with zipfile.ZipFile(path) as archive:
        data: dict[str, Any] = json.loads(io.BytesIO(archive.read(MANIFEST)).read())
        return data
