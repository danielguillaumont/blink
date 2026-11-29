"""``blink evidence export`` and ``blink evidence verify``: signed forensic bundles."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..project import Project


def add_parser(subparsers: Any, common: argparse.ArgumentParser) -> None:
    evidence = subparsers.add_parser(
        "evidence",
        parents=[common],
        help="Export or verify a signed forensic evidence bundle",
        description=(
            "A bundle is a zip of the scan reports, snapshots, screenshots and other evidence "
            "behind the selected runs, the ledger records of that period, a chain-of-custody "
            "log and a manifest of SHA-256 hashes signed with the ledger key."
        ),
    )
    actions = evidence.add_subparsers(dest="evidence_action", metavar="ACTION", required=True)
    export = actions.add_parser("export", parents=[common], help="Write an evidence bundle")
    group = export.add_mutually_exclusive_group(required=True)
    group.add_argument("--run", default=None, metavar="ID", help="one run")
    group.add_argument("--from", dest="start", default=None, metavar="T", help="ISO date/time")
    export.add_argument("--to", dest="end", default=None, metavar="T", help="ISO date/time")
    export.add_argument("--out", type=Path, default=None, help="zip path (default: ./evidence-…)")
    export.add_argument("--by", default=None, help="who exports it (default: the OS user)")
    export.set_defaults(handler=run_export)

    verify = actions.add_parser("verify", parents=[common], help="Verify an evidence bundle")
    verify.add_argument("bundle", type=Path, metavar="BUNDLE")
    verify.add_argument(
        "--public-key",
        default=None,
        metavar="KEY",
        help="pin the expected signing key (base64, or a .pub file)",
    )
    verify.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="exit 0 for an intact bundle even when no pinned or local key proves who signed it",
    )
    verify.add_argument("--json", action="store_true", help="print machine-readable output")
    verify.set_defaults(handler=run_verify)


def run_export(args: argparse.Namespace) -> int:
    from ..errors import BlinkError
    from ..evidence import export_bundle
    from ..store.ledger import key_path

    if args.start is not None and args.end is None:
        raise BlinkError("--from needs --to")
    project = Project.load(args.config)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = args.out or Path(f"evidence-{args.run or stamp}.zip")
    with project.open_store() as store:
        result = export_bundle(
            store, out, run_id=args.run, start=args.start, end=args.end, exported_by=args.by
        )
    print(
        f"wrote {result.path}: {len(result.runs)} run(s), {result.files} files\n"
        f"manifest sha256 {result.manifest_sha256}, signed by {result.public_key_fingerprint}\n"
        f"verify with: blink evidence verify {result.path} --public-key "
        f"{key_path(project.store_dir).with_suffix('.pub')}\n"
        "(hand the recipient that .pub file, or its fingerprint, separately from the bundle)"
    )
    if result.omitted_blobs:
        print(
            f"note: {len(result.omitted_blobs)} referenced blob(s) are no longer in the store "
            "and are listed in the manifest as omitted"
        )
    return 0


UNPINNED_EXIT = 2
"""``verify`` without a trust anchor: intact, but nothing proves who signed it."""


def _store_key(args: argparse.Namespace) -> str | None:
    """This host's ledger public key, if there is a Blink store here (never created)."""
    from ..errors import BlinkError
    from ..store.ledger import key_path

    try:
        project = Project.load(args.config, required=False)
        pub = key_path(project.store_dir).with_suffix(".pub")
        return pub.read_text("ascii").strip() if pub.is_file() else None
    except (BlinkError, OSError, UnicodeDecodeError):
        return None


def run_verify(args: argparse.Namespace) -> int:
    from ..errors import BlinkError
    from ..evidence import verify_bundle

    key = args.public_key
    if key and Path(key).is_file():
        try:
            key = Path(key).read_text("ascii").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise BlinkError(f"cannot read the public key file {key}: {exc}") from None
    store_key = None if key else _store_key(args)
    result = verify_bundle(args.bundle, public_key=key, store_key=store_key)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    elif result.ok:
        custody = result.custody[0] if result.custody else {}
        anchor = {
            "pinned": "the pinned key",
            "store": "this store's ledger key",
            "bundle": "the key inside the bundle only",
        }[result.key_source]
        label = "OK" if result.pinned else "UNPINNED"
        print(
            f"{label}: {result.files} files, {len(result.runs)} run(s), signed by "
            f"{result.public_key_fingerprint} ({anchor})\n"
            f"exported {custody.get('at', '?')} by {custody.get('by', '?')} on "
            f"{custody.get('host', '?')} ({custody.get('tool', '?')})"
        )
        if result.omitted_blobs:
            print(
                f"note: {len(result.omitted_blobs)} referenced blob(s) were no longer in the "
                "store at export time and are listed in the manifest as omitted"
            )
        for note in result.notes:
            print(f"note: {note}")
        if not result.pinned:
            print(
                "UNPINNED: the files, hashes and ledger excerpt are intact, but the signature "
                "was checked against the key the bundle carries, which anyone who rebuilt the "
                "bundle could replace. Pass --public-key with the exporter's ledger public "
                "key, obtained out of band, to prove who signed it"
                + ("." if not args.allow_unpinned else " (accepted: --allow-unpinned).")
            )
    else:
        print("FAILED: the bundle does not verify")
        for problem in result.problems:
            print(f"  - {problem}")
    if not result.ok:
        return 1
    if not result.pinned and not args.allow_unpinned:
        return UNPINNED_EXIT
    return 0
