"""``blink intel``: fill and inspect the local threat-intel cache."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from ..errors import BlinkError
from ..project import Project


def add_parser(subparsers: Any, common: argparse.ArgumentParser) -> None:
    intel = subparsers.add_parser(
        "intel",
        parents=[common],
        help="Threat intel and provenance: library fingerprints, OSV, RDAP, IoC lists",
        description=(
            "Manages the local intel cache (<store>/intel.db). Only `blink intel update` reaches "
            "the network (jsDelivr, OSV.dev, RDAP); scans read the cache and work offline."
        ),
    )
    actions = intel.add_subparsers(dest="intel_action", metavar="ACTION", required=True)

    update = actions.add_parser(
        "update",
        parents=[common],
        help="Fetch library fingerprints, vulnerabilities and domain registrations",
    )
    update.add_argument(
        "--only",
        action="append",
        choices=["libraries", "osv", "rdap"],
        default=None,
        help="update only this source (repeatable)",
    )
    update.add_argument(
        "--offline", action="store_true", help="make no network calls; report the cache only"
    )
    update.add_argument(
        "--force", action="store_true", help="re-check vulnerabilities and domains now"
    )
    update.add_argument("--json", action="store_true", help="print machine-readable output")
    update.set_defaults(handler=run_update)

    imp = actions.add_parser(
        "import",
        parents=[common],
        help="Import indicators of compromise (text list, CSV or MISP JSON)",
    )
    imp.add_argument("file", type=Path, metavar="FILE")
    imp.add_argument(
        "--format", choices=["auto", "text", "csv", "misp"], default="auto", dest="fmt"
    )
    imp.add_argument("--source", default=None, help="a name for this list (default: file name)")
    imp.add_argument(
        "--replace", action="store_true", help="drop indicators previously imported from SOURCE"
    )
    imp.set_defaults(handler=run_import)

    status = actions.add_parser("status", parents=[common], help="Summarize the intel cache")
    status.add_argument("--json", action="store_true", help="print machine-readable output")
    status.set_defaults(handler=run_status)


def run_update(args: argparse.Namespace) -> int:
    from ..intel.context import intel_context
    from ..intel.fetch import HttpFetcher, OfflineFetcher
    from ..intel.update import SOURCES, update_intel

    project = Project.load(args.config)
    config = project.config.intel
    fetcher = OfflineFetcher() if args.offline else HttpFetcher(timeout=config.timeout_seconds)
    with project.open_store() as store, intel_context(project, create=True) as intel:
        if intel is None:  # pragma: no cover - create=True always opens the cache
            raise BlinkError("cannot open the intel cache")
        summary = update_intel(
            project,
            store,
            intel.db,
            fetcher,
            sources=tuple(args.only or SOURCES),
            offline=args.offline,
            force=args.force,
        )
        status = intel.db.status()
    if args.json:
        print(json.dumps({"update": summary.to_dict(), "cache": status}, indent=2))
    else:
        if args.offline:
            print("offline: no network calls made; the cache is used as is")
        else:
            print(
                f"libraries: {summary.versions_added} new versions, {summary.files_added} files"
                f"\nosv: {summary.vuln_versions_checked} versions checked, "
                f"{summary.vulns_fetched} advisories fetched"
                f"\nrdap: {summary.domains_checked} domains checked, "
                f"{len(summary.domains_changed)} changed"
                + "".join(f"\n  changed: {d}" for d in summary.domains_changed)
            )
        _print_status(status)
        for error in summary.errors:
            print(f"warning: {error}")
    return 0


def run_import(args: argparse.Namespace) -> int:
    from ..intel.context import intel_context
    from ..intel.iocs import parse_iocs

    project = Project.load(args.config)
    try:
        data = args.file.read_bytes()
    except OSError as exc:
        raise BlinkError(f"cannot read {args.file}: {exc.strerror or exc}") from None
    source = args.source or args.file.name
    result = parse_iocs(data, fmt=args.fmt, source=source, filename=args.file.name)
    with intel_context(project, create=True) as intel:
        if intel is None:  # pragma: no cover - create=True always opens the cache
            raise BlinkError("cannot open the intel cache")
        removed = intel.db.clear_iocs(source) if args.replace else 0
        intel.db.add_iocs(result.iocs)
        total = len(intel.db.iocs())
    kinds: dict[str, int] = {}
    for ioc in result.iocs:
        kinds[ioc.kind] = kinds.get(ioc.kind, 0) + 1
    detail = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) or "none"
    print(f"imported {len(result.iocs)} indicators from {source} ({detail})")
    if result.skipped:
        print(f"skipped {result.skipped} entries that are not a domain, IP, URL or hash")
    if removed:
        print(f"replaced {removed} indicators previously imported from {source}")
    print(f"{total} indicators in the cache")
    return 0


def run_status(args: argparse.Namespace) -> int:
    from ..intel.context import intel_context

    project = Project.load(args.config)
    with intel_context(project) as intel:
        if intel is None:
            if args.json:
                print(json.dumps({"cache": None}))
            else:
                print("no intel cache yet; run `blink intel update`")
            return 0
        status = intel.db.status()
    if args.json:
        print(json.dumps({"cache": status}, indent=2))
    else:
        _print_status(status)
    return 0


def _print_status(status: dict[str, Any]) -> None:
    print(
        f"cache: {status['path']} (updated {status['updated_at'] or 'never'})\n"
        f"  {status['library_files']} published files from {status['library_versions']} "
        f"versions of {status['libraries']} libraries\n"
        f"  {status['vulnerabilities']} advisories affecting {status['vulnerable_versions']} "
        "versions\n"
        f"  {status['domains']} domains ({status['domain_changes']} registration changes)\n"
        f"  {status['iocs']} indicators of compromise"
    )
