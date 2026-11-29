"""``blink collect`` (the Reporting API collector) and ``blink csp simulate``."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path
from typing import Any

from ..errors import BlinkError, MissingExtraError
from ..inventory import load_inventory
from ..project import Project
from ..store import Store


def add_parser(subparsers: Any, common: argparse.ArgumentParser) -> None:
    collect = subparsers.add_parser(
        "collect",
        parents=[common],
        help="Receive CSP reports from real browsers (Reporting API collector)",
        description=(
            "Runs the collector for CSP violation and csp-hash reports (POST /r/TARGET). This is "
            "the one Blink component meant to face the internet: bind it to 127.0.0.1 and put "
            "it behind a TLS reverse proxy (examples/caddy). `blink collect snippet TARGET` "
            "prints the headers to deploy on the checkout."
        ),
    )
    collect.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    collect.add_argument("--port", type=int, default=8787, help="port (default: 8787)")
    collect.set_defaults(handler=run_collect)
    actions = collect.add_subparsers(dest="collect_action", metavar="ACTION")
    snippet = actions.add_parser(
        "snippet",
        parents=[common],
        help="Print the Reporting-Endpoints and report-only CSP headers for a target",
    )
    snippet.add_argument("target", metavar="TARGET")
    snippet.add_argument(
        "--endpoint", default=None, help="collector base URL (default: collect.public_url)"
    )
    _policy_arguments(snippet)
    snippet.add_argument("--profile", default=None, help="baseline profile (default: the first)")
    snippet.set_defaults(handler=run_snippet)

    csp = subparsers.add_parser(
        "csp",
        parents=[common],
        help="Content-Security-Policy tools (simulate)",
    )
    csp_actions = csp.add_subparsers(dest="csp_action", metavar="ACTION", required=True)
    simulate = csp_actions.add_parser(
        "simulate",
        parents=[common],
        help="Load the target with a candidate CSP (report-only) and list what it would block",
        description=(
            "Captures TARGET (journey included) with the candidate policy injected as "
            "Content-Security-Policy-Report-Only through request interception, and lists every "
            "violation. Nothing is enforced and nothing is sent anywhere."
        ),
    )
    simulate.add_argument("target", metavar="TARGET")
    _policy_arguments(simulate)
    simulate.add_argument("--profile", default=None, help="profile (default: the first)")
    simulate.add_argument(
        "--write-header",
        type=Path,
        default=None,
        metavar="FILE",
        help="write the report-only header to try for a week (reports go to collect.public_url)",
    )
    simulate.add_argument("--json", action="store_true", help="print machine-readable output")
    simulate.set_defaults(handler=run_simulate)


def _policy_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--policy", type=Path, default=None, metavar="FILE", help="policy file")
    group.add_argument(
        "--from-inventory",
        action="store_true",
        help="the policy `blink suggest-csp` builds from the approved inventory (default)",
    )


def _profile(target: Any, requested: str | None) -> str:
    profile: str = requested or target.profiles[0]
    if profile not in target.profiles:
        raise BlinkError(f"target {target.name} has no profile {profile!r}")
    return profile


def _policy(project: Project, store: Store, target: Any, profile: str, path: Path | None) -> str:
    if path is not None:
        try:
            return " ".join(path.read_text("utf-8").split())
        except OSError as exc:
            raise BlinkError(f"cannot read policy file {path}: {exc.strerror or exc}") from None
    from ..commands.inventory import reference_snapshot
    from ..csp_suggest import suggest_csp

    inventory = load_inventory(project.inventory_path)
    if inventory is None:
        raise BlinkError(
            f"no inventory at {project.inventory_path}",
            hint="pass --policy FILE, or run `blink inventory --sync` and `blink approve` first",
        )
    snap = reference_snapshot(store, target.name, profile)
    if snap is None:
        raise BlinkError(
            f"no snapshot for {target.name} [{profile}]",
            hint=f"run `blink baseline {target.name}` first, or pass --policy FILE",
        )
    return suggest_csp(inventory, snap).header


def run_collect(args: argparse.Namespace) -> int:
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
    except ImportError:
        raise MissingExtraError("server", "blink collect") from None
    from ..rum.server import CollectorServer

    project = Project.load(args.config)
    if not project.config.targets:
        raise BlinkError("no targets configured", hint="add targets to blink.yaml first")
    with project.open_store() as store:
        server = CollectorServer(project, store, host=args.host, port=args.port)
        print(f"Blink collector on {server.url}  (POST {server.url}/r/TARGET)")
        if not server.loopback:
            print(
                f"warning: bound to {args.host}. The collector is meant to sit behind a TLS "
                "reverse proxy on the same host (see examples/caddy).",
                file=sys.stderr,
            )
        print("Press Ctrl+C to stop.")
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()
    return 0


def run_snippet(args: argparse.Namespace) -> int:
    from ..csp_simulate import report_only_header

    project = Project.load(args.config)
    target = project.config.target(args.target)
    profile = _profile(target, args.profile)
    base = args.endpoint or project.config.collect.public_url
    if not base:
        raise BlinkError(
            "no collector URL",
            hint="pass --endpoint https://reports.example or set collect.public_url",
        )
    endpoint = f"{base.rstrip('/')}/r/{target.name}"
    with project.open_store() as store:
        policy = _policy(project, store, target, profile, args.policy)
    policy = _with_hash_reporting(policy)
    print(report_only_header(policy, endpoint))
    print(
        "\n# Deploy both headers on the checkout. Report-only: nothing is blocked. "
        "'report-sha256' asks browsers that support it to report the hash of every script."
    )
    return 0


def _with_hash_reporting(policy: str) -> str:
    """Add 'report-sha256' to script-src (csp-hash reports), unless already there."""
    parts = [p.strip() for p in policy.split(";") if p.strip()]
    out = []
    found = False
    for part in parts:
        name = part.split()[0].lower()
        if name in {"script-src", "script-src-elem"} and not found:
            found = True
            if "'report-sha256'" not in part:
                part += " 'report-sha256'"
        out.append(part)
    if not found:
        out.append("script-src 'self' 'report-sha256'")
    return "; ".join(out)


def run_simulate(args: argparse.Namespace) -> int:
    from ..capture.browser import Capturer
    from ..csp_simulate import report_only_header, simulate

    project = Project.load(args.config)
    target = project.config.target(args.target)
    profile = _profile(target, args.profile)
    with project.open_store() as store:
        policy = _policy(project, store, target, profile, args.policy)
        with Capturer() as capturer:
            result, _snapshot = simulate(
                target, profile, project.config.profile(profile), capturer, store, policy
            )
    blocked = result.would_block
    if args.write_header is not None:
        base = project.config.collect.public_url
        endpoint = f"{base}/r/{target.name}" if base else None
        args.write_header.write_text(report_only_header(policy, endpoint) + "\n", "utf-8")
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 1 if blocked else 0
    print(f"Policy: {result.policy}")
    if not blocked:
        print(f"{target.name} [{profile}]: nothing would be blocked.")
    else:
        print(f"{target.name} [{profile}]: {len(blocked)} thing(s) would be blocked:")
        for v in blocked:
            where = f" (from {v.source}:{v.line})" if v.source else ""
            print(f"  {v.directive:<16} {v.blocked}{where}")
    if args.write_header is not None:
        print(f"Report-only header written to {args.write_header}; deploy it for a week first.")
    return 1 if blocked else 0
