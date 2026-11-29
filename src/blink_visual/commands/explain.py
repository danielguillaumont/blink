"""``blink explain FINDING``: an advisory AI triage summary of one finding (``[ai]`` extra)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from ..project import Project


def add_parser(subparsers: Any, common: argparse.ArgumentParser) -> None:
    explain = subparsers.add_parser(
        "explain",
        parents=[common],
        help="Advisory AI triage summary of one finding (opt-in; needs the [ai] extra)",
        description=(
            "Sends one finding, redacted, with its deobfuscated script diff to the Anthropic "
            "API and prints a plain-English triage summary with next steps. Cookies, "
            "credentials, URL query strings, non-security headers, canary-shaped values and "
            "the target's test data are removed first; --dry-run prints the redacted payload "
            "and the digest a real call would record, and sends nothing. The answer "
            "is advisory and never changes severity or alert state. The API key is read from "
            "the environment variable named by ai.api_key_env (ANTHROPIC_API_KEY)."
        ),
    )
    explain.add_argument("finding", help="finding id or fingerprint prefix (8+ characters)")
    explain.add_argument(
        "--dry-run", action="store_true", help="print the redacted payload; send nothing"
    )
    explain.add_argument("--model", help="override ai.model for this call")
    explain.add_argument("--json", action="store_true", help="machine-readable output")
    explain.set_defaults(handler=run_explain)


def run_explain(args: argparse.Namespace) -> int:
    from ..explain import build_payload, build_request, explain, make_client, request_sha256

    project = Project.load(args.config)
    config = project.config.ai
    if args.model:
        config = config.model_copy(update={"model": args.model})
    with project.open_store() as store:
        if args.dry_run:
            payload, redactions = build_payload(project, store, args.finding)
            request = build_request(payload, config)
            shown = {k: request[k] for k in ("model", "max_tokens", "output_config")}
            shown["redactions"] = redactions
            # The digest a real call records in the ledger (explain.requested).
            shown["request_sha256"] = request_sha256(request)
            shown["payload"] = payload
            print(json.dumps(shown, indent=2, ensure_ascii=False, default=str))
            print("dry run: nothing was sent", file=sys.stderr)
            return 0
        result = explain(project, store, args.finding, make_client(config), config=config)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        return 0
    print(f"AI triage for finding {result.finding_id} ({result.model}). Advisory only:")
    print("Blink's severity and alert state are unchanged.", end="\n\n")
    print(result.text)
    if result.truncated:
        print("\n[summary cut short: raise ai.max_tokens for a complete answer]")
    print(f"\n{result.redactions} value(s) were redacted before sending.")
    return 0
