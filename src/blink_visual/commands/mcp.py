"""``blink mcp``: serve the read-only MCP tools over stdio."""

from __future__ import annotations

import argparse
from typing import Any

from ..project import Project


def add_parser(subparsers: Any, common: argparse.ArgumentParser) -> None:
    mcp = subparsers.add_parser(
        "mcp",
        parents=[common],
        help="Read-only MCP server for AI assistants (stdio; needs the [mcp] extra)",
        description=(
            "Serves read-only Model Context Protocol tools over stdio: list_targets, "
            "latest_findings, get_finding, get_dataflow, get_inventory, ledger_status and "
            "search_scripts. Nothing can be changed through it. Add it to an MCP client as "
            "the command `blink mcp -c /path/to/blink.yaml`."
        ),
    )
    mcp.set_defaults(handler=run_mcp)


def run_mcp(args: argparse.Namespace) -> int:
    from ..mcp_server import build_server

    project = Project.load(args.config)
    build_server(project).run("stdio")
    return 0
