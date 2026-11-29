"""``blink mcp``: a read-only Model Context Protocol server over a Blink project (``[mcp]``).

The tools only read the project's store, inventory and ledger. The store is opened with
SQLite's read-only mode and never created or migrated, so no tool changes state. None of them
reach the network or return secrets: snapshots never hold cookie values or auth headers, and
evidence blobs (screenshots, DOM, HAR) are referenced by digest, never returned.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .errors import BlinkError, MissingExtraError
from .explain import finding_prefix
from .findings import Severity
from .inventory import load_inventory
from .project import Project
from .serde import to_jsonable
from .store import DB_FILENAME, Store

MAX_LIMIT = 200
INSTRUCTIONS = (
    "Read-only access to Blink, a payment-page tamper monitor (PCI DSS 6.4.3 / 11.6.1). "
    "Use list_targets first, then latest_findings for what changed, get_finding for the "
    "evidence and rule behind one finding, get_dataflow for canary data-flow tracing, "
    "get_inventory for approved scripts, search_scripts to find where a script runs and "
    "ledger_status to check the tamper-evident audit log. Nothing here changes Blink's state."
)


def _limit(value: int) -> int:
    return max(1, min(MAX_LIMIT, int(value)))


class ReadOnlyTools:
    """The tool implementations, independent of the MCP SDK (so they're testable alone)."""

    def __init__(self, project: Project) -> None:
        self.project = project

    @contextmanager
    def _store(self) -> Iterator[Store | None]:
        """The store, read-only; ``None`` when the project has none yet (never created)."""
        if not (self.project.store_dir / DB_FILENAME).is_file():
            yield None
            return
        store = Store.open_read_only(self.project.store_dir)
        try:
            yield store
        finally:
            store.close()

    def list_targets(self) -> list[dict[str, Any]]:
        """Configured targets with their profiles and current baselines."""
        with self._store() as store:
            rows = store.baselines() if store else []
            baselines = {(b["target"], b["profile"]): b for b in rows}
        return [
            {
                "name": t.name,
                "url": t.url,
                "profiles": list(t.profiles),
                "baselines": {
                    p: {
                        "snapshot_id": baselines[(t.name, p)]["snapshot_id"],
                        "set_at": baselines[(t.name, p)]["set_at"],
                    }
                    for p in t.profiles
                    if (t.name, p) in baselines
                },
            }
            for t in self.project.config.targets
        ]

    def latest_findings(
        self, target: str | None = None, min_severity: str = "low", limit: int = 50
    ) -> dict[str, Any]:
        """Findings of the most recent run, most severe first. With ``target``, the most
        recent run that scanned that target (a later run of another target doesn't hide it)."""
        minimum = int(Severity.parse(min_severity))
        with self._store() as store:
            if store is None:
                return {"run": None, "findings": []}
            run = store.db.query_one(
                "SELECT id, started_at, finished_at, status FROM runs r "
                "WHERE ? IS NULL OR EXISTS (SELECT 1 FROM run_results rr "
                "WHERE rr.run_id = r.id AND rr.target = ?) "
                "ORDER BY started_at DESC, id DESC LIMIT 1",
                (target, target),
            )
            if run is None:
                return {"run": None, "findings": []}
            sql = (
                "SELECT payload FROM findings WHERE run_id = ? AND severity >= ? "
                "AND (? IS NULL OR target = ?) "
                "ORDER BY severity DESC, detector, change_type LIMIT ?"
            )
            params = [run["id"], minimum, target, target, _limit(limit)]
            rows = store.db.query(sql, params)
        findings = [self._summary(json.loads(r["payload"])) for r in rows]
        return {"run": dict(run), "findings": findings}

    @staticmethod
    def _summary(finding: dict[str, Any]) -> dict[str, Any]:
        keys = ("id", "severity", "detector", "change_type", "target", "profile", "subject")
        return {k: finding.get(k) for k in (*keys, "title")}

    def get_finding(self, finding_id: str) -> dict[str, Any]:
        """One finding (by id or fingerprint) from its latest run: attributes, evidence, rule."""
        prefix = finding_prefix(finding_id)  # hex only: no LIKE wildcards
        with self._store() as store:
            row = (
                store.db.query_one(
                    "SELECT f.run_id, f.payload FROM findings f JOIN runs r ON r.id = f.run_id "
                    "WHERE f.fingerprint LIKE ? ORDER BY r.started_at DESC LIMIT 1",
                    (prefix + "%",),
                )
                if store
                else None
            )
        if row is None:
            raise BlinkError(f"no finding '{finding_id}'")
        finding: dict[str, Any] = json.loads(row["payload"])
        finding["run_id"] = row["run_id"]
        return finding

    def get_dataflow(self, target: str, profile: str | None = None) -> dict[str, Any]:
        """Canary data-flow tracing from the latest snapshot: field reads, sends, matches."""
        config = self.project.resolve_target(target)
        profile = profile or config.profiles[0]
        with self._store() as store:
            ids = store.snapshot_ids(config.name, profile) if store else []
            if store is None or not ids:
                return {"target": config.name, "profile": profile, "snapshot_id": None}
            snapshot = store.load_snapshot(ids[-1])
        return {
            "target": config.name,
            "profile": profile,
            "snapshot_id": snapshot.id,
            "captured_at": snapshot.captured_at,
            "dataflow": to_jsonable(snapshot.dataflow),
        }

    def get_inventory(self) -> dict[str, Any]:
        """The approved script inventory (PCI DSS 6.4.3)."""
        inventory = load_inventory(self.project.inventory_path)
        if inventory is None:
            return {"path": str(self.project.inventory_path), "scripts": []}
        return {
            "path": str(self.project.inventory_path),
            "scripts": [e.model_dump(mode="json") for e in inventory.scripts],
        }

    def ledger_status(self) -> dict[str, Any]:
        """Verify the tamper-evident ledger: hash chain and signed head."""
        with self._store() as store:
            if store is None:
                return {"ok": True, "records": 0, "problems": [], "note": "no store yet"}
            return store.ledger.verify().to_dict()

    def search_scripts(self, query: str, limit: int = 50) -> list[dict[str, Any]]:
        """Scripts in the latest snapshot of every target and profile whose URL contains
        ``query``, or whose SHA-256 / SRI hash equals it."""
        needle = query.strip()
        if len(needle) < 3:
            raise BlinkError("search for at least 3 characters")
        out: list[dict[str, Any]] = []
        with self._store() as store:
            if store is None:
                return out
            for target in self.project.config.targets:
                for profile in target.profiles:
                    ids = store.snapshot_ids(target.name, profile)
                    if not ids:
                        continue
                    snapshot = store.load_snapshot(ids[-1])
                    for script in snapshot.scripts:
                        hit = (script.url and needle.lower() in script.url.lower()) or needle in (
                            script.sha256,
                            script.sha384,
                        )
                        if hit:
                            out.append(
                                {
                                    "target": target.name,
                                    "profile": profile,
                                    "snapshot_id": snapshot.id,
                                    "url": script.url,
                                    "inline": script.inline,
                                    "sha256": script.sha256,
                                    "sha384": script.sha384,
                                    "integrity": script.integrity,
                                }
                            )
                        if len(out) >= _limit(limit):
                            return out
        return out


TOOL_NAMES = (
    "list_targets",
    "latest_findings",
    "get_finding",
    "get_dataflow",
    "get_inventory",
    "ledger_status",
    "search_scripts",
)


def build_server(project: Project) -> Any:
    """An ``MCPServer`` exposing :class:`ReadOnlyTools`, every tool marked read-only."""
    try:
        from mcp.server.mcpserver import MCPServer
        from mcp.types import ToolAnnotations
    except ImportError:
        raise MissingExtraError("mcp", "blink mcp") from None
    from ._meta import dist_version

    tools = ReadOnlyTools(project)
    server = MCPServer(name="blink", version=dist_version(), instructions=INSTRUCTIONS)
    read_only = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)
    for name in TOOL_NAMES:
        server.tool(name=name, annotations=read_only)(getattr(tools, name))
    return server
