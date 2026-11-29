"""Phase 20: the read-only MCP server. Tool logic without the SDK, then a protocol smoke test
through the SDK's in-process client; skipped cleanly without the [mcp] extra."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from helpers import PAGE, script, snapshot

from blink_visual.capture.models import CanaryMatch, DataflowRecord
from blink_visual.errors import BlinkError, MissingExtraError, StoreError
from blink_visual.findings import Severity
from blink_visual.mcp_server import TOOL_NAMES, ReadOnlyTools, build_server
from blink_visual.project import Project
from blink_visual.scan import ScanReport, TargetResult, _record, compare_snapshots
from blink_visual.store import Store


@pytest.fixture
def project(tmp_path):
    (tmp_path / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [{"name": "checkout", "url": PAGE}]}), "utf-8"
    )
    (tmp_path / "blink.inventory.yaml").write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "scripts": [
                    {
                        "id": "app",
                        "type": "first-party",
                        "url": "https://shop.example/app.js",
                        "justification": "Checkout UI",
                    }
                ],
            }
        ),
        "utf-8",
    )
    project = Project.load(tmp_path / "blink.yaml")
    with project.open_store() as store:
        store.ensure_target("checkout", PAGE)
        base = snapshot(id="snap-base")
        current = replace(
            base,
            id="snap-current",
            captured_at="2026-11-28T12:00:00.000Z",
            scripts=(*base.scripts, script("https://cdn.evil.example/loader.js", "sha384-EVIL")),
            dataflow=DataflowRecord(
                filled=("pan",),
                matches=(
                    CanaryMatch(
                        field="pan",
                        destination="https://cdn.evil.example/c",
                        location="body",
                        chain=("base64",),
                        method="POST",
                        resource_type="beacon",
                    ),
                ),
            ),
        )
        store.save_snapshot(base)
        store.save_snapshot(current)
        store.set_baseline("checkout", "desktop-chrome", base.id)
        at = datetime(2026, 11, 28, 12, tzinfo=UTC)
        findings = compare_snapshots(project, store, project.config.targets[0], base, current)
        report = ScanReport(
            run_id="run-1",
            started_at=(at - timedelta(seconds=3)).isoformat(),
            finished_at=at.isoformat(),
            fail_on=Severity.HIGH,
            results=(
                TargetResult("checkout", "desktop-chrome", "ok", base.id, current.id, None, 1),
            ),
            findings=tuple(findings),
        )
        _record(store, report, kind="scan")
    return project


def test_tools(project):
    tools = ReadOnlyTools(project)
    (target,) = tools.list_targets()
    assert target["name"] == "checkout"
    assert target["baselines"]["desktop-chrome"]["snapshot_id"] == "snap-base"

    latest = tools.latest_findings()
    assert latest["run"]["id"] == "run-1"
    subjects = {f["subject"] for f in latest["findings"]}
    assert "https://cdn.evil.example/loader.js" in subjects
    assert tools.latest_findings(target="other") == {"run": None, "findings": []}
    assert len(tools.latest_findings(min_severity="info", limit=1)["findings"]) == 1

    first = latest["findings"][0]
    detail = tools.get_finding(first["id"])
    assert detail["run_id"] == "run-1" and detail["why"] and "evidence" in detail
    with pytest.raises(BlinkError, match="8 characters"):
        tools.get_finding("abc")
    with pytest.raises(BlinkError, match="no finding"):
        tools.get_finding("0" * 16)
    for wildcard in ("%%%%%%%%", "________"):  # LIKE wildcards never match everything
        with pytest.raises(BlinkError, match="no finding"):
            tools.get_finding(wildcard)

    flow = tools.get_dataflow("checkout")
    assert flow["snapshot_id"] == "snap-current"
    assert flow["dataflow"]["matches"][0]["destination"] == "https://cdn.evil.example/c"

    inventory = tools.get_inventory()
    assert [e["id"] for e in inventory["scripts"]] == ["app"]
    assert tools.ledger_status()["ok"] is True

    (hit,) = tools.search_scripts("evil.example")
    assert hit["url"] == "https://cdn.evil.example/loader.js" and hit["sha384"] == "sha384-EVIL"
    assert tools.search_scripts("sha384-EVIL")[0]["snapshot_id"] == "snap-current"
    with pytest.raises(BlinkError, match="3 characters"):
        tools.search_scripts("x")


def test_tools_on_an_empty_project(tmp_path):
    (tmp_path / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [{"name": "c", "url": PAGE}]}), "utf-8"
    )
    project = Project.load(tmp_path / "blink.yaml")
    tools = ReadOnlyTools(project)
    assert tools.latest_findings() == {"run": None, "findings": []}
    assert tools.get_dataflow("c")["snapshot_id"] is None
    assert tools.get_inventory()["scripts"] == []
    assert tools.search_scripts("anything") == []
    assert tools.list_targets()[0]["baselines"] == {}
    assert tools.ledger_status()["ok"] is True
    assert not project.store_dir.exists()  # reading never creates a store


def _store_state(project) -> dict[str, str]:
    """Every store file's digest. SQLite's WAL index (``-shm``) and an empty ``-wal`` are
    reader bookkeeping, not data: a WAL database can't be read without them."""
    state = {}
    for p in sorted(project.store_dir.rglob("*")):
        if not p.is_file() or p.name.endswith("-shm"):
            continue
        if p.name.endswith("-wal") and p.stat().st_size == 0:
            continue
        state[str(p.relative_to(project.store_dir))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return state


def test_tools_never_write_to_the_store(project):
    before = _store_state(project)
    tools = ReadOnlyTools(project)
    tools.list_targets()
    finding = tools.latest_findings()["findings"][0]
    tools.latest_findings(target="checkout")
    tools.get_finding(finding["id"])
    tools.get_dataflow("checkout")
    tools.get_inventory()
    tools.ledger_status()
    tools.search_scripts("evil.example")
    assert _store_state(project) == before
    # The connection itself refuses writes, and a missing store is an error, not a new one.
    store = Store.open_read_only(project.store_dir)
    try:
        with pytest.raises(sqlite3.OperationalError):
            store.db.query("DELETE FROM runs")
    finally:
        store.close()
    with pytest.raises(StoreError, match="does not exist"):
        Store.open_read_only(project.store_dir / "nowhere")
    assert not (project.store_dir / "nowhere").exists()


def test_an_older_store_is_not_migrated(project):
    db = project.store_dir / "blink.db"
    with sqlite3.connect(db) as conn:
        current = conn.execute("PRAGMA user_version").fetchone()[0]
        conn.execute(f"PRAGMA user_version = {current - 1}")
    with pytest.raises(StoreError, match="won't migrate"):
        ReadOnlyTools(project).list_targets()
    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == current - 1


def test_latest_findings_for_a_target_skips_other_targets_runs(project):
    at = datetime(2026, 11, 29, 12, tzinfo=UTC)
    with project.open_store() as store:
        _record(
            store,
            ScanReport(
                run_id="run-2",
                started_at=(at - timedelta(seconds=3)).isoformat(),
                finished_at=at.isoformat(),
                fail_on=Severity.HIGH,
                results=(TargetResult("other", "desktop-chrome", "ok", None, None, None, 0),),
                findings=(),
            ),
            kind="scan",
        )
    tools = ReadOnlyTools(project)
    assert tools.latest_findings()["run"]["id"] == "run-2"
    scoped = tools.latest_findings(target="checkout")
    assert scoped["run"]["id"] == "run-1" and scoped["findings"]
    assert tools.latest_findings(target="nobody") == {"run": None, "findings": []}


def test_mcp_missing_extra_is_reported(project, monkeypatch):
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)
    with pytest.raises(MissingExtraError, match=r"\[mcp\]|'mcp'"):
        build_server(project)


def test_mcp_protocol_smoke(project):
    pytest.importorskip("mcp.server.mcpserver", reason="the [mcp] extra is not installed")
    from mcp import Client

    server = build_server(project)

    async def session() -> tuple[list, dict, object]:
        async with Client(server) as client:
            listed = await client.list_tools()
            result = await client.call_tool("search_scripts", {"query": "evil.example"})
            status = await client.call_tool("ledger_status", {})
            return listed.tools, {"search": result, "ledger": status}, client.server_info

    # A worker thread: Playwright's sync API may already run an event loop in this one.
    with ThreadPoolExecutor(1) as pool:
        tools, results, info = pool.submit(asyncio.run, session()).result(timeout=60)
    assert sorted(t.name for t in tools) == sorted(TOOL_NAMES)
    assert all(t.annotations and t.annotations.read_only_hint for t in tools)
    assert all(t.annotations.destructive_hint is False for t in tools)
    assert info.name == "blink"
    search = results["search"]
    assert not search.is_error
    text = "".join(getattr(c, "text", "") for c in search.content)
    assert "cdn.evil.example/loader.js" in text
    ledger = results["ledger"]
    assert not ledger.is_error
    payload = ledger.structured_content or json.loads(ledger.content[0].text)
    assert payload.get("ok", payload.get("result", {}).get("ok")) is True
