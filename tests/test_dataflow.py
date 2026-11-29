"""Phase 16: dataflow detector, configuration, inventory approvals, lab safety, dashboard tab.

No browser here: snapshots carry synthetic ``DataflowRecord``s.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
import yaml
from helpers import PAGE, context, script, snapshot

from blink_visual.capture.models import (
    CanaryMatch,
    DataflowRecord,
    DataSend,
    FieldRead,
    RequestRecord,
)
from blink_visual.config import TargetConfig
from blink_visual.detect import run_detectors
from blink_visual.detect.dataflow import DataflowDetector
from blink_visual.inventory import Inventory, InventoryEntry, approve
from blink_visual.serde import from_dict, to_jsonable
from blink_visual.server.views import flow_diagram
from blink_visual.store import Store

SKIM = "https://cdn.evil.example/skim.js"
SINK = "https://sink.evil.example/c"
APP = "https://shop.example/app.js"


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / ".blink") as opened:
        yield opened


def target(**dataflow) -> TargetConfig:
    return TargetConfig(
        name="checkout", url=PAGE, payment_region="#payment", dataflow={"enabled": True, **dataflow}
    )


def read(script_url: str = SKIM, kind: str = "pan", **kw) -> FieldRead:
    return FieldRead(field="input[autocomplete=cc-number]", kind=kind, scripts=(script_url,), **kw)


def send(destination: str = SINK, script_url: str = SKIM, api: str = "sendBeacon") -> DataSend:
    return DataSend(api=api, destination=destination, scripts=(script_url,))


def match(destination: str = SINK, scripts=(SKIM,), chain=("base64",)) -> CanaryMatch:
    return CanaryMatch(
        field="pan",
        destination=destination,
        location="body",
        chain=chain,
        method="POST",
        resource_type="ping",
        scripts=scripts,
    )


def detect(store, record, *, tgt=None, inventory=None, baseline=None):
    current = snapshot(
        id="snap-current",
        dataflow=record,
        scripts=(*snapshot().scripts, script(SKIM, "sha384-SKIM")),
    )
    ctx = context(
        store, baseline or snapshot(), current, target=tgt or target(), inventory=inventory
    )
    return DataflowDetector().detect(ctx)


def kinds(findings):
    return sorted(f.change_type for f in findings)


# --- exfiltration -------------------------------------------------------------------------


def test_canary_to_unapproved_destination_is_exfiltration(store):
    (finding,) = detect(store, DataflowRecord(matches=(match(),), sends=(send(),)))
    assert finding.change_type == "exfiltration"
    assert finding.subject == "https://sink.evil.example#pan"
    assert "by https://cdn.evil.example/skim.js" in finding.title
    assert "(base64)" in finding.title
    assert finding.evidence["matches"][0]["chain"] == ["base64"]
    assert finding.attributes["encoded"] is True


def test_canary_to_self_or_approved_destination_is_fine(store):
    own = match("https://shop.example/pay", scripts=(APP,))
    assert detect(store, DataflowRecord(matches=(own,))) == []
    psp = match("https://psp.example/tokens", scripts=(APP,), chain=())
    assert kinds(detect(store, DataflowRecord(matches=(psp,)))) == ["exfiltration"]
    allowed = target(data_destinations=["self", "https://psp.example/tokens"])
    assert detect(store, DataflowRecord(matches=(psp,)), tgt=allowed) == []
    nothing_allowed = target(data_destinations=[])
    assert kinds(detect(store, DataflowRecord(matches=(own,)), tgt=nothing_allowed)) == [
        "exfiltration"
    ]


def test_inventory_data_destinations_approve_a_scripts_destination(store):
    entry = approve(
        InventoryEntry(id="psp", type="third-party", url="https://psp.example/sdk.js"),
        justification="PSP SDK",
        owner="payments",
        approved_by="erin",
        data_destinations=["https://psp.example/tokens"],
    )
    inventory = Inventory(scripts=[entry])
    ok = match("https://psp.example/tokens/v1", scripts=("https://psp.example/sdk.js",))
    assert detect(store, DataflowRecord(matches=(ok,)), inventory=inventory) == []
    other = match("https://psp.example.evil/x", scripts=("https://psp.example/sdk.js",))
    assert kinds(detect(store, DataflowRecord(matches=(other,)), inventory=inventory)) == [
        "exfiltration"
    ]


def test_unattributed_network_match_is_still_exfiltration(store):
    (finding,) = detect(store, DataflowRecord(matches=(match(scripts=()),)))
    assert finding.evidence["script"] is None
    assert finding.attributes["attributed"] is False


# --- field reads ----------------------------------------------------------------------------


def test_unapproved_payment_field_read(store):
    (finding,) = detect(store, DataflowRecord(reads=(read(),)))
    assert finding.change_type == "field_read"
    assert finding.attributes["confidence"] == "high"
    assert finding.attributes["third_party"] is True
    assert finding.evidence["script"] == SKIM
    assert "--reads-payment-fields" in finding.evidence["approve"]


def test_personal_data_reads_are_recorded_but_not_flagged(store):
    assert detect(store, DataflowRecord(reads=(read(kind="email"), read(kind="postcode")))) == []


def test_approved_readers(store):
    entry = approve(
        InventoryEntry(id="app", type="first-party", url=APP),
        justification="checkout UI",
        owner="web",
        approved_by="erin",
        reads_payment_fields=True,
    )
    inventory = Inventory(scripts=[entry])
    assert detect(store, DataflowRecord(reads=(read(APP),)), inventory=inventory) == []
    assert (
        detect(store, DataflowRecord(reads=(read(APP),)), tgt=target(field_readers=["self"])) == []
    )
    assert kinds(detect(store, DataflowRecord(reads=(read(APP),)))) == ["field_read"]
    # An unapproved entry (no justification) does not authorize anything.
    pending = Inventory(scripts=[entry.model_copy(update={"approved_by": ""})])
    assert kinds(detect(store, DataflowRecord(reads=(read(APP),)), inventory=pending)) == [
        "field_read"
    ]


def _approved(entry_id: str, url: str, *, reader: bool) -> InventoryEntry:
    return approve(
        InventoryEntry(id=entry_id, type="first-party", url=url),
        justification="lib",
        owner="web",
        approved_by="erin",
        reads_payment_fields=reader,
    )


@pytest.mark.parametrize("jquery_reads", [False, True])
def test_read_through_an_approved_library_blames_the_caller(store, jquery_reads):
    # Even when the library itself is an authorized reader, the skimmer's frame on the stack
    # makes the read unauthorized (it used to launder the read through the approved reader).
    jquery = "https://shop.example/jquery.js"
    inventory = Inventory(scripts=[_approved("jquery", jquery, reader=jquery_reads)])
    via_lib = FieldRead(field="input[name=cardnumber]", kind="pan", scripts=(jquery, SKIM), count=3)
    (finding,) = detect(store, DataflowRecord(reads=(via_lib,)), inventory=inventory)
    assert finding.change_type == "field_read"
    assert finding.evidence["script"] == SKIM
    assert finding.attributes["confidence"] == "medium"


def test_read_through_an_approved_reader_with_field_readers_self_is_still_flagged(store):
    via_app = FieldRead(field="input[name=cardnumber]", kind="pan", scripts=(APP, SKIM))
    found = detect(store, DataflowRecord(reads=(via_app,)), tgt=target(field_readers=["self"]))
    assert kinds(found) == ["field_read"] and found[0].evidence["script"] == SKIM


def test_woocommerce_shaped_stack_of_approved_scripts_is_authorized(store):
    # jQuery (approved, not a reader) called by WooCommerce's card form (approved reader).
    jquery = "https://shop.example/wp-includes/js/jquery/jquery.min.js"
    form = "https://shop.example/wp-content/plugins/woocommerce/credit-card-form.min.js"
    payment = "https://shop.example/wp-content/plugins/woocommerce/jquery.payment.min.js"
    inventory = Inventory(
        scripts=[
            _approved("jquery", jquery, reader=False),
            _approved("card-form", form, reader=True),
            _approved("jquery-payment", payment, reader=True),
        ]
    )
    reads = (
        FieldRead(field="input[name=cardnumber]", kind="pan", scripts=(jquery, form)),
        FieldRead(field="input[name=cvc]", kind="cvc", scripts=(jquery, payment, form)),
    )
    assert detect(store, DataflowRecord(reads=reads), inventory=inventory) == []
    # Only approved non-readers on the stack: nobody is authorized to read the field.
    only_jquery = FieldRead(field="input[name=cardnumber]", kind="pan", scripts=(jquery,))
    found = detect(store, DataflowRecord(reads=(only_jquery,)), inventory=inventory)
    assert kinds(found) == ["field_read"]


def test_unattributed_read_is_flagged(store):
    blind = FieldRead(field="input[name=cardnumber]", kind="pan", scripts=())
    (finding,) = detect(store, DataflowRecord(reads=(blind,)), tgt=target(field_readers=["self"]))
    assert finding.evidence["script"] == "unknown"
    assert finding.attributes["confidence"] == "low"


def test_inline_and_eval_confidence(store):
    inline = FieldRead(field="input#cc", kind="pan", scripts=(PAGE,), frame_url=PAGE)
    evaluated = read(evaluated=True)
    findings = {f.evidence["script"]: f for f in detect(store, DataflowRecord(reads=(inline,)))}
    assert findings[PAGE].attributes["inline"] is True
    assert findings[PAGE].attributes["confidence"] == "medium"
    (low,) = detect(store, DataflowRecord(reads=(evaluated,)))
    assert low.attributes["confidence"] == "low"


# --- correlated -------------------------------------------------------------------------------


def test_read_and_new_destination_from_same_origin_is_correlated(store):
    reader = "https://cdn.evil.example/reader.js"
    pinger = "https://cdn.evil.example/ping.js"
    record = DataflowRecord(reads=(read(reader),), sends=(send(SINK, pinger),))
    findings = detect(store, record)
    assert kinds(findings) == ["correlated", "field_read"]
    correlated = next(f for f in findings if f.change_type == "correlated")
    assert correlated.subject == "https://cdn.evil.example->https://sink.evil.example"
    assert correlated.attributes["same_script"] is False
    assert correlated.evidence["canary_found"] is False


def test_correlated_needs_a_new_unapproved_destination_and_no_canary_match(store):
    record = DataflowRecord(reads=(read(),), sends=(send(),))
    seen = snapshot(requests=(RequestRecord(SINK, "POST", "ping"),))
    assert kinds(detect(store, record, baseline=seen)) == ["field_read"]
    assert kinds(detect(store, replace(record, matches=(match(),)))) == [
        "exfiltration",
        "field_read",
    ]
    allowed = target(data_destinations=["self", "https://sink.evil.example"])
    assert kinds(detect(store, record, tgt=allowed)) == ["field_read"]
    first_party_send = DataflowRecord(reads=(read(),), sends=(send(SINK, APP),))
    assert kinds(detect(store, first_party_send)) == ["field_read"]


def test_no_record_no_findings(store):
    ctx = context(store, snapshot(), snapshot(id="c"), target=target())
    assert DataflowDetector().detect(ctx) == []


def test_findings_are_graded_by_the_default_rules(store, tmp_path):
    from blink_visual.findings import Severity
    from blink_visual.rules import RuleEngine

    record = DataflowRecord(
        reads=(read("https://cdn.evil.example/reader.js"),),
        sends=(send(SINK, "https://cdn.evil.example/ping.js"),),
        matches=(match("https://other.evil.example/x"),),
    )
    current = snapshot(id="c", dataflow=record)
    findings = run_detectors(context(store, snapshot(), current, target=target()))
    graded = {f.change_type: f.severity for f in RuleEngine().grade_all(findings)}
    assert graded["exfiltration"] == Severity.CRITICAL
    assert graded["field_read"] == Severity.HIGH
    assert graded["correlated"] == Severity.HIGH


# --- model, config, inventory -------------------------------------------------------------------


def test_snapshot_with_dataflow_round_trips():
    from blink_visual.capture.models import Snapshot

    record = DataflowRecord(filled=("pan",), reads=(read(),), sends=(send(),), matches=(match(),))
    snap = snapshot(dataflow=record)
    assert from_dict(Snapshot, to_jsonable(snap)) == snap
    legacy = to_jsonable(snapshot())
    legacy.pop("dataflow")
    assert from_dict(Snapshot, legacy).dataflow is None


def test_dataflow_config_validation():
    assert TargetConfig(name="a", url=PAGE).dataflow.enabled is False
    cfg = target(fields=[{"selector": "#card", "kind": "pan"}], observe_ms=0)
    assert cfg.dataflow.fields[0].kind == "pan"
    for bad in (
        {"data_destinations": ["evil.example"]},
        {"field_readers": ["ftp://x.example/"]},
        {"fields": [{"selector": "#x", "kind": "password"}]},
        {"observe_ms": 60_000},
        {"unknown": True},
    ):
        with pytest.raises(ValueError):
            target(**bad)


def test_approve_with_dataflow_permissions():
    entry = InventoryEntry(id="app", type="first-party", url=APP)
    approved = approve(
        entry,
        justification="UI",
        owner="web",
        approved_by="erin",
        reads_payment_fields=True,
        data_destinations=["https://psp.example/tokens", "https://psp.example/tokens"],
    )
    assert approved.reads_payment_fields is True
    assert approved.data_destinations == ["https://psp.example/tokens"]
    from blink_visual.errors import BlinkError

    with pytest.raises(BlinkError, match="data-destination"):
        approve(entry, justification="UI", owner="web", approved_by="e", data_destinations=["x"])


def test_cli_approve_flags(tmp_path, monkeypatch, capsys):
    from blink_visual.cli import main
    from blink_visual.inventory import load_inventory, save_inventory

    (tmp_path / "blink.yaml").write_text(
        yaml.safe_dump({"targets": [{"name": "checkout", "url": PAGE}]}), "utf-8"
    )
    monkeypatch.chdir(tmp_path)
    save_inventory(
        tmp_path / "blink.inventory.yaml",
        Inventory(scripts=[InventoryEntry(id="app", type="first-party", url=APP)]),
    )
    args = ["approve", "app", "--justification", "UI", "--owner", "web", "--approved-by", "erin"]
    code = main(
        [*args, "--reads-payment-fields", "--data-destination", "https://psp.example/tokens"]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "may read payment fields" in out
    assert "may send card data to https://psp.example/tokens" in out
    (entry,) = load_inventory(tmp_path / "blink.inventory.yaml").scripts
    assert entry.reads_payment_fields is True
    assert entry.data_destinations == ["https://psp.example/tokens"]


# --- lab safety (CLAUDE.md safety rules) ---------------------------------------------------------


def test_lab_canary_must_be_a_canary_range_test_number():
    from blink_visual.canary import Canary
    from blink_visual.lab.app import check_lab_canary

    check_lab_canary(Canary.generate().pan)
    for bad in ("5555555555554444", "4111111111111112", "41111111111111", "411111abcdefghij"):
        with pytest.raises(ValueError):
            check_lab_canary(bad)


def test_lab_admin_rejects_a_bad_canary():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from blink_visual.lab.app import LabState, build_cdn, build_shop

    state = LabState("http://127.0.0.1:1", "http://127.0.0.1:2", "http://127.0.0.1:3")
    shop = TestClient(build_shop(state))
    bad = shop.post(
        "/__admin/scenario",
        params={"scenario": "canary_beacon_base64", "canary": "5555555555554444"},
    )
    assert bad.status_code == 400
    from blink_visual.canary import Canary

    pan = Canary.generate().pan
    ok = shop.post("/__admin/scenario", params={"scenario": "canary_beacon_base64", "canary": pan})
    assert ok.status_code == 200
    assert '/lib/beacon.js"' in shop.get("/checkout").text
    cdn = TestClient(build_cdn(state))
    beacon = cdn.get("/lib/beacon.js").text
    assert f'"{pan}"' in beacon
    assert "http://127.0.0.1:3/collect" in beacon
    assert "ws://127.0.0.1:3/ws" in cdn.get("/lib/socket.js").text
    assert cdn.get("/lib/nope.js").status_code == 404
    state.set_scenario("clean")
    assert state.canary == "4111111111111111"


def test_lab_sink_websocket_accepts_and_discards():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from blink_visual.lab.app import LabState, build_sink

    state = LabState("http://127.0.0.1:1", "http://127.0.0.1:2", "http://127.0.0.1:3")
    with TestClient(build_sink(state)).websocket_connect("/ws") as socket:
        socket.send_text('{"h":"00"}')


# --- dashboard diagram ---------------------------------------------------------------------------


def test_flow_diagram_lanes_and_alerts():
    record = DataflowRecord(
        reads=(read(),),
        sends=(send(), send("https://shop.example/api", APP, "fetch")),
        matches=(match(), match("https://hidden.evil.example/x", scripts=())),
    )
    diagram = flow_diagram(record)
    lanes = {n["lane"] for n in diagram["nodes"]}
    assert lanes == {"field", "script", "destination"}
    alerts = [line for line in diagram["lines"] if line["alert"]]
    assert any("canary base64" in line["label"] for line in alerts)
    assert any(n["title"] == "unattributed (network layer)" for n in diagram["nodes"])
    assert len(alerts) == 3  # the read, the matched beacon and the unattributed match
    assert diagram["height"] >= 60
