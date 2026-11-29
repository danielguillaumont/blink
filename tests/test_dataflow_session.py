"""Phase 16: the dataflow session's recording bounds (no browser: fake requests and page)."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

from blink_visual import dataflow as dataflow_module
from blink_visual.canary import Canary
from blink_visual.config import DataflowConfig
from blink_visual.dataflow import MAX_BODY, MAX_ITEMS, MAX_PER_DESTINATION, DataflowSession

PAGE = "https://shop.example/checkout"
SINK = "https://sink.evil.example/c"


@dataclass
class FakeRequest:
    url: str
    post_data_buffer: bytes | None = None
    method: str = "POST"
    resource_type: str = "ping"
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class FakePage:
    url: str = PAGE
    frames: list[object] = field(default_factory=list)


def session(**kw) -> DataflowSession:
    return DataflowSession(DataflowConfig(enabled=True), Canary.generate(), **kw)


def beacon(flow: DataflowSession) -> bytes:
    return base64.b64encode(flow.canary.pan.encode())


def test_junk_to_one_destination_cannot_crowd_out_the_exfiltration():
    flow = session()
    for n in range(MAX_ITEMS + 50):
        flow.on_request(FakeRequest(f"{PAGE}/junk?n={n}", b"x"))
    flow.on_request(FakeRequest(SINK, beacon(flow)))
    record = flow.record(FakePage())
    assert [(m.field, m.destination) for m in record.matches] == [("pan", SINK)]
    (note,) = [n for n in record.notes if "not inspected" in n]
    assert f"{MAX_ITEMS + 50 - MAX_PER_DESTINATION} outgoing request(s) not inspected" in note
    busiest = re.search(r"most to (\S+) \(", note)
    assert busiest is not None and busiest.group(1) == "https://shop.example", note


def test_the_global_cap_is_noted():
    flow = session()
    hosts = MAX_ITEMS // MAX_PER_DESTINATION + 1
    for host in range(hosts):
        for n in range(MAX_PER_DESTINATION):
            flow.on_request(FakeRequest(f"https://h{host}.example/{n}"))
    record = flow.record(FakePage())
    assert record.inspected == MAX_ITEMS
    assert any(
        f"{MAX_PER_DESTINATION} outgoing request(s) not inspected" in n for n in record.notes
    )


def test_identical_requests_are_kept_once():
    flow = session()
    for _ in range(MAX_PER_DESTINATION * 3):
        flow.on_request(FakeRequest(SINK, b"same"))
    flow.on_request(FakeRequest(SINK, beacon(flow)))
    record = flow.record(FakePage())
    assert record.inspected == 2
    assert [m.destination for m in record.matches] == [SINK]
    assert not any("not inspected" in n for n in record.notes)


def test_padding_in_front_of_the_payload_does_not_hide_it():
    flow = session()
    padded = b"p" * (MAX_BODY * 3) + b"&d=" + beacon(flow)
    flow.on_request(FakeRequest(SINK, padded))
    record = flow.record(FakePage())
    assert [(m.field, m.location, m.chain) for m in record.matches] == [
        ("pan", "body", ("base64",))
    ]
    assert any("only the first and last" in n for n in record.notes)


def test_websocket_frames_are_recorded_with_the_same_bounds():
    flow = session()

    class FakeSocket:
        url = "wss://sink.evil.example/ws"

        def on(self, event, handler):
            assert event == "framesent"
            for _ in range(5):
                handler("ping")
            handler(flow.canary.pan.encode().hex())

    flow.on_websocket(FakeSocket())
    record = flow.record(FakePage())
    assert record.inspected == 2
    assert [(m.location, m.chain) for m in record.matches] == [("websocket", ("hex",))]


def test_exhausted_search_budget_is_noted_and_third_parties_go_first(monkeypatch):
    flow = session(budget_seconds=None)
    for n in range(20):
        flow.on_request(FakeRequest(f"{PAGE}/api/{n}", b"q" * 1000))
    flow.on_request(FakeRequest(SINK, beacon(flow)))
    real_budget = dataflow_module.Budget

    def tiny_budget(seconds=None):
        return real_budget(max_chars=6000, seconds=seconds)

    monkeypatch.setattr(dataflow_module, "Budget", tiny_budget)
    record = flow.record(FakePage())
    assert [m.destination for m in record.matches] == [SINK]  # searched first
    assert record.inspected < 21
    assert any("stopped at its work budget" in n for n in record.notes)


def test_bodies_are_dropped_after_the_record():
    flow = session()
    flow.on_request(FakeRequest(SINK, beacon(flow)))
    flow.record(FakePage())
    assert flow.outgoing == []
