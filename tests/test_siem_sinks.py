"""Phase 20: SIEM sinks (Splunk HEC, Elastic ECS bulk, OTLP/HTTP logs) against local fake
servers, each with a retry test and a dead-letter test through the real dispatcher."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest
import yaml

from blink_visual.alerts import AlertManager, Notification
from blink_visual.alerts.delivery import Dispatcher
from blink_visual.alerts.siem import (
    ECS_SEVERITY,
    ElasticSender,
    OtlpSender,
    SplunkHecSender,
    ecs_document,
    otlp_logs,
    post,
    scrub,
)
from blink_visual.alerts.sinks import DeliveryError, build_sink
from blink_visual.config import AlertsConfig, ElasticSink, OtlpSink, SplunkHecSink
from blink_visual.errors import ConfigError
from blink_visual.findings import Finding, Severity
from blink_visual.store import Store

TOKEN = "11111111-2222-3333-4444-555555555555"  # a fake HEC token, never a real one
ES_KEY = "ZmFrZS1pZDpmYWtlLWtleQ=="  # base64 "fake-id:fake-key", never a real key
OTEL_TOKEN = "Bearer fake-otel-token-0000"
ECHO_AUTH = "echo-auth"
"""A reply body that makes the fake service echo the request's credentials back, like a
misbehaving proxy or a verbose error page."""
SIGMA = Path(__file__).parents[1] / "deploy" / "sigma"


class FakeService(BaseHTTPRequestHandler):
    """Records requests; replies from a per-test script of (status, body)."""

    replies: ClassVar[list[tuple[int, Any]]] = []
    requests: ClassVar[list[dict[str, Any]]] = []

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        type(self).requests.append(
            {
                "path": self.path,
                "headers": dict(self.headers),
                "body": self.rfile.read(length),
            }
        )
        reply = type(self).replies.pop(0) if type(self).replies else (200, {})
        status, body, extra = (*reply, {}) if len(reply) == 2 else reply
        if body == ECHO_AUTH:
            echoed = f"rejected credentials: {self.headers.get('Authorization')}"
            body = {"text": echoed, "code": 4, "error": {"reason": echoed}}
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for name, value in extra.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # only reached if a redirect were followed
        type(self).requests.append(
            {"path": self.path, "headers": dict(self.headers), "body": b"", "method": "GET"}
        )
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


@pytest.fixture
def service():
    handler = type("Handler", (FakeService,), {"replies": [], "requests": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield handler, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / ".blink") as opened:
        yield opened


@pytest.fixture
def notification(store) -> Notification:
    finding = Finding(
        detector="dataflow",
        change_type="exfiltration",
        subject="https://collect.evil.example",
        title="The canary card number left the page, base64-encoded",
        target="checkout",
        profile="desktop-chrome",
        severity=Severity.CRITICAL,
        why="Card data reached a destination nobody approved.",
        rule_id="dataflow.exfiltration",
    )
    (n,) = AlertManager(store).ingest("run-1", [finding])
    return n


def _splunk(url: str, **kw: Any) -> SplunkHecSender:
    return SplunkHecSender(
        SplunkHecSink(name="splunk", type="splunk_hec", url=url, token_env="BLINK_HEC", **kw)
    )


# -- Splunk HEC -----------------------------------------------------------------------------


def test_splunk_hec_contract(service, notification, monkeypatch):
    handler, url = service
    monkeypatch.setenv("BLINK_HEC", TOKEN)
    handler.replies.append((200, {"text": "Success", "code": 0}))
    _splunk(url, index="security").send(notification)
    (request,) = handler.requests
    assert request["path"] == "/services/collector/event"
    assert request["headers"]["Authorization"] == f"Splunk {TOKEN}"
    event = json.loads(request["body"])
    assert event["sourcetype"] == "blink:alert" and event["source"] == "blink"
    assert event["index"] == "security"
    assert event["event"]["alert_id"] == notification.alert.id
    assert event["event"]["severity"] == "critical"
    assert isinstance(event["time"], float)


def test_splunk_hec_errors(service, notification, monkeypatch):
    handler, url = service
    with pytest.raises(ConfigError, match="BLINK_HEC"):
        _splunk(url).send(notification)  # token not set
    monkeypatch.setenv("BLINK_HEC", TOKEN)
    handler.replies += [
        (403, {"text": "Invalid token", "code": 4}),
        (200, {"text": "Data channel is missing", "code": 10}),
    ]
    with pytest.raises(DeliveryError, match=r"HTTP 403: .*Invalid token"):
        _splunk(url).send(notification)
    with pytest.raises(DeliveryError, match="code 10"):
        _splunk(url).send(notification)


def test_credentials_need_https_except_to_loopback(monkeypatch):
    for url in ("http://splunk.example:8088", "http://10.0.0.5:8088"):
        with pytest.raises(ConfigError, match="https"):
            _splunk(url)
        with pytest.raises(ConfigError, match="https"):
            ElasticSender(ElasticSink(name="e", type="elastic", url=url), version="2")
        with pytest.raises(ConfigError, match="https"):
            OtlpSender(OtlpSink(name="o", type="otlp", url=url), version="2")
    for url in ("https://splunk.example:8088", "http://127.0.0.1:8088", "http://localhost:1"):
        assert _splunk(url).name == "splunk"
    with pytest.raises(ConfigError, match="https"):
        post("http://splunk.example/x", b"", {}, timeout=1)


def test_redirects_are_not_followed(service, notification, monkeypatch):
    handler, url = service
    monkeypatch.setenv("BLINK_HEC", TOKEN)
    for code in (301, 302, 303, 307, 308):
        handler.replies.append((code, {}, {"Location": f"{url}/elsewhere"}))
        with pytest.raises(DeliveryError, match=f"HTTP {code}: .*redirect"):
            _splunk(url).send(notification)
    # Nothing (and so no Authorization header) went to the redirect target.
    assert [r["path"] for r in handler.requests] == ["/services/collector/event"] * 5


def test_a_non_json_success_is_not_a_delivery(service, notification, monkeypatch):
    handler, url = service
    monkeypatch.setenv("BLINK_HEC", TOKEN)
    handler.replies += [(200, b"<html>captive portal</html>"), (200, b"")]
    with pytest.raises(DeliveryError, match="non-JSON"):
        _splunk(url).send(notification)
    with pytest.raises(DeliveryError, match="empty response"):
        _splunk(url).send(notification)  # HEC always answers with a JSON object
    otlp = OtlpSender(OtlpSink(name="otel", type="otlp", url=url), version="2.5.0")
    handler.replies += [(200, b"<html>login</html>"), (200, b"")]
    with pytest.raises(DeliveryError, match="non-JSON"):
        otlp.send(notification)
    otlp.send(notification)  # an empty body is a valid OTLP/HTTP success


# -- Elastic --------------------------------------------------------------------------------------


def test_ecs_document_shape(notification):
    doc = ecs_document(notification, version="2.5.0", host="scanner-1")
    assert doc["ecs"]["version"].startswith("8.")
    assert doc["event"]["kind"] == "alert"
    assert doc["event"]["severity"] == ECS_SEVERITY["critical"] == 99
    assert doc["rule"]["name"] == "dataflow.exfiltration"
    assert doc["observer"] == {
        "vendor": "Blink",
        "product": "Blink",
        "type": "scanner",
        "version": "2.5.0",
        "hostname": "scanner-1",
    }
    assert doc["blink"]["fingerprint"] == notification.alert.fingerprint
    assert doc["@timestamp"] == notification.alert.last_seen_at


def test_elastic_bulk_contract(service, notification, monkeypatch):
    handler, url = service
    monkeypatch.setenv("BLINK_ES_KEY", "a2V5OnNlY3JldA==")
    handler.replies.append((200, {"errors": False, "items": [{"create": {"status": 201}}]}))
    config = ElasticSink(name="es", type="elastic", url=url, api_key_env="BLINK_ES_KEY")
    ElasticSender(config, version="2.5.0").send(notification)
    (request,) = handler.requests
    assert request["path"] == "/_bulk"
    assert request["headers"]["Content-Type"] == "application/x-ndjson"
    assert request["headers"]["Authorization"] == "ApiKey a2V5OnNlY3JldA=="
    action, document, trailing = request["body"].decode().split("\n")
    assert trailing == ""  # the bulk API requires a final newline
    assert json.loads(action) == {"create": {"_index": "logs-blink.alerts-default"}}
    assert json.loads(document)["event"]["id"] == notification.alert.id


def test_elastic_basic_auth_and_bulk_errors(service, notification, monkeypatch):
    handler, url = service
    monkeypatch.setenv("ES_USER", "blink")
    monkeypatch.setenv("ES_PASS", "pw")
    config = ElasticSink(
        name="es", type="elastic", url=url, username_env="ES_USER", password_env="ES_PASS"
    )
    error = {"type": "mapper_parsing_exception", "reason": "failed to parse field [event]"}
    handler.replies += [
        (200, {"errors": True, "items": [{"create": {"status": 400, "error": error}}]}),
        (200, b"<html>proxy</html>"),
    ]
    sender = ElasticSender(config, version="2.5.0")
    with pytest.raises(DeliveryError, match=r"\(400\): failed to parse field"):
        sender.send(notification)
    with pytest.raises(DeliveryError, match="non-JSON"):
        sender.send(notification)
    expected = "Basic " + base64.b64encode(b"blink:pw").decode()
    assert handler.requests[0]["headers"]["Authorization"] == expected
    with pytest.raises(ValueError, match="both"):
        ElasticSink(name="x", type="elastic", url=url, username_env="ES_USER")
    with pytest.raises(ValueError, match="not both"):
        ElasticSink(
            name="x",
            type="elastic",
            url=url,
            api_key_env="K",
            username_env="U",
            password_env="P",
        )


# -- OpenTelemetry --------------------------------------------------------------------------------


def test_otlp_logs_shape(notification):
    payload = otlp_logs(notification, service="blink", version="2.5.0", host="h")
    (resource,) = payload["resourceLogs"]
    attrs = {a["key"]: a["value"] for a in resource["resource"]["attributes"]}
    assert attrs["service.name"] == {"stringValue": "blink"}
    (scope,) = resource["scopeLogs"]
    (record,) = scope["logRecords"]
    assert record["severityNumber"] == 21 and record["severityText"] == "CRITICAL"
    assert record["body"] == {"stringValue": notification.alert.title}
    fields = {a["key"]: a["value"] for a in record["attributes"]}
    assert fields["blink.detector"] == {"stringValue": "dataflow"}
    assert fields["blink.occurrences"] == {"intValue": "1"}
    assert int(record["timeUnixNano"]) > 1_700_000_000 * 10**9


def test_otlp_contract(service, notification, monkeypatch):
    handler, url = service
    monkeypatch.setenv("OTEL_TOKEN", "Bearer t0k")
    handler.replies += [
        (200, {}),
        (200, {"partialSuccess": {"rejectedLogRecords": 1, "errorMessage": "too old"}}),
    ]
    config = OtlpSink(
        name="otel", type="otlp", url=url, headers_env={"Authorization": "OTEL_TOKEN"}
    )
    sender = OtlpSender(config, version="2.5.0")
    sender.send(notification)
    with pytest.raises(DeliveryError, match="too old"):
        sender.send(notification)
    request = handler.requests[0]
    assert request["path"] == "/v1/logs"
    assert request["headers"]["Authorization"] == "Bearer t0k"
    assert json.loads(request["body"])["resourceLogs"][0]["scopeLogs"][0]["logRecords"]


# -- retries and dead letters through the dispatcher ----------------------------------------------


def _senders(url: str) -> list[tuple[Any, Any]]:
    configs = [
        SplunkHecSink(name="splunk", type="splunk_hec", url=url, token_env="BLINK_HEC"),
        ElasticSink(name="es", type="elastic", url=url, api_key_env="BLINK_ES_KEY"),
        OtlpSink(name="otel", type="otlp", url=url, headers_env={"Authorization": "BLINK_OTEL"}),
    ]
    return [(c, build_sink(c, base=Path("."), version="2.5.0")) for c in configs]


@pytest.mark.parametrize("index", [0, 1, 2], ids=["splunk_hec", "elastic", "otlp"])
def test_retry_then_delivered(service, store, notification, monkeypatch, index):
    handler, url = service
    monkeypatch.setenv("BLINK_HEC", TOKEN)
    monkeypatch.setenv("BLINK_ES_KEY", ES_KEY)
    monkeypatch.setenv("BLINK_OTEL", OTEL_TOKEN)
    ok = [(200, {"code": 0}), (200, {"errors": False, "items": []}), (200, {})][index]
    handler.replies += [(503, {"text": "busy"}), (502, b"bad gateway"), ok]
    sleeps: list[float] = []
    dispatcher = Dispatcher(
        store,
        AlertsConfig(retries=3, backoff="1s"),
        [_senders(url)[index]],
        sleep=sleeps.append,
    )
    (result,) = dispatcher.dispatch([notification])
    assert result.delivered and result.attempts == 3
    assert sleeps == [1.0, 2.0]
    assert not dispatcher.dead_letter_path.exists()


@pytest.mark.parametrize("index", [0, 1, 2], ids=["splunk_hec", "elastic", "otlp"])
def test_dead_letter_without_secrets(service, store, notification, monkeypatch, index):
    """The service echoes the credentials back in its error body (a verbose proxy): they must
    not reach the dead-letter file, the ledger or the log."""
    handler, url = service
    monkeypatch.setenv("BLINK_HEC", TOKEN)
    monkeypatch.setenv("BLINK_ES_KEY", ES_KEY)
    monkeypatch.setenv("BLINK_OTEL", OTEL_TOKEN)
    handler.replies += [(500, ECHO_AUTH)] * 3
    logged: list[dict[str, Any]] = []
    dispatcher = Dispatcher(
        store,
        AlertsConfig(retries=2, backoff="1s"),
        [_senders(url)[index]],
        sleep=lambda _: None,
        log=lambda event, **kw: logged.append({"event": event, **kw}),
    )
    (result,) = dispatcher.dispatch([notification])
    assert not result.delivered and result.attempts == 3
    assert "HTTP 500" in (result.error or "")
    sent = handler.requests[0]["headers"]["Authorization"]
    assert sent in (f"Splunk {TOKEN}", f"ApiKey {ES_KEY}", OTEL_TOKEN)  # the echo is real
    assert "rejected credentials: [redacted]" in (result.error or "")
    text = dispatcher.dead_letter_path.read_text("utf-8")
    record = json.loads(text)
    assert record["notification"]["alert_id"] == notification.alert.id
    (ledgered,) = store.ledger.records({"alert.dead_letter"})
    assert ledgered.payload["sink"] == ["splunk", "es", "otel"][index]
    everything = text + json.dumps(ledgered.payload) + json.dumps(logged) + (result.error or "")
    for secret in (TOKEN, ES_KEY, "fake-key", "fake-otel-token-0000"):
        assert secret not in everything, secret


def test_service_error_text_is_bounded_and_scrubbed():
    long = "x" * 1000 + "\n\r\x1b[31m"
    assert len(scrub(long, [])) <= 203
    assert "\x1b" not in scrub(long, [])
    assert scrub("bad Splunk abcd-1234 here", ["abcd-1234"]) == "bad Splunk [redacted] here"


def test_unreachable_service_is_a_delivery_error(notification, monkeypatch):
    monkeypatch.setenv("BLINK_HEC", TOKEN)
    with pytest.raises(DeliveryError, match="connection failed"):
        _splunk("http://127.0.0.1:9", timeout_s=2).send(notification)
    with pytest.raises(ConfigError, match="http"):
        post("ftp://x/", b"", {}, timeout=1)


def test_sinks_parse_from_blink_yaml():
    config = AlertsConfig.model_validate(
        yaml.safe_load(
            """
            sinks:
              - {name: splunk, type: splunk_hec, token_env: HEC,
                 url: "https://splunk.example:8088/"}
              - {name: es, type: elastic, url: "https://es.example:9200", api_key_env: ES_KEY}
              - {name: otel, type: otlp, url: "http://127.0.0.1:4318", min_severity: critical}
            """
        )
    )
    assert [type(s).__name__ for s in config.sinks] == ["SplunkHecSink", "ElasticSink", "OtlpSink"]
    assert config.sinks[0].url == "https://splunk.example:8088"


# -- Sigma rules ----------------------------------------------------------------------------


def test_sigma_rules_are_well_formed_and_use_real_fields(notification):
    rules = sorted(SIGMA.glob("*.yml"))
    assert len(rules) >= 3
    fields = set(notification.to_dict())
    ids = set()
    for path in rules:
        rule = yaml.safe_load(path.read_text("utf-8"))
        for key in ("title", "id", "status", "description", "logsource", "detection", "level"):
            assert key in rule, f"{path.name}: missing {key}"
        assert rule["logsource"] == {"product": "blink", "service": "alerts"}
        assert rule["level"] in {"informational", "low", "medium", "high", "critical"}
        assert rule["id"] not in ids
        ids.add(rule["id"])
        detection = rule["detection"]
        assert "condition" in detection
        for name, selection in detection.items():
            if name == "condition":
                continue
            for field in selection:
                assert field.split("|")[0] in fields, f"{path.name}: unknown field {field}"
