"""SIEM sinks: Splunk HEC, Elasticsearch (ECS documents, bulk API) and OpenTelemetry logs.

Like the other sinks they use only the standard library, take secrets from environment
variables and raise :class:`DeliveryError` so the dispatcher retries and dead-letters.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any

from ..config import ElasticSink, OtlpSink, SplunkHecSink
from ..errors import ConfigError
from . import Notification
from .sinks import DeliveryError

ECS_VERSION = "8.11.0"
ECS_SEVERITY = {"info": 1, "low": 21, "medium": 47, "high": 73, "critical": 99}
OTLP_SEVERITY = {"info": 9, "low": 9, "medium": 13, "high": 17, "critical": 21}
"""OpenTelemetry SeverityNumber: INFO, WARN, ERROR, FATAL."""
MAX_ERROR_BODY = 300


def _secret(name: str | None, what: str) -> str:
    value = os.environ.get(name or "")
    if not name or not value:
        raise ConfigError(f"environment variable {name} ({what}) is not set")
    return value


def _epoch(iso: str) -> float:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


def post(
    url: str,
    body: bytes,
    headers: dict[str, str],
    *,
    timeout: float,
    ca_file: str | None = None,
) -> tuple[int, bytes]:
    """POST and return ``(status, body)``; network problems and non-2xx raise DeliveryError."""
    if not url.startswith(("https://", "http://")):
        raise ConfigError(f"sink URL must be http(s): {url}")
    request = urllib.request.Request(url, data=body, method="POST", headers=headers)  # noqa: S310
    context = ssl.create_default_context(cafile=ca_file) if ca_file else None
    try:
        # The scheme is restricted to http(s) above.
        with urllib.request.urlopen(  # noqa: S310  # nosec B310
            request, timeout=timeout, context=context
        ) as response:
            return int(response.status), response.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        detail = exc.read(MAX_ERROR_BODY).decode("utf-8", "replace").strip()
        raise DeliveryError(f"HTTP {exc.code}" + (f": {detail}" if detail else "")) from None
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise DeliveryError(f"connection failed: {reason}") from None


def _json(body: bytes) -> Any:
    try:
        return json.loads(body or b"{}")
    except ValueError:
        return None


# -- Splunk HEC ---------------------------------------------------------------------------------


def splunk_event(n: Notification, config: SplunkHecSink, *, host: str) -> dict[str, Any]:
    event: dict[str, Any] = {
        "time": round(_epoch(n.alert.last_seen_at), 3),
        "host": host,
        "source": config.source,
        "sourcetype": config.sourcetype,
        "event": n.to_dict(),
    }
    if config.index:
        event["index"] = config.index
    return event


class SplunkHecSender:
    def __init__(self, config: SplunkHecSink) -> None:
        self.config = config
        self.name = config.name
        self.host = socket.gethostname()

    def send(self, notification: Notification) -> None:
        token = _secret(self.config.token_env, f"Splunk HEC token for sink {self.name}")
        body = json.dumps(splunk_event(notification, self.config, host=self.host)).encode()
        _status, raw = post(
            f"{self.config.url}/services/collector/event",
            body,
            {
                "Authorization": f"Splunk {token}",
                "Content-Type": "application/json",
                "User-Agent": "blink-alerts/2",
            },
            timeout=self.config.timeout_s,
            ca_file=self.config.ca_file,
        )
        reply = _json(raw)
        if isinstance(reply, dict) and reply.get("code", 0) != 0:
            raise DeliveryError(f"Splunk HEC code {reply.get('code')}: {reply.get('text', '')}")


# -- Elasticsearch (ECS) ------------------------------------------------------------------------


def ecs_document(n: Notification, *, version: str, host: str) -> dict[str, Any]:
    """The notification as an Elastic Common Schema document."""
    a = n.alert
    label = a.severity.label
    return {
        "@timestamp": a.last_seen_at,
        "ecs": {"version": ECS_VERSION},
        "message": a.title,
        "log": {"level": label},
        "event": {
            "kind": "alert",
            "category": ["web", "intrusion_detection"],
            "type": ["indicator"],
            "action": n.event,
            "id": a.id,
            "severity": ECS_SEVERITY.get(label, 1),
            "dataset": "blink.alerts",
            "module": "blink",
            "provider": "blink",
            "start": a.first_seen_at,
            "end": a.last_seen_at,
            "reason": a.why,
        },
        "rule": {
            "id": f"{a.detector}.{a.change_type}",
            "name": f"{a.detector}.{a.change_type}",
            "category": a.detector,
            "description": a.why,
            "ruleset": "blink",
        },
        "observer": {
            "vendor": "Blink",
            "product": "Blink",
            "type": "scanner",
            "version": version,
            "hostname": host,
        },
        "labels": {"target": a.target, "profile": a.profile},
        "blink": {
            "schema": "blink.alert.v1",
            "run_id": n.run_id,
            "alert_id": a.id,
            "fingerprint": a.fingerprint,
            "state": a.state,
            "severity": label,
            "target": a.target,
            "profile": a.profile,
            "detector": a.detector,
            "change_type": a.change_type,
            "subject": a.subject,
            "occurrences": a.occurrences,
        },
    }


class ElasticSender:
    def __init__(self, config: ElasticSink, *, version: str) -> None:
        self.config = config
        self.name = config.name
        self.version = version
        self.host = socket.gethostname()

    def _auth(self) -> dict[str, str]:
        if self.config.api_key_env:
            key = _secret(self.config.api_key_env, f"Elastic API key for sink {self.name}")
            return {"Authorization": f"ApiKey {key}"}
        if self.config.username_env:
            user = _secret(self.config.username_env, f"Elastic user for sink {self.name}")
            password = _secret(self.config.password_env, f"Elastic password for sink {self.name}")
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            return {"Authorization": f"Basic {token}"}
        return {}

    def send(self, notification: Notification) -> None:
        action = {"create": {"_index": self.config.index}}
        doc = ecs_document(notification, version=self.version, host=self.host)
        body = (json.dumps(action) + "\n" + json.dumps(doc) + "\n").encode("utf-8")
        status, raw = post(
            f"{self.config.url}/_bulk",
            body,
            {
                "Content-Type": "application/x-ndjson",
                "User-Agent": "blink-alerts/2",
                **self._auth(),
            },
            timeout=self.config.timeout_s,
            ca_file=self.config.ca_file,
        )
        reply = _json(raw)
        if not isinstance(reply, dict):
            raise DeliveryError("Elasticsearch returned a non-JSON bulk response")
        if reply.get("errors"):
            reason = "unknown error"
            for item in reply.get("items", []):
                result: Any = next(iter(item.values()), {}) if isinstance(item, dict) else {}
                error = result.get("error") if isinstance(result, dict) else None
                if error:
                    reason = error.get("reason", str(error)) if isinstance(error, dict) else error
                    status = result.get("status", status)
                    break
            raise DeliveryError(f"Elasticsearch bulk error ({status}): {reason}"[:400])


# -- OpenTelemetry logs (OTLP/HTTP JSON) --------------------------------------------------------


def _attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    return {"key": key, "value": {"stringValue": str(value)}}


def otlp_logs(n: Notification, *, service: str, version: str, host: str) -> dict[str, Any]:
    a = n.alert
    label = a.severity.label
    record = {
        "timeUnixNano": str(int(_epoch(a.last_seen_at) * 1_000_000_000)),
        "observedTimeUnixNano": str(time.time_ns()),
        "severityNumber": OTLP_SEVERITY.get(label, 9),
        "severityText": label.upper(),
        "eventName": "blink.alert",
        "body": {"stringValue": a.title},
        "attributes": [
            _attr(f"blink.{key}", value)
            for key, value in n.to_dict().items()
            if key not in ("title", "schema")
        ],
    }
    return {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        _attr("service.name", service),
                        _attr("service.version", version),
                        _attr("host.name", host),
                    ]
                },
                "scopeLogs": [
                    {"scope": {"name": "blink.alerts", "version": version}, "logRecords": [record]}
                ],
            }
        ]
    }


class OtlpSender:
    def __init__(self, config: OtlpSink, *, version: str) -> None:
        self.config = config
        self.name = config.name
        self.version = version
        self.host = socket.gethostname()

    def send(self, notification: Notification) -> None:
        headers = {"Content-Type": "application/json", "User-Agent": "blink-alerts/2"}
        for header, env in self.config.headers_env.items():
            headers[header] = _secret(env, f"header {header} for sink {self.name}")
        payload = otlp_logs(
            notification, service=self.config.service_name, version=self.version, host=self.host
        )
        _status, raw = post(
            f"{self.config.url}/v1/logs",
            json.dumps(payload).encode("utf-8"),
            headers,
            timeout=self.config.timeout_s,
            ca_file=self.config.ca_file,
        )
        reply = _json(raw)
        partial = reply.get("partialSuccess") if isinstance(reply, dict) else None
        if isinstance(partial, dict) and int(partial.get("rejectedLogRecords") or 0) > 0:
            raise DeliveryError(
                f"OTLP collector rejected the log record: {partial.get('errorMessage', '')}"
            )
