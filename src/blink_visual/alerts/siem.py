"""SIEM sinks: Splunk HEC, Elasticsearch (ECS documents, bulk API) and OpenTelemetry logs.

Like the other sinks they use only the standard library, take secrets from environment
variables and raise :class:`DeliveryError` so the dispatcher retries and dead-letters.

Credentials travel only over HTTPS (plain HTTP is accepted for loopback collectors only),
redirects are never followed (urllib would forward the ``Authorization`` header to wherever
it points), and error text from the service is bounded and scrubbed of every credential the
request carried before it reaches a log, the dead-letter file or the ledger.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from ..config import ElasticSink, OtlpSink, SplunkHecSink
from ..errors import ConfigError
from . import Notification
from .sinks import DeliveryError

ECS_VERSION = "8.11.0"
ECS_SEVERITY = {"info": 1, "low": 21, "medium": 47, "high": 73, "critical": 99}
OTLP_SEVERITY = {"info": 9, "low": 9, "medium": 13, "high": 17, "critical": 21}
"""OpenTelemetry SeverityNumber: INFO, WARN, ERROR, FATAL."""
MAX_ERROR_BODY = 300
MAX_ERROR_TEXT = 200
_PLAIN_HEADERS = frozenset({"content-type", "user-agent", "accept"})
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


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


def check_url(url: str) -> str:
    """``url`` if credentials may be sent to it: HTTPS, or plain HTTP to a loopback host."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        raise ConfigError(f"sink URL is not a valid URL: {url}") from None
    if parts.scheme == "https" and host:
        return url
    if parts.scheme == "http" and host:
        try:
            if host == "localhost" or ipaddress.ip_address(host).is_loopback:
                return url
        except ValueError:
            pass
        raise ConfigError(
            f"sink URL {url} uses plain HTTP; SIEM credentials are sent only over https:// "
            "(plain http:// is accepted for a loopback collector only)"
        )
    raise ConfigError(f"sink URL must be https:// (or http:// to loopback): {url}")


def scrub(text: str, secrets: list[str]) -> str:
    """Service-supplied text made safe to log: credentials removed, control characters
    flattened, length bounded."""
    for secret in sorted({s for s in secrets if len(s) >= 4}, key=len, reverse=True):
        text = text.replace(secret, "[redacted]")
    text = _CONTROL.sub(" ", text).strip()
    return text if len(text) <= MAX_ERROR_TEXT else text[:MAX_ERROR_TEXT] + "..."


def _secrets_of(headers: dict[str, str]) -> list[str]:
    """Every credential a request carries: each non-trivial header value, and its parts (the
    token after ``Splunk``/``Bearer``, the user and password inside ``Basic``)."""
    out: list[str] = []
    for name, value in headers.items():
        if name.lower() in _PLAIN_HEADERS:
            continue
        out.append(value)
        for part in value.split():
            out.append(part)
            try:
                decoded = base64.b64decode(part, validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            out += [decoded, *decoded.split(":", 1)]
    return out


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: following one would forward the credentials and drop the body
    (a POST becomes a GET), so a 3xx is a delivery error instead."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> urllib.request.Request | None:
        return None


def _opener(ca_file: str | None) -> urllib.request.OpenerDirector:
    context = ssl.create_default_context(cafile=ca_file)
    return urllib.request.build_opener(_NoRedirects, urllib.request.HTTPSHandler(context=context))


def post(
    url: str,
    body: bytes,
    headers: dict[str, str],
    *,
    timeout: float,
    ca_file: str | None = None,
) -> tuple[int, bytes]:
    """POST and return ``(status, body)``; network problems, redirects and non-2xx raise
    DeliveryError, whose text never contains the request's credentials."""
    check_url(url)
    secrets = _secrets_of(headers)
    request = urllib.request.Request(url, data=body, method="POST", headers=headers)  # noqa: S310
    try:
        # check_url() allowed only https, or http to loopback.
        with _opener(ca_file).open(request, timeout=timeout) as response:  # nosec B310
            return int(response.status), response.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise DeliveryError(
                f"HTTP {exc.code}: the service redirected; redirects are not followed "
                "(set the sink URL to the final address)"
            ) from None
        detail = scrub(exc.read(MAX_ERROR_BODY).decode("utf-8", "replace"), secrets)
        raise DeliveryError(f"HTTP {exc.code}" + (f": {detail}" if detail else "")) from None
    except (urllib.error.URLError, OSError) as exc:
        reason = scrub(str(getattr(exc, "reason", exc)), secrets)
        raise DeliveryError(f"connection failed: {reason}") from None


def _json(body: bytes) -> Any:
    try:
        return json.loads(body or b"{}")
    except ValueError:
        return None


def _reply(raw: bytes, service: str, *, empty_ok: bool = False) -> dict[str, Any]:
    """The service's JSON object reply; anything else (an HTML proxy or login page, a
    captive portal) is a delivery error, not a success."""
    if not raw.strip():
        if empty_ok:
            return {}
        raise DeliveryError(f"{service} returned an empty response")
    reply = _json(raw)
    if not isinstance(reply, dict):
        raise DeliveryError(f"{service} returned a non-JSON response")
    return reply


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
        check_url(config.url)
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
        reply = _reply(raw, "Splunk HEC")
        if reply.get("code", 0) != 0:
            text = scrub(str(reply.get("text", "")), [token])
            raise DeliveryError(f"Splunk HEC code {reply.get('code')}: {text}")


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
        check_url(config.url)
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
        auth = self._auth()
        status, raw = post(
            f"{self.config.url}/_bulk",
            body,
            {"Content-Type": "application/x-ndjson", "User-Agent": "blink-alerts/2", **auth},
            timeout=self.config.timeout_s,
            ca_file=self.config.ca_file,
        )
        reply = _reply(raw, "Elasticsearch bulk API")
        if reply.get("errors"):
            reason = "unknown error"
            for item in reply.get("items", []):
                result: Any = next(iter(item.values()), {}) if isinstance(item, dict) else {}
                error = result.get("error") if isinstance(result, dict) else None
                if error:
                    reason = error.get("reason", str(error)) if isinstance(error, dict) else error
                    status = result.get("status", status)
                    break
            reason = scrub(str(reason), _secrets_of(auth))
            raise DeliveryError(f"Elasticsearch bulk error ({status}): {reason}")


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
        check_url(config.url)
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
        # OTLP/HTTP answers with an ExportLogsServiceResponse; some collectors send no body.
        reply = _reply(raw, "OTLP collector", empty_ok=True)
        partial = reply.get("partialSuccess")
        if isinstance(partial, dict) and int(partial.get("rejectedLogRecords") or 0) > 0:
            message = scrub(str(partial.get("errorMessage", "")), _secrets_of(headers))
            raise DeliveryError(f"OTLP collector rejected the log record: {message}")
