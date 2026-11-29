"""Real-user telemetry: CSP reports from customers' browsers (``blink collect``).

Browsers can't authenticate their reports, so everything here treats the payload as hostile:
bounded size, strict shapes, short strings, URLs reduced to scheme, host, port and path (query
strings and fragments can carry personal data), and roll-ups instead of raw reports.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MAX_BODY_BYTES = 64 * 1024
MAX_REPORTS_PER_POST = 100
MAX_FIELD = 512
REPORTS_JSON = "application/reports+json"
CSP_REPORT = "application/csp-report"
ACCEPTED_TYPES = (REPORTS_JSON, CSP_REPORT, "application/json")
KINDS = ("csp-violation", "csp-hash")
KEYWORD_BLOCKED = frozenset({"inline", "eval", "wasm-eval", "trusted-types-policy", "data", "blob"})
HASH = re.compile(r"^(sha256|sha384|sha512)-[A-Za-z0-9+/]{43,88}={0,2}$")
DIRECTIVES = frozenset(
    {
        # CSP Level 3 fetch, document, navigation and reporting directives, plus legacy ones
        # that browsers still report. Anything else isn't a directive and the entry is ignored.
        "base-uri",
        "block-all-mixed-content",
        "child-src",
        "connect-src",
        "default-src",
        "fenced-frame-src",
        "font-src",
        "form-action",
        "frame-ancestors",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "navigate-to",
        "object-src",
        "plugin-types",
        "prefetch-src",
        "report-to",
        "report-uri",
        "require-trusted-types-for",
        "sandbox",
        "script-src",
        "script-src-attr",
        "script-src-elem",
        "style-src",
        "style-src-attr",
        "style-src-elem",
        "trusted-types",
        "upgrade-insecure-requests",
        "webrtc",
        "worker-src",
    }
)
DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
ID_PLACEHOLDER = "{id}"
MAX_PATH_SEGMENTS = 8
# Path segments (or parts of them) that identify one order, session or object rather than a
# page. They're replaced in the page URL so that per-order pages roll up into one tuple.
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX_ID = re.compile(r"(?<![0-9a-zA-Z])[0-9a-fA-F]{16,}(?![0-9a-zA-Z])")
_DIGITS = re.compile(r"\d{3,}")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{24,}$")


class ReportRejected(ValueError):
    """The request is not a well-formed CSP report (HTTP 400/415)."""

    def __init__(self, reason: str, status: int = 400) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class RumReport:
    """One normalized report. Every field is short, and no URL keeps its query string."""

    kind: str
    """``csp-violation`` or ``csp-hash``."""
    document: str
    """The page, with order, session and object ids in its path replaced by ``{id}``."""
    directive: str = ""
    blocked: str = ""
    """A URL without query, or a keyword such as ``inline`` or ``eval``."""
    source: str = ""
    """For violations: the script that caused it. For csp-hash: the script URL."""
    hash: str = ""
    disposition: str = "report"

    @property
    def key(self) -> tuple[str, ...]:
        return (
            self.kind,
            self.directive,
            self.document,
            self.blocked,
            self.source,
            self.hash,
            self.disposition,
        )


def clean_url(value: Any) -> str:
    """``scheme://host[:port]/path`` for http(s)/ws(s) URLs; a keyword for keywords; else ''."""
    if not isinstance(value, str):
        return ""
    text = value.strip()[:2048]
    if text.lower() in KEYWORD_BLOCKED:
        return text.lower()
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme not in {"http", "https", "ws", "wss"} or not parts.hostname:
        return ""
    host = parts.hostname
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", "", ""))[:MAX_FIELD]


def _id_free(segment: str) -> str:
    if _TOKEN.match(segment) and any(c.isdigit() for c in segment):
        return ID_PLACEHOLDER
    segment = _UUID.sub(ID_PLACEHOLDER, segment)
    segment = _HEX_ID.sub(ID_PLACEHOLDER, segment)
    return _DIGITS.sub(ID_PLACEHOLDER, segment)


def clean_document(value: Any) -> str:
    """:func:`clean_url` for the page URL, with ids in the path replaced by ``{id}``.

    ``/checkout/order-received/1234/`` and ``/checkout/order-received/1235/`` are the same page.
    Paths deeper than :data:`MAX_PATH_SEGMENTS` are cut there.
    """
    url = clean_url(value)
    if not url or url in KEYWORD_BLOCKED:
        return url
    parts = urlsplit(url)
    segments = parts.path.split("/")
    cleaned = [_id_free(s) for s in segments[: MAX_PATH_SEGMENTS + 1]]
    path = "/".join(cleaned)
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))[:MAX_FIELD]


def _text(value: Any, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()[:MAX_FIELD]
    if pattern is not None and not pattern.match(text):
        return ""
    return text


def _directive(body: Mapping[str, Any], *names: str) -> str:
    for name in names:
        value = _text(body.get(name))
        if value:
            # "script-src-elem 'self'" (legacy violated-directive) -> "script-src-elem"
            first = value.split()[0].lower()
            if first in DIRECTIVES:
                return first
    return ""


def _disposition(value: Any) -> str:
    return "enforce" if value == "enforce" else "report"


def _violation(body: Mapping[str, Any], *, legacy: bool) -> RumReport | None:
    if legacy:
        document = clean_document(body.get("document-uri"))
        directive = _directive(body, "effective-directive", "violated-directive")
        blocked = clean_url(body.get("blocked-uri"))
        source = clean_url(body.get("source-file"))
    else:
        document = clean_document(body.get("documentURL"))
        directive = _directive(body, "effectiveDirective")
        blocked = clean_url(body.get("blockedURL"))
        source = clean_url(body.get("sourceFile"))
    if not document or document in KEYWORD_BLOCKED or not directive:
        return None
    return RumReport(
        kind="csp-violation",
        document=document,
        directive=directive,
        blocked=blocked,
        source="" if source in KEYWORD_BLOCKED else source,
        disposition=_disposition(body.get("disposition")),
    )


def _hash_report(body: Mapping[str, Any]) -> RumReport | None:
    document = clean_document(body.get("documentURL"))
    script = clean_url(body.get("subresourceURL"))
    digest = _text(body.get("hash"), HASH)
    if body.get("destination", "script") != "script":
        return None
    if not document or not script or script in KEYWORD_BLOCKED or not digest:
        return None
    return RumReport(kind="csp-hash", document=document, source=script, hash=digest)


def parse_reports(content_type: str, body: bytes) -> tuple[list[RumReport], int]:
    """Normalized reports and the number of entries ignored (unknown types or bad shapes).

    Raises :class:`ReportRejected` when the request as a whole is unusable.
    """
    media = content_type.split(";", 1)[0].strip().lower()
    if media not in ACCEPTED_TYPES:
        raise ReportRejected("unsupported content type", status=415)
    if len(body) > MAX_BODY_BYTES:
        raise ReportRejected("body too large", status=413)
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ReportRejected("body is not JSON") from None
    if isinstance(data, dict) and isinstance(data.get("csp-report"), dict):
        report = _violation(data["csp-report"], legacy=True)
        return ([report], 0) if report else ([], 1)
    if not isinstance(data, list):
        raise ReportRejected("expected a JSON array of reports or a {'csp-report': ...} object")
    if len(data) > MAX_REPORTS_PER_POST:
        raise ReportRejected("too many reports in one request", status=413)
    reports: list[RumReport] = []
    ignored = 0
    for entry in data:
        parsed = _entry(entry)
        if parsed is None:
            ignored += 1
        else:
            reports.append(parsed)
    return reports, ignored


def _entry(entry: Any) -> RumReport | None:
    if not isinstance(entry, dict) or not isinstance(entry.get("body"), dict):
        return None
    kind = entry.get("type")
    if kind == "csp-violation":
        return _violation(entry["body"], legacy=False)
    if kind == "csp-hash":
        return _hash_report(entry["body"])
    return None


def origin(url: str) -> str:
    """``scheme://host[:port]``, lowercased and without a default port; '' if not http(s)/ws(s).

    The same normalization is applied to target URLs, ``collect.allowed_origins`` and reported
    page URLs, so ``https://Shop.Example:443/`` and ``https://shop.example/x`` match.
    """
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except (ValueError, AttributeError):
        return ""
    scheme = parts.scheme.lower()
    host = parts.hostname
    if scheme not in DEFAULT_PORTS or not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    suffix = f":{port}" if port is not None and port != DEFAULT_PORTS[scheme] else ""
    return f"{scheme}://{host}{suffix}"


def summarize(rows: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for row in rows:
        out[str(row["kind"])] = out.get(str(row["kind"]), 0) + int(row["count"])
    return out
