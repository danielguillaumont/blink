"""Value objects that make up a snapshot bundle.

A snapshot never contains cookie values, ``Authorization`` headers or form field values.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from urllib.parse import urlsplit

SNAPSHOT_SCHEMA_VERSION = 1


def origin_of(url: str | None) -> str | None:
    """``scheme://host[:port]`` for http(s)/ws(s) URLs, else ``None``.

    A ``blob:`` URL has the origin of the document that created it (``blob:https://a/UUID``
    belongs to ``https://a``), as in the URL standard.
    """
    if not url:
        return None
    if url[:5].lower() == "blob:":
        return origin_of(url[5:])
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https", "ws", "wss"} or not parts.hostname:
        return None
    default = {"http": 80, "https": 443, "ws": 80, "wss": 443}[parts.scheme]
    port = parts.port
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    suffix = f":{port}" if port is not None and port != default else ""
    return f"{parts.scheme}://{host}{suffix}"


def stable_script_url(url: str, body: bytes | None) -> str:
    """A capture-independent identity for a script URL.

    ``blob:`` URLs carry a random UUID that changes on every page load (WordPress's emoji
    loader creates one for a Worker on every page), so the same code would be a new script in
    every capture. They are identified by their creator's origin and their content instead:
    ``blob:https://shop.example/sha256-<16 hex>``. Different code still gets a different key.
    """
    if url[:5].lower() != "blob:":
        return url
    origin = origin_of(url) or "null"
    tag = f"sha256-{hashlib.sha256(body).hexdigest()[:16]}" if body is not None else "unloaded"
    return f"blob:{origin}/{tag}"


@dataclass(frozen=True)
class Box:
    x: float
    y: float
    width: float
    height: float

    def intersects(self, other: Box) -> bool:
        return not (
            self.x + self.width <= other.x
            or other.x + other.width <= self.x
            or self.y + self.height <= other.y
            or other.y + other.height <= self.y
        )


@dataclass(frozen=True)
class Initiator:
    type: str
    url: str | None = None
    stack: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScriptRecord:
    """One script seen on the page: external (by URL) or inline (by content hash)."""

    url: str | None
    inline: bool
    frame_url: str
    sha384: str | None = None
    """SRI-formatted digest of the content (``sha384-<base64>``); ``None`` if never loaded."""
    sha256: str | None = None
    """Hex digest of the content; also the content-addressed blob key."""
    size: int | None = None
    integrity: str | None = None
    crossorigin: str | None = None
    type: str | None = None
    in_dom: bool = True
    loaded: bool = True
    status: int | None = None
    initiator: Initiator | None = None

    @property
    def key(self) -> str:
        """Stable identity: the URL for external scripts, the content digest for inline ones."""
        if self.inline or self.url is None:
            return f"inline:{self.sha384}"
        return self.url

    @property
    def origin(self) -> str | None:
        return origin_of(self.url)

    @property
    def is_javascript(self) -> bool:
        kind = (self.type or "").strip().lower()
        return kind in {"", "text/javascript", "application/javascript", "module"}


@dataclass(frozen=True)
class FormInput:
    name: str | None
    type: str
    autocomplete: str | None = None
    id: str | None = None

    @property
    def key(self) -> str:
        return f"{self.name or self.id or '?'}:{self.type}"


@dataclass(frozen=True)
class FormRecord:
    action: str | None
    method: str
    frame_url: str
    id: str | None = None
    name: str | None = None
    inputs: tuple[FormInput, ...] = ()
    orphan: bool = False
    """True for the pseudo-form that collects inputs outside any ``<form>``."""
    box: Box | None = None

    @property
    def key(self) -> str:
        if self.orphan:
            return f"{self.frame_url}#orphan-inputs"
        return f"{self.frame_url}#{self.id or self.name or 'form'}"


@dataclass(frozen=True)
class IframeRecord:
    src: str | None
    frame_url: str
    name: str | None = None
    id: str | None = None
    box: Box | None = None
    visible: bool = True
    offscreen: bool = False
    sandbox: str | None = None

    @property
    def key(self) -> str:
        return self.src or f"{self.frame_url}#iframe:{self.id or self.name or '?'}"


@dataclass(frozen=True)
class CookieRecord:
    """Cookie metadata only. Values are never captured."""

    name: str
    domain: str
    path: str
    secure: bool
    http_only: bool
    same_site: str | None = None
    session: bool = False


@dataclass(frozen=True)
class RequestRecord:
    url: str
    method: str
    resource_type: str
    frame_url: str | None = None
    failed: bool = False

    @property
    def origin(self) -> str | None:
        return origin_of(self.url)


@dataclass(frozen=True)
class TlsInfo:
    host: str
    port: int
    subject: str | None = None
    issuer: str | None = None
    serial: str | None = None
    fingerprint_sha256: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    san: tuple[str, ...] = ()
    trusted: bool = False
    error: str | None = None


@dataclass(frozen=True)
class RegionCapture:
    selector: str
    found: bool
    box: Box | None = None


@dataclass(frozen=True)
class JourneyStepRecord:
    """One executed journey step. ``description`` holds templates, never resolved values."""

    index: int
    action: str
    description: str
    status: str
    """``ok``, ``failed`` or ``skipped``."""
    duration_ms: int = 0
    url: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class JourneyState:
    """A page state marked with a ``capture`` step."""

    name: str
    url: str
    screenshot: str | None = None
    dom_hash: str | None = None
    scripts: int = 0
    primary: bool = False
    """The state whose DOM, forms and screenshot are the snapshot's own."""


@dataclass(frozen=True)
class JourneyRecord:
    steps: tuple[JourneyStepRecord, ...] = ()
    states: tuple[JourneyState, ...] = ()
    test_mode: bool = False
    blocked_submissions: int = 0
    """Payment form submissions Blink blocked because the target is not in test_mode."""


@dataclass(frozen=True)
class FieldRead:
    """A script read a watched form field (Phase 16 instrumentation). Never the value."""

    field: str
    """A description of the field, e.g. ``input[autocomplete=cc-number]``."""
    kind: str
    """``pan``, ``cvc``, ``expiry``, ``cardholder``, ``email``, ``name``, ``postcode``..."""
    scripts: tuple[str, ...]
    """Distinct script URLs on the call stack, innermost first (inline code: the page URL)."""
    via: str = "value"
    frame_url: str = ""
    evaluated: bool = False
    """The stack went through ``eval``/``Function``: attribution is less certain."""
    count: int = 1
    at_ms: int = 0

    @property
    def payment(self) -> bool:
        return self.kind in {"pan", "cvc", "expiry", "cardholder"}


@dataclass(frozen=True)
class DataSend:
    """A script called an API that sends data (``fetch``, ``sendBeacon``, ``img.src``...)."""

    api: str
    destination: str
    """The destination URL without its query string or fragment."""
    scripts: tuple[str, ...]
    frame_url: str = ""
    evaluated: bool = False
    count: int = 1
    at_ms: int = 0

    @property
    def origin(self) -> str | None:
        return origin_of(self.destination)


@dataclass(frozen=True)
class CanaryMatch:
    """A canary value found in outgoing traffic (network layer, so it can't be hidden)."""

    field: str
    """The canary field (``pan``, ``email``...). The value itself is never stored."""
    destination: str
    """Destination URL without query string or fragment."""
    location: str
    """``url``, ``header:<name>``, ``body`` or ``websocket``."""
    chain: tuple[str, ...]
    """Decoding transforms from the outermost layer inwards (``()`` for the raw value)."""
    method: str = "GET"
    resource_type: str = "other"
    scripts: tuple[str, ...] = ()
    """Scripts that called the sending API for this destination, if the hooks saw it."""

    @property
    def origin(self) -> str | None:
        return origin_of(self.destination)


@dataclass(frozen=True)
class DataflowRecord:
    """What the canary run saw: fields filled, field reads, sends and canary matches."""

    instrumented: bool = True
    filled: tuple[str, ...] = ()
    """Kinds of the fields Blink filled with canary values."""
    reads: tuple[FieldRead, ...] = ()
    sends: tuple[DataSend, ...] = ()
    matches: tuple[CanaryMatch, ...] = ()
    inspected: int = 0
    """Outgoing requests and WebSocket frames searched for the canary."""
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Snapshot:
    """Manifest of one capture. Large artifacts are referenced by blob digest."""

    id: str
    target: str
    profile: str
    url: str
    final_url: str
    captured_at: str
    duration_ms: int
    status: int | None
    user_agent: str
    viewport: tuple[int, int]
    dom_hash: str
    headers: dict[str, str]
    scripts: tuple[ScriptRecord, ...]
    requests: tuple[RequestRecord, ...]
    forms: tuple[FormRecord, ...]
    iframes: tuple[IframeRecord, ...]
    cookies: tuple[CookieRecord, ...]
    blobs: dict[str, str]
    """Role â†’ sha256 blob digest: ``dom``, ``screenshot``, ``region_screenshot``, ``har``."""
    tls: TlsInfo | None = None
    payment_region: RegionCapture | None = None
    masks: tuple[Box, ...] = ()
    warnings: tuple[str, ...] = ()
    schema_version: int = SNAPSHOT_SCHEMA_VERSION
    meta: dict[str, str] = field(default_factory=dict)
    journey: JourneyRecord | None = None
    dataflow: DataflowRecord | None = None
