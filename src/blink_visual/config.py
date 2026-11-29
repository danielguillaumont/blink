"""Typed configuration for ``blink.yaml`` (pydantic v2).

The file is user-authored, so validation errors are turned into short, actionable
messages that name the offending field.
"""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .errors import ConfigError
from .journey.model import JourneyStep, validate_journey

CONFIG_FILENAME = "blink.yaml"
NAME_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,62}$"

Name = Annotated[str, Field(pattern=NAME_PATTERN)]
Selector = Annotated[str, Field(min_length=1, max_length=500)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Viewport(_Model):
    width: int = Field(ge=200, le=4000)
    height: int = Field(ge=200, le=4000)


EnvName = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")]
HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")


class ProxyConfig(_Model):
    """A per-target (or per-profile) browser proxy. Credentials come from environment variables."""

    server: str = Field(min_length=1, max_length=500)
    bypass: str | None = Field(default=None, max_length=2000)
    username_env: EnvName | None = None
    password_env: EnvName | None = None

    @field_validator("server")
    @classmethod
    def _proxy_url(cls, value: str) -> str:
        parts = urlsplit(value if "://" in value else f"http://{value}")
        if parts.scheme not in {"http", "https", "socks5"} or not parts.hostname:
            raise ValueError("proxy server must look like http://host:port")
        if parts.username or parts.password:
            raise ValueError("put proxy credentials in username_env / password_env, not the URL")
        return f"{parts.scheme}://{parts.netloc}"

    @model_validator(mode="after")
    def _pair(self) -> ProxyConfig:
        if (self.username_env is None) != (self.password_env is None):
            raise ValueError("set both username_env and password_env, or neither")
        return self


class BasicAuth(_Model):
    """HTTP basic auth, sent only to the target's own origin."""

    type: Literal["basic"]
    username_env: EnvName
    password_env: EnvName


class HeaderAuth(_Model):
    """A header token (e.g. a staging bypass token), sent only to the target's own origin."""

    type: Literal["header"]
    header: str = "Authorization"
    value_env: EnvName
    prefix: str = Field(default="", max_length=50)
    """Prepended to the value, e.g. ``"Bearer "``."""

    @field_validator("header")
    @classmethod
    def _header_name(cls, value: str) -> str:
        if not HEADER_NAME.match(value):
            raise ValueError(f"not a valid HTTP header name: {value!r}")
        if value.lower() in {"cookie", "host", "content-length"}:
            raise ValueError(f"{value} cannot be used for auth")
        return value


AuthConfig = Annotated[BasicAuth | HeaderAuth, Field(discriminator="type")]


class ProfileConfig(_Model):
    """A deterministic browser profile (viewport, UA, locale, timezone)."""

    viewport: Viewport
    user_agent: str = Field(min_length=1, max_length=500)
    is_mobile: bool = False
    has_touch: bool = False
    device_scale_factor: float = Field(default=1.0, ge=1.0, le=4.0)
    locale: str = "en-US"
    timezone: str = "UTC"
    proxy: ProxyConfig | None = None
    """Optional per-profile proxy (e.g. a regional egress); wins over the target's proxy."""
    returning_visitor: bool = False
    """Load the page once before capturing, so the capture carries a returning visitor's
    cookies and storage (skimmers sometimes activate only on a first or a later visit)."""


class VolatileAttribute(_Model):
    selector: Selector
    attributes: list[str] = Field(min_length=1)


class RegexRule(_Model):
    pattern: str = Field(min_length=1, max_length=500)
    replacement: str = ""

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regular expression: {exc}") from exc
        return value


class VolatileQuery(_Model):
    """Query parameters of a URL attribute whose values change (cache-busters, request ids)."""

    selector: Selector
    attribute: str = Field(min_length=1, max_length=50)
    params: list[str] = Field(min_length=1)


class NormalizeConfig(_Model):
    """How to make the captured DOM deterministic before hashing."""

    strip_attributes: list[str] = Field(default_factory=lambda: ["nonce"])
    volatile_attributes: list[VolatileAttribute] = Field(default_factory=list)
    volatile_text: list[Selector] = Field(default_factory=list)
    volatile_query: list[VolatileQuery] = Field(default_factory=list)
    """Only the named query values are masked; the URL's origin and path still count."""
    remove: list[Selector] = Field(default_factory=list)
    regexes: list[RegexRule] = Field(default_factory=list)

    def merged(self, other: NormalizeConfig) -> NormalizeConfig:
        """These rules plus ``other``'s (used to apply learned rules), without duplicates."""

        def union(a: list[Any], b: list[Any]) -> list[Any]:
            return a + [item for item in b if item not in a]

        return NormalizeConfig(
            strip_attributes=union(self.strip_attributes, other.strip_attributes),
            volatile_attributes=union(self.volatile_attributes, other.volatile_attributes),
            volatile_text=union(self.volatile_text, other.volatile_text),
            volatile_query=union(self.volatile_query, other.volatile_query),
            remove=union(self.remove, other.remove),
            regexes=union(self.regexes, other.regexes),
        )


class VisualConfig(_Model):
    """Blink 1.0 engine settings for the payment-region visual detector."""

    threshold: int = Field(default=15, ge=0, le=255)
    min_region_pixels: int = Field(default=25, ge=1)
    min_change_percent: float = Field(default=0.05, ge=0, le=100)


_DURATION = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(s|m|h|d|w)\s*$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
SEVERITY_NAMES = ("info", "low", "medium", "high", "critical")


def parse_duration(value: str | float | int) -> timedelta:
    """``90`` (seconds), ``"30s"``, ``"15m"``, ``"6h"``, ``"1d"`` or ``"1w"``."""
    if isinstance(value, int | float):
        seconds = float(value)
    else:
        match = _DURATION.match(value)
        if match is None:
            raise ValueError(f"invalid duration {value!r}; use e.g. 30s, 15m, 6h, 1d or 1w")
        seconds = float(match.group(1)) * _UNITS[match.group(2)]
    if seconds < 0:
        raise ValueError("durations must not be negative")
    return timedelta(seconds=seconds)


Duration = Annotated[str | int | float, Field(description="e.g. 30s, 15m, 6h, 1d, 1w")]


class ScheduleConfig(_Model):
    """When ``blink daemon`` scans. Default weekly (PCI DSS 11.6.1); daily is recommended."""

    interval: Duration | None = None
    cron: str | None = None
    """Five-field crontab in UTC, e.g. ``"0 3 * * *"``; mutually exclusive with ``interval``."""
    jitter: Duration = "5m"
    retries: int = Field(default=2, ge=0, le=10)
    retry_backoff: Duration = "1m"
    max_gap: Duration | None = None
    """Longest acceptable time without a successful evaluation; default from the schedule."""

    @field_validator("interval", "jitter", "retry_backoff", "max_gap")
    @classmethod
    def _duration(cls, value: Duration | None) -> Duration | None:
        if value is not None:
            parse_duration(value)
        return value

    @field_validator("cron")
    @classmethod
    def _cron(cls, value: str | None) -> str | None:
        if value is not None:
            if len(value.split()) != 5:
                raise ValueError("cron must have five fields (minute hour day month weekday)")
            from .schedule import crontab_weekdays

            crontab_weekdays(value.split()[4])
        return value

    @model_validator(mode="after")
    def _one_trigger(self) -> ScheduleConfig:
        if self.interval is not None and self.cron is not None:
            raise ValueError("set either interval or cron, not both")
        if self.interval is not None and parse_duration(self.interval) < timedelta(minutes=1):
            raise ValueError("interval must be at least 1m")
        return self

    def merged(self, override: ScheduleConfig | None) -> ScheduleConfig:
        if override is None:
            return self
        update = {k: getattr(override, k) for k in override.model_fields_set}
        if "cron" in update and "interval" not in update:
            update["interval"] = None
        if "interval" in update and "cron" not in update:
            update["cron"] = None
        return self.model_copy(update=update)


class _SinkBase(_Model):
    name: Name
    min_severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    """Only alerts at or above this severity; default: ``alerts.min_severity``."""


class WebhookSink(_SinkBase):
    type: Literal["webhook"]
    url: str | None = None
    url_env: str | None = None
    """Environment variable holding the URL; preferred, because webhook URLs are secrets."""
    format: Literal["generic", "slack", "teams"] = "generic"
    timeout_s: float = Field(default=10, gt=0, le=120)

    @model_validator(mode="after")
    def _url(self) -> WebhookSink:
        if (self.url is None) == (self.url_env is None):
            raise ValueError("set exactly one of url or url_env")
        if self.url is not None:
            validate_url(self.url)
        return self


class SmtpSink(_SinkBase):
    type: Literal["smtp"]
    host: str
    port: int = Field(default=587, ge=1, le=65535)
    starttls: bool = True
    ssl: bool = False
    username_env: str | None = None
    password_env: str | None = None
    from_addr: str = Field(alias="from")
    to: list[str] = Field(min_length=1)
    timeout_s: float = Field(default=10, gt=0, le=120)

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


class SyslogSink(_SinkBase):
    type: Literal["syslog"]
    host: str = "127.0.0.1"
    port: int = Field(default=514, ge=1, le=65535)
    protocol: Literal["udp", "tcp"] = "udp"
    facility: int = Field(default=13, ge=0, le=23)
    """Syslog facility number; 13 is "log audit"."""
    timeout_s: float = Field(default=5, gt=0, le=60)


class JsonlSink(_SinkBase):
    type: Literal["jsonl"]
    path: str
    """Relative paths resolve against the project directory."""


class _HttpSinkBase(_SinkBase):
    url: str
    """Base URL of the service, e.g. ``https://splunk.example:8088``."""
    ca_file: str | None = None
    """A CA bundle for a private PKI (TLS is always verified)."""
    timeout_s: float = Field(default=10, gt=0, le=120)

    @field_validator("url")
    @classmethod
    def _base_url(cls, value: str) -> str:
        return validate_url(value).rstrip("/")


class SplunkHecSink(_HttpSinkBase):
    """Splunk HTTP Event Collector (``/services/collector/event``)."""

    type: Literal["splunk_hec"]
    token_env: str
    """Environment variable holding the HEC token (sent as ``Authorization: Splunk <token>``)."""
    index: str | None = None
    source: str = "blink"
    sourcetype: str = "blink:alert"


class ElasticSink(_HttpSinkBase):
    """Elasticsearch bulk API with ECS-formatted documents."""

    type: Literal["elastic"]
    index: str = "logs-blink.alerts-default"
    """An index or data stream; documents are sent with the ``create`` op type."""
    api_key_env: str | None = None
    """Environment variable holding an API key (``Authorization: ApiKey <key>``)."""
    username_env: str | None = None
    password_env: str | None = None

    @model_validator(mode="after")
    def _auth(self) -> ElasticSink:
        if (self.username_env is None) != (self.password_env is None):
            raise ValueError("set both username_env and password_env, or neither")
        if self.api_key_env and self.username_env:
            raise ValueError("use api_key_env or username_env/password_env, not both")
        return self


class OtlpSink(_HttpSinkBase):
    """OpenTelemetry logs over OTLP/HTTP (JSON), e.g. ``http://127.0.0.1:4318``."""

    type: Literal["otlp"]
    headers_env: dict[str, str] = Field(default_factory=dict, max_length=20)
    """Header name -> environment variable holding its value (e.g. an auth token)."""
    service_name: str = "blink"


SinkConfig = Annotated[
    WebhookSink | SmtpSink | SyslogSink | JsonlSink | SplunkHecSink | ElasticSink | OtlpSink,
    Field(discriminator="type"),
]


class AlertsConfig(_Model):
    min_severity: Literal["info", "low", "medium", "high", "critical"] = "high"
    retries: int = Field(default=3, ge=0, le=10)
    backoff: Duration = "2s"
    dead_letter: str = "dead-letter.jsonl"
    """Undeliverable notifications, relative to the store directory."""
    sinks: list[SinkConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique(self) -> AlertsConfig:
        names = [s.name for s in self.sinks]
        duplicates = sorted({n for n in names if names.count(n) > 1})
        if duplicates:
            raise ValueError(f"duplicate sink names: {', '.join(duplicates)}")
        parse_duration(self.backoff)
        return self


FieldKind = Literal[
    "pan", "cvc", "expiry", "cardholder", "email", "name", "postcode", "phone", "address"
]


class DataflowField(_Model):
    """A field Blink should watch (and fill) that its heuristics don't recognise."""

    selector: Selector
    kind: FieldKind


def _origin_or_self(value: str, what: str) -> str:
    if value == "self":
        return value
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https", "ws", "wss"} or not parts.hostname:
        raise ValueError(f"{what} must be 'self' or an http(s)/ws(s) URL prefix, got {value!r}")
    return value


class CloakingConfig(_Model):
    """Cross-profile divergence: what some profiles get and others don't, in the same run."""

    enabled: bool = True
    ignore: list[str] = Field(default_factory=list, max_length=200)
    """Regexes (search) for divergent items that are expected per profile, for example a
    mobile-only script. Matched against the script key, the destination origin or the form
    action."""

    @field_validator("ignore")
    @classmethod
    def _compiles(cls, value: list[str]) -> list[str]:
        for pattern in value:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid regex {pattern!r}: {exc}") from exc
        return value


class CollectConfig(_Model):
    """``blink collect``: the Reporting API collector for CSP reports from real browsers."""

    enabled: bool = True
    """Turn collected reports into findings during ``blink scan``."""
    public_url: str | None = None
    """The collector's public base URL (behind TLS), used by ``blink collect snippet``."""
    allowed_origins: list[str] = Field(default_factory=list, max_length=50)
    """Page origins accepted besides each target's own origin (e.g. a ``www.`` variant).
    Normalized like reported pages: lowercase host, no default port."""
    rate_per_ip: float = Field(default=60, gt=0, le=10_000)
    """Report entries per minute per client (IPv4 address or IPv6 /64). A request costs one
    token per entry it carries (at least one)."""
    burst_per_ip: int = Field(default=30, ge=1, le=10_000)
    rate_per_target: float = Field(default=1200, gt=0, le=1_000_000)
    """Report entries per minute per target, charged only for requests that parse."""
    burst_per_target: int = Field(default=300, ge=1, le=100_000)
    max_unique_per_target: int = Field(default=5000, ge=10, le=1_000_000)
    """Storage quota: distinct report tuples kept per target in the window. Past it, only
    reports from a never-seen origin are kept, in a reserve of 10% (at least 10) more rows."""
    window_days: int = Field(default=7, ge=1, le=90)
    """How far back ``blink scan`` and the report look; older roll-ups are pruned."""
    trusted_proxies: list[str] = Field(
        default_factory=lambda: ["127.0.0.1"], max_length=20, validate_default=True
    )
    """Peers (IP addresses or networks) whose ``X-Forwarded-For`` gives the client IP."""

    @field_validator("public_url")
    @classmethod
    def _public_url(cls, value: str | None) -> str | None:
        return None if value is None else validate_url(value).rstrip("/")

    @field_validator("allowed_origins")
    @classmethod
    def _origins(cls, value: list[str]) -> list[str]:
        from .rum import origin

        return [origin(validate_url(item)) for item in value]

    @field_validator("trusted_proxies")
    @classmethod
    def _proxies(cls, value: list[str]) -> list[str]:
        import ipaddress

        out = []
        for item in value:
            try:
                out.append(str(ipaddress.ip_network(item.strip(), strict=False)))
            except ValueError:
                raise ValueError(f"{item!r} is not an IP address or network") from None
        return out


DEFAULT_LIBRARIES = (
    "jquery",
    "jquery-migrate",
    "jquery-ui",
    "bootstrap",
    "lodash",
    "underscore",
    "react",
    "react-dom",
    "vue",
    "angular",
    "moment",
    "axios",
    "core-js",
    "swiper",
    "slick-carousel",
)


class IntelLibrary(_Model):
    """A library whose published files ``blink intel update`` fingerprints (from jsDelivr)."""

    name: str = Field(pattern=r"^(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*$", max_length=214)
    """The npm package name."""
    versions: int = Field(default=40, ge=1, le=500)
    """How many of the most recent versions to fingerprint."""


class IntelConfig(_Model):
    """Threat intel and provenance (Phase 19): a local, offline-capable cache."""

    enabled: bool = True
    """Use the intel cache during ``blink scan`` (it is only ever filled by ``blink intel``)."""
    db: str = "intel.db"
    """The cache file, relative to the store directory."""
    libraries: list[IntelLibrary] = Field(
        default_factory=lambda: [IntelLibrary(name=n) for n in DEFAULT_LIBRARIES],
        max_length=500,
    )
    new_domain_days: int = Field(default=30, ge=1, le=3650)
    """Domains registered fewer than this many days ago give ``intel.new_domain``."""
    refresh_days: int = Field(default=7, ge=0, le=365)
    """Re-check a domain's registration (RDAP) when the cached record is older than this."""
    jsdelivr_url: str = "https://data.jsdelivr.com/v1"
    osv_url: str = "https://api.osv.dev/v1"
    rdap_bootstrap_url: str = "https://data.iana.org/rdap/dns.json"
    rdap_url: str | None = None
    """One RDAP server for every domain instead of the IANA bootstrap (a private RDAP mirror)."""
    host_aliases: dict[str, str] = Field(default_factory=dict, max_length=200)
    """``host`` or ``host:port`` -> the domain whose registration to check, for hosts reached
    through an IP address or an internal name (the lab uses this)."""
    timeout_seconds: float = Field(default=15, gt=0, le=120)

    @field_validator("jsdelivr_url", "osv_url", "rdap_bootstrap_url", "rdap_url")
    @classmethod
    def _urls(cls, value: str | None) -> str | None:
        return None if value is None else validate_url(value).rstrip("/")

    @field_validator("host_aliases")
    @classmethod
    def _aliases(cls, value: dict[str, str]) -> dict[str, str]:
        out = {}
        for host, domain in value.items():
            if not re.fullmatch(r"[a-z0-9.-]+\.[a-z][a-z0-9-]*", domain.lower()):
                raise ValueError(f"host_aliases: '{domain}' is not a domain name")
            out[host.lower()] = domain.lower()
        return out


class YaraConfig(_Model):
    enabled: bool = True
    bundled: bool = True
    """Use Blink's bundled generic rules."""
    rule_dirs: list[str] = Field(default_factory=list, max_length=50)
    """Extra directories of ``*.yar`` / ``*.yara`` files, relative to the project."""


class DataflowConfig(_Model):
    """Canary data-flow tracing (Phase 16): watch who reads payment fields and where data goes."""

    enabled: bool = False
    """Off by default so existing baselines stay comparable; ``blink init`` turns it on."""
    autofill: bool = True
    """Fill recognised payment and personal-data fields with the run's canary values."""
    observe_ms: int = Field(default=1500, ge=0, le=30_000)
    """How long to watch the page after filling the fields."""
    fields: list[DataflowField] = Field(default_factory=list)
    data_destinations: list[str] = Field(default_factory=lambda: ["self"])
    """Where card data may legitimately go: ``self`` (the page's origin) or URL prefixes."""
    field_readers: list[str] = Field(default_factory=list)
    """Scripts allowed to read payment fields besides inventory entries with
    ``reads_payment_fields: true``: ``self`` (first-party and inline) or URL prefixes."""

    @field_validator("data_destinations", "field_readers")
    @classmethod
    def _prefixes(cls, values: list[str]) -> list[str]:
        return [_origin_or_self(v, "an entry") for v in values]


class TargetConfig(_Model):
    name: Name
    url: str
    profiles: list[str] = Field(default_factory=lambda: ["desktop-chrome"], min_length=1)
    payment_region: Selector | None = None
    wait_for: Selector | None = None
    masks: list[Selector] = Field(default_factory=list)
    timeout_s: float = Field(default=30.0, gt=0, le=300)
    settle_ms: int = Field(default=250, ge=0, le=10_000)
    normalize: NormalizeConfig = Field(default_factory=NormalizeConfig)
    visual: VisualConfig = Field(default_factory=VisualConfig)
    schedule: ScheduleConfig | None = None
    """Overrides fields of the top-level ``schedule``."""
    proxy: ProxyConfig | None = None
    """Overrides ``BLINK_PROXY`` for this target."""
    auth: AuthConfig | None = None
    """Credentials for a protected (e.g. staging) target, read from environment variables."""
    journey: list[JourneyStep] = Field(default_factory=list, max_length=100)
    """Steps that reach the payment page from ``url`` (cart, guest details...)."""
    test_data: dict[Annotated[str, Field(pattern=r"^[A-Za-z0-9_]{1,64}$")], str] = Field(
        default_factory=dict
    )
    """Named values for journey steps, e.g. ``{email: "{{faker.email}}"}``."""
    test_mode: bool = False
    """Set only for a store with a test payment gateway: allows a final ``submit`` step."""
    dataflow: DataflowConfig = Field(default_factory=DataflowConfig)
    """Canary data-flow tracing and payment-field access attribution."""
    cloaking: CloakingConfig = Field(default_factory=CloakingConfig)
    """Cross-profile divergence detection (needs two or more profiles)."""

    @field_validator("url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        return validate_url(value)

    @model_validator(mode="after")
    def _journey(self) -> TargetConfig:
        validate_journey(
            self.journey, test_mode=self.test_mode, test_data=self.test_data, target=self.name
        )
        return self


class AiConfig(_Model):
    """``blink explain`` (the ``[ai]`` extra). Off unless a user runs the command; advisory only."""

    model: str = "claude-opus-5-5"
    """Anthropic model id used for triage summaries."""
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    max_tokens: int = Field(default=8000, ge=512, le=64000)
    api_key_env: str = "ANTHROPIC_API_KEY"
    """Environment variable holding the API key (never put the key in blink.yaml)."""
    timeout_seconds: float = Field(default=120.0, gt=0, le=900)
    max_diff_lines: int = Field(default=300, ge=10, le=2000)
    """Lines of the (deobfuscated) script diff sent with the finding."""


class BlinkConfig(_Model):
    version: Literal[1] = 1
    store: str = ".blink"
    inventory: str = "blink.inventory.yaml"
    rules: str | None = None
    """Optional project rules file, evaluated before the packaged default rules."""
    learned: str = "blink.learned.yaml"
    """Rules learned by ``blink baseline --learn`` (reviewable, committable)."""
    profiles: dict[Name, ProfileConfig] = Field(default_factory=dict)
    yara: YaraConfig = Field(default_factory=YaraConfig)
    collect: CollectConfig = Field(default_factory=CollectConfig)
    intel: IntelConfig = Field(default_factory=IntelConfig)
    ai: AiConfig = Field(default_factory=AiConfig)
    schedule: ScheduleConfig = Field(default_factory=ScheduleConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    targets: list[TargetConfig] = Field(default_factory=list)

    def schedule_for(self, target: TargetConfig) -> ScheduleConfig:
        return self.schedule.merged(target.schedule)

    @model_validator(mode="after")
    def _consistent(self) -> BlinkConfig:
        from .capture.profiles import BUILTIN_PROFILES

        names = [t.name for t in self.targets]
        duplicates = sorted({n for n in names if names.count(n) > 1})
        if duplicates:
            raise ValueError(f"duplicate target names: {', '.join(duplicates)}")
        known = set(BUILTIN_PROFILES) | set(self.profiles)
        for target in self.targets:
            unknown = [p for p in target.profiles if p not in known]
            if unknown:
                raise ValueError(
                    f"target '{target.name}' uses unknown profile(s) {', '.join(unknown)}; "
                    f"known profiles: {', '.join(sorted(known))}"
                )
        return self

    def target(self, name: str) -> TargetConfig:
        for target in self.targets:
            if target.name == name:
                return target
        known = ", ".join(t.name for t in self.targets) or "none configured"
        raise ConfigError(f"unknown target '{name}' (known: {known})")

    def profile(self, name: str) -> ProfileConfig:
        from .capture.profiles import BUILTIN_PROFILES

        if name in self.profiles:
            return self.profiles[name]
        if name in BUILTIN_PROFILES:
            return BUILTIN_PROFILES[name]
        raise ConfigError(f"unknown profile '{name}'")


def validate_url(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("must be an absolute http:// or https:// URL")
    return value


def _format_errors(error: ValidationError) -> str:
    lines = []
    for item in error.errors():
        location = ".".join(str(part) for part in item["loc"]) or "(root)"
        message = item["msg"].removeprefix("Value error, ")
        lines.append(f"  {location}: {message}")
    return "\n".join(lines)


def parse_config(data: Any, *, source: str = CONFIG_FILENAME) -> BlinkConfig:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: expected a mapping at the top level")
    try:
        return BlinkConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{source} is invalid:\n{_format_errors(exc)}") from None


def load_config(path: Path) -> BlinkConfig:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError(
            f"configuration file not found: {path}", hint="run `blink init` to create one"
        ) from None
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror or exc}") from None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML: {exc}") from None
    return parse_config(data, source=str(path))
