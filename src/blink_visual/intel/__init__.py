"""Threat intel and provenance: a local SQLite cache that ``blink intel`` fills and scans read.

``blink intel update`` is the only code that reaches the network (jsDelivr, OSV.dev, RDAP).
``blink scan`` reads the cache only, so scans work offline and never contact third parties.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from .db import IntelDB, open_intel

__all__ = [
    "IntelDB",
    "hex_to_b64",
    "intel_domain",
    "is_public_suffix",
    "normalize_url",
    "open_intel",
    "registrable_domain",
    "sri_to_hex",
]

# Second-level public suffixes common enough to matter. Blink has no full Public Suffix List
# (it would need a download); unknown multi-label suffixes fall back to the last two labels.
MULTI_LABEL_SUFFIXES = frozenset(
    {
        "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "net.nz", "org.nz",
        "co.jp", "ne.jp", "or.jp",
        "co.kr", "or.kr",
        "com.br", "net.br", "org.br",
        "com.cn", "net.cn", "org.cn",
        "com.hk", "com.sg", "com.tw", "com.my",
        "co.in", "net.in", "org.in",
        "co.za", "org.za",
        "com.mx", "com.ar", "com.co", "com.tr", "com.ua", "com.pl",
        "co.id", "co.il", "co.th",
    }
)  # fmt: skip
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def is_public_suffix(domain: str) -> bool:
    """A bare TLD or one of the known multi-label suffixes (``co.uk``): never an indicator."""
    domain = domain.strip().lower().rstrip(".")
    return "." not in domain or domain in MULTI_LABEL_SUFFIXES


def normalize_url(url: str) -> str | None:
    """``scheme://host[:port]/path`` for matching URLs: lower-case host without a trailing dot,
    IPv6 in brackets, no default port, no userinfo, query or fragment. ``None`` if unusable."""
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if not host or not scheme:
        return None
    if ":" in host:
        host = f"[{host}]"
    if port is not None and port != DEFAULT_PORTS.get(scheme):
        host += f":{port}"
    return urlunsplit((scheme, host, parts.path or "/", "", ""))


def registrable_domain(host: str) -> str | None:
    """The domain a registrar sells (``cdn.shop.co.uk`` -> ``shop.co.uk``); ``None`` for IPs,
    ``localhost`` and single-label names."""
    host = host.strip().lower().rstrip(".")
    if not host:
        return None
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or labels[-1] == "localhost" or not all(_LABEL.match(x) for x in labels):
        return None
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def intel_domain(url: str, aliases: dict[str, str] | None = None) -> str | None:
    """The registrable domain to look up for a URL, after ``intel.host_aliases``."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in {"http", "https", "ws", "wss"} or not host:
        return None
    aliases = aliases or {}
    for key in (f"{host}:{port}" if port else None, host):
        if key and key in aliases:
            return registrable_domain(aliases[key])
    return registrable_domain(host)


def hex_to_b64(digest: str) -> str:
    return base64.b64encode(bytes.fromhex(digest)).decode("ascii")


def sri_to_hex(value: str) -> tuple[str, str] | None:
    """``sha256-<b64>`` / ``sha384-<b64>`` -> (algorithm, hex digest)."""
    algorithm, _, b64 = value.partition("-")
    if algorithm not in {"sha256", "sha384"}:
        return None
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != {"sha256": 32, "sha384": 48}[algorithm]:
        return None
    return algorithm, raw.hex()
