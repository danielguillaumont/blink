"""Indicator-of-compromise import: plain-text lists, CSV and MISP JSON exports."""

from __future__ import annotations

import base64
import csv
import io
import ipaddress
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..errors import BlinkError
from . import sri_to_hex
from .db import Ioc

FORMATS = ("auto", "text", "csv", "misp")
MAX_IOCS = 1_000_000
_DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
)
MISP_TYPES = {
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "uri": "url",
    "link": "url",
    "ip": "ip",
    "ip-dst": "ip",
    "ip-src": "ip",
    "sha256": "sha256",
    "sha384": "sha384",
}
CSV_VALUE_COLUMNS = ("value", "indicator", "ioc", "observable", "domain", "url", "hash", "sha256")
CSV_TYPE_COLUMNS = ("type", "kind", "indicator_type", "ioc_type")
CSV_NOTE_COLUMNS = ("description", "comment", "comments", "tags", "threat", "note")


class IocFormatError(BlinkError):
    pass


@dataclass(frozen=True)
class ImportResult:
    iocs: list[Ioc]
    skipped: int


def refang(value: str) -> str:
    value = value.strip().strip('"').strip("'")
    value = re.sub(r"^hxxp", "http", value, flags=re.IGNORECASE)
    return value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")


def classify(raw: str, hint: str | None = None) -> tuple[str, str] | None:
    """``(kind, normalized value)`` for one indicator, or ``None`` if it isn't usable."""
    value = refang(raw)
    if not value:
        return None
    hint = (hint or "").strip().lower()
    kind = MISP_TYPES.get(hint, hint if hint in {"domain", "ip", "url", "sha256", "sha384"} else "")
    lower = value.lower()
    if kind in ("", "sha256", "sha384"):
        if re.fullmatch(r"[0-9a-f]{64}", lower):
            return "sha256", lower
        if re.fullmatch(r"[0-9a-f]{96}", lower):
            return "sha384", "sha384-" + base64.b64encode(bytes.fromhex(lower)).decode()
        converted = sri_to_hex(value)
        if converted is not None:
            algorithm, digest = converted
            if algorithm == "sha256":
                return "sha256", digest
            return "sha384", value
        if kind:
            return None
    if kind in ("", "url") and re.match(r"^(https?|wss?)://", lower):
        try:
            parts = urlsplit(value)
        except ValueError:
            return None
        if not parts.hostname:
            return None
        netloc = parts.hostname + (f":{parts.port}" if parts.port else "")
        return "url", urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", "", ""))
    if kind in ("", "ip"):
        try:
            return "ip", str(ipaddress.ip_address(value.strip("[]")))
        except ValueError:
            if kind == "ip":
                return None
    if kind in ("", "domain"):
        domain = lower.rstrip(".").removeprefix("*.")
        if _DOMAIN.match(domain):
            return "domain", domain
    return None


def _from_text(text: str) -> Iterator[tuple[str, str | None, str]]:
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            yield line.split()[0].rstrip(","), None, ""


def _from_csv(text: str) -> Iterator[tuple[str, str | None, str]]:
    sample = text[:4096]
    try:
        dialect: Any = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if not rows:
        return
    header = [h.strip().lower() for h in rows[0]]

    def col(names: tuple[str, ...]) -> int | None:
        return next((header.index(n) for n in names if n in header), None)

    value_col, type_col, note_col = (
        col(CSV_VALUE_COLUMNS),
        col(CSV_TYPE_COLUMNS),
        col(CSV_NOTE_COLUMNS),
    )
    body = rows[1:] if value_col is not None else rows
    value_col = 0 if value_col is None else value_col
    for row in body:
        if len(row) <= value_col or not row[value_col].strip():
            continue
        hint = row[type_col] if type_col is not None and len(row) > type_col else None
        note = row[note_col] if note_col is not None and len(row) > note_col else ""
        yield row[value_col], hint, note


def _misp_events(data: Any) -> Iterator[dict[str, Any]]:
    if isinstance(data, list):
        for item in data:
            yield from _misp_events(item)
    elif isinstance(data, dict):
        if isinstance(data.get("Event"), dict):
            yield data["Event"]
        elif isinstance(data.get("response"), list):
            yield from _misp_events(data["response"])
        elif "Attribute" in data or "Object" in data:
            yield data


def _from_misp(data: Any) -> Iterator[tuple[str, str | None, str]]:
    for event in _misp_events(data):
        info = str(event.get("info") or "")
        attributes = list(event.get("Attribute") or [])
        for obj in event.get("Object") or []:
            if isinstance(obj, dict):
                attributes.extend(obj.get("Attribute") or [])
        for attr in attributes:
            if not isinstance(attr, dict) or not isinstance(attr.get("value"), str):
                continue
            kind = str(attr.get("type") or "")
            note = str(attr.get("comment") or info)
            values = attr["value"].split("|")
            kinds = kind.split("|")
            if len(kinds) == len(values) and len(values) > 1:
                for part_kind, part in zip(kinds, values, strict=True):
                    if part_kind in MISP_TYPES:
                        yield part, part_kind, note
            elif kind in MISP_TYPES:
                yield attr["value"], kind, note


def parse_iocs(data: bytes, *, fmt: str = "auto", source: str, filename: str = "") -> ImportResult:
    if fmt not in FORMATS:
        raise IocFormatError(f"unknown IoC format '{fmt}'; use one of {', '.join(FORMATS)}")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise IocFormatError(f"{filename or 'the IoC file'} is not UTF-8 text") from None
    if fmt == "auto":
        stripped = text.lstrip()
        if filename.lower().endswith(".json") or stripped.startswith(("{", "[")):
            fmt = "misp"
        elif filename.lower().endswith(".csv") or ("," in text.split("\n", 1)[0]):
            fmt = "csv"
        else:
            fmt = "text"
    entries: Iterable[tuple[str, str | None, str]]
    if fmt == "misp":
        try:
            entries = list(_from_misp(json.loads(text)))
        except ValueError:
            raise IocFormatError(f"{filename or 'the IoC file'} is not valid JSON") from None
    elif fmt == "csv":
        entries = list(_from_csv(text))
    else:
        entries = list(_from_text(text))
    iocs: dict[tuple[str, str], Ioc] = {}
    skipped = 0
    for raw, hint, note in entries:
        parsed = classify(raw, hint)
        if parsed is None:
            skipped += 1
            continue
        kind, value = parsed
        iocs[(kind, value)] = Ioc(kind, value, source, note.strip()[:300])
        if len(iocs) > MAX_IOCS:
            raise IocFormatError(f"more than {MAX_IOCS} indicators in one file")
    return ImportResult(list(iocs.values()), skipped)
