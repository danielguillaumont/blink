"""Find a run's canary values in outgoing data, through common encodings and obfuscations.

A haystack (a URL, a header value, a request body or a WebSocket frame) is decoded layer by
layer: URL-decoding (repeated), base64 (standard and URL-safe, nested), hex, ``\\uXXXX`` /
``\\xNN`` escapes and whole-layer reversal. Every layer is searched for each canary value
raw, reversed, character-shifted (ROT-n for letters, +n mod 10 for digits) and with
separators stripped. Each match records the chain of transforms from the outermost layer
inwards, for example ``("url", "base64", "reversed")``.

Search is bounded (layers, runs per layer and bytes), so a hostile page can't make it slow.
Encrypted payloads defeat any string matching; the ``dataflow.correlated`` detector covers
them from the behaviour side.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import quote, unquote_plus

MIN_VALUE_LENGTH = 8
"""Shorter values (CVC, expiry) are never matched alone: they would match random numbers."""
MAX_LAYERS = 400
MAX_RUNS_PER_LAYER = 48
MAX_TOTAL_CHARS = 4_000_000
MAX_DEPTH = 5
MAX_HAYSTACK = 512 * 1024

_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){6,}")
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([\"\\/bfnrt]))")
_SIMPLE_ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_SEPARATORS = re.compile(r"[\s\-./_:,|]")


@dataclass(frozen=True, order=True)
class Match:
    field: str
    """The canary field (``pan``, ``email``...), never its value."""
    chain: tuple[str, ...]
    """Transforms from the outermost layer inwards; ``()`` means the raw value."""

    @property
    def describe(self) -> str:
        return " → ".join(self.chain) if self.chain else "raw"


# -- encoders (used by the tests and the lab; skimmers use the same tricks) --------------------


def shift(text: str, n: int) -> str:
    """ROT-n for ASCII letters and +n (mod 10) for digits; other characters are kept."""
    out = []
    for char in text:
        if "a" <= char <= "z":
            out.append(chr((ord(char) - 97 + n) % 26 + 97))
        elif "A" <= char <= "Z":
            out.append(chr((ord(char) - 65 + n) % 26 + 65))
        elif char.isascii() and char.isdigit():
            out.append(chr((ord(char) - 48 + n) % 10 + 48))
        else:
            out.append(char)
    return "".join(out)


def json_escape(text: str) -> str:
    return "".join(f"\\u{ord(char):04x}" for char in text)


def with_separators(text: str, every: int = 4, separator: str = "-") -> str:
    return separator.join(text[i : i + every] for i in range(0, len(text), every))


ENCODERS: dict[str, Callable[[str], str]] = {
    "url": lambda s: quote(s, safe=""),
    "base64": lambda s: base64.b64encode(s.encode()).decode(),
    "base64url": lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
    "hex": lambda s: s.encode().hex(),
    "json": json_escape,
    "reversed": lambda s: s[::-1],
}


def encode(text: str, chain: Iterable[str]) -> str:
    """Apply encoders innermost first: ``encode(v, ["reversed", "base64"])`` = b64(rev(v))."""
    for name in chain:
        if name.startswith("shift:"):
            text = shift(text, int(name.split(":", 1)[1]))
        elif name == "separators":
            text = with_separators(text)
        else:
            text = ENCODERS[name](text)
    return text


# -- decoding --------------------------------------------------------------------------------


def _printable(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    good = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return text if good / len(text) >= 0.9 else None


def _b64(run: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    core = run.rstrip("=")
    url_safe = "-" in core or "_" in core
    alphabet_ok = not (url_safe and ("+" in core or "/" in core))
    if not alphabet_ok:
        return out
    for offset in range(4):
        piece = core[offset:]
        if len(piece) < 8:
            break
        padded = piece + "=" * (-len(piece) % 4)
        try:
            raw = (
                base64.urlsafe_b64decode(padded)
                if url_safe
                else base64.b64decode(padded, validate=True)
            )
        except (binascii.Error, ValueError):
            continue
        text = _printable(raw)
        if text is not None:
            out.append(("base64url" if url_safe else "base64", text))
            break
    return out


def _unescape(match: re.Match[str]) -> str:
    code = match.group(1) or match.group(2)
    if code:
        return chr(int(code, 16))
    char = match.group(3)
    return _SIMPLE_ESCAPES.get(char, char)


def _decodings(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if "%" in text or "+" in text:
        decoded = unquote_plus(text)
        if decoded != text:
            found.append(("url", decoded))
    if "\\" in text:
        decoded = _ESCAPE.sub(_unescape, text)
        if decoded != text:
            found.append(("json", decoded))
    runs = 0
    for match in _B64_RUN.finditer(text):
        if runs >= MAX_RUNS_PER_LAYER:
            break
        runs += 1
        found.extend(_b64(match.group(0)))
    runs = 0
    for match in _HEX_RUN.finditer(text):
        if runs >= MAX_RUNS_PER_LAYER:
            break
        runs += 1
        decoded_text = _printable(bytes.fromhex(match.group(0)))
        if decoded_text is not None:
            found.append(("hex", decoded_text))
    return found


def _variants(value: str) -> list[tuple[tuple[str, ...], str]]:
    """Forward obfuscations of one canary value, searched for in every layer."""
    out: list[tuple[tuple[str, ...], str]] = [((), value), (("reversed",), value[::-1])]
    letters = any(c.isalpha() for c in value)
    for n in range(1, 26 if letters else 10):
        out.append(((f"shift:{n}",), shift(value, n)))
    return out


def find_canaries(haystack: str | bytes, canaries: Mapping[str, str]) -> list[Match]:
    """Every canary field found in ``haystack``, each with its shortest transform chain."""
    if isinstance(haystack, bytes):
        haystack = haystack[:MAX_HAYSTACK].decode("utf-8", errors="replace")
    else:
        haystack = haystack[:MAX_HAYSTACK]
    values = {k: v for k, v in canaries.items() if len(v) >= MIN_VALUE_LENGTH}
    if not values or not haystack:
        return []
    variants = {k: _variants(v) for k, v in values.items()}
    stripped = {k: _SEPARATORS.sub("", v) for k, v in values.items()}
    found: dict[str, Match] = {}
    queue: deque[tuple[str, tuple[str, ...]]] = deque([(haystack, ())])
    seen: set[int] = set()
    layers = chars = 0
    while queue and layers < MAX_LAYERS and chars < MAX_TOTAL_CHARS:
        text, chain = queue.popleft()
        key = hash(text)
        if key in seen:
            continue
        seen.add(key)
        layers += 1
        chars += len(text)
        for name, options in variants.items():
            if name in found:
                continue
            for suffix, variant in options:
                if variant in text:
                    found[name] = Match(name, chain + suffix)
                    break
            else:
                core = stripped[name]
                if len(core) >= MIN_VALUE_LENGTH and core in _SEPARATORS.sub("", text):
                    found[name] = Match(name, (*chain, "separators"))
        if len(found) == len(values) or len(chain) >= MAX_DEPTH:
            continue
        for transform, decoded in _decodings(text):
            queue.append((decoded, (*chain, transform)))
        if "reversed" not in chain:
            queue.append((text[::-1], (*chain, "reversed")))
    return sorted(found.values())
