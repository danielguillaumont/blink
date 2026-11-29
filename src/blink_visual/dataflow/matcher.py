"""Find a run's canary values in outgoing data, through common encodings and obfuscations.

A haystack (a URL, a header value, a request body or a WebSocket frame) is decoded layer by
layer: URL-decoding (repeated), base64 (standard and URL-safe, nested, also inside a URL path
such as ``/collect/<b64>``), hex, ``\\uXXXX`` / ``\\xNN`` escapes and whole-layer reversal.
Every layer is searched for each canary value raw, reversed and character-shifted (ROT-n for
letters, +n mod 10 for digits), ignoring case, and with separators stripped; a phone number
also without its ``+`` (or as ``00…``). Each match records the chain of transforms from the
outermost layer inwards, for example ``("url", "base64", "reversed")``.

Each search is bounded (layers, runs per layer and bytes), and a shared :class:`Budget` bounds
all the searches of one capture, so a hostile page can't make it slow.
Encrypted payloads defeat any string matching; the ``dataflow.correlated`` detector covers
them from the behaviour side.
"""

from __future__ import annotations

import base64
import binascii
import re
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from urllib.parse import quote, unquote_plus

MIN_VALUE_LENGTH = 8
"""Shorter values (CVC, expiry, the 6-character postcode) are never matched alone: they would
match random strings."""
MAX_LAYERS = 400
MAX_RUNS_PER_LAYER = 48
MAX_TOTAL_CHARS = 4_000_000
MAX_DEPTH = 5
MAX_HAYSTACK = 512 * 1024
MAX_RUN_CUTS = 6
"""``/`` and ``+`` positions per base64 run that the run is also split at."""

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


def _b64_pieces(run: str) -> list[str]:
    """The run itself plus its slices between ``/`` and ``+``, so base64 that follows or
    precedes a path segment (``/collect/<b64>/pixel``) is decoded on its own."""
    cuts = [i for i, c in enumerate(run) if c in "/+"][:MAX_RUN_CUTS]
    if not cuts:
        return [run]
    bounds = [-1, *cuts, len(run)]
    pieces = [run]
    for a, start in enumerate(bounds):
        for end in bounds[a + 1 :]:
            piece = run[start + 1 : end]
            if piece != run and len(piece.rstrip("=")) >= 12:
                pieces.append(piece)
    return pieces


def _b64(run: str) -> list[tuple[str, str]]:
    core = run.rstrip("=")
    url_safe = "-" in core or "_" in core
    if url_safe and ("+" in core or "/" in core):
        return []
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
            return [("base64url" if url_safe else "base64", text)]
    return []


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
    tried = 0
    for match in _B64_RUN.finditer(text):
        for piece in _b64_pieces(match.group(0)):
            if tried >= MAX_RUNS_PER_LAYER:
                break
            tried += 1
            found.extend(_b64(piece))
        if tried >= MAX_RUNS_PER_LAYER:
            break
    for runs, match in enumerate(_HEX_RUN.finditer(text)):
        if runs >= MAX_RUNS_PER_LAYER:
            break
        decoded_text = _printable(bytes.fromhex(match.group(0)))
        if decoded_text is not None:
            found.append(("hex", decoded_text))
    return found


def _forms(value: str) -> list[str]:
    """The value as typed, plus the spellings a script commonly normalizes it to."""
    forms = [value]
    if value.startswith("+") and value[1:].isdigit():  # +99123456789 -> 99123456789 / 0099…
        forms += [value[1:], "00" + value[1:]]
    return forms


def _variants(value: str) -> list[tuple[tuple[str, ...], str]]:
    """Forward obfuscations of one canary value, searched for in every layer (lower case:
    matching ignores case, so an upper-cased e-mail or name still matches)."""
    out: list[tuple[tuple[str, ...], str]] = []
    for form in _forms(value):
        out += [((), form), (("reversed",), form[::-1])]
        letters = any(c.isalpha() for c in form)
        for n in range(1, 26 if letters else 10):
            out.append(((f"shift:{n}",), shift(form, n)))
    return [(chain, text.lower()) for chain, text in out]


@dataclass
class Budget:
    """Work shared by every :func:`find_canaries` call of one capture.

    A hostile page can send thousands of large, deeply encoded requests; each search is
    bounded, and this bounds their sum. ``exhausted`` is set once the budget ran out (the
    caller notes it, so a partial search is never silent).
    """

    max_chars: int = 200_000_000
    seconds: float | None = 30.0
    spent: int = 0
    exhausted: bool = False
    _deadline: float | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.seconds is not None:
            self._deadline = time.monotonic() + self.seconds

    def spend(self, chars: int) -> bool:
        """Account for ``chars``; False (and ``exhausted``) once the budget is gone."""
        if self.exhausted:
            return False
        self.spent += chars
        late = self._deadline is not None and time.monotonic() > self._deadline
        if self.spent > self.max_chars or late:
            self.exhausted = True
        return not self.exhausted


def find_canaries(
    haystack: str | bytes, canaries: Mapping[str, str], budget: Budget | None = None
) -> list[Match]:
    """Every canary field found in ``haystack``, each with its shortest transform chain."""
    if isinstance(haystack, bytes):
        haystack = haystack[:MAX_HAYSTACK].decode("utf-8", errors="replace")
    else:
        haystack = haystack[:MAX_HAYSTACK]
    values = {k: v for k, v in canaries.items() if len(v) >= MIN_VALUE_LENGTH}
    if not values or not haystack:
        return []
    variants = {k: _variants(v) for k, v in values.items()}
    # Case-sensitive: the name "Canary ABC1" and the e-mail "canary-abc1@…" differ only in
    # case and separators, and must not match each other.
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
        if budget is not None and not budget.spend(len(text)):
            break
        layers += 1
        chars += len(text)
        lower = text.lower()
        flat: str | None = None  # the layer without separators, computed once when needed
        for name, options in variants.items():
            if name in found:
                continue
            for suffix, variant in options:
                if variant in lower:
                    found[name] = Match(name, chain + suffix)
                    break
            else:
                core = stripped[name]
                if len(core) < MIN_VALUE_LENGTH:
                    continue
                if flat is None:
                    flat = _SEPARATORS.sub("", text)
                if core in flat:
                    found[name] = Match(name, (*chain, "separators"))
        if len(found) == len(values) or len(chain) >= MAX_DEPTH:
            continue
        for transform, decoded in _decodings(text):
            queue.append((decoded, (*chain, transform)))
        if "reversed" not in chain:
            queue.append((text[::-1], (*chain, "reversed")))
    return sorted(found.values())
