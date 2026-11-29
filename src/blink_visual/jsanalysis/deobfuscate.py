"""Best-effort JavaScript deobfuscation by static rewriting. Code is never executed.

Steps, each optional and each recorded when it changed something:

1. ``escapes``: ``\\xNN`` / ``\\uNNNN`` / ``\\u{...}`` escapes in string literals are decoded.
2. ``string_array``: the obfuscator.io pattern (an array of string literals, an IIFE that
   rotates it with ``push(shift())``, and an accessor ``f(i)`` returning ``array[i - offset]``,
   optionally base64-encoded) is resolved statically, and accessor calls with literal arguments
   are replaced by the strings they return.
3. ``atob``: ``atob("…")`` with a literal argument is folded into the decoded string.
4. ``member_access``: ``obj["name"]`` becomes ``obj.name`` when ``name`` is an identifier.
5. ``numbers``: hex number literals (``0x1a``) become decimal.
6. ``rename``: hex identifiers (``_0x3fa2c1``, ``a0_0x9d74``) become short readable names
   (``_v1``...).
7. ``beautify``: ``jsbeautifier`` formatting, if it is installed.

The result is shown next to the raw source, never instead of it. It feeds the script diff, the
static risk score, YARA and ``blink explain``.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from collections import OrderedDict
from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tree_sitter import Node, Parser

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_ARRAY = 20_000
OBFUSCATOR_B64 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
STANDARD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_SWAP = str.maketrans(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
)
HEX_NAME = re.compile(rb"^(?:[a-z]\d+_|_)0x[0-9a-fA-F]{2,}$")
HEX_NUMBER = re.compile(rb"^0[xX][0-9a-fA-F]+$")
IDENTIFIER = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
RESERVED = frozenset(
    [
        "break",
        "case",
        "catch",
        "class",
        "const",
        "continue",
        "debugger",
        "default",
        "delete",
        "do",
        "else",
        "export",
        "extends",
        "finally",
        "for",
        "function",
        "if",
        "import",
        "in",
        "instanceof",
        "new",
        "return",
        "super",
        "switch",
        "this",
        "throw",
        "try",
        "typeof",
        "var",
        "void",
        "while",
        "with",
        "yield",
        "let",
        "static",
        "enum",
        "await",
        "implements",
        "package",
        "protected",
        "interface",
        "private",
        "public",
        "null",
        "true",
        "false",
    ]
)
_BRACKET = re.compile(rb"\[[\"']([\w$]+)[\"']\]")
_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\u\{([0-9a-fA-F]{1,6})\}")


@dataclass(frozen=True)
class Deobfuscated:
    text: str
    steps: tuple[str, ...]
    """Steps that changed the source, in order (``beautify`` included)."""
    strings_resolved: int = 0

    @property
    def changed(self) -> bool:
        """True when more than formatting changed (worth showing next to the raw source)."""
        return any(step != "beautify" for step in self.steps)


@cache
def _parser() -> Parser:
    import tree_sitter_javascript
    from tree_sitter import Language, Parser

    return Parser(Language(tree_sitter_javascript.language()))


def _walk(node: Node) -> list[Node]:
    out: list[Node] = []
    stack = [node]
    while stack:
        current = stack.pop()
        out.append(current)
        stack.extend(reversed(current.children))
    return out


def _apply(source: bytes, edits: list[tuple[int, int, bytes]]) -> bytes:
    """Apply non-overlapping byte-range edits (outermost wins on overlap)."""
    chosen: list[tuple[int, int, bytes]] = []
    for start, end, text in sorted(edits, key=lambda e: (e[0], -e[1])):
        if chosen and start < chosen[-1][1]:
            continue
        chosen.append((start, end, text))
    for start, end, text in reversed(chosen):
        source = source[:start] + text + source[end:]
    return source


def _literal(value: str) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def _string_value(node: Node) -> str | None:
    """The value of a simple string literal node (no template, no unknown escapes)."""
    if node.type != "string" or node.text is None:
        return None
    raw = node.text.decode("utf-8", errors="replace")
    if len(raw) < 2 or raw[0] not in "'\"":
        return None
    body = raw[1:-1]
    try:
        parsed: object = json.loads('"' + body.replace('"', '\\"').replace("\\'", "'") + '"')
        return parsed if isinstance(parsed, str) else None
    except ValueError:
        decoded = _ESCAPE.sub(_unescape, body)
        return decoded if "\\" not in decoded else None


def _unescape(match: re.Match[str]) -> str:
    code = int(match.group(1) or match.group(2) or match.group(3), 16)
    char = chr(code) if code <= 0x10FFFF else ""
    if not char or not char.isprintable() or char in "\\'\"":
        return match.group(0)
    return char


# -- steps ------------------------------------------------------------------------------------


def decode_escapes(source: bytes) -> bytes:
    tree = _parser().parse(source)
    edits = []
    for node in _walk(tree.root_node):
        if node.type == "string" and node.text and b"\\" in node.text:
            text = node.text.decode("utf-8", errors="replace")
            decoded = _ESCAPE.sub(_unescape, text)
            if decoded != text:
                edits.append((node.start_byte, node.end_byte, decoded.encode("utf-8")))
    return _apply(source, edits)


@dataclass
class _StringArray:
    handles: set[bytes]
    """The array variable, plus the function that returns it (newer obfuscator.io output)."""
    values: list[str]


def _enclosing_function_name(node: Node) -> bytes | None:
    parent = node.parent
    while parent is not None:
        if parent.type == "function_declaration":
            name = parent.child_by_field_name("name")
            return name.text if name is not None else None
        if parent.type in FUNCTION_TYPES:
            return None
        parent = parent.parent
    return None


FUNCTION_TYPES = frozenset(
    {"function_expression", "function", "arrow_function", "method_definition"}
)


def _string_arrays(nodes: list[Node]) -> list[_StringArray]:
    arrays = []
    for node in nodes:
        if node.type != "variable_declarator":
            continue
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None or value is None or value.type != "array" or name.text is None:
            continue
        items = [c for c in value.named_children if c.type != "comment"]
        if len(items) < 3 or len(items) > MAX_ARRAY:
            continue
        values = [_string_value(c) for c in items]
        if any(v is None for v in values):
            continue
        handles = {name.text}
        owner = _enclosing_function_name(node)
        if owner:
            handles.add(owner)
        arrays.append(_StringArray(handles, [v for v in values if v is not None]))
    return arrays


@dataclass
class _Accessor:
    offset: int
    encoding: str | None


def _accessors(nodes: list[Node], array: _StringArray) -> dict[bytes, _Accessor]:
    """Functions that index the array, and the plain aliases of those functions."""
    found: dict[bytes, _Accessor] = {}
    for node in nodes:
        name: Node | None = None
        function: Node | None = None
        if node.type == "function_declaration":
            name, function = node.child_by_field_name("name"), node
        elif node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            if value is not None and value.type in FUNCTION_TYPES:
                name, function = node.child_by_field_name("name"), value
        if name is None or function is None or name.text is None or name.text in array.handles:
            continue
        compact = (function.text or b"").replace(b" ", b"").replace(b"\n", b"")
        if not any(h + b"[" in compact or h + b"(" in compact for h in array.handles):
            continue
        offset = 0
        match = re.search(rb"([\w$]+)=\1-(0x[0-9a-fA-F]+|\d+)[;,)]", compact)
        match = match or re.search(rb"(\[)[\w$]+-(0x[0-9a-fA-F]+|\d+)\]", compact)
        if match:
            offset = int(match.group(2).decode(), 0)
        text = compact.decode("utf-8", errors="replace")
        encoding = None
        if OBFUSCATOR_B64 in text:
            encoding = "obfuscator-base64"
        elif STANDARD_B64 in text or "atob(" in text:
            encoding = "base64"
        found[name.text] = _Accessor(offset, encoding)
    # var _0x5d733d = a0_0x9d74;  (obfuscator.io "string array wrappers")
    changed = bool(found)
    while changed:
        changed = False
        for node in nodes:
            if node.type != "variable_declarator":
                continue
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            if name is None or value is None or value.type != "identifier" or not name.text:
                continue
            if value.text in found and name.text not in found:
                found[name.text] = found[value.text or b""]
                changed = True
    return found


def _decode(value: str, encoding: str | None) -> str | None:
    if encoding is None:
        return value
    data = value.translate(_SWAP) if encoding == "obfuscator-base64" else value
    try:
        raw = base64.b64decode(data + "=" * (-len(data) % 4))
        return raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _index(node: Node) -> int | None:
    text = (node.text or b"").decode("utf-8", errors="replace")
    if node.type == "number":
        try:
            return int(text, 0)
        except ValueError:
            return None
    value = _string_value(node)
    if value is not None:
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


class _Lookup:
    """Resolves ``accessor(literal)`` against one rotation of the array."""

    def __init__(self, values: list[str], accessors: dict[bytes, _Accessor]) -> None:
        self.values = values
        self.accessors = accessors

    def call(self, node: Node) -> str | None:
        if node.type != "call_expression":
            return None
        callee, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if callee is None or args is None or callee.text not in self.accessors:
            return None
        if not args.named_children:
            return None
        accessor = self.accessors[callee.text or b""]
        position = _index(args.named_children[0])
        if position is None:
            return None
        position -= accessor.offset
        if not 0 <= position < len(self.values):
            return None
        return _decode(self.values[position], accessor.encoding)


_PARSE_INT = re.compile(r"^\s*([+-]?\d+)")


def _evaluate(node: Node, lookup: _Lookup) -> float:
    """Evaluate the arithmetic of an obfuscator.io rotation checksum. NaN when unknown."""
    kind = node.type
    if kind == "number":
        try:
            return float(int((node.text or b"").decode(), 0))
        except ValueError:
            return float((node.text or b"nan").decode())
    if kind == "parenthesized_expression" and node.named_children:
        return _evaluate(node.named_children[-1], lookup)
    if kind == "unary_expression":
        operator = node.child_by_field_name("operator")
        operand = node.child_by_field_name("argument")
        if operator is None or operand is None:
            return math.nan
        value = _evaluate(operand, lookup)
        return {b"-": -value, b"+": value}.get(operator.text or b"", math.nan)
    if kind == "binary_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = node.child_by_field_name("operator")
        if left is None or right is None or operator is None:
            return math.nan
        a, b = _evaluate(left, lookup), _evaluate(right, lookup)
        op = operator.text
        if op == b"+":
            return a + b
        if op == b"-":
            return a - b
        if op == b"*":
            return a * b
        if op == b"/":
            return a / b if b else math.nan
        return math.nan
    if kind == "call_expression":
        callee, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if callee is None or args is None or callee.text != b"parseInt" or not args.named_children:
            return math.nan
        text = lookup.call(args.named_children[0])
        match = _PARSE_INT.match(text or "")
        return float(int(match.group(1))) if match else math.nan
    return math.nan


def _rotation(nodes: list[Node], array: _StringArray, accessors: dict[bytes, _Accessor]) -> int:
    """How many times the rotate IIFE ``(function(a, n){… push(shift()) …})(ARR, N)`` rotates."""
    for node in nodes:
        if node.type != "call_expression":
            continue
        args, callee = node.child_by_field_name("arguments"), node.child_by_field_name("function")
        if args is None or callee is None:
            continue
        named = args.named_children
        if len(named) != 2 or named[0].text not in array.handles or named[1].type != "number":
            continue
        body = (callee.text or b"").replace(b" ", b"").replace(b"\n", b"")
        if b"push" not in body or b"shift" not in body:
            continue
        try:
            target = int((named[1].text or b"0").decode(), 0)
        except ValueError:
            return 0
        if b"parseInt" in body:
            return _checksum_rotation(callee, array, accessors, target)
        # Older output: (function(a, n){ var f = function(k){ while(--k) rotate; }; f(++n); })
        params = re.findall(rb"function\w*\(([\w$]+),([\w$]+)\)", body)
        second = params[0][1] if params else b""
        prefixed = bool(second) and (b"++" + second) in body
        return target if prefixed else max(target - 1, 0)
    return 0


def _checksum_rotation(
    function: Node, array: _StringArray, accessors: dict[bytes, _Accessor], target: int
) -> int:
    expression = None
    for node in _walk(function):
        if node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            if value is not None and b"parseInt" in (value.text or b""):
                expression = value
                break
    if expression is None:
        return 0
    values = list(array.values)
    for rotation in range(len(values)):
        result = _evaluate(expression, _Lookup(values, accessors))
        if result == target:
            return rotation
        values.append(values.pop(0))
    return 0


def unroll_string_arrays(source: bytes) -> tuple[bytes, int]:
    tree = _parser().parse(source)
    nodes = _walk(tree.root_node)
    edits: list[tuple[int, int, bytes]] = []
    for array in _string_arrays(nodes):
        accessors = _accessors(nodes, array)
        rotations = _rotation(nodes, array, accessors)
        values = list(array.values)
        if values and rotations:
            shift = rotations % len(values)
            values = values[shift:] + values[:shift]
        lookup = _Lookup(values, accessors)
        for node in nodes:
            if node.type == "subscript_expression":
                obj, index = node.child_by_field_name("object"), node.child_by_field_name("index")
                if obj is not None and obj.text in array.handles and index is not None:
                    position = _index(index)
                    if position is not None and 0 <= position < len(values):
                        edits.append((node.start_byte, node.end_byte, _literal(values[position])))
            elif accessors and node.type == "call_expression":
                decoded = lookup.call(node)
                if decoded is not None:
                    edits.append((node.start_byte, node.end_byte, _literal(decoded)))
    return _apply(source, edits), len(edits)


def fold_atob(source: bytes) -> bytes:
    tree = _parser().parse(source)
    edits = []
    for node in _walk(tree.root_node):
        if node.type != "call_expression":
            continue
        callee, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if callee is None or args is None or len(args.named_children) != 1:
            continue
        name = _BRACKET.sub(rb".\1", (callee.text or b"").replace(b" ", b""))
        if name.split(b".")[-1] != b"atob":
            continue
        value = _string_value(args.named_children[0])
        if value is None:
            continue
        decoded = _decode(value, "base64")
        if decoded is not None and decoded.isprintable():
            edits.append((node.start_byte, node.end_byte, _literal(decoded)))
    return _apply(source, edits)


def simplify_member_access(source: bytes) -> bytes:
    tree = _parser().parse(source)
    edits = []
    for node in _walk(tree.root_node):
        if node.type != "subscript_expression":
            continue
        obj, index = node.child_by_field_name("object"), node.child_by_field_name("index")
        if obj is None or index is None:
            continue
        value = _string_value(index)
        if value is None or not IDENTIFIER.match(value) or value in RESERVED:
            continue
        optional = b"?." if b"?." in (node.text or b"")[len(obj.text or b"") :][:3] else b"."
        edits.append(
            (node.start_byte, node.end_byte, (obj.text or b"") + optional + value.encode())
        )
    return _apply(source, edits)


def decimal_numbers(source: bytes) -> bytes:
    tree = _parser().parse(source)
    edits = []
    for node in _walk(tree.root_node):
        if node.type == "number" and HEX_NUMBER.match(node.text or b""):
            edits.append((node.start_byte, node.end_byte, str(int(node.text or b"0", 16)).encode()))
    return _apply(source, edits)


def rename_hex_identifiers(source: bytes) -> bytes:
    tree = _parser().parse(source)
    names: dict[bytes, bytes] = {}
    edits = []
    for node in _walk(tree.root_node):
        if node.type not in {"identifier", "property_identifier", "shorthand_property_identifier"}:
            continue
        text = node.text or b""
        if not HEX_NAME.match(text):
            continue
        new = names.setdefault(text, f"_v{len(names) + 1}".encode())
        edits.append((node.start_byte, node.end_byte, new))
    return _apply(source, edits)


def beautify(text: str) -> str:
    try:
        import jsbeautifier
    except ImportError:  # pragma: no cover - jsbeautifier is a core dependency
        return text
    options = jsbeautifier.default_options()
    options.indent_size = 2
    options.preserve_newlines = True
    options.max_preserve_newlines = 2
    return str(jsbeautifier.beautify(text, options))


def deobfuscate(source: str | bytes) -> Deobfuscated:
    """Run every step; a step that fails leaves the code as it was."""
    data = source.encode("utf-8") if isinstance(source, str) else source
    if len(data) > MAX_SOURCE_BYTES:
        text = data.decode("utf-8", errors="replace")
        return Deobfuscated(text, ())
    steps: list[str] = []
    resolved = 0

    def run(name: str, step: object) -> None:
        nonlocal data, resolved
        try:
            result = step(data)  # type: ignore[operator]
        except Exception:  # a step must never break analysis
            return
        if isinstance(result, tuple):
            result, count = result
            resolved += count
        if result != data:
            steps.append(name)
            data = result

    run("escapes", decode_escapes)
    run("string_array", unroll_string_arrays)
    run("escapes", decode_escapes)
    run("atob", fold_atob)
    for _ in range(8):  # nested obj["a"]["b"] simplifies one level per pass
        before = data
        run("member_access", simplify_member_access)
        if data == before:
            break
    run("numbers", decimal_numbers)
    run("rename", rename_hex_identifiers)
    text = data.decode("utf-8", errors="replace")
    pretty = beautify(text)
    if pretty != text:
        steps.append("beautify")
    return Deobfuscated(pretty, tuple(dict.fromkeys(steps)), resolved)


_CACHE: OrderedDict[str, Deobfuscated] = OrderedDict()
CACHE_SIZE = 128


def deobfuscate_cached(digest: str, body: bytes) -> Deobfuscated:
    """``deobfuscate(body)``, memoized by content digest for the life of the process."""
    if digest in _CACHE:
        _CACHE.move_to_end(digest)
        return _CACHE[digest]
    result = deobfuscate(body)
    _CACHE[digest] = result
    while len(_CACHE) > CACHE_SIZE:
        _CACHE.popitem(last=False)
    return result
