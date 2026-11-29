"""Phase 17: static deobfuscation golden tests on obfuscated *benign* snippets.

``*.src.js`` are the benign originals. ``greeting``/``cart`` ``.obf.js`` and ``.b64.js`` were
produced by javascript-obfuscator 4.1.1 (``--seed 7 --string-array-threshold 1``, the second
with ``--string-array-encoding base64``); ``wishlist`` (older obfuscator.io rotate style) and
``banner`` (escapes and ``atob``) are hand-written. ``*.expected.js`` are the reviewed outputs.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from blink_visual.jsanalysis.deobfuscate import (
    MAX_SOURCE_BYTES,
    decode_escapes,
    deobfuscate,
    fold_atob,
    rename_hex_identifiers,
    simplify_member_access,
    unroll_string_arrays,
)

FIXTURES = Path(__file__).parent / "fixtures" / "deobfuscate"
OBFUSCATED = sorted(
    p.name for p in FIXTURES.glob("*.js") if p.name.endswith((".obf.js", ".b64.js"))
)


def _read(name: str) -> str:
    return (FIXTURES / name).read_text("utf-8")


def test_fixtures_exist():
    assert {"greeting.obf.js", "greeting.b64.js", "cart.obf.js", "cart.b64.js"} <= set(OBFUSCATED)


@pytest.mark.parametrize("name", OBFUSCATED)
def test_golden_output(name):
    result = deobfuscate(_read(name))
    assert result.text.rstrip() + "\n" == _read(name.replace(".js", ".expected.js"))
    assert result.changed


@pytest.mark.parametrize("name", ["greeting.obf.js", "greeting.b64.js"])
def test_greeting_reads_like_the_original(name):
    result = deobfuscate(_read(name))
    assert "string_array" in result.steps
    assert result.strings_resolved >= 9
    assert 'console.log(_v' in result.text
    assert 'document.title = "Welcome back"' in result.text
    assert 'document.body.classList.add("greeted")' in result.text
    assert 'greet("shopper")' in result.text
    assert not re.search(r"\b(a\d+_)?_0x[0-9a-f]+", result.text)


@pytest.mark.parametrize("name", ["cart.obf.js", "cart.b64.js"])
def test_cart_reads_like_the_original(name):
    text = deobfuscate(_read(name)).text
    assert 'document.getElementById("cart-summary")' in text
    assert '"Items: " + items.length + ", total: " + total(items) + " EUR"' in text
    assert "_v" in text and "_0x" not in text


def test_old_style_rotation_and_offset():
    result = deobfuscate(_read("wishlist.obf.js"))
    assert result.strings_resolved == 6
    assert 'document.title = "Saved for later";' in result.text
    assert 'document.body.classList.add("wishlist-ready");' in result.text


def test_escapes_and_atob():
    result = deobfuscate(_read("banner.obf.js"))
    assert result.steps[:2] == ("escapes", "atob")
    assert '"Hello \U0001f44b"' in result.text
    assert '"Thank you"' in result.text
    assert "42" in result.text


def test_steps_individually():
    assert decode_escapes(b'var a = "\\x41\\u0042";') == b'var a = "AB";'
    # Quotes and backslashes stay escaped, so the literal stays valid.
    assert decode_escapes(b'var a = "\\x22";') == b'var a = "\\x22";'
    assert fold_atob(b'f(atob("aGk="))') == b'f("hi")'
    assert fold_atob(b"f(atob(x))") == b"f(atob(x))"
    assert simplify_member_access(b'a["b"]["c"]; a["not valid"]; a["class"]') == (
        b'a["b"].c; a["not valid"]; a["class"]'
    )
    assert rename_hex_identifiers(b"var _0xab12 = _0xab12 + _0xcd;") == b"var _v1 = _v1 + _v2;"
    text, count = unroll_string_arrays(b'var _0xa = ["x", "y", "z"]; f(_0xa[2], _0xa[0]);')
    assert (text, count) == (b'var _0xa = ["x", "y", "z"]; f("z", "x");', 2)


def test_plain_code_is_only_beautified():
    result = deobfuscate("function add(a,b){return a+b}")
    assert result.steps == ("beautify",)
    assert not result.changed
    assert result.text == "function add(a, b) {\n  return a + b\n}"


def test_never_executes_and_tolerates_garbage():
    for junk in ["", "(((", "var _0xa = [", "\x00\xff", "'\\x'", "a[" * 500]:
        result = deobfuscate(junk)
        assert isinstance(result.text, str)


def test_oversized_input_is_left_alone():
    big = "var a = 1;\n" * (MAX_SOURCE_BYTES // 10)
    result = deobfuscate(big)
    assert result.steps == ()
    assert result.text == big


def test_unresolvable_accessor_is_left_in_place():
    source = b'var _0xa = ["a", "b", "c"]; function g(i){ return _0xa[i - 9]; } g(0); g(x);'
    text, count = unroll_string_arrays(source)
    assert count == 0 and text == source
