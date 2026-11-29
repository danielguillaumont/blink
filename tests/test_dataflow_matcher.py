"""Phase 16: the canary matcher finds encoded test values (Hypothesis round trips)."""

from __future__ import annotations

import json

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from blink_visual.canary import Canary
from blink_visual.dataflow.matcher import (
    MIN_VALUE_LENGTH,
    Match,
    encode,
    find_canaries,
    shift,
)

ENCODINGS = ["url", "base64", "base64url", "hex", "json"]
OBFUSCATIONS = st.sampled_from(
    [[], ["reversed"], ["separators"], *[[f"shift:{n}"] for n in (1, 3, 7, 13, 25)]]
)
FIELDS = ["pan", "email", "name", "phone", "token"]


def canary() -> Canary:
    return Canary.generate()


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    field=st.sampled_from(FIELDS),
    obfuscation=OBFUSCATIONS,
    encodings=st.lists(st.sampled_from(ENCODINGS), max_size=3),
    prefix=st.text(alphabet="abcdefghij0123456789 ", max_size=12),
    as_bytes=st.booleans(),
)
def test_encoded_canary_is_always_found(field, obfuscation, encodings, prefix, as_bytes):
    values = canary().values()
    payload = encode(values[field], [*obfuscation, *encodings])
    body = json.dumps({"t": prefix, "d": payload, "n": 1})
    haystack = body.encode() if as_bytes else body
    matches = find_canaries(haystack, values)
    assert field in {m.field for m in matches}, (payload, matches)


@pytest.mark.parametrize(
    ("chain", "expected"),
    [
        ([], ()),
        (["base64"], ("base64",)),
        (["reversed", "base64"], ("base64", "reversed")),
        (["base64", "base64", "base64"], ("base64", "base64", "base64")),
        (["hex"], ("hex",)),
        (["shift:13"], ("shift:13",)),
        (["json"], ("json",)),
        (["separators"], ("separators",)),
    ],
)
def test_match_records_the_transform_chain(chain, expected):
    values = canary().values()
    matches = find_canaries(
        "x=" + encode(values["email"], chain) + "&y=1", {"email": values["email"]}
    )
    assert matches == [Match("email", expected)]


def test_repeated_url_encoding_of_base64():
    values = canary().values()
    payload = encode(values["email"], ["base64", "url", "url"])
    (match,) = find_canaries(f"https://sink.example/c?d={payload}", {"email": values["email"]})
    assert match.chain[-1] == "base64"


def test_url_safe_base64_is_labelled():
    value = "canary-??>>-blink.invalid"
    (match,) = find_canaries("d=" + encode(value, ["base64url"]), {"email": value})
    assert match.chain == ("base64url",)


def test_short_values_and_other_data_are_never_matched():
    values = canary().values()
    assert len(values["cvc"]) < MIN_VALUE_LENGTH
    assert find_canaries(json.dumps({"cvc": values["cvc"]}), {"cvc": values["cvc"]}) == []
    other = Canary.generate().values()
    assert find_canaries(json.dumps(other), {"pan": values["pan"], "email": values["email"]}) == []
    assert find_canaries('{"ping":1}', values) == []
    assert find_canaries(b"", values) == []


def test_shift_round_trip():
    assert shift(shift("Canary abz", 13), 13) == "Canary abz"
    assert shift(shift("0123 9", 5), 5) == "0123 9"
    assert shift("09-z", 1) == "10-a"


def test_hostile_input_is_bounded():
    import time

    blob = ("QUJD" * 5000 + " ") * 40
    started = time.monotonic()
    assert find_canaries(blob, canary().values()) == []
    assert time.monotonic() - started < 10
