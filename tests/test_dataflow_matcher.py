"""Phase 16: the canary matcher finds encoded test values (Hypothesis round trips)."""

from __future__ import annotations

import json

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from blink_visual.canary import Canary
from blink_visual.dataflow.matcher import (
    MIN_VALUE_LENGTH,
    Budget,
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


def _urlsafe_payload(value: str) -> str:
    """base64url of ``{"p": value, "s": "??>>…"}``, padded until the encoding has ``-`` or ``_``."""
    for k in range(1, 50):
        payload = encode(json.dumps({"p": value, "s": "?>" * k}), ["base64url"])
        if "-" in payload or "_" in payload:
            return payload
    raise AssertionError("no url-safe payload")


@pytest.mark.parametrize(
    "template",
    [
        "https://sink.example/collect/{b64}",
        "https://sink.example/c/{b64}",
        "https://sink.example/i/{b64}/pixel.gif",
        "https://sink.example/a+b/{b64}",
        "https://sink.example/c/{b64url}",
        "https://sink.example/c/{b64url}/x.gif?t=1",
    ],
)
def test_base64_in_a_url_path_segment(template):
    values = canary().values()
    url = template.format(
        b64=encode(json.dumps({"p": values["pan"]}), ["base64"]),
        b64url=_urlsafe_payload(values["pan"]),
    )
    assert "pan" in {m.field for m in find_canaries(url, values)}, url


def test_phone_without_plus_and_case_insensitive_text():
    values = canary().values()
    phone = values["phone"]
    assert phone.startswith("+")
    for spelling in (phone[1:], "00" + phone[1:]):
        assert [m.field for m in find_canaries(f"tel={spelling}", {"phone": phone})] == ["phone"]
    upper = values["email"].upper()
    assert find_canaries(f"e={upper}", {"email": values["email"]}) == [Match("email", ())]
    shifted_upper = shift(values["name"], 3).upper()
    assert find_canaries(f"n={shifted_upper}", {"name": values["name"]}) == [
        Match("name", ("shift:3",))
    ]


def test_name_and_email_do_not_match_each_other():
    # "Canary ABC" and "canary-abc@…" differ only in case and separators.
    values = canary().values()
    for email in (values["email"], values["email"].upper()):
        found = {m.field for m in find_canaries(email, values)}
        assert "name" not in found and "email" in found


def test_postcode_is_too_short_to_match():
    values = canary().values()
    assert len(values["postcode"]) < MIN_VALUE_LENGTH
    assert find_canaries(f"zip={values['postcode']}", {"postcode": values["postcode"]}) == []


def test_shared_budget_stops_the_search_and_says_so():
    values = canary().values()
    hit = "d=" + encode(values["pan"], ["base64"])
    budget = Budget(max_chars=len(hit) * 3, seconds=None)
    assert find_canaries("x" * len(hit), values, budget) == []
    assert budget.exhausted is False
    assert find_canaries("y" * len(hit) * 3, values, budget) == []
    assert budget.exhausted is True
    assert find_canaries(hit, values, budget) == []  # exhausted: no more work at all
    assert find_canaries(hit, values) != []  # the same haystack without a budget matches
    # A deadline already in the past: Windows' monotonic clock ticks every ~15.6 ms, so
    # Budget(seconds=0) plus a short sleep could still land in the same tick.
    expired = Budget(seconds=-1)
    assert find_canaries(hit, values, expired) == [] and expired.exhausted
