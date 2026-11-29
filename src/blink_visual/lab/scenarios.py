"""Lab tamper scenarios.

Each scenario changes exactly one aspect of the clean checkout so that Blink's detectors
can be tested deterministically. Fixtures are never functional skimmers (``CLAUDE.md`` safety
rules, ``BUILD_PLAN_2X.md`` section 4):

- a fixture may *read* a payment field only if it discards the value at once
  (``field_read_only``);
- a fixture may *send* a canary-shaped string only as a constant, or a test value the harness
  passes through a lab query parameter, never one read from a form field
  (``canary_beacon_base64``, ``canary_ws_hex``);
- no fixture both reads a field and transmits anything: ``correlated_read_and_beacon`` uses two
  separate inert scripts, one that reads and discards and one that beacons ``{"ping":1}``;
- payloads only ever go to the localhost lab sink.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str


SCENARIOS: dict[str, Scenario] = {
    s.name: s
    for s in (
        Scenario("clean", "The known-good checkout, with benign rotating noise."),
        Scenario("new_third_party_script", "An extra cross-origin script without SRI."),
        Scenario("modified_approved_script", "The first-party app.js content changes."),
        Scenario("inline_script_injected", "An inert inline script is added to the payment area."),
        Scenario("csp_removed", "The Content-Security-Policy header is removed."),
        Scenario("csp_weakened_unsafe_inline", "script-src gains 'unsafe-inline'."),
        Scenario("form_action_changed", "The card form posts to another origin."),
        Scenario("hidden_iframe_added", "A 1x1 off-screen iframe from another origin."),
        Scenario("overlay_form_added", "A fake card form is drawn over the real one."),
        Scenario("new_beacon_destination", 'app.js beacons {"ping":1} to a new origin.'),
        Scenario("visual_payment_area_changed", "Payment button styling changes (CSS only)."),
        Scenario("noise_only", "Extra benign noise only; must produce no findings."),
        Scenario(
            "canary_beacon_base64",
            "A CDN script beacons a constant test card number, base64-encoded, to the sink.",
        ),
        Scenario(
            "canary_ws_hex",
            "A CDN script sends a constant test card number, hex-encoded, over a WebSocket.",
        ),
        Scenario(
            "field_read_only",
            "A CDN script reads the card number field and discards the value.",
        ),
        Scenario(
            "correlated_read_and_beacon",
            'Two CDN scripts: one reads the card field and discards it; one beacons {"ping":1}.',
        ),
        Scenario(
            "cloaked_by_user_agent",
            "An inert extra CDN script, served only to mobile user agents.",
        ),
        Scenario(
            "obfuscated_inert_script",
            "An inert CDN script, string-array obfuscated (javascript-obfuscator).",
        ),
        Scenario(
            "cdn_domain_changed_owner",
            "The CDN domain changes registrar and nameservers (lab RDAP) and widget.js changes.",
        ),
    )
}

DEFAULT_SCENARIO = "clean"
V2_0_SCENARIOS = (
    "clean",
    "new_third_party_script",
    "modified_approved_script",
    "inline_script_injected",
    "csp_removed",
    "csp_weakened_unsafe_inline",
    "form_action_changed",
    "hidden_iframe_added",
    "overlay_form_added",
    "new_beacon_destination",
    "visual_payment_area_changed",
    "noise_only",
)
DATAFLOW_SCENARIOS = (
    "canary_beacon_base64",
    "canary_ws_hex",
    "field_read_only",
    "correlated_read_and_beacon",
)
V2_2_SCENARIOS = ("cloaked_by_user_agent", "obfuscated_inert_script")
V2_4_SCENARIOS = ("cdn_domain_changed_owner",)
LAB_CDN_DOMAIN = "cdn.blink-lab.example"
"""The name the lab CDN goes by in its RDAP fixture (map it with ``intel.host_aliases``)."""
MOBILE_UA_MARKERS = ("iPhone", "Android", "Mobile")
DEFAULT_LAB_CANARY = "4111111111111111"
"""The published Visa test card, sent when the harness passes no canary."""


def scenario_names() -> list[str]:
    return list(SCENARIOS)
