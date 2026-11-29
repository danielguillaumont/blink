"""Phase 17: YARA matching (bundled and user rules) and ``scripts.yara_match``.

The snippets are short and non-functional: they contain the patterns, not working code.
Suspicious tokens are assembled at runtime so the test file itself stays innocuous.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import replace
from pathlib import Path

import helpers
import pytest
from helpers import snapshot

from blink_visual.capture.models import ScriptRecord
from blink_visual.detect.scripts import ScriptsDetector
from blink_visual.errors import ConfigError
from blink_visual.findings import Severity
from blink_visual.inventory import Inventory, approve, entry_for
from blink_visual.jsanalysis import yara_scan
from blink_visual.jsanalysis.yara_scan import YaraRules
from blink_visual.project import Project
from blink_visual.rules import RuleEngine
from blink_visual.scan import yara_rules

pytest.importorskip("yara")

PAGE = helpers.PAGE
BEACON = "send" + "Beacon"
FIELD_AND_SEND = (
    "var f = document.querySelector('[autocomplete=cc-number]');\n"
    f"navigator.{BEACON}('/x', '{{}}');\n"
)
EVAL_DECODED = "ev" + "al(at" + "ob('Y29uc29sZS5sb2coMSk='));"
ENCODED_SEND = (
    "var _0x1a2b3c = document, _0x4d5e6f = navigator;\n"
    "var f = _0x1a2b3c.querySelector('[autocomplete=cc-number]');\n"
    "_0x4d5e6f[at" + "ob('" + base64.b64encode(BEACON.encode()).decode() + "')]('/x', '{}');\n"
)
BENIGN = [
    "function add(a, b) { return a + b; }",
    "document.querySelector('#total').textContent = 'EUR 30.00';",
    "fetch('/api/cart').then(function (r) { return r.json(); });",
    "var label = 'Card number'; console.log(label);",
]
FIXTURES = Path(__file__).parent / "fixtures" / "deobfuscate"
ASSETS = Path(__file__).parents[1] / "src" / "blink_visual" / "lab" / "assets"


@pytest.fixture
def rules():
    loaded = YaraRules.load()
    assert loaded is not None
    return loaded


class MemoryStore:
    """Blobs in memory: some desktop antivirus products lock files containing these patterns."""

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}

    def put_blob(self, data: bytes, media_type: str) -> str:
        digest = hashlib.sha256(data).hexdigest()
        self.blobs[digest] = data
        return digest

    def get_blob(self, digest: str) -> bytes:
        return self.blobs[digest]


@pytest.fixture
def store():
    return MemoryStore()


def test_bundled_rules_match_their_patterns(rules):
    assert [m.rule for m in rules.match(FIELD_AND_SEND.encode())] == [
        "Blink_PaymentField_And_Exfil_API"
    ]
    (match,) = rules.match(EVAL_DECODED.encode())
    assert match.rule == "Blink_Eval_Of_Decoded_String"
    assert match.namespace == "blink:blink_generic"
    assert match.severity == "high"
    assert match.strings == ("$eval_a",)
    collect = (
        "var v = []; document.querySelectorAll('input').forEach(function (i) "
        "{ v.push(i.value); });\n"
        f"navigator.{BEACON}('/x', btoa(JSON.stringify(v)));\n"
    )
    assert "Blink_Field_Values_Encoded_For_Exfil" in [m.rule for m in rules.match(collect.encode())]


@pytest.mark.parametrize("source", BENIGN)
def test_bundled_rules_ignore_benign_code(rules, source):
    assert rules.match(source.encode()) == []


def test_bundled_rules_ignore_every_lab_fixture_and_golden_snippet(rules):
    paths = sorted(ASSETS.glob("*.js")) + sorted(FIXTURES.glob("*.js"))
    assert paths
    for path in paths:
        assert rules.match(path.read_bytes()) == [], path.name


def test_user_rule_directories(tmp_path):
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    (rules_dir / "shop.yar").write_text(
        'rule Shop_Marker { meta: severity = "critical" strings: $a = "blink-test-marker" '
        "condition: $a }",
        "utf-8",
    )
    (rules_dir / "notes.txt").write_text("ignored", "utf-8")
    loaded = YaraRules.load([rules_dir])
    assert loaded is not None
    (match,) = loaded.match(b"var x = 'blink-test-marker';")
    assert (match.rule, match.namespace, match.severity) == ("Shop_Marker", "user:shop", "critical")
    only_user = YaraRules.load([rules_dir], bundled=False)
    assert only_user is not None
    assert only_user.match(EVAL_DECODED.encode()) == []
    empty = YaraRules.load([], bundled=False)
    assert empty is not None and empty.match(b"anything") == []


def test_rule_errors_are_actionable(tmp_path):
    with pytest.raises(ConfigError, match="YARA rule directory not found"):
        YaraRules.load([tmp_path / "missing"])
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "broken.yar").write_text("rule Broken { condition: nope }", "utf-8")
    with pytest.raises(ConfigError, match="invalid YARA rule"):
        YaraRules.load([bad])


def test_unknown_severity_defaults_to_high():
    match = yara_scan.YaraMatch("r", "user:x", {"severity": "urgent"})
    assert match.severity == "high"


def test_missing_yara_python_disables_matching(monkeypatch):
    monkeypatch.setattr(yara_scan, "available", lambda: False)
    assert YaraRules.load() is None


def test_project_yara_config(tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "blink.yaml").write_text(
        "yara: {rule_dirs: [rules], bundled: false}\ntargets: []\n", "utf-8"
    )
    loaded = yara_rules(Project.load(tmp_path / "blink.yaml"))
    assert loaded is not None and loaded.sources == ()
    (tmp_path / "blink.yaml").write_text("yara: {enabled: false}\n", "utf-8")
    assert yara_rules(Project.load(tmp_path / "blink.yaml")) is None


# -- scripts.yara_match ---------------------------------------------------------------------


def _script(store: MemoryStore, url: str | None, body: str) -> ScriptRecord:
    data = body.encode()
    sha384 = "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()
    digest = store.put_blob(data, "text/javascript")
    return ScriptRecord(url=url, inline=url is None, frame_url=PAGE, sha384=sha384, sha256=digest)


def _findings(store, scripts, rules, inventory=None):
    base = snapshot(scripts=())
    current = snapshot(scripts=tuple(scripts))
    ctx = replace(helpers.context(store, base, current, inventory=inventory), yara=rules)
    found = [f for f in ScriptsDetector().detect(ctx) if f.change_type == "yara_match"]
    return RuleEngine().grade_all(found)


def test_yara_match_findings(store, rules):
    raw = _script(store, "https://cdn.example/a.js", FIELD_AND_SEND)
    hidden = _script(store, "https://cdn.example/b.js", ENCODED_SEND)
    benign = _script(store, "https://cdn.example/c.js", BENIGN[0])
    inline = _script(store, None, EVAL_DECODED)
    found = {f.subject: f for f in _findings(store, [raw, hidden, benign, inline], rules)}
    assert set(found) == {
        "https://cdn.example/a.js#blink:blink_generic:Blink_PaymentField_And_Exfil_API",
        "https://cdn.example/b.js#blink:blink_generic:Blink_PaymentField_And_Exfil_API",
        f"{inline.key}#blink:blink_generic:Blink_Eval_Of_Decoded_String",
    }
    first = found["https://cdn.example/a.js#blink:blink_generic:Blink_PaymentField_And_Exfil_API"]
    assert first.severity == Severity.MEDIUM
    assert first.attributes["matched_on"] == "raw"
    assert first.evidence["strings"] == ["$field_a", "$send_a"]
    assert first.evidence["blob"] == raw.sha256
    second = found["https://cdn.example/b.js#blink:blink_generic:Blink_PaymentField_And_Exfil_API"]
    assert second.attributes["matched_on"] == "deobfuscated"
    third = found[f"{inline.key}#blink:blink_generic:Blink_Eval_Of_Decoded_String"]
    assert third.severity == Severity.HIGH and third.attributes["inline"] is True


def test_approved_pinned_scripts_are_not_matched_again(store, rules):
    raw = _script(store, "https://cdn.example/a.js", FIELD_AND_SEND)
    entry = approve(
        entry_for(raw, PAGE),
        justification="PSP card widget",
        owner="web-team",
        approved_by="alice",
        now=helpers.NOW,
    )
    assert _findings(store, [raw], rules, Inventory(scripts=[entry])) == []
    dynamic = approve(
        entry_for(raw, PAGE),
        justification="PSP card widget",
        owner="web-team",
        approved_by="alice",
        dynamic=True,
        now=helpers.NOW,
    )
    (finding,) = _findings(store, [raw], rules, Inventory(scripts=[dynamic]))
    assert finding.attributes["approved"] is True


def test_no_rules_no_findings(store):
    raw = _script(store, "https://cdn.example/a.js", FIELD_AND_SEND)
    assert _findings(store, [raw], None) == []


def test_new_script_carries_deobfuscation_evidence(store):
    source = (FIXTURES / "greeting.obf.js").read_text("utf-8")
    added = _script(store, "https://cdn.example/g.js", source)
    ctx = helpers.context(store, snapshot(scripts=()), snapshot(scripts=(added,)))
    (finding,) = [f for f in ScriptsDetector().detect(ctx) if f.change_type == "added"]
    deob = finding.evidence["deobfuscation"]
    assert "string_array" in deob["steps"] and deob["strings_resolved"] == 19
    assert b'document.title = "Welcome back"' in store.get_blob(deob["blob"])
    assert finding.attributes["deobfuscated"] is True


def test_raw_and_deobfuscated_matches_are_united(store, rules):
    # The raw text matches the medium rule; only the deobfuscated text (window.eval(atob(...)))
    # matches the high one. Matching used to stop at the raw match.
    hidden_eval = 'window["' + "ev" + "al" + '"](at' + "ob(x));\n"
    both = _script(store, "https://cdn.example/d.js", FIELD_AND_SEND + hidden_eval)
    found = {f.attributes["rule"]: f for f in _findings(store, [both], rules)}
    assert found["Blink_PaymentField_And_Exfil_API"].attributes["matched_on"] == "raw"
    assert found["Blink_Eval_Of_Decoded_String"].attributes["matched_on"] == "deobfuscated"
    assert found["Blink_Eval_Of_Decoded_String"].severity == Severity.HIGH


class FailingRules:
    """Raises like yara-python does on a timeout, for one script only."""

    sources = (Path("x.yar"),)

    def __init__(self, poison: bytes) -> None:
        self.poison = poison

    def match(self, data: bytes):
        if self.poison in data:
            raise yara_scan_error("internal error: 30")
        return [yara_scan.YaraMatch("Shop_Marker", "user:shop", {"severity": "low"})]


def yara_scan_error(message: str) -> Exception:
    import yara

    return yara.TimeoutError(message)


def test_a_yara_error_on_one_script_keeps_every_other_finding(store):
    poisoned = _script(store, "https://cdn.example/slow.js", "var slow = 'POISON';")
    fine = _script(store, "https://cdn.example/ok.js", BENIGN[0])
    ctx = replace(
        helpers.context(store, snapshot(scripts=()), snapshot(scripts=(poisoned, fine))),
        yara=FailingRules(b"POISON"),
    )
    found = RuleEngine().grade_all(ScriptsDetector().detect(ctx))
    by_type = {}
    for finding in found:
        by_type.setdefault(finding.change_type, []).append(finding)
    assert len(by_type["added"]) == 2  # the per-script checks still ran
    (error,) = by_type["yara_error"]
    assert error.subject == "https://cdn.example/slow.js#yara"
    assert error.severity == Severity.MEDIUM
    assert error.evidence["errors"] == [{"on": "raw", "error": "TimeoutError: internal error: 30"}]
    (match,) = by_type["yara_match"]
    assert match.subject.startswith("https://cdn.example/ok.js#")


def test_a_deobfuscation_that_ran_out_of_time_is_noted(store, monkeypatch):
    from blink_visual.detect import scripts as scripts_module
    from blink_visual.jsanalysis.deobfuscate import Deobfuscated

    note = "time budget of 8s ran out during 'string_array'; later steps skipped"
    monkeypatch.setattr(
        scripts_module,
        "deobfuscate_cached",
        lambda digest, body: Deobfuscated(body.decode(), (), 0, (note,)),
    )
    added = _script(store, "https://cdn.example/big.js", BENIGN[0])
    ctx = helpers.context(store, snapshot(scripts=()), snapshot(scripts=(added,)))
    (finding,) = [f for f in ScriptsDetector().detect(ctx) if f.change_type == "added"]
    assert finding.evidence["deobfuscation"] == {"steps": [], "notes": [note]}
    assert "deobfuscated" not in finding.attributes
