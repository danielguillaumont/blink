# ADR 0009: Cloaking runs as a run-level pass; YARA ships in the capture extra

- **Status:** accepted
- **Date:** 2026-11-29
- **Phase:** 17

## Context

BUILD_PLAN_2X Phase 17 adds deobfuscation, YARA matching and a cloaking detector that
"diffs the snapshots across profiles in the same run".

- The detector protocol (`Detector.detect(ctx)`) compares **one** baseline with **one** current
  snapshot. Cross-profile divergence needs every profile's current snapshot of a run at once.
- `yara-python` is a native extension. The core install is meant to stay light.
- A YARA rule that matches an approved, reviewed script would raise the same finding on every
  scan.

## Decision

1. **Cloaking is a run-level pass**, `detect/cloaking.py:divergence_findings(target,
   {profile: snapshot})`, called by `scan()` after all of a target's profiles are captured. It is
   not in `DETECTORS`. Findings are graded by the same rule engine, use detector `cloaking`
   (added to the findings v2 schema enum), and are attributed to the first profile that received
   the divergent item, so their fingerprint stays stable. Baselines play no part, so a skimmer
   that was cloaked before the baseline is still found.
2. **Profiles gain `returning_visitor`**: one plain page load in the same browser context before
   the capture. Locale, timezone, user agent, viewport and per-profile proxy already existed.
   Everything stays within standard Playwright context options.
3. **YARA is in the `[capture]` extra** (scans already need it). Without it, matching is skipped
   and nothing fails. `jsbeautifier` (pure Python, small) is a core dependency, because
   deobfuscation also runs in the dashboard and the report.
4. **YARA scans every current script** (so new rules find old scripts), **except approved
   scripts with a pinned hash**, whose exact content was reviewed. Rule severity comes from
   `meta.severity` through the default rules.
5. **Deobfuscation never executes code.** The obfuscator.io rotation count comes from a small
   evaluator of the checksum expression (numbers, `+ - * /`, unary minus, `parseInt` of resolved
   strings), not from running the IIFE.

## Consequences

- `blink scan --profile X` (one profile) never reports cloaking. The docs say so.
- Sites that legitimately serve device-specific scripts approve them in the inventory, or list
  them in `cloaking.ignore`.
- Local antivirus products can lock files that contain YARA test patterns. The YARA unit tests
  use an in-memory store.
