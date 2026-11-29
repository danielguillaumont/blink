# ADR 0007: Learned rules live in their own file and apply at comparison time

- **Status:** accepted
- **Date:** 2026-11-29
- **Phase:** 15

## Context

BUILD_PLAN_2X Phase 15 adds `blink baseline --learn N`: capture N times and turn whatever
*differs between* the captures into volatility rules, written to `blink.learned.yaml`. Three
questions were open: where the rules live, when they apply, and how a rotating inline script
(a nonce in its body) can be "masked" when inline scripts are identified by their hash.

## Decision

1. **A separate, reviewable file.** `blink.learned.yaml` (configurable with `learned:`) holds
   one entry per target. `blink.yaml` is never rewritten, so hand-written rules and comments
   survive, and re-learning a target replaces only that target's entry. Learning always captures
   with `blink.yaml`'s own rules, so it sees every volatile value again.
2. **DOM rules are merged into the target's `normalize` when the project loads.** New captures
   are normalized with them. Detectors that compare stored DOMs (the DOM detector) re-apply the
   learned rules to both sides, so a baseline captured *before* learning still compares cleanly.
3. **URL, inline-script and visual rules apply when two snapshots are compared.**
   `canonical_snapshot()` masks learned query values in script and request URLs and gives every
   variant of a learned rotating inline script one synthetic SHA-384
   (`sha384(VOLATILE + template)`), so the scripts and inventory detectors see one stable script.
   The real content hash and blob stay in the store as evidence. Visual masks are painted on both
   screenshots before the 1.0 pixel engine runs, as the hand-written `masks` are at capture.
4. **Structure is never learned.** Anything present in only some captures, URL changes of
   scripts, frames and form actions, and inline scripts that change beyond token-like substrings
   are listed under `structural:` and left visible. A template's holes match only short
   token-like strings (`[A-Za-z0-9+/=_\-.:]{1,128}`), so new code can't hide in one.

## Consequences

- An approval of a learned rotating inline script is an approval of its template. The inventory
  shows the synthetic hash, and `blink.learned.yaml` holds the template the approver reviewed.
- An attacker's change present in *every* learning capture is in the baseline, as with any
  baseline. The inventory still flags it as unapproved on every scan.
- The 1.0 engine is unchanged; learned visual masks are applied before it is called.
