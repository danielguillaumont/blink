# ADR 0010: The report collector shares the evidence store, keeps roll-ups only and reports both ways

- **Status:** accepted
- **Date:** 2026-11-29
- **Phase:** 18

## Context

BUILD_PLAN_2X Phase 18 adds `blink collect`, a Reporting API collector, and `blink csp
simulate`. Four details were open.

1. Where reports live, and how they reach the detectors.
2. Which reporting mechanism the snippet uses. `report-to` (Reporting API) is the standard, but
   it's batched and not universal. `report-uri` is deprecated but sent immediately and widely
   supported.
3. How `csp simulate` injects the policy without breaking journeys or the auth-header route.
4. What the end-to-end tests can rely on. The bundled headless Chromium sent `report-uri`
   reports at once, but in this environment it never delivered Reporting API uploads, even
   with `--short-reporting-delay`.

## Decision

1. **Same store, new tables** (`rum_reports`, `rum_dropped`, migration 3). One row per unique
   `(target, kind, directive, page, blocked, source, hash, disposition)` with a count and
   first/last seen. Raw reports are never stored. `blink scan` reads the last
   `collect.window_days` and produces `rum.*` findings with the profile `real-users`, graded by
   the rule engine (detector `rum` is added to the findings schema).
2. **The snippet emits both** `report-uri` and `report-to` with `Reporting-Endpoints`. Browsers
   that support the Reporting API ignore `report-uri`. Both formats are parsed.
3. **`csp simulate` uses Report-Only via a context route.** The route is installed through a new
   `Capturer.context_hooks` list before the auth-header route. The auth-header handler now
   calls `route.fallback()` instead of `route.continue_()`, so both run. A
   `securitypolicyviolation` listener, exposed with `expose_binding`, collects the violations.
   The page keeps working, so journeys complete.
4. **The e2e tests use `report-uri`** for the real-browser-to-findings test. Reporting API
   delivery and `csp-hash` are attempted in separate tests marked `xfail(strict=False)`, with
   the reason. The contract tests cover both formats with hand-written payloads.

## Consequences

- `blink collect` must run where the store is (or share it). It's documented with a Caddy
  front end.
- The collector has no authentication, by design. Its abuse controls are documented in the
  threat model.
- When a future Chromium delivers Reporting API uploads in tests, the xfail tests start
  passing without any code change.
