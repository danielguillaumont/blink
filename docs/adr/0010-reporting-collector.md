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

## Amendment (Phase 23, security review)

A review found the abuse controls could be bypassed or turned against the operator. Changes:

- **Retention and quota.** Rows not seen for `collect.window_days` are pruned, in batches of
  500 on every write, and the quota counts only rows in the window. Before, the quota counted
  every row ever stored, so it filled for good. Ids in page paths (digit runs, UUIDs, long hex
  strings and tokens) become `{id}`, so per-order pages such as
  `/checkout/order-received/1234/` roll up into one tuple. Past the quota, a report whose
  (kind, directive, origin) is new in the window still goes into a reserve of 10% more rows
  (at least 10), which is the hard cap. Quota and target rate-limit drops in the window raise
  a `rum.reports_dropped` finding (medium), so the operator isn't blind without knowing it.
- **Rate limits per report entry.** A request costs one token per entry (up to 100). Buckets
  may go up to 100 tokens into debt, so every entry is paid for. Clients are keyed by IPv4
  address or IPv6 /64. The target bucket is only charged for requests that parse.
  `X-Forwarded-For` is read by the app itself, only from `collect.trusted_proxies` (default
  `127.0.0.1`), and uvicorn's proxy-header handling is off.
- **No blocking I/O on the event loop.** Report writes run in a worker thread. Drop counters
  are kept in memory and flushed at most every 5 seconds and on shutdown, so readers can lag
  by that much. A locked store gives `503` (`store_busy`).
- **Bounded findings.** `rum.hash_mismatch` is one finding per script, with a sample of the
  reported hashes. Directives must be real CSP directives. Each change type yields at most 50
  findings per scan, plus one summary finding for the rest. The compliance report lists the
  top 25 scripts (not in the inventory first) and the top 25 destinations, with a count of
  the rest.
- **Normalization and reflection.** Target URLs, `allowed_origins` and reported pages are
  compared as lowercase origins without default ports. The `415` response no longer echoes
  the request's content type.
