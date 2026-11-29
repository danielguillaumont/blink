# ADR 0008: Canary tracing uses Playwright's network events, opt-in per target, correlated by source

- **Status:** accepted
- **Date:** 2026-11-29
- **Phase:** 16

## Context

BUILD_PLAN_2X Phase 16 adds runtime instrumentation, network-layer capture of request bodies,
a canary matcher and three detectors. Four details were open.

1. The plan names CDP `Network.requestWillBeSent` / `Fetch` for bodies. A CDP session attached
   to the page doesn't see requests from out-of-process (cross-origin) iframes.
2. Autofilling the payment form changes the screenshots and the request log, so baselines
   captured without it would no longer compare cleanly.
3. The `correlated_read_and_beacon` scenario uses **two separate scripts** (the safety rules
   forbid one fixture that both reads and sends), while the plan defines `dataflow.correlated`
   as "a field read and a new destination from the same script".
4. The lab must send a canary-shaped value that matches the run's canary, but a fixture may only
   send a constant or a value the harness passes through a lab query parameter.

## Decision

1. **Network layer: Playwright's context-level `request` events and the WebSocket `framesent`
   event.** Both are driven by CDP under the hood and cover every frame, including OOPIFs. CDP
   `requestWillBeSent` is still used for initiator stacks, as before.
2. **`dataflow.enabled` defaults to false.** `blink init` writes `enabled: true` for new
   projects, and the docs say to re-baseline after turning it on.
3. **Correlation is by source.** That's the exact script URL for first-party and inline code, and
   the origin for third-party code. Real skimmer kits split loading, reading and exfiltration
   across files on one host, so "same script" would miss them.
4. **The harness owns the canary.** `Capturer.canary_factory` makes each capture's canary (tests
   replace it), and the lab receives the PAN via `POST /__admin/scenario?canary=...`. The lab
   accepts only 16-digit, Luhn-valid numbers in Blink's `411111` canary range.

## Consequences

- Bodies exist only in memory during a capture. Snapshots keep match descriptions and transform
  chains, never values.
- A third-party host that serves both a legitimate field reader and an unrelated beacon can raise
  `correlated` when the beacon's destination is new. Approving the reader
  (`--reads-payment-fields`) or the destination clears it.
- Existing targets keep their v2.1 behaviour until dataflow is enabled.
