# Case study: building Blink

A short account of the problem, the design, the trade-offs and the numbers, written for a
reader who wants to know how the engineering decisions were made.

## The problem

Web skimming (Magecart) is a few lines of JavaScript on a checkout page that copy the card
number as the customer types it and send it somewhere else. It usually arrives through the
supply chain: a compromised tag manager, a hijacked CDN library, a stolen CMS password. The
page keeps working, the server never sees the script, and the merchant finds out weeks later
from a card brand.

PCI DSS v4.0 turned this into two requirements that every merchant with a payment page now
has to evidence: an authorised, justified inventory of payment-page scripts with an integrity
check for each (6.4.3), and detection of unauthorised changes to those scripts and the
security headers at least weekly (11.6.1). The commercial products that do this are good
and expensive, and there was no small, self-hosted tool that an engineer could read in an
afternoon and a QSA could accept as evidence.

Blink started as a visual diff tool (1.0, `blink compare`) and was rebuilt around that
problem.

## The design

```text
blink daemon ─► capture (headless Chromium) ─► snapshot ─► detectors + rules ─► alerts ─► sinks
                   │                               │                              │
                   └─ every script, header,        └─ evidence store (SQLite +    └─ ledger
                      form, request, DOM,             content-addressed blobs)       (hash chain,
                      screenshot; canary data                                         ed25519 head)
                      flow; per-profile
```

- **Capture like a customer.** Each scan loads the real page in Chromium per *profile*
  (desktop, mobile, locale, proxy) and records every script (with SHA-256/384 and SRI),
  header, form, frame, request, the normalised DOM and a screenshot of the payment region.
  A *journey* can walk product → cart → checkout without ever submitting.
- **Compare against a baseline you approved.** Detectors are small and independent (scripts,
  inventory, headers/CSP, network, forms, DOM, visual, data flow, cloaking, threat intel,
  real-user telemetry). Each produces facts. A YAML **rule engine** grades them, so severity
  policy is reviewable configuration, not code.
- **Trace the data, not just the code.** In a canary run, Blink fills the card form with
  per-run, Luhn-valid test values from a reserved range. It then searches every outgoing
  request and WebSocket frame for them, through URL-encoding, nested base64, hex, escapes,
  reversal and character shifts. "A script sent a base64-encoded test card to a domain registered nine days
  ago" is a finding nobody has to interpret.
- **Make the evidence hard to argue with.** Every run, approval and decision goes into a
  hash-chained ledger with an ed25519-signed head. Reports and forensic bundles are signed
  with the same key and verify offline. A signature proves origin only against a public key
  the recipient got out of band, so a bundle checked only against the key it carries is
  reported as `UNPINNED`, not `OK`.
- **Fit into what teams already run.** The CLI gates CI (`blink scan --fail-on high`), and
  the daemon schedules scans and alerts Slack, Teams, e-mail, syslog/CEF, Splunk, Elastic or
  OpenTelemetry. The dashboard binds to loopback. The only internet-facing piece is the CSP
  report collector, which is rate-limited and stores roll-ups, never raw reports.

## Trade-offs

| Decision | Chosen | Given up | Why |
|---|---|---|---|
| Where to look | Synthetic browser scans | In-page agent on real users | No code in the merchant's revenue path, nothing to break checkout. Real-user CSP reports (`blink collect`) partly close the gap |
| Detection or prevention | Detection plus CSP tooling | Blocking or a proxy | A blocking proxy is a liability on the payment path. `blink suggest-csp` and `blink csp simulate` get the same outcome through the browser's own enforcement |
| Noise control | Learned volatility (`--learn`) that masks values, never structure | Fully automatic "ignore what changes" | A rule that learned to ignore a script's URL would also ignore the skimmer. Learning can't touch `src`, `integrity` or form actions |
| Severity | Declarative rules over facts | Hard-coded scores | Merchants disagree about severity. Rules are versioned, testable and explainable in the finding's "why" |
| Obfuscated code | Static deobfuscation (string-array unrolling, `atob` folding) | Executing the script | Running attacker code to read it is exactly the wrong reflex |
| Threat intel | An offline cache filled by one command | Live lookups during scans | Scans stay deterministic and make no third-party calls |
| AI | Advisory `explain`, redact-first, opt-in | AI-graded severity | Model verdicts can be wrong or manipulated by the script under review, so they never change state |
| Storage | SQLite and content-addressed blobs | A database server | One file to back up. Fits a single host, which is the target deployment |

Safety was a design constraint, not an afterthought. The lab ships deliberately tampered
scenarios, but no fixture is a functional skimmer. Scripts that read a field discard the
value, scripts that send data send only constants or harness-supplied canaries, and no script
does both.

## The numbers

The [evaluation harness](benchmarks.md) runs every lab scenario against both profiles in
three configurations and is part of CI.

Each configuration ran every scenario five times, one scan of both profiles per run:

- **Detection:** 85 of 85 attack runs flagged, and all 85 reached the `high` paging gate. The
  result is the same with the hand-tuned target and with a bare target baselined by
  `--learn 3` and no hand-written rules.
- **False positives:** 0 of 10 benign runs (`clean`, `noise_only`) in both configurations.
  The same bare page with a plain baseline raised a low-severity `dom.region_changed` on 10
  of 10, from rotating tokens and timestamps. That's the noise learning exists to remove.
- **Time to detect:** a median of 5.3 s from the change appearing to the recorded finding,
  95th percentile 5.5 s. That covers two Chromium page loads and the data-flow observation
  window. In production, add the schedule interval.
- **Caveat:** these are Blink's own scenarios, so the numbers guard against regressions and
  don't measure recall on unseen attacks.

The rest of the engineering:

- **Phases:** 0–7 for 2.0 and 13–21 for 2.x, one branch and one PR per phase, each with
  acceptance criteria proven by named tests.
- **Code:** about 20k lines of typed Python (strict mypy on new code) and about 11k lines of
  tests. CI runs on Linux and Windows across Python 3.11 and 3.12, with bandit, pip-audit,
  CodeQL and a Docker demo smoke test.
- **Releases:** v2.0.0 through v2.6.0, each reproducible from a tag, with a CycloneDX SBOM and
  container build provenance.

## What I'd do next

- Key rotation for the ledger (documented as a gap today).
- Microsoft Sentinel output (built to a design, waiting on a cloud subscription to test).
- A larger, independent attack corpus for the evaluation. The lab scenarios are Blink's own
  test set, so they measure regressions, not real-world recall.
