# Blink 2.0 threat model

This document describes what Blink protects, who attacks it, how, and which attacks Blink
detects. It covers two scopes: the **monitored payment page** (the merchant's checkout) and
**Blink itself** (its evidence, keys and dashboard).

## 1. Assets

| Asset | Why it matters |
|---|---|
| Cardholder data entered on the payment page (PAN, expiry, CVC, name, address) | The target of e-skimming. Blink never reads, stores or transmits it. |
| Integrity of the payment page: scripts, HTTP headers, forms, DOM and rendering | Tampering with any of these is how cardholder data is stolen. |
| The approved script inventory (`blink.inventory.yaml`) | The authoritative record for PCI DSS 6.4.3: what may run and why. |
| Baselines and snapshots (`.blink/objects`, SQLite index) | Define "known good"; an attacker who can rebaseline can hide a skimmer. |
| Run history ledger and its ed25519 signing key | Proves evaluations happened (11.6.1 "at least weekly") and were not edited. |
| Alert channels (webhook, SMTP, syslog, Sentinel) | How personnel learn about tampering. |
| Dashboard bearer token | Authorizes approvals, alert state changes and accepting changes. |

## 2. Adversaries

| Adversary | Capability | Typical goal |
|---|---|---|
| **Magecart groups** | Exploit CMS/e-commerce plugins, steal admin credentials, inject code into page templates or first-party JS bundles | Skim card data at scale, often cloaking from scanners |
| **Compromised third-party provider / CDN** | Modify a script that the merchant loads from a third-party origin (analytics, chat, tag manager, A/B testing) | Supply-chain injection across many merchants at once |
| **Malicious or careless insider** | Legitimate access to the code base, tag manager or CDN configuration | Add an unapproved script, weaken CSP, or approve a malicious change |
| **Attacker targeting Blink** | Access to the host running Blink, or to its network path | Suppress alerts, rebaseline to hide tampering, edit history |

## 3. Attack paths against the payment page

| # | Attack path | Example | Blink signal |
|---|---|---|---|
| A1 | **Script injection** (new first- or third-party script, or inline script) | `<script src="https://cdn-analytics.example/x.js">` added to the checkout template | `scripts` detector: script added, inline script added, unapproved script (inventory), static JS risk score |
| A2 | **Supply-chain script swap** | Content of an approved third-party script changes at the same URL | `scripts`: hash changed for same URL; SRI missing or mismatched; inventory expected-hash violation (critical) |
| A3 | **Form-action hijack** | `<form action>` changed to an attacker origin, or a second form/new card-like inputs added | `forms`: action origin changed, new inputs with `cc-*` autocomplete or card-like names, method change |
| A4 | **Overlay iframe / fake form** | A positioned iframe or div with a fake card form drawn over the real one | `forms`: new or hidden/off-screen iframe; `dom`: payment-region structure change; `visual`: pixel change in the payment region |
| A5 | **Header weakening** | CSP removed, `unsafe-inline`/`unsafe-eval`/wildcards added, HSTS or framing protection dropped | `headers`: directive-level CSP diff and policy checks for CSP, HSTS, XFO/`frame-ancestors`, XCTO, Referrer-Policy, Permissions-Policy |
| A6 | **New exfiltration destination** | A script starts posting or beaconing to a new origin, or opens a WebSocket | `network`: new destination origin; POST/beacon/WebSocket rated higher |
| A7 | **Certificate or hosting change** | TLS certificate issuer or fingerprint changes unexpectedly | `tls`: issuer/fingerprint change, imminent expiry |

## 4. Attack paths against Blink itself

| # | Attack path | Mitigation |
|---|---|---|
| B1 | Edit or delete run history to hide a missed evaluation or an alert | Hash-chained ledger with a signed chain head; `blink verify-ledger` detects modification, deletion and reordering (Phase 4) |
| B2 | Rebaseline or approve a malicious script silently | Approvals require justification, owner and approver; accepting a change is recorded in the ledger with who and why; the inventory lives in git where it is code-reviewed |
| B3 | Abuse the dashboard to change state | Binds to 127.0.0.1 by default; bearer token for every non-GET endpoint; CSRF protection; strict CSP on Blink's own pages (Phase 5) |
| B4 | Steal secrets from evidence | Cookie values, `Authorization` headers and other secrets are never stored in snapshots, logs or reports; HAR is scrubbed before storage |
| B5 | Malicious page content attacks the scanner | Headless Chromium sandbox, fresh browser context per capture, no stored state, capture timeouts and size limits, decompression-bomb guards on images |
| B7 | A page detects or tampers with Blink's data-flow hooks | Hooks keep native `toString`, and their log sits behind a random, non-enumerable property name per capture. The network layer, which a page can't see or change, is the ground truth for canary matches. A tampered log can only hide field-read attribution, not a canary leaving the browser |
| B8 | Canary tracing leaks data | Canary values are synthetic (Luhn-valid in the `411111` test range, `.invalid` e-mail domain). Request bodies are held in memory during the capture only; snapshots keep match descriptions, never values or bodies |
| B9 | Flood or poison the report collector (`blink collect`, the one internet-facing component; unauthenticated by design, since browsers can't authenticate reports) | 64 KB body cap enforced while reading; at most 100 report entries per request; token buckets per client (IPv4 address or IPv6 /64) and per target, charged per report entry, the target bucket only for requests that parse (`X-Forwarded-For` read only from `collect.trusted_proxies`, default loopback); strict parsing with known CSP directives only, 512-character fields, query-free URLs and ids in page paths rolled up as `{id}`; only configured targets and allowed page origins (normalized: lowercase host, no default port); roll-ups, never raw reports, pruned after `window_days`; a per-target quota with a 10% reserve for never-seen origins, and a `rum.reports_dropped` finding when the quota or the target's rate limit drops reports; drop counters in memory, database writes off the event loop; at most 50 findings per type per scan; fixed response messages, no reflection of request content. Forged reports for an allowed origin remain possible at the rate limit, and can fill the quota with tuples that look new, so `rum.*` findings are leads to verify |
| B10 | Poison or abuse the intel cache: a malicious IoC feed, a hostile RDAP or OSV response, or a redirect to plain HTTP | Only `blink intel update` uses the network; scans read the cache. HTTPS is required for every source and redirect (HTTP only to loopback); responses are capped at 20 MB and parsed strictly; IoC imports are counted, typed and attributed to a named source (`--replace` drops a bad one). The cache is not evidence and can be deleted and rebuilt. A false IoC can raise a critical finding but never suppresses one |
| B11 | Forge or alter an evidence bundle after export | Every file is listed with its SHA-256 in a manifest signed with the ledger key (domain-separated message); verify rejects changed, missing and added files; verify against a pinned `--public-key`, not the copy inside the bundle; the ledger excerpt and its signed head are checked too, and export itself is recorded in the ledger |
| B12 | `blink explain` leaks data to a third party, or a hostile script manipulates the AI summary | Opt-in command behind the `[ai]` extra; one function builds the payload and the redactor runs over all of it (cookies, auth, secrets, non-security headers, query strings, canary shapes, card numbers, e-mails), `--dry-run` shows it; the key comes from the environment; the system prompt marks the finding as untrusted data; the answer is advisory and never changes severity, alerts or rules; the ledger keeps a hash of each payload sent |
| B13 | Use the MCP server to change state or pull secrets | Every tool is read-only (and annotated so); stdio only, no listener; tools never return evidence blobs, and snapshots hold no cookies or auth headers |
| B6 | Steal the ledger signing key | Key file written with 0600 permissions under `.blink/`, which is git-ignored; the public key is pinned outside the host (`blink verify-ledger --public-key`); Blink refuses to re-key a non-empty ledger silently. Key rotation is not yet automated (see `docs/progress.md`) |

## 5. What Blink covers and what it does not

**Covered**

- Changes visible to a scripted Chromium browser loading the page: script inventory and
  content hashes, SRI, network destinations, security headers, forms and iframes, payment
  region DOM structure and rendering, TLS certificate identity.
- An approved inventory with justifications and owners, and evidence that evaluations
  happened at least weekly, with alerts and their resolution.

**Not covered (honest limitations)**

- **Cloaking, partly.** Since 2.2, a profile matrix (user agent, viewport, locale, timezone,
  returning visitor, per-profile proxy) and cross-profile divergence catch skimmers served only
  to some of those profiles. Skimmers that activate for logged-in users, at certain times, for a
  random share of visitors or after a delay can still evade an agentless scanner. Mitigation:
  rotate schedules, and collect CSP reports from real users with `blink collect` (2.3).
- **Real-time protection.** Blink is periodic. It detects tampering after the fact; it does
  not block a script in a customer's browser.
- **Server-side compromise** that does not change what the browser receives (for example,
  a backdoor in the payment processor integration).
- **Malware on customer devices** (browser extensions, infostealers).
- **Compliance.** Blink *supports* evidence for PCI DSS 6.4.3 and 11.6.1. It does not make a
  merchant compliant and is not an assessor's attestation.

## 6. Safety of Blink's own test lab

The lab triggers detection signals, not theft. Under the amended rules (`BUILD_PLAN_2X.md`
section 4), one fixture may read the card field but discards the value at once; fixtures that
send data send only constants, or the per-run test canary the harness passes in, and never a
form value; no fixture both reads and sends. Payloads go only to localhost sinks, card numbers
are published test numbers or `411111` canaries, and the lab binds to 127.0.0.1.
