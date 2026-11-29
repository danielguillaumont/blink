# Detectors, findings and rules

`blink scan` captures each target/profile, loads its baseline snapshot and runs nine
detectors, then compares the target's profiles with each other (cloaking). Each detector reports *findings* (what changed, with evidence); the rule engine
then assigns a severity (`info < low < medium < high < critical`) and a "why it matters"
explanation. `--fail-on SEVERITY` (default `high`) sets the exit-code gate.

| Exit code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (or `--fail-on none`) |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Usage or configuration error, or a target/profile has no baseline |
| 3 | A capture failed (target unreachable or timed out) |

## Summary by PCI DSS requirement

| Detector | Finds | Requirement |
|---|---|---|
| Scripts and inventory | New, removed or changed scripts (external, inline, in frames); scripts not in the approved inventory; pinned-hash mismatches; static-analysis risk score (0–100) for skimmer patterns | 6.4.3, 11.6.1 |
| Headers and CSP | Removed or weakened `Content-Security-Policy` (`unsafe-inline`, wildcards), missing HSTS, framing and other security headers | 11.6.1 |
| Network | New destinations the page sends requests or beacons to | 11.6.1 |
| Payment form | Changed form `action`, new fields, hidden iframes, overlays | 11.6.1 |
| Data flow | A per-run test card typed into the form and found leaving the page (through base64, hex, URL-encoding, reversal); scripts reading payment fields; read-then-send correlation | 11.6.1 |
| Cloaking | Scripts, destinations or forms that only some profiles (device, locale, region) receive | 11.6.1 |
| Threat intel | Library files that don't match their published version, vulnerable libraries, newly registered or re-registered domains, IoC matches | 6.4.3, 11.6.1 |
| Real-user telemetry | CSP violation reports from customers' browsers (`blink collect`) | 11.6.1 |
| Visual | Pixel and structural changes in the payment region (the Blink 1.0 engine) | supporting |
| Schedule | Missed weekly evaluations and repeated capture failures | 11.6.1 |

Findings are deduplicated into alerts (open → acknowledged → resolved or accepted change) and
can be sent to Slack, Teams, webhooks, e-mail, syslog/CEF, Splunk, Elastic, OpenTelemetry or
JSONL ([operations](operations.md)). The detail per detector follows.

## Detectors

| Detector | Change types | Highlights |
|---|---|---|
| `scripts` | `added`, `inline_added`, `hash_changed`, `sri_missing`, `sri_mismatch`, `removed`, `yara_match` | Scripts are keyed by URL (external) or SHA-384 (inline). SRI is verified per the spec: only the strongest algorithm in `integrity` counts. New and changed scripts are [deobfuscated](obfuscation-and-cloaking.md) for the risk score and the dashboard; every script is matched against YARA rules (`yara_match`, severity from the rule's `meta.severity`). |
| `network` | `new_destination`, `destination_removed` | Destinations are origins (scheme, host, port). `sends_data` is true for non-GET requests, beacons, WebSockets and EventSource. Query strings are dropped from evidence. |
| `headers` | `csp_removed`, `csp_weakened`, `csp_weakness`, `csp_changed`, `csp_missing`, `header_removed`, `header_added`, `header_changed`, `header_missing` | CSP is parsed per directive. Nonces are normalized. *New* weaknesses (`unsafe-inline`, `unsafe-eval`, wildcard sources, no script policy) are `csp_weakened`; weaknesses already in the baseline are `csp_weakness`. Also HSTS, X-Frame-Options (or CSP `frame-ancestors`), X-Content-Type-Options, Referrer-Policy and Permissions-Policy. |
| `forms` | `action_changed`, `action_path_changed`, `method_changed`, `form_added`, `form_removed`, `input_added`, `iframe_added`, `iframe_removed` | Card-like fields: `autocomplete="cc-*"` or names such as `card`, `cvv`, `exp-date`. Flags forms and iframes that overlap the payment region, and hidden or off-screen iframes. |
| `dom` | `region_changed`, `region_missing` | A tree-edit summary of the normalized payment region: elements added, removed, attribute and text changes, and "sensitive" additions (script, iframe, form, input, object, embed). |
| `visual` | `region_changed` | The Blink 1.0 engine (`analyze_pixels`) on the masked payment-region screenshots, with the `visual:` threshold and minimum region size from `blink.yaml`. Evidence includes the 1.0 overlay and heatmap. Different sizes are compared on their overlap and flagged `resized`. |
| `tls` | `issuer_changed`, `certificate_changed`, `untrusted`, `expiring`, `tls_error` | HTTPS targets only. Expiry warns under 14 days. |
| `journey` | `step_failed` | A [journey](journeys.md) step failed, so the payment page wasn't reached or evaluated (high). The evidence names the step and URL and includes a screenshot of where it broke. The run exits 3, like any failed capture. |
| `dataflow` | `exfiltration`, `field_read`, `correlated` | With `dataflow: {enabled: true}`, Blink types a per-run canary into the payment form, hooks field reads and outgoing APIs, and searches every request and WebSocket frame for the canary through common encodings. A canary reaching an unapproved destination is critical; an unauthorized payment-field read is high. See [data-flow tracing](dataflow.md). |
| `cloaking` | `divergence` | Run-level, with two or more profiles: a script, form or iframe (high) or destination (medium) that only some profiles received in the same run. See [cloaking](obfuscation-and-cloaking.md#cloaking). |
| `intel` | `provenance_mismatch`, `vulnerable_library`, `new_domain`, `domain_changed`, `ioc_match` | From the local intel cache (`blink intel update`, `blink intel import`): library provenance, OSV advisories, RDAP domain age and ownership, IoC lists. Other findings gain `domain_age_days`, `domain_registrar`, `library` and `library_version` attributes for rules. See [threat intel](threat-intel.md). |
| `rum` | `new_destination`, `script_unknown`, `hash_mismatch` | From CSP reports that customers' browsers sent to `blink collect` (profile `real-users`). See [real-user telemetry](real-user-telemetry.md). |
| `inventory` | `unapproved`, `hash_mismatch` | Policy check against `blink.inventory.yaml` on every scan (see [inventory.md](inventory.md)). New, added and changed scripts also get a static `risk_score` (0–100). |

A detector that crashes produces a `blink.detector_failed` finding instead of hiding changes.

## Rules

Default rules ship in `src/blink_visual/rules/default_rules.yaml`. To override them, point
`rules:` in `blink.yaml` at your own file; its rules are evaluated first and the first match
wins.

```yaml
version: 1
rules:
  - id: acme.analytics-cdn
    detector: scripts
    change_type: added
    when:
      cross_origin: true
      has_sri: true
    severity: medium
    why: Our analytics vendor ships new scripts weekly, always with SRI.
```

Conditions match finding attributes by equality or with operators `eq`, `ne`, `gt`, `gte`,
`lt`, `lte`, `in`, `not_in` and `exists`. Unmatched findings default to `medium`.

## JSON report (schema v2)

`blink scan --json` prints a report that validates against
[`docs/schemas/findings-v2.schema.json`](schemas/findings-v2.schema.json). Every finding has a
stable `fingerprint` (target, profile, detector, change type, subject) used to deduplicate
alerts across runs, and a short `id` (its first 16 hex characters). `--output FILE` also writes
the report to a new file and never overwrites an existing one.

Schema v1 remains the `blink compare` report.

## Known limitations

- With several CSP policies in one response, the first definition of each directive is used.
- The DOM detector compares element order; moving an element is reported as one removal plus
  one addition.
