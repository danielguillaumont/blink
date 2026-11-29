# Architecture

Everything runs on infrastructure you control and binds to loopback by default. The only
component meant to face the internet is the CSP report collector (`blink collect`), behind a
TLS proxy. The reasoning behind each choice is in the [design decisions](adr/0001-pivot-to-payment-page-integrity.md)
(ADRs) and the [case study](case-study.md); what the design defends against is in the
[threat model](threat-model.md).

```mermaid
flowchart LR
    subgraph Host["Your infrastructure (loopback by default)"]
        D["blink daemon<br/>APScheduler: interval/cron,<br/>retries, missed-run checks"]
        C["Capture engine<br/>headless Chromium (Playwright)<br/>journeys, canaries, scripts, headers,<br/>DOM, HAR, screenshot"]
        DET["Detectors + rule engine<br/>scripts · inventory · headers/CSP · network<br/>forms · visual · data flow · cloaking · intel"]
        S[("Evidence store<br/>SQLite + content-addressed blobs")]
        L[("Ledger<br/>hash chain + ed25519 head")]
        A["Alert manager<br/>dedupe · state machine"]
        W["blink serve<br/>dashboard + JSON API"]
        R["blink report<br/>HTML · PDF · signed JSON"]
    end
    P["Payment page<br/>(production or staging)"]
    SINKS["Slack · Teams · webhook · e-mail<br/>syslog/CEF · Splunk · Elastic · OTLP"]
    INV["blink.inventory.yaml<br/>(in git)"]
    CI["GitHub Action<br/>blink scan --fail-on high"]

    D --> C --> P
    C --> S
    S --> DET
    INV --> DET
    DET --> A --> SINKS
    DET --> S
    A --> L
    S --> L
    S --> W
    L --> W
    S --> R
    L --> R
    CI --> C
```

## The pieces

| Component | Code | Doc |
|---|---|---|
| Capture engine (Playwright, profiles, journeys, canaries) | `src/blink_visual/capture/`, `journey/`, `dataflow/` | [Journeys](journeys.md), [data-flow tracing](dataflow.md) |
| Detectors and the YAML rule engine | `src/blink_visual/detect/`, `rules/` | [Detectors](detectors.md) |
| Static JS analysis (tree-sitter, deobfuscation, risk score, YARA) | `src/blink_visual/jsanalysis/` | [Inventory](inventory.md), [deobfuscation and cloaking](obfuscation-and-cloaking.md) |
| Threat intel cache (jsDelivr, OSV, RDAP, IoCs) | `src/blink_visual/intel/` | [Threat intel](threat-intel.md) |
| Real-user CSP collector | `src/blink_visual/rum/` | [Real-user telemetry](real-user-telemetry.md) |
| Evidence store and ledger | `src/blink_visual/store/` | [Operations](operations.md), [evidence bundles](evidence.md) |
| Alerts and sinks | `src/blink_visual/alerts/` | [Operations](operations.md) |
| Dashboard and API (FastAPI) | `src/blink_visual/server/` | [Dashboard](dashboard.md) |
| Signed audit report | `src/blink_visual/report/` | [Audit report](report.md) |
| Blink 1.0 visual engine | `compare.py`, `analysis.py`, `render.py` | [Visual comparison](visual-compare.md) |
