<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="blink. See what changed." width="380">
  </picture>
</p>

<p align="center">
  <a href="https://danielguillaumont.github.io/blink/"><strong>See it in action</strong></a>: replays of real scans, a card traced out of the page, and a signed audit report
  &nbsp;·&nbsp; <a href="https://danielguillaumont.github.io/blink/docs/">Documentation</a>
</p>

# Blink

**See what changed on your payment page.** Blink is a self-hosted monitor for e-commerce
checkout pages. It loads the page the way a customer's browser does, catches Magecart-style
skimmers and other tampering, and produces the signed evidence a PCI DSS assessor asks for
under requirements **6.4.3** (script management) and **11.6.1** (change and tamper detection).

[![CI](https://github.com/danielguillaumont/blink/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/blink/actions/workflows/ci.yml) [![CodeQL](https://github.com/danielguillaumont/blink/actions/workflows/codeql.yml/badge.svg)](https://github.com/danielguillaumont/blink/actions/workflows/codeql.yml) [![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)](https://www.python.org/) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## At a glance

- **What it does:** scans a checkout in headless Chromium, inventories and hashes every script, checks headers and CSP, the payment form, network destinations and the rendered page, and alerts when anything changes.
- **Who it's for:** merchants and security or DevSecOps teams that must detect e-skimming and evidence PCI DSS 6.4.3 and 11.6.1 on infrastructure they control.
- **Catches the theft itself:** a per-run canary test card is typed into the form and traced out of the page, through base64, hex, URL-encoding and WebSockets ([data-flow tracing](docs/dataflow.md)).
- **Evidence that verifies offline:** every run, approval and decision goes into a hash-chained, ed25519-signed ledger; reports and forensic bundles are signed with the same key.
- **More than one browser's view:** CSP violation reports from real customers, threat-intel enrichment (library provenance, OSV, domain age, IoCs, YARA) and cloaking detection across device and locale profiles.
- **Measured:** 85/85 lab attacks detected with 0/10 false positives ([benchmarks](docs/benchmarks.md)); on an unmodified WordPress + WooCommerce store, 12/12 tamper scans detected and 0/3 clean scans flagged ([real-world validation](docs/realworld-validation.md)).

![Blink catching a script that sends a base64-encoded test card to a new destination](assets/canary-demo.gif)

A CDN script on the checkout starts sending card data, base64-encoded, to an origin the page has
never talked to. On the next scan Blink types a Luhn-valid canary from a reserved test range into
the form, finds it in the outgoing request after decoding, and raises a **critical**
`dataflow.exfiltration` finding that names the script, the destination and the encoding. Recorded
from a real run against the bundled loopback lab; no real card data is involved
([how canary tracing works](docs/dataflow.md)).

**Tech stack:** Python 3.11+ · Playwright (headless Chromium) · FastAPI · APScheduler · SQLite ·
pydantic v2 · tree-sitter · YARA · `cryptography` (ed25519) · Prometheus · Docker · mkdocs-material.

## 60-second demo

Requires Docker. Everything runs on `127.0.0.1`: a deliberately tamperable lab shop, the
scheduler and the dashboard.

```bash
git clone https://github.com/danielguillaumont/blink.git && cd blink
docker compose up -d --build --wait               # lab shop, daemon (scans every minute), dashboard
docker compose exec serve cat /data/.blink/blink.token   # copy the dashboard token
```

1. Open <http://127.0.0.1:8765>, paste the token and look at the clean **Targets** and
   **Inventory**.
2. Inject a third-party script: `docker compose exec lab blink lab --scenario new_third_party_script`.
   Within a minute **Alerts** shows a high-severity alert for a new cross-origin script without
   SRI that isn't in the inventory, with its risk score and screenshots. Acknowledge it.
3. Make a CDN script send card data: `docker compose exec lab blink lab --scenario canary_beacon_base64`.
   The next scan raises a **critical** `dataflow.exfiltration` alert, and the **Data flow** tab
   shows the sending script, the destination and the encoding.
4. `docker compose exec serve blink report --out /data/report` writes the signed audit report
   (HTML, PDF and `report.json`).

`docker compose down -v` removes everything. The same flow runs in CI on every change
([`scripts/demo_smoke.sh`](scripts/demo_smoke.sh)).

## What it checks

Scripts and the approved inventory · security headers and CSP · network destinations · the
payment form · card data flow · cloaking · threat intel · real-user CSP reports · TLS · the
rendered payment region · missed schedules. Each finding carries a severity and a "why it
matters", is deduplicated into an alert, and can go to Slack, Teams, webhooks, e-mail,
syslog/CEF, Splunk, Elastic, OpenTelemetry or JSONL.
[Detector reference and PCI DSS mapping](docs/detectors.md) ·
[how Blink compares with other approaches](docs/comparison.md).

<!-- benchmarks:start -->
Measured by the [evaluation harness](docs/benchmarks.md) on every lab scenario × 2 profiles, 5 runs each (2026-11-30):

| Configuration | Detection | Alerted at `high` | False positives | Time to detect (median / p95) | Scan, 2 profiles (median) |
|---|---|---|---|---|---|
| Hand-tuned target | 100.0% (85/85) | 100.0% | 0.0% (0/10) | 5.8 s / 8.0 s | 5.8 s |
| Bare target + `--learn 3` | 100.0% (85/85) | 100.0% | 0.0% (0/10) | 5.6 s / 6.0 s | 5.6 s |
| Bare target, plain baseline | not measured | n/a | 100.0% (10/10) | n/a | 5.5 s |
<!-- benchmarks:end -->

Against a real store (unmodified WordPress 7.1 + WooCommerce 11.3 + Storefront on loopback):
4 tamper scenarios × 3 scans, all detected; 3 scans of the clean store, no false positives;
median 18–20 s per two-profile scan
([real-world validation](docs/realworld-validation.md)). The lab numbers come from a lab
written to be tested; [read them honestly](docs/benchmarks.md#reading-these-numbers-honestly).

## Project highlights

For engineers who want to look under the hood:

```mermaid
flowchart LR
    D[blink daemon / CI] --> C["Capture<br/>headless Chromium, canaries"] --> P[Payment page]
    C --> S[("Evidence store<br/>SQLite + blobs")] --> DET["Detectors +<br/>YAML rules"]
    DET --> A[Alerts] --> K["Slack · SIEM · OTLP"]
    A --> L[("Signed ledger")]
    S --> R["Dashboard · signed report"]
    L --> R
```

- **Architecture:** capture → detectors and a YAML rule engine → alerts and sinks, over a
  content-addressed evidence store and a signed ledger ([full diagram and module map](docs/architecture.md)).
- **Tests:** 1,052 tests (pytest and Hypothesis) with 93.7% statement and branch coverage, measured on
  2026-11-30. CI runs them on Ubuntu (Python 3.11 and 3.12) and Windows (browser tests on Linux
  only). Browser tests drive the real lab in Chromium, and the 1.0 `blink compare` output is
  pinned by a byte-for-byte golden test.
- **CI on every pull request** ([ci.yml](.github/workflows/ci.yml)): ruff, strict mypy on
  new code, bandit, pip-audit, [CodeQL](.github/workflows/codeql.yml), the evaluation harness
  (fails on any missed attack or false positive), the Docker compose demo end to end, a clean
  `pipx` install of the built wheel and a strict docs build.
- **Release pipeline** ([release.yml](.github/workflows/release.yml)): a version tag builds the
  wheel and sdist, a CycloneDX SBOM and a pip-audit report, publishes the GitHub release, and
  pushes a non-root container image to GHCR with build provenance and an SBOM attestation.
  PyPI Trusted Publishing (OIDC, no stored tokens) is wired in [pypi.yml](.github/workflows/pypi.yml).
- **Design record:** [12 ADRs](docs/adr/), a [threat model](docs/threat-model.md) covering
  attacks on the payment page and on Blink itself, a [fresh-eyes review](docs/review-2026-11.md)
  (40 findings: 36 fixed with tests, 4 left with reasons) and a [case study](docs/case-study.md).
- **Secure by default:** dashboard and lab bind to `127.0.0.1`, the API needs a token, and
  snapshots, logs and reports never store cookie values, `Authorization` headers or secrets
  ([dashboard security model](docs/dashboard.md#security-model)).

## Install

```bash
pipx install "blink-checkout[capture,server] @ git+https://github.com/danielguillaumont/blink@v2.6.0"
blink doctor                                           # prints the exact fix for anything missing
blink init --url https://staging.example.com/checkout  # blink.yaml, ledger key, dashboard token
blink baseline --learn && blink inventory --sync       # learn rotating values, draft the inventory
blink scan --fail-on high                              # exit 1 on high or critical findings
blink daemon                                           # scheduled scans and alerts
blink serve                                            # dashboard on http://127.0.0.1:8765
```

The PyPI distribution will be `blink-checkout` (not uploaded yet); the command is `blink`. The
container image is `ghcr.io/danielguillaumont/blink:2` (non-root, read-only root filesystem).
In GitHub Actions:

```yaml
- uses: danielguillaumont/blink@v2
  with:
    url: https://staging.example.com/checkout   # a site you own; or commit a blink.yaml
    fail-on: high
```

[Getting started](docs/getting-started.md) covers the rest: approvals, CSP drafts, the
collector, threat intel, evidence export, the container image, the Action and exit codes.

## Honest limitations

- **One vantage point, mitigated.** Blink sees what *its* browsers receive. Profiles and
  real-user CSP reports narrow the gap, but skimmers that target only logged-in users or a
  random share of visitors can still be missed.
- **Detection, not prevention.** Blink tells you within your scan interval. A strict CSP
  (`blink suggest-csp` drafts one) and SRI block the attack in the first place.
- **Dynamic scripts are a judgment call.** Vendor scripts that change daily cannot be pinned,
  and a careful attacker can evade the static-analysis score.
- **Tamper-evident, not tamper-proof.** Someone with the signing key and write access to the
  store could rewrite history. Pin the public key elsewhere and keep exported reports.
- **Evidence, not a verdict.** The report supports your assessor's judgment
  ([PCI mapping](docs/pci-mapping.md)). Real-user report *delivery* isn't covered by an
  end-to-end test, because headless Chromium queues those reports but never uploads them
  ([review](docs/review-2026-11.md)).

## Documentation

**See it in action** at **<https://danielguillaumont.github.io/blink/>**: every lab scenario
replayed from a real scan, the canary trace step by step, a spot-the-change game and the signed
report. Full docs, with a sample signed report generated from the lab on every build:
**<https://danielguillaumont.github.io/blink/docs/>**. Good starting points:
[getting started](docs/getting-started.md) · [detectors](docs/detectors.md) ·
[data-flow tracing](docs/dataflow.md) · [operations and sinks](docs/operations.md) ·
[audit report](docs/report.md) · [PCI DSS mapping](docs/pci-mapping.md) ·
[runbooks](docs/runbooks/alert-fired.md) · [Blink 1.0 visual comparison](docs/visual-compare.md).

## Safety, development and license

Blink is a defensive tool. Its lab fixtures only make detectable changes and never send user
input anywhere; only scan sites you own or are authorized to test.

```bash
python -m pip install -e ".[dev,ui,capture,server]" && python -m playwright install chromium
ruff check . && ruff format --check .
mypy src/blink_visual --exclude 'src/blink_visual/(compare|analysis|render|workspace|cli)\.py'
pytest -q --cov=src/blink_visual && bandit -q -r src && pip-audit
```

Build history per phase is in [docs/progress.md](docs/progress.md). Licensed under [MIT](LICENSE).
