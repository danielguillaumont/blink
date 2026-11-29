<p align="center">
  <img src="assets/logo.svg" alt="Blink. See what changed." width="360">
</p>

# Blink

**See what changed on your payment page.** Blink is a self-hosted monitor for e-commerce
checkout pages. It loads the page the way a customer's browser does, inventories and hashes
every script, checks the security headers, the payment form and what the page looks like, and
alerts you when something changes. It also produces the signed evidence your PCI DSS assessor
asks for under requirements **6.4.3** (script management) and **11.6.1** (change and tamper
detection).

[![CI](https://github.com/danielguillaumont/blink/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/blink/actions/workflows/ci.yml) [![CodeQL](https://github.com/danielguillaumont/blink/actions/workflows/codeql.yml/badge.svg)](https://github.com/danielguillaumont/blink/actions/workflows/codeql.yml) [![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)](https://www.python.org/) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## The problem

Web skimming (also called Magecart or formjacking) steals card numbers by slipping a few lines
of JavaScript into a checkout page. The script might come from a compromised tag manager, a
hijacked third-party library or a stolen CMS password. The page still works, and nothing looks
wrong. Server-side scanners do not see it, because it often lives only in the browser or in a
third-party file that changes after deploy.

PCI DSS v4.0 made this explicit. Merchants must keep an authorized, justified inventory of the
scripts on payment pages with an integrity check for each (6.4.3), and must detect
unauthorized changes to those scripts and to security-relevant headers at least weekly
(11.6.1). Blink does both, on infrastructure you control, and keeps a tamper-evident record of
having done so.

## What it catches

![Blink catching a script that sends a base64-encoded test card to a new destination](assets/canary-demo.gif)

A CDN script on the checkout starts beaconing card data, base64-encoded, to an origin the page
has never talked to. On the next scan, Blink types a **canary**, a per-run, Luhn-valid test
card number from a reserved range, into the payment form. It then finds that number in an
outgoing request, after decoding the base64. The result is a **critical**
`dataflow.exfiltration` finding: *"Canary pan sent to https://… by https://…/lib/beacon.js
(base64)"*. It sits alongside the new script, the new destination and the missing SRI. The
data-flow view shows which script sent the card, to where, and how it was encoded. No real
card data is involved at any point, and the lab's script sends only the test value it is
handed: by the test harness, or by the scan's own journey, which starts at the lab's
`/__lab/canary` endpoint with that scan's canary.

The GIF is recorded from a real run against the bundled lab, on loopback only. Reproduce it
with `python scripts/make_demo_gif.py`.

<!-- benchmarks:start -->
Measured by the [evaluation harness](docs/benchmarks.md) on every lab scenario × 2 profiles, 5 runs each (2026-11-29):

| Configuration | Detection | Alerted at `high` | False positives | Time to detect (median / p95) | Scan, 2 profiles (median) |
|---|---|---|---|---|---|
| Hand-tuned target | 100.0% (85/85) | 100.0% | 0.0% (0/10) | 5.3 s / 5.5 s | 5.3 s |
| Bare target + `--learn 3` | 100.0% (85/85) | 100.0% | 0.0% (0/10) | 5.2 s / 5.4 s | 5.2 s |
| Bare target, plain baseline | not measured | n/a | 100.0% (10/10) | n/a | 5.2 s |
<!-- benchmarks:end -->

Against a real store (unmodified WordPress 7.1 + WooCommerce 11.3 on loopback, [real-world validation](docs/realworld-validation.md)): every tamper scenario detected on both profiles, no false positives on the clean store, about 12-25 s per scan.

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
2. Inject a third-party script into the lab checkout:

   ```bash
   docker compose exec lab blink lab --scenario new_third_party_script
   ```

3. Within a minute the daemon scans and **Alerts** shows a high-severity alert: a new
   cross-origin script without SRI, not in the inventory. Open it to see why it matters, the
   script, its static-analysis risk score and the screenshots, then acknowledge it.
4. Make a CDN script send card data:

   ```bash
   docker compose exec lab blink lab --scenario canary_beacon_base64
   ```

   The next scan raises a **critical** `dataflow.exfiltration` alert: the canary card number
   Blink typed into the form left the page, base64-encoded, to a new origin. The lab target
   that `blink init --lab` writes starts its journey at `/__lab/canary?pan={{canary.pan}}`,
   which hands the lab that scan's canary, so the daemon needs no test harness. The **Data
   flow** tab shows the sending script, the destination and the encoding.
5. `docker compose exec serve blink report --out /data/report` writes the signed audit
   report (HTML, PDF and `report.json`).

`docker compose down -v` removes everything. The same flow runs in CI on every change
(`scripts/demo_smoke.sh`).

## What it checks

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

Findings carry a severity and a "why it matters", are deduplicated into alerts (open →
acknowledged → resolved or accepted change) and can be sent to Slack, Teams, webhooks,
e-mail, syslog/CEF, Splunk, Elastic, OpenTelemetry or JSONL. Every run, approval and decision
is appended to a hash-chained, ed25519-signed ledger, and any run can be exported as a signed
forensic bundle.

## How it compares

Blink is one design point among several, and none of them is complete on its own. The
commercial products are grouped by approach, not named.

| | Blink | Merry Maker (Target, open source) | Hosted crawler / synthetic scanners | In-page JavaScript agent | CSP-based platforms |
|---|---|---|---|---|---|
| Where it runs | Your host | Your host | Vendor cloud | Every customer's browser | Browser + vendor cloud |
| Sees real customers' sessions | Partly (CSP reports) | No | No | **Yes** | **Yes** (reports) |
| Blocks attacks | No (drafts and simulates CSP) | No | No | Some can | **Yes** (CSP enforcement) |
| Code in your checkout | None (reports need only a CSP header) | None | None | A script on the payment page | A header, sometimes a script |
| Traces card data leaving the page | **Yes** (canaries, decoded) | Known-bad destinations (IoC lists) | Varies | Some can | No |
| Checkout journeys | Yes, never submits | Yes, acts as a guest shopper | Usually | n/a | n/a |
| Script inventory + approvals (6.4.3) | Yes | No | Usually | Usually | Usually |
| Signed audit evidence (6.4.3 / 11.6.1) | **Yes** (signed report, ledger, bundles) | No (detection only) | Usually a report | Usually a report | Usually a report |
| YARA, IoCs, threat intel | Yes | Yes | Varies | Varies | Varies |
| Cost | Free, MIT | Free | Subscription | Subscription | Subscription |

Where Blink is weaker:

- An in-page agent sees what *every* customer gets. Blink sees what its own browsers get, so
  attacks that target a small share of real users can slip past.
- CSP-based products **prevent** as well as detect.
- Commercial products run fleets of vantage points and have threat-research teams behind
  them. Blink is a single host plus your own rules.

Choose Blink when you want self-hosted detection with signed evidence for PCI DSS 6.4.3 and
11.6.1 that verifies offline against a key you hold (whether it meets your assessment is your
QSA's call), and add a strict CSP as the preventive control.

## Architecture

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

## Install

```bash
pipx install "blink-checkout[capture,server]"
blink doctor                                           # prints the exact fix for anything missing
#   e.g. ".../blink-checkout/bin/python" -m playwright install chromium

blink init --url https://staging.example.com/checkout  # blink.yaml, ledger key, dashboard token
blink baseline --learn                                 # capture 3x, learn rotating values, record the baseline
blink inventory --sync                                 # draft blink.inventory.yaml from what was seen
blink approve SCRIPT_ID --justification "Checkout UI" --owner web-team
blink scan --fail-on high                              # exit 1 on high or critical findings
blink daemon --metrics-port 9464                       # scheduled scans and alerts
blink serve                                            # dashboard on http://127.0.0.1:8765
blink collect                                          # CSP reports from real browsers (behind TLS)
blink intel update                                     # library fingerprints, OSV, RDAP (cached)
blink evidence export --run RUN_ID                     # signed forensic bundle (verify offline)
blink report                                           # signed audit evidence
```

The PyPI distribution is `blink-checkout`; the command is `blink`. Until the first PyPI
upload, install a release wheel instead:
`pipx install "blink-checkout[capture,server] @ git+https://github.com/danielguillaumont/blink@v2.6.0"`.
Full documentation: <https://danielguillaumont.github.io/blink/>.

Or run the container image (`ghcr.io/danielguillaumont/blink:2`, non-root, read-only root
filesystem, state in `/data`):

```bash
docker run --rm --read-only --tmpfs /tmp --shm-size 256m -v blink-data:/data \
  ghcr.io/danielguillaumont/blink:2 scan --fail-on high
```

### In CI (GitHub Actions)

```yaml
- uses: danielguillaumont/blink@v2
  with:
    url: https://staging.example.com/checkout   # a site you own; or commit a blink.yaml
    fail-on: high
```

The action installs Blink and Chromium, records a baseline if none is cached, scans, uploads
`scan.json` and the signed report as an artifact, and fails the job on findings at or above
`fail-on`. See [`action.yml`](action.yml) for all inputs and
[`.github/workflows/action-sample.yml`](.github/workflows/action-sample.yml) for a working
example.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean, or the gate passed |
| `1` | Findings at or above `--fail-on` (or a failed ledger/report verification) |
| `2` | Usage, configuration or I/O error |
| `3` | Capture failed: target unreachable or timed out ([runbook](docs/runbooks/troubleshooting-capture.md)) |

## Honest limitations

- **One vantage point, mitigated.** Blink sees what *its* browsers receive. A profile matrix
  (devices, locales, returning visitors, regional proxies) with cross-profile divergence, and
  CSP reports from real customers (`blink collect`), narrow the gap. Skimmers that target
  only logged-in users or a random share of visitors can still be missed. Keep CSP and SRI as
  your preventive controls.
- **Detection, not prevention.** Blink tells you within your scan interval. A strict CSP
  (`blink suggest-csp` drafts one, `blink csp simulate` tests it) and SRI block the attack in
  the first place.
- **Dynamic scripts are a judgment call.** Vendor scripts that change daily cannot be pinned.
  Blink reports their changes with a static-analysis score that a careful attacker can evade.
- **The ledger is tamper-evident, not tamper-proof.** Someone with both the signing key and
  write access to the store could rewrite history. Pin the public key elsewhere and keep the
  exported reports.
- **Evidence, not a verdict.** The report supports your assessor's judgment; it does not
  replace it ([PCI mapping](docs/pci-mapping.md)).
- Bot protection may challenge headless browsers. Allowlist Blink at the WAF rather than
  evading it ([runbook](docs/runbooks/troubleshooting-capture.md)).

## Documentation

The docs are published at <https://danielguillaumont.github.io/blink/>, with a sample signed
report generated from the lab on every build.

| Topic | Doc |
|---|---|
| Configuration (`blink.yaml`) | [docs/configuration.md](docs/configuration.md) |
| Detectors, rules, findings JSON schema | [docs/detectors.md](docs/detectors.md) |
| Script inventory, approvals, risk score, CSP suggestions | [docs/inventory.md](docs/inventory.md) |
| Canary data-flow tracing | [docs/dataflow.md](docs/dataflow.md) |
| Deobfuscation, YARA, cloaking | [docs/obfuscation-and-cloaking.md](docs/obfuscation-and-cloaking.md) |
| Real-user CSP reports (`blink collect`), `blink csp simulate` | [docs/real-user-telemetry.md](docs/real-user-telemetry.md) |
| Threat intel: library provenance, OSV, RDAP domain age and ownership, IoCs | [docs/threat-intel.md](docs/threat-intel.md) |
| Daemon, alerts, sinks (Slack, Teams, syslog, Splunk, Elastic, OTLP), ledger, metrics; Sigma rules | [docs/operations.md](docs/operations.md) |
| Signed forensic evidence bundles | [docs/evidence.md](docs/evidence.md) |
| Read-only MCP server, `blink explain` AI triage (both optional) | [docs/ai-assist.md](docs/ai-assist.md) |
| Dashboard, API and its security model | [docs/dashboard.md](docs/dashboard.md) |
| Audit evidence report | [docs/report.md](docs/report.md) |
| PCI DSS 6.4.3 / 11.6.1 mapping | [docs/pci-mapping.md](docs/pci-mapping.md) |
| The lab and its tamper scenarios | [docs/lab.md](docs/lab.md) |
| Threat model | [docs/threat-model.md](docs/threat-model.md) |
| Runbooks: [an alert fired](docs/runbooks/alert-fired.md) · [rebaselining](docs/runbooks/rebaselining.md) · [capture failures](docs/runbooks/troubleshooting-capture.md) | docs/runbooks/ |
| Benchmarks (generated by the evaluation harness) | [docs/benchmarks.md](docs/benchmarks.md) |
| Real-world validation (WooCommerce on loopback) | [docs/realworld-validation.md](docs/realworld-validation.md) |
| Case study: problem, design, trade-offs, numbers | [docs/case-study.md](docs/case-study.md) |
| Design decisions | [docs/adr/](docs/adr/) |
| Releasing, PyPI Trusted Publishing | [docs/releasing.md](docs/releasing.md) |

## Safety

Blink is a defensive tool. Its lab and test fixtures never read form values or send user
input anywhere; they only make detectable changes. The lab and dashboard bind to
`127.0.0.1` by default. Snapshots, logs and reports never store cookie values,
`Authorization` headers or other secrets. Only scan sites you own or are authorized to test.

## Blink 1.0: visual comparison (`blink compare`)

Blink started as a local-first image comparison toolkit, and it still is one. The engine now
also powers the visual detector, and `blink compare` keeps its 1.0 behaviour, pinned by a
byte-for-byte golden test.

```bash
python -m pip install .
blink compare before.png after.png --fail-above 2          # exit 1 if more than 2% changed
blink compare before.png after.png --output-dir evidence   # overlay.png, heatmap.png, report.json
blink compare before.png after.png --json
python -m pip install ".[ui]" && python -m streamlit run app.py   # the visual workspace
```

```python
from blink_visual import analyze, difference_overlay, heatmap, load_rgb

result = analyze("before.png", "after.png", threshold=15)
print(result.pixels.changed_percentage, result.ssim)
difference_overlay(load_rgb("after.png"), result).save("overlay.png")
```

A pixel counts as changed when its largest RGB-channel difference is greater than the
threshold (0–255; CLI default 15). SSIM and connected change regions are reported alongside.
Inputs are equal-sized PNG or JPEG images, processed locally, never resized. For `compare`,
exit code `1` means the changed percentage exceeded `--fail-above`.

![Blink workspace showing original and modified synthetic dashboards, metrics and comparison controls](assets/screenshots/workspace.png)

## Development

```bash
python -m pip install -e ".[dev,ui,capture,server]"
python -m playwright install chromium
python scripts/fetch_js_corpus.py        # real-world JS corpus for the risk-score tests
ruff check . && ruff format --check .
mypy src/blink_visual --exclude 'src/blink_visual/(compare|analysis|render|workspace|cli)\.py'
pytest -q --cov=src/blink_visual
bandit -q -r src && pip-audit
```

Progress per phase is in [docs/progress.md](docs/progress.md). Licensed under [MIT](LICENSE).
