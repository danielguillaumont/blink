# Blink progress

Status of each phase in [`BUILD_PLAN.md`](https://github.com/danielguillaumont/blink/blob/main/BUILD_PLAN.md)
(v2.0, Phases 0–7) and
[`BUILD_PLAN_2X.md`](https://github.com/danielguillaumont/blink/blob/main/BUILD_PLAN_2X.md)
(v2.x, Phases 13–21), plus Phases 22–23 (real-world validation and a review). One branch and one PR per phase.

## Status (2026-11-29): Phases 0–7 and 13–23 complete; v2.6.0 released

**What shipped.** Every phase in both build plans except Phase 8 (Microsoft Sentinel, below)
is merged through a PR with green CI and tagged:

| Release | Phases | Highlights |
|---|---|---|
| v2.0.0 | 0–7 | Payment-page monitor, inventory, ledger, alerts, dashboard, signed report |
| v2.1.0 | 13–15 | Distribution and docs site, synthetic journeys, learned baselines |
| v2.2.0 | 16–17 | Canary data-flow tracing; deobfuscation, YARA, cloaking detection |
| v2.3.0 | 18 | Reporting API collector (`blink collect`), `blink csp simulate` |
| v2.4.0 | 19 | Threat intel and provenance (jsDelivr, OSV, RDAP, IoCs) |
| v2.5.0 | 20–21 | Splunk, Elastic and OTLP sinks; Sigma rules; signed evidence bundles; read-only MCP server; `blink explain`; evaluation harness, benchmarks, case study |
| v2.6.0 | 22–23 | Validation against a real WooCommerce store (and the two bugs it found); fresh-eyes review: 40 findings fixed or documented, collector abuse limits, the Docker demo's critical card-data finding |

**What was skipped or is partial** (each one is also listed under its phase):

- **Phase 8 (Microsoft Sentinel):** not started; it needs a paid Azure subscription
  (see *Optional follow-ups* below).
- **The TestPyPI clean-install criterion (Phase 13)** waits on Trusted Publishing
  (ACTION NEEDED §3).
- **The live `blink explain` call (Phase 20)** waits on an API key (*Optional follow-ups*).
- **Reporting API (`report-to`) and `csp-hash` delivery tests (Phase 18)** are still xfail
  after the Phase 23 retry. Chromium 159 generates and queues the reports but never uploads
  them in any mode tried, headed included (see `docs/review-2026-11.md`). A new test covers
  everything up to the upload, and both formats are covered by contract tests.
- **Browser tests** run on Linux CI and locally, and are skipped on the Windows CI leg.

**Done on 2026-11-29 (presentation polish, no version tag):** the floating `v2` tag now points
at v2.6.0 (`fd7b1db`), so `uses: danielguillaumont/blink@v2` runs 2.6.0. The repository
description, homepage and topics are set. The README was restructured (see
*Presentation polish* at the end of this file).

## ACTION NEEDED

Only these three steps are left, and each needs your own GitHub or PyPI account. Nothing else
is blocked on them.

### 1. Upload the social preview image (new design, 2026-11-30)

The showcase brought a new identity, so the image changed. GitHub doesn't expose this setting
through the API or `gh`, so it has to be done in the browser. (The showcase page itself already
carries the same image as its `og:image`, so links to <https://danielguillaumont.github.io/blink/>
preview correctly on LinkedIn without this step.)

1. Open <https://github.com/danielguillaumont/blink/settings>.
2. Under **General → Social preview**, click **Edit → Upload an image…**.
3. Choose `assets/social-preview.png` from your clone (1280×640 PNG; regenerate it with
   `python scripts/build_brand.py` after `python scripts/build_showcase_data.py`).
4. Check the preview by pasting the repository URL into a chat app or
   <https://www.opengraph.xyz/>.

### 2. Pin Blink on your GitHub profile

1. Open <https://github.com/danielguillaumont>.
2. In the **Pinned** section (or **Popular repositories** if nothing is pinned yet), click
   **Customize your pins**.
3. Tick **blink**, drag it to the first position, and click **Save pins**.

### 3. PyPI and TestPyPI Trusted Publishing (Phase 13)

The workflow `.github/workflows/pypi.yml` is ready. Until the steps below are done, its publish
jobs are **skipped** (gated by repository variables), so release tags stay green and nothing is
uploaded. Full detail is in [releasing.md](releasing.md).

1. **TestPyPI.** At <https://test.pypi.org> (a separate account from PyPI, with 2FA on), go to
   *Your account → Publishing → Add a new pending publisher → GitHub* and enter: project
   `blink-checkout`, owner `danielguillaumont`, repository `blink`, workflow `pypi.yml`,
   environment `testpypi`.
2. **GitHub.** Go to *Settings → Environments → New environment* and create `testpypi`. Then,
   under *Settings → Secrets and variables → Actions → Variables*, add the repository variable
   `TESTPYPI_PUBLISH` = `true`.
3. **Dry run.** Run `gh workflow run pypi.yml -f tag=v2.6.0`. The jobs *Publish to TestPyPI*
   and *Clean install from TestPyPI* must be green. This completes the Phase 13 criterion "the
   TestPyPI install works in a clean CI venv", which is currently skipped.
4. **PyPI.** At <https://pypi.org>, add the same pending publisher with environment `pypi`.
   Create the GitHub environment `pypi`, preferably with yourself as a required reviewer. Add
   the variable `PYPI_PUBLISH` = `true`.
5. **First upload.** The next pushed version tag (for example `v2.6.1`) publishes to PyPI. PyPI
   versions can't be overwritten, so the upload happens only on a tag push, never on a manual
   re-run. Afterwards, change the README and `docs/getting-started.md` install lines back to
   plain `pipx install "blink-checkout[capture,server]"`.

## Optional follow-ups (not required)

### A live `blink explain` check (Phase 20)

`blink explain` is tested against a fake client. The one test that calls the real Anthropic
API (`tests/test_explain.py::test_live_explain`) is skipped because it needs a key and makes a
billed call. To run it once:

```bash
pip install -e ".[ai]"
ANTHROPIC_API_KEY=... BLINK_LIVE_AI=1 pytest -q tests/test_explain.py::test_live_explain
```

Don't add the key to CI unless you want every run billed.

### Phase 8: Microsoft Sentinel (needs Azure)

This is not started, as instructed: it needs a paid Azure subscription with a Log Analytics
workspace, a data collection endpoint and rule, and an app registration (or managed identity)
holding the *Monitoring Metrics Publisher* role. The `[sentinel]` extra
(`azure-identity`, `azure-monitor-ingestion`) is reserved in `pyproject.toml`. Until then, the
Phase 20 `otlp` and `elastic` sinks, or syslog/CEF, can feed Sentinel through an Azure
Monitor agent or an OpenTelemetry Collector. When you want it, provide a subscription and say so.

### The 2.6.0 behaviour changes (Phase 23), for existing users

These came out of the review. They are deliberate, but they can change what an existing setup
does:

- **`blink evidence verify` without `--public-key`** reports `UNPINNED` and exits 2, unless the
  bundle was signed by this host's own store key. Pass the exported `.pub` file, or add
  `--allow-unpinned` for the old exit code.
- **SIEM sinks with credentials need `https://`,** except to loopback, and redirects are
  refused. An `http://` sink to another host now fails when the daemon starts.
- **The collector's rate limits count report entries, not requests,** and `trusted_proxies`
  (default `127.0.0.1`) decides whose `X-Forwarded-For` is trusted. If Caddy runs on another
  host, add its address.
- **Data-flow authorization is stricter.** A read is authorized only when every script on the
  stack is approved and at least one is an approved reader. If a store you monitor starts
  raising `dataflow.field_read` after the upgrade, approve the library the finding names. The
  WooCommerce validation store needed no change.

## Phase 0: Reset and hygiene

- **Date:** 2026-11-27
- **PR:** #5
- **Delivered:** pivot ADR (`docs/adr/0001-pivot-to-payment-page-integrity.md`), roadmap pointer,
  threat model (`docs/threat-model.md`); ruff, strict mypy on new code, pytest-cov, bandit,
  pip-audit and pre-commit, all enforced in CI; version `2.0.0.dev0` with the planned extras;
  byte-for-byte golden test of the 1.0 `blink compare` contract.
- **Known gaps:** the plan cites 83 existing tests; the 1.0.0 release actually had 89, all passing.
  PNG evidence in the golden test is compared by decoded pixels rather than file bytes, since PNG
  compression can legitimately differ between Pillow/zlib builds.

## Phase 1: Lab shop and capture engine

- **Date:** 2026-11-27
- **PR:** #6
- **Delivered:** loopback-only lab (shop, simulated CDN, sink) with 12 tamper scenarios;
  Playwright capture with deterministic settings, CDP initiator tracking, SHA-384 script
  inventory, scrubbed HAR, headers, forms, iframes, cookie metadata and TLS identity; DOM
  normalization; content-addressed store with SQLite index; `blink init`, `blink capture`,
  `blink lab`; `desktop-chrome` and `mobile-safari-ish` profiles.
- **Known gaps:** browser tests are skipped on Windows CI (they run on Linux CI and locally on
  Windows). Scripts that are only `eval`'d (no URL, no DOM element) are not inventoried; dynamic
  script elements and scripts removed from the DOM after loading are. The lab sits in
  `src/blink_visual/lab/` rather than a top-level `lab/` (ADR 0002).

## Phase 2: Baselines, detectors and findings

- **Date:** 2026-11-27
- **PR:** #7
- **Delivered:** `blink baseline` and `blink scan` with `--fail-on`, `--json` and `--output`;
  scripts, network, headers, forms, dom, visual and tls detectors; YAML severity rules with
  project overrides; findings JSON schema v2 (`docs/schemas/findings-v2.schema.json`); runs and
  findings persisted in SQLite; an end-to-end matrix over 12 scenarios × 2 profiles.
- **Known gaps:** with several CSP policies in one response the first definition of each
  directive is used; the DOM detector reports a moved element as a removal plus an addition.
  Unapproved-script findings arrive with the inventory in Phase 3.

## Phase 3: Script inventory and static JS risk

- **Date:** 2026-11-27
- **PR:** #8
- **Delivered:** `blink.inventory.yaml` model with approvals; `blink inventory` (`--sync`,
  `--check`, `--json`), `blink approve` and `blink suggest-csp`; an inventory detector
  (`unapproved` on every scan, `hash_mismatch` critical for pinned scripts); tree-sitter static
  JS risk heuristics (0–100 score with explained factors) attached to new and changed scripts;
  an npm-fetched corpus check that jQuery and React production builds score < 30.
- **Known gaps:** the risk score is a triage aid that a careful attacker can evade; integrity
  pinning is the control. `suggest-csp` cannot derive origins for entries matched only by
  `url_pattern` (it says so in a note). On hosts whose antivirus blocks writing a skimmer-like
  script, only its hash is kept and no risk score is computed (a warning is recorded).

## Phase 4: Scheduler, ledger and alerting

- **Date:** 2026-11-27
- **PR:** #9
- **Delivered:** `blink daemon` (APScheduler: interval/cron, jitter, retries with backoff,
  concurrency limit, `--once`); missed evaluations and failed captures as findings; the alert
  state machine with fingerprint dedupe and accept-change rebaselining (`blink alerts`);
  webhook (generic/Slack/Teams), SMTP, syslog CEF and JSONL sinks with retry and dead-letter;
  a hash-chained, ed25519-signed ledger with `blink verify-ledger`, key created on `blink init`;
  structlog JSON logs; Prometheus metrics computed from the store. ADR 0003.
- **Known gaps:** ledger key rotation is not automated yet. Someone holding both the private
  key and write access to the store could rewrite history; pin the public key outside the host
  and keep exported reports (Phase 6). The Microsoft Sentinel sink (`[sentinel]` extra) is a
  later, optional phase. The 0600 key-mode test is skipped on Windows (runs on Linux CI).

## Phase 5: Dashboard and API

- **Date:** 2026-11-27
- **PR:** #10
- **Delivered:** `blink serve` (FastAPI + Jinja2 + vendored htmx, no build step): Targets, Run
  timeline, Finding detail (screenshots with overlay/heatmap, script diff, static-analysis
  factors, header diff, HAR excerpt), Inventory with inline approval, Alerts (ack, resolve,
  accept change, reopen) and read-only Settings; JSON API with OpenAPI at `/docs`; `/healthz`
  and `/metrics`. Loopback bind by default (login required otherwise), bearer token for every
  non-GET (created by `blink init`), double-submit CSRF, strict CSP and the full header set;
  Blink passes its own header checks (dogfood scan test). Playwright e2e for approving a
  script, acknowledging an alert and opening a finding.
- **Known gaps:** `/docs` loads Swagger UI from jsDelivr (SRI-pinned), so it needs internet
  access. Browser e2e tests are skipped on the Windows CI leg, as in earlier phases.

## Phase 6: Audit evidence report

- **Date:** 2026-11-27
- **PR:** #11
- **Delivered:** `blink report` writes `report.html` (self-contained, no scripts), `report.pdf`
  (Chromium `page.pdf()`) and a `report.json` sidecar signed with the ledger's ed25519 key
  (covering the HTML/PDF hashes). Sections: scope and targets; inventory with justification and
  authorization (approver, date, ledger record); integrity method; evaluation log with the
  longest gap vs schedule and vs a week; findings and their resolution; ledger verification
  and signed head; methodology and limitations; disclaimer. A failed ledger verification puts
  a banner on the first page and exits 1. `blink verify-report` checks signature and hashes.
  `docs/pci-mapping.md` maps each 6.4.3 / 11.6.1 element (paraphrased, linking the PCI SSC
  library). Jinja2 moved to the core dependencies so HTML reports need no extra.
- **Known gaps:** without `--public-key` a report signature proves integrity but not origin;
  distribute the ledger public key separately. The PDF needs the `[capture]` extra and
  Chromium (`--no-pdf` otherwise); the PDF test is skipped on the Windows CI leg.

## Phase 7: Packaging and release (v2.0.0)

- **Date:** 2026-11-27
- **PR:** #12
- **Delivered:** `Dockerfile` on the official Playwright Python image (non-root `pwuser`,
  read-only root filesystem, `/data` volume, loopback `HEALTHCHECK`); `docker-compose.yml`
  running the lab, `blink daemon` and `blink serve` in one network namespace (ADR 0004) with a
  scripted demo smoke job in CI (`scripts/demo_smoke.sh`: compose up, tamper, alert, ack via
  API, signed report with PDF); the composite action `action.yml` (baseline if missing,
  optional store cache, scan gate, evidence artifact, step summary) with a sample workflow
  that must pass on the clean lab and fail on a tampered one; a release workflow (sdist and
  wheel, CycloneDX SBOM, pip-audit report, GitHub release, GHCR image with provenance) and
  CodeQL. Runbooks: alert fired (incident response), rebaselining, troubleshooting capture.
  README rewritten (problem, 60-second demo, Mermaid architecture, honest limitations).
  `blink baseline --if-missing`; `BLINK_PROXY*` environment settings for Chromium. Version
  2.0.0, tags `v2.0.0` and `v2`.
- **Known gaps:** not published to PyPI (install from the GitHub release or tag). The
  compose demo's dashboard requires a login because it binds 0.0.0.0 inside the container.
  Proxy settings are global, not per target.

## Phase 13: Distribution and docs

- **Date:** 2026-11-28
- **PR:** #14
- **Delivered:**
  - **CLAUDE.md:** the safety amendment from BUILD_PLAN_2X §4 is applied.
  - **Distribution:** renamed to **`blink-checkout`** (ADR 0005). The name is in one constant,
    `blink_visual._meta.DIST_NAME`. The import package and the `blink` command are unchanged,
    and the 1.0 compare golden tests still pass.
  - **PyPI:** Trusted Publishing workflow `pypi.yml`. It builds, runs a dry run (clean `pipx`
    install of the wheel with `[capture,server]`, `blink doctor`), then publishes to TestPyPI
    and PyPI, gated by repository variables. CI gained a `package` job that runs
    `twine check --strict` and the clean `pipx` install on every PR. `docs/releasing.md` has
    the exact pypi.org steps.
  - **`blink doctor`:** checks Python, the extras, Chromium, the config, the store (writable,
    SQLite integrity, schema), the ledger key (presence, POSIX mode), ledger verification, the
    API token and missing baselines. Each problem comes with a fix, and the Chromium fix names
    the exact interpreter, so it works under pipx. It has `--json` and `--no-browser`, and
    exits 1 only on a failure. There is one test per check.
  - **Docs site:** mkdocs-material, built `--strict` with zero warnings on every PR
    (`docs.yml`). Pushes to `main` deploy to GitHub Pages with a freshly generated sample
    signed report (`scripts/sample_report.py`, lab only) and the published findings schema.
    New pages: home, getting started, findings schema, sample report, releasing.
  - **Known gaps fixed:** Swagger UI 5.17.14 is vendored (SRI-checked, with a test that it
    renders offline with no external request). Per-target `proxy`, per-profile `proxy`, and
    `auth` (basic auth or a header token) read secrets from environment variables. Auth is sent
    only to the target's origin, which a lab e2e test checks, and secrets are scrubbed from the
    HAR.
- **Skipped:**
  - "The TestPyPI install works in a clean CI venv" needs the TestPyPI pending publisher (see
    ACTION NEEDED §3). The job exists and is skipped until `TESTPYPI_PUBLISH` is set. The same
    install is proven from the built wheel in the CI `package` job.
- **Known gaps:**
  - `blink doctor` checks the key mode on POSIX only.
  - `mkdocs-material` prints an end-of-life notice (May 2027) that isn't a build warning.
    Moving to Zensical is a later decision.

## Phase 14: Synthetic journeys

- **Date:** 2026-11-28
- **PR:** #15
- **Delivered:**
  - **Journeys:** `targets[].journey` supports the steps `goto`, `click`, `fill`, `select`,
    `check`, `press`, `wait_for`, `wait_ms`, `assert_visible`, `assert_url`, `capture` and
    `submit`. Each step accepts `timeout_s`, `frame` and `name`.
  - **Test data:** `test_data:` with `{{canary.*}}` (per-capture, Luhn-valid PAN in the 411111
    test range), `{{faker.*}}` (built in, no dependency), `{{env.*}}` (the only source of
    secrets) and `{{test_data.*}}` placeholders, all validated when the config loads.
  - **Capture states:** one snapshot per target and profile (ADR 0006). The last `capture` is
    the compared state. Earlier states keep a screenshot and DOM hash, and their scripts join
    the inventory. Filled fields are masked in screenshots automatically.
  - **Order safety:**
    - `submit` requires `test_mode: true`;
    - order-like clicks and presses are rejected when the config loads, unless marked
      `safe: true`;
    - a runtime guard blocks card-form submission outside `test_mode`.
  - **Failures and redirects:** a failed step becomes a `journey.step_failed` finding (high,
    with a screenshot shown on the dashboard) and the run exits 3. A target without a journey
    that gets redirected away from its payment page fails with an error that points to
    `journey:`.
  - **Lab:** a multi-step flow `/shop` → cart → guest details → `/shop/checkout`, with a
    session cookie. `/shop/checkout` redirects to `/shop/cart?empty=1` without a cart, and
    the v2.0 `/checkout` is unchanged. `lab_journey_target()` helper.
  - **`blink record`:** wraps Playwright codegen and converts it to a draft journey. It drops
    order clicks and replaces typed card numbers and e-mail addresses with placeholders.
    `--from-file` converts an existing script.
  - **Docs:** `docs/journeys.md`, plus recipes `docs/recipes/woocommerce.md` and `magento.md`
    (templates, "adapt selectors"; a test checks they parse and never set `test_mode`).
- **Known gaps:**
  - Interactive `blink record` needs a desktop session, so only the converter is tested.
  - A journey's earlier capture states are recorded as evidence but not diffed on their own
    (ADR 0006).
  - The recipes are templates checked against the config schema, not against live stores.

## Phase 15: Auto-learned baseline (v2.1.0)

- **Date:** 2026-11-29
- **PR:** #16
- **Delivered:**
  - **`blink baseline --learn [N]`** (default 3, 2–20) with `--learn-interval`: captures each
    target/profile N times, learns what differs between captures and keeps the last capture as
    the baseline. Each run is ledgered as `baseline.learned` with every snapshot id.
  - **Learned rules** in `blink.learned.yaml` (reviewable, committable; `learned:` in
    `blink.yaml`): volatile DOM attributes and text, `volatile_query` for cache-busters on URL
    attributes (a new `normalize` option, also usable by hand), script and request query
    parameters, rotating inline-script templates (nonces, build ids) and visual masks from
    connected components of the pixel diff. ADR 0007.
  - **Guardrail:** values only, never structure. Added or removed elements, scripts, form
    fields, iframes and destinations, URL changes of scripts, frames and form actions, and
    inline scripts that change beyond tokens are reported as `not learned (structure)` and stay
    visible to every detector.
  - **Report:** the audit report lists each target's learned rules and the structural
    differences that were not learned.
  - **Docs:** `docs/learning.md`; configuration reference and rebaselining runbook updated.
- **Acceptance:**
  - With a bare lab target (no masks, no normalize rules), `clean` and `noise_only` produce
    zero findings after `--learn 3` on both profiles, while the same target without learning
    is noisy (`tests/test_learn_e2e.py`).
  - Every tamper scenario is still detected at its expected severity after learning.
  - A script injected during learning is reported as structural, never learned, and still
    raises `inventory.unapproved` on the next scan.
- **Known gaps:**
  - A change present in *every* learning capture becomes part of the baseline, as with any
    baseline. The inventory is the control (it still flags the script as unapproved).
  - Visual masks are skipped when the payment region changes size between captures.
  - The floating `v2` tag (used by the GitHub Action) still points at v2.0.0. Moving it needs
    a tag force-push, which was left to the maintainer.

## Phase 16: Canary data-flow tracing and field-access attribution

- **Date:** 2026-11-29
- **PR:** #17
- **Delivered:**
  - **`targets[].dataflow`** (`enabled`, `autofill`, `observe_ms`, `fields`,
    `data_destinations`, `field_readers`). It's off by default for existing targets and on in
    `blink init` (ADR 0008).
  - **Canary autofill:** each capture's canary (Luhn-valid PAN in the `411111` test range,
    random name, `.invalid` e-mail, postcode, phone) is typed into recognised payment and
    personal-data fields, and the filled fields are masked in screenshots. Nothing is
    submitted.
  - **In-page hooks** (an init script, before page scripts): `value` getters and `FormData`
    for field reads; `fetch`, XHR, `sendBeacon`, `WebSocket.send`, img/script `src` (setter and
    `setAttribute`), `form.submit`, `postMessage` and `EventSource` for sends. Callers come from
    the stack, and `eval` is flagged. The wrappers keep native `toString`, and the log sits
    behind a random, non-enumerable key.
  - **Network layer:** every request (URL, headers, body) and WebSocket frame is searched in
    memory, then discarded.
  - **Canary matcher:** URL (repeated), base64 / base64url (nested), hex, JSON escapes and
    reversal as layers; raw, reversed, ROT-n / digit-shift and separator-stripped variants in
    each layer; the transform chain is recorded. It's bounded against hostile input.
  - **Detectors:** `dataflow.exfiltration` (critical), `dataflow.field_read` (high),
    `dataflow.correlated` (high), with attribution to the first unapproved script on the stack
    and a confidence level.
  - **Inventory:** `reads_payment_fields` and `data_destinations` per script;
    `blink approve --reads-payment-fields --data-destination URL`.
  - **Dashboard:** a "Data flow" tab per run (`/runs/{id}/dataflow`, JSON API) with an inline
    SVG field → script → destination diagram and the transform chains.
  - **Lab:** `canary_beacon_base64`, `canary_ws_hex`, `field_read_only` and
    `correlated_read_and_beacon`, a WebSocket sink, and a harness canary via
    `/__admin/scenario?canary=` (only `411111` Luhn-valid test numbers are accepted). Safety
    tests enforce one policy per fixture type. `websockets` was added to the `[server]` extra.
  - **Docs:** `docs/dataflow.md`, ADR 0008, and updates to the detectors, lab, inventory,
    configuration, dashboard and threat model pages.
- **Acceptance:**
  - Hypothesis round trip: `encode(canary)` is always found, for every field, obfuscation and
    up to 3 nested encodings (`tests/test_dataflow_matcher.py`).
  - Each canary scenario gives its detector on both profiles (`tests/test_dataflow_e2e.py`).
  - `clean` and all 12 v2.0 scenarios give no dataflow findings on both profiles.
- **Known gaps:**
  - Encrypted payloads are caught only by correlation, and only when the destination is new.
  - Autofill is limited to main-frame fields.
  - Requests made outside the hooked APIs are matched but not attributed.
  - CVC and expiry are too short to match on their own.

## Phase 17: Deobfuscation, YARA, cloaking detector (release v2.2.0)

- **Date:** 2026-11-29
- **PR:** #18
- **Delivered:**
  - **`jsanalysis/deobfuscate.py`**, static only (nothing is executed). Steps:
    - `\x`/`\u` escape decoding;
    - obfuscator.io string-array unrolling, old rotate style and the current one, where the
      rotation is found by evaluating the `parseInt` checksum statically; aliases and base64
      string encoding are handled;
    - `atob` folding, `obj["x"]` → `obj.x`, hex numbers → decimal, hex identifiers → `_vN`;
    - `jsbeautifier` formatting.
  - **Where deobfuscation is used:** new and changed scripts carry `evidence.deobfuscation`
    (steps, strings resolved, blob). The risk score is the higher of raw and deobfuscated. The
    finding page shows raw and deobfuscated source side by side, plus a diff of the
    deobfuscated versions for changed scripts.
  - **YARA:** `yara-python` (in the `[capture]` extra), three bundled generic rules
    (`rules/yara/blink_generic.yar`) and `yara.rule_dirs` for user rules. Matches become
    `scripts.yara_match` with the rule name, namespace, meta and matched string identifiers.
    Severity comes from `meta.severity`. Approved scripts with a pinned hash are skipped.
    `blink doctor` checks for yara.
  - **Cloaking:** a run-level cross-profile comparison (ADR 0009). Scripts, forms and iframes
    give `cloaking.divergence` at high, destinations at medium. Approved scripts and
    `cloaking.ignore` regexes don't count. Profiles gain `returning_visitor`; locale, timezone
    and per-profile proxy already existed. Standard Playwright options only.
  - **Lab:** `cloaked_by_user_agent` (an inert script, mobile user agents only) and
    `obfuscated_inert_script` (generated by javascript-obfuscator 4.1.1 from an inert source
    in `tests/fixtures/lab/`). The lab safety tests also scan the deobfuscated text.
  - **Docs:** `docs/obfuscation-and-cloaking.md`, ADR 0009, and updates to the detectors,
    configuration, lab and threat model pages.
- **Acceptance:**
  - Deobfuscation golden tests on 6 obfuscated benign snippets, 4 of them real
    javascript-obfuscator output (`tests/test_deobfuscate.py`).
  - YARA match and no-match tests (`tests/test_yara.py`).
  - The cloaking scenario is detected only through cross-profile divergence: it was already
    active at baseline time, and the per-profile detectors report no change
    (`tests/test_cloaking.py::test_cloaked_script_is_found_only_by_cross_profile_divergence`).
- **Known gaps:**
  - Deobfuscation covers obfuscator.io-style string arrays. Other packers (`eval(function(p,a,c,k,e,d)…)`,
    JSFuck, control-flow flattening) are only beautified.
  - Cloaking on login state, time or random sampling needs real-user telemetry (Phase 18).
  - Some desktop antivirus products lock files containing YARA test patterns; the unit tests
    keep those in memory.

## Phase 18: Reporting API collector and CSP simulator (release v2.3.0)

- **Date:** 2026-11-29
- **PR:** #19
- **Delivered:**
  - **`blink collect`:** a FastAPI collector (`[server]` extra) with `POST /r/{target}`, CORS
    preflight and `/healthz`. It accepts `application/reports+json` (`csp-violation`,
    `csp-hash`) and legacy `application/csp-report`.
  - **Abuse controls:**
    - a 64 KB cap enforced while reading, and at most 100 reports per request;
    - per-IP and per-target token buckets;
    - strict parsing, with fields capped at 512 characters and URLs stripped of query and
      fragment;
    - an allowlist of targets and page origins;
    - roll-ups with a per-target quota, never raw reports;
    - dropped-report counters by reason.

    These are documented in the threat model (B9).
  - **Storage:** migration 3 adds `rum_reports` and `rum_dropped`.
  - **`blink collect snippet TARGET`:** prints `Reporting-Endpoints` plus a report-only CSP
    (built from the inventory or `--policy`, with `'report-sha256'`, `report-uri` and
    `report-to`). `examples/caddy/Caddyfile` puts the collector behind TLS.
  - **Findings during `blink scan`:** `rum.new_destination` (critical for form-action, high
    for connect-src, otherwise medium), `rum.script_unknown` (high) and `rum.hash_mismatch`
    (critical), all with the profile `real-users`.
  - **`blink csp simulate TARGET --policy FILE | --from-inventory [--write-header FILE]`:**
    the candidate policy is injected as report-only through request interception, journeys
    work, and violations are collected from `securitypolicyviolation`.
    `Capturer.context_hooks` was added, and the auth-header route now uses `fallback()`.
  - **Report:** a "Real-user telemetry" table (volumes, scripts seen in the field with their
    inventory status, destinations, dropped counts).
  - **Lab:** `POST /__admin/reporting` (loopback collectors only) makes the checkout send a
    report-only CSP.
  - **Docs:** `docs/real-user-telemetry.md` and ADR 0010; updated configuration, detectors,
    lab, report, threat model and README.
- **Acceptance:**
  - Contract tests on hand-written payloads (`tests/fixtures/reports/`).
  - Hypothesis fuzzing of the parser (arbitrary JSON, report-like input, raw bytes).
  - Rate-limit, size-cap (with and without Content-Length), allowlist and quota tests
    (`tests/test_rum.py`).
  - Lab e2e: real Chromium sends report-only CSP violations to a local collector, and
    `blink scan` turns them into `rum.new_destination`, while the scanner itself sees a clean
    page (`tests/test_rum_e2e.py`).
  - `csp simulate` catches the lab's inline script under a policy without its hash.
- **Skipped / xfail:**
  - `test_reporting_api_delivery` and `test_csp_hash_reports` are `xfail(strict=False)`. The
    bundled headless Chromium (159) delivered legacy `report-uri` reports at once, but in
    this environment never delivered Reporting API uploads, even with
    `--short-reporting-delay`. `csp-hash` depends on that delivery. Both formats are covered
    by the contract tests.
- **Known gaps:**
  - Reports can be forged at the rate limit for allowed origins, so `rum.*` findings are
    leads to verify.
  - The collector must share the project's store.

## Phase 19: Threat intel and provenance (release v2.4.0)

- **Date:** 2026-11-29
- **PR:** #20
- **Delivered:**
  - **`blink intel update [--only libraries|osv|rdap] [--offline] [--force]`** fills a local
    SQLite cache (`<store>/intel.db`, ADR 0011). Only this command reaches the network;
    `blink scan` reads the cache and works offline. Sources:
    - **Library fingerprints:** the SHA-256 of every `.js` file of the newest stable versions
      of 15 popular libraries (configurable), from the jsDelivr API.
    - **OSV.dev advisories** for every fingerprinted version.
    - **RDAP** registration date, registrar and nameservers, with history, for every
      third-party domain in baselines and recent snapshots (IANA bootstrap, or `rdap_url`).
  - **`blink intel import FILE`:** plain-text lists (defanged entries accepted), CSV and MISP
    JSON (attributes, objects and composite types); domains, IPs, URLs and SHA-256/384 hashes.
    Also `blink intel status`.
  - **New detector `intel`:**
    - `provenance_mismatch` (high): the URL names a fingerprinted version but the content
      matches none of its published files.
    - `vulnerable_library` (medium; high for critical advisories).
    - `new_domain` (high, under 30 days).
    - `domain_changed` (critical for script hosts, otherwise high): registrar, nameservers or
      registration date changed since the baseline.
    - `ioc_match` (critical).
  - **Severity enrichment:** other findings gain `domain_age_days`, `domain_registrar`,
    `library` and `library_version`. A new default rule makes a new destination on a domain
    under 30 days old critical.
  - **Lab:** a new scenario `cdn_domain_changed_owner` (a simulated RDAP registry at
    `/__admin/rdap/domain/NAME`, plus an inert changed widget) and `lab_intel()` settings.
  - **Fetching:** HTTPS only (redirects included), plain HTTP only to loopback, a 20 MB cap
    and a generic User-Agent.
  - **Docs:** `docs/threat-intel.md` and ADR 0011; updated configuration, detectors, lab,
    threat model (B10) and README.
- **Acceptance:**
  - Network calls are fully mocked in the unit tests (`tests/test_intel.py`). They use
    jsDelivr, OSV and RDAP responses recorded on 2026-11-29 (`tests/fixtures/intel/`).
  - Offline mode uses the cache only: `update --offline` makes no calls, and a scan with
    urllib patched to fail still produces intel findings.
  - The provenance test fingerprints the published jQuery 3.7.1 from the recorded listing and
    identifies the real `jquery.min.js` fetched from npm into the test cache. A tampered copy
    gives `provenance_mismatch`.
  - Lab e2e (`tests/test_intel_e2e.py`): `intel.domain_changed` is critical for the CDN
    domain, and clean again after the owner reverts.
- **Known gaps:**
  - The registrable domain uses a short built-in suffix list, not the Public Suffix List.
  - Provenance can't judge custom bundles.
  - RDAP coverage depends on the registry.

## Phase 20: SIEM outputs, forensic bundle, MCP and explain

- **Date:** 2026-11-29
- **PR:** #21
- **Delivered:**
  - **SIEM sinks:** `splunk_hec` (HEC event endpoint), `elastic` (ECS documents through `_bulk`
    with the `create` op; API-key or basic auth) and `otlp` (OpenTelemetry logs over OTLP/HTTP
    JSON). All use the standard library's HTTP client with TLS verification, an optional
    private CA and credentials from environment variables only. They share the dispatcher's
    retries, backoff, dead-letter file and `alert.dead_letter` ledger record.
  - **Sigma rules** in `deploy/sigma/` (5 rules, plus field mappings for each sink).
  - **`blink evidence export (--run ID | --from T --to T) [--by NAME]`** writes a signed zip
    holding runs, snapshots, evidence blobs, the ledger excerpt and signed head, a custody
    record and a manifest signed with ed25519 (schema `blink.evidence.v1`).
    **`blink evidence verify BUNDLE [--public-key]`** checks all of it offline. Export is
    recorded in the ledger.
  - **`blink mcp`** (`[mcp]`, MCP SDK 2.x): seven read-only tools over stdio.
  - **`blink explain FINDING`** (`[ai]`): a redacted finding and its deobfuscated diff go to
    the Anthropic API (default `claude-opus-5-5`, adaptive thinking, server-side refusal
    fallback), and the call returns an advisory triage summary. `--dry-run` shows the
    payload; the ledger keeps a hash of each payload sent.
  - **Config:** `ai:` (model, effort, max_tokens, api_key_env, timeout, diff lines). The
    `ai` extra is now `anthropic>=2.14,<3` and the `mcp` extra `mcp>=2.3,<3` (ADR 0012).
  - **CI:** the quality job installs `[ai,mcp]` and runs their tests. The test matrix runs
    without them, which proves they skip cleanly.
  - **Docs:** `docs/evidence.md`, `docs/ai-assist.md` and ADR 0012; updated operations (SIEM
    sinks), configuration, threat model (B11–B13) and README.
- **Acceptance:**
  - Each sink has a retry and a dead-letter test: `tests/test_siem_sinks.py`, run against a
    local HTTP server that fails, then succeeds or keeps failing.
  - A tampered bundle fails verification (`tests/test_evidence.py`): a modified blob,
    modified report, removed or added file, edited manifest, removed signature, edited ledger
    line, a different pinned key and a non-zip file all fail.
  - AI and MCP are skipped cleanly when their extras are absent: `MissingExtraError` tests,
    an MCP protocol smoke test through the SDK's in-process client (`importorskip`), and the
    explain redactor and request tests (`tests/test_explain.py`, including a Hypothesis test
    that no canary value survives redaction).
- **Skipped:** the live Anthropic call (`test_live_explain`) needs a key; see *Optional follow-ups*.
- **Known gaps:**
  - The MCP server is stdio only, with no HTTP transport and no auth.
  - Evidence custody is recorded at export only.
  - `explain` sends one finding at a time.

## Phase 21: Evaluation harness and portfolio polish (release v2.5.0)

- **Date:** 2026-11-29
- **PR:** #22
- **Delivered:**
  - **`eval/blink_eval.py`:** runs every lab scenario N times in three configurations:
    - *tuned:* the hand-tuned lab target, with data-flow tracing;
    - *learned:* a bare target with `--learn 3`;
    - *bare:* a bare target with a plain baseline, benign scenarios only.

    It reports detection rate, alert rate at `high`, false-positive rate, time to detect and
    scan duration. Each scan gets a fresh canary, handed to the lab the way the tests do.
    `--write` regenerates `docs/benchmarks.md` and the README table, `--check` fails on any
    miss or false positive, and `--json` / `--from-json` save and re-render results.
  - **CI:** a new `eval` job runs the harness with `--n 1 --check` on every PR and uploads the
    raw results.
  - **README:**
    - a "What it catches" section built around the canary story, with a GIF recorded from a
      real lab run (`scripts/make_demo_gif.py`, loopback only);
    - the generated benchmarks table;
    - the detector table updated for data flow, cloaking, threat intel and RUM;
    - a comparison with Merry Maker and the commercial approaches (crawler, JS agent,
      CSP-based) that says where Blink is weaker.
  - **`docs/case-study.md`** (problem, design, trade-offs, numbers) and the generated
    **`docs/benchmarks.md`**.
- **Acceptance:**
  - The harness reports all four metrics for every scenario and profile: `tests/test_eval.py`
    covers the metrics, rendering, check and JSON round-trip, plus an end-to-end run against
    the lab.
  - CI runs reduced N (the `eval` job, `--n 1 --check`).
  - `docs/benchmarks.md` and the README table are generated (`--n 5 --write`). Results:
    85/85 attacks detected and 0/10 false positives with both the tuned and the learned
    baseline, against 10/10 low-severity false positives with a plain baseline on the bare
    page. Median time to detect is 5.3 s.
  - The README demo, GIF and comparison table, and `docs/case-study.md`, are present.
- **Known gaps:**
  - The scenarios are Blink's own test set, so the numbers measure regressions, not
    real-world recall.
  - The GIF shows the canary run from the script, not the Docker demo. The Docker daemon has
    no harness to hand the lab its per-run canary, so `canary_beacon_base64` there produces
    the script and destination findings but not `dataflow.exfiltration`.

## Phase 22: Real-world validation against a local WooCommerce store

- **Date:** 2026-11-29
- **PR:** #23
- **Delivered:**
  - **`deploy/realworld/`:** a docker-compose stack on 127.0.0.1 only: WordPress 7.1, MariaDB,
    WP-CLI, plus two nginx origins for an approved CDN script and the inert tamper fixtures.
    `wpcli provision` installs Storefront 4.6.2 and WooCommerce 11.3.1 (pinned), enables guest
    checkout, the classic checkout and one virtual product, and is idempotent.
  - **A test-only payment gateway** (`plugins/blink-test-gateway`): WooCommerce's standard card
    form (number, expiry, CVC), inputs without `name`, and a `process_payment()` that always
    refuses. No real gateway, account or API key.
  - **Tamper scenarios** through an mu-plugin toggled by WP-CLI: `new_third_party_script`,
    `csp_weakened`, `form_overlay` and `canary_beacon` (the harness's per-scan canary, set as
    a WordPress option and sent as a constant). The fixture safety rules are enforced by
    `tests/test_realworld.py`.
  - **`deploy/realworld/blink.yaml`:** the WooCommerce recipe journey (product → cart →
    checkout → billing details → payment step, no submit).
  - **`deploy/realworld/validate.py`:** `--learn 3` baseline, approves the clean inventory
    (three WooCommerce scripts as card readers), then N scans of the clean store and of every
    scenario. `--write` regenerates the results in `docs/realworld-validation.md`, `--check`
    fails on a miss or a false positive.
  - **CI:** `.github/workflows/realworld.yml`, nightly, on `workflow_dispatch` and on PRs
    touching the stack or the capture/dataflow code (about 6 minutes, downloads WooCommerce,
    so not on every PR).
  - **Blink fixes found by the store (with tests):**
    - WordPress's emoji loader creates a `blob:` Worker on every page, which made every scan
      of the untouched store a false positive (high `cloaking.divergence` and
      `inventory.unapproved`). `blob:` URLs now have their creator's origin and a
      content-hash identity.
    - WooCommerce's CVC (`type="tel"`, `autocomplete="off"`) was classified as a phone field.
      Card-field name rules now run before the `type` fallbacks.
  - **Docs:** `docs/realworld-validation.md` (results, what broke, limitations), the
    WooCommerce recipe's "after the first baseline" notes, README line and docs index row.
- **Acceptance:** every criterion met; see the PR. With `--n 3` on a cold stack: 0 false
  positives in 3 clean scans; every scenario detected on both profiles in 3/3 scans; scans
  take a median of 18–20 s each on this desktop (both profiles; 11–15 s on a quieter run); `--learn 3` takes 41–67 s; provisioning a cold stack about 2 minutes.
- **Known gaps:**
  - One store, theme and gateway; the block checkout and hosted-field (iframe) gateways are
    not covered.
  - The scenarios are Blink's own inert fixtures, so this measures noise robustness on a real
    stack, not recall against real skimmer families.
  - Plain http on loopback, so TLS and HSTS posture findings are expected.

## Phase 23: Fresh-eyes review and gap fixes (release v2.6.0)

- **Date:** 2026-11-29
- **PR:** #24
- **Delivered:**
  - **Review of Phases 16–21** ([review-2026-11.md](review-2026-11.md)). Every finding is listed
    as fixed (with its test) or left (with the reason). Highlights:
    - **Collector:** a windowed, pruned quota with a reserve for new origins and a
      `rum.reports_dropped` finding; rate limits per report entry; IPv6 /64 keys;
      `trusted_proxies`; DB writes off the event loop; bounded `hash_mismatch` findings;
      origin normalization.
    - **Data flow:** approved readers no longer launder a skimmer's read; same-URL content
      cloaking is detected; bounded, noted request caps and matcher budget; base64 in URL
      paths; stack forging blocked.
    - **Deobfuscator:** linear time, with a time budget. YARA errors are contained, and YARA
      always scans the deobfuscated text.
    - **Intel, evidence and AI:** provenance downgrades flagged; IoC host normalization;
      transient OSV errors retried; an `UNPINNED` evidence verdict; a stronger `explain`
      redactor.
    - **MCP and SIEM:** MCP runs read-only and finds a target's latest run; SIEM credentials
      need https and redirects are refused.
    - **Docs:** the overclaims are corrected.
  - **The demo's critical card-data finding:**
    - The lab's `GET /__lab/canary` takes the per-run canary from the scan's own journey. It
      keeps it behind a random cookie, and the lab CDN's canary fixtures send that number.
    - `blink init --lab` writes the journey.
    - `scripts/demo_smoke.sh` waits for a critical `dataflow` alert, and the README demo has
      the step.
    - Blink also removes canary values and secrets from every URL it stores (HAR, request
      list, journey).
  - **Reporting API tests retried:** longer holds, navigating away, closing the page, new
    headless and headed modes, http and https, `Reporting-Endpoints` and `Report-To`, traced
    through CDP. Chromium queues the reports but never uploads them, so both tests stay xfail
    with the cause documented. `test_chromium_generates_reporting_api_reports` covers the rest.
- **Acceptance:**
  - Review doc: `docs/review-2026-11.md`, with fixed and left items and tests.
  - Demo critical finding: `tests/test_lab_demo_e2e.py::test_daemon_style_scan_gets_critical_exfiltration_without_a_harness`,
    `tests/test_lab.py` (endpoint and safety) and the compose smoke job in CI.
  - xfail retry: `tests/test_rum_e2e.py`, documented in the review.
  - The WooCommerce validation still passes on the stricter authorization
    (`validate.py --n 1 --check`, and the `realworld` CI job).
- **Known gaps:** see the "left" rows in the review, mainly:
  - inline readers can't be individually approved;
  - a distributed flood can still use up a target's collector budget (it is now reported);
  - canaries may appear in the stored DOM;
  - the CVC and expiry of old runs can't be redacted from `explain` payloads.

## Presentation polish (no phase, no version tag)

- **Date:** 2026-11-29
- **Branch:** `polish-readme`
- **Delivered:**
  - GitHub settings: new description, homepage (the docs site) and 20 topics; the floating
    `v2` tag moved to v2.6.0.
  - README restructured to 184 lines: *At a glance*, the canary GIF near the top, a tech-stack
    line, *Project highlights* (architecture, measured tests and coverage, CI/CD, ADRs, threat
    model, review) and a shorter honest-limitations section. The real-world line now quotes the
    measured median scan time (18–20 s) instead of "about 12–25 s".
  - Reference material moved into the docs: `architecture.md` (mermaid diagram and module map),
    `comparison.md`, `visual-compare.md`, the requirement-mapped detector table in
    `detectors.md`, and more commands, the container image, the Action and exit codes in
    `getting-started.md`. `docs/index.md` mirrors the new README top.
  - `assets/social-preview.png` (1280×640) and `scripts/make_social_preview.py`.
  - Every relative link and anchor in `README.md` and `docs/` checked, and every external URL
    returned 200. `mkdocs build --strict` passes.
  - A Windows-only flake in `test_shared_budget_stops_the_search_and_says_so` fixed (a zero
    budget plus a 10 ms sleep could land within one monotonic-clock tick).
- **Measured:** 1,031 tests, 94% statement and branch coverage (local run, Windows 11,
  Python 3.12).
- **Known gaps:** uploading the social preview and pinning the repository need the browser
  (ACTION NEEDED §1–2).

## Showcase site and brand (no phase, no version tag)

- **Date:** 2026-11-30
- **Branch:** `showcase-site`
- **Delivered:**
  - A demo-first project page at <https://danielguillaumont.github.io/blink/>: static HTML, CSS
    and vanilla JavaScript, no framework, CDN or trackers, with a strict meta CSP and no inline
    scripts. Sections: Look, Compare (all 19 lab scenarios, both profiles, a draggable split,
    the pink diff, the real findings and the run's ledger record), Follow (the canary typed,
    read, sent, decoded and flagged), Spot (a mouse- and keyboard-playable game), Prove (an
    annotated excerpt of the real signed report, downloadable with its public key), Measure,
    Inside, Limits and a footer with the Pluto blink-comparator note.
  - Real data only: `scripts/build_showcase_data.py` runs the test suite (counts and coverage),
    reuses or runs the evaluation harness, scans every lab scenario on the demo journey target
    with per-run canaries, and exports screenshots (WebP, masked regions repainted grey), diff
    overlays, findings, decoded transform chains, ledger records, the signed report and its
    `verify-report` output to `site/data/`. The page labels it "Replayed from a real scan on
    <date>". The code shown is the lab's inert fixtures.
  - A brand identity (`docs/brand.md`): the refined eye mark and `blink.` wordmark drawn from
    font outlines (`scripts/build_brand.py`), favicon and app icons, a 1280×640 Open Graph image
    built from a real scan, self-hosted OFL fonts subset to woff2 (`scripts/build_fonts.py`),
    the 180 ms "blink" transition with a crossfade under reduced motion, light theme by
    default with a dark toggle.
  - The docs moved to `/blink/docs/`, restyled to the brand (mkdocs-material, light default).
    `scripts/build_pages.py` assembles both into one Pages artifact and writes redirect pages at
    the 47 old docs URLs. README, `mkdocs.yml`, the sample report page, the Sigma rules and the
    package URLs point to the new locations; the README header uses the new logo and links
    prominently to the showcase.
  - Quality gates: `tests/showcase/test_site.py` (Playwright on the built site: no console
    errors, every scenario replays with its findings, Follow reaches the final finding, Spot
    with mouse and keyboard, theme toggle, reduced motion, every internal link and anchor,
    old-URL redirects, page weight under 2 MB without screenshots, no horizontal scroll at
    375, 768 and 1440 px in both themes) and axe-core (npm dev dependency, pinned) with zero
    serious or critical violations in both themes. A new `showcase` CI job runs them and uploads
    the screenshots as an artifact.
  - A real bug the export found: on journey targets the capture kept the first response of a
    script that loads on several pages, whose body is gone once the journey moves on, so the
    script was left unhashed and `modified_approved_script` went undetected on the demo
    target. The latest response now wins (`fix: hash scripts from their last load on journey
    targets`, with a regression test).
  - The benchmarks were re-measured on 2.6.0 (`eval/blink_eval.py --n 5`): still 85/85 detected
    and 0/10 false positives; median time to detect 5.8 s.
- **Measured:** 1,052 tests (1,047 passed, 3 skipped, 2 xfailed), 93.7% statement and branch
  coverage (local run, Windows 11, Python 3.12).
- **Known gaps:** the social preview in the repository settings needs the browser (ACTION
  NEEDED §1). The showcase data is a snapshot: rerun the three build scripts to refresh it.
