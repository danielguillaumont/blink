# Real-world validation: a local WooCommerce store

The [benchmarks](benchmarks.md) measure Blink against its own lab, a checkout written to be
tested. This page measures it against a real e-commerce stack: **WordPress 7.1, WooCommerce 11.3
and the Storefront theme**, installed unmodified from wordpress.org, with a classic (shortcode)
checkout, guest checkout, one product and a card form. It records what Blink detected, what it
reported on the untouched store, how long scans took and what broke, and the Blink bugs this
found (all fixed in 2.6.0, with tests).

Everything runs on `127.0.0.1`. No third-party site is scanned, no real gateway or account is
involved, and no order is ever placed.

## The stack

`deploy/realworld/` holds a docker-compose stack:

| Service | Image | Role |
|---|---|---|
| `db` | `mariadb:11.4` | WordPress database |
| `wordpress` | `wordpress:7.1.5-php8.3-apache` | The store, on `http://127.0.0.1:8090` |
| `wpcli` | `wordpress:cli-2.12.0-php8.3` | One-shot provisioning and scenario switching |
| `cdn` | `nginx:1.29-alpine` | `http://127.0.0.1:8091`: a third party the store uses on purpose (an approved `analytics.js`) |
| `attacker` | `nginx:1.29-alpine` | `http://127.0.0.1:8092`: inert tamper fixtures and a sink that answers 204 and keeps nothing |

`docker compose run --rm wpcli provision` installs WordPress, Storefront 4.6.2 and WooCommerce
11.3.1, turns on guest checkout, turns off "coming soon" mode, tracking and e-mail, swaps the
block-based cart and checkout for the classic shortcodes, creates one virtual product and
enables the test gateway. It is idempotent.

**Card fields without a gateway account.** `plugins/blink-test-gateway` is a test-only
WooCommerce gateway. It renders WooCommerce's standard credit card form
(`WC_Payment_Gateway_CC`: number, expiry and CVC, with `jquery.payment` formatting) and refuses
every order in `process_payment()`. The inputs have no `name` attribute, so they're never part
of a form submission or of WooCommerce's checkout serialization, which is how hosted-field
gateways behave. There are no API keys and no network calls.

**Tamper scenarios.** `mu-plugins/blink-lab-tamper.php` switches inert fixtures on a WordPress
option (`docker compose run --rm wpcli scenario NAME`). They follow the lab's safety rules
(`CLAUDE.md`), which the tests in `tests/test_realworld.py` check:

| Scenario | What changes |
|---|---|
| `clean` | The known-good store: the approved CDN script and a CSP (`script-src 'self' 'unsafe-inline' <cdn>`, like most WordPress stores, plus `worker-src 'self' blob:`) |
| `new_third_party_script` | An unapproved script from a new origin on the checkout, with the CSP widened to allow it, as a site compromised at the PHP level would do |
| `csp_weakened` | `script-src` becomes `* 'unsafe-inline' 'unsafe-eval'` |
| `form_overlay` | A fake "verify your card" form drawn over the checkout (no action, a `type="button"` button) |
| `canary_beacon` | A script from a new origin sends a test card number, base64-encoded, to the loopback sink. The number is a constant chosen by the harness (this scan's canary PAN, stored with WP-CLI and validated as a Luhn-valid `411111` test number). The script never reads a form field |

**The Blink side.** `deploy/realworld/blink.yaml` is the
[WooCommerce recipe](recipes/woocommerce.md) with the URL changed and `dataflow` on: product →
add to cart → `/checkout/` → guest billing details → stop at the payment step. Blink's dataflow
autofill types the scan's canary into the card fields. There is no `submit` step and no
`test_mode`.

## How it was measured

`python deploy/realworld/validate.py` brings the stack up and provisions it. In a fresh Blink
project it then runs what an operator would:

1. `blink baseline --learn 3` on the clean store;
2. `blink inventory --sync`, then `blink approve` for every script the clean store loads, with
   `--reads-payment-fields` for the three WooCommerce scripts that read the card fields
   (`checkout.min.js`, `credit-card-form.min.js` and `jquery.payment.min.js`), after reviewing
   them in the Data flow tab;
3. `--n` scans of the clean store, then `--n` scans of each tamper scenario.

Each scan covers both profiles and gets a fresh canary. Findings are split in two:

- **Posture** findings are true, pre-existing statements about the store, repeated on every
  scan: no HSTS on plain http, no SRI on the CDN script, `'unsafe-inline'`.
- **Change** findings are everything else. A **false positive** is a change finding on the
  clean store. A **detection** is the scenario's expected finding, at its expected severity,
  on *both* profiles. That's stricter than the lab benchmark, which counts any finding at
  `low` or above.

`--check` (used in CI) fails on any miss or false positive.

## Results

<!-- realworld:start -->
<!-- realworld:end -->

## What broke, and what was fixed

The first run used the recipe exactly as documented. The journey worked on the first try:
product, add to cart, checkout, billing details and payment step, in about 8 s per profile.
These are the problems the store exposed.

### Fixed in Blink

1. **A fresh `blob:` script on every page load (high false positives).** WordPress's emoji
   loader (`wp-emoji-loader`, inline on every WordPress page) creates a Web Worker from
   `URL.createObjectURL(new Blob(...))`, so every page load has a script at a new
   `blob:http://store/<random UUID>`. Blink identified external scripts by URL, so every scan
   of the untouched store reported `scripts.added`, `scripts.removed` and
   `inventory.unapproved` (high), and every multi-profile run reported **`cloaking.divergence`
   (high)**, because each profile got a "different" script. Learning listed them as structural
   differences and, rightly, didn't learn them. `origin_of()` also gave `blob:` URLs no origin,
   so they were classified third-party.
   *Fix:* a `blob:` URL has its creator's origin (as in the URL standard), and a `blob:` script
   is identified by that origin and its content hash
   (`blob:https://shop/sha256-<16 hex>`). Different code still gets a different key, so a
   skimmer loaded from a blob URL is still a new script. Dataflow stack frames that name the
   raw blob URL are mapped to the same key, so attribution and inventory approval agree.
   (`capture/models.py`: `origin_of`, `stable_script_url`; tests:
   `test_blob_urls_have_their_creators_origin`, `test_blob_script_urls_are_identified_by_content`,
   `test_blob_worker_script_is_one_stable_first_party_script`.)
2. **The CVC was typed as a phone number.** WooCommerce's card form uses `type="tel"` for the
   number, expiry and CVC, and `autocomplete="off"` on the CVC. Blink's field classifier
   checked `type="tel"` before the name rules, so the CVC (`…-card-cvc`) was a *phone* field:
   autofill typed the phone canary into it, and reads of it were recorded as personal data
   rather than card data. *Fix:* the card-field name rules (number, CVC, expiry, cardholder)
   now run before the `type` fallbacks (`dataflow/hooks.py`; test:
   `test_tel_typed_card_fields_are_not_phone_fields`).

### Real-world behaviour Blink reported correctly (documented, not bugs)

3. **WordPress replaced the store's CSP on the payment page.** The first version of the stack
   sent its CSP on `send_headers`. On the checkout, WooCommerce calls WordPress's
   `send_frame_options_header()`, which sends `Content-Security-Policy: frame-ancestors 'self'`
   through PHP's `header()` with the default `replace=true`. That **removes every earlier CSP
   header, including one sent with `replace=false`**. The product page had the full policy;
   the payment page had only `frame-ancestors`. Blink reported exactly that: a pre-existing
   `no-script-policy` weakness on the checkout. Any WordPress security plugin that sets CSP
   early has the same problem on the payment page, which is the page PCI DSS 6.4.3 is about.
   The stack now sends its policy late on `template_redirect` with `replace=false`, so the
   browser enforces both. **For store owners:** check the CSP that Blink records for the
   checkout itself, not the home page.
4. **WooCommerce's own scripts read the card fields.** `checkout.min.js` serializes the
   checkout form, and `jquery.payment` (via `credit-card-form.min.js`) formats the number,
   expiry and CVC as they're typed. Both read the card inputs, so until an operator approves
   them with `--reads-payment-fields`, every scan raises `dataflow.field_read` (high). That's
   the intended 6.4.3 workflow: Blink attributes each read through jQuery to the calling
   script and suggests the exact `blink approve` command. Expect to do it once per store.
5. **Nonces and session values.** WooCommerce prints a per-session
   `woocommerce-process-checkout-nonce` and the order-attribution fields
   (`wc_order_attribution_session_start_time`, from `sourcebuster.js`) on the checkout.
   `--learn 3` learned both as volatile attribute values. No hand-written normalize rule was
   needed.
6. **AJAX fragments.** The checkout loads its order review and payment methods with an
   `update_order_review` request that replaces the `#payment` fragment after load. The
   recipe's `wait_for: "#payment .payment_methods"` plus Blink's network-idle wait meant the
   canary was always typed into the final fragment. WooCommerce refreshes the fragment again
   only after a `keydown` in an address field. Playwright's `fill()` sends no `keydown`, so
   the fragment isn't re-rendered under the filled fields, and the scans are stable. The
   catch: the journey doesn't exercise a refresh. A skimmer that waits for
   `updated_checkout` would need a key press in an address field to be triggered. Tab doesn't
   work (WooCommerce ignores key code 9), but `press: {selector: "#billing_city", key: "End"}`
   then `wait_ms: 1500` does, once every required address field is filled (checked against the
   store: one `update_order_review` request after the fills, two after the key press).
7. **The emoji Worker is CSP-sensitive.** With `script-src` but no `worker-src`, the browser
   blocks the emoji Worker (it falls back to `script-src`, which has no `blob:`) and WordPress
   uses its fallback. The set of scripts on the page then depends on the CSP, so changing CSP
   changes the inventory. The clean stack allows `worker-src 'self' blob:` so that fix 1 stays
   exercised.

## Limitations

- **One store, one theme, one gateway.** Block-based checkout (the WooCommerce default for new
  stores), page builders, CheckoutWC and hosted-field gateways (Stripe, Braintree) aren't
  covered. Hosted fields render inside cross-origin iframes, and Blink's autofill fills only
  main-frame fields (a known Phase 16 gap).
- **The tamper scenarios are Blink's own.** They show that the detectors survive a real
  store's noise. They don't measure recall against real skimmer families.
- **Plain http on loopback.** TLS and HSTS checks report posture findings here that a real
  HTTPS store wouldn't have.
- **Timing.** Scan times are from one desktop (Windows 11, Docker Desktop) and the GitHub
  `ubuntu-latest` runner, with the store on the same host.

## Running it

```bash
pip install -e ".[capture,server]" && python -m playwright install chromium
python deploy/realworld/validate.py --n 3 --write      # regenerates the results above
python deploy/realworld/validate.py --n 1 --check      # what CI runs
docker compose -f deploy/realworld/docker-compose.yml down -v
```

CI runs it nightly, on demand (`gh workflow run realworld.yml -f n=3`), and on pull requests
that touch the stack or the capture and dataflow code (`.github/workflows/realworld.yml`). It
isn't on every PR because provisioning downloads WooCommerce from wordpress.org and the job
takes about 6 minutes.
