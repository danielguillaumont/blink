# The Blink lab

A tiny local shop with deterministic tamper scenarios, used by the tests, the demo and the
evaluation harness. It needs the `[server]` extra and binds to 127.0.0.1 only.

```bash
python -m pip install "blink-checkout[server,capture]"
blink lab                                   # shop :8780, CDN :8781, sink :8782
blink lab --scenario overlay_form_added     # switch a running lab (or start one)
blink lab --list
```

| Port | Role |
|---|---|
| P | Shop: `/checkout`, the multi-step flow under `/shop` (below), `/staging/checkout` (auth), first-party `/static/app.js`, `/api/config`, `/__admin/scenario` |
| P+1 | Simulated third-party CDN: `/lib/widget.js` (loaded with SRI), `/lib/analytics.js` |
| P+2 | Localhost sink: `/collect` (beacons), `/frame`, `/pay` |

## Multi-step checkout (`/shop`)

Real payment pages usually need a cart and a session. The lab's `/shop` flow behaves the
same way, so journeys can be tested against it:

| Page | Behaviour |
|---|---|
| `/shop` | A product with `#add-to-cart` (a form posting to `/shop/cart/add`, which sets the `lab_cart` session cookie) |
| `/shop/cart` | The cart (`#cart-items`, `#go-to-details`), or "Your cart is empty" |
| `/shop/details` | Guest details: e-mail, name, postcode, country, terms, `#continue-to-payment` |
| `/shop/checkout` | The payment page (with every scenario applied). It redirects to `/shop/cart?empty=1` without a cart, and to `/shop/details` without guest details |

The lab never reads what a journey types: the details step only records *that* it happened.
`blink_visual.lab.lab_journey_target(origin)` returns a ready target whose journey runs the
whole flow ([journeys](journeys.md)). `/staging/checkout` serves the same checkout behind
basic auth (`lab` / `lab-staging-pass`) or the header `X-Lab-Token: lab-staging-token`, so
the per-target `auth:` setting can be tested.

## Scenarios

| Scenario | Change |
|---|---|
| `clean` | Known-good checkout with benign noise: rotating CSRF token, timestamp, promo banner, render id, session cookie |
| `new_third_party_script` | Adds a cross-origin script without SRI |
| `modified_approved_script` | Changes the content of first-party `app.js` |
| `inline_script_injected` | Adds an inert inline script inside the payment section |
| `csp_removed` | Drops the `Content-Security-Policy` header |
| `csp_weakened_unsafe_inline` | Adds `'unsafe-inline'` to `script-src` |
| `form_action_changed` | The card form posts to the sink origin |
| `hidden_iframe_added` | Adds a 1×1 off-screen iframe from the sink origin |
| `overlay_form_added` | Draws a fake card form (`action="#"`, no JavaScript) over the real one |
| `new_beacon_destination` | `/api/config` tells `app.js` to beacon `{"ping":1}` to the sink |
| `visual_payment_area_changed` | Changes the pay button styling (CSS only) |
| `noise_only` | Extra noise only (cache-busting pixel, request id and ETag headers); must produce no findings |
| `canary_beacon_base64` | A CDN script beacons a constant test card number, base64-encoded, to the sink (`dataflow.exfiltration`) |
| `canary_ws_hex` | A CDN script sends a constant test card number, hex-encoded, over a WebSocket to the sink (`dataflow.exfiltration`) |
| `field_read_only` | A CDN script reads the card number field when it changes and discards the value (`dataflow.field_read`) |
| `cloaked_by_user_agent` | An inert extra CDN script, served only to mobile user agents (`cloaking.divergence`; per-profile detectors miss it when it was there at baseline time) |
| `obfuscated_inert_script` | An inert CDN script, string-array obfuscated with javascript-obfuscator (`scripts.added`, with deobfuscation evidence; no YARA match) |
| `cdn_domain_changed_owner` | The CDN domain moves to a new registrar and nameservers in the lab's simulated RDAP registry, and `widget.js` changes (`intel.domain_changed` with an intel cache; `scripts.sri_mismatch` either way) |
| `correlated_read_and_beacon` | Two CDN scripts: one reads the card field and discards it, the other beacons `{"ping":1}` (`dataflow.correlated`) |

Switch scenarios over HTTP with `POST /__admin/scenario?scenario=NAME`. The canary scenarios
send the PAN given as `&canary=PAN` (a 16-digit, Luhn-valid number in Blink's `411111` test
range; anything else is rejected), or the published test card `4111 1111 1111 1111` if none
is given. The tests pass the run's canary this way.

A scan without a harness (the daemon, the Docker demo) hands over its own canary instead: the
journey of the target `blink init --lab` writes starts with
`goto: /__lab/canary?pan={{canary.pan}}&next=/checkout`. That endpoint accepts only the same
`411111` test numbers and a `next` that is one of the lab's own pages, keeps the number in memory (at most 256 runs),
gives the browser a random `blink_lab_run` cookie (never the number) and redirects. The lab's
CDN shares the shop's host, so it gets the cookie, and the canary scenarios send that run's
number as their constant. Each profile's browser has its own cookie, so concurrent scans don't
mix canaries. Blink removes the canary values from the URLs it stores (the HAR and the request
list), so the number in that first URL isn't kept.

`POST /__admin/reporting?endpoint=URL&mode=uri|to|both` makes the checkout also send a
`Content-Security-Policy-Report-Only` that reports to a **loopback** `blink collect`
(`report-uri`, `report-to` with `Reporting-Endpoints`, or both). Any other endpoint is
rejected. Leave out `endpoint` to stop.

`GET /__admin/rdap/domain/NAME` is a simulated RDAP registry (RFC 9083) for
`blink intel update`. `lab_intel()` in `blink_visual.lab` gives the `intel:` settings that
point Blink at it, name the CDN `cdn.blink-lab.example` through `host_aliases`, and turn off
library downloads, so intel tests never leave loopback.

## Safety rules

The lab triggers detection signals; it never demonstrates theft (`BUILD_PLAN_2X.md` section 4,
which narrows `BUILD_PLAN.md` section 5).

- The v2.0 fixtures never read form fields. `reader.js` may **read** the card field, but only to
  discard the value at once: no storage, no transmission, nothing derived from it.
- A fixture may **send** a canary-shaped value only as a constant, or as the test value the
  harness passes through a lab query parameter: `canary` on `POST /__admin/scenario`, or `pan`
  on `GET /__lab/canary` (below). It is never read from a form field.
- No fixture both reads a field and transmits anything. `correlated_read_and_beacon` uses two
  separate scripts.
- Payloads go only to the localhost sink. Card numbers are the published test numbers or
  per-run canaries in the `411111` test range.
- The lab refuses to bind to non-loopback addresses.

`tests/test_lab.py` enforces these rules by scanning every lab script for forbidden patterns,
with one policy per fixture type.
