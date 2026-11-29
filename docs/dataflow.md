# Canary data-flow tracing

The other detectors report that something **changed**. Data-flow tracing reports what a skimmer
actually **does**: "script X read the card field and sent it to Y".

```yaml
targets:
  - name: checkout
    url: https://shop.example/checkout
    dataflow:
      enabled: true              # `blink init` turns this on for new projects
      autofill: true             # type the canary into recognised fields (default)
      observe_ms: 1500           # how long to watch after filling
      data_destinations: [self, "https://api.psp.example/tokens"]
      field_readers: []          # extra scripts allowed to read card fields (prefixes or 'self')
      fields:                    # fields the heuristics don't recognise
        - {selector: "#ccnum-custom", kind: pan}
```

## How it works

1. **A canary per capture.** Blink generates unique test values for every capture: a
   Luhn-valid PAN in the `411111` test range (never a real card), a random name, an e-mail at
   `blink.invalid`, a postcode and a phone number. Journeys can use them as `{{canary.*}}`.
   With `autofill`, Blink also types them into every recognised payment and personal-data field
   on the page (`autocomplete="cc-*"`, `email`, `postal-code`..., or names such as `cardnumber`
   and `cvc`), then blurs each field so `change` handlers run. Filled fields are masked in the
   screenshots. Blink never submits the form.
2. **In-page hooks**, installed before any page script runs, record:
    - **field reads**: getters on `value` for inputs, text areas and selects, plus
      `new FormData(form)`. Each read records the field and the scripts on the call stack
      (taken with the page's `Error.stackTraceLimit` and `Error.prepareStackTrace` set aside,
      so a page can't hide or forge its frames that way; if it locks them, the read is
      recorded as unattributed).
    - **outgoing calls**: `fetch`, `XMLHttpRequest.send`, `navigator.sendBeacon`,
      `WebSocket.send`, the `src` of images and scripts (property and `setAttribute`),
      `form.submit()`, `postMessage` and `EventSource`, each with its destination and caller.
3. **Network layer.** Independently of the hooks, every HTTP request (URL, headers, body) and
   every WebSocket frame the page sends is recorded through Playwright's network events, which
   page scripts can't intercept. (Some channels aren't HTTP or WebSocket and aren't visible
   there at all: see [Limitations](#limitations).)
4. **The canary matcher** searches that traffic for each canary value, decoding layer by layer:
   URL-encoding (repeated), base64 (standard and URL-safe, nested, also inside a URL path like
   `/collect/<base64>/pixel.gif`), hex, `\uXXXX`/`\xNN` escapes and reversal. In every layer
   it looks for the value raw, reversed and character-shifted (ROT-n, digits +n), ignoring
   case, and with separators stripped; the phone number also without its `+` (or as `00…`).
   Each match records the chain, for example `url → base64 → reversed`.

Recording and searching are bounded, so a hostile page can't stall the scan or exhaust memory,
and whatever the bounds skip is written to the record's **notes**:

- identical requests (same URL, headers and body) are kept once;
- each destination origin keeps at most 200 requests, and the capture at most 2,000, so junk
  sent to one host can't push the real exfiltration out;
- a body over 512 KB keeps its first and its last 512 KB, so padding in front of a payload
  doesn't hide it (a payload in the middle of a huge body can be missed);
- all searches of one capture share a work budget (30 s); requests to origins other than the
  page's are searched first.

Bodies are held in memory only for the length of the capture. The snapshot keeps descriptions
only: the kinds of fields filled, who read which field, which API sent to which destination
(without the query string), and where each canary was found and how. Field values and bodies
are never stored, and canary values are redacted from the request URLs Blink stores. The CVC
(3 digits), the expiry (`MM/YY`) and the postcode (6 characters) are too short to match on
their own without false positives, so they are filled and watched but not matched; the e-mail
and the name carry the run's random token, and the phone number is `+99` and nine random
digits, so those are matched.

## Findings

| Change type | Severity | When |
|---|---|---|
| `dataflow.exfiltration` | critical | A canary value reached a destination that isn't approved. |
| `dataflow.field_read` | high | A script that isn't authorized to touch card data read a payment field (PAN, CVC, expiry or cardholder name). Reads of e-mail, name or postcode are recorded but not flagged. |
| `dataflow.correlated` | high | An unauthorized script read a payment field, and a script from the same source sent data to a new, unapproved destination, with no canary match. That's what encrypted or hashed exfiltration looks like. |

**Approved destinations** are `dataflow.data_destinations` (default `self`, the page's own
origin), plus the `data_destinations` of the sending script's inventory entry. **Authorized
readers** are inventory entries with `reads_payment_fields: true`, plus
`dataflow.field_readers`. A read is authorized only when an authorized reader is on the call
stack **and** every other script on it is approved in the inventory (or an authorized reader
too). So WooCommerce's card form reading the field through jQuery (both approved) is fine, but
a skimmer that calls jQuery, or an approved reader, to read the field for it is not: its own
frame is on the stack. A read with no script on the stack (unattributed) is never authorized.

```bash
blink approve checkout-app-js --reads-payment-fields \
  --data-destination https://api.psp.example/tokens \
  --justification "Checkout UI validates the card number" --owner web-team
```

That makes the inventory the 6.4.3 evidence of *which scripts are allowed to touch card data*.

**Attribution.** A read or send is blamed on the first script on the call stack that isn't
approved in the inventory (for a read, nor an authorized reader), so a skimmer calling through
an approved library like jQuery is named, not the library. Confidence is `high` for one external script, `medium` for inline code or several scripts
on the stack, and `low` when the code ran through `eval`. **Correlation** uses the script URL for
first-party code and the origin for third-party code, because skimmer kits often split the
reading and the sending into separate files from the same host.

## The dashboard

Each run has a **Data flow** tab (`/runs/RUN/dataflow`, JSON at `/api/runs/RUN/dataflow`). It
shows a diagram (field → script → destination, with canary matches in red and their transform
chain), plus tables of canary matches, field reads and outgoing calls.

## Inline scripts and `field_readers: [self]`

Code in an inline `<script>` shows on the call stack as the **page URL**, not as the inline
script's digest. So an inventory approval of an inline script (`inline_sha384`) can't make it
an authorized reader: a checkout that reads card fields from inline code gets a `field_read`
finding on every scan. The only way to authorize it is `field_readers: [self]`, and that
authorizes **every** first-party and inline script, including an inline skimmer injected into
the page (the most common way WooCommerce stores are compromised). Prefer moving card-field
code into an external file and approving that file with `--reads-payment-fields`. Use `self`
only if you accept that trade-off, and keep the scripts, YARA and inventory detectors on: they
still report a new or changed inline script.

## Limitations

- An encrypted payload defeats any string matching. `dataflow.correlated` catches the
  behaviour instead, but only when the destination is new.
- The hooks can be detected by a determined skimmer (the network layer can't). The wrappers
  keep their native `toString`, and the log sits behind a random, non-enumerable property name
  (non-enumerable isn't hidden: `Object.getOwnPropertyNames(window)` lists it).
- The hooks see reads through `value` and `FormData` only. A script that listens to `input` or
  `keydown` events and collects `event.data` or `event.key` (a keylogger) never calls the
  getter, so there is no `field_read`; what it sends is still searched for the canary at the
  network layer. Borrowing the native getter from a fresh `about:blank` iframe may also get
  around the hooks.
- Not everything a page can send is visible to Playwright's network events: WebRTC (STUN/TURN
  requests and data channels, a known skimmer channel) and DNS-only exfiltration (a
  `dns-prefetch` hint or a lookup of `<data>.evil.example`) are neither recorded nor searched.
  Request bodies built from a `Blob` or a stream may not be readable either.
- Scripts inside cross-origin iframes (a PSP's hosted fields) are instrumented in their own
  frame, but Blink only autofills fields in the main frame. Skimmers on the merchant page can't
  read cross-origin iframe fields either.
- Requests that aren't made through a hooked API (CSS, `location =`, prefetch) are still
  searched for the canary at the network layer, but they're not attributed to a script.
- Dataflow is off by default for existing targets, because autofill changes what is captured.
  Turn it on, then record a new baseline.
