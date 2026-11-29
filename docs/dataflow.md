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
      `new FormData(form)`. Each read records the field and the scripts on the call stack.
    - **outgoing calls**: `fetch`, `XMLHttpRequest.send`, `navigator.sendBeacon`,
      `WebSocket.send`, the `src` of images and scripts (property and `setAttribute`),
      `form.submit()`, `postMessage` and `EventSource`, each with its destination and caller.
3. **Network-layer truth.** Independently of the hooks, every request (URL, headers, body) and
   every WebSocket frame the browser sends is recorded at the network layer, where a page can't
   hide from it.
4. **The canary matcher** searches that traffic for each canary value, decoding layer by layer:
   URL-encoding (repeated), base64 (standard and URL-safe, nested), hex, `\uXXXX`/`\xNN`
   escapes and reversal. In every layer it looks for the value raw, reversed, character-shifted
   (ROT-n, digits +n) and with separators stripped. Each match records the chain, for example
   `url → base64 → reversed`.

Bodies are held in memory only for the length of the capture. The snapshot keeps descriptions
only: the kinds of fields filled, who read which field, which API sent to which destination
(without the query string), and where each canary was found and how. Field values, canary
values and bodies are never stored. CVC and expiry are too short to match on their own, so they
are filled and watched but not matched.

## Findings

| Change type | Severity | When |
|---|---|---|
| `dataflow.exfiltration` | critical | A canary value reached a destination that isn't approved. |
| `dataflow.field_read` | high | A script that isn't authorized to touch card data read a payment field (PAN, CVC, expiry or cardholder name). Reads of e-mail, name or postcode are recorded but not flagged. |
| `dataflow.correlated` | high | An unauthorized script read a payment field, and a script from the same source sent data to a new, unapproved destination, with no canary match. That's what encrypted or hashed exfiltration looks like. |

**Approved destinations** are `dataflow.data_destinations` (default `self`, the page's own
origin), plus the `data_destinations` of the sending script's inventory entry. **Authorized
readers** are inventory entries with `reads_payment_fields: true`, plus
`dataflow.field_readers`:

```bash
blink approve checkout-app-js --reads-payment-fields \
  --data-destination https://api.psp.example/tokens \
  --justification "Checkout UI validates the card number" --owner web-team
```

That makes the inventory the 6.4.3 evidence of *which scripts are allowed to touch card data*.

**Attribution.** A read or send is blamed on the first script on the call stack that isn't
approved in the inventory, so a skimmer calling through an approved library like jQuery is still
named. Confidence is `high` for one external script, `medium` for inline code or several scripts
on the stack, and `low` when the code ran through `eval`. **Correlation** uses the script URL for
first-party code and the origin for third-party code, because skimmer kits often split the
reading and the sending into separate files from the same host.

## The dashboard

Each run has a **Data flow** tab (`/runs/RUN/dataflow`, JSON at `/api/runs/RUN/dataflow`). It
shows a diagram (field → script → destination, with canary matches in red and their transform
chain), plus tables of canary matches, field reads and outgoing calls.

## Limitations

- An encrypted payload defeats any string matching. `dataflow.correlated` catches the
  behaviour instead, but only when the destination is new.
- The hooks can be detected by a determined skimmer (the network layer can't). The wrappers
  keep their native `toString`, and the log sits behind a random, non-enumerable property name.
- Scripts inside cross-origin iframes (a PSP's hosted fields) are instrumented in their own
  frame, but Blink only autofills fields in the main frame. Skimmers on the merchant page can't
  read cross-origin iframe fields either.
- Requests that aren't made through a hooked API (CSS, `location =`, prefetch) are still
  searched for the canary at the network layer, but they're not attributed to a script.
- Dataflow is off by default for existing targets, because autofill changes what is captured.
  Turn it on, then record a new baseline.
