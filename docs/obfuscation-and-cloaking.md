# Deobfuscation, YARA and cloaking

Skimmers hide in two ways: they make their code unreadable, and they show themselves only to
some visitors. Blink 2.2 handles both.

## Deobfuscation

Every new or changed script gets a deobfuscated copy, rewritten **statically**. Blink never runs
the code. The steps, each recorded in the evidence when it changed something:

| Step | What it does |
|---|---|
| `escapes` | Decodes `\xNN`, `\uNNNN` and `\u{...}` escapes in string literals |
| `string_array` | Resolves the obfuscator.io pattern: a string array (or a function returning it), the IIFE that rotates it with `push(shift())`, and the accessor `f(i)` that returns `array[i - offset]`, optionally base64-encoded. The rotation count is found by evaluating the obfuscator's own `parseInt` checksum arithmetic, so accessor calls become the strings they return |
| `atob` | Folds `atob("…")` with a literal argument into the decoded string |
| `member_access` | `obj["name"]` becomes `obj.name` |
| `numbers` | `0x1a` becomes `26` |
| `rename` | Hex identifiers (`_0x3fa2c1`, `a0_0x9d74`) become `_v1`, `_v2`… |
| `beautify` | `jsbeautifier` formatting |

The deobfuscated text is used for:

- **The finding page**, shown side by side with the raw source (and, for changed scripts, a
  diff of the deobfuscated versions).
- **The static risk score**: whichever of the raw or the deobfuscated text scores higher.
- **YARA**: both the raw and the deobfuscated text are matched, and the findings are the union.
- **`blink explain`** (Blink 2.5).

The raw source is always the evidence; the deobfuscated text is a reading aid. Deobfuscation is
best effort and bounded, so a hostile script can't stall a scan:

- scripts over 2 MB are left as they are;
- each step is linear in the size of the script; at most 16 string arrays (the largest) are
  resolved, and a rotation checksum of more than 400 syntax nodes isn't evaluated
  (obfuscator.io's are about 60);
- the whole deobfuscation has an 8-second budget. When it runs out, the step in progress is
  dropped, the remaining steps (and formatting) are skipped, and the evidence carries a note
  saying so;
- a step that fails leaves the code unchanged.

## YARA

Blink matches every script on the page against YARA rules on each scan (`yara-python`, in the
`[capture]` extra): the raw source and, when deobfuscation changed it, the deobfuscated text.
Each rule that matches either is a `scripts.yara_match` finding with the rule name, its
namespace, its meta, the identifiers of the matched strings and `matched_on` (`raw`, or
`deobfuscated` when only the deobfuscated text matched). The matched bytes are not stored
separately; the script itself is in the evidence store.

If YARA fails on a script (a rule times out after 10 s, or a string matches too many times),
that script gets a `scripts.yara_error` finding (medium) with the error, and every other script
check still runs. A script built to exhaust the scanner is suspicious in itself.

The bundled rules (`blink_visual/rules/yara/`) are generic:

| Rule | Severity | Matches |
|---|---|---|
| `Blink_PaymentField_And_Exfil_API` | medium | Card-field names (`cc-number`, `cardnumber`, `cvv`…) together with a send API (`sendBeacon`, XHR, `fetch`, `new Image`, `WebSocket`). Legitimate checkout code can match, so this is a pointer to review, not a verdict |
| `Blink_Field_Values_Encoded_For_Exfil` | high | Collects input values, encodes them (`btoa`, `JSON.stringify`) and sends them |
| `Blink_Eval_Of_Decoded_String` | high | `eval` / `Function` / `setTimeout` of `atob`, `unescape` or `fromCharCode` |

Add your own rules, for example threat-intel signatures of known kits:

```yaml
yara:
  enabled: true      # default
  bundled: true      # use the bundled rules (default)
  rule_dirs: [yara]  # every *.yar / *.yara file in these directories (relative to blink.yaml)
```

A rule's `meta.severity` (`info` … `critical`, default `high`) sets the finding's severity
through the default rules (`scripts.yara-match.<severity>`); project rules can override it.
Scripts approved in the inventory with a **pinned** hash aren't matched again, because their
exact content was reviewed. Scripts approved as `dynamic` are matched, and the finding has
`approved: true`. If yara-python isn't installed, matching is skipped (`blink doctor` lists the
extras).

## Cloaking

The per-profile detectors compare each profile with its own baseline. A skimmer that has been
served only to iPhones since before the baseline is invisible to them. The cloaking detector
compares the profiles of one target **with each other in the same run**. A script, network
destination, form or iframe that some profiles received and others didn't becomes
`cloaking.divergence`, and so does a script URL that several profiles loaded but with
**different content** (kind `script_content`): server-side cloaking often serves the skimmer
and the clean file at the same URL, chosen by user agent.

- **high** for scripts, inline scripts, forms, iframes and different script content;
- **medium** for destinations, and for different content of a script approved as `dynamic`;
- **low** for different content when every profile (three or more) got its own copy, which
  looks like a per-request nonce or timestamp in the file rather than cloaking.

The evidence of a `script_content` divergence lists each variant's hash and the profiles that
received it.

Scan with a profile matrix that varies what cloaking kits key on. Every option is a standard
Playwright browser-context option (no bot-protection bypass, no fingerprint spoofing):

```yaml
profiles:
  desktop-nl:
    viewport: {width: 1440, height: 900}
    user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/131.0.0.0 Safari/537.36"
    locale: nl-NL
    timezone: Europe/Amsterdam
  iphone-returning:
    viewport: {width: 390, height: 844}
    user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) ..."
    is_mobile: true
    has_touch: true
    returning_visitor: true     # load the page once first: the capture carries its cookies
    proxy: {server: "http://egress-us.example:3128"}   # optional regional egress

targets:
  - name: checkout
    url: https://shop.example/checkout
    profiles: [desktop-chrome, mobile-safari-ish, desktop-nl, iphone-returning]
    cloaking:
      enabled: true            # default; needs two or more profiles in the scan
      ignore: ['/mobile-nav\.js$', '^https://m\.analytics\.example$']
```

A script approved in the inventory doesn't count when only some profiles load it: approve a
device-specific script once and it stops being reported. For different content at one URL,
only an approval with a **pinned** hash silences it (the inventory check already verifies each
profile's copy against the pin); an approval as `dynamic` lowers it to medium, because "the
content may change" doesn't mean "it may differ per device". Legitimate per-browser content,
such as a polyfill service tailoring code to the user agent, goes in `cloaking.ignore`.

`cloaking.ignore` takes regexes, searched in the item's key alone, without the kind: the script
URL (without its query), the destination origin, or `METHOD action` for forms. So
`'^https://m\.analytics\.example$'` ignores that destination; a pattern starting with
`destination:` or `script:` never matches.

### Limits

- Cloaking by geography needs a profile proxy in that region; Blink doesn't provide one.
- Cloaking on behaviour Blink doesn't vary (logged-in users, time of day, a random 1-in-N
  visitor) still needs real-user telemetry: see `blink collect` (Blink 2.3).
- A divergence is only visible when the scan includes at least two profiles.
  `blink scan --profile X` (a single profile) skips it.
