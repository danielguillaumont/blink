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
- **YARA**, when the raw source looks obfuscated.
- **`blink explain`** (Blink 2.5).

The raw source is always the evidence; the deobfuscated text is a reading aid. Deobfuscation is
best effort and bounded: scripts over 2 MB are left as they are, and a step that fails leaves
the code unchanged.

## YARA

Blink matches every script on the page against YARA rules on each scan (`yara-python`, in the
`[capture]` extra). Each match is a `scripts.yara_match` finding with the rule name, its
namespace, its meta and the identifiers of the matched strings. The matched bytes are not
stored separately; the script itself is in the evidence store.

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
`cloaking.divergence`:

- **high** for scripts, inline scripts, forms and iframes;
- **medium** for destinations.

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
      ignore: ['/mobile-nav\.js$', '^destination:https://m\.analytics\.example$']
```

Divergence on scripts approved in the inventory doesn't count: approve a device-specific script
once and it stops being reported. `cloaking.ignore` takes regexes, matched against the script
URL (without its query), the destination origin or `METHOD action` for forms.

### Limits

- Cloaking by geography needs a profile proxy in that region; Blink doesn't provide one.
- Cloaking on behaviour Blink doesn't vary (logged-in users, time of day, a random 1-in-N
  visitor) still needs real-user telemetry: see `blink collect` (Blink 2.3).
- A divergence is only visible when the scan includes at least two profiles.
  `blink scan --profile X` (a single profile) skips it.
