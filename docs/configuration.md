# `blink.yaml` reference

`blink init` writes a starter file. Paths are relative to the directory containing
`blink.yaml`. Unknown keys are rejected so that typos fail loudly. Pass `--config PATH` to any
command, or set `BLINK_CONFIG`, to use a file other than `./blink.yaml`.

```yaml
version: 1                       # configuration schema version
store: .blink                    # evidence store (git-ignored): blobs, SQLite index, keys
inventory: blink.inventory.yaml  # approved script inventory (commit this file)
rules: blink.rules.yaml          # optional severity rules, evaluated before the defaults
learned: blink.learned.yaml      # rules from `blink baseline --learn` (commit this file)

profiles:                        # optional custom browser profiles
  tablet:
    viewport: {width: 820, height: 1180}
    user_agent: "Mozilla/5.0 (iPad; ...)"
    is_mobile: true
    has_touch: true
    device_scale_factor: 1
    locale: en-US
    timezone: UTC
    returning_visitor: false     # true: load the page once first (returning-visitor cookies)
    proxy: null                  # optional per-profile proxy, e.g. a regional egress

collect:                        # blink collect, real-user CSP reports (see real-user-telemetry.md)
  public_url: null              # e.g. https://reports.shop.example (behind TLS)
  allowed_origins: []           # page origins accepted besides each target's own
  rate_per_ip: 60               # report entries per minute per client (IPv6: per /64; burst_per_ip: 30)
  rate_per_target: 1200         # report entries per minute per target, parsed requests only (burst_per_target: 300)
  max_unique_per_target: 5000   # unique tuples seen in the window (+10% reserve for never-seen origins)
  window_days: 7                # how far back scans and the report look; older rows are pruned
  trusted_proxies: [127.0.0.1]  # peers whose X-Forwarded-For names the client (your TLS proxy)

intel:                          # threat intel cache, filled by `blink intel update` (see threat-intel.md)
  enabled: true                 # scans read the cache only, never the network
  libraries: [...]              # npm libraries to fingerprint: {name, versions: 40}
  new_domain_days: 30           # intel.new_domain below this registration age
  refresh_days: 7               # re-check OSV and RDAP after this many days
  rdap_url: null                # one RDAP server instead of the IANA bootstrap
  host_aliases: {}              # "host[:port]" -> domain, for IP or internal hosts

ai:                             # `blink explain` (the [ai] extra; see ai-assist.md)
  model: claude-opus-5-5        # Anthropic model id; --model overrides per call
  effort: medium                # low | medium | high | xhigh | max
  max_tokens: 8000
  api_key_env: ANTHROPIC_API_KEY  # the key is read from this environment variable
  max_diff_lines: 300           # script diff lines sent with a finding

yara:                           # YARA matching of every script (see obfuscation-and-cloaking.md)
  enabled: true
  bundled: true                 # Blink's generic rules
  rule_dirs: []                 # your *.yar / *.yara directories

targets:
  - name: checkout               # lowercase letters, digits, - and _
    url: https://shop.example/checkout
    profiles: [desktop-chrome, mobile-safari-ish]
    payment_region: "#payment"   # CSS selector for the visual and DOM detectors
    wait_for: "#checkout-form"   # wait for this selector after network idle
    masks: [".timestamp", ".promo"]   # painted over in screenshots
    timeout_s: 30                # whole-capture budget; exceeding it exits 3
    settle_ms: 250               # pause after the page is ready
    normalize:
      strip_attributes: [nonce]  # removed from every element
      volatile_attributes:       # values replaced with "[volatile]"
        - selector: 'input[name="csrf_token"]'
          attributes: [value]
      volatile_text: [".timestamp", ".promo"]   # text replaced with "[volatile]"
      volatile_query:            # only these query values of a URL attribute are masked
        - selector: img.tracking-pixel
          attribute: src
          params: [cb]
      remove: ["#chat-widget"]   # elements removed entirely
      regexes:                   # applied last to the serialized DOM
        - pattern: 'build-[0-9a-f]{8}'
          replacement: 'build-<id>'
    cloaking:                    # cross-profile divergence (two or more profiles)
      enabled: true
      ignore: []                 # regexes for items expected to differ per profile
    dataflow:                    # canary data-flow tracing (see dataflow.md)
      enabled: true
      observe_ms: 1500
      data_destinations: [self]  # where card data may go: 'self' or URL prefixes
    visual:                      # Blink 1.0 engine on the payment-region screenshot
      threshold: 15              # max-channel difference that counts as changed (0-255)
      min_region_pixels: 25      # ignore connected changes smaller than this
      min_change_percent: 0.05   # ignore changes below this share of the region
```

See [detectors.md](detectors.md) for what each detector reports and how rules grade it, and
[operations.md](operations.md) for the top-level `schedule:` and `alerts:` sections (and the
per-target `schedule:` override).

## Built-in profiles

| Profile | Viewport | User agent |
|---|---|---|
| `desktop-chrome` | 1280 × 900 | Chrome on Windows |
| `mobile-safari-ish` | 390 × 844, mobile, touch | Safari on iPhone |

Capturing with more than one profile helps expose skimmers that cloak by user agent.

## Journeys

When the payment page only renders after a cart and checkout steps, give the target a
`journey:` of browser steps (`goto`, `click`, `fill`, `select`, `check`, `press`, `wait_for`,
`wait_ms`, `assert_visible`, `assert_url`, `capture`) plus `test_data:` placeholders. See
[journeys](journeys.md). A `submit` step needs `test_mode: true`.

## Proxies and protected targets

Staging checkouts often sit behind basic auth or a bypass header, and some hosts can only reach
the internet through a proxy. Secrets are **never** written in `blink.yaml`: each one names an
environment variable that Blink reads at capture time. A missing variable is a configuration
error (exit 2) that names it.

```yaml
targets:
  - name: staging-checkout
    url: https://staging.shop.example/checkout
    proxy:                          # overrides BLINK_PROXY for this target
      server: http://proxy.internal:3128   # http, https or socks5; no credentials in the URL
      bypass: "localhost,.corp.example"
      username_env: PROXY_USER      # optional, both or neither
      password_env: PROXY_PASS
    auth:                           # one of:
      type: basic                   #   HTTP basic auth
      username_env: STAGING_USER
      password_env: STAGING_PASS
    # auth:
    #   type: header                #   a header token, e.g. a WAF or staging bypass token
    #   header: X-Staging-Token     #   default Authorization
    #   value_env: STAGING_TOKEN
    #   prefix: "Bearer "           #   optional, prepended to the value
```

- Auth is sent **only to the target's own origin** (scheme, host and port). Third-party script
  hosts never receive it; the lab test `tests/test_access.py` checks this on every run.
- The auth header name and every resolved secret value are redacted from the stored HAR, so
  they never reach snapshots, reports or evidence bundles.
- A profile may also set `proxy:` (for example a regional egress); a profile proxy wins over the
  target's, which wins over `BLINK_PROXY`.

## Determinism

Every capture uses a fresh browser context with the profile's viewport, user agent, locale and
timezone, `reducedMotion: reduce`, a light colour scheme, blocked service workers, and a
stylesheet that disables animations, transitions and the text caret while screenshotting.
Blink waits for the `load` event, then network idle (up to 10 s), then `wait_for`, then
`settle_ms`. Masked elements are painted a solid colour in both the full-page and the
payment-region screenshots.

Normalization keeps structure: a volatile attribute keeps its name and a volatile element keeps
its children, so a structural change such as an added input still changes the DOM hash.

You rarely need to write `normalize` rules by hand: `blink baseline --learn` captures the page
several times and learns the values that rotate (see [learned baselines](learning.md)).

## What is captured

| Artifact | Contents | Never contains |
|---|---|---|
| `screenshot`, `region_screenshot` | PNG, masks applied | — |
| `dom` | normalized HTML | raw CSRF tokens or other values you mark volatile |
| scripts | URL or inline digest, SHA-384, `integrity`, `crossorigin`, frame, initiator chain, body blob | — |
| `har` | URLs, methods, statuses, timings | cookie values, `Authorization`/`Cookie`/`Set-Cookie` values, request bodies, response bodies |
| headers | main-document response headers | `Set-Cookie` and credential headers |
| forms | action, method, input names, types and `autocomplete` | field values |
| iframes | src, geometry, visibility, off-screen flag, sandbox | — |
| cookies | name, domain, path, flags | values |
| TLS | subject, issuer, serial, SHA-256 fingerprint, validity, SANs, trust | — |
