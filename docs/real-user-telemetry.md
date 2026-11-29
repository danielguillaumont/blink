# Real-user telemetry: `blink collect` and `blink csp simulate`

A scanner sees what *it* is served. Customers' browsers see what *they* are served, including
skimmers that cloak themselves from scanners. With a report-only Content-Security-Policy, real
browsers report what they load and where they connect. `blink collect` receives those reports,
and `blink scan` turns them into findings.

## 1. Run the collector

```bash
python -m pip install "blink-checkout[server]"
blink collect --host 127.0.0.1 --port 8787       # POST /r/TARGET, GET /healthz
```

`blink collect` is the one Blink component meant to face the internet. Keep it bound to
loopback and put it behind TLS. [`examples/caddy/Caddyfile`](https://github.com/danielguillaumont/blink/blob/main/examples/caddy/Caddyfile)
exposes only `/r/*` and `/healthz`, caps bodies at 64 KB and forwards the client IP. It writes
to the project's evidence store, so run it on the host that runs `blink scan` (or point both at
the same store).

```yaml
collect:
  public_url: https://reports.shop.example     # where browsers reach the collector
  allowed_origins: [https://www.shop.example]  # pages besides each target's own origin
  rate_per_ip: 60          # reports per minute per client IP (burst_per_ip: 30)
  rate_per_target: 1200    # reports per minute per target (burst_per_target: 300)
  max_unique_per_target: 5000
  window_days: 7           # how far back scans and the report look
```

## 2. Deploy the headers

```bash
blink collect snippet checkout             # policy built from the approved inventory
blink collect snippet checkout --policy csp.txt
```

```text
Reporting-Endpoints: blink="https://reports.shop.example/r/checkout"
Content-Security-Policy-Report-Only: script-src 'self' https://cdn.example 'report-sha256';
  connect-src 'self' https://api.psp.example; ...; report-uri https://reports.shop.example/r/checkout; report-to blink
```

Report-only means nothing is blocked. Browsers that support the Reporting API use `report-to`
(batched `application/reports+json`); others use `report-uri` (`application/csp-report`,
sent at once). `'report-sha256'` asks browsers that implement CSP hash reporting to report the
SHA-256 of every script they load (`csp-hash` reports).

## 3. What becomes a finding

During `blink scan`, reports from the last `window_days` are compared with every baseline of the
target and with the inventory:

| Finding | Severity | When |
|---|---|---|
| `rum.hash_mismatch` | critical | A `csp-hash` report gives a known script URL a different SHA-256 than its baseline, and the script isn't approved as `dynamic` |
| `rum.new_destination` | critical (`form-action`), high (`connect-src`), medium (others) | Real browsers tried to reach an origin no baseline ever contacted |
| `rum.script_unknown` | high | A script (`csp-hash`, or a `script-src` violation) that is neither in a baseline nor approved |

Inline and `eval` violations, and reports from `chrome-extension:` and similar schemes, are
ignored: they're usually browser extensions and can't be attributed. Findings use the profile
`real-users`. The [compliance report](report.md) gains a **Real-user telemetry** table:
report volumes, the scripts seen in the field and whether they're in the inventory, the
reported destinations, and how many reports were dropped and why.

## Abuse controls

Browsers can't authenticate their reports, so the endpoint has no authentication by design.
Instead:

- **Size:** bodies over 64 KB are refused while they're being read (`413`); at most 100
  reports per request.
- **Rate:** token buckets per client IP and per target (`429`). `X-Forwarded-For` is trusted
  only from `127.0.0.1` (the reverse proxy).
- **Shape:** strict parsing. Unknown report types and malformed entries are ignored and
  counted. Strings are capped at 512 characters, and URLs are cut to scheme, host, port and
  path (query strings and fragments can carry personal data).
- **Allowlist:** only configured targets (`404` otherwise), and only reports whose page is the
  target's origin or in `collect.allowed_origins`. Others are dropped and counted.
- **Quota:** reports roll up into one row per unique tuple with a count. They're never kept
  raw. New tuples beyond `max_unique_per_target` are dropped and counted.
- **No reflection:** responses never echo request content.

Someone who knows the endpoint can still send fake reports for an allowed origin, at the
rate limit. Treat `rum.*` findings as leads to verify, not as proof. See the
[threat model](threat-model.md).

## `blink csp simulate`: try a policy before deploying it

```bash
blink csp simulate checkout --from-inventory           # the policy suggest-csp would build
blink csp simulate checkout --policy csp.txt --write-header csp-report-only.txt
```

Blink captures the target (journey included) with the candidate policy added to every document
response as `Content-Security-Policy-Report-Only`, through request interception. It lists every
violation: directive, blocked URL or keyword (`inline`, `eval`), and the script and line that
caused it. Exit code 1 means something would be blocked. `--write-header` writes the
report-only header (reporting to `collect.public_url` when it's set) to deploy for a week
before you enforce it.

## Limitations

- Reporting API delivery is batched by the browser, and CSP hash reporting is new in Chromium.
  Not every browser sends `csp-hash` reports, so `rum.hash_mismatch` only covers browsers that
  do.
- Reports are evidence of what browsers *attempted*, as described by the browser. A malicious
  page script can't suppress CSP reports, but a compromised server can change the policy header
  itself. Compare the policy you deployed with what `blink scan` captures (`headers` detector).
