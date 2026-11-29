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
  rate_per_ip: 60          # report entries per minute per client (burst_per_ip: 30)
  rate_per_target: 1200    # report entries per minute per target (burst_per_target: 300)
  max_unique_per_target: 5000
  window_days: 7           # how far back scans and the report look, and how long rows are kept
  trusted_proxies: [127.0.0.1]  # peers whose X-Forwarded-For names the client
```

If the reverse proxy runs elsewhere (another container, another host), list its address or
network in `trusted_proxies`, or every visitor shares the proxy's rate-limit bucket. Never list
a network that untrusted clients can connect from: they could then choose their own bucket.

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
| `rum.reports_dropped` | medium | In the window, reports were dropped because the storage quota was full (`quota`) or the target's rate limit was hit (`rate_target`): you may be missing reports |

`rum.hash_mismatch` is one finding per script, with up to five of the reported hashes and how
many distinct ones there were. Since reports can be forged, each finding type yields at most 50
findings per target and scan (those with the most reports), plus one summary finding for the
rest.

Inline and `eval` violations, and reports from `chrome-extension:` and similar schemes, are
ignored: they're usually browser extensions and can't be attributed. Findings use the profile
`real-users`. The [compliance report](report.md) gains a **Real-user telemetry** table:
report volumes, the scripts seen in the field and whether they're in the inventory (the top 25,
those not in the inventory first, with a count of the rest), the top 25 reported destinations,
and how many reports were dropped and why.

## Abuse controls

Browsers can't authenticate their reports, so the endpoint has no authentication by design.
Instead:

- **Size:** bodies over 64 KB are refused while they're being read (`413`), whatever
  `Content-Length` says; at most 100 report entries per request.
- **Rate:** token buckets per client and per target (`429`), charged **per report entry**: a
  request is let through while the bucket holds at least one token, then costs one token per
  entry it carries (at least one), and the bucket may go into debt by up to one burst. So with
  the defaults a client gets about 60 entries a minute however it batches them. A client is
  an IPv4 address or an IPv6 /64. The target bucket is only charged for requests that parse,
  so junk can't use up a target's budget. `X-Forwarded-For` is read only from
  `collect.trusted_proxies` (default `127.0.0.1`, the reverse proxy): the right-most entry
  that isn't itself a trusted proxy.
- **Shape:** strict parsing. Unknown report types, unknown CSP directives and malformed
  entries are ignored and counted. Strings are capped at 512 characters, and URLs are cut to
  scheme, host, port and path (query strings and fragments can carry personal data). In the
  page URL, ids in the path (digit runs, UUIDs, long hex strings and tokens) become `{id}`,
  and paths are cut after 8 segments, so `/checkout/order-received/1234/` is one page.
- **Allowlist:** only configured targets (`404` otherwise), and only reports whose page is the
  target's origin or in `collect.allowed_origins`. Origins are compared lowercased and without
  default ports. Others are dropped and counted.
- **Quota and retention:** reports roll up into one row per unique tuple with a count. They're
  never kept raw. Rows not seen for `window_days` are deleted (in batches of 500, on every
  write), so storage only holds the window that scans read. Within the window, at most
  `max_unique_per_target` tuples are kept. Past that, a report is still kept if its kind,
  directive and origin (of the blocked URL or script) are new in the window, in a reserve of
  10% more rows (at least 10): flooding many paths of one origin can't hide a new skimmer
  domain. Everything else is dropped and counted, and `rum.reports_dropped` tells you.
- **Drop counters** are kept in memory and written at most every 5 seconds (and when the
  collector stops), so a flood of rejected requests costs no disk writes. `blink scan` and the
  report can lag the collector by those few seconds.
- **Off the event loop:** database writes run in a worker thread. If the store is locked for
  longer than SQLite's 30-second timeout, the request gets `503` and is counted as
  `store_busy`.
- **No reflection:** responses carry fixed messages and never echo request content.

Someone who knows the endpoint can still send fake reports for an allowed origin, at the
rate limit, and can fill the quota with tuples that look new. Treat `rum.*` findings as leads
to verify, not as proof. See the [threat model](threat-model.md).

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
