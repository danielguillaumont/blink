# Threat intel and provenance

Change detection tells you *that* something changed. Threat intel tells you whether the change
looks bad:

- the script is a published library version with known vulnerabilities;
- the script claims to be jQuery 3.7.1 but isn't;
- data goes to a domain registered last week;
- the CDN's domain was just sold;
- a destination is on your threat feed.

```bash
blink intel update            # library fingerprints, OSV advisories, RDAP for observed domains
blink intel import feed.txt   # IoCs: text list, CSV or MISP JSON
blink intel status
blink scan                    # reads the cache only; works offline
```

All of this lives in one local SQLite cache, `<store>/intel.db`. It's a cache, not evidence,
and you can delete it and rebuild it. **Only `blink intel update` reaches the network.** Scans
read the cache, never call jsDelivr, OSV.dev or RDAP servers, and keep working offline. Run
`blink intel update` from cron or your scheduler, for example daily.

## Library provenance

For each library in `intel.libraries` (by default jQuery, jQuery UI and Migrate, Bootstrap,
Lodash, Underscore, React, Vue, Angular, Moment, Axios, core-js, Swiper and Slick), `update`
fetches the SHA-256 of every `.js` file of the newest stable versions from the jsDelivr API.
Published versions never change, so each one is fetched once.

During a scan, every external script's SHA-256 is looked up:

- **Known file.** The script is, byte for byte, a published file. Other findings for that
  script gain `library` and `library_version` attributes, and the version is checked against
  OSV.
- **`intel.provenance_mismatch`.** The URL names a fingerprinted version, but the content is
  not a file published for that version. This is how skimmers hide: they append code to a
  well-known library file. The `basis` attribute says what the verdict rests on, and the
  default rules grade it from that:

  | `basis` | When | Severity |
  |---|---|---|
  | `content` | the bytes are a published file of a *different* release, for example jQuery 3.4.1 served as `/npm/jquery@3.7.1/...` (a downgrade to a vulnerable version) | high |
  | `path` | a CDN-style path names the release (`/npm/jquery@3.7.1/...`, `/jquery@3.7.1/...`, `/ajax/libs/jquery/3.7.1/...`), the release publishes a file of that name, and the content matches none of its files | high |
  | `filename` | only the file name names the release (`jquery-3.7.1.min.js`, as on code.jquery.com or a self-hosted copy) and the content matches nothing | medium |

  The file-name basis is graded lower because self-hosted copies are often rebuilt or
  re-minified under the upstream name. Scripts you approved in the inventory with this exact
  content pinned are exempt from all three, such as a deliberately patched build.

There's no verdict when the URL names no version, a version outside the fingerprinted window
(`versions`, default 40 per library), or, for a path claim, a file name the release doesn't
publish. jsDelivr generates `.min.js` copies of unminified files on request, and cdnjs builds
its own. Their bytes can't be compared with anything published, so they get no verdict
rather than a false one.

```yaml
intel:
  libraries:
    - {name: jquery, versions: 60}
    - {name: "@popperjs/core"}
```

## Vulnerable libraries

`update` asks OSV.dev (`querybatch`) about every fingerprinted `library@version` and caches the
advisories (summary, CVE aliases, GitHub severity, fixed versions). Results are re-checked
every `refresh_days` (default 7). If one advisory of a version can't be fetched, that version
isn't marked as checked. The next `update` retries it, so an advisory is never silently
missing until the next refresh. A script identified as a vulnerable version gives
`intel.vulnerable_library`:

| Worst advisory severity | Finding severity |
|---|---|
| critical | high |
| high, moderate | medium |
| low, unknown | low |

The evidence lists each advisory with its OSV link and the versions that fix it.

## Domain age and ownership (RDAP)

`update` looks up the registrable domain (for example `cdn.vendor.co.uk` becomes
`vendor.co.uk`) of every third-party script host, data destination, form action and iframe in
every baseline and the latest snapshots. It uses RDAP through the IANA bootstrap file. Each
lookup records the registration date, registrar and nameservers, and keeps a history of
changes.

- **`intel.new_domain` (high).** The domain was registered fewer than `new_domain_days`
  (default 30) days ago. Skimmer infrastructure is usually registered days before use.
- **`intel.domain_changed`.** The registrar, nameservers or registration date changed since
  the baseline was captured. It's **critical** when the domain serves a script to the payment
  page, and high otherwise. That's the polyfill.io signal: the domain was sold in February 2024
  and its new owner later injected code into more than 100,000 sites. After you confirm the
  change, re-baseline, and the new registration becomes the reference.

Findings from other detectors gain `domain_age_days` and `domain_registrar` attributes, so
rules can use them. The default rules already raise a new destination on a domain younger
than 30 days to critical:

```yaml
rules:
  - id: my.new-script-on-young-domain
    detector: scripts
    change_type: added
    when: {domain_age_days: {lt: 90}}
    severity: critical
    why: A new script served from a domain registered in the last 90 days.
```

IP addresses, `localhost` and single-label names aren't looked up. For a host reached through
an IP or an internal name, map it to its real domain with `host_aliases`. `rdap_url` points
every lookup at one RDAP server (a private mirror). The lab uses both.

## Indicators of compromise

```bash
blink intel import skimmer-domains.txt                 # one per line; # comments; defanged ok
blink intel import feed.csv --source vendor-feed       # header with value/indicator + type
blink intel import misp-event.json --replace           # MISP event or /events/restSearch export
```

The importer recognizes:

- domains, which also match subdomains (`evil.example` matches `cdn.evil.example`, not
  `notevil.example`); a public suffix such as `co.uk` or a bare TLD is skipped, since it
  would match every site under it;
- IP addresses, IPv4 and IPv6;
- URLs, matched on scheme, host and path. Both sides are normalized the same way: lower-case
  host, no trailing dot (`evil.example.` is `evil.example`), no default port, IPv6 hosts in
  brackets, no query or fragment. A URL with an invalid port is skipped and counted, and the
  rest of the file still imports;
- SHA-256 hashes, as hex or `sha256-` SRI;
- SHA-384 hashes, as hex or SRI.

From MISP it reads `domain`, `hostname`, `url`, `ip-dst`, `ip-src`, `sha256` and `sha384`, and
composite types such as `domain|ip` and `filename|sha256`. It reads them in event attributes
and in objects. A match against a destination, form action, iframe, script URL or script hash
gives **`intel.ioc_match` (critical)**. `--replace` drops everything previously imported under
the same `--source`.

## Configuration

```yaml
intel:
  enabled: true                 # use the cache during scans
  db: intel.db                  # relative to the store directory
  new_domain_days: 30
  refresh_days: 7               # re-check OSV and RDAP after this many days
  jsdelivr_url: https://data.jsdelivr.com/v1
  osv_url: https://api.osv.dev/v1
  rdap_bootstrap_url: https://data.iana.org/rdap/dns.json
  rdap_url: null                # one RDAP server for every domain
  host_aliases: {}              # "host" or "host:port" -> domain
  timeout_seconds: 15
```

Every source must use HTTPS, and so must every redirect. Plain HTTP is allowed only to
loopback, for the lab. Requests carry a generic `blink-intel/<version>` User-Agent and nothing
about your project. RDAP and OSV learn which domains and library versions your pages use.
Point `rdap_url` at an internal mirror if that matters to you.

## Limitations

- Fingerprints cover the configured libraries, the files jsDelivr lists for them, and the
  newest versions only. Bundles, and self-hosted builds whose URL names no version, match
  nothing and get no verdict. A self-hosted copy named like the upstream file
  (`jquery-3.7.1.min.js`) but rebuilt or re-minified *does* get a medium `provenance_mismatch`
  (`basis: filename`). Approve it in the inventory with its hash pinned, or rename it.
- The registrable domain comes from a short built-in list of multi-label suffixes (`co.uk`,
  `com.au`, …), not the full Public Suffix List.
- RDAP data varies by registry. Some ccTLDs have no RDAP service; those domains are reported
  as `update` warnings.
- IoC lists are only as good as their source. A match is critical by default; tune it with a
  project rule if your feed is noisy.
