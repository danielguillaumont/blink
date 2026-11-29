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
- **`intel.provenance_mismatch` (high).** The URL names a fingerprinted version (for example
  `/npm/jquery@3.7.1/...`, `/ajax/libs/jquery/3.7.1/...` or `jquery-3.7.1.min.js`), but the
  content matches no file published for that version. This is how skimmers hide: they append
  code to a well-known library file. Scripts you approved in the inventory with this exact
  content pinned are exempt, such as a deliberately patched build.

There's no verdict when the URL names no version, or a version outside the fingerprinted
window (`versions`, default 40 per library).

```yaml
intel:
  libraries:
    - {name: jquery, versions: 60}
    - {name: "@popperjs/core"}
```

## Vulnerable libraries

`update` asks OSV.dev (`querybatch`) about every fingerprinted `library@version` and caches the
advisories (summary, CVE aliases, GitHub severity, fixed versions). Results are re-checked
every `refresh_days` (default 7). A script identified as a vulnerable version gives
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

- domains, which also match subdomains;
- IP addresses;
- URLs, matched on scheme, host and path;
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

- Fingerprints cover the configured libraries, the files jsDelivr serves for them, and the
  newest versions only. Self-hosted builds, bundles and minified copies made with different
  tools match nothing. That's expected: such files get no verdict rather than a false one.
- The registrable domain comes from a short built-in list of multi-label suffixes (`co.uk`,
  `com.au`, …), not the full Public Suffix List.
- RDAP data varies by registry. Some ccTLDs have no RDAP service; those domains are reported
  as `update` warnings.
- IoC lists are only as good as their source. A match is critical by default; tune it with a
  project rule if your feed is noisy.
