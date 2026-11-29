# ADR 0011: Threat intel is a separate offline cache, filled only by `blink intel update`

- **Status:** accepted
- **Date:** 2026-11-29
- **Phase:** 19

## Context

Phase 19 enriches findings with library provenance (jsDelivr), vulnerabilities (OSV.dev),
domain registration (RDAP) and imported IoCs. Four questions were open.

1. Where the data lives.
2. When the network is used.
3. How to fingerprint library files cheaply.
4. How "registrar or nameserver change since baseline" is defined.

## Decision

1. **A separate SQLite file, `<store>/intel.db`, with its own migrations.** It reuses the
   store's `Database` class. It's a rebuildable cache, not evidence, so it stays out of the
   signed ledger and the evidence store's schema. Deleting it loses nothing that can't be
   fetched again.
2. **Only `blink intel update` makes network calls.** `blink scan` opens the cache read-only and
   never creates it, so scans stay offline, deterministic and free of third-party traffic.
   `--offline` makes `update` a no-op that reports the cache.

   Fetching uses urllib from the standard library (no new dependency). It allows HTTPS only,
   for the first URL and every redirect; plain HTTP is allowed to loopback for the lab. It
   sends a generic User-Agent, has a 20 MB response cap and a configurable timeout.
3. **Library hashes come from the jsDelivr file-listing API.** It publishes each file's
   SHA-256, which is enough to match a script's content. No files are downloaded. Only stable
   versions are fingerprinted, and only the newest N per library. A provenance verdict is
   given only when the URL names a fingerprinted version.
4. **Domain records keep history.** A row is added only when the registration date, registrar
   or nameservers differ from the previous row. The reference is the record that was current
   when the baseline was captured, or the oldest record if the domain was first looked up
   after the baseline. Re-baselining accepts a change. Timestamps are stored with
   microseconds and compared as datetimes.

The registrable domain uses a short built-in list of multi-label suffixes rather than the
Public Suffix List, which would need another dependency or download. For hosts reached by IP
or internal name, `intel.host_aliases` maps them to a domain. The lab uses that mapping
together with `intel.rdap_url`, its simulated RDAP registry.

## Consequences

- The tests use recorded jsDelivr, OSV and RDAP responses (`tests/fixtures/intel/`, recorded
  on 2026-11-29). A provenance test identifies the real jQuery 3.7.1 file from the npm-fetched
  corpus, and the lab e2e talks only to loopback.
- RDAP and OSV learn which domains and library versions a merchant uses. This is documented,
  and `rdap_url` lets a private mirror be used instead.
- Library provenance can't judge custom bundles. That's by design: they get no verdict rather
  than a false one.
