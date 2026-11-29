# Forensic evidence bundles

`blink evidence export` packages everything Blink holds about a run, or a period, into one
signed zip that someone else can check without access to your Blink host. It's meant for an
incident hand-off (to a forensics firm, your acquirer or a QSA) and for keeping evidence
after the store's retention window has passed.

```bash
blink evidence export --run 20261128T120000Z-ab12cd --by "dana@example.com"
blink evidence export --from 2026-11-01 --to 2026-12-01 --out q4-evidence.zip
blink evidence verify q4-evidence.zip --public-key "$(cat ledger_ed25519.pub)"
```

`--by` names who exported it. It goes into the custody record; the default is the OS user.

## What's in the bundle

| Path | Contents |
|---|---|
| `runs/<run id>.json` | the run: target results and every graded finding |
| `snapshots/<id>.json` | each baseline and current snapshot the runs used |
| `blobs/<sha256>` | the evidence those snapshots and findings reference: screenshots, DOM, script bodies, overlays |
| `ledger.jsonl` | the ledger records from the period, hash-chained |
| `ledger_head.json` | the signed ledger head at export time |
| `CUSTODY.json` | the chain of custody: who exported it, from which host, when, with which Blink version |
| `MANIFEST.json` | schema `blink.evidence.v1`: every file with its SHA-256, size and media type, plus the public key |
| `MANIFEST.sig` | an ed25519 signature, made with the ledger key, over the manifest |

Snapshots never contain cookie values, `Authorization` headers or form data, so the bundle
doesn't either. Exporting appends an `evidence.exported` record to the ledger, with the
manifest hash, so the store itself keeps a record that the bundle exists.

## Verification

`blink evidence verify` exits 0 only if all of these hold:

1. every file in the zip is listed in the manifest, and every listed file is present;
2. every file's SHA-256 and size match the manifest;
3. the manifest signature verifies, against `--public-key` if you give one (recommended: pin
   the key you got out of band, not the copy inside the bundle);
4. each ledger record in the excerpt matches its own hash and follows the one before it, and
   the ledger head's signature verifies with the same key as the manifest.

Anything else exits 1 and lists each problem, for example
`runs/….json was modified (hash mismatch)`,
`blobs/… is not listed in the manifest (added after export)` or
`CUSTODY.json is listed in the manifest but missing`. Use `--json` for a machine-readable
result. Verification runs offline and needs no Blink store.

## Limits

- The signature proves the bundle came from the holder of the ledger key and hasn't changed
  since. It doesn't prove the captures themselves were honest. That rests on the scanning
  host, as described in the [threat model](threat-model.md).
- Custody records are appended by `export` only. If you pass a bundle on, keep your own
  hand-off log next to it; adding a file to the zip breaks verification, as it should.
