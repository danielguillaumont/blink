# ADR 0012: SIEM sinks over stdlib HTTP, signed evidence bundles, MCP SDK 2.x and a redact-first `explain`

- **Status:** accepted
- **Date:** 2026-11-29
- **Phase:** 20

## Context

Phase 20 adds Splunk, Elastic and OpenTelemetry outputs, a forensic export, a read-only MCP
server and `blink explain`. Four choices needed recording, and one is a deviation: the plan
and `pyproject.toml` named `mcp>=1.2,<2`, but the current SDK is 2.x.

## Decision

1. **SIEM sinks use the standard library's HTTP client**, like the existing webhook sink
   (ADR 0003). They add no new core dependencies. Credentials go only over HTTPS with TLS
   verified (`ca_file` covers a private PKI). Plain HTTP is accepted only for a loopback
   collector. Redirects are refused, since urllib would forward the `Authorization` header to
   the target. A non-JSON `200` is a failure. Error text from the service is bounded and
   scrubbed of the request's credentials before it is logged, dead-lettered or written to the
   ledger. Secrets come only from environment variables (`token_env`, `api_key_env`,
   `headers_env`). All three go through the existing dispatcher, so they share
   its retries, exponential backoff, dead-letter file and `alert.dead_letter` ledger record.
   Elastic receives ECS documents through `_bulk` with the `create` op, so it works with data
   streams. OTLP uses OTLP/HTTP JSON logs, so it works with any collector and needs no gRPC
   dependency. The Sigma rules live in `deploy/sigma/` and target the `blink.alert.v1` fields.
2. **Evidence bundles are zips signed with the ledger key.** There's one trust root for the
   ledger, reports and bundles. The signature covers a domain-separated digest
   (`blink-evidence-manifest:v1:` plus the manifest's SHA-256), so a signature over one kind
   of document can't be replayed as another. The manifest lists every file. Verification
   rejects extra and missing files as well as changed ones. The copy of the public key inside
   the bundle proves nothing by itself, because anyone who rebuilds a bundle can re-sign it.
   So `verify` reports `OK` (exit 0) only against a pinned key (`--public-key`) or the
   verifying host's own ledger key. Otherwise an intact bundle is `UNPINNED` and exits 2,
   unless `--allow-unpinned` is passed. A corrupt zip member is a failure, never a crash.
   Blobs that retention had already pruned are listed in the manifest as `omitted_blobs`.
3. **`blink mcp` targets the MCP Python SDK 2.x (`mcp>=2.3,<3`).** 1.x is superseded; 2.x
   renamed FastMCP to `MCPServer`, and its in-process `Client` makes the protocol smoke test
   cheap. This is the deviation from the plan. The tools are plain methods on
   `ReadOnlyTools`, so they're tested without the SDK, and the SDK binding is a short loop that
   marks every tool read-only and non-destructive. The tools open the store with SQLite's
   `mode=ro` and `query_only`. They never create, migrate or write it, and a store with an
   older schema is an error rather than an upgrade.
4. **`blink explain` redacts first and is advisory.** Exactly one function builds the
   payload, and the redactor runs over all of it. `--dry-run` prints the payload, so the user
   can see what would leave the machine. The default model is `claude-opus-5-5` and can be
   changed in config and per call. Requests use adaptive thinking and opt into the API's
   server-side refusal fallback. The key comes from an environment variable. The answer is
   printed and never written back. Only a SHA-256 of the whole request is recorded in the
   ledger: the model, the parameters, the system prompt and the redacted finding. That keeps
   an audit trail of what was sent without storing it again. `--dry-run` prints the same
   digest.

## Consequences

- The core install is unchanged. `[ai]` (anthropic) and `[mcp]` (mcp) are optional. The CI
  quality job installs both, runs mypy and pip-audit over them, and runs their tests. The
  test matrix runs without them and checks that the features skip cleanly.
- The live Anthropic call can't run in CI without a key. Its test is skipped unless
  `ANTHROPIC_API_KEY` and `BLINK_LIVE_AI=1` are set (see "Optional follow-ups" in `docs/progress.md`).
- A run's canary values are never stored, so `explain` can't pass them to the redactor for
  an old finding. It removes them by shape instead: the test PAN range, any Luhn-valid number,
  the canary e-mail, name, postcode and phone, also inside base64 or hex. It also removes the
  target's literal `test_data` and the secrets its placeholders name. The CVC and expiry have
  no distinctive shape. Findings never hold them, and query strings, where a skimmer would put
  them, are stripped.
- `explain` can be fed attacker-written text. The system prompt marks the finding as data,
  and since Blink never acts on the answer, a manipulated summary can mislead a reader but
  can't change Blink's state.
