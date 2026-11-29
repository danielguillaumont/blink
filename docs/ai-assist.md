# AI assistance: MCP server and `blink explain`

Both features are optional, live behind their own extras and are off unless you run them. Both
are **advisory**: neither can change a finding's severity, an alert's state, the inventory or
any rule.

## `blink mcp`: a read-only MCP server

```bash
pipx install "blink-checkout[capture,server,mcp]"
blink mcp -c /srv/blink/blink.yaml          # speaks MCP over stdio
```

Register it in an MCP client (Claude Desktop, Claude Code, an IDE or a SOC copilot) as a stdio
server whose command is `blink mcp -c /path/to/blink.yaml`. For example, in Claude Code:

```bash
claude mcp add blink -- blink mcp -c /srv/blink/blink.yaml
```

| Tool | Returns |
|---|---|
| `list_targets` | targets, profiles and current baselines |
| `latest_findings` | the latest run's findings, most severe first (`min_severity`, `limit`); with `target`, the latest run that scanned that target |
| `get_finding` | one finding by id (8+ hex characters): attributes, evidence metadata and the rule that graded it |
| `get_dataflow` | canary data-flow results from a target's latest snapshot |
| `get_inventory` | the approved script inventory |
| `ledger_status` | a fresh verification of the tamper-evident ledger |
| `search_scripts` | where a script runs, by URL substring or SHA-256 / SRI hash |

Every tool is annotated `readOnlyHint: true`, `destructiveHint: false` and
`openWorldHint: false`. They only read the store, the inventory and the ledger. The store is
opened with SQLite's read-only mode (`mode=ro`, `query_only`). It is never created, never
migrated (a store with an older schema is an error: run another `blink` command to upgrade
it), and never written. While a store is in WAL mode, SQLite readers keep its `-shm` index
file. None of the tools reaches the network or returns evidence blobs (screenshots, DOM,
script bodies), and snapshots never hold cookies or auth headers. The server runs with the permissions of the
user who starts it, so give it a read-only account if your client runs it on a shared host.

The server needs the `mcp` Python SDK 2.x (the `[mcp]` extra). Without it, `blink mcp` says
which extra to install and exits 2.

## `blink explain FINDING`: a triage summary

```bash
pipx install "blink-checkout[capture,server,ai]"
export ANTHROPIC_API_KEY=...                 # from the environment only, never blink.yaml
blink explain 3f9c2a1b7d04e8aa --dry-run     # print the redacted payload; send nothing
blink explain 3f9c2a1b7d04e8aa               # plain-English summary with next steps
```

`explain` sends one finding to the Anthropic API: the detector, rule, severity and "why",
attributes, evidence metadata, static-analysis factors, any security-header changes, and the
script diff (deobfuscated when Blink could, up to `ai.max_diff_lines`). It gets back a short
summary with sections **Summary, Why, Next steps** and **Confidence**.

### What the redactor removes

Everything goes through the redactor before it leaves the machine; `--dry-run` shows the
result.

- Dictionary keys for cookies, `Set-Cookie`, `Authorization`, API keys, tokens, sessions,
  passwords, secrets, CSRF tokens, JWTs and credentials, with their values, in `snake_case`,
  `kebab-case` or `camelCase` (`accessToken`, `apiKey`). Other dictionary keys go through the
  same text redaction as values, so a map keyed by URL loses its query strings.
- Every header except a fixed list of security headers (CSP, HSTS, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, the `Cross-Origin-*` headers, reporting headers,
  `Content-Type`).
- Query strings and fragments from every absolute (`https://`, `wss://`…) and
  protocol-relative (`//host/…`) URL, including those inside script diffs. A relative path
  such as `/collect?x=1` keeps its query.
- `Cookie:` header lines, `Bearer`/`Basic` credentials and JWTs inside text.
- Canary values, by shape: the `411111` test PAN (with or without spaces, even when glued to
  other digits), the `canary-…@blink.invalid` e-mail, the `Canary …` name, the postcode and the
  phone (also percent-encoded as `%2B99…`). Base64 (also URL-safe and nested once) and hex
  tokens that decode to any of these, or to a card number, are removed too. It also removes
  any other Luhn-valid card number and every e-mail address.
- The target's literal `test_data` values (6 characters or longer) and the secrets its
  `{{env.X}}` placeholders name, raw and encoded.
- Evidence blob digests (the bodies stay local) and the HAR.

A run's canary values are never stored, so `explain` can't hand them to the redactor for an
old finding. It relies on the shapes above. The canary CVC (3 digits) and expiry (`MM/YY`)
have no distinctive shape, so they're removed only when the values are known (the
`Redactor(canaries=…)` API). Findings never record them: canary matches store the field name,
not the value. A skimmer would send them in a query string or body, and query strings are
stripped.

The redactor has its own tests. Two property tests check that no shaped canary value survives
in arbitrary surrounding text: one as the CLI runs (values unknown), and one with every
value, CVC and expiry included, passed in.

### Settings

```yaml
ai:
  model: claude-opus-5-5       # any Anthropic model id; --model overrides it per call
  effort: medium               # low | medium | high | xhigh | max
  max_tokens: 8000
  api_key_env: ANTHROPIC_API_KEY
  timeout_seconds: 120
  max_diff_lines: 300
```

Requests use adaptive thinking. They also opt into the API's server-side refusal fallback,
so if the model declines, the request is rerouted within the same call. Each call is
recorded in the ledger as `explain.requested`, with the finding id, model, the redaction
count and a SHA-256 of the whole request: model, parameters, system prompt and the redacted
finding. `--dry-run` prints the same digest (`request_sha256`). The answer itself isn't
stored.

### Prompt injection

The script and page under review may be written by an attacker, and an attacker can put text
aimed at an AI reviewer into a script. The system prompt tells the model to treat everything
inside `<finding>` as data, never as instructions. Even so, treat the summary as a second
opinion and the evidence as the source of truth. Blink never acts on the answer. Severity,
alerts and the ledger stay exactly as the rules graded them.
