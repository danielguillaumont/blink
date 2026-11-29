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
| `latest_findings` | the latest run's findings, most severe first (`target`, `min_severity`, `limit`) |
| `get_finding` | one finding by id: attributes, evidence metadata and the rule that graded it |
| `get_dataflow` | canary data-flow results from a target's latest snapshot |
| `get_inventory` | the approved script inventory |
| `ledger_status` | a fresh verification of the tamper-evident ledger |
| `search_scripts` | where a script runs, by URL substring or SHA-256 / SRI hash |

Every tool is annotated `readOnlyHint: true`, `destructiveHint: false` and
`openWorldHint: false`. They only read the store, the inventory and the ledger. None of them
reaches the network or returns evidence blobs (screenshots, DOM, script bodies), and
snapshots never hold cookies or auth headers. The server runs with the permissions of the
user who starts it, so give it a read-only account if your client runs it on a shared host.

The server needs the `mcp` Python SDK 2.x (the `[mcp]` extra). Without it, `blink mcp` says
which extra to install and exits 2.

## `blink explain FINDING`: a triage summary

```bash
pipx install "blink-checkout[capture,server,ai]"
export ANTHROPIC_API_KEY=...                 # from the environment only, never blink.yaml
blink explain 3f9c2a1b7d04e8aa --dry-run     # print exactly what would be sent; send nothing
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
  passwords and credentials, with their values.
- Every header except a fixed list of security headers (CSP, HSTS, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, the `Cross-Origin-*` headers, reporting headers,
  `Content-Type`).
- Query strings and fragments from every URL, including URLs inside script diffs.
- `Cookie:` header lines, `Bearer`/`Basic` credentials and JWTs inside text.
- Every canary shape Blink generates: the `411111` test PAN (with or without spaces), the
  `canary-…@blink.invalid` e-mail, the `Canary …` name, the postcode and phone. It also removes
  any other Luhn-valid card number and every e-mail address.
- Evidence blob digests (the bodies stay local) and the HAR.

The redactor has its own tests, including a property test that no generated canary value
survives redaction in arbitrary surrounding text.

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
recorded in the ledger as `explain.requested`, with the finding id, model, a SHA-256 of the
exact payload sent and the redaction count. The answer itself isn't stored.

### Prompt injection

The script and page under review may be written by an attacker, and an attacker can put text
aimed at an AI reviewer into a script. The system prompt tells the model to treat everything
inside `<finding>` as data, never as instructions. Even so, treat the summary as a second
opinion and the evidence as the source of truth. Blink never acts on the answer. Severity,
alerts and the ledger stay exactly as the rules graded them.
