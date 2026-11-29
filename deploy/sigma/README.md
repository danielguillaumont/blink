# Sigma rules for Blink alerts

Generic [Sigma](https://sigmahq.io/) rules for the notifications that Blink's sinks send
(`schema: blink.alert.v1`). The fields are the notification's top-level keys (`detector`,
`change_type`, `severity`, `target`, `subject`, `state`, …).

| Sink | Where the fields are |
|---|---|
| Splunk HEC (`sourcetype=blink:alert`) | the event, as is |
| Elastic (ECS) | under `blink.*` (for example `blink.detector`) |
| OpenTelemetry logs | attributes `blink.<field>` |
| JSONL, webhook (generic), syslog CEF | top level (CEF: see `docs/operations.md`) |

Use a field mapping for your backend, for example with pySigma:

```yaml
# pySigma processing pipeline (Elastic)
name: blink-ecs
transformations:
  - id: blink_prefix
    type: field_name_prefix
    prefix: blink.
    rule_conditions:
      - type: logsource
        product: blink
```

| Rule | Level |
|---|---|
| `blink_dataflow_critical.yml`: card data left the page or a field was read and sent | critical |
| `blink_intel_ioc_match.yml`: a destination, script or hash is on an IoC list | critical |
| `blink_intel_domain_changed.yml`: a third-party domain changed owner since the baseline | high |
| `blink_schedule_missed_evaluation.yml`: a scheduled evaluation did not happen (PCI DSS 11.6.1) | high |
| `blink_sri_or_hash_mismatch.yml`: a script's content no longer matches its pinned hash | high |
