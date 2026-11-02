# CLI

Run `policyshield --help` to list the available commands. For flags and defaults, run `policyshield COMMAND --help`.

## Validate a policy

```sh
policyshield validate examples/openclaw-policy/rules.yaml
policyshield lint examples/openclaw-policy/rules.yaml
policyshield check --rules examples/openclaw-policy/rules.yaml \
  --tool demo_note --args '{"action":"read","note":"public"}' --json
```

The check reports the verdict and matched rule. An allowed call exits with status 0. Other verdicts exit with status 2. Run an approval scenario with the [OpenClaw demo](../integrations/openclaw.md#try-it-locally) to exercise the asynchronous operator flow.

Use `policyshield test examples/openclaw-policy/cases.yaml` for [YAML policy test cases](testing-rules.md).

## Start or inspect a server

```sh
policyshield server --rules examples/openclaw-policy/rules.yaml
policyshield openapi --rules examples/openclaw-policy/rules.yaml
```

For tokens, operator commands and plugin installation, see the [OpenClaw guide](../integrations/openclaw.md). For Compose, see [Deployment](../deployment.md).

## Inspect decision traces

```sh
policyshield trace search --dir ./traces
policyshield trace violations ./traces/trace_YYYYMMDD_HHMMSS.jsonl
```

The root decision traces support search and replay. The `audit/` subdirectory contains HTTP lifecycle events; see the [audit field reference](../integrations/openclaw.md#audit-events).
