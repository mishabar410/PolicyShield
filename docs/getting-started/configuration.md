# Configuration

PolicyShield has a YAML policy, a server and an OpenClaw plugin. Each has its own configuration.

## YAML policy

Pass a file or directory with `policyshield server --rules PATH`. Use `default_verdict: block` for policies that should require an explicit match. Check a policy with `policyshield validate PATH` and `policyshield lint PATH` before using it.

See [Writing rules](../guides/writing-rules.md) and [Testing rules](../guides/testing-rules.md).

## HTTP server

Run `policyshield server --help` for listener and TLS options. The CLI starts in enforce mode on loopback. Use `--mode audit` to observe what rules would block during a rollout. The approval queue and emergency stop belong to the server process.

| Setting | Purpose |
| --- | --- |
| `POLICYSHIELD_API_TOKEN` | Runtime API token for the OpenClaw plugin. |
| `POLICYSHIELD_ADMIN_TOKEN` | Separate operator token for approvals and policy changes. |
| `POLICYSHIELD_FAIL_MODE` | Server behavior on evaluation failures. The CLI defaults to `closed`. |
| `POLICYSHIELD_TRACE_DIR` | Directory for decision traces and the `audit/` event subdirectory. |
| `POLICYSHIELD_TRACE_PRIVACY` | Hash tool arguments in decision traces. The CLI defaults to `true`. |
| `POLICYSHIELD_TELEGRAM_TOKEN`, `POLICYSHIELD_TELEGRAM_CHAT_ID` | Select Telegram approvals when both are set. Otherwise the server uses its in-memory approval queue. |

The Python library also supports constructing an engine from a `policyshield.yaml` configuration file through `policyshield.config.loader`. See `policyshield config --help` for commands to manage that file. The `server` command uses its flags and environment together with the policy from `--rules`.

## OpenClaw plugin

The plugin lives in the Gateway and has its own timeout, credentials and fail-open setting. See [OpenClaw plugin configuration](../integrations/openclaw.md#plugin-configuration).
