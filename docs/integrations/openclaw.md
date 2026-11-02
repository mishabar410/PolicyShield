# OpenClaw

PolicyShield registers an OpenClaw `before_tool_call` hook. It sends the proposed tool name, arguments and session key to the PolicyShield HTTP server. The hook applies the returned decision before OpenClaw executes the tool.

## Try it locally

The [repository walkthrough](https://github.com/mishabar410/PolicyShield#run-the-demo) runs OpenClaw 2026.12.1 on loopback with isolated state and synthetic notes. It verifies approvals and denials against the contents of the draft file. Direct calls use the [tools invoke API](https://docs.openclaw.ai/gateway/tools-invoke-http-api). A second scenario drives a real agent turn through the [Gateway chat endpoint](https://docs.openclaw.ai/gateway/openai-http-api) with deterministic responses from a local fixture.

## Install from a checkout

Run these commands from the repository root:

```sh
pip install -e '.[server]'
npm --prefix plugins/openclaw ci
npm --prefix plugins/openclaw run build
```

Choose a YAML policy that names the tools in your deployment. The runtime token belongs to the Gateway plugin. Keep the operator token out of the plugin's config.

```sh
export POLICYSHIELD_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export POLICYSHIELD_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
policyshield server --host 127.0.0.1 --port 8100 --rules ./rules.yaml
```

In a second terminal, link the local plugin after reviewing its source:

```sh
openclaw plugins install --link ./plugins/openclaw --force
```

Merge the following configuration into `openclaw.json`, with the same value as `POLICYSHIELD_API_TOKEN`. If your Gateway already uses `plugins.allow`, add `policyshield` to that list.

```json
{
  "plugins": {
    "entries": {
      "policyshield": {
        "enabled": true,
        "config": {
          "url": "http://127.0.0.1:8100",
          "api_token": "<runtime token>",
          "fail_open": false
        }
      }
    }
  }
}
```

After the Gateway loads the plugin, run `openclaw plugins inspect policyshield --runtime --json` and look for the `before_tool_call` hook. Check both a permitted and a denied tool call through the execution path you intend to use. Runtime inspection verifies registration. A tool call verifies dispatch.

## Approvals and operations

List requests with `GET /api/v1/pending-approvals` and resolve one with `POST /api/v1/respond-approval`:

```sh
curl -fsS http://127.0.0.1:8100/api/v1/pending-approvals \
  -H "Authorization: Bearer $POLICYSHIELD_ADMIN_TOKEN"

curl -fsS http://127.0.0.1:8100/api/v1/respond-approval \
  -H "Authorization: Bearer $POLICYSHIELD_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"approval_id":"<id from the previous request>","approved":true,"responder":"operator"}'
```

When both tokens are configured, the runtime token can check calls and poll their approval status. The operator token protects approval responses, the pending queue, kill/resume, reloading, policy compilation and application, and clearing session taint. With a single configured token, that token serves both roles. The in-memory approval queue is local to the server process.

Every request to `POST /api/v1/check` is evaluated against current policy and session state. Retries perform a new check and may create a new approval request.

## Plugin configuration

| Option | Default | Effect |
| --- | --- | --- |
| `url` | `http://127.0.0.1:8100` | PolicyShield origin. |
| `api_token` | Empty | Bearer token for the PolicyShield runtime API. |
| `mode` | `enforce` | `disabled` skips policy checks and output scans in the plugin. |
| `fail_open` | `false` | Opt into allowing calls on transport failures and HTTP 5xx. Rejected requests and malformed decisions still block. |
| `timeout_ms` | `5000` | HTTP timeout per request. |
| `approve_timeout_ms` | `60000` | Total time the plugin waits for approval. |
| `approve_poll_interval_ms` | `2000` | Delay between approval status requests. |
| `max_result_bytes` | `10000` | Max serialized JavaScript string length sent for output scanning. |
| `inject_constraints` | `false` | Add a policy summary to the model prompt. Requires `plugins.entries.policyshield.hooks.allowConversationAccess: true`. |

Review `fail_open` when upgrading an existing deployment. The default changed from `true` to `false`, while an explicit value in existing config still takes precedence. Set `POLICYSHIELD_FAIL_MODE=closed` for the server if your environment overrides the default.

The plugin requests a Gateway hook budget long enough to check policy and wait for approval. If you set an OpenClaw timeout override for `before_tool_call`, keep it above the sum of `timeout_ms` and `approve_timeout_ms`. See [OpenClaw hook budgets](https://docs.openclaw.ai/plugins/hooks/reference).

## Audit events

The CLI server writes decision traces under `POLICYSHIELD_TRACE_DIR` and HTTP lifecycle events in its `audit/` subdirectory. Lifecycle records omit arguments and tool output.

| Event | Meaning | Correlation fields |
| --- | --- | --- |
| `policy_decision` | PolicyShield evaluated the call and returned a verdict. | `request_id`, optional `approval_id` |
| `approval_observed` | A poll read an approved or denied decision from the backend. Repeated polls can record the same result. | `approval_id` |
| `execution_observed` | The runtime reported a returned value or an error. | `request_id` |

OpenClaw call IDs correlate pre- and post-call hooks when both receive the same call ID. Direct calls in the demo exercise policy and approval. The agent scenario verifies all three events for one write and checks the resulting draft independently.

## Limitations

- Coverage depends on the OpenClaw dispatch path and enabled plugin. Use OS isolation and OpenClaw tool permissions for execution and filesystem boundaries.
- PolicyShield evaluates the arguments it receives from OpenClaw. Review any other hooks that can rewrite arguments on the same invocation path. See [OpenClaw tool hook ordering](https://docs.openclaw.ai/plugins/hooks/tool-policy).
- The post-call hook sends a bounded prefix of the result to the PolicyShield server and logs detected PII types. It runs after the tool and cannot withhold the result from the model.
- Execution records depend on the runtime dispatching a post-call hook with the tool call ID and a result or error. Treat a missing event as an unknown outcome.
