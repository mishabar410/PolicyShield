# PolicyShield for OpenClaw

OpenClaw calls PolicyShield before executing a tool. PolicyShield evaluates a YAML policy and returns a decision. The plugin can block the call, replace its arguments, or wait for operator approval.

The plugin requires a reachable PolicyShield HTTP server. See the [integration guide](https://github.com/mishabar410/PolicyShield/blob/main/docs/integrations/openclaw.md) for configuration and the [repository demo](https://github.com/mishabar410/PolicyShield#run-the-demo) for a run against a real Gateway.

The current checkout blocks calls by default if the server is unavailable. The plugin also scans tool output after execution and logs detected PII types. The OpenClaw Gateway controls which tool paths dispatch the hook.
