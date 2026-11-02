# Deploy PolicyShield

Use the [OpenClaw guide](integrations/openclaw.md) for the plugin configuration. This page starts one PolicyShield process with the repository's Docker Compose file.

Run the commands from the repository root with Docker Compose and Python installed. Put your rules in `policies/` and validate them before starting the server.

```sh
export POLICYSHIELD_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export POLICYSHIELD_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
docker compose up -d --build policyshield
curl -fsS http://127.0.0.1:8100/readyz
curl -fsS http://127.0.0.1:8100/api/v1/status \
  -H "Authorization: Bearer $POLICYSHIELD_API_TOKEN"
```

Compose publishes the port on host loopback, mounts policies read-only and writes traces to the `policyshield-traces` volume. The runtime token goes to the OpenClaw plugin. Keep the operator token for approvals and policy changes.

The default approval backend stores pending requests in process memory. Keep this deployment at one replica. A restart loses pending approvals. If OpenClaw is on a different host, protect the connection and restrict which peers can reach the policy API before exposing the listener.

The CLI hashes tool arguments in decision traces by default. Keep access to the trace volume restricted. For runtime errors, inspect `docker compose logs policyshield`.
