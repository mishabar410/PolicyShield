# Security policy

Report security issues privately to **mb050574@gmail.com** with the affected version, deployment setup and a minimal description. Include only synthetic inputs or sanitized evidence.

The release history and compatibility notes live in [CHANGELOG.md](CHANGELOG.md). The repository's runtime check pins one OpenClaw version. The [OpenClaw guide](docs/integrations/openclaw.md) records that version and how to verify the hook for your execution path.

## Trust boundaries

- PolicyShield evaluates a tool call when OpenClaw dispatches the installed plugin. OpenClaw and the operating system still own tool permissions and isolation.
- Give the plugin a runtime API token. Keep a distinct operator token for approvals and administrative actions. See the [deployment guide](docs/deployment.md).
- Protect access to policy files and trace storage. Hashes of low-entropy inputs may still disclose information. Local traces can be modified by anyone with filesystem access to them.
- Use one server process for in-memory approvals. Pending approvals are lost when that process restarts.
- Output scanning is observational. A post-call detection can inform follow-up policies, and the original tool output may already have reached the caller.

See [architecture decisions](PHILOSOPHY.md) for the decision path and what the demo establishes.
