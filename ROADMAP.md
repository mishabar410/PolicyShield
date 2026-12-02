# Roadmap

The supported walkthrough is OpenClaw tool call → PolicyShield rule decision → tool outcome → audit record. The [architecture notes](PHILOSOPHY.md) define the trust and deployment boundaries.

## Next work

- Record operator approval outcomes alongside the original decision and correlate them in the audit output.
- Compare the public Python clients and consolidate their overlapping behavior while preserving existing imports.
- Run a shared set of policy cases through the synchronous library and HTTP server to catch behavioral drift.
- Publish a compatibility matrix from real Gateway runs for versions with sustained use.

The [changelog](CHANGELOG.md) holds the release history. The [documentation site](https://mishabar410.github.io/PolicyShield/) describes optional integrations and tools.
