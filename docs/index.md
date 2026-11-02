# PolicyShield

PolicyShield applies YAML policies to AI agent tool calls. An integration asks for a decision before it executes the tool. A rule can permit the call, block it, replace sensitive arguments, or request human approval.

Start with the [OpenClaw integration](integrations/openclaw.md) for a runnable walkthrough through a real Gateway. The example grants access to a public note, blocks a private note, and protects draft updates with human approval.

## Use PolicyShield

Install the Python library and CLI with `pip install policyshield`.

- [Installation](getting-started/installation.md) and [quick start](getting-started/quickstart.md)
- [Write](guides/writing-rules.md) and [test](guides/testing-rules.md) policy files
- [Use the Python engine](api/engine.md) or inspect the [CLI](guides/cli.md)
- [Connect another integration](use-cases.md)
