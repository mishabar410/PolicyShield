# PolicyShield

PolicyShield applies versioned YAML policies to OpenClaw tool calls. It checks a proposed action before the tool runs, can require a human decision, and records the rule behind the verdict.

An agent that can read a project note may also be able to read a private note or overwrite a shared draft. PolicyShield lets an operator approve those actions independently of the prompt. The model can choose what to try. The tool boundary decides what may run.

## Run the demo

From this checkout, with Python 3.10+ and Node.js 24.22.1+ on the 24.x line:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[server]'
npm --prefix plugins/openclaw ci
npm --prefix plugins/openclaw run build
npm install --global openclaw@2026.12.1
python examples/openclaw-policy/demo.py
```

The demo launches an isolated OpenClaw Gateway and PolicyShield on loopback. It tests direct Gateway calls and a real agent turn driven by a deterministic local model fixture. It needs no external model or provider credentials.

| Requested action | What the demo verifies |
| --- | --- |
| Read a public note | OpenClaw returns the note. |
| Read a private note | The gateway refuses the call before the tool runs. |
| Update a draft and decline approval | The draft stays intact. |
| Update a draft and grant approval | The draft changes only after approval. |
| Let an agent request a draft update | Policy, approval and tool completion appear as linked events, and the draft contains the new text. |
| Read a public note during a PolicyShield outage | OpenClaw refuses the call because it could not verify the policy. |

The demo matches each approval result to the original policy decision in JSONL and checks that decision traces hash tool arguments. The [demo policy](examples/openclaw-policy/rules.yaml) defaults to blocking unmatched actions.

## How it works

```text
Proposed tool call
       │
       ▼
OpenClaw before_tool_call ── HTTP check ──► PolicyShield ──► YAML rules
       │                                       │
       │  ALLOW / BLOCK / REDACT / APPROVE      ├──► JSONL decision trace
       ◄───────────────────────────────────────┘
       │
       ▼
Execute, rewrite arguments, refuse, or wait for the operator
```

- **Deterministic decisions.** Review rules as code and run `policyshield validate`, `lint`, or `test` before rollout.
- **Two credentials.** Configure an API token for the plugin and a separate operator token for approvals and policy changes.
- **Explicit failure behavior.** The server and plugin block on check failures by default. A deployment can opt into plugin fail-open for transport errors and HTTP 5xx.

PolicyShield governs calls dispatched through the OpenClaw hook. Tool permissions and sandboxing still belong to OpenClaw and the operating system. Output inspection in this plugin happens after execution and reports findings. See [the integration guide](docs/integrations/openclaw.md) for deployment boundaries and [architecture decisions](PHILOSOPHY.md) for the reasoning behind them.

## Development

```bash
pip install -e '.[dev,langchain,server]'
pytest tests/
npm --prefix plugins/openclaw test
```

The [OpenClaw guide](docs/integrations/openclaw.md) covers installation and operator controls. The [documentation](https://mishabar410.github.io/PolicyShield/) covers the Python library and other integrations. See the [changelog](CHANGELOG.md), [roadmap](ROADMAP.md), and [license](LICENSE).
