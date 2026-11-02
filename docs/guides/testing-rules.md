# Test a policy

YAML tests match a proposed tool call against a policy and check the verdict and rule ID. They run locally without executing a tool.

Run the suite for the demo from the repository root:

```sh
policyshield test examples/openclaw-policy/cases.yaml --verbose
```

A suite points to its policy relative to the test file. Each case names a tool, supplies arguments and declares the expected decision:

```yaml
test_suite: workspace-policy-demo
rules_path: rules.yaml
tests:
  - name: The public note may be read
    tool: demo_note
    args: { action: read, note: public }
    expect: { verdict: allow, rule_id: read-public-note }
```

Include a permitted call, an explicitly blocked call and a call that exercises the default verdict. Use the [OpenClaw demo](../integrations/openclaw.md#try-it-locally) to verify human approval and the actual tool outcome.
