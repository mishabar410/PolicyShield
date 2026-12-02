# Architecture decisions

## Apply policy at the tool boundary

Prompts communicate intent to a model. The OpenClaw hook is where a proposed tool call can be refused, changed, or paused for human review before execution. The YAML policy lives in the Python service, where operators can review and test it separately from the agent's prompts.

The TypeScript plugin carries the tool name, arguments, and session key to the service. Keeping the decision in the service lets different callers use the same policy. It also adds a network round trip to every checked call. Check timeouts are bounded and enforcement blocks by default when the service is unavailable.

## Give the operator a separate credential

The plugin can evaluate calls and poll its approval requests. When two tokens are configured, only the operator can respond to approvals, change active policy, or release an emergency stop. An explicit approval lets that pending tool call continue. A denial or a missed deadline stops it.

For the bundled demo, approval state is held in one Python process. Restarting it loses the pending queue. A real deployment must decide how it will handle availability, state retention, and operator identity before relying on approvals.

## Audit decisions with less data

The CLI server hashes tool arguments by default. The trace retains verdict, rule ID, tool name, and session ID for investigation. A hash can be sensitive when the input is easy to guess. Track access and retention accordingly.

A decision trace records what the engine decided. The HTTP audit log connects the verdict to the observed approval by approval ID and to a reported tool outcome by request ID. Execution evidence requires a runtime post-call event. The Gateway demo checks the file contents to establish whether the write happened.

## Define the boundary honestly

The enforcement claim covers an enabled plugin on an OpenClaw invocation path that dispatches the hook. OpenClaw and the host own OS isolation, tool permissions, and any execution outside that path. The current post-call hook scans available output for PII and logs matches after the call. Its result has no effect on the text the model receives.

The deterministic demo uses both direct Gateway calls and an agent turn backed by a local model fixture. It verifies the policy contract and actual tool side effects without depending on external inference. Other OpenClaw harnesses and tools need their own integration evidence.
