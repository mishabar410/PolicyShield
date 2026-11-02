import { describe, it, expect, vi, afterEach } from "vitest";
import plugin, { type OpenClawPluginApi } from "../src/index.js";

function mockFetch(response: unknown, status = 200) {
    return vi.spyOn(globalThis, "fetch").mockResolvedValue({
        ok: status >= 200 && status < 300,
        status,
        statusText: status === 200 ? "OK" : "Error",
        json: async () => response,
    } as Response);
}

function mockFetchError() {
    return vi
        .spyOn(globalThis, "fetch")
        .mockRejectedValue(new Error("ECONNREFUSED"));
}

type HookHandler = (...args: unknown[]) => unknown;
type RegisteredCommand = { name: string; description: string; acceptsArgs?: boolean; requireAuth?: boolean; handler: (ctx: { args?: string }) => unknown };

/** Create a mock OpenClaw Plugin API that matches the real shape. */
function createMockApi(config: Record<string, unknown> = {}) {
    const hooks = new Map<string, { handler: HookHandler; priority?: number }>();
    const commands: RegisteredCommand[] = [];
    const logs: string[] = [];
    const api = {
        id: "policyshield",
        name: "PolicyShield",
        source: "test",
        config: {},
        pluginConfig: { inject_constraints: true, ...config },
        runtime: {},
        logger: {
            info: (msg: string) => logs.push(`INFO: ${msg}`),
            warn: (msg: string) => logs.push(`WARN: ${msg}`),
            debug: (msg: string) => logs.push(`DEBUG: ${msg}`),
            error: (msg: string) => logs.push(`ERROR: ${msg}`),
        },
        registerTool: () => { },
        registerHook: () => { },
        registerHttpHandler: () => { },
        registerHttpRoute: () => { },
        registerChannel: () => { },
        registerGatewayMethod: () => { },
        registerCli: () => { },
        registerService: () => { },
        registerProvider: () => { },
        registerCommand: (cmd: RegisteredCommand) => { commands.push(cmd); },
        resolvePath: (input: string) => input,
        on: (hookName: string, handler: HookHandler, opts?: { priority?: number }) => {
            hooks.set(hookName, { handler, priority: opts?.priority });
        },
    } as unknown as OpenClawPluginApi;
    return { api, hooks, commands, logs };
}

describe("Plugin Registration (api.on pattern)", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it("registers three hooks via api.on()", async () => {
        mockFetch({}, 200); // health check
        const { api, hooks } = createMockApi({ mode: "disabled" });
        await plugin.register!(api);
        expect(hooks.size).toBe(3);
        expect(hooks.has("before_tool_call")).toBe(true);
        expect(hooks.has("after_tool_call")).toBe(true);
        expect(hooks.has("before_prompt_build")).toBe(true);
    });

    it("sets correct priorities", async () => {
        mockFetch({}, 200);
        const { api, hooks } = createMockApi({ mode: "disabled" });
        await plugin.register!(api);
        expect(hooks.get("before_tool_call")?.priority).toBe(100);
        expect(hooks.get("after_tool_call")?.priority).toBe(100);
        expect(hooks.get("before_prompt_build")?.priority).toBe(50);
    });

    it("exports correct metadata", () => {
        expect(plugin.id).toBe("policyshield");
        expect(plugin.name).toBe("PolicyShield");
        expect(plugin.description).toContain("PolicyShield");
    });
});

describe("before_tool_call hook", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it("BLOCK verdict", async () => {
        mockFetch({ verdict: "BLOCK", message: "dangerous" });
        const { api, hooks } = createMockApi({});
        await plugin.register!(api);
        const handler = hooks.get("before_tool_call")!.handler;
        const result = await handler(
            { toolName: "rm", params: {} },
            { sessionKey: "sess-1", agentId: "agent-1", toolName: "rm" },
        );
        expect(result).toEqual({
            block: true,
            blockReason: expect.stringContaining("PolicyShield"),
        });
    });

    it("REDACT verdict", async () => {
        mockFetch({
            verdict: "REDACT",
            message: "pii",
            modified_args: { x: "***" },
        });
        const { api, hooks } = createMockApi({});
        await plugin.register!(api);
        const handler = hooks.get("before_tool_call")!.handler;
        const result = await handler(
            { toolName: "send", params: { x: "secret" } },
            { sessionKey: "sess-1", agentId: "agent-1", toolName: "send" },
        );
        expect(result).toEqual({ params: { x: "***" } });
    });

    it("ALLOW verdict", async () => {
        mockFetch({ verdict: "ALLOW", message: "" });
        const { api, hooks } = createMockApi({});
        await plugin.register!(api);
        const handler = hooks.get("before_tool_call")!.handler;
        const result = await handler(
            { toolName: "echo", params: {} },
            { sessionKey: "sess-1", agentId: "agent-1", toolName: "echo" },
        );
        expect(result).toBeUndefined();
    });

    it("APPROVE verdict — approved via polling", async () => {
        vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
            const urlStr = String(url);
            if (urlStr.includes("/check-approval")) {
                return {
                    ok: true,
                    json: async () => ({
                        approval_id: "apr-1",
                        status: "approved",
                    }),
                } as Response;
            }
            return {
                ok: true,
                json: async () => ({
                    verdict: "APPROVE",
                    message: "needs approval",
                    approval_id: "apr-1",
                }),
            } as Response;
        });

        const { api, hooks } = createMockApi({});
        await plugin.register!(api);
        const handler = hooks.get("before_tool_call")!.handler;
        const result = await handler(
            { toolName: "deploy", params: {} },
            { sessionKey: "sess-1", agentId: "agent-1", toolName: "deploy" },
        );
        expect(result).toBeUndefined(); // approved → proceed
    });

    it("APPROVE verdict — denied via polling", async () => {
        vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
            const urlStr = String(url);
            if (urlStr.includes("/check-approval")) {
                return {
                    ok: true,
                    json: async () => ({
                        approval_id: "apr-2",
                        status: "denied",
                        responder: "admin",
                    }),
                } as Response;
            }
            return {
                ok: true,
                json: async () => ({
                    verdict: "APPROVE",
                    message: "needs approval",
                    approval_id: "apr-2",
                }),
            } as Response;
        });

        const { api, hooks } = createMockApi({});
        await plugin.register!(api);
        const handler = hooks.get("before_tool_call")!.handler;
        const result = await handler(
            { toolName: "deploy", params: {} },
            { sessionKey: "sess-1", agentId: "agent-1", toolName: "deploy" },
        );
        expect(result).toEqual({
            block: true,
            blockReason: expect.stringContaining("denied"),
        });
    });

    it("blocks on an unexpected hook error even with fail_open enabled", async () => {
        // The client.check() has its own try-catch, so to trigger the *hook-level*
        // catch we need an error outside the client call. We do this via a Proxy
        // that throws on property access for the event object.
        mockFetch({}, 200); // health check
        const { api, hooks, logs } = createMockApi({ fail_open: true });
        await plugin.register!(api);
        const handler = hooks.get("before_tool_call")!.handler;

        const badEvent = new Proxy(
            {},
            {
                get() {
                    throw new Error("synthetic hook error");
                },
            },
        );
        const result = await handler(
            badEvent,
            { sessionKey: "sess-1", agentId: "agent-1", toolName: "test" },
        );
        expect(result).toMatchObject({ block: true });
        expect(logs.some((l) => l.includes("before_tool_call hook error"))).toBe(true);
    });
});

describe("after_tool_call hook", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it("correlates an observed tool outcome with its policy check", async () => {
        const spy = mockFetch({ verdict: "ALLOW", message: "", pii_types: [] });
        const { api, hooks } = createMockApi();
        await plugin.register!(api);
        const event = { toolName: "read", params: {}, toolCallId: "call-1" };
        const context = { sessionKey: "s1" };

        await hooks.get("before_tool_call")!.handler(event, context);
        await hooks.get("after_tool_call")!.handler({ ...event, result: "note" }, context);

        const check = spy.mock.calls.find(([url]) => String(url).endsWith("/check"))!;
        const observation = spy.mock.calls.find(([url]) => String(url).endsWith("/post-check"))!;
        const requestId = JSON.parse(check[1]!.body as string).request_id;
        expect(requestId).toMatch(/^[a-f0-9]{64}$/);
        expect(JSON.parse(observation[1]!.body as string)).toMatchObject({
            request_id: requestId,
            execution_status: "returned",
        });
    });

    it("sends post-check", async () => {
        const spy = mockFetch({ pii_types: [] });
        const { api, hooks } = createMockApi();
        await plugin.register!(api);
        const handler = hooks.get("after_tool_call")!.handler;
        await handler(
            { toolName: "echo", params: { x: 1 }, result: "ok" },
            { sessionKey: "sess-1", agentId: "agent-1", toolName: "echo" },
        );
        const calls = spy.mock.calls.filter((c) =>
            String(c[0]).includes("/post-check"),
        );
        expect(calls.length).toBe(1);
    });

    it("handles non-string result", async () => {
        const spy = mockFetch({ pii_types: [] });
        const { api, hooks } = createMockApi();
        await plugin.register!(api);
        const handler = hooks.get("after_tool_call")!.handler;
        await handler(
            {
                toolName: "query",
                params: {},
                result: { rows: [1, 2, 3] },
            },
            { sessionKey: "sess-1", agentId: "agent-1", toolName: "query" },
        );
        const calls = spy.mock.calls.filter((c) =>
            String(c[0]).includes("/post-check"),
        );
        expect(calls.length).toBe(1);
        const body = JSON.parse(calls[0][1]!.body as string);
        expect(body.result).toContain("rows");
    });
});

describe("before_prompt_build hook", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it("injects constraints", async () => {
        mockFetch({ summary: "No file deletions allowed" });
        const { api, hooks } = createMockApi();
        await plugin.register!(api);
        const handler = hooks.get("before_prompt_build")!.handler;
        const result = (await handler(
            { prompt: "help me" },
            { agentId: "a1", sessionKey: "sess-1" },
        )) as { prependContext: string } | undefined;
        expect(result).toBeDefined();
        expect(result!.prependContext).toContain("PolicyShield");
        expect(result!.prependContext).toContain("No file deletions");
    });

    it("server down — returns undefined", async () => {
        mockFetchError();
        const { api, hooks } = createMockApi({});
        await plugin.register!(api);
        const handler = hooks.get("before_prompt_build")!.handler;
        const result = await handler(
            { prompt: "hello" },
            { agentId: "a1" },
        );
        expect(result).toBeUndefined();
    });
});

describe("/policyshield command", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    async function getCommandHandler(config: Record<string, unknown> = {}) {
        mockFetch({}, 200); // health check
        const { api, commands } = createMockApi(config);
        await plugin.register!(api);
        const cmd = commands.find((c) => c.name === "policyshield");
        expect(cmd).toBeDefined();
        return cmd!;
    }

    it("registers command with correct metadata", async () => {
        const cmd = await getCommandHandler();
        expect(cmd.name).toBe("policyshield");
        expect(cmd.acceptsArgs).toBe(true);
        expect(cmd.requireAuth).toBe(true);
        expect(cmd.description).toContain("status");
    });

    it("status — server online", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        mockFetch({}, 200);
        const result = (await cmd.handler({ args: "status" })) as { text: string };
        expect(result.text).toContain("✅");
        expect(result.text).toContain("online");
    });

    it("status — server unreachable", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        mockFetchError();
        const result = (await cmd.handler({ args: "status" })) as { text: string };
        expect(result.text).toContain("❌");
        expect(result.text).toContain("unreachable");
    });

    it("kill — sends kill and returns confirmation", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        const spy = mockFetch({}, 200);
        const result = (await cmd.handler({ args: "kill server overload" })) as { text: string };
        expect(result.text).toContain("KILLED");
        const killCall = spy.mock.calls.find((c) => String(c[0]).includes("/kill"));
        expect(killCall).toBeDefined();
        const body = JSON.parse(killCall![1]!.body as string);
        expect(body.reason).toBe("server overload");
    });

    it("kill — default reason when no reason provided", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        const spy = mockFetch({}, 200);
        await cmd.handler({ args: "kill" });
        const killCall = spy.mock.calls.find((c) => String(c[0]).includes("/kill"));
        const body = JSON.parse(killCall![1]!.body as string);
        expect(body.reason).toBe("Telegram kill switch");
    });

    it("resume — sends resume", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        const spy = mockFetch({}, 200);
        const result = (await cmd.handler({ args: "resume" })) as { text: string };
        expect(result.text).toContain("Resumed");
        const resumeCall = spy.mock.calls.find((c) => String(c[0]).includes("/resume"));
        expect(resumeCall).toBeDefined();
    });

    it("reload — sends reload", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        const spy = mockFetch({}, 200);
        const result = (await cmd.handler({ args: "reload" })) as { text: string };
        expect(result.text).toContain("reloaded");
        const reloadCall = spy.mock.calls.find((c) => String(c[0]).includes("/reload"));
        expect(reloadCall).toBeDefined();
    });

    it("no args — returns help text", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        const result = (await cmd.handler({})) as { text: string };
        expect(result.text).toContain("Usage");
        expect(result.text).toContain("status");
        expect(result.text).toContain("kill");
    });

    it("unknown subcommand — returns help text", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        const result = (await cmd.handler({ args: "foobar" })) as { text: string };
        expect(result.text).toContain("Usage");
    });

    it("error handling — server unreachable during kill", async () => {
        const cmd = await getCommandHandler();
        vi.restoreAllMocks();
        mockFetchError();
        const result = (await cmd.handler({ args: "kill" })) as { text: string };
        expect(result.text).toContain("command failed");
    });
});
