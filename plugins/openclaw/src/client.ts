import { setTimeout as sleep } from "node:timers/promises";
import type { PluginLogger } from "./openclaw-plugin-sdk.js";
import type {
    PluginConfig,
    CheckRequest,
    CheckResponse,
    PostCheckRequest,
    PostCheckResponse,
    ConstraintsResponse,
    ApprovalStatusResponse,
    StatusResponse,
    CompileResponse,
    CompileAndApplyResponse,
} from "./types.js";

export class PolicyShieldClient {
    private readonly url: string;
    private readonly timeout: number;
    private readonly enabled: boolean;
    private readonly failOpen: boolean;
    private readonly apiToken?: string;
    private readonly logger?: PluginLogger;

    constructor(config: PluginConfig = {}, logger?: PluginLogger) {
        this.url = (config.url ?? "http://127.0.0.1:8100").replace(/\/$/, "");
        this.timeout = config.timeout_ms ?? 5000;
        this.enabled = (config.mode ?? "enforce") !== "disabled";
        this.failOpen = config.fail_open === true;
        this.apiToken = config.api_token;
        this.logger = logger;
    }

    private getHeaders(): Record<string, string> {
        const headers: Record<string, string> = {
            "Content-Type": "application/json",
        };
        if (this.apiToken) {
            headers["Authorization"] = `Bearer ${this.apiToken}`;
        }
        return headers;
    }

    async check(req: CheckRequest): Promise<CheckResponse> {
        if (!this.enabled) {
            return { verdict: "ALLOW", message: "" };
        }
        const body = JSON.stringify(req);
        let res: Response;
        try {
            res = await fetch(`${this.url}/api/v1/check`, {
                method: "POST",
                headers: this.getHeaders(),
                body,
                signal: AbortSignal.timeout(this.timeout),
            });
        } catch (err) {
            return this.onUnavailable(String(err));
        }
        if (res.status >= 500) {
            return this.onUnavailable(`HTTP ${res.status}`);
        }
        if (!res.ok) {
            return { verdict: "BLOCK", message: `PolicyShield check rejected (HTTP ${res.status})` };
        }

        const data = (await res.json().catch(() => null)) as Partial<CheckResponse> | null;
        if (data && typeof data.message === "string") {
            switch (data.verdict) {
                case "ALLOW":
                case "BLOCK":
                    return { ...data, verdict: data.verdict, message: data.message };
                case "REDACT":
                    if (data.modified_args && typeof data.modified_args === "object" && !Array.isArray(data.modified_args)) {
                        return { ...data, verdict: "REDACT", message: data.message };
                    }
                    break;
                case "APPROVE":
                    if (typeof data.approval_id === "string" && data.approval_id.trim()) {
                        return { ...data, verdict: "APPROVE", message: data.message };
                    }
                    break;
            }
        }
        this.logger?.warn("[policyshield] invalid check response");
        return { verdict: "BLOCK", message: "Invalid PolicyShield verdict" };
    }

    private onUnavailable(reason: string): CheckResponse {
        const mode = this.failOpen ? "fail-open" : "fail-closed";
        this.logger?.warn(`[policyshield] server unreachable, ${mode}: ${reason}`);
        return this.failOpen
            ? { verdict: "ALLOW", message: "" }
            : { verdict: "BLOCK", message: "PolicyShield server unreachable (fail-closed)" };
    }

    async postCheck(
        req: PostCheckRequest,
    ): Promise<PostCheckResponse | undefined> {
        if (!this.enabled) return undefined;
        try {
            const res = await fetch(`${this.url}/api/v1/post-check`, {
                method: "POST",
                headers: this.getHeaders(),
                body: JSON.stringify(req),
                signal: AbortSignal.timeout(this.timeout),
            });
            if (res.ok) {
                return (await res.json()) as PostCheckResponse;
            }
            this.logger?.warn(
                `[policyshield] post-check HTTP ${res.status} for ${req.tool_name}`,
            );
        } catch (err) {
            this.logger?.warn(
                `[policyshield] post-check failed for ${req.tool_name}: ${String(err)}`,
            );
        }
        return undefined;
    }

    async getConstraints(): Promise<string | undefined> {
        if (!this.enabled) return undefined;
        try {
            const res = await fetch(`${this.url}/api/v1/constraints`, {
                headers: this.getHeaders(),
                signal: AbortSignal.timeout(2000),
            });
            if (res.ok) {
                const data = (await res.json()) as ConstraintsResponse;
                return data.summary;
            }
        } catch (err) {
            this.logger?.debug?.(
                `[policyshield] constraints fetch failed: ${String(err)}`,
            );
        }
        return undefined;
    }

    async healthCheck(): Promise<boolean> {
        try {
            const res = await fetch(`${this.url}/api/v1/health`, {
                headers: this.getHeaders(),
                signal: AbortSignal.timeout(2000),
            });
            return res.ok;
        } catch {
            return false;
        }
    }

    async checkApproval(approvalId: string, timeoutMs = this.timeout): Promise<ApprovalStatusResponse> {
        try {
            const res = await fetch(`${this.url}/api/v1/check-approval`, {
                method: "POST",
                headers: this.getHeaders(),
                body: JSON.stringify({ approval_id: approvalId }),
                signal: AbortSignal.timeout(timeoutMs),
            });
            if (res.ok) {
                const data = (await res.json()) as Partial<ApprovalStatusResponse> | null;
                if (data?.approval_id === approvalId && (data.status === "approved" || data.status === "denied")) {
                    return { ...data, approval_id: approvalId, status: data.status };
                }
            }
        } catch {
            /* polling failure — treat as pending */
        }
        return { approval_id: approvalId, status: "pending" };
    }

    async kill(reason: string = "SDK kill switch"): Promise<void> {
        await this.sendControl("kill", { reason });
    }

    async resume(): Promise<void> {
        await this.sendControl("resume");
    }

    async reload(): Promise<void> {
        await this.sendControl("reload");
    }

    private async sendControl(action: "kill" | "resume" | "reload", args?: { reason: string }): Promise<void> {
        const res = await fetch(`${this.url}/api/v1/${action}`, {
            method: "POST",
            headers: this.getHeaders(),
            body: args && JSON.stringify(args),
            signal: AbortSignal.timeout(this.timeout),
        });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}: ${res.statusText}`);
        }
    }

    async getStatus(): Promise<StatusResponse> {
        const res = await fetch(`${this.url}/api/v1/status`, {
            headers: this.getHeaders(),
            signal: AbortSignal.timeout(this.timeout),
        });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}: ${res.statusText}`);
        }
        return (await res.json()) as StatusResponse;
    }

    async compile(description: string): Promise<CompileResponse> {
        const res = await fetch(`${this.url}/api/v1/compile`, {
            method: "POST",
            headers: this.getHeaders(),
            body: JSON.stringify({ description }),
            signal: AbortSignal.timeout(30_000), // compilation can be slow
        });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}: ${res.statusText}`);
        }
        return (await res.json()) as CompileResponse;
    }

    async compileAndApply(description: string): Promise<CompileAndApplyResponse> {
        const res = await fetch(`${this.url}/api/v1/compile-and-apply`, {
            method: "POST",
            headers: this.getHeaders(),
            body: JSON.stringify({ description }),
            signal: AbortSignal.timeout(30_000),
        });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}: ${res.statusText}`);
        }
        return (await res.json()) as CompileAndApplyResponse;
    }

    async waitForApproval(
        approvalId: string,
        opts: { timeout?: number; pollInterval?: number } = {},
    ): Promise<ApprovalStatusResponse> {
        const timeout = opts.timeout ?? 60_000;
        const pollInterval = opts.pollInterval ?? 2_000;
        const deadline = performance.now() + timeout;

        for (let remaining = Math.floor(timeout); remaining > 0; remaining = Math.floor(deadline - performance.now())) {
            const status = await this.checkApproval(approvalId, Math.min(this.timeout, remaining));
            const afterPoll = deadline - performance.now();
            if (afterPoll <= 0) break;
            if (status.status !== "pending") {
                return status;
            }
            await sleep(Math.min(pollInterval, afterPoll));
        }
        throw new Error(`Approval ${approvalId} not resolved within ${timeout}ms`);
    }
}
