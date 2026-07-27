import { describe, expect, it } from "vitest";

import type { AuthorizationRequest } from "@getpaseo/protocol/authorization";

import type { AuthorizationEngine } from "./engine.js";
import { AuthorizationGateway } from "./gateway.js";

const CONTEXT = {
  agentId: "agent-1",
  sessionId: "session-1",
  workspaceId: "workspace-1",
  cwd: "/workspace",
};

function engineSpy(requests: AuthorizationRequest[]): AuthorizationEngine {
  return {
    authorize: async (request: unknown) => {
      const parsed = request as AuthorizationRequest;
      requests.push(parsed);
      const allowed = parsed.resource.scope !== "UNOWNED";
      return {
        request: parsed,
        requestDigest: "0".repeat(64),
        envelope: null,
        decision: {
          version: "paseo-authorization-decision-v1",
          requestDigest: "0".repeat(64),
          outcome: allowed ? "ALLOW" : "DENY",
          reasonCode: allowed ? "automatic-policy-allow" : "resource-scope-denied",
          riskTier: allowed ? "R0" : "R4",
          decidedAt: "2026-07-25T12:00:00.000Z",
        },
      };
    },
    recordResult: async () => undefined,
  } as unknown as AuthorizationEngine;
}

describe("AuthorizationGateway", () => {
  it("authorizes and executes only the canonicalized invocation", async () => {
    const requests: AuthorizationRequest[] = [];
    const gateway = new AuthorizationGateway(engineSpy(requests));
    let handled: unknown;
    gateway.register("workspace_read", {
      action: "workspace.file.read",
      canonicalize: (input: { path: string }) => ({
        value: { path: `/workspace/${input.path.replace(/^\.\//, "")}` },
        resource: {
          kind: "workspace.path",
          canonicalId: `/workspace/${input.path.replace(/^\.\//, "")}`,
          scope: "OWNED",
          protectionLevel: "STANDARD",
        },
      }),
      handle: (value) => {
        handled = value;
        return "contents";
      },
    });

    const result = await gateway.execute<string>({
      toolName: "workspace_read",
      toolCallId: "call-1",
      rawInput: { path: "./src/index.ts" },
      context: CONTEXT,
    });

    expect(result).toMatchObject({ decision: { outcome: "ALLOW" }, value: "contents" });
    expect(handled).toEqual({ path: "/workspace/src/index.ts" });
    expect(requests[0]).toMatchObject({
      action: "workspace.file.read",
      resource: { canonicalId: "/workspace/src/index.ts", scope: "OWNED" },
    });
  });

  it("denies unknown and invalid invocations without running a handler", async () => {
    const requests: AuthorizationRequest[] = [];
    const gateway = new AuthorizationGateway(engineSpy(requests));
    let calls = 0;
    gateway.register("terminal_send", {
      action: "terminal.send.sandboxed",
      canonicalize: () => {
        throw new Error("invalid terminal owner");
      },
      handle: () => {
        calls += 1;
      },
    });

    const invalid = await gateway.execute({
      toolName: "terminal_send",
      toolCallId: "call-2",
      rawInput: { terminalId: "other-agent-terminal" },
      context: CONTEXT,
    });
    const unknown = await gateway.execute({
      toolName: "new_runtime_tool",
      toolCallId: "call-3",
      rawInput: {},
      context: CONTEXT,
    });

    expect(invalid.decision).toMatchObject({
      outcome: "DENY",
      reasonCode: "resource-scope-denied",
    });
    expect(unknown.decision).toMatchObject({
      outcome: "DENY",
      reasonCode: "resource-scope-denied",
    });
    expect(requests.map((request) => request.resource.scope)).toEqual(["UNOWNED", "UNOWNED"]);
    expect(calls).toBe(0);
  });

  it("revalidates bindings and requires opaque identities before mutation dispatch", async () => {
    const gateway = new AuthorizationGateway(engineSpy([]));
    let canonicalizations = 0;
    let calls = 0;
    gateway.register("archive_workspace", {
      action: "git.worktree.archive",
      requiresOpaqueDispatch: true,
      canonicalize: () => {
        canonicalizations += 1;
        return {
          value: { workspaceId: "child" },
          dispatchValue: { workspaceId: "child", inode: String(canonicalizations) },
          resource: {
            kind: "workspace",
            canonicalId: "child",
            scope: "OWNED",
            protectionLevel: "STANDARD",
          },
        };
      },
      handle: () => {
        calls += 1;
      },
    });

    await expect(
      gateway.execute({
        toolName: "archive_workspace",
        toolCallId: "call-binding-change",
        rawInput: { workspaceId: "child" },
        context: CONTEXT,
      }),
    ).rejects.toThrow("Authorization binding changed before dispatch");
    expect(canonicalizations).toBe(2);
    expect(calls).toBe(0);
  });
  it("[PERF] keeps tool interception below the 25 ms p95 budget", async () => {
    const gateway = new AuthorizationGateway(engineSpy([]));
    gateway.register("workspace_read", {
      action: "workspace.file.read",
      canonicalize: (input: { path: string }) => ({
        value: input,
        resource: {
          kind: "workspace.path",
          canonicalId: `/workspace/${input.path}`,
          scope: "OWNED",
          protectionLevel: "STANDARD",
        },
      }),
      handle: () => "contents",
    });

    for (let index = 0; index < 20; index += 1) {
      await gateway.execute({
        toolName: "workspace_read",
        toolCallId: `warmup-${index}`,
        rawInput: { path: "src/index.ts" },
        context: CONTEXT,
      });
    }
    const samples: number[] = [];
    for (let index = 0; index < 500; index += 1) {
      const startedAt = performance.now();
      await gateway.execute({
        toolName: "workspace_read",
        toolCallId: `sample-${index}`,
        rawInput: { path: "src/index.ts" },
        context: CONTEXT,
      });
      samples.push(performance.now() - startedAt);
    }

    samples.sort((left, right) => left - right);
    const p95 = samples[Math.ceil(samples.length * 0.95) - 1];
    expect(p95).toBeLessThan(25);
  });
});
