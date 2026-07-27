import { describe, expect, test } from "vitest";

import { createTestLogger } from "../../test-utils/test-logger.js";
import type {
  AgentPromptInput,
  AgentPermissionResult,
  AgentRunOptions,
  AgentPermissionResponse,
} from "./agent-sdk-types.js";
import type { AgentStreamEvent } from "../messages.js";
import {
  createAuthenticatedAgentDenialContext,
  createAuthenticatedHumanApprovalContext,
  respondToAgentPermission,
} from "./permission-response.js";

class FakePermissionAgentManager {
  permissionResult: AgentPermissionResult | void;
  hasRunInFlight = false;
  outOfBandHandled = false;
  permissionResponses: Array<{
    agentId: string;
    requestId: string;
    response: AgentPermissionResponse;
    options?: {
      origin?: "agent-socket" | "human-client";
      approvalId?: string;
    };
  }> = [];
  streamRuns: Array<{ agentId: string; prompt: AgentPromptInput; options?: AgentRunOptions }> = [];
  replacementRuns: Array<{ agentId: string; prompt: AgentPromptInput; options?: AgentRunOptions }> =
    [];

  async respondToPermission(
    agentId: string,
    requestId: string,
    response: AgentPermissionResponse,
    options?: {
      origin?: "agent-socket" | "human-client";
      approvalId?: string;
    },
  ): Promise<AgentPermissionResult | void> {
    this.permissionResponses.push({
      agentId,
      requestId,
      response,
      ...(options ? { options } : {}),
    });
    return this.permissionResult;
  }

  tryRunOutOfBand(): boolean {
    return this.outOfBandHandled;
  }

  getAgent() {
    return undefined;
  }

  hasInFlightRun(): boolean {
    return this.hasRunInFlight;
  }

  streamAgent(
    agentId: string,
    prompt: AgentPromptInput,
    options?: AgentRunOptions,
  ): AsyncGenerator<AgentStreamEvent> {
    this.streamRuns.push({ agentId, prompt, options });
    return emptyAgentStream();
  }

  async replaceAgentRun(
    agentId: string,
    prompt: AgentPromptInput,
    options?: AgentRunOptions,
  ): Promise<AsyncGenerator<AgentStreamEvent>> {
    this.replacementRuns.push({ agentId, prompt, options });
    return emptyAgentStream();
  }
}

async function* emptyAgentStream(): AsyncGenerator<AgentStreamEvent> {}

describe("respondToAgentPermission", () => {
  const logger = createTestLogger();
  const approvalContext = createAuthenticatedHumanApprovalContext("conn_test");

  test("rejects allow before forwarding when authenticated human provenance is missing", async () => {
    const agentManager = new FakePermissionAgentManager();

    await expect(
      respondToAgentPermission({
        agentManager,
        agentId: "agent-1",
        requestId: "permission-1",
        response: { behavior: "allow" },
        logger,
      }),
    ).rejects.toThrow("Permission approval requires an authenticated human transport");
    expect(agentManager.permissionResponses).toEqual([]);
  });

  test("rejects copied human provenance before forwarding", async () => {
    const agentManager = new FakePermissionAgentManager();
    const copiedContext = { ...approvalContext };

    await expect(
      respondToAgentPermission({
        agentManager,
        agentId: "agent-1",
        requestId: "permission-1",
        response: { behavior: "allow" },
        logger,
        approvalContext: copiedContext,
      }),
    ).rejects.toThrow("Permission approval requires an authenticated human transport");
    expect(agentManager.permissionResponses).toEqual([]);
  });

  test("binds agent denial provenance to the owning agent", async () => {
    const agentManager = new FakePermissionAgentManager();
    const agentDenialContext = createAuthenticatedAgentDenialContext("agent-1");

    await respondToAgentPermission({
      agentManager,
      agentId: "agent-1",
      requestId: "permission-1",
      response: { behavior: "deny", message: "not now" },
      logger,
      agentDenialContext,
    });

    expect(agentManager.permissionResponses).toEqual([
      {
        agentId: "agent-1",
        requestId: "permission-1",
        response: { behavior: "deny", message: "not now" },
        options: { origin: "agent-socket" },
      },
    ]);
    await expect(
      respondToAgentPermission({
        agentManager,
        agentId: "agent-2",
        requestId: "permission-2",
        response: { behavior: "deny" },
        logger,
        agentDenialContext,
      }),
    ).rejects.toThrow("Agent permission denial context does not own this request");
    expect(agentManager.permissionResponses).toHaveLength(1);
  });

  test("rejects copied agent denial provenance before forwarding", async () => {
    const agentManager = new FakePermissionAgentManager();
    const copiedContext = { ...createAuthenticatedAgentDenialContext("agent-1") };

    await expect(
      respondToAgentPermission({
        agentManager,
        agentId: "agent-1",
        requestId: "permission-1",
        response: { behavior: "deny" },
        logger,
        agentDenialContext: copiedContext,
      }),
    ).rejects.toThrow("Permission response requires an authenticated human or owning agent");
    expect(agentManager.permissionResponses).toEqual([]);
  });

  test("starts a follow-up run returned by the provider permission response", async () => {
    const agentManager = new FakePermissionAgentManager();
    agentManager.permissionResult = { followUpPrompt: "implement the approved plan" };

    await respondToAgentPermission({
      agentManager,
      agentId: "agent-1",
      requestId: "permission-1",
      response: { behavior: "allow" },
      logger,
      approvalContext,
    });

    expect(agentManager.permissionResponses).toEqual([
      {
        agentId: "agent-1",
        requestId: "permission-1",
        response: { behavior: "allow" },
        options: {
          origin: "human-client",
          approvalId: "human-transport:conn_test",
        },
      },
    ]);
    expect(agentManager.streamRuns).toEqual([
      {
        agentId: "agent-1",
        prompt: "implement the approved plan",
      },
    ]);
    expect(agentManager.replacementRuns).toEqual([]);
  });

  test("rejects denial without authenticated provenance", async () => {
    const agentManager = new FakePermissionAgentManager();

    await expect(
      respondToAgentPermission({
        agentManager,
        agentId: "agent-1",
        requestId: "permission-1",
        response: { behavior: "deny", message: "not now" },
        logger,
      }),
    ).rejects.toThrow("Permission response requires an authenticated human or owning agent");
    expect(agentManager.permissionResponses).toEqual([]);
    expect(agentManager.streamRuns).toEqual([]);
    expect(agentManager.replacementRuns).toEqual([]);
  });

  test("replaces an in-flight run for follow-up prompts", async () => {
    const agentManager = new FakePermissionAgentManager();
    agentManager.hasRunInFlight = true;
    agentManager.permissionResult = { followUpPrompt: "continue after approval" };

    await respondToAgentPermission({
      agentManager,
      agentId: "agent-1",
      requestId: "permission-1",
      response: { behavior: "allow" },
      logger,
      approvalContext,
    });

    expect(agentManager.streamRuns).toEqual([]);
    expect(agentManager.replacementRuns).toEqual([
      {
        agentId: "agent-1",
        prompt: "continue after approval",
      },
    ]);
  });
});
