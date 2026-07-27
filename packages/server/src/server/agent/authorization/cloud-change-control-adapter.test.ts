import { describe, expect, it, vi } from "vitest";

import type { AuthorizationEvaluation } from "./engine.js";
import { CloudChangeControlAdapter } from "./cloud-change-control-adapter.js";

const DIGEST = "a".repeat(64);

function evaluation(input?: {
  action?: string;
  outcome?: "ALLOW" | "BROKER_ONLY" | "DENY";
  reasonCode?: string;
  protectionLevel?: "GOLDEN" | "NONE" | "STANDARD";
}): AuthorizationEvaluation {
  return {
    request: {
      version: "paseo-authorization-request-v1",
      requestId: "request-1",
      toolCallId: "tool-call-1",
      action: input?.action ?? "cloud.change.propose",
      toolName: "cloud_change_propose",
      agentId: "agent-1",
      sessionId: "session-1",
      workspaceId: "workspace-1",
      cwd: "/workspace",
      parametersDigest: DIGEST,
      resource: {
        kind: "cloud.resource",
        canonicalId: "render:workspace-1:service-1",
        scope: "DELEGATED",
        protectionLevel: input?.protectionLevel ?? "STANDARD",
      },
      requestedAt: "2026-07-25T00:00:00.000Z",
    },
    requestDigest: DIGEST,
    envelope: null,
    decision: {
      version: "paseo-authorization-decision-v1",
      requestDigest: DIGEST,
      outcome: input?.outcome ?? "BROKER_ONLY",
      reasonCode: input?.reasonCode ?? "broker-only",
      riskTier: "R3",
      decidedAt: "2026-07-25T00:00:00.000Z",
    },
  };
}

function fixture(current: AuthorizationEvaluation = evaluation()) {
  const engine = {
    authorize: vi.fn(async () => current),
    recordResult: vi.fn(async () => undefined),
  };
  const broker = {
    submitProposal: vi.fn(async (proposal: { action: string }) => ({
      operationId: "operation-1",
      state: "SEALED",
      action: proposal.action,
    })),
  };
  return { engine, broker, adapter: new CloudChangeControlAdapter(engine, broker) };
}

describe("CloudChangeControlAdapter", () => {
  it("submits R3 changes only through the sealed proposal broker", async () => {
    const { adapter, broker, engine } = fixture();
    const proposal = { action: "render.services.update", target: "srv-1" };

    await expect(adapter.execute({ request: true }, proposal)).resolves.toMatchObject({
      submitted: true,
      proposal: { operationId: "operation-1", state: "SEALED" },
      evaluation: { decision: { outcome: "BROKER_ONLY" } },
    });
    expect(broker.submitProposal).toHaveBeenCalledWith(proposal, undefined);
    expect(engine.recordResult).toHaveBeenCalledWith(
      expect.anything(),
      "success",
      "cloud-change-proposal-submitted",
    );
  });

  it("never submits a permanently denied GOLDEN resource", async () => {
    const denied = evaluation({
      outcome: "DENY",
      reasonCode: "golden-resource-permanent-deny",
      protectionLevel: "GOLDEN",
    });
    const { adapter, broker, engine } = fixture(denied);

    await expect(adapter.execute({}, { action: "render.services.delete" })).resolves.toMatchObject({
      submitted: false,
      evaluation: {
        decision: { outcome: "DENY", reasonCode: "golden-resource-permanent-deny" },
      },
    });
    expect(broker.submitProposal).not.toHaveBeenCalled();
    expect(engine.recordResult).not.toHaveBeenCalled();
  });

  it("rejects a broker-only decision for any action other than cloud.change.propose", async () => {
    const { adapter, broker, engine } = fixture(evaluation({ action: "jira.issue.mutate" }));

    await expect(adapter.execute({}, { action: "unexpected" })).rejects.toThrow(
      "non-cloud proposal action",
    );
    expect(broker.submitProposal).not.toHaveBeenCalled();
    expect(engine.recordResult).toHaveBeenCalledWith(
      expect.anything(),
      "failure",
      "cloud-change-action-mismatch",
    );
  });

  it("records broker failure without falling back to direct execution", async () => {
    const { adapter, broker, engine } = fixture();
    broker.submitProposal.mockRejectedValueOnce(new Error("control plane unavailable"));

    await expect(adapter.execute({}, { action: "render.services.update" })).rejects.toThrow(
      "control plane unavailable",
    );
    expect(engine.recordResult).toHaveBeenCalledWith(
      expect.anything(),
      "failure",
      "cloud-change-proposal-failed",
    );
    expect(broker.submitProposal).toHaveBeenCalledOnce();
  });
});
