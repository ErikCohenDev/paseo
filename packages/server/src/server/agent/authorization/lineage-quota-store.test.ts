import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import type { AuthorizationEnvelope } from "@getpaseo/protocol/authorization";
import { LineageQuotaStore } from "./lineage-quota-store.js";

const DIGEST = "0".repeat(64);
const EPOCH = "11111111-1111-4111-8111-111111111111";

function envelope(agentId: string, lineage: string[]): AuthorizationEnvelope {
  return {
    version: "paseo-authorization-envelope-v1",
    policyDigest: DIGEST,
    agentId,
    sessionId: `${agentId}-session`,
    provider: "omp",
    protocol: "omp-rpc-v17",
    profile: "developer-default",
    parentAgentId: lineage.length > 1 ? lineage.at(-2)! : null,
    rootQuotaEpochId: EPOCH,
    lineage,
    workspaceId: "workspace",
    workspaceRoot: "/workspace",
    cwd: "/workspace",
    allowedActions: ["agent.create.child"],
    runtimeAttestation: {
      protocol: "paseo-session-sandbox-v2",
      contained: true,
      launcherDigest: DIGEST,
      sandboxProfileDigest: DIGEST,
      modelGatewayProtocol: "paseo-model-gateway-v1",
      runtimeConfigDigest: DIGEST,
      daemonKeyInstallationId: "11111111-1111-4111-8111-111111111111",
      auditInstallationId: "22222222-2222-4222-8222-222222222222",
      auditSegment: 1,
      auditSequence: 0,
      auditRecordHash: DIGEST,
    },
    workspaceAttestation: {
      managed: true,
      clean: true,
      recoveryPoint: "commit:test",
      rootRealpath: "/workspace",
      device: 1,
      inode: 2,
    },
    issuedAt: "2026-07-26T00:00:00.000Z",
  };
}

async function createStore() {
  const root = await mkdtemp(join(tmpdir(), "paseo-lineage-"));
  const path = join(root, "quotas.json");
  const store = new LineageQuotaStore(path, () => new Date("2026-07-26T00:00:00.000Z"));
  await store.initialize();
  return { store, path };
}

function limits(
  overrides: Partial<{
    maxDepth: number;
    maxLiveDescendants: number;
    maxDescendantsPerRootAgentEpoch: number;
  }> = {},
) {
  return {
    maxDepth: 4,
    maxLiveDescendants: 16,
    maxDescendantsPerRootAgentEpoch: 1024,
    ...overrides,
  };
}

describe("LineageQuotaStore", () => {
  it("accepts a depth-four child and denies a child of a depth-four caller", async () => {
    const { store } = await createStore();
    const active: AuthorizationEnvelope[] = [];
    const depthThree = envelope("d3", ["root", "d1", "d2", "d3"]);
    await expect(
      store.reserve({
        requestId: "accepted",
        caller: depthThree,
        getActiveEnvelopes: () => active,
        ...limits(),
      }),
    ).resolves.not.toHaveProperty("denied");
    const depthFour = envelope("d4", ["root", "d1", "d2", "d3", "d4"]);
    await expect(
      store.reserve({
        requestId: "denied",
        caller: depthFour,
        getActiveEnvelopes: () => active,
        ...limits(),
      }),
    ).resolves.toEqual({ denied: "agent-depth-exhausted" });
  });

  it("allows exactly the remaining live fanout under concurrency", async () => {
    const { store } = await createStore();
    const caller = envelope("root", ["root"]);
    const attempts = await Promise.all(
      Array.from({ length: 32 }, (_, index) =>
        store.reserve({
          requestId: `request-${index}`,
          caller,
          getActiveEnvelopes: () => [],
          ...limits({ maxLiveDescendants: 16 }),
        }),
      ),
    );
    expect(attempts.filter((value) => !("denied" in value))).toHaveLength(16);
    expect(attempts.filter((value) => "denied" in value)).toHaveLength(16);
  });

  it("does not refund committed lifetime usage when children disappear", async () => {
    const { store } = await createStore();
    const caller = envelope("root", ["root"]);
    const first = await store.reserve({
      requestId: "first",
      caller,
      getActiveEnvelopes: () => [],
      ...limits({ maxDescendantsPerRootAgentEpoch: 1 }),
    });
    if ("denied" in first) throw new Error(first.denied);
    await first.commit("child-1");
    await expect(
      store.reserve({
        requestId: "second",
        caller,
        getActiveEnvelopes: () => [],
        ...limits({ maxDescendantsPerRootAgentEpoch: 1 }),
      }),
    ).resolves.toEqual({ denied: "agent-root-epoch-budget-exhausted" });
  });

  it("conservatively charges unresolved reservations on restart", async () => {
    const { store, path } = await createStore();
    const caller = envelope("root", ["root"]);
    await store.reserve({
      requestId: "crashed",
      caller,
      getActiveEnvelopes: () => [],
      ...limits({ maxDescendantsPerRootAgentEpoch: 1 }),
    });
    const restored = new LineageQuotaStore(path);
    await restored.initialize();
    await expect(
      restored.reserve({
        requestId: "next",
        caller,
        getActiveEnvelopes: () => [],
        ...limits({ maxDescendantsPerRootAgentEpoch: 1 }),
      }),
    ).resolves.toEqual({ denied: "agent-root-epoch-budget-exhausted" });
  });

  it("denies replay of pending and committed child requests", async () => {
    const { store } = await createStore();
    const caller = envelope("root", ["root"]);
    const first = await store.reserve({
      requestId: "same-request",
      caller,
      getActiveEnvelopes: () => [],
      ...limits(),
    });
    if ("denied" in first) throw new Error(first.denied);
    await expect(
      store.reserve({
        requestId: "same-request",
        caller,
        getActiveEnvelopes: () => [],
        ...limits(),
      }),
    ).resolves.toEqual({ denied: "agent-child-request-replayed" });
    await first.commit("child-1");
    await expect(
      store.reserve({
        requestId: "same-request",
        caller,
        getActiveEnvelopes: () => [],
        ...limits(),
      }),
    ).resolves.toEqual({ denied: "agent-child-request-replayed" });
  });

  it("blocks child creation when quota state was missing beside persisted agents", async () => {
    const { store } = await createStore();
    await store.accountForPersistedAgents(true);
    await expect(
      store.reserve({
        requestId: "blocked",
        caller: envelope("root", ["root"]),
        getActiveEnvelopes: () => [],
        ...limits(),
      }),
    ).resolves.toEqual({ denied: "agent-lineage-quota-unavailable" });
  });
});
