import { createHash } from "node:crypto";
import { expect, test } from "vitest";

import type { AuthorizationEnvelope, RuntimeAttestation } from "@getpaseo/protocol/authorization";

import type { AuthorizationAuditWriter } from "./agent/authorization/audit-writer.js";
import { AuthorizationEngine } from "./agent/authorization/engine.js";

const DIGEST = createHash("sha256").update("determinism-replay").digest("hex");
const RUNTIME_ATTESTATION: RuntimeAttestation = {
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
  paseoSourceRevision: null,
  productContextInstallManifestSha256: null,
  ompExecutablePath: null,
  ompExecutableSha256: null,
  ompExtensionSha256: null,
  runtimeCapsuleInputSha256: null,
  runtimeCapsuleSha256: null,
  leaseReceiptKeyId: null,
  leaseReceiptSha256: null,
  loopbackControlSha256: null,
  loopback: null,
};
const ENVELOPE: AuthorizationEnvelope = {
  version: "paseo-authorization-envelope-v1",
  policyDigest: DIGEST,
  agentId: "agent-1",
  sessionId: "session-1",
  provider: "omp",
  protocol: "omp-rpc-v17",
  profile: "review-readonly",
  parentAgentId: null,
  lineage: ["agent-1"],
  workspaceId: "workspace-1",
  workspaceRoot: "/workspace",
  cwd: "/workspace",
  allowedActions: ["agent.inspect"],
  runtimeAttestation: RUNTIME_ATTESTATION,
  workspaceAttestation: {
    managed: true,
    clean: true,
    recoveryPoint: "checkpoint",
    rootRealpath: "/workspace",
    device: 1,
    inode: 1,
  },
  issuedAt: "2026-07-26T00:00:00.000Z",
};

function engine(): AuthorizationEngine {
  const audit = {
    appendDecision: async () => undefined,
  } as unknown as AuthorizationAuditWriter;
  const result = new AuthorizationEngine({
    policy: { status: "unavailable", reason: "missing", detail: "stress fixture" },
    audit,
    now: () => new Date("2026-07-26T00:00:00.000Z"),
  });
  result.registerEnvelope(ENVELOPE);
  return result;
}

test("10,000-call emergency-read determinism replay", async () => {
  const request = (requestId: string) => ({
    version: "paseo-authorization-request-v1" as const,
    requestId,
    toolCallId: `tool-${requestId}`,
    action: "agent.inspect",
    toolName: "get_agent_status",
    agentId: ENVELOPE.agentId,
    sessionId: ENVELOPE.sessionId,
    workspaceId: ENVELOPE.workspaceId,
    cwd: ENVELOPE.cwd,
    parametersDigest: DIGEST,
    requestedAt: "2026-07-26T00:00:00.000Z",
    resource: {
      kind: "agent",
      canonicalId: "owned:agent-1",
      scope: "OWNED" as const,
      protectionLevel: "STANDARD" as const,
    },
  });
  const first = engine();
  const second = engine();
  const requestIds = Array.from({ length: 10_000 }, (_, index) => `request-${index}`);

  const [left, right] = await Promise.all([
    Promise.all(requestIds.map((requestId) => first.authorize(request(requestId)))),
    Promise.all(requestIds.map((requestId) => second.authorize(request(requestId)))),
  ]);

  expect(left.map(({ requestDigest, decision }) => ({ requestDigest, decision }))).toEqual(
    right.map(({ requestDigest, decision }) => ({ requestDigest, decision })),
  );
  expect(new Set(left.map((evaluation) => evaluation.requestDigest))).toEqual(
    new Set([left[0]!.requestDigest]),
  );
  expect(
    left.every(
      (evaluation) =>
        evaluation.decision.outcome === "ALLOW" &&
        evaluation.decision.reasonCode === "emergency-readonly",
    ),
  ).toBe(true);
});
