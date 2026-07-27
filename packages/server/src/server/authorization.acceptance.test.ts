import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test, vi } from "vitest";

import type {
  AuthorizationEnvelope,
  AuthorizationRequest,
  RuntimeAttestation,
} from "@getpaseo/protocol/authorization";

import type { AuthorizationAuditWriter } from "./agent/authorization/audit-writer.js";
import { AuthorizationEngine } from "./agent/authorization/engine.js";
import { LineageQuotaStore } from "./agent/authorization/lineage-quota-store.js";
import type { PermissionPolicyLoadResult } from "./agent/authorization/policy-loader.js";
import type { PermissionPolicy } from "./agent/authorization/types.js";

const DIGEST = createHash("sha256").update("safe-throughput-acceptance").digest("hex");
const ROOT_EPOCH = "11111111-1111-4111-8111-111111111111";

const RUNTIME_ATTESTATION: RuntimeAttestation = {
  protocol: "paseo-session-sandbox-v2",
  contained: true,
  launcherDigest: DIGEST,
  sandboxProfileDigest: DIGEST,
  modelGatewayProtocol: "paseo-model-gateway-v1",
  runtimeConfigDigest: DIGEST,
  daemonKeyInstallationId: "22222222-2222-4222-8222-222222222222",
  auditInstallationId: "33333333-3333-4333-8333-333333333333",
  auditSegment: 1,
  auditSequence: 0,
  auditRecordHash: DIGEST,
  paseoSourceRevision: "a".repeat(40),
  productContextInstallManifestSha256: DIGEST,
  ompExecutablePath: "/opt/omp/bin/omp",
  ompExecutableSha256: DIGEST,
  ompExtensionSha256: DIGEST,
  runtimeCapsuleInputSha256: DIGEST,
  runtimeCapsuleSha256: DIGEST,
  leaseReceiptKeyId: DIGEST,
  leaseReceiptSha256: DIGEST,
  loopbackControlSha256: DIGEST,
  loopback: {
    backend: "linux-private-namespace",
    authorizationSessionId: "root-session",
    leaseId: "44444444-4444-4444-8444-444444444444",
    ports: Array.from({ length: 16 }, (_, index) => 30_000 + index),
    supervisorPid: 1234,
    supervisorStartIdentity: "start-1",
    leaseGeneration: 1,
    leaseDigest: DIGEST,
    loopbackControlSha256: DIGEST,
  },
};

function policy(): PermissionPolicyLoadResult {
  const value: PermissionPolicy = {
    version: "paseo-permission-policy-v1",
    profiles: {
      "review-readonly": {
        allowed_actions: ["agent.inspect"],
        automatic_actions: ["agent.inspect"],
      },
      "developer-default": {
        allowed_actions: [
          "agent.inspect",
          "agent.create.child",
          "git.push.branch",
          "cloud.golden.mutate",
        ],
        automatic_actions: ["agent.inspect", "agent.create.child"],
      },
    },
    provider_admission: {
      omp: {
        profiles: ["developer-default", "review-readonly"],
        protocol: "omp-rpc-v17",
        readonly_mode: "plan",
      },
    },
    canonical_actions: [
      "agent.inspect",
      "agent.create.child",
      "git.push.branch",
      "cloud.golden.mutate",
    ],
    non_executable_actions: { "cloud.golden.mutate": "DENY_ONLY" },
    host_routes: {
      get_agent_status: { action: "agent.inspect", canonicalizer: "agent-id-v1" },
      create_agent: { action: "agent.create.child", canonicalizer: "agent-create-v1" },
      git_push_branch: { action: "git.push.branch", canonicalizer: "git-push-v1" },
      cloud_mutate: { action: "cloud.golden.mutate", canonicalizer: "cloud-golden-v1" },
    },
    risk_rules: {
      "agent.inspect": { tier: "R0", treatment: "AUTOMATIC" },
      "agent.create.child": { tier: "R1", treatment: "AUTOMATIC" },
      "git.push.branch": { tier: "R2", treatment: "TASK_GRANT" },
      "cloud.golden.mutate": { tier: "R4", treatment: "DENY" },
    },
    audit_controls: {
      durable_actions: ["agent.create.child", "git.push.branch", "cloud.golden.mutate"],
      public_read: {
        max_requests_per_session: 10,
        max_concurrent_requests_per_session: 2,
        max_response_bytes_per_request: 4096,
        max_response_bytes_per_session: 16_384,
        max_transport_overread_bytes_per_request: 1024,
      },
    },
    agent_lineage: {
      max_depth: 3,
      max_live_descendants: 2,
      max_descendants_per_root_agent_epoch: 3,
    },
    package_install: { baseline_registries: ["https://registry.npmjs.org/"] },
    grant_maxima: {
      default_r2: { ttl_seconds: 300, uses: 1 },
      git_push_branch: { ttl_seconds: 300, uses: 1 },
    },
    sandbox: {
      profile_protocol: "paseo-session-sandbox-v2",
      model_gateway_protocol: "paseo-model-gateway-v1",
      agent_socket_protocol: "paseo-agent-control-v1",
      egress_protocol: "paseo-contained-egress-v1",
      package_install_protocol: "paseo-package-install-sandbox-v1",
      git_push_protocol: "paseo-git-push-sandbox-v1",
      writable_provider: "omp",
    },
    defaults: {
      unknown_action: "DENY",
      unsupported_provider: "READ_ONLY",
      missing_containment: "READ_ONLY",
      missing_policy: "READ_ONLY",
    },
  };
  return { status: "ready", policy: value, digest: DIGEST };
}

function envelope(agentId: string, sessionId: string, lineage = [agentId]): AuthorizationEnvelope {
  return {
    version: "paseo-authorization-envelope-v1",
    policyDigest: DIGEST,
    agentId,
    sessionId,
    provider: "omp",
    protocol: "omp-rpc-v17",
    profile: "developer-default",
    parentAgentId: lineage.length > 1 ? lineage.at(-2)! : null,
    rootQuotaEpochId: ROOT_EPOCH,
    lineage,
    workspaceId: "workspace-1",
    workspaceRoot: "/workspace",
    cwd: "/workspace",
    allowedActions: [
      "agent.inspect",
      "agent.create.child",
      "git.push.branch",
      "cloud.golden.mutate",
    ],
    runtimeAttestation: RUNTIME_ATTESTATION,
    workspaceAttestation: {
      managed: true,
      clean: true,
      recoveryPoint: "checkpoint-1",
      rootRealpath: "/workspace",
      device: 1,
      inode: 1,
    },
    issuedAt: "2026-07-26T00:00:00.000Z",
  };
}

function request(
  requestId: string,
  agent: AuthorizationEnvelope,
  action: string,
  toolName: string,
  scope: "OWNED" | "PUBLIC" | "UNOWNED" = "OWNED",
): AuthorizationRequest {
  return {
    version: "paseo-authorization-request-v1",
    requestId,
    toolCallId: `tool-${requestId}`,
    action,
    toolName,
    agentId: agent.agentId,
    sessionId: agent.sessionId,
    workspaceId: agent.workspaceId,
    cwd: agent.cwd,
    parametersDigest: DIGEST,
    requestedAt: "2026-07-26T00:00:00.000Z",
    resource: {
      kind: action === "cloud.golden.mutate" ? "cloud.golden" : "agent",
      canonicalId: `${scope.toLowerCase()}:${requestId}`,
      scope,
      protectionLevel: action === "cloud.golden.mutate" ? "GOLDEN" : "STANDARD",
    },
  };
}

describe("safe-throughput acceptance", () => {
  test("one authorization session completes the prompt-count and containment matrix", async () => {
    const directory = await mkdtemp(join(tmpdir(), "authorization-acceptance-"));
    const quotas = new LineageQuotaStore(join(directory, "lineage.json"));
    await quotas.initialize();
    const audit = {
      appendDecision: vi.fn(async () => undefined),
      appendGrant: vi.fn(async () => undefined),
      appendResult: vi.fn(async () => undefined),
    } as unknown as AuthorizationAuditWriter;
    const engine = new AuthorizationEngine({ policy: policy(), audit, lineageQuotas: quotas });
    const parent = envelope("parent", "root-session");
    engine.registerEnvelope(parent);

    // 1-2: owned and public routine reads are automatic and prompt-free.
    expect(
      (await engine.authorize(request("1", parent, "agent.inspect", "get_agent_status"))).decision
        .outcome,
    ).toBe("ALLOW");
    expect(
      (await engine.authorize(request("2", parent, "agent.inspect", "get_agent_status", "PUBLIC")))
        .decision.outcome,
    ).toBe("ALLOW");

    // 3-5: child creation reserves durable quota, commits once, and inherits bounded authority.
    const childCreation = await engine.authorize(
      request("3", parent, "agent.create.child", "create_agent"),
    );
    expect(childCreation.decision.outcome).toBe("ALLOW");
    await engine.commitChildReservation(childCreation, "child");
    const child = envelope("child", "child-session", ["parent", "child"]);
    engine.registerEnvelope(child);
    expect(
      (await engine.authorize(request("4", child, "agent.inspect", "get_agent_status"))).decision
        .outcome,
    ).toBe("ALLOW");

    // 6: a resource adapter's UNOWNED classification denies cross-session inspection.
    expect(
      (await engine.authorize(request("5", child, "agent.inspect", "get_agent_status", "UNOWNED")))
        .decision.reasonCode,
    ).toBe("resource-scope-denied");

    // 7-9: a durable push prompts exactly once, consumes one grant, then denies replay.
    const pushRequest = request("6", parent, "git.push.branch", "git_push_branch");
    const pendingPush = await engine.authorize(pushRequest);
    expect(pendingPush.decision.reasonCode).toBe("task-grant-required");
    expect(engine.listPendingEvaluations(parent.agentId)).toHaveLength(1);
    await engine.respondToCapabilityPermission({
      agentId: parent.agentId,
      requestId: pushRequest.requestId,
      behavior: "allow",
      approvalId: "approval-1",
    });
    expect((await engine.authorize(pushRequest)).decision.reasonCode).toBe("task-grant-consumed");
    expect((await engine.authorize(pushRequest)).decision.reasonCode).toBe("task-grant-required");

    // 10-11: GOLDEN is permanently denied and unknown routes never reach a handler.
    expect(
      (await engine.authorize(request("7", parent, "cloud.golden.mutate", "cloud_mutate"))).decision
        .reasonCode,
    ).toBe("golden-resource-permanent-deny");
    expect(
      (
        await engine.authorize({
          ...request("8", parent, "agent.inspect", "missing_tool"),
          action: "unknown.host.tool",
          resource: {
            kind: "unknown.host.tool",
            canonicalId: "unknown",
            scope: "UNOWNED",
            protectionLevel: "STANDARD",
          },
        })
      ).decision.reasonCode,
    ).toBe("unknown-host-route");

    // 12: closing the parent revokes the entire lineage and clears its grants.
    expect(await engine.revokeAgent(parent.agentId)).toEqual(
      expect.arrayContaining(["parent", "child"]),
    );
    expect(engine.getEnvelope("parent")).toBeNull();
    expect(engine.getEnvelope("child")).toBeNull();

    expect(audit.appendGrant).toHaveBeenCalledTimes(1);
    expect(audit.appendDecision).toHaveBeenCalledTimes(10);
  });
});
