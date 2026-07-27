import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import type {
  AuthorizationEnvelope,
  AuthorizationRequest,
  RuntimeAttestation,
} from "@getpaseo/protocol/authorization";

import { AuthorizationAuditWriter } from "./audit-writer.js";
import { deriveAuthorizationEnvelope } from "./envelope.js";
import { AuthorizationEngine } from "./engine.js";
import { AuthorizationGrantStore } from "./grant-store.js";
import { parsePermissionPolicy } from "./policy-loader.js";
import { admitProvider } from "./provider-admission.js";

const ZERO_DIGEST = "0".repeat(64);
const PARAMETERS_DIGEST = createHash("sha256").update("parameters").digest("hex");
const RUNTIME_ATTESTATION: RuntimeAttestation = {
  protocol: "paseo-session-sandbox-v1",
  contained: true,
  launcherDigest: ZERO_DIGEST,
  sandboxProfileDigest: ZERO_DIGEST,
  modelGatewayProtocol: "paseo-model-gateway-v1",
  runtimeConfigDigest: ZERO_DIGEST,
};

function readyPolicy() {
  return parsePermissionPolicy({
    version: "paseo-permission-policy-v1",
    profiles: {
      "review-readonly": {
        allowed_actions: ["agent.inspect"],
        automatic_actions: ["agent.inspect"],
      },
      "developer-default": {
        allowed_actions: ["agent.inspect", "cloud.golden.mutate", "git.push.branch"],
        automatic_actions: ["agent.inspect"],
      },
    },
    provider_admission: {
      claude: { profiles: ["review-readonly"], protocol: "claude-v1", readonly_mode: "plan" },
      codex: { profiles: ["review-readonly"], protocol: "codex-v1", readonly_mode: "read-only" },
      copilot: { profiles: ["review-readonly"], protocol: "acp-v1", readonly_mode: "plan" },
      opencode: { profiles: ["review-readonly"], protocol: "opencode-v1", readonly_mode: "plan" },
      pi: { profiles: ["review-readonly"], protocol: "pi-v1", readonly_mode: "plan" },
      omp: {
        profiles: ["developer-default", "review-readonly"],
        protocol: "omp-rpc-v17",
        readonly_mode: "plan",
      },
    },
    canonical_actions: ["agent.inspect", "cloud.golden.mutate", "git.push.branch"],
    host_routes: {
      get_agent_status: { action: "agent.inspect", canonicalizer: "agent-id-v1" },
      git_push_branch: { action: "git.push.branch", canonicalizer: "git-push-v1" },
      mutate_golden: { action: "cloud.golden.mutate", canonicalizer: "cloud-v1" },
    },
    risk_rules: {
      "agent.inspect": { tier: "R0", treatment: "AUTOMATIC" },
      "cloud.golden.mutate": { tier: "R4", treatment: "DENY" },
      "git.push.branch": { tier: "R2", treatment: "TASK_GRANT" },
    },
    grant_maxima: {
      default_r2: { ttl_seconds: 1800, uses: 20 },
      git_push_branch: { ttl_seconds: 600, uses: 3 },
    },
    sandbox: {
      profile_protocol: "paseo-session-sandbox-v1",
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
  });
}

async function createEnvelope(input?: {
  parent?: AuthorizationEnvelope;
  childRoot?: string;
  delegatedWorkspace?: boolean;
}) {
  const directory = input?.childRoot ?? (await mkdtemp(join(tmpdir(), "paseo-envelope-")));
  const cwd = join(directory, "src");
  await mkdir(cwd, { recursive: true });
  const policy = readyPolicy();
  const admission = admitProvider({ policy, provider: "omp", contained: true });
  return deriveAuthorizationEnvelope({
    policyDigest: policy.digest,
    agentId: input?.parent ? "child-agent" : "root-agent",
    sessionId: input?.parent ? "child-session" : "root-session",
    provider: "omp",
    workspaceId: input?.parent ? "child-workspace" : "root-workspace",
    workspaceRoot: directory,
    cwd,
    admission,
    runtimeAttestation: RUNTIME_ATTESTATION,
    workspaceManaged: true,
    workspaceClean: true,
    recoveryPoint: "commit:0123456789abcdef",
    parent: input?.parent,
    delegatedWorkspace: input?.delegatedWorkspace,
    issuedAt: new Date("2026-07-25T12:00:00.000Z"),
  });
}

function requestFor(
  envelope: AuthorizationEnvelope,
  input: {
    action: string;
    toolName: string;
    resourceKind?: string;
    resourceId?: string;
  },
): AuthorizationRequest {
  return {
    version: "paseo-authorization-request-v1",
    requestId: `request-${input.toolName}`,
    toolCallId: `call-${input.toolName}`,
    action: input.action,
    toolName: input.toolName,
    agentId: envelope.agentId,
    sessionId: envelope.sessionId,
    workspaceId: envelope.workspaceId,
    cwd: envelope.cwd,
    parametersDigest: PARAMETERS_DIGEST,
    resource: {
      kind: input.resourceKind ?? "agent",
      canonicalId: input.resourceId ?? envelope.agentId,
      scope: input.resourceKind === "public" ? "PUBLIC" : "OWNED",
      protectionLevel: input.resourceKind === "cloud.golden" ? "GOLDEN" : "STANDARD",
    },
    requestedAt: "2026-07-25T12:00:00.000Z",
  };
}

describe("authorization foundation", () => {
  it("admits only contained OMP as writable", () => {
    const policy = readyPolicy();
    expect(admitProvider({ policy, provider: "omp", contained: true })).toMatchObject({
      profile: "developer-default",
      writable: true,
      reason: "admitted",
    });
    expect(admitProvider({ policy, provider: "omp", contained: false })).toMatchObject({
      profile: "review-readonly",
      writable: false,
      reason: "missing-containment",
    });
    expect(
      admitProvider({
        policy,
        provider: "codex",
        requestedProfile: "developer-default",
        contained: true,
      }),
    ).toMatchObject({
      profile: "review-readonly",
      writable: false,
      reason: "profile-not-admitted",
    });
  });

  it("rejects child root widening without daemon delegation", async () => {
    const parent = await createEnvelope();
    const sibling = await mkdtemp(join(tmpdir(), "paseo-sibling-"));
    await expect(createEnvelope({ parent, childRoot: sibling })).rejects.toThrow(
      "requires a daemon-issued delegation",
    );
    await expect(
      createEnvelope({ parent, childRoot: sibling, delegatedWorkspace: true }),
    ).resolves.toMatchObject({
      parentAgentId: parent.agentId,
      lineage: [parent.agentId, "child-agent"],
    });
  });

  it("atomically consumes a bounded R2 grant and permanently denies golden resources", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-engine-"));
    const auditPath = join(directory, "audit", "authorization.jsonl");
    const audit = new AuthorizationAuditWriter(auditPath, Buffer.alloc(32, 7));
    await audit.initialize();
    const policy = readyPolicy();
    const grants = new AuthorizationGrantStore(
      () => "grant-1",
      () => new Date("2026-07-25T12:00:00.000Z"),
    );
    const engine = new AuthorizationEngine({
      policy,
      audit,
      grants,
      now: () => new Date("2026-07-25T12:00:00.000Z"),
    });
    const envelope = await createEnvelope();
    engine.registerEnvelope(envelope);

    const inspect = await engine.authorize(
      requestFor(envelope, { action: "agent.inspect", toolName: "get_agent_status" }),
    );
    expect(inspect.decision).toMatchObject({ outcome: "ALLOW", reasonCode: "automatic-policy-allow" });

    const pushRequest = requestFor(envelope, {
      action: "git.push.branch",
      toolName: "git_push_branch",
      resourceKind: "git.branch",
      resourceId: "origin:refs/heads/feature/capability",
    });
    const proposal = await engine.authorize(pushRequest);
    expect(proposal.decision).toMatchObject({ outcome: "DENY", reasonCode: "task-grant-required" });
    const grant = await engine.issueGrant({
      evaluation: proposal,
      approvalId: "human-connection:challenge-1",
      requestedBounds: { ttlSeconds: 60, uses: 1 },
    });
    expect(grant).toMatchObject({ remainingUses: 1, issuedBy: "human-client" });

    const [first, second] = await Promise.all([
      engine.authorize(pushRequest),
      engine.authorize(pushRequest),
    ]);
    expect([first.decision.outcome, second.decision.outcome].sort()).toEqual(["ALLOW", "DENY"]);
    expect(
      [first.decision.reasonCode, second.decision.reasonCode].sort(),
    ).toEqual(["task-grant-consumed", "task-grant-required"]);

    const golden = await engine.authorize(
      requestFor(envelope, {
        action: "cloud.golden.mutate",
        toolName: "mutate_golden",
        resourceKind: "cloud.golden",
        resourceId: "render:golden-demo",
      }),
    );
    expect(golden.decision).toMatchObject({
      outcome: "DENY",
      reasonCode: "golden-resource-permanent-deny",
      riskTier: "R4",
    });

    await audit.close();
    const auditText = await readFile(auditPath, "utf8");
    expect(auditText).not.toContain("feature/capability command body");
    expect(auditText).toContain(PARAMETERS_DIGEST);
  });

  it("rejects a symlink audit target", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-audit-link-"));
    const target = join(directory, "target");
    await mkdir(target);
    const link = join(directory, "audit.jsonl");
    await symlink(target, link);
    const writer = new AuthorizationAuditWriter(link, Buffer.alloc(32, 9));
    await expect(writer.initialize()).rejects.toThrow("regular non-symlink file");
  });
  it("[PERF] keeps automatic authorization below the 5 ms p95 budget", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-engine-perf-"));
    const audit = new AuthorizationAuditWriter(
      join(directory, "audit", "authorization.jsonl"),
      Buffer.alloc(32, 8),
    );
    await audit.initialize();
    const policy = readyPolicy();
    const engine = new AuthorizationEngine({ policy, audit });
    const envelope = await createEnvelope();
    engine.registerEnvelope(envelope);
    const request = requestFor(envelope, {
      action: "agent.inspect",
      toolName: "get_agent_status",
    });

    for (let index = 0; index < 20; index += 1) await engine.authorize(request);
    const samples: number[] = [];
    for (let index = 0; index < 200; index += 1) {
      const startedAt = performance.now();
      await engine.authorize(request);
      samples.push(performance.now() - startedAt);
    }
    await audit.close();

    samples.sort((left, right) => left - right);
    const p95 = samples[Math.ceil(samples.length * 0.95) - 1];
    expect(p95).toBeLessThan(5);
  });
});
