import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";

import type {
  AuthorizationEnvelope,
  AuthorizationRequest,
  RuntimeAttestation,
} from "@getpaseo/protocol/authorization";

import {
  AuditInstallationMarkerSchema,
  AuditSegmentGenesisSchema,
  AuditSegmentIndexSchema,
  AuthorizationAuditWriter,
  auditSha256,
  auditSignature,
  sealAuditObject,
} from "./audit-writer.js";
import { deriveAuthorizationEnvelope } from "./envelope.js";
import { AuthorizationEngine } from "./engine.js";
import { AuthorizationGrantStore } from "./grant-store.js";
import type { PermissionPolicy } from "./types.js";
import { admitProvider } from "./provider-admission.js";

const ZERO_DIGEST = "0".repeat(64);
const PARAMETERS_DIGEST = createHash("sha256").update("parameters").digest("hex");
const RUNTIME_ATTESTATION: RuntimeAttestation = {
  protocol: "paseo-session-sandbox-v2",
  contained: true,
  launcherDigest: ZERO_DIGEST,
  sandboxProfileDigest: ZERO_DIGEST,
  modelGatewayProtocol: "paseo-model-gateway-v1",
  runtimeConfigDigest: ZERO_DIGEST,
  paseoSourceRevision: null,
  productContextInstallManifestSha256: null,
  ompExecutablePath: null,
  ompExecutableSha256: null,
  ompExtensionSha256: null,
  daemonKeyInstallationId: "11111111-1111-4111-8111-111111111111",
  auditInstallationId: "22222222-2222-4222-8222-222222222222",
  auditSegment: 1,
  auditSequence: 0,
  auditRecordHash: ZERO_DIGEST,
  leaseReceiptKeyId: null,
  leaseReceiptSha256: null,
  loopbackControlSha256: null,
  loopback: null,
};

async function initializeAudit(auditPath: string, key: Buffer): Promise<void> {
  const directory = join(dirname(auditPath), "authorization-v2");
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const installationId = "11111111-1111-4111-8111-111111111111";
  const genesis = AuditSegmentGenesisSchema.parse(
    sealAuditObject(
      {
        version: "paseo-authorization-audit-genesis-v1" as const,
        segment: 1,
        previousSealSha256: ZERO_DIGEST,
        priorSequence: 0,
        priorRecordHash: ZERO_DIGEST,
      },
      key,
    ),
  );
  const index = AuditSegmentIndexSchema.parse(
    sealAuditObject(
      {
        version: "paseo-authorization-audit-index-v1" as const,
        installationId,
        activeSegment: 1,
        entries: [],
      },
      key,
    ),
  );
  const genesisBytes = Buffer.from(`${JSON.stringify(genesis)}\n`);
  const indexBytes = Buffer.from(`${JSON.stringify(index)}\n`);
  const markerBody = {
    version: "paseo-authorization-audit-installation-v1" as const,
    installationId,
    initializationMode: "fresh" as const,
    genesisSha256: auditSha256(genesisBytes),
    indexSha256: auditSha256(indexBytes),
    daemonPublicKeySha256: ZERO_DIGEST,
    legacyAuditSha256: null,
    legacyFinalSequence: null,
    legacyFinalRecordHash: null,
    importedLegacySegmentSha256: null,
    importedLegacySealSha256: null,
  };
  const marker = AuditInstallationMarkerSchema.parse({
    ...markerBody,
    seal: auditSignature(markerBody, key),
  });
  await writeFile(join(directory, "authorization.active.jsonl"), genesisBytes, { mode: 0o600 });
  await writeFile(join(directory, "authorization.segments.json"), indexBytes, { mode: 0o600 });
  await writeFile(
    join(directory, "authorization.installation.json"),
    `${JSON.stringify(marker)}\n`,
    { mode: 0o600 },
  );
}

function readyPolicy() {
  const policy: PermissionPolicy = {
    version: "paseo-permission-policy-v1",
    profiles: {
      "review-readonly": {
        allowed_actions: ["agent.inspect"],
        automatic_actions: ["agent.inspect"],
      },
      "developer-default": {
        allowed_actions: ["agent.inspect", "git.push.branch"],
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
    },
    risk_rules: {
      "agent.inspect": { tier: "R0", treatment: "AUTOMATIC" },
      "cloud.golden.mutate": { tier: "R4", treatment: "DENY" },
      "git.push.branch": { tier: "R2", treatment: "TASK_GRANT" },
    },
    non_executable_actions: {
      "cloud.golden.mutate": "DENY_ONLY",
    },
    audit_controls: {
      durable_actions: ["cloud.golden.mutate", "git.push.branch"],
      public_read: {
        max_requests_per_session: 256,
        max_concurrent_requests_per_session: 8,
        max_response_bytes_per_request: 8_388_608,
        max_response_bytes_per_session: 67_108_864,
        max_transport_overread_bytes_per_request: 65_536,
      },
    },
    agent_lineage: {
      max_depth: 4,
      max_live_descendants: 16,
      max_descendants_per_root_agent_epoch: 1024,
    },
    package_install: { baseline_registries: ["https://registry.npmjs.org/"] },
    grant_maxima: {
      default_r2: { ttl_seconds: 1800, uses: 20 },
      git_push_branch: { ttl_seconds: 600, uses: 3 },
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
  return {
    status: "ready" as const,
    policy,
    digest: createHash("sha256").update(JSON.stringify(policy), "utf8").digest("hex"),
  };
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
    const key = Buffer.alloc(32, 7);
    await initializeAudit(auditPath, key);
    const audit = new AuthorizationAuditWriter(auditPath, key);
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
    expect(inspect.decision).toMatchObject({
      outcome: "ALLOW",
      reasonCode: "automatic-policy-allow",
    });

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
    expect([first.decision.reasonCode, second.decision.reasonCode].sort()).toEqual([
      "task-grant-consumed",
      "task-grant-required",
    ]);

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
    const auditText = await readFile(
      join(dirname(auditPath), "authorization-v2", "authorization.active.jsonl"),
      "utf8",
    );
    expect(auditText).not.toContain("feature/capability command body");
    expect(auditText).toContain(PARAMETERS_DIGEST);
  });

  it("rejects a symlink audit target", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-audit-link-"));
    const target = join(directory, "target");
    const auditDirectory = join(directory, "audit");
    await mkdir(target);
    await mkdir(auditDirectory);
    await symlink(target, join(auditDirectory, "authorization-v2"));
    const writer = new AuthorizationAuditWriter(
      join(auditDirectory, "authorization.jsonl"),
      Buffer.alloc(32, 9),
    );
    await expect(writer.initialize()).rejects.toThrow("v2 directory must be a regular directory");
  });

  it("removes raw public query bytes from audit records", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-audit-public-read-"));
    const auditPath = join(directory, "authorization.jsonl");
    const key = Buffer.alloc(32, 5);
    await initializeAudit(auditPath, key);
    const writer = new AuthorizationAuditWriter(auditPath, key);
    await writer.initialize();
    const envelope = await createEnvelope();
    const request = requestFor(envelope, {
      action: "agent.inspect",
      toolName: "network_public_read",
      resourceKind: "public.url",
      resourceId: "https://example.test/data?secret=do-not-log",
    });
    await writer.appendDecision({
      request,
      requestDigest: ZERO_DIGEST,
      envelope,
      decision: {
        version: "paseo-authorization-decision-v1",
        requestDigest: ZERO_DIGEST,
        outcome: "ALLOW",
        reasonCode: "automatic-policy-allow",
        riskTier: "R0",
        decidedAt: "2026-07-25T12:00:00.000Z",
      },
      durable: true,
    });
    await writer.close();
    const text = await readFile(
      join(dirname(auditPath), "authorization-v2", "authorization.active.jsonl"),
      "utf8",
    );
    expect(text).not.toContain("secret=do-not-log");
    expect(text).toContain("paseo-query-sha256");
    expect(text).toContain("paseo-query-bytes");
  });

  it("allows only route-bound inspection when policy is unavailable", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-emergency-"));
    const auditPath = join(directory, "audit", "authorization.jsonl");
    const key = Buffer.alloc(32, 6);
    await initializeAudit(auditPath, key);
    const audit = new AuthorizationAuditWriter(auditPath, key);
    await audit.initialize();
    const engine = new AuthorizationEngine({
      policy: { status: "unavailable", reason: "missing", detail: "test" },
      audit,
    });
    const envelope = await createEnvelope();
    engine.registerEnvelope(envelope);

    const inspection = await engine.authorize(
      requestFor(envelope, { action: "agent.inspect", toolName: "get_agent_status" }),
    );
    expect(inspection.decision).toMatchObject({
      outcome: "ALLOW",
      reasonCode: "emergency-readonly",
    });

    const forged = await engine.authorize(
      requestFor(envelope, { action: "agent.inspect", toolName: "archive_agent" }),
    );
    expect(forged.decision).toMatchObject({
      outcome: "DENY",
      reasonCode: "policy-unavailable-readonly",
    });

    const unknownBase = requestFor(envelope, {
      action: "unknown.host.tool",
      toolName: "new_mutation_tool",
      resourceKind: "unknown.host.tool",
      resourceId: "new_mutation_tool",
    });
    const unknown = await engine.authorize({
      ...unknownBase,
      resource: { ...unknownBase.resource, scope: "UNOWNED" },
    });
    expect(unknown.decision).toMatchObject({
      outcome: "DENY",
      reasonCode: "unknown-host-route",
    });
    expect(engine.listPendingEvaluations()).toEqual([]);
    await audit.close();
  });
  it("[PERF] keeps automatic authorization below the 5 ms p95 budget", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-engine-perf-"));
    const auditPath = join(directory, "audit", "authorization.jsonl");
    const key = Buffer.alloc(32, 8);
    await initializeAudit(auditPath, key);
    const audit = new AuthorizationAuditWriter(auditPath, key);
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
    for (let index = 0; index < 40; index += 1) {
      const startedAt = performance.now();
      for (let batch = 0; batch < 5; batch += 1) await engine.authorize(request);
      samples.push((performance.now() - startedAt) / 5);
    }
    await audit.close();

    samples.sort((left, right) => left - right);
    const p95 = samples[Math.ceil(samples.length * 0.95) - 1];
    expect(p95).toBeLessThan(5);
  });
});
