import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { RuntimeAttestation } from "@getpaseo/protocol/authorization";

import { createTestLogger } from "../test-utils/test-logger.js";
import { createAgentAuthorizationLifecycle } from "./bootstrap.js";
import {
  canonicalizePolicyValue,
  type PermissionPolicyLoadResult,
} from "./agent/authorization/policy-loader.js";

const CONTAINMENT_ENVIRONMENT_KEYS = [
  "PASEO_OMP_CONTAINMENT_LAUNCHER",
  "PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256",
  "PASEO_OMP_CONTAINMENT_PROFILE",
  "PASEO_OMP_CONTAINMENT_PROFILE_SHA256",
  "PASEO_OMP_CONTAINMENT_PROTOCOL",
  "PASEO_OMP_EXTENSION_PATH",
  "PASEO_OMP_EXTENSION_SHA256",
  "PASEO_RELEASE_IDENTITY_JSON",
  "PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256",
] as const;

const policy = {
  status: "ready",
  digest: "a".repeat(64),
  policy: {
    profiles: {
      "review-readonly": {
        allowed_actions: ["agent.inspect"],
        automatic_actions: ["agent.inspect"],
      },
      "developer-default": {
        allowed_actions: ["agent.inspect"],
        automatic_actions: ["agent.inspect"],
      },
    },
    provider_admission: {
      codex: {
        profiles: ["review-readonly"],
        protocol: "codex-v1",
        readonly_mode: "read-only",
      },
      omp: {
        profiles: ["developer-default", "review-readonly"],
        protocol: "omp-rpc-v17",
        readonly_mode: "read-only",
      },
    },
    sandbox: { writable_provider: "omp" },
  },
} as unknown as PermissionPolicyLoadResult;

const logger = createTestLogger();
let containmentRoot: string;
let originalEnvironment: Partial<Record<(typeof CONTAINMENT_ENVIRONMENT_KEYS)[number], string>>;

beforeEach(() => {
  originalEnvironment = Object.fromEntries(
    CONTAINMENT_ENVIRONMENT_KEYS.map((key) => [key, process.env[key]]),
  );
  containmentRoot = mkdtempSync(join(tmpdir(), "paseo-authorization-containment-"));
  const launcher = join(containmentRoot, "launcher");
  const profile = join(containmentRoot, "profile.json");
  const launcherContents = "#!/bin/sh\nexit 0\n";
  const profileContents = "{}\n";
  writeFileSync(launcher, launcherContents);
  writeFileSync(profile, profileContents);
  chmodSync(launcher, 0o700);
  chmodSync(profile, 0o600);
  process.env.PASEO_OMP_CONTAINMENT_LAUNCHER = realpathSync(launcher);
  process.env.PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256 = createHash("sha256")
    .update(launcherContents)
    .digest("hex");
  process.env.PASEO_OMP_CONTAINMENT_PROFILE = realpathSync(profile);
  process.env.PASEO_OMP_CONTAINMENT_PROFILE_SHA256 = createHash("sha256")
    .update(profileContents)
    .digest("hex");
  process.env.PASEO_OMP_CONTAINMENT_PROTOCOL = "paseo-session-sandbox-v2";
  process.env.PASEO_OMP_EXTENSION_PATH = "/controls/paseo-harness.ts";
  process.env.PASEO_OMP_EXTENSION_SHA256 = "a".repeat(64);
  process.env.PASEO_RELEASE_IDENTITY_JSON = JSON.stringify({
    protocol: "paseo-harness-release-identity-v1",
    paseoSourceRevision: "b".repeat(40),
    securityManifestSha256: "a".repeat(64),
    ompExecutablePath: "/opt/omp",
    ompExecutableSha256: "a".repeat(64),
    ompExtensionSha256: "a".repeat(64),
    containmentLauncherSha256: process.env.PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256,
    macosContainmentProfileSha256: process.env.PASEO_OMP_CONTAINMENT_PROFILE_SHA256,
    linuxContainmentProfileSha256: process.env.PASEO_OMP_CONTAINMENT_PROFILE_SHA256,
    runtimeCapsuleInputSha256: "a".repeat(64),
  });
  process.env.PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256 = "c".repeat(64);
});

afterEach(() => {
  for (const key of CONTAINMENT_ENVIRONMENT_KEYS) {
    const value = originalEnvironment[key];
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
  rmSync(containmentRoot, { recursive: true, force: true });
});

function createLifecycle(input: {
  workspace: {
    workspaceId?: string;
    cwd: string;
    archivedAt: string | null;
    rootIdentity?: {
      workspaceId: string;
      canonicalRoot: string;
      device: string;
      inode: string;
    };
  } | null;
  isGit?: boolean;
  isDirty?: boolean;
}) {
  const registerEnvelope = vi.fn();
  const getSnapshot = vi.fn(
    async () =>
      ({
        git: {
          isGit: input.isGit ?? true,
          isDirty: input.isDirty ?? true,
        },
      }) as never,
  );
  const lifecycle = createAgentAuthorizationLifecycle({
    policy,
    engine: {
      getEnvelope: vi.fn(() => undefined),
      registerEnvelope,
      respondToCapabilityPermission: vi.fn(async () => null),
      revokeAgent: vi.fn(() => []),
    },
    workspaceRegistry: input.workspace
      ? {
          get: vi.fn(async () => input.workspace as never),
          isWritableReady: () => true,
        }
      : null,
    workspaceGitService: { getSnapshot },
    logger,
    daemonKeyInstallationId: "11111111-1111-4111-8111-111111111111",
    getAuditHead: () => ({
      installationId: "22222222-2222-4222-8222-222222222222",
      segment: 1,
      recordHash: "0".repeat(64),
      sequence: 0,
    }),
  });
  return { lifecycle, getSnapshot, registerEnvelope };
}

function currentAttestation(config: Record<string, unknown>): RuntimeAttestation {
  return {
    protocol: "paseo-session-sandbox-v2",
    contained: true,
    launcherDigest: process.env.PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256 ?? null,
    sandboxProfileDigest: process.env.PASEO_OMP_CONTAINMENT_PROFILE_SHA256 ?? null,
    modelGatewayProtocol: "paseo-model-gateway-v1",
    runtimeConfigDigest: createHash("sha256")
      .update(canonicalizePolicyValue(config), "utf8")
      .digest("hex"),
    daemonKeyInstallationId: "11111111-1111-4111-8111-111111111111",
    auditInstallationId: "22222222-2222-4222-8222-222222222222",
    auditSegment: 1,
    auditSequence: 0,
    auditRecordHash: "0".repeat(64),
    paseoSourceRevision: "b".repeat(40),
    productContextInstallManifestSha256: "a".repeat(64),
    ompExecutablePath: "/opt/omp",
    ompExecutableSha256: "a".repeat(64),
    ompExtensionSha256: "a".repeat(64),
    runtimeCapsuleInputSha256: "a".repeat(64),
    runtimeCapsuleSha256: "c".repeat(64),
    leaseReceiptKeyId: null,
    leaseReceiptSha256: null,
    loopbackControlSha256: null,
    loopback: null,
  };
}

function currentManagedWorkspace() {
  const cwd = realpathSync(process.cwd());
  const metadata = statSync(cwd, { bigint: true });
  return {
    workspaceId: "workspace-1",
    cwd,
    archivedAt: null,
    rootIdentity: {
      workspaceId: "workspace-1",
      canonicalRoot: cwd,
      device: metadata.dev.toString(10),
      inode: metadata.ino.toString(10),
    },
  };
}

describe("[UNIT] authorization launch lifecycle", () => {
  test.each([
    ["unmanaged", null],
    ["dirty", { cwd: process.cwd(), archivedAt: null }],
  ] as const)("denies developer-default admission for a %s workspace", async (_name, workspace) => {
    const { lifecycle } = createLifecycle({ workspace, isDirty: true });

    await expect(
      lifecycle.admitLaunch({
        agentId: "agent-1",
        config: { provider: "omp", cwd: process.cwd() },
        workspaceId: workspace ? "workspace-1" : undefined,
      }),
    ).rejects.toThrow(
      "Developer-default authorization requires a managed, clean workspace with a recovery point",
    );
  });

  test("denies unattested OMP before workspace admission", async () => {
    const { lifecycle, getSnapshot } = createLifecycle({
      workspace: { cwd: process.cwd(), archivedAt: null },
      isDirty: false,
    });
    delete process.env.PASEO_OMP_CONTAINMENT_PROTOCOL;

    await expect(
      lifecycle.admitLaunch({
        agentId: "agent-1",
        config: { provider: "omp", cwd: process.cwd() },
        workspaceId: "workspace-1",
      }),
    ).rejects.toThrow("OMP_CONTAINMENT_DENIED");
    expect(getSnapshot).not.toHaveBeenCalled();
  });

  test("denies unsupported providers instead of falling back to read-only", async () => {
    const { lifecycle, getSnapshot } = createLifecycle({ workspace: null });

    await expect(
      lifecycle.admitLaunch({
        agentId: "agent-1",
        config: { provider: "unsupported" as never, cwd: process.cwd() },
      }),
    ).rejects.toThrow("authorization admission denied: unsupported-provider");
    expect(getSnapshot).not.toHaveBeenCalled();
  });

  test("denies a clean managed workspace without a recovery point", async () => {
    const { lifecycle } = createLifecycle({
      workspace: { cwd: containmentRoot, archivedAt: null },
      isGit: true,
      isDirty: false,
    });

    await expect(
      lifecycle.admitLaunch({
        agentId: "agent-1",
        config: { provider: "omp", cwd: containmentRoot },
        workspaceId: "workspace-1",
      }),
    ).rejects.toThrow(
      "Developer-default authorization requires a managed, clean workspace with a recovery point",
    );
  });

  test("keeps resumes read-only until their persisted runtime identity is current", async () => {
    const { lifecycle, getSnapshot } = createLifecycle({
      workspace: currentManagedWorkspace(),
      isGit: true,
      isDirty: false,
    });
    const legacyConfig = { provider: "omp" as const, cwd: process.cwd() };

    await expect(
      lifecycle.admitLaunch({
        agentId: "agent-legacy",
        config: legacyConfig,
        workspaceId: "workspace-1",
        resume: true,
      }),
    ).resolves.toBe("review-readonly");
    expect(legacyConfig).toMatchObject({ modeId: "read-only" });
    expect(getSnapshot).not.toHaveBeenCalled();

    const currentConfig = { provider: "omp" as const, cwd: process.cwd() };
    await expect(
      lifecycle.admitLaunch({
        agentId: "agent-current",
        config: currentConfig,
        workspaceId: "workspace-1",
        persistedRuntimeAttestation: currentAttestation(currentConfig),
        resume: true,
      }),
    ).resolves.toBe("developer-default");
    expect(getSnapshot).toHaveBeenCalledOnce();
  });

  test("preserves supported read-only provider admission without workspace containment", async () => {
    const { lifecycle, getSnapshot } = createLifecycle({ workspace: null });
    const config = {
      provider: "codex" as const,
      cwd: process.cwd(),
      modeId: "full-access",
      approvalPolicy: "never",
      sandboxMode: "danger-full-access",
      networkAccess: true,
      webSearch: true,
    };

    await expect(
      lifecycle.admitLaunch({
        agentId: "agent-1",
        config,
      }),
    ).resolves.toBe("review-readonly");
    expect(getSnapshot).not.toHaveBeenCalled();
    expect(config).toMatchObject({
      modeId: "read-only",
      approvalPolicy: "on-request",
      sandboxMode: "read-only",
      networkAccess: false,
      webSearch: false,
    });
  });

  test("persists a complete attestation before issuing a writable envelope", async () => {
    const { lifecycle, registerEnvelope } = createLifecycle({
      workspace: currentManagedWorkspace(),
      isGit: true,
      isDirty: false,
    });
    const persistRuntimeAttestation = vi.fn(async () => undefined);
    const config = { provider: "omp" as const, cwd: process.cwd() };
    const ports = Array.from({ length: 16 }, (_, index) => 30_000 + index);
    const agent = {
      id: "agent-1",
      provider: "omp",
      providerSessionGeneration: "33333333-3333-4333-8333-333333333333",
      cwd: process.cwd(),
      workspaceId: "workspace-1",
      labels: {},
      config,
      session: {
        id: "session-1",
        verifiedLoopbackLease: {
          protocol: "paseo-session-loopback-lease-receipt-v2",
          receiptSha256: "1".repeat(64),
          keyId: "2".repeat(64),
          authorizationSessionId: "session-1",
          leaseId: "55555555-5555-4555-8555-555555555555",
          backend: "linux-private-namespace",
          ports,
          supervisorPid: 123,
          supervisorStartIdentity: "start-1",
          leaseGeneration: 1,
          leaseDigest: "3".repeat(64),
          loopbackControlSha256: "4".repeat(64),
        },
      },
    };

    await lifecycle.register(agent as never, {
      requestedProfile: "developer-default",
      persistRuntimeAttestation,
    });

    expect(persistRuntimeAttestation).toHaveBeenCalledOnce();
    expect(persistRuntimeAttestation).toHaveBeenCalledWith(
      expect.objectContaining({
        contained: true,
        leaseReceiptKeyId: "2".repeat(64),
        leaseReceiptSha256: "1".repeat(64),
        loopbackControlSha256: "4".repeat(64),
        loopback: expect.objectContaining({
          authorizationSessionId: "session-1",
          ports,
        }),
      }),
    );
    expect(persistRuntimeAttestation.mock.invocationCallOrder[0]).toBeLessThan(
      registerEnvelope.mock.invocationCallOrder[0] ?? 0,
    );
    delete process.env.PASEO_RELEASE_IDENTITY_JSON;
    delete process.env.PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256;
    await expect(
      lifecycle.register(
        {
          ...agent,
          id: "agent-2",
          session: { ...agent.session, id: "session-2" },
        } as never,
        {
          requestedProfile: "developer-default",
          persistRuntimeAttestation,
        },
      ),
    ).rejects.toThrow("verified external runtime release identity");
    expect(persistRuntimeAttestation).toHaveBeenCalledOnce();
  });

  test("binds the current runtime config digest into every registered envelope", async () => {
    const { lifecycle, registerEnvelope } = createLifecycle({
      workspace: null,
      isGit: false,
      isDirty: false,
    });
    const config = { provider: "codex" as const, cwd: process.cwd(), model: "gpt-5.4" };
    const agent = {
      id: "agent-1",
      provider: "codex",
      cwd: process.cwd(),
      workspaceId: undefined,
      labels: {},
      config,
      session: { id: "session-1" },
    } as never;

    await lifecycle.register(agent);
    const firstEnvelope = registerEnvelope.mock.calls[0]?.[0];
    expect(firstEnvelope.runtimeAttestation.runtimeConfigDigest).toBe(
      createHash("sha256").update(canonicalizePolicyValue(config), "utf8").digest("hex"),
    );

    config.model = "gpt-5.4-mini";
    await lifecycle.register(agent);
    const secondEnvelope = registerEnvelope.mock.calls[1]?.[0];
    expect(secondEnvelope.runtimeAttestation.runtimeConfigDigest).toBe(
      createHash("sha256").update(canonicalizePolicyValue(config), "utf8").digest("hex"),
    );
    expect(secondEnvelope.runtimeAttestation.runtimeConfigDigest).not.toBe(
      firstEnvelope.runtimeAttestation.runtimeConfigDigest,
    );
  });
});
