import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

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
        profiles: ["developer-default"],
        protocol: "omp-rpc-v17",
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
  process.env.PASEO_OMP_CONTAINMENT_PROTOCOL = "paseo-session-sandbox-v1";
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
  workspace: { cwd: string; archivedAt: string | null } | null;
  isGit?: boolean;
  isDirty?: boolean;
}) {
  const registerEnvelope = vi.fn();
  const getSnapshot = vi.fn(async () =>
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
        }
      : null,
    workspaceGitService: { getSnapshot },
    logger,
  });
  return { lifecycle, getSnapshot, registerEnvelope };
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
    ).resolves.toBeUndefined();
    expect(getSnapshot).not.toHaveBeenCalled();
    expect(config).toMatchObject({
      modeId: "read-only",
      approvalPolicy: "on-request",
      sandboxMode: "read-only",
      networkAccess: false,
      webSearch: false,
    });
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
