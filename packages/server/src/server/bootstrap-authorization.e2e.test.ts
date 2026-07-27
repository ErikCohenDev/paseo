import { createHash } from "node:crypto";
import { chmod, mkdtemp, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test, vi } from "vitest";

import { createAgentAuthorizationLifecycle } from "./bootstrap.js";
import type { PermissionPolicy } from "./agent/authorization/types.js";
import { createTestLogger } from "../test-utils/test-logger.js";

const originalReleaseIdentity = process.env.PASEO_RELEASE_IDENTITY_JSON;
const originalCapsuleDigest = process.env.PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256;

afterEach(() => {
  if (originalReleaseIdentity === undefined) delete process.env.PASEO_RELEASE_IDENTITY_JSON;
  else process.env.PASEO_RELEASE_IDENTITY_JSON = originalReleaseIdentity;
  if (originalCapsuleDigest === undefined) delete process.env.PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256;
  else process.env.PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256 = originalCapsuleDigest;
});

const sha256 = (contents: string): string => createHash("sha256").update(contents).digest("hex");

function policy() {
  return {
    status: "ready" as const,
    digest: "1".repeat(64),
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
        omp: {
          profiles: ["developer-default", "review-readonly"],
          protocol: "omp-rpc-v17",
          readonly_mode: "plan",
        },
      },
      sandbox: { writable_provider: "omp" },
    } as PermissionPolicy,
  };
}

test("bootstrap binds installed containment controls to the external release identity", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "bootstrap-release-e2e-")));
  const launcher = join(root, "paseo-contained-session");
  const profile = join(
    root,
    process.platform === "darwin" ? "omp-session.sb" : "omp-session.bwrap.json",
  );
  const extension = join(root, "paseo-harness.ts");
  await writeFile(launcher, "#!/bin/sh\nexit 0\n");
  await chmod(launcher, 0o755);
  await writeFile(profile, "profile\n", { mode: 0o444 });
  await writeFile(extension, "export default () => undefined;\n", { mode: 0o444 });

  const launcherSha256 = sha256("#!/bin/sh\nexit 0\n");
  const profileSha256 = sha256("profile\n");
  const extensionSha256 = sha256("export default () => undefined;\n");
  process.env.PASEO_RELEASE_IDENTITY_JSON = JSON.stringify({
    protocol: "paseo-harness-release-identity-v1",
    paseoSourceRevision: "a".repeat(40),
    securityManifestSha256: "2".repeat(64),
    ompExecutablePath: "/opt/omp",
    ompExecutableSha256: "3".repeat(64),
    ompExtensionSha256: extensionSha256,
    containmentLauncherSha256: launcherSha256,
    macosContainmentProfileSha256: process.platform === "darwin" ? profileSha256 : "4".repeat(64),
    linuxContainmentProfileSha256: process.platform === "linux" ? profileSha256 : "5".repeat(64),
    runtimeCapsuleInputSha256: "6".repeat(64),
  });
  process.env.PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256 = "7".repeat(64);

  const lifecycle = createAgentAuthorizationLifecycle({
    policy: policy(),
    engine: {
      getEnvelope: vi.fn(() => null),
      registerEnvelope: vi.fn(),
      respondToCapabilityPermission: vi.fn(async () => null),
      revokeAgent: vi.fn(async () => []),
    },
    workspaceRegistry: null,
    workspaceGitService: { getSnapshot: vi.fn() },
    logger: createTestLogger(),
    containmentEnvironment: {
      PASEO_OMP_CONTAINMENT_PROTOCOL: "paseo-session-sandbox-v2",
      PASEO_OMP_CONTAINMENT_LAUNCHER: launcher,
      PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256: launcherSha256,
      PASEO_OMP_CONTAINMENT_PROFILE: profile,
      PASEO_OMP_CONTAINMENT_PROFILE_SHA256: profileSha256,
      PASEO_OMP_EXTENSION_PATH: extension,
      PASEO_OMP_EXTENSION_SHA256: extensionSha256,
    },
    daemonKeyInstallationId: "88888888-8888-4888-8888-888888888888",
    getAuditHead: () => ({
      installationId: "99999999-9999-4999-8999-999999999999",
      segment: 1,
      sequence: 0,
      recordHash: "0".repeat(64),
    }),
  });

  await expect(
    lifecycle.admitLaunch({
      agentId: "agent-1",
      config: { provider: "omp", cwd: root },
      requestedProfile: "review-readonly",
    }),
  ).resolves.toBe("review-readonly");

  process.env.PASEO_RELEASE_IDENTITY_JSON = process.env.PASEO_RELEASE_IDENTITY_JSON.replace(
    extensionSha256,
    "f".repeat(64),
  );
  await expect(
    lifecycle.admitLaunch({
      agentId: "agent-2",
      config: { provider: "omp", cwd: root },
      requestedProfile: "review-readonly",
    }),
  ).rejects.toThrow("Installed OMP containment controls do not match the release identity");
});
