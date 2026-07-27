import { z } from "zod";
import {
  loadInstalledControlManifest,
  resolveInstalledControl,
} from "../authorization/installed-controls.js";
import type { OmpContainmentEnvironment } from "./attestation.js";
const DigestSchema = z.string().regex(/^[a-f0-9]{64}$/);
const ExternalRuntimeReleaseIdentitySchema = z
  .object({
    protocol: z.literal("paseo-harness-release-identity-v1"),
    paseoSourceRevision: z.string().regex(/^[a-f0-9]{40}$/),
    securityManifestSha256: DigestSchema,
    ompExecutablePath: z.string().min(1),
    ompExecutableSha256: DigestSchema,
    ompExtensionSha256: DigestSchema,
    containmentLauncherSha256: DigestSchema,
    macosContainmentProfileSha256: DigestSchema,
    linuxContainmentProfileSha256: DigestSchema,
    runtimeCapsuleInputSha256: DigestSchema,
  })
  .strict();

export type ExternalRuntimeReleaseIdentity = z.infer<
  typeof ExternalRuntimeReleaseIdentitySchema
> & { runtimeCapsuleSha256: string };

export function loadExternalRuntimeReleaseIdentity(
  environment: NodeJS.ProcessEnv = process.env,
): ExternalRuntimeReleaseIdentity | null {
  const raw = environment.PASEO_RELEASE_IDENTITY_JSON;
  const runtimeCapsuleSha256 = environment.PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256;
  if (raw === undefined && runtimeCapsuleSha256 === undefined) return null;
  if (raw === undefined || runtimeCapsuleSha256 === undefined || raw.length > 16 * 1024) {
    throw new Error("External Paseo runtime release identity is incomplete");
  }
  const parsed = ExternalRuntimeReleaseIdentitySchema.parse(JSON.parse(raw));
  return {
    ...parsed,
    runtimeCapsuleSha256: DigestSchema.parse(runtimeCapsuleSha256),
  };
}

export async function loadInstalledOmpContainmentEnvironment(
  paseoHome: string,
): Promise<OmpContainmentEnvironment | null> {
  if (process.platform !== "darwin" && process.platform !== "linux") return null;
  const installed = await loadInstalledControlManifest(paseoHome);
  if (!installed) return null;

  const launcher = resolveInstalledControl(installed, ".paseo/bin/paseo-contained-session");
  const profile = resolveInstalledControl(
    installed,
    process.platform === "darwin"
      ? ".paseo/sandbox/omp-session.sb"
      : ".paseo/sandbox/omp-session.bwrap.json",
  );
  const extension = resolveInstalledControl(
    installed,
    ".paseo/lib/omp-extensions/paseo-harness.ts",
  );
  return {
    PASEO_OMP_CONTAINMENT_LAUNCHER: launcher.path,
    PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256: launcher.sha256,
    PASEO_OMP_CONTAINMENT_PROFILE: profile.path,
    PASEO_OMP_CONTAINMENT_PROFILE_SHA256: profile.sha256,
    PASEO_OMP_EXTENSION_PATH: extension.path,
    PASEO_OMP_EXTENSION_SHA256: extension.sha256,
    PASEO_OMP_CONTAINMENT_PROTOCOL: "paseo-session-sandbox-v2",
  };
}
