import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { attestOmpContainment } from "./attestation.js";
import {
  loadExternalRuntimeReleaseIdentity,
  loadInstalledOmpContainmentEnvironment,
} from "./runtime-controls.js";

function sha256(contents: string): string {
  return createHash("sha256").update(contents).digest("hex");
}

async function installedFixture(input?: { omitProfile?: boolean }) {
  const root = await mkdtemp(join(tmpdir(), "paseo-containment-runtime-"));
  const paseoHome = join(root, ".paseo");
  const launcherTarget = ".paseo/bin/paseo-contained-session";
  const profileTarget =
    process.platform === "darwin"
      ? ".paseo/sandbox/omp-session.sb"
      : ".paseo/sandbox/omp-session.bwrap.json";
  const extensionTarget = ".paseo/lib/omp-extensions/paseo-harness.ts";
  const launcherContents = "#!/bin/sh\nexit 0\n";
  const profileContents = process.platform === "darwin" ? "(version 1)\n(deny default)\n" : "{}\n";
  const extensionContents = "export default function () {};\n";
  const launcherPath = join(root, launcherTarget);
  const profilePath = join(root, profileTarget);
  const extensionPath = join(root, extensionTarget);
  await mkdir(join(paseoHome, "product-context"), { recursive: true });
  await mkdir(join(paseoHome, "bin"), { recursive: true });
  await mkdir(join(paseoHome, "sandbox"), { recursive: true });
  await mkdir(join(paseoHome, "lib", "omp-extensions"), { recursive: true });
  await writeFile(launcherPath, launcherContents, { mode: 0o555 });
  if (!input?.omitProfile) await writeFile(profilePath, profileContents, { mode: 0o444 });
  await writeFile(extensionPath, extensionContents, { mode: 0o444 });
  const files = [
    { target: launcherTarget, sha256: sha256(launcherContents), mode: 0o555 },
    ...(!input?.omitProfile
      ? [{ target: profileTarget, sha256: sha256(profileContents), mode: 0o444 }]
      : []),
    { target: extensionTarget, sha256: sha256(extensionContents), mode: 0o444 },
  ];
  const manifestPath = join(paseoHome, "product-context", "install-manifest.json");
  await writeFile(manifestPath, JSON.stringify({ version: 1, files }), { mode: 0o444 });
  await chmod(manifestPath, 0o444);
  return { paseoHome, launcherPath, profilePath, extensionPath };
}

describe("loadExternalRuntimeReleaseIdentity", () => {
  const digest = "a".repeat(64);
  const releaseIdentity = {
    protocol: "paseo-harness-release-identity-v1",
    paseoSourceRevision: "b".repeat(40),
    securityManifestSha256: digest,
    ompExecutablePath: "/opt/omp",
    ompExecutableSha256: digest,
    ompExtensionSha256: digest,
    containmentLauncherSha256: digest,
    macosContainmentProfileSha256: digest,
    linuxContainmentProfileSha256: digest,
    runtimeCapsuleInputSha256: digest,
  };

  it("loads a complete external runtime identity", () => {
    expect(
      loadExternalRuntimeReleaseIdentity({
        PASEO_RELEASE_IDENTITY_JSON: JSON.stringify(releaseIdentity),
        PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256: digest,
      }),
    ).toEqual({ ...releaseIdentity, runtimeCapsuleSha256: digest });
  });

  it("returns null only when no external runtime identity is advertised", () => {
    expect(loadExternalRuntimeReleaseIdentity({})).toBeNull();
  });

  it("fails closed on incomplete or malformed external runtime identity", () => {
    expect(() =>
      loadExternalRuntimeReleaseIdentity({
        PASEO_RELEASE_IDENTITY_JSON: JSON.stringify(releaseIdentity),
      }),
    ).toThrow("incomplete");
    expect(() =>
      loadExternalRuntimeReleaseIdentity({
        PASEO_RELEASE_IDENTITY_JSON: "{}",
        PASEO_EXTERNAL_RUNTIME_CAPSULE_SHA256: digest,
      }),
    ).toThrow();
  });
});

describe("loadInstalledOmpContainmentEnvironment", () => {
  it("returns null before Product Context controls are installed", async () => {
    const root = await mkdtemp(join(tmpdir(), "paseo-containment-empty-"));
    await mkdir(join(root, ".paseo"));

    await expect(loadInstalledOmpContainmentEnvironment(join(root, ".paseo"))).resolves.toBeNull();
  });

  it("loads and attests the launcher, extension, and platform profile", async () => {
    if (process.platform !== "darwin" && process.platform !== "linux") return;
    const fixture = await installedFixture();

    const environment = await loadInstalledOmpContainmentEnvironment(fixture.paseoHome);

    expect(environment).toMatchObject({
      PASEO_OMP_CONTAINMENT_LAUNCHER: await realpath(fixture.launcherPath),
      PASEO_OMP_CONTAINMENT_PROFILE: await realpath(fixture.profilePath),
      PASEO_OMP_EXTENSION_PATH: await realpath(fixture.extensionPath),
      PASEO_OMP_CONTAINMENT_PROTOCOL: "paseo-session-sandbox-v2",
    });
    expect(attestOmpContainment(environment ?? {})).toMatchObject({
      protocol: "paseo-session-sandbox-v2",
    });
  });

  it("fails closed when an installed containment control is absent", async () => {
    if (process.platform !== "darwin" && process.platform !== "linux") return;
    const fixture = await installedFixture({ omitProfile: true });

    await expect(loadInstalledOmpContainmentEnvironment(fixture.paseoHome)).rejects.toThrow(
      "control is missing",
    );
  });

  it("detects control bytes changed after manifest loading", async () => {
    if (process.platform !== "darwin" && process.platform !== "linux") return;
    const fixture = await installedFixture();
    const environment = await loadInstalledOmpContainmentEnvironment(fixture.paseoHome);
    await chmod(fixture.profilePath, 0o644);
    await writeFile(fixture.profilePath, "tampered\n");
    await chmod(fixture.profilePath, 0o444);

    expect(() => attestOmpContainment(environment ?? {})).toThrow("digest mismatch");
  });
});
