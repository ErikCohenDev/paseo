import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { attestOmpContainment } from "./attestation.js";
import { loadInstalledOmpContainmentEnvironment } from "./runtime-controls.js";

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
  const launcherContents = "#!/bin/sh\nexit 0\n";
  const profileContents = process.platform === "darwin" ? "(version 1)\n(deny default)\n" : "{}\n";
  const launcherPath = join(root, launcherTarget);
  const profilePath = join(root, profileTarget);
  await mkdir(join(paseoHome, "product-context"), { recursive: true });
  await mkdir(join(paseoHome, "bin"), { recursive: true });
  await mkdir(join(paseoHome, "sandbox"), { recursive: true });
  await writeFile(launcherPath, launcherContents, { mode: 0o555 });
  if (!input?.omitProfile) await writeFile(profilePath, profileContents, { mode: 0o444 });
  const files = [
    { target: launcherTarget, sha256: sha256(launcherContents), mode: 0o555 },
    ...(!input?.omitProfile
      ? [{ target: profileTarget, sha256: sha256(profileContents), mode: 0o444 }]
      : []),
  ];
  const manifestPath = join(paseoHome, "product-context", "install-manifest.json");
  await writeFile(manifestPath, JSON.stringify({ version: 1, files }), { mode: 0o444 });
  await chmod(manifestPath, 0o444);
  return { paseoHome, launcherPath, profilePath };
}

describe("loadInstalledOmpContainmentEnvironment", () => {
  it("returns null before Product Context controls are installed", async () => {
    const root = await mkdtemp(join(tmpdir(), "paseo-containment-empty-"));
    await mkdir(join(root, ".paseo"));

    await expect(loadInstalledOmpContainmentEnvironment(join(root, ".paseo"))).resolves.toBeNull();
  });

  it("loads and attests the launcher and platform profile from the installed manifest", async () => {
    if (process.platform !== "darwin" && process.platform !== "linux") return;
    const fixture = await installedFixture();

    const environment = await loadInstalledOmpContainmentEnvironment(fixture.paseoHome);

    expect(environment).toMatchObject({
      PASEO_OMP_CONTAINMENT_LAUNCHER: await realpath(fixture.launcherPath),
      PASEO_OMP_CONTAINMENT_PROFILE: await realpath(fixture.profilePath),
      PASEO_OMP_CONTAINMENT_PROTOCOL: "paseo-session-sandbox-v1",
    });
    expect(attestOmpContainment(environment ?? {})).toMatchObject({
      protocol: "paseo-session-sandbox-v1",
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
