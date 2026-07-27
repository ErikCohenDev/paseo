import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { loadInstalledEgressRuntime } from "./runtime-controls.js";

function sha256(contents: string): string {
  return createHash("sha256").update(contents).digest("hex");
}

async function installedFixture(options: { omitGitProfile?: boolean } = {}): Promise<string> {
  const homeRoot = await mkdtemp(join(tmpdir(), "paseo-egress-runtime-test-"));
  const paseoHome = join(homeRoot, ".paseo");
  const binDirectory = join(paseoHome, "bin");
  const sandboxDirectory = join(paseoHome, "sandbox");
  const productContextDirectory = join(paseoHome, "product-context");
  await Promise.all([
    mkdir(binDirectory, { recursive: true, mode: 0o700 }),
    mkdir(sandboxDirectory, { recursive: true, mode: 0o700 }),
    mkdir(productContextDirectory, { recursive: true, mode: 0o700 }),
  ]);
  const launcherTarget = ".paseo/bin/paseo-contained-egress";
  const profileTarget =
    process.platform === "darwin"
      ? ".paseo/sandbox/package-install.sb"
      : ".paseo/sandbox/typed-egress.bwrap.json";
  const captureTarget =
    process.platform === "darwin"
      ? ".paseo/sandbox/git-capture.sb"
      : ".paseo/sandbox/typed-egress.bwrap.json";
  const pushTarget =
    process.platform === "darwin"
      ? ".paseo/sandbox/git-push.sb"
      : ".paseo/sandbox/typed-egress.bwrap.json";
  const launcher = "#!/bin/sh\nexit 126\n";
  const profile = "fixture-profile\n";
  const files = [
    { target: launcherTarget, sha256: sha256(launcher), mode: 0o555 },
    { target: profileTarget, sha256: sha256(profile), mode: 0o444 },
    ...(captureTarget !== profileTarget && !options.omitGitProfile
      ? [{ target: captureTarget, sha256: sha256(profile), mode: 0o444 }]
      : []),
    ...(pushTarget !== profileTarget && !options.omitGitProfile
      ? [{ target: pushTarget, sha256: sha256(profile), mode: 0o444 }]
      : []),
  ];
  await writeFile(join(homeRoot, launcherTarget), launcher, { mode: 0o555 });
  for (const target of new Set([profileTarget, captureTarget, pushTarget])) {
    if (options.omitGitProfile && target !== profileTarget) continue;
    await writeFile(join(homeRoot, target), profile, { mode: 0o444 });
  }
  const manifestPath = join(productContextDirectory, "install-manifest.json");
  await writeFile(manifestPath, JSON.stringify({ version: 1, files }), { mode: 0o444 });
  await chmod(manifestPath, 0o444);
  return paseoHome;
}

describe("loadInstalledEgressRuntime", () => {
  it("returns null when Product Context has not installed egress controls", async () => {
    const root = await mkdtemp(join(tmpdir(), "paseo-egress-runtime-empty-"));
    const paseoHome = join(root, ".paseo");
    await mkdir(paseoHome);

    await expect(loadInstalledEgressRuntime(paseoHome)).resolves.toBeNull();
  });

  it("constructs all typed runners only from the installed manifest", async () => {
    const paseoHome = await installedFixture();

    await expect(loadInstalledEgressRuntime(paseoHome)).resolves.toMatchObject({
      packageInstallBroker: expect.any(Object),
      gitCaptureRunner: expect.any(Object),
      gitPushRunner: expect.any(Object),
    });
  });

  it("refuses an incomplete installed control set", async () => {
    if (process.platform !== "darwin") return;
    const paseoHome = await installedFixture({ omitGitProfile: true });

    await expect(loadInstalledEgressRuntime(paseoHome)).rejects.toThrow("control is missing");
  });
});
