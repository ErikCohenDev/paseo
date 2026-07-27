import { createHash } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { findExecutable } from "../../../../executable-resolution/executable-resolution.js";

import { loadInstalledControlManifest, resolveInstalledControl } from "../installed-controls.js";
import { ContainedEgressRunner, type ContainedEgressControls } from "./contained-process.js";
import { ContainedPackageInstallSandbox, PackageInstallBroker } from "./package-install.js";

export interface InstalledEgressRuntime {
  packageInstallBroker: PackageInstallBroker;
  gitCaptureRunner: ContainedEgressRunner;
  gitPushRunner: ContainedEgressRunner;
}

function digest(contents: Uint8Array): string {
  return createHash("sha256").update(contents).digest("hex");
}

async function executableControls(
  launcher: { path: string; sha256: string },
  profile: { path: string; sha256: string },
  executableName: "git" | "npm",
): Promise<ContainedEgressControls> {
  const executablePath = await findExecutable(executableName);
  if (!executablePath)
    throw new Error(`Required egress executable is unavailable: ${executableName}`);
  const canonicalExecutable = await realpath(executablePath);
  const metadata = await lstat(canonicalExecutable);
  if (
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    (typeof process.getuid === "function" &&
      metadata.uid !== 0 &&
      metadata.uid !== process.getuid()) ||
    (metadata.mode & 0o022) !== 0 ||
    (metadata.mode & 0o100) === 0
  ) {
    throw new Error(`Required egress executable is unsafe: ${executableName}`);
  }
  return {
    launcherPath: launcher.path,
    launcherSha256: launcher.sha256,
    profilePath: profile.path,
    profileSha256: profile.sha256,
    executablePath,
    executableSha256: digest(await readFile(canonicalExecutable)),
  };
}

export async function loadInstalledEgressRuntime(
  paseoHome: string,
): Promise<InstalledEgressRuntime | null> {
  if (process.platform !== "darwin" && process.platform !== "linux") return null;
  const installed = await loadInstalledControlManifest(paseoHome);
  if (!installed) return null;
  const launcher = resolveInstalledControl(installed, ".paseo/bin/paseo-contained-egress");
  const packageProfile = resolveInstalledControl(
    installed,
    process.platform === "darwin"
      ? ".paseo/sandbox/package-install.sb"
      : ".paseo/sandbox/typed-egress.bwrap.json",
  );
  const gitCaptureProfile = resolveInstalledControl(
    installed,
    process.platform === "darwin"
      ? ".paseo/sandbox/git-capture.sb"
      : ".paseo/sandbox/typed-egress.bwrap.json",
  );
  const gitPushProfile = resolveInstalledControl(
    installed,
    process.platform === "darwin"
      ? ".paseo/sandbox/git-push.sb"
      : ".paseo/sandbox/typed-egress.bwrap.json",
  );
  const [packageControls, gitCaptureControls, gitPushControls] = await Promise.all([
    executableControls(launcher, packageProfile, "npm"),
    executableControls(launcher, gitCaptureProfile, "git"),
    executableControls(launcher, gitPushProfile, "git"),
  ]);
  return {
    packageInstallBroker: new PackageInstallBroker(
      new ContainedPackageInstallSandbox(new ContainedEgressRunner(packageControls)),
    ),
    gitCaptureRunner: new ContainedEgressRunner(gitCaptureControls),
    gitPushRunner: new ContainedEgressRunner(gitPushControls),
  };
}
