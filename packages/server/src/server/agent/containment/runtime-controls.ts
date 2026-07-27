import {
  loadInstalledControlManifest,
  resolveInstalledControl,
} from "../authorization/installed-controls.js";
import type { OmpContainmentEnvironment } from "./attestation.js";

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
  return {
    PASEO_OMP_CONTAINMENT_LAUNCHER: launcher.path,
    PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256: launcher.sha256,
    PASEO_OMP_CONTAINMENT_PROFILE: profile.path,
    PASEO_OMP_CONTAINMENT_PROFILE_SHA256: profile.sha256,
    PASEO_OMP_CONTAINMENT_PROTOCOL: "paseo-session-sandbox-v1",
  };
}
