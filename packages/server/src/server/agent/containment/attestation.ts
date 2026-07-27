import { createHash } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute } from "node:path";

export const OMP_CONTAINMENT_DENIAL =
  "OMP_CONTAINMENT_DENIED: governed containment unavailable; session remains read-only";
export const OMP_CONTAINMENT_PROTOCOL = "paseo-session-sandbox-v2";

const SHA256_PATTERN = /^[0-9a-f]{64}$/;

export class OmpContainmentDeniedError extends Error {
  readonly code = "OMP_CONTAINMENT_DENIED";

  constructor(detail: string) {
    super(`${OMP_CONTAINMENT_DENIAL} (${detail})`);
    this.name = "OmpContainmentDeniedError";
  }
}

export interface OmpContainmentAttestation {
  launcherPath: string;
  launcherSha256: string;
  profilePath: string;
  profileSha256: string;
  protocol: typeof OMP_CONTAINMENT_PROTOCOL;
}

export interface OmpContainmentEnvironment {
  PASEO_OMP_CONTAINMENT_LAUNCHER?: string;
  PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256?: string;
  PASEO_OMP_CONTAINMENT_PROFILE?: string;
  PASEO_OMP_CONTAINMENT_PROFILE_SHA256?: string;
  PASEO_OMP_CONTAINMENT_PROTOCOL?: string;
  PASEO_OMP_EXTENSION_PATH?: string;
  PASEO_OMP_EXTENSION_SHA256?: string;
}

function required(value: string | undefined, name: string): string {
  const normalized = value?.trim();
  if (!normalized) {
    throw new OmpContainmentDeniedError(`missing ${name}`);
  }
  return normalized;
}

function attestFile(path: string, expectedSha256: string, executable: boolean): string {
  if (!isAbsolute(path)) {
    throw new OmpContainmentDeniedError("containment control path is not absolute");
  }
  if (!SHA256_PATTERN.test(expectedSha256)) {
    throw new OmpContainmentDeniedError("containment control digest is invalid");
  }

  let metadata;
  let resolved: string;
  let contents: Buffer;
  try {
    metadata = lstatSync(path);
    resolved = realpathSync(path);
    contents = readFileSync(path);
  } catch {
    throw new OmpContainmentDeniedError("containment control file is unavailable");
  }
  if (!metadata.isFile() || metadata.isSymbolicLink() || resolved !== path) {
    throw new OmpContainmentDeniedError("containment control file is not a canonical regular file");
  }
  if (typeof process.getuid === "function" && metadata.uid !== process.getuid()) {
    throw new OmpContainmentDeniedError("containment control file has the wrong owner");
  }
  if ((metadata.mode & 0o022) !== 0 || (executable && (metadata.mode & 0o100) === 0)) {
    throw new OmpContainmentDeniedError("containment control file permissions are unsafe");
  }
  const actualSha256 = createHash("sha256").update(contents).digest("hex");
  if (actualSha256 !== expectedSha256) {
    throw new OmpContainmentDeniedError("containment control digest mismatch");
  }
  return resolved;
}

export function attestOmpContainment(
  environment: OmpContainmentEnvironment,
): OmpContainmentAttestation {
  const protocol = required(
    environment.PASEO_OMP_CONTAINMENT_PROTOCOL,
    "PASEO_OMP_CONTAINMENT_PROTOCOL",
  );
  if (protocol !== OMP_CONTAINMENT_PROTOCOL) {
    throw new OmpContainmentDeniedError("containment protocol mismatch");
  }
  const launcherSha256 = required(
    environment.PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256,
    "PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256",
  );
  const profileSha256 = required(
    environment.PASEO_OMP_CONTAINMENT_PROFILE_SHA256,
    "PASEO_OMP_CONTAINMENT_PROFILE_SHA256",
  );
  const launcherPath = attestFile(
    required(environment.PASEO_OMP_CONTAINMENT_LAUNCHER, "PASEO_OMP_CONTAINMENT_LAUNCHER"),
    launcherSha256,
    true,
  );
  const profilePath = attestFile(
    required(environment.PASEO_OMP_CONTAINMENT_PROFILE, "PASEO_OMP_CONTAINMENT_PROFILE"),
    profileSha256,
    false,
  );
  return {
    launcherPath,
    launcherSha256,
    profilePath,
    profileSha256,
    protocol: OMP_CONTAINMENT_PROTOCOL,
  };
}
