import { lstat, readFile, realpath } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const MAX_INSTALL_MANIFEST_BYTES = 1024 * 1024;

interface InstallManifestEntry {
  target: string;
  sha256: string;
  mode: number;
}

interface InstallManifest {
  version: number;
  files: InstallManifestEntry[];
}

export interface InstalledControlManifest {
  homeRoot: string;
  manifest: InstallManifest;
}

export interface InstalledControl {
  path: string;
  sha256: string;
}

function parseManifest(contents: Buffer): InstallManifest {
  if (contents.byteLength > MAX_INSTALL_MANIFEST_BYTES) {
    throw new Error("Installed Product Context manifest exceeds its byte limit");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(contents.toString("utf8"));
  } catch {
    throw new Error("Installed Product Context manifest is invalid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Installed Product Context manifest is invalid");
  }
  const manifest = parsed as Partial<InstallManifest>;
  if (manifest.version !== 1 || !Array.isArray(manifest.files)) {
    throw new Error("Installed Product Context manifest is invalid");
  }
  return manifest as InstallManifest;
}

export async function loadInstalledControlManifest(
  paseoHome: string,
): Promise<InstalledControlManifest | null> {
  const canonicalPaseoHome = await realpath(paseoHome).catch(() => null);
  if (!canonicalPaseoHome) return null;
  const manifestPath = join(canonicalPaseoHome, "product-context", "install-manifest.json");
  let contents: Buffer;
  try {
    const metadata = await lstat(manifestPath);
    if (
      !metadata.isFile() ||
      metadata.isSymbolicLink() ||
      metadata.size > MAX_INSTALL_MANIFEST_BYTES ||
      (metadata.mode & 0o022) !== 0
    ) {
      throw new Error("Installed Product Context manifest permissions are unsafe");
    }
    contents = await readFile(manifestPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  return { homeRoot: dirname(canonicalPaseoHome), manifest: parseManifest(contents) };
}

export function resolveInstalledControl(
  installed: InstalledControlManifest,
  target: string,
): InstalledControl {
  const entries = installed.manifest.files.filter((entry) => entry?.target === target);
  if (entries.length !== 1) {
    throw new Error(`Installed Product Context control is missing: ${target}`);
  }
  const entry = entries[0]!;
  if (!SHA256_PATTERN.test(entry.sha256) || (entry.mode !== 0o444 && entry.mode !== 0o555)) {
    throw new Error(`Installed Product Context control metadata is invalid: ${target}`);
  }
  const path = resolve(installed.homeRoot, target);
  const expectedPrefix = `${resolve(installed.homeRoot, ".paseo")}/`;
  if (!path.startsWith(expectedPrefix)) {
    throw new Error(`Installed Product Context control escapes Paseo home: ${target}`);
  }
  return { path, sha256: entry.sha256 };
}
