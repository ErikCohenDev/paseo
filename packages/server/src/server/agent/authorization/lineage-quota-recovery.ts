import { createHash, createHmac } from "node:crypto";
import { constants, fstatSync, lstatSync, readFileSync, readdirSync } from "node:fs";
import { mkdir, open, readdir, rename, rm } from "node:fs/promises";
import { dirname, join } from "node:path";

import { loadDaemonKeyPair } from "../../daemon-keypair.js";
import { parseStoredAgentRecord } from "../agent-storage.js";

const RECOVERY_DOMAIN = "paseo-lineage-quota-recovery-v1";
const STATE_FILENAME = "authorization-lineage-quotas.json";
const SHA256 = /^[a-f0-9]{64}$/;
const MAX_STATE_BYTES = 8 * 1024 * 1024;

export interface LineageQuotaRecoveryResult {
  corruptCopyPath: string;
  receiptPath: string;
  replacementStateSha256: string;
  blockedRootQuotaEpochIds: string[];
}

function digest(value: Uint8Array | string): string {
  return createHash("sha256").update(value).digest("hex");
}

function assertOwnedPath(path: string, kind: "directory" | "file"): void {
  if (typeof process.getuid !== "function") throw new Error("Lineage quota recovery requires Unix");
  const metadata = lstatSync(path);
  if (metadata.uid !== process.getuid())
    throw new Error(`${path} is not owned by the current user`);
  if (kind === "directory" ? !metadata.isDirectory() : !metadata.isFile()) {
    throw new Error(`${path} is not a regular ${kind}`);
  }
  if (metadata.isSymbolicLink()) throw new Error(`${path} must not be a symbolic link`);
}

function assertDaemonStopped(paseoHome: string): void {
  const pidPath = join(paseoHome, "paseo.pid");
  try {
    assertOwnedPath(pidPath, "file");
    const value = JSON.parse(readFileSync(pidPath, "utf8")) as { pid?: unknown; listen?: unknown };
    if (typeof value.pid === "number" && Number.isInteger(value.pid) && value.pid > 0) {
      try {
        process.kill(value.pid, 0);
        throw new Error(`Paseo daemon PID ${value.pid} is still running`);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
      }
    }
    if (typeof value.listen === "string") {
      const socketPath = value.listen.replace(/^unix:\/\//, "");
      if (
        socketPath.startsWith("/") &&
        readdirSync(dirname(socketPath)).includes(socketPath.split("/").at(-1)!)
      ) {
        throw new Error(`Paseo daemon socket still exists: ${socketPath}`);
      }
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}

async function collectPersistedEpochs(paseoHome: string): Promise<string[]> {
  const agentsPath = join(paseoHome, "agents");
  let projects;
  try {
    projects = await readdir(agentsPath, { withFileTypes: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
  const epochs = new Set<string>();
  for (const project of projects) {
    if (!project.isDirectory() || project.isSymbolicLink()) continue;
    const projectPath = join(agentsPath, project.name);
    for (const entry of await readdir(projectPath, { withFileTypes: true })) {
      if (!entry.isFile() || entry.isSymbolicLink() || !entry.name.endsWith(".json")) continue;
      const record = parseStoredAgentRecord(
        JSON.parse(readFileSync(join(projectPath, entry.name), "utf8")),
      );
      if (!record.archivedAt) {
        if (!record.rootQuotaEpochId) {
          throw new Error(
            `Persisted agent ${record.id} has no root quota epoch; start and stop Paseo once before recovery`,
          );
        }
        epochs.add(record.rootQuotaEpochId);
      }
    }
  }
  return [...epochs].sort();
}

async function syncDirectory(path: string): Promise<void> {
  const directory = await open(path, constants.O_RDONLY);
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

async function writeExclusive(path: string, bytes: Uint8Array): Promise<void> {
  const handle = await open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function replaceState(path: string, bytes: Uint8Array): Promise<void> {
  const temporary = `${path}.recovery-${process.pid}`;
  const handle = await open(
    temporary,
    constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY,
    0o600,
  );
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    await rename(temporary, path);
    await syncDirectory(dirname(path));
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
}

export async function recoverLineageQuota(input: {
  paseoHome: string;
  corruptSha256: string;
  confirmedSha256: string;
}): Promise<LineageQuotaRecoveryResult> {
  if (!process.stdin.isTTY) throw new Error("Lineage quota recovery requires a real TTY");
  if (!SHA256.test(input.corruptSha256) || input.confirmedSha256 !== input.corruptSha256) {
    throw new Error("The full corrupt SHA-256 must be re-entered exactly");
  }
  assertOwnedPath(input.paseoHome, "directory");
  assertDaemonStopped(input.paseoHome);

  const stateDirectory = join(input.paseoHome, "state");
  const statePath = join(stateDirectory, STATE_FILENAME);
  assertOwnedPath(stateDirectory, "directory");
  assertOwnedPath(statePath, "file");
  const corruptBytes = readFileSync(statePath);
  if (corruptBytes.byteLength > MAX_STATE_BYTES)
    throw new Error("Lineage quota state exceeds 8 MiB");
  if (digest(corruptBytes) !== input.corruptSha256)
    throw new Error("Corrupt lineage quota SHA-256 changed");

  const keyPair = loadDaemonKeyPair(input.paseoHome);
  const blockedRootQuotaEpochIds = await collectPersistedEpochs(input.paseoHome);
  const replacementBytes = Buffer.from(
    `${JSON.stringify({ version: "paseo-lineage-quota-v1", blocked: false, blockedRootQuotaEpochIds, epochs: {} })}\n`,
  );
  const replacementStateSha256 = digest(replacementBytes);
  const tty = fstatSync(0);
  const operatorUid = process.getuid!();
  const publicKeySha256 = digest(Buffer.from(keyPair.publicKeyB64, "base64"));
  const receiptBody = {
    version: "paseo-lineage-quota-recovery-receipt-v1",
    operatorUid,
    ttyDevice: tty.rdev,
    corruptSha256: input.corruptSha256,
    replacementStateSha256,
    daemonPublicKeySha256: publicKeySha256,
    blockedRootQuotaEpochIds,
  };
  const recoveryKey = createHash("sha256")
    .update(keyPair.keyPair.secretKey)
    .update(RECOVERY_DOMAIN, "utf8")
    .digest();
  const seal = createHmac("sha256", recoveryKey).update(JSON.stringify(receiptBody)).digest("hex");
  const receiptBytes = Buffer.from(`${JSON.stringify({ ...receiptBody, seal })}\n`);

  const corruptDirectory = join(stateDirectory, "corrupt");
  await mkdir(corruptDirectory, { recursive: true, mode: 0o700 });
  assertOwnedPath(corruptDirectory, "directory");
  const basename = `${input.corruptSha256}-${STATE_FILENAME}`;
  const corruptCopyPath = join(corruptDirectory, basename);
  const receiptPath = join(corruptDirectory, `${basename}.receipt.json`);
  await writeExclusive(corruptCopyPath, corruptBytes);
  await syncDirectory(corruptDirectory);
  await writeExclusive(receiptPath, receiptBytes);
  await syncDirectory(corruptDirectory);
  await replaceState(statePath, replacementBytes);

  return { corruptCopyPath, receiptPath, replacementStateSha256, blockedRootQuotaEpochIds };
}
