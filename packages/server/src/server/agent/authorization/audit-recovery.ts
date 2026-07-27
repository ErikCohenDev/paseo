import { createHash, randomUUID } from "node:crypto";
import { constants, existsSync, lstatSync, mkdirSync, readFileSync } from "node:fs";
import { chmod, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { z } from "zod";

import { canonicalizePolicyValue } from "./policy-loader.js";
import { verifyLegacyAuthorizationAudit } from "./audit-legacy.js";
import {
  AuditInstallationMarkerSchema,
  AuditRecoveryReceiptSchema,
  AuditSegmentGenesisSchema,
  AuditSegmentIndexSchema,
  AuditSegmentSealSchema,
  AuthorizationAuditWriter,
  auditSha256,
  auditSignature,
  sealAuditObject,
  type AuditInitializationRecord,
} from "./audit-writer.js";
import { loadDaemonKeyInstallation } from "../../daemon-key-installation.js";
import { loadDaemonKeyPair } from "../../daemon-keypair.js";

const HEX = /^[a-f0-9]{64}$/;
const ZERO_HASH = "0".repeat(64);
const IntentSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-init-intent-v1"),
    installationId: z.string().uuid(),
    initializationMode: z.enum(["fresh", "adopt-legacy"]),
    genesisSha256: z.string().regex(HEX),
    indexSha256: z.string().regex(HEX),
    daemonPublicKeySha256: z.string().regex(HEX),
    legacyAuditSha256: z.string().regex(HEX).nullable(),
    legacyFinalSequence: z.number().int().nonnegative().nullable(),
    legacyFinalRecordHash: z.string().regex(HEX).nullable(),
    importedLegacySegmentSha256: z.string().regex(HEX).nullable(),
    importedLegacySealSha256: z.string().regex(HEX).nullable(),
    markerSha256: z.string().regex(HEX),
    seal: z.string().regex(HEX),
  })
  .strict();
const RecoveryIntentSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-recovery-intent-v1"),
    installationId: z.string().uuid(),
    corruptFile: z.string().min(1),
    corruptFileSha256: z.string().regex(HEX),
    lastVerifiedSequence: z.number().int().nonnegative(),
    lastVerifiedRecordHash: z.string().regex(HEX),
    successorSegment: z.number().int().positive(),
    seal: z.string().regex(HEX),
  })
  .strict();

type AuditInitializationIntent = z.infer<typeof IntentSchema>;

function auditKey(secretKey: Uint8Array): Buffer {
  return createHash("sha256")
    .update(secretKey)
    .update("paseo-authorization-audit-v2", "utf8")
    .digest();
}

function legacyAuditKey(secretKey: Uint8Array): Buffer {
  return createHash("sha256")
    .update(secretKey)
    .update("paseo-authorization-audit-v1", "utf8")
    .digest();
}

function bytes(value: object): Buffer {
  return Buffer.from(`${JSON.stringify(value)}\n`, "utf8");
}

function assertPrivate(path: string, kind: "directory" | "file", mode: number): void {
  if (typeof process.getuid !== "function")
    throw new Error("Authorization audit operations require Unix");
  const metadata = lstatSync(path);
  if (
    metadata.isSymbolicLink() ||
    (kind === "directory" ? !metadata.isDirectory() : !metadata.isFile())
  ) {
    throw new Error(`${path} must be a non-symlink ${kind}`);
  }
  if (metadata.uid !== process.getuid()) throw new Error(`${path} has an unexpected owner`);
  if ((metadata.mode & 0o777) !== mode)
    throw new Error(`${path} must have mode ${mode.toString(8)}`);
}

function assertDaemonStopped(paseoHome: string): void {
  const pidPath = join(paseoHome, "paseo.pid");
  if (!existsSync(pidPath)) return;
  assertPrivate(pidPath, "file", 0o600);
  const parsed = JSON.parse(readFileSync(pidPath, "utf8")) as { pid?: unknown };
  if (typeof parsed.pid !== "number" || !Number.isInteger(parsed.pid) || parsed.pid <= 0) {
    throw new Error("Paseo daemon PID lock is malformed");
  }
  try {
    process.kill(parsed.pid, 0);
    throw new Error(`Paseo daemon PID ${parsed.pid} is still running`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
  }
}

async function syncDirectory(path: string): Promise<void> {
  const handle = await open(path, constants.O_RDONLY);
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function writeExclusive(path: string, value: Uint8Array, mode = 0o600): Promise<void> {
  if (existsSync(path)) {
    const existing = await readFile(path);
    if (!existing.equals(value))
      throw new Error(`Existing audit artifact does not match transaction: ${path}`);
    return;
  }
  const handle = await open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, mode);
  try {
    await handle.writeFile(value);
    await handle.sync();
  } finally {
    await handle.close();
  }
  await syncDirectory(dirname(path));
}

function verifyMarker(path: string, key: Uint8Array): AuditInitializationRecord {
  assertPrivate(path, "file", 0o600);
  const marker = AuditInstallationMarkerSchema.parse(JSON.parse(readFileSync(path, "utf8")));
  const { seal, ...body } = marker;
  if (auditSignature(body, key) !== seal)
    throw new Error("Authorization audit installation seal is invalid");
  return marker;
}

// eslint-disable-next-line complexity
export async function initializeAuthorizationAudit(
  paseoHome: string,
): Promise<AuditInitializationRecord> {
  if (!process.stdin.isTTY)
    throw new Error("Authorization audit initialization requires a real TTY");
  assertDaemonStopped(paseoHome);
  const bundle = loadDaemonKeyPair(paseoHome);
  const keyReceipt = loadDaemonKeyInstallation(paseoHome, bundle);
  const key = auditKey(bundle.keyPair.secretKey);
  const directory = join(paseoHome, "audit", "authorization-v2");
  if (!existsSync(join(paseoHome, "audit"))) mkdirSync(join(paseoHome, "audit"), { mode: 0o700 });
  assertPrivate(join(paseoHome, "audit"), "directory", 0o700);
  if (!existsSync(directory)) await mkdir(directory, { mode: 0o700 });
  assertPrivate(directory, "directory", 0o700);
  const markerPath = join(directory, "authorization.installation.json");
  if (existsSync(markerPath)) return verifyMarker(markerPath, key);

  const intentPath = join(directory, "authorization.init.intent.json");
  let priorIntent: AuditInitializationIntent | null = null;
  if (existsSync(intentPath)) {
    assertPrivate(intentPath, "file", 0o600);
    priorIntent = IntentSchema.parse(JSON.parse(readFileSync(intentPath, "utf8")));
    const { seal, ...body } = priorIntent;
    if (auditSignature(body, key) !== seal)
      throw new Error("Authorization audit initialization intent is invalid");
  }

  const legacyPath = join(paseoHome, "audit", "authorization.jsonl");
  const adoptLegacy = keyReceipt.legacyAuditSha256 !== null;
  let legacyBytes: Buffer | null = null;
  if (adoptLegacy) {
    assertPrivate(legacyPath, "file", 0o600);
    const verified = await verifyLegacyAuthorizationAudit(
      legacyPath,
      legacyAuditKey(bundle.keyPair.secretKey),
    );
    if (
      verified.sha256 !== keyReceipt.legacyAuditSha256 ||
      verified.finalSequence !== keyReceipt.legacyFinalSequence ||
      verified.finalRecordHash !== keyReceipt.legacyFinalRecordHash
    ) {
      throw new Error("Legacy audit no longer matches daemon key installation receipt");
    }
    legacyBytes = await readFile(legacyPath);
  }

  const installationId = priorIntent?.installationId ?? randomUUID();
  const publicKeySha256 = auditSha256(Buffer.from(bundle.publicKeyB64, "base64"));
  const entries: z.infer<typeof AuditSegmentIndexSchema>["entries"] = [];
  let previousSealSha256 = ZERO_HASH;
  let importedLegacySegmentSha256: string | null = null;
  let importedLegacySealSha256: string | null = null;
  let legacyDataFile: string | null = null;
  let legacySealFile: string | null = null;
  let legacySealBytes: Buffer | null = null;
  if (legacyBytes && legacyBytes.byteLength > 0) {
    const finalHash = keyReceipt.legacyFinalRecordHash!;
    legacyDataFile = `authorization.00000000.${finalHash}.legacy.jsonl`;
    legacySealFile = `authorization.00000000.${finalHash}.legacy.seal.json`;
    importedLegacySegmentSha256 = auditSha256(legacyBytes);
    const seal = AuditSegmentSealSchema.parse(
      sealAuditObject(
        {
          version: "paseo-authorization-audit-seal-v1" as const,
          sourceFormat: "legacy-single-file-v1" as const,
          segment: 0,
          firstSequence: 1,
          lastSequence: keyReceipt.legacyFinalSequence!,
          previousSegmentHash: ZERO_HASH,
          finalRecordHash: finalHash,
          fileSha256: importedLegacySegmentSha256,
        },
        key,
      ),
    );
    legacySealBytes = bytes(seal);
    importedLegacySealSha256 = auditSha256(legacySealBytes);
    previousSealSha256 = importedLegacySealSha256;
    entries.push({
      segment: 0,
      dataFile: legacyDataFile,
      sealFile: legacySealFile,
      sealSha256: importedLegacySealSha256,
      seal,
    });
  }
  const genesis = AuditSegmentGenesisSchema.parse(
    sealAuditObject(
      {
        version: "paseo-authorization-audit-genesis-v1" as const,
        segment: 1,
        previousSealSha256,
        priorSequence: keyReceipt.legacyFinalSequence ?? 0,
        priorRecordHash: keyReceipt.legacyFinalRecordHash ?? ZERO_HASH,
      },
      key,
    ),
  );
  const genesisBytes = bytes(genesis);
  const index = AuditSegmentIndexSchema.parse(
    sealAuditObject(
      {
        version: "paseo-authorization-audit-index-v1" as const,
        installationId,
        activeSegment: 1,
        entries,
      },
      key,
    ),
  );
  const indexBytes = bytes(index);
  const markerBody = {
    version: "paseo-authorization-audit-installation-v1" as const,
    installationId,
    initializationMode: adoptLegacy ? ("adopt-legacy" as const) : ("fresh" as const),
    genesisSha256: auditSha256(genesisBytes),
    indexSha256: auditSha256(indexBytes),
    daemonPublicKeySha256: publicKeySha256,
    legacyAuditSha256: keyReceipt.legacyAuditSha256,
    legacyFinalSequence: keyReceipt.legacyFinalSequence,
    legacyFinalRecordHash: keyReceipt.legacyFinalRecordHash,
    importedLegacySegmentSha256,
    importedLegacySealSha256,
  };
  const marker = AuditInstallationMarkerSchema.parse({
    ...markerBody,
    seal: auditSignature(markerBody, key),
  });
  const markerBytes = bytes(marker);
  const intentBody = {
    ...markerBody,
    version: "paseo-authorization-audit-init-intent-v1" as const,
    markerSha256: auditSha256(markerBytes),
  };
  const intent = IntentSchema.parse({ ...intentBody, seal: auditSignature(intentBody, key) });
  if (priorIntent && canonicalizePolicyValue(priorIntent) !== canonicalizePolicyValue(intent)) {
    throw new Error("Authorization audit initialization state does not match its intent");
  }
  await writeExclusive(intentPath, bytes(intent));
  if (legacyBytes && legacyDataFile && legacySealFile && legacySealBytes) {
    await writeExclusive(join(directory, legacyDataFile), legacyBytes);
    await writeExclusive(join(directory, legacySealFile), legacySealBytes);
    await chmod(join(directory, legacyDataFile), 0o400);
    await chmod(join(directory, legacySealFile), 0o400);
    await syncDirectory(directory);
  }
  await writeExclusive(join(directory, "authorization.segments.json"), indexBytes);
  await writeExclusive(join(directory, "authorization.active.jsonl"), genesisBytes);
  await writeExclusive(markerPath, markerBytes);
  await rm(intentPath);
  await syncDirectory(directory);
  return verifyMarker(markerPath, key);
}

export async function verifyAuthorizationAudit(paseoHome: string): Promise<{
  installation: AuditInitializationRecord;
  head: { installationId: string; segment: number; recordHash: string; sequence: number };
}> {
  const bundle = loadDaemonKeyPair(paseoHome);
  loadDaemonKeyInstallation(paseoHome, bundle);
  const key = auditKey(bundle.keyPair.secretKey);
  const installation = verifyMarker(
    join(paseoHome, "audit", "authorization-v2", "authorization.installation.json"),
    key,
  );
  const writer = new AuthorizationAuditWriter(join(paseoHome, "audit", "authorization.jsonl"), key);
  await writer.initialize();
  try {
    return { installation, head: writer.getHead() };
  } finally {
    await writer.close();
  }
}

export async function recoverAuthorizationAudit(input: {
  paseoHome: string;
  corruptFileSha256: string;
  confirmedSha256: string;
  lastVerifiedSequence: number;
  lastVerifiedRecordHash: string;
}): Promise<{ receiptPath: string; corruptPath: string }> {
  if (!process.stdin.isTTY) throw new Error("Authorization audit recovery requires a real TTY");
  if (input.confirmedSha256 !== input.corruptFileSha256 || !HEX.test(input.corruptFileSha256)) {
    throw new Error("The full corrupt audit SHA-256 must be re-entered exactly");
  }
  assertDaemonStopped(input.paseoHome);
  const bundle = loadDaemonKeyPair(input.paseoHome);
  loadDaemonKeyInstallation(input.paseoHome, bundle);
  const key = auditKey(bundle.keyPair.secretKey);
  const directory = join(input.paseoHome, "audit", "authorization-v2");
  assertPrivate(directory, "directory", 0o700);
  const marker = verifyMarker(join(directory, "authorization.installation.json"), key);
  const activePath = join(directory, "authorization.active.jsonl");
  assertPrivate(activePath, "file", 0o600);
  const corruptBytes = await readFile(activePath);
  if (auditSha256(corruptBytes) !== input.corruptFileSha256)
    throw new Error("Corrupt audit digest changed");
  const index = AuditSegmentIndexSchema.parse(
    JSON.parse(await readFile(join(directory, "authorization.segments.json"), "utf8")),
  );
  const { signature, ...indexBody } = index;
  if (auditSignature(indexBody, key) !== signature)
    throw new Error("Authorization audit index is invalid");
  if (input.lastVerifiedSequence < (index.entries.at(-1)?.seal.lastSequence ?? 0)) {
    throw new Error("Last verified audit sequence precedes the sealed index");
  }
  if (!HEX.test(input.lastVerifiedRecordHash))
    throw new Error("Last verified audit head is invalid");
  const intentBody = {
    version: "paseo-authorization-audit-recovery-intent-v1" as const,
    installationId: marker.installationId,
    corruptFile: "authorization.active.jsonl",
    corruptFileSha256: input.corruptFileSha256,
    lastVerifiedSequence: input.lastVerifiedSequence,
    lastVerifiedRecordHash: input.lastVerifiedRecordHash,
    successorSegment: index.activeSegment + 1,
  };
  const intent = RecoveryIntentSchema.parse({
    ...intentBody,
    seal: auditSignature(intentBody, key),
  });
  const intentPath = join(directory, "authorization.recovery.intent.json");
  await writeExclusive(intentPath, bytes(intent));
  const corruptDirectory = join(directory, "corrupt");
  if (!existsSync(corruptDirectory)) await mkdir(corruptDirectory, { mode: 0o700 });
  assertPrivate(corruptDirectory, "directory", 0o700);
  const corruptPath = join(
    corruptDirectory,
    `${input.corruptFileSha256}.authorization.active.jsonl`,
  );
  await writeExclusive(corruptPath, corruptBytes);
  const receiptBody = {
    version: "paseo-authorization-audit-recovery-v1" as const,
    installationId: marker.installationId,
    operatorUid: process.getuid!(),
    ttyDevice: lstatSync("/dev/fd/0").rdev,
    corruptFileSha256: input.corruptFileSha256,
    lastVerifiedSequence: input.lastVerifiedSequence,
    lastVerifiedRecordHash: input.lastVerifiedRecordHash,
  };
  const receipt = AuditRecoveryReceiptSchema.parse({
    ...receiptBody,
    seal: auditSignature(receiptBody, key),
  });
  const receiptPath = `${corruptPath}.receipt.json`;
  const receiptBytes = bytes(receipt);
  await writeExclusive(receiptPath, receiptBytes);
  const genesis = AuditSegmentGenesisSchema.parse(
    sealAuditObject(
      {
        version: "paseo-authorization-audit-genesis-v1" as const,
        segment: index.activeSegment + 1,
        previousSealSha256: auditSha256(receiptBytes),
        priorSequence: input.lastVerifiedSequence,
        priorRecordHash: input.lastVerifiedRecordHash,
      },
      key,
    ),
  );
  const activeTemporary = join(directory, `authorization.active.jsonl.recovery-${process.pid}`);
  await writeExclusive(activeTemporary, bytes(genesis));
  await rename(activeTemporary, activePath);
  const nextIndex = AuditSegmentIndexSchema.parse(
    sealAuditObject({ ...indexBody, activeSegment: index.activeSegment + 1 }, key),
  );
  const temporary = join(directory, `authorization.segments.json.recovery-${process.pid}`);
  await writeExclusive(temporary, bytes(nextIndex));
  await rename(temporary, join(directory, "authorization.segments.json"));
  await syncDirectory(directory);
  await rm(intentPath);
  await syncDirectory(directory);
  return { receiptPath, corruptPath };
}
