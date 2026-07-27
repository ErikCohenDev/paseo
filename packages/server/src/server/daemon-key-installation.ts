import { createHash, createHmac, randomUUID } from "node:crypto";
import { constants, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync } from "node:fs";
import { open, rename, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { z } from "zod";

import { exportPublicKey, exportSecretKey, generateKeyPair } from "@getpaseo/relay/e2ee";
import { canonicalizePolicyValue } from "./agent/authorization/policy-loader.js";
import { verifyLegacyAuthorizationAudit } from "./agent/authorization/audit-legacy.js";
import {
  loadDaemonKeyPair,
  validateDaemonKeyPairBytes,
  type DaemonKeyPairBundle,
} from "./daemon-keypair.js";

const HEX = /^[a-f0-9]{64}$/;
const RECEIPT_VERSION = "paseo-daemon-key-installation-v1";
const INTENT_VERSION = "paseo-daemon-key-init-intent-v1";
const DOMAIN = "paseo-daemon-key-installation-v1";
const ReceiptSchema = z
  .object({
    version: z.literal(RECEIPT_VERSION),
    installationId: z.string().uuid(),
    initializationMode: z.enum(["create", "adopt"]),
    keypairSha256: z.string().regex(HEX),
    publicKeySha256: z.string().regex(HEX),
    legacyAuditSha256: z.string().regex(HEX).nullable(),
    legacyFinalSequence: z.number().int().nonnegative().nullable(),
    legacyFinalRecordHash: z.string().regex(HEX).nullable(),
    seal: z.string().regex(HEX),
  })
  .strict();
const IntentSchema = z
  .object({
    version: z.literal(INTENT_VERSION),
    installationId: z.string().uuid(),
    initializationMode: z.enum(["create", "adopt"]),
    keypairSha256: z.string().regex(HEX),
    publicKeySha256: z.string().regex(HEX),
    legacyAuditSha256: z.string().regex(HEX).nullable(),
    legacyFinalSequence: z.number().int().nonnegative().nullable(),
    legacyFinalRecordHash: z.string().regex(HEX).nullable(),
    receiptSha256: z.string().regex(HEX),
    seal: z.string().regex(HEX),
  })
  .strict();

export type DaemonKeyInstallationRecord = z.infer<typeof ReceiptSchema>;
type DaemonKeyInitializationIntent = z.infer<typeof IntentSchema>;

function sha256(value: Uint8Array | string): string {
  return createHash("sha256").update(value).digest("hex");
}

function sealKey(bundle: DaemonKeyPairBundle): Buffer {
  return createHash("sha256").update(bundle.keyPair.secretKey).update(DOMAIN, "utf8").digest();
}

function seal(value: object, bundle: DaemonKeyPairBundle): string {
  return createHmac("sha256", sealKey(bundle))
    .update(canonicalizePolicyValue(value), "utf8")
    .digest("hex");
}

function assertPrivate(path: string, kind: "directory" | "file", mode: number): void {
  if (typeof process.getuid !== "function")
    throw new Error("Daemon key initialization requires Unix");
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

async function syncDirectory(path: string): Promise<void> {
  const handle = await open(path, constants.O_RDONLY);
  try {
    await handle.sync();
  } finally {
    await handle.close();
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
  await syncDirectory(dirname(path));
}

function canonicalBytes(value: object): Buffer {
  return Buffer.from(`${JSON.stringify(value)}\n`, "utf8");
}

function verifySealedRecord<T extends { seal: string }>(record: T, bundle: DaemonKeyPairBundle): T {
  const { seal: actual, ...body } = record;
  if (seal(body, bundle) !== actual) throw new Error("Daemon key installation seal is invalid");
  return record;
}

export function loadDaemonKeyInstallation(
  paseoHome: string,
  bundle: DaemonKeyPairBundle = loadDaemonKeyPair(paseoHome),
): DaemonKeyInstallationRecord {
  const path = join(paseoHome, "state", "daemon-key-installation.json");
  assertPrivate(join(paseoHome, "state"), "directory", 0o700);
  assertPrivate(path, "file", 0o600);
  const record = verifySealedRecord(
    ReceiptSchema.parse(JSON.parse(readFileSync(path, "utf8"))),
    bundle,
  );
  const keyBytes = readFileSync(join(paseoHome, "daemon-keypair.json"));
  if (record.keypairSha256 !== sha256(keyBytes))
    throw new Error("Daemon key receipt keypair digest mismatch");
  if (record.publicKeySha256 !== sha256(Buffer.from(bundle.publicKeyB64, "base64"))) {
    throw new Error("Daemon key receipt public-key digest mismatch");
  }
  return record;
}

async function legacyEvidence(paseoHome: string, bundle: DaemonKeyPairBundle) {
  const auditDirectory = join(paseoHome, "audit");
  if (!existsSync(auditDirectory)) {
    return { legacyAuditSha256: null, legacyFinalSequence: null, legacyFinalRecordHash: null };
  }
  assertPrivate(auditDirectory, "directory", 0o700);
  const entries = readdirSync(auditDirectory).filter((entry) => entry !== ".DS_Store");
  if (entries.length === 0) {
    return { legacyAuditSha256: null, legacyFinalSequence: null, legacyFinalRecordHash: null };
  }
  if (entries.length !== 1 || entries[0] !== "authorization.jsonl") {
    throw new Error("Unexpected audit artifact prevents daemon key initialization");
  }
  const path = join(auditDirectory, entries[0]);
  assertPrivate(path, "file", 0o600);
  const auditKey = createHash("sha256")
    .update(bundle.keyPair.secretKey)
    .update("paseo-authorization-audit-v1", "utf8")
    .digest();
  const verified = await verifyLegacyAuthorizationAudit(path, auditKey);
  return {
    legacyAuditSha256: verified.sha256,
    legacyFinalSequence: verified.finalSequence,
    legacyFinalRecordHash: verified.finalRecordHash,
  };
}

// eslint-disable-next-line complexity
export async function initializeDaemonKeyInstallation(
  paseoHome: string,
): Promise<DaemonKeyInstallationRecord> {
  if (!process.stdin.isTTY) throw new Error("Daemon key initialization requires a real TTY");
  if (!existsSync(paseoHome)) mkdirSync(paseoHome, { mode: 0o700 });
  assertPrivate(paseoHome, "directory", 0o700);
  const stateDirectory = join(paseoHome, "state");
  if (!existsSync(stateDirectory)) mkdirSync(stateDirectory, { mode: 0o700 });
  assertPrivate(stateDirectory, "directory", 0o700);

  const keyPath = join(paseoHome, "daemon-keypair.json");
  const receiptPath = join(stateDirectory, "daemon-key-installation.json");
  const intentPath = join(stateDirectory, "daemon-key-installation.intent.json");
  const candidatePath = join(stateDirectory, "daemon-keypair.candidate.json");
  if (existsSync(receiptPath)) return loadDaemonKeyInstallation(paseoHome);

  let intent: DaemonKeyInitializationIntent | null = null;
  if (existsSync(intentPath)) {
    assertPrivate(intentPath, "file", 0o600);
    intent = IntentSchema.parse(JSON.parse(readFileSync(intentPath, "utf8")));
  }

  let bundle: DaemonKeyPairBundle;
  let keyBytes: Buffer;
  let mode: "create" | "adopt";
  if (existsSync(keyPath)) {
    bundle = loadDaemonKeyPair(paseoHome);
    keyBytes = readFileSync(keyPath);
    mode = intent?.initializationMode ?? "adopt";
  } else if (intent && existsSync(candidatePath)) {
    assertPrivate(candidatePath, "file", 0o600);
    keyBytes = readFileSync(candidatePath);
    bundle = validateDaemonKeyPairBytes(keyBytes);
    if (sha256(keyBytes) !== intent.keypairSha256)
      throw new Error("Daemon key candidate does not match intent");
    await rename(candidatePath, keyPath);
    await syncDirectory(paseoHome);
    mode = intent.initializationMode;
  } else if (!intent && existsSync(candidatePath)) {
    assertPrivate(candidatePath, "file", 0o600);
    keyBytes = readFileSync(candidatePath);
    bundle = validateDaemonKeyPairBytes(keyBytes);
    mode = "create";
  } else if (intent) {
    throw new Error("Daemon key initialization intent has no matching key candidate");
  } else {
    const legacyAuditPath = join(paseoHome, "audit", "authorization.jsonl");
    if (existsSync(legacyAuditPath))
      throw new Error("Cannot create a new key beside a legacy audit");
    const generated = generateKeyPair();
    bundle = { keyPair: generated, publicKeyB64: exportPublicKey(generated.publicKey) };
    keyBytes = Buffer.from(
      `${JSON.stringify(
        {
          v: 2,
          publicKeyB64: bundle.publicKeyB64,
          secretKeyB64: exportSecretKey(generated.secretKey),
        },
        null,
        2,
      )}\n`,
    );
    await writeExclusive(candidatePath, keyBytes);
    mode = "create";
  }

  const evidence = await legacyEvidence(paseoHome, bundle);
  const body = {
    version: RECEIPT_VERSION,
    installationId: intent?.installationId ?? randomUUID(),
    initializationMode: mode,
    keypairSha256: sha256(keyBytes),
    publicKeySha256: sha256(Buffer.from(bundle.publicKeyB64, "base64")),
    ...evidence,
  } as const;
  const receipt = ReceiptSchema.parse({ ...body, seal: seal(body, bundle) });
  const receiptBytes = canonicalBytes(receipt);
  if (!intent) {
    const intentBody = {
      ...body,
      version: INTENT_VERSION,
      receiptSha256: sha256(receiptBytes),
    } as const;
    intent = IntentSchema.parse({ ...intentBody, seal: seal(intentBody, bundle) });
    await writeExclusive(intentPath, canonicalBytes(intent));
  } else {
    verifySealedRecord(intent, bundle);
    if (
      intent.keypairSha256 !== body.keypairSha256 ||
      intent.publicKeySha256 !== body.publicKeySha256 ||
      intent.receiptSha256 !== sha256(receiptBytes)
    ) {
      throw new Error("Daemon key initialization intent does not match recovered state");
    }
  }
  if (!existsSync(keyPath)) {
    await rename(candidatePath, keyPath);
    await syncDirectory(paseoHome);
  }
  await writeExclusive(receiptPath, receiptBytes);
  await rm(intentPath);
  await syncDirectory(stateDirectory);
  await rm(candidatePath, { force: true });
  return loadDaemonKeyInstallation(paseoHome, bundle);
}
