import { createHash, createHmac } from "node:crypto";
import { constants } from "node:fs";
import {
  chmod,
  lstat,
  open,
  readFile,
  readdir,
  rename,
  rm,
  type FileHandle,
} from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { z } from "zod";

import type {
  AuthorizationDecision,
  AuthorizationEnvelope,
  AuthorizationRequest,
} from "@getpaseo/protocol/authorization";

import { canonicalizePolicyValue } from "./policy-loader.js";

const HEX = /^[a-f0-9]{64}$/;
const ZERO_HASH = "0".repeat(64);
export const MAX_AUDIT_ENTRY_BYTES = 1024 * 1024;
export const MAX_AUDIT_SEGMENT_BYTES = 32 * 1024 * 1024;

export const AuditRecordSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-v1"),
    sequence: z.number().int().positive(),
    timestamp: z.string().datetime(),
    phase: z.enum(["decision", "grant", "result"]),
    previousHash: z.string().regex(HEX),
    recordHash: z.string().regex(HEX),
    signature: z.string().regex(HEX),
    requestDigest: z.string().regex(HEX),
    policyDigest: z.string().regex(HEX),
    agentId: z.string().min(1),
    sessionId: z.string().min(1),
    workspaceId: z.string().min(1),
    action: z.string().min(1),
    resourceKind: z.string().min(1),
    resourceCanonicalId: z.string().min(1),
    parametersDigest: z.string().regex(HEX),
    outcome: z.string().min(1),
    reasonCode: z.string().min(1),
    riskTier: z.string().min(1),
    grantId: z.string().min(1).nullable(),
    approvalId: z.string().min(1).optional(),
  })
  .strict();
export const AuditSegmentSealSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-seal-v1"),
    sourceFormat: z.enum(["legacy-single-file-v1", "segmented-v1"]),
    segment: z.number().int().nonnegative(),
    firstSequence: z.number().int().nonnegative(),
    lastSequence: z.number().int().nonnegative(),
    previousSegmentHash: z.string().regex(HEX),
    finalRecordHash: z.string().regex(HEX),
    fileSha256: z.string().regex(HEX),
    signature: z.string().regex(HEX),
  })
  .strict();
export const AuditSegmentGenesisSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-genesis-v1"),
    segment: z.number().int().positive(),
    previousSealSha256: z.string().regex(HEX),
    priorSequence: z.number().int().nonnegative(),
    priorRecordHash: z.string().regex(HEX),
    signature: z.string().regex(HEX),
  })
  .strict();
export const AuditIndexEntrySchema = z
  .object({
    segment: z.number().int().nonnegative(),
    dataFile: z.string().min(1),
    sealFile: z.string().min(1),
    sealSha256: z.string().regex(HEX),
    seal: AuditSegmentSealSchema,
  })
  .strict();
export const AuditSegmentIndexSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-index-v1"),
    installationId: z.string().uuid(),
    activeSegment: z.number().int().positive(),
    entries: z.array(AuditIndexEntrySchema),
    signature: z.string().regex(HEX),
  })
  .strict();
export const AuditInstallationMarkerSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-installation-v1"),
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
    seal: z.string().regex(HEX),
  })
  .strict();

export const AuditRecoveryReceiptSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-recovery-v1"),
    installationId: z.string().uuid(),
    operatorUid: z.number().int().nonnegative(),
    ttyDevice: z.number().int().nonnegative(),
    corruptFileSha256: z.string().regex(HEX),
    lastVerifiedSequence: z.number().int().nonnegative(),
    lastVerifiedRecordHash: z.string().regex(HEX),
    seal: z.string().regex(HEX),
  })
  .strict();
export const AuditRotationIntentSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-rotation-intent-v1"),
    dataFile: z.string().min(1),
    sealFile: z.string().min(1),
    seal: AuditSegmentSealSchema,
    nextIndex: AuditSegmentIndexSchema,
    nextGenesis: AuditSegmentGenesisSchema,
    signature: z.string().regex(HEX),
  })
  .strict();

export type AuditRecord = z.infer<typeof AuditRecordSchema>;
export type AuditSegmentSeal = z.infer<typeof AuditSegmentSealSchema>;
export type AuditSegmentGenesis = z.infer<typeof AuditSegmentGenesisSchema>;
export type AuditSegmentIndex = z.infer<typeof AuditSegmentIndexSchema>;
export type AuditInitializationRecord = z.infer<typeof AuditInstallationMarkerSchema>;
type AuditRotationIntent = z.infer<typeof AuditRotationIntentSchema>;
type UnsignedAuditRecord = Omit<AuditRecord, "recordHash" | "signature">;

export function auditSha256(value: Uint8Array | string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function auditSignature(value: object | string, key: Uint8Array): string {
  const payload = typeof value === "string" ? value : canonicalizePolicyValue(value);
  return createHmac("sha256", key).update(payload, "utf8").digest("hex");
}

export function sealAuditObject<T extends object>(
  body: T,
  key: Uint8Array,
): T & { signature: string } {
  return { ...body, signature: auditSignature(body, key) };
}

export function verifyAuditObject<T extends { signature: string }>(value: T, key: Uint8Array): T {
  const { signature, ...body } = value;
  if (auditSignature(body, key) !== signature)
    throw new Error("Authorization audit artifact signature is invalid");
  return value;
}

function auditResourceCanonicalId(resource: AuthorizationRequest["resource"]): string {
  if (resource.kind !== "public.url") return resource.canonicalId;
  const url = new URL(resource.canonicalId);
  const query = url.search;
  url.search = query
    ? `?paseo-query-sha256=${createHash("sha256").update(query, "utf8").digest("hex")}` +
      `&paseo-query-bytes=${Buffer.byteLength(query, "utf8")}`
    : "";
  return url.toString();
}

async function syncDirectory(path: string): Promise<void> {
  const directory = await open(path, constants.O_RDONLY);
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

async function replaceFile(path: string, bytes: Uint8Array, mode = 0o600): Promise<void> {
  const temporary = `${path}.tmp-${process.pid}`;
  const handle = await open(
    temporary,
    constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY,
    mode,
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

async function writeExclusivePrivate(path: string, bytes: Uint8Array): Promise<void> {
  try {
    const handle = await open(
      path,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
      0o600,
    );
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await syncDirectory(dirname(path));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    const existing = await readFile(path);
    if (!existing.equals(bytes)) {
      throw new Error(`Existing audit transaction artifact differs: ${path}`, { cause: error });
    }
  }
}

async function assertRegularPrivate(path: string, mode: number): Promise<void> {
  const metadata = await lstat(path);
  if (metadata.isSymbolicLink() || !metadata.isFile())
    throw new Error(`${path} must be a regular file`);
  if (typeof process.getuid === "function" && metadata.uid !== process.getuid()) {
    throw new Error(`${path} has an unexpected owner`);
  }
  if ((metadata.mode & 0o777) !== mode) throw new Error(`${path} has an unexpected mode`);
}

export class AuthorizationAuditWriter {
  private handle: FileHandle | null = null;
  private sequence = 0;
  private previousHash = ZERO_HASH;
  private activeSegment = 1;
  private activeBytes = 0;
  private segmentFirstSequence = 1;
  private previousSealSha256 = ZERO_HASH;
  private index: AuditSegmentIndex | null = null;
  private tail: Promise<void> = Promise.resolve();
  private fault: Error | null = null;
  private readonly auditDirectory: string;
  private readonly activePath: string;

  constructor(
    auditPath: string,
    private readonly signingKey: Uint8Array,
    private readonly now: () => Date = () => new Date(),
    private readonly maxSegmentBytes = MAX_AUDIT_SEGMENT_BYTES,
    private readonly faultInjection?: (point: string) => void,
  ) {
    if (signingKey.byteLength < 32)
      throw new Error("Authorization audit signing key must be at least 32 bytes");
    this.auditDirectory = join(dirname(auditPath), "authorization-v2");
    this.activePath = join(this.auditDirectory, "authorization.active.jsonl");
  }

  getHead(): { installationId: string; segment: number; recordHash: string; sequence: number } {
    if (!this.index) throw new Error("Authorization audit writer is not initialized");
    return {
      installationId: this.index.installationId,
      segment: this.activeSegment,
      recordHash: this.previousHash,
      sequence: this.sequence,
    };
  }

  async initialize(): Promise<void> {
    const directoryMetadata = await lstat(this.auditDirectory);
    if (directoryMetadata.isSymbolicLink() || !directoryMetadata.isDirectory()) {
      throw new Error("Authorization audit v2 directory must be a regular directory");
    }
    if ((directoryMetadata.mode & 0o777) !== 0o700)
      throw new Error("Authorization audit directory must have mode 700");
    await assertRegularPrivate(join(this.auditDirectory, "authorization.installation.json"), 0o600);

    const parsedMarker = AuditInstallationMarkerSchema.parse(
      JSON.parse(
        await readFile(join(this.auditDirectory, "authorization.installation.json"), "utf8"),
      ),
    );
    const { seal: markerSeal, ...markerBody } = parsedMarker;
    if (auditSignature(markerBody, this.signingKey) !== markerSeal) {
      throw new Error("Authorization audit installation marker seal is invalid");
    }
    const marker = parsedMarker;
    await this.resumeRotationIfPresent();
    await assertRegularPrivate(join(this.auditDirectory, "authorization.segments.json"), 0o600);
    await assertRegularPrivate(this.activePath, 0o600);
    const indexBytes = await readFile(join(this.auditDirectory, "authorization.segments.json"));
    const index = verifyAuditObject(
      AuditSegmentIndexSchema.parse(JSON.parse(indexBytes.toString("utf8"))),
      this.signingKey,
    );
    if (marker.installationId !== index.installationId)
      throw new Error("Authorization audit installation ID mismatch");
    if (
      index.activeSegment === 1 &&
      index.entries.length === 0 &&
      marker.indexSha256 !== auditSha256(indexBytes)
    ) {
      throw new Error("Authorization audit initialization index digest mismatch");
    }
    await this.verifyClosedSegments(index);
    await this.verifyActive(index, marker);
    this.index = index;
    this.handle = await open(
      this.activePath,
      constants.O_APPEND | constants.O_WRONLY | constants.O_NOFOLLOW,
    );
  }
  async close(): Promise<void> {
    await this.tail;
    await this.handle?.close();
    this.handle = null;
  }

  appendDecision(input: {
    request: AuthorizationRequest;
    requestDigest: string;
    envelope: AuthorizationEnvelope | null;
    decision: AuthorizationDecision;
    durable: boolean;
  }): Promise<void> {
    return this.append({
      phase: "decision",
      request: input.request,
      requestDigest: input.requestDigest,
      envelope: input.envelope,
      outcome: input.decision.outcome,
      reasonCode: input.decision.reasonCode,
      riskTier: input.decision.riskTier,
      grantId: input.decision.grantId ?? null,
      durable: input.durable,
    });
  }

  appendGrant(input: {
    request: AuthorizationRequest;
    requestDigest: string;
    envelope: AuthorizationEnvelope;
    grantId: string;
    approvalId: string;
  }): Promise<void> {
    return this.append({
      phase: "grant",
      request: input.request,
      requestDigest: input.requestDigest,
      envelope: input.envelope,
      outcome: "ISSUED",
      reasonCode: "human-client-approved",
      riskTier: "R2",
      grantId: input.grantId,
      approvalId: input.approvalId,
      durable: true,
    });
  }

  appendResult(input: {
    request: AuthorizationRequest;
    requestDigest: string;
    envelope: AuthorizationEnvelope;
    riskTier: string;
    grantId?: string;
    status: "cancelled" | "failure" | "success";
    reasonCode: string;
    durable: boolean;
  }): Promise<void> {
    return this.append({
      phase: "result",
      request: input.request,
      requestDigest: input.requestDigest,
      envelope: input.envelope,
      outcome: input.status,
      reasonCode: input.reasonCode,
      riskTier: input.riskTier,
      grantId: input.grantId ?? null,
      durable: input.durable,
    });
  }

  private append(input: {
    phase: "decision" | "grant" | "result";
    request: AuthorizationRequest;
    requestDigest: string;
    envelope: AuthorizationEnvelope | null;
    outcome: string;
    reasonCode: string;
    riskTier: string;
    grantId: string | null;
    approvalId?: string;
    durable: boolean;
  }): Promise<void> {
    const operation = async () => {
      if (this.fault) throw this.fault;
      if (!this.handle || !this.index)
        throw new Error("Authorization audit writer is not initialized");
      const unsigned: UnsignedAuditRecord = {
        version: "paseo-authorization-audit-v1",
        sequence: this.sequence + 1,
        timestamp: this.now().toISOString(),
        phase: input.phase,
        previousHash: this.previousHash,
        requestDigest: input.requestDigest,
        policyDigest: input.envelope?.policyDigest ?? ZERO_HASH,
        agentId: input.request.agentId,
        sessionId: input.request.sessionId,
        workspaceId: input.request.workspaceId,
        action: input.request.action,
        resourceKind: input.request.resource.kind,
        resourceCanonicalId: auditResourceCanonicalId(input.request.resource),
        parametersDigest: input.request.parametersDigest,
        outcome: input.outcome,
        reasonCode: input.reasonCode,
        riskTier: input.riskTier,
        grantId: input.grantId,
        ...(input.approvalId ? { approvalId: input.approvalId } : {}),
      };
      const recordHash = auditSha256(canonicalizePolicyValue(unsigned));
      const record = AuditRecordSchema.parse({
        ...unsigned,
        recordHash,
        signature: auditSignature(recordHash, this.signingKey),
      });
      const bytes = Buffer.from(`${JSON.stringify(record)}\n`, "utf8");
      if (bytes.byteLength > MAX_AUDIT_ENTRY_BYTES) {
        this.fault = new Error("Authorization audit entry exceeds 1 MiB");
        throw this.fault;
      }
      if (this.activeBytes + bytes.byteLength > this.maxSegmentBytes) await this.rotate();
      const result = await this.handle.write(bytes);
      if (result.bytesWritten !== bytes.byteLength) {
        await this.handle.sync();
        this.fault = new Error(
          "Authorization audit append was short; explicit recovery is required",
        );
        throw this.fault;
      }
      if (input.durable) await this.handle.sync();
      this.activeBytes += bytes.byteLength;
      this.sequence = record.sequence;
      this.previousHash = record.recordHash;
    };
    const queued = this.tail.then(operation, operation);
    this.tail = queued.catch(() => undefined);
    return queued;
  }

  private async rotate(): Promise<void> {
    if (!this.handle || !this.index)
      throw new Error("Authorization audit writer is not initialized");
    await this.handle.sync();
    await this.handle.close();
    this.handle = null;
    const dataBytes = await readFile(this.activePath);
    const finalHash = this.previousHash;
    const dataFile = `authorization.${String(this.activeSegment).padStart(8, "0")}.${finalHash}.jsonl`;
    const sealFile = dataFile.replace(/\.jsonl$/, ".seal.json");
    const seal = AuditSegmentSealSchema.parse(
      sealAuditObject(
        {
          version: "paseo-authorization-audit-seal-v1" as const,
          sourceFormat: "segmented-v1" as const,
          segment: this.activeSegment,
          firstSequence: this.segmentFirstSequence,
          lastSequence: this.sequence,
          previousSegmentHash: this.previousSealSha256,
          finalRecordHash: finalHash,
          fileSha256: auditSha256(dataBytes),
        },
        this.signingKey,
      ),
    );
    const sealBytes = Buffer.from(`${JSON.stringify(seal)}\n`);
    const entry = {
      segment: this.activeSegment,
      dataFile,
      sealFile,
      sealSha256: auditSha256(sealBytes),
      seal,
    };
    const nextIndex = AuditSegmentIndexSchema.parse(
      sealAuditObject(
        {
          version: "paseo-authorization-audit-index-v1" as const,
          installationId: this.index.installationId,
          activeSegment: this.activeSegment + 1,
          entries: [...this.index.entries, entry],
        },
        this.signingKey,
      ),
    );
    const nextGenesis = AuditSegmentGenesisSchema.parse(
      sealAuditObject(
        {
          version: "paseo-authorization-audit-genesis-v1" as const,
          segment: this.activeSegment + 1,
          previousSealSha256: entry.sealSha256,
          priorSequence: this.sequence,
          priorRecordHash: this.previousHash,
        },
        this.signingKey,
      ),
    );
    const intentBody = {
      version: "paseo-authorization-audit-rotation-intent-v1" as const,
      dataFile,
      sealFile,
      seal,
      nextIndex,
      nextGenesis,
    };
    const intent = AuditRotationIntentSchema.parse(sealAuditObject(intentBody, this.signingKey));
    await writeExclusivePrivate(
      join(this.auditDirectory, "authorization.rotation.intent.json"),
      Buffer.from(`${JSON.stringify(intent)}\n`),
    );
    this.faultInjection?.("rotation.intent");
    await this.completeRotation(intent, dataBytes);
    this.handle = await open(
      this.activePath,
      constants.O_APPEND | constants.O_WRONLY | constants.O_NOFOLLOW,
    );
  }

  // eslint-disable-next-line complexity
  private async completeRotation(intent: AuditRotationIntent, sourceBytes?: Buffer): Promise<void> {
    const { signature, ...intentBody } = intent;
    if (auditSignature(intentBody, this.signingKey) !== signature) {
      throw new Error("Authorization audit rotation intent signature is invalid");
    }
    const seal = verifyAuditObject(intent.seal, this.signingKey);
    const nextIndex = verifyAuditObject(intent.nextIndex, this.signingKey);
    const nextGenesis = verifyAuditObject(intent.nextGenesis, this.signingKey);
    const entry = nextIndex.entries.at(-1);
    if (
      basename(intent.dataFile) !== intent.dataFile ||
      basename(intent.sealFile) !== intent.sealFile ||
      !entry ||
      entry.dataFile !== intent.dataFile ||
      entry.sealFile !== intent.sealFile ||
      entry.sealSha256 !== auditSha256(Buffer.from(`${JSON.stringify(seal)}\n`)) ||
      canonicalizePolicyValue(entry.seal) !== canonicalizePolicyValue(seal) ||
      nextIndex.activeSegment !== seal.segment + 1 ||
      nextGenesis.segment !== nextIndex.activeSegment ||
      nextGenesis.previousSealSha256 !== entry.sealSha256 ||
      nextGenesis.priorSequence !== seal.lastSequence ||
      nextGenesis.priorRecordHash !== seal.finalRecordHash
    ) {
      throw new Error("Authorization audit rotation intent is inconsistent");
    }
    const dataPath = join(this.auditDirectory, intent.dataFile);
    let archivedBytes: Buffer;
    try {
      archivedBytes = await readFile(dataPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      archivedBytes = sourceBytes ?? (await readFile(this.activePath));
      if (auditSha256(archivedBytes) !== seal.fileSha256) {
        throw new Error("Authorization audit rotation source digest is invalid", { cause: error });
      }
      await writeExclusivePrivate(dataPath, archivedBytes);
    }
    if (auditSha256(archivedBytes) !== seal.fileSha256) {
      throw new Error("Authorization audit rotated segment digest is invalid");
    }
    this.faultInjection?.("rotation.data");
    const sealPath = join(this.auditDirectory, intent.sealFile);
    await writeExclusivePrivate(sealPath, Buffer.from(`${JSON.stringify(seal)}\n`));
    await chmod(dataPath, 0o400);
    await chmod(sealPath, 0o400);
    await syncDirectory(this.auditDirectory);
    this.faultInjection?.("rotation.seal");
    await replaceFile(
      join(this.auditDirectory, "authorization.segments.json"),
      Buffer.from(`${JSON.stringify(nextIndex)}\n`),
    );
    this.faultInjection?.("rotation.index");
    const genesisBytes = Buffer.from(`${JSON.stringify(nextGenesis)}\n`);
    await replaceFile(this.activePath, genesisBytes);
    this.faultInjection?.("rotation.active");
    await rm(join(this.auditDirectory, "authorization.rotation.intent.json"));
    await syncDirectory(this.auditDirectory);
    this.index = nextIndex;
    this.previousSealSha256 = entry.sealSha256;
    this.activeSegment = nextIndex.activeSegment;
    this.segmentFirstSequence = nextGenesis.priorSequence + 1;
    this.sequence = nextGenesis.priorSequence;
    this.previousHash = nextGenesis.priorRecordHash;
    this.activeBytes = genesisBytes.byteLength;
  }

  private async resumeRotationIfPresent(): Promise<void> {
    const intentPath = join(this.auditDirectory, "authorization.rotation.intent.json");
    try {
      await assertRegularPrivate(intentPath, 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    const intent = AuditRotationIntentSchema.parse(JSON.parse(await readFile(intentPath, "utf8")));
    await this.completeRotation(intent);
  }

  private async verifyClosedSegments(index: AuditSegmentIndex): Promise<void> {
    let previousSealSha256 = ZERO_HASH;
    let lastSequence = 0;
    let finalRecordHash = ZERO_HASH;
    for (const entry of index.entries) {
      if (
        basename(entry.dataFile) !== entry.dataFile ||
        basename(entry.sealFile) !== entry.sealFile
      ) {
        throw new Error("Authorization audit index contains an unsafe path");
      }
      await assertRegularPrivate(join(this.auditDirectory, entry.dataFile), 0o400);
      await assertRegularPrivate(join(this.auditDirectory, entry.sealFile), 0o400);
      const dataBytes = await readFile(join(this.auditDirectory, entry.dataFile));
      const sealBytes = await readFile(join(this.auditDirectory, entry.sealFile));
      const seal = verifyAuditObject(
        AuditSegmentSealSchema.parse(JSON.parse(sealBytes.toString("utf8"))),
        this.signingKey,
      );
      if (
        canonicalizePolicyValue(seal) !== canonicalizePolicyValue(entry.seal) ||
        auditSha256(sealBytes) !== entry.sealSha256 ||
        auditSha256(dataBytes) !== seal.fileSha256 ||
        seal.previousSegmentHash !== previousSealSha256 ||
        seal.firstSequence !== (lastSequence === 0 && seal.segment === 0 ? 1 : lastSequence + 1) ||
        seal.lastSequence < seal.firstSequence - 1
      ) {
        throw new Error("Authorization audit closed segment verification failed");
      }
      previousSealSha256 = entry.sealSha256;
      lastSequence = seal.lastSequence;
      finalRecordHash = seal.finalRecordHash;
    }
    this.previousSealSha256 = previousSealSha256;
    this.sequence = lastSequence;
    this.previousHash = finalRecordHash;
  }
  private async resolveGenesisPredecessor(
    genesis: AuditSegmentGenesis,
    marker: AuditInitializationRecord,
  ): Promise<{ sequence: number; recordHash: string }> {
    if (genesis.previousSealSha256 === this.previousSealSha256) {
      return { sequence: this.sequence, recordHash: this.previousHash };
    }
    const corruptDirectory = join(this.auditDirectory, "corrupt");
    let names: string[];
    try {
      names = await readdir(corruptDirectory);
    } catch {
      throw new Error("Authorization audit active genesis predecessor is unavailable");
    }
    for (const name of names.filter((value) => value.endsWith(".receipt.json"))) {
      const path = join(corruptDirectory, name);
      await assertRegularPrivate(path, 0o600);
      const receiptBytes = await readFile(path);
      if (auditSha256(receiptBytes) !== genesis.previousSealSha256) continue;
      const receipt = AuditRecoveryReceiptSchema.parse(JSON.parse(receiptBytes.toString("utf8")));
      const { seal, ...receiptBody } = receipt;
      if (auditSignature(receiptBody, this.signingKey) !== seal) {
        throw new Error("Authorization audit recovery receipt seal is invalid");
      }
      if (
        receipt.installationId !== marker.installationId ||
        receipt.lastVerifiedSequence !== genesis.priorSequence ||
        receipt.lastVerifiedRecordHash !== genesis.priorRecordHash
      ) {
        throw new Error("Authorization audit recovery receipt does not match active genesis");
      }
      await assertRegularPrivate(
        join(corruptDirectory, `${receipt.corruptFileSha256}.authorization.active.jsonl`),
        0o600,
      );
      return {
        sequence: receipt.lastVerifiedSequence,
        recordHash: receipt.lastVerifiedRecordHash,
      };
    }
    throw new Error("Authorization audit active genesis recovery receipt is unavailable");
  }

  private async verifyActive(
    index: AuditSegmentIndex,
    marker: AuditInitializationRecord,
  ): Promise<void> {
    const bytes = await readFile(this.activePath);
    if (bytes.byteLength === 0 || bytes.at(-1) !== 0x0a) {
      throw new Error("Authorization audit active segment has a torn final record");
    }
    const lines = bytes.toString("utf8").split("\n").filter(Boolean);
    const genesis = verifyAuditObject(
      AuditSegmentGenesisSchema.parse(JSON.parse(lines[0]!)),
      this.signingKey,
    );
    if (
      genesis.segment !== index.activeSegment ||
      (genesis.segment === 1 &&
        index.entries.length === 0 &&
        auditSha256(Buffer.from(`${lines[0]}\n`)) !== marker.genesisSha256)
    ) {
      throw new Error("Authorization audit active genesis verification failed");
    }
    const predecessor = await this.resolveGenesisPredecessor(genesis, marker);
    if (
      genesis.priorSequence !== predecessor.sequence ||
      genesis.priorRecordHash !== predecessor.recordHash
    ) {
      throw new Error("Authorization audit active genesis head is invalid");
    }
    let sequence = predecessor.sequence;
    let previousHash = predecessor.recordHash;
    for (const line of lines.slice(1)) {
      const record = AuditRecordSchema.parse(JSON.parse(line));
      const { recordHash, signature, ...unsigned } = record;
      const expectedHash = auditSha256(canonicalizePolicyValue(unsigned));
      if (
        record.sequence !== sequence + 1 ||
        record.previousHash !== previousHash ||
        recordHash !== expectedHash ||
        signature !== auditSignature(expectedHash, this.signingKey)
      ) {
        throw new Error("Authorization audit active chain verification failed");
      }
      sequence = record.sequence;
      previousHash = recordHash;
    }
    this.activeSegment = index.activeSegment;
    this.activeBytes = bytes.byteLength;
    this.segmentFirstSequence = genesis.priorSequence + 1;
    this.sequence = sequence;
    this.previousHash = previousHash;
  }
}
