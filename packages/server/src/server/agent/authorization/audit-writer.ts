import { createHash, createHmac } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, open, readFile, type FileHandle } from "node:fs/promises";
import { dirname } from "node:path";
import { z } from "zod";

import type {
  AuthorizationDecision,
  AuthorizationEnvelope,
  AuthorizationRequest,
} from "@getpaseo/protocol/authorization";

import { canonicalizePolicyValue } from "./policy-loader.js";

const AuditRecordSchema = z
  .object({
    version: z.literal("paseo-authorization-audit-v1"),
    sequence: z.number().int().positive(),
    timestamp: z.string().datetime(),
    phase: z.enum(["decision", "grant", "result"]),
    previousHash: z.string().regex(/^[a-f0-9]{64}$/),
    recordHash: z.string().regex(/^[a-f0-9]{64}$/),
    signature: z.string().regex(/^[a-f0-9]{64}$/),
    requestDigest: z.string().regex(/^[a-f0-9]{64}$/),
    policyDigest: z.string().regex(/^[a-f0-9]{64}$/),
    agentId: z.string().min(1),
    sessionId: z.string().min(1),
    workspaceId: z.string().min(1),
    action: z.string().min(1),
    resourceKind: z.string().min(1),
    resourceCanonicalId: z.string().min(1),
    parametersDigest: z.string().regex(/^[a-f0-9]{64}$/),
    outcome: z.string().min(1),
    reasonCode: z.string().min(1),
    riskTier: z.string().min(1),
    grantId: z.string().min(1).nullable(),
    approvalId: z.string().min(1).optional(),
  })
  .strict();

type AuditRecord = z.infer<typeof AuditRecordSchema>;
type UnsignedAuditRecord = Omit<AuditRecord, "recordHash" | "signature">;

export class AuthorizationAuditWriter {
  private handle: FileHandle | null = null;
  private sequence = 0;
  private previousHash = "0".repeat(64);
  private tail: Promise<void> = Promise.resolve();

  constructor(
    private readonly auditPath: string,
    private readonly signingKey: Uint8Array,
    private readonly now: () => Date = () => new Date(),
  ) {
    if (signingKey.byteLength < 32) {
      throw new Error("Authorization audit signing key must be at least 32 bytes");
    }
  }

  async initialize(): Promise<void> {
    await mkdir(dirname(this.auditPath), { recursive: true, mode: 0o700 });
    try {
      const metadata = await lstat(this.auditPath);
      if (metadata.isSymbolicLink() || !metadata.isFile()) {
        throw new Error("Authorization audit path must be a regular non-symlink file");
      }
      await this.verifyExistingRecords();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }

    this.handle = await open(
      this.auditPath,
      constants.O_APPEND | constants.O_CREAT | constants.O_WRONLY | constants.O_NOFOLLOW,
      0o600,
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
      durable: input.riskTier === "R2" || input.riskTier === "R3" || input.riskTier === "R4",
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
      if (!this.handle) throw new Error("Authorization audit writer is not initialized");
      const unsigned: UnsignedAuditRecord = {
        version: "paseo-authorization-audit-v1",
        sequence: this.sequence + 1,
        timestamp: this.now().toISOString(),
        phase: input.phase,
        previousHash: this.previousHash,
        requestDigest: input.requestDigest,
        policyDigest: input.envelope?.policyDigest ?? "0".repeat(64),
        agentId: input.request.agentId,
        sessionId: input.request.sessionId,
        workspaceId: input.request.workspaceId,
        action: input.request.action,
        resourceKind: input.request.resource.kind,
        resourceCanonicalId: input.request.resource.canonicalId,
        parametersDigest: input.request.parametersDigest,
        outcome: input.outcome,
        reasonCode: input.reasonCode,
        riskTier: input.riskTier,
        grantId: input.grantId,
        ...(input.approvalId ? { approvalId: input.approvalId } : {}),
      };
      const canonical = canonicalizePolicyValue(unsigned);
      const recordHash = createHash("sha256").update(canonical, "utf8").digest("hex");
      const signature = createHmac("sha256", this.signingKey).update(recordHash).digest("hex");
      const record = AuditRecordSchema.parse({ ...unsigned, recordHash, signature });
      await this.handle.write(`${JSON.stringify(record)}\n`, undefined, "utf8");
      if (input.durable) await this.handle.sync();
      this.sequence = record.sequence;
      this.previousHash = record.recordHash;
    };
    const queued = this.tail.then(operation, operation);
    this.tail = queued.catch(() => undefined);
    return queued;
  }

  private async verifyExistingRecords(): Promise<void> {
    const contents = await readFile(this.auditPath, "utf8");
    let previousHash = "0".repeat(64);
    let sequence = 0;
    for (const line of contents.split("\n")) {
      if (!line) continue;
      const record = AuditRecordSchema.parse(JSON.parse(line));
      const { recordHash, signature, ...unsigned } = record;
      const expectedHash = createHash("sha256")
        .update(canonicalizePolicyValue(unsigned), "utf8")
        .digest("hex");
      const expectedSignature = createHmac("sha256", this.signingKey)
        .update(expectedHash)
        .digest("hex");
      if (
        record.sequence !== sequence + 1 ||
        record.previousHash !== previousHash ||
        recordHash !== expectedHash ||
        signature !== expectedSignature
      ) {
        throw new Error("Authorization audit chain verification failed");
      }
      sequence = record.sequence;
      previousHash = record.recordHash;
    }
    this.sequence = sequence;
    this.previousHash = previousHash;
  }
}
