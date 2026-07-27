import { createHash, createHmac } from "node:crypto";
import { createReadStream } from "node:fs";
import { open, stat } from "node:fs/promises";
import { createInterface } from "node:readline";
import { z } from "zod";

import { canonicalizePolicyValue } from "./policy-loader.js";

const LegacyRecordSchema = z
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

export interface LegacyAuditVerification {
  sha256: string;
  bytes: number;
  finalSequence: number;
  finalRecordHash: string;
}

export async function verifyLegacyAuthorizationAudit(
  path: string,
  signingKey: Uint8Array,
): Promise<LegacyAuditVerification> {
  const metadata = await stat(path);
  if (!metadata.isFile()) throw new Error("Legacy authorization audit must be a regular file");
  if (metadata.size > 0) {
    const handle = await open(path, "r");
    try {
      const finalByte = Buffer.alloc(1);
      await handle.read(finalByte, 0, 1, metadata.size - 1);
      if (finalByte[0] !== 0x0a)
        throw new Error("Legacy authorization audit has a torn final record");
    } finally {
      await handle.close();
    }
  }

  const hash = createHash("sha256");
  const stream = createReadStream(path);
  stream.on("data", (chunk) => hash.update(chunk));
  const lines = createInterface({ input: stream, crlfDelay: Infinity });
  let finalSequence = 0;
  let finalRecordHash = "0".repeat(64);
  for await (const line of lines) {
    if (!line) continue;
    const record = LegacyRecordSchema.parse(JSON.parse(line));
    const { recordHash, signature, ...unsigned } = record;
    const expectedHash = createHash("sha256")
      .update(canonicalizePolicyValue(unsigned), "utf8")
      .digest("hex");
    const expectedSignature = createHmac("sha256", signingKey).update(expectedHash).digest("hex");
    if (
      record.sequence !== finalSequence + 1 ||
      record.previousHash !== finalRecordHash ||
      recordHash !== expectedHash ||
      signature !== expectedSignature
    ) {
      throw new Error("Legacy authorization audit chain verification failed");
    }
    finalSequence = record.sequence;
    finalRecordHash = recordHash;
  }
  return { sha256: hash.digest("hex"), bytes: metadata.size, finalSequence, finalRecordHash };
}
