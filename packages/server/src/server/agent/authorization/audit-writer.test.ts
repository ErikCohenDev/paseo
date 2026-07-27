import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { AuthorizationDecision, AuthorizationRequest } from "@getpaseo/protocol/authorization";
import { initializeDaemonKeyInstallation } from "../../daemon-key-installation.js";
import { loadDaemonKeyPair } from "../../daemon-keypair.js";
import {
  initializeAuthorizationAudit,
  recoverAuthorizationAudit,
  verifyAuthorizationAudit,
} from "./audit-recovery.js";
import { AuthorizationAuditWriter, auditSha256 } from "./audit-writer.js";

const ZERO = "0".repeat(64);
const homes: string[] = [];
const originalIsTTY = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
function home(): string {
  const value = mkdtempSync(join(tmpdir(), "paseo-audit-v2-"));
  homes.push(value);
  chmodSync(value, 0o700);
  return value;
}
function auditKey(paseoHome: string): Buffer {
  return createHash("sha256")
    .update(loadDaemonKeyPair(paseoHome).keyPair.secretKey)
    .update("paseo-authorization-audit-v2", "utf8")
    .digest();
}
function request(index: number): AuthorizationRequest {
  return {
    version: "paseo-authorization-request-v1",
    requestId: `request-${index}`,
    toolCallId: `call-${index}`,
    action: "workspace.inspect",
    toolName: "inspect_workspace",
    agentId: "agent-1",
    sessionId: "session-1",
    workspaceId: "workspace-1",
    cwd: "/workspace",
    parametersDigest: ZERO,
    resource: {
      kind: "workspace",
      canonicalId: "workspace-1",
      scope: "OWNED",
      protectionLevel: "STANDARD",
    },
    requestedAt: "2026-07-25T12:00:00.000Z",
  };
}
function decision(): AuthorizationDecision {
  return {
    version: "paseo-authorization-decision-v1",
    requestDigest: ZERO,
    outcome: "ALLOW",
    reasonCode: "automatic-owned-read",
    riskTier: "R0",
    decidedAt: "2026-07-25T12:00:00.000Z",
  };
}
async function initialize(paseoHome: string): Promise<void> {
  Object.defineProperty(process.stdin, "isTTY", { configurable: true, value: true });
  await initializeDaemonKeyInstallation(paseoHome);
  await initializeAuthorizationAudit(paseoHome);
}
afterEach(() => {
  if (originalIsTTY) Object.defineProperty(process.stdin, "isTTY", originalIsTTY);
  else delete (process.stdin as { isTTY?: boolean }).isTTY;
  for (const value of homes.splice(0)) rmSync(value, { recursive: true, force: true });
});

describe("AuthorizationAuditWriter v2", () => {
  it("requires explicit initialization and preserves a rotated chain across restart", async () => {
    const paseoHome = home();
    const missing = new AuthorizationAuditWriter(
      join(paseoHome, "audit", "authorization.jsonl"),
      Buffer.alloc(32),
    );
    await expect(missing.initialize()).rejects.toThrow();

    await initialize(paseoHome);
    const writer = new AuthorizationAuditWriter(
      join(paseoHome, "audit", "authorization.jsonl"),
      auditKey(paseoHome),
      () => new Date("2026-07-25T12:00:00.000Z"),
      1_024,
    );
    await writer.initialize();
    for (let index = 0; index < 5; index += 1) {
      await writer.appendDecision({
        request: request(index),
        requestDigest: ZERO,
        envelope: null,
        decision: decision(),
        durable: false,
      });
    }
    const expectedHead = writer.getHead();
    await writer.close();
    const directory = join(paseoHome, "audit", "authorization-v2");
    expect(readdirSync(directory).some((name) => name.endsWith(".seal.json"))).toBe(true);
    for (const name of readdirSync(directory).filter(
      (value) => value.includes(".jsonl") && value !== "authorization.active.jsonl",
    )) {
      expect(statSync(join(directory, name)).mode & 0o777).toBe(0o400);
    }
    const restarted = new AuthorizationAuditWriter(
      join(paseoHome, "audit", "authorization.jsonl"),
      auditKey(paseoHome),
      () => new Date("2026-07-25T12:00:00.000Z"),
      1_024,
    );
    await restarted.initialize();
    expect(restarted.getHead()).toEqual(expectedHead);
    await restarted.close();
  });

  it("refuses a modified active segment", async () => {
    const paseoHome = home();
    await initialize(paseoHome);
    const path = join(paseoHome, "audit", "authorization-v2", "authorization.active.jsonl");
    const original = readFileSync(path);
    writeFileSync(path, Buffer.concat([original, Buffer.from("tampered\n")]), { mode: 0o600 });
    const writer = new AuthorizationAuditWriter(
      join(paseoHome, "audit", "authorization.jsonl"),
      auditKey(paseoHome),
    );
    await expect(writer.initialize()).rejects.toThrow();
  });

  it.each([
    "rotation.intent",
    "rotation.data",
    "rotation.seal",
    "rotation.index",
    "rotation.active",
  ])(
    "resumes an interrupted %s transaction without duplicating sequence numbers",
    async (point) => {
      const paseoHome = home();
      await initialize(paseoHome);
      let injected = false;
      const writer = new AuthorizationAuditWriter(
        join(paseoHome, "audit", "authorization.jsonl"),
        auditKey(paseoHome),
        () => new Date("2026-07-25T12:00:00.000Z"),
        1_500,
        (candidate) => {
          if (!injected && candidate === point) {
            injected = true;
            throw new Error(`injected ${point}`);
          }
        },
      );
      await writer.initialize();
      await writer.appendDecision({
        request: request(1),
        requestDigest: ZERO,
        envelope: null,
        decision: decision(),
        durable: false,
      });
      const priorHead = writer.getHead();
      await expect(
        writer.appendDecision({
          request: request(2),
          requestDigest: ZERO,
          envelope: null,
          decision: decision(),
          durable: false,
        }),
      ).rejects.toThrow(`injected ${point}`);
      await writer.close();
      const restarted = new AuthorizationAuditWriter(
        join(paseoHome, "audit", "authorization.jsonl"),
        auditKey(paseoHome),
      );
      await restarted.initialize();
      expect(restarted.getHead()).toEqual({
        ...priorHead,
        segment: priorHead.segment + 1,
      });
      await restarted.appendDecision({
        request: request(2),
        requestDigest: ZERO,
        envelope: null,
        decision: decision(),
        durable: false,
      });
      expect(restarted.getHead().sequence).toBe(priorHead.sequence + 1);
      await restarted.close();
    },
  );

  it("recovers a corrupt active tail only with exact human confirmation", async () => {
    const paseoHome = home();
    await initialize(paseoHome);
    const path = join(paseoHome, "audit", "authorization-v2", "authorization.active.jsonl");
    const writer = new AuthorizationAuditWriter(
      join(paseoHome, "audit", "authorization.jsonl"),
      auditKey(paseoHome),
    );
    await writer.initialize();
    await writer.appendDecision({
      request: request(1),
      requestDigest: ZERO,
      envelope: null,
      decision: decision(),
      durable: false,
    });
    const head = writer.getHead();
    await writer.close();
    writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from("{broken\n")]), {
      mode: 0o600,
    });
    const corruptSha256 = auditSha256(readFileSync(path));
    await expect(
      recoverAuthorizationAudit({
        paseoHome,
        corruptFileSha256: corruptSha256,
        confirmedSha256: ZERO,
        lastVerifiedSequence: head.sequence,
        lastVerifiedRecordHash: head.recordHash,
      }),
    ).rejects.toThrow("re-entered exactly");
    const recovered = await recoverAuthorizationAudit({
      paseoHome,
      corruptFileSha256: corruptSha256,
      confirmedSha256: corruptSha256,
      lastVerifiedSequence: head.sequence,
      lastVerifiedRecordHash: head.recordHash,
    });
    expect(readFileSync(recovered.corruptPath, "utf8")).toContain("{broken\n");
    await expect(verifyAuthorizationAudit(paseoHome)).resolves.toMatchObject({
      head: {
        segment: 2,
        sequence: head.sequence,
        recordHash: head.recordHash,
      },
    });
  });
});
