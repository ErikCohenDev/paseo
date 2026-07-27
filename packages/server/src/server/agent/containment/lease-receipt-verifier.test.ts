import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { verifyLeaseReceipt } from "./lease-receipt-verifier.js";

const SIGNATURE_DOMAIN = Buffer.from("paseo-loopback-lease-receipt-v2\0", "utf8");

function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(",")}}`;
}

function sha256(value: Uint8Array | string): string {
  return createHash("sha256").update(value).digest("hex");
}

function currentProcessIdentity(): { bootSessionId: string; startIdentity: string } {
  if (process.platform === "linux") {
    const bootSessionId = execFileSync("/bin/cat", ["/proc/sys/kernel/random/boot_id"], {
      encoding: "utf8",
    }).trim();
    const stat = execFileSync("/bin/cat", [`/proc/${process.pid}/stat`], {
      encoding: "utf8",
    });
    const startIdentity = stat.trim().split(/\s+/)[21];
    if (!startIdentity) throw new Error("missing Linux process start identity");
    return { bootSessionId, startIdentity };
  }
  const bootTime = execFileSync("/usr/sbin/sysctl", ["-n", "kern.boottime"], {
    encoding: "utf8",
  }).trim();
  const processStart = execFileSync("/bin/ps", ["-o", "lstart=", "-p", String(process.pid)], {
    encoding: "utf8",
  }).trim();
  return { bootSessionId: sha256(bootTime), startIdentity: sha256(processStart) };
}

describe("Ed25519 loopback lease receipt verification", () => {
  let root: string;

  beforeEach(() => {
    root = realpathSync(mkdtempSync(join(tmpdir(), "paseo-lease-verifier-")));
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  test("accepts a launcher receipt bound to a distinct authorization session and agent", async () => {
    const paseoHome = join(root, ".paseo");
    const containmentDir = join(paseoHome, "state", "containment");
    const registryDir = join(containmentDir, "loopback-leases");
    const receiptPath = join(root, "loopback-lease-receipt.json");
    mkdirSync(registryDir, { recursive: true, mode: 0o700 });

    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const publicKeyBytes = publicKey.export({ format: "der", type: "spki" });
    const publicKeyPath = join(containmentDir, "lease-receipt-public-key.spki");
    writeFileSync(publicKeyPath, publicKeyBytes, { mode: 0o444 });
    chmodSync(publicKeyPath, 0o444);

    const processIdentity = currentProcessIdentity();
    const ports = Array.from({ length: 16 }, (_, index) => 30_000 + index);
    const backend = process.platform === "darwin" ? "macos-seatbelt-pf" : "linux-private-namespace";
    const controlDigest = sha256("control");
    const lease = {
      leaseId: "11111111-1111-4111-8111-111111111111",
      authorizationSessionId: "authorization-session-1",
      agentId: "agent-1",
      backend,
      ports,
      state: "active",
      generation: 1,
      process: {
        bootSessionId: processIdentity.bootSessionId,
        pid: process.pid,
        startIdentity: processIdentity.startIdentity,
      },
      controlDigest,
    };
    const registry = {
      protocol: "paseo-loopback-lease-registry-v1",
      generation: 1,
      leases: [lease],
    };
    const registryPath = join(registryDir, "registry.json");
    writeFileSync(registryPath, `${canonicalJson(registry)}\n`, { mode: 0o600 });
    chmodSync(registryPath, 0o600);

    const keyId = sha256(publicKeyBytes);
    const unsigned = {
      protocol: "paseo-session-loopback-lease-receipt-v2",
      keyId,
      authorizationSessionId: lease.authorizationSessionId,
      agentId: lease.agentId,
      leaseId: lease.leaseId,
      backend,
      ports,
      supervisorPid: process.pid,
      supervisorStartIdentity: processIdentity.startIdentity,
      leaseGeneration: 1,
      leaseDigest: sha256(canonicalJson(lease)),
      controlDigest,
      registryDigest: sha256(canonicalJson(registry)),
      issuedAt: new Date().toISOString(),
      receiptPublicKeySha256: keyId,
    };
    const signature = sign(
      null,
      Buffer.concat([SIGNATURE_DOMAIN, Buffer.from(canonicalJson(unsigned), "utf8")]),
      privateKey,
    ).toString("base64");
    writeFileSync(receiptPath, `${canonicalJson({ ...unsigned, signature })}\n`, { mode: 0o400 });
    chmodSync(receiptPath, 0o400);

    await expect(
      verifyLeaseReceipt({
        paseoHome,
        receiptPath,
        authorizationSessionId: lease.authorizationSessionId,
        agentId: lease.agentId,
        supervisorPid: process.pid,
        markConsumed: false,
      }),
    ).resolves.toMatchObject({
      protocol: "paseo-session-loopback-lease-receipt-v2",
      keyId,
      authorizationSessionId: lease.authorizationSessionId,
      loopbackControlSha256: controlDigest,
    });

    chmodSync(receiptPath, 0o600);
    writeFileSync(
      receiptPath,
      `${canonicalJson({ ...unsigned, signature: Buffer.alloc(64).toString("base64") })}\n`,
      { mode: 0o400 },
    );
    chmodSync(receiptPath, 0o400);
    await expect(
      verifyLeaseReceipt({
        paseoHome,
        receiptPath,
        authorizationSessionId: lease.authorizationSessionId,
        agentId: lease.agentId,
        supervisorPid: process.pid,
        markConsumed: false,
      }),
    ).rejects.toThrow("Ed25519 signature is invalid");
  });
});
