import { createHash, createPublicKey, verify } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { join } from "node:path";
import { execFile } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { z } from "zod";

import { OmpContainmentDeniedError } from "./attestation.js";

const execFileAsync = promisify(execFile);
const HEX = /^[a-f0-9]{64}$/;
const SIGNATURE_DOMAIN = Buffer.from("paseo-loopback-lease-receipt-v2\0", "utf8");
const RECEIPT_PROTOCOL = "paseo-session-loopback-lease-receipt-v2";
const REGISTRY_PROTOCOL = "paseo-loopback-lease-registry-v1";
const PUBLIC_KEY_RELATIVE_PATH = "state/containment/lease-receipt-public-key.spki";
const REGISTRY_RELATIVE_PATH = "state/containment/loopback-leases/registry.json";
const RECEIPT_STARTUP_TIMEOUT_MS = 5_000;
const RECEIPT_MAX_BYTES = 64 * 1024;
const PUBLIC_KEY_MAX_BYTES = 1024;
const REGISTRY_MAX_BYTES = 8 * 1024 * 1024;
const RECEIPT_MAX_AGE_MS = 30_000;
const CLOCK_SKEW_MS = 2_000;
const replayedReceiptDigests = new Set<string>();

const ProcessIdentitySchema = z
  .object({
    bootSessionId: z.string().min(1),
    pid: z.number().int().positive(),
    startIdentity: z.string().min(1),
  })
  .strict();

const LeaseRegistryEntrySchema = z
  .object({
    leaseId: z.string().uuid(),
    authorizationSessionId: z.string().min(1),
    agentId: z.string().min(1),
    backend: z.enum(["macos-seatbelt-pf", "linux-private-namespace"]),
    ports: z.array(z.number().int().min(1024).max(65535)).length(16),
    state: z.enum(["pending", "active"]),
    generation: z.number().int().positive(),
    process: ProcessIdentitySchema,
    controlDigest: z.string().regex(HEX),
  })
  .strict();

const LeaseRegistrySchema = z
  .object({
    protocol: z.literal(REGISTRY_PROTOCOL),
    generation: z.number().int().nonnegative(),
    leases: z.array(LeaseRegistryEntrySchema),
  })
  .strict();

const LeaseReceiptSchema = z
  .object({
    protocol: z.literal(RECEIPT_PROTOCOL),
    keyId: z.string().regex(HEX),
    authorizationSessionId: z.string().min(1),
    agentId: z.string().min(1),
    leaseId: z.string().uuid(),
    backend: z.enum(["macos-seatbelt-pf", "linux-private-namespace"]),
    ports: z.array(z.number().int().min(1024).max(65535)).length(16),
    supervisorPid: z.number().int().positive(),
    supervisorStartIdentity: z.string().min(1),
    leaseGeneration: z.number().int().positive(),
    leaseDigest: z.string().regex(HEX),
    controlDigest: z.string().regex(HEX),
    registryDigest: z.string().regex(HEX),
    issuedAt: z.string().datetime(),
    receiptPublicKeySha256: z.string().regex(HEX),
    signature: z.string().min(1),
  })
  .strict();

export interface VerifiedLoopbackLease {
  protocol: typeof RECEIPT_PROTOCOL;
  receiptSha256: string;
  keyId: string;
  authorizationSessionId: string;
  leaseId: string;
  backend: "macos-seatbelt-pf" | "linux-private-namespace";
  ports: number[];
  supervisorPid: number;
  supervisorStartIdentity: string;
  leaseGeneration: number;
  leaseDigest: string;
  loopbackControlSha256: string;
}

export interface VerifyLeaseReceiptInput {
  paseoHome: string;
  receiptPath: string;
  authorizationSessionId: string;
  agentId: string;
  supervisorPid: number;
  platform?: NodeJS.Platform;
  now?: () => Date;
  startupTimeoutMs?: number;
  markConsumed?: boolean;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
      .join(",")}}`;
  }
  throw new OmpContainmentDeniedError("loopback receipt contains a non-JSON value");
}

function sha256(value: Uint8Array | string): string {
  return createHash("sha256").update(value).digest("hex");
}

function isMissing(error: unknown): boolean {
  return error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT";
}

async function readOwnedRegularFile(
  path: string,
  mode: number,
  maxBytes: number,
  label: string,
): Promise<Buffer> {
  const metadata = await lstat(path);
  if (
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    (await realpath(path)) !== path ||
    (typeof process.getuid === "function" && metadata.uid !== process.getuid()) ||
    (metadata.mode & 0o777) !== mode ||
    metadata.size <= 0 ||
    metadata.size > maxBytes
  ) {
    throw new OmpContainmentDeniedError(`${label} ownership, mode, or shape is invalid`);
  }
  return readFile(path);
}

async function waitForReceipt(path: string, timeoutMs: number): Promise<Buffer> {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    try {
      return await readOwnedRegularFile(path, 0o400, RECEIPT_MAX_BYTES, "loopback receipt");
    } catch (error) {
      if (!isMissing(error) || Date.now() >= deadline) throw error;
      await delay(10);
    }
  }
}

async function currentProcessIdentity(
  pid: number,
  platform: NodeJS.Platform,
): Promise<{
  bootSessionId: string;
  startIdentity: string;
}> {
  if (platform === "linux") {
    const [bootSessionId, stat] = await Promise.all([
      readFile("/proc/sys/kernel/random/boot_id", "ascii"),
      readFile(`/proc/${pid}/stat`, "ascii"),
    ]);
    const fields = stat.trim().split(/\s+/);
    if (!fields[21])
      throw new OmpContainmentDeniedError("supervisor start identity is unavailable");
    return { bootSessionId: bootSessionId.trim(), startIdentity: fields[21] };
  }
  if (platform === "darwin") {
    const [{ stdout: bootTime }, { stdout: processStart }] = await Promise.all([
      execFileAsync("/usr/sbin/sysctl", ["-n", "kern.boottime"]),
      execFileAsync("/bin/ps", ["-o", "lstart=", "-p", String(pid)]),
    ]);
    if (!bootTime.trim() || !processStart.trim()) {
      throw new OmpContainmentDeniedError("supervisor process identity is unavailable");
    }
    return {
      bootSessionId: sha256(bootTime.trim()),
      startIdentity: sha256(processStart.trim()),
    };
  }
  throw new OmpContainmentDeniedError("loopback receipt platform is unsupported");
}

function assertUniquePorts(ports: readonly number[]): void {
  if (new Set(ports).size !== 16) {
    throw new OmpContainmentDeniedError("loopback receipt ports are not unique");
  }
}

// eslint-disable-next-line complexity
export async function verifyLeaseReceipt(
  input: VerifyLeaseReceiptInput,
): Promise<VerifiedLoopbackLease> {
  const platform = input.platform ?? process.platform;
  const receiptBytes = await waitForReceipt(
    input.receiptPath,
    input.startupTimeoutMs ?? RECEIPT_STARTUP_TIMEOUT_MS,
  );
  let receipt: z.infer<typeof LeaseReceiptSchema>;
  try {
    receipt = LeaseReceiptSchema.parse(JSON.parse(receiptBytes.toString("utf8")));
  } catch {
    throw new OmpContainmentDeniedError("loopback receipt is malformed");
  }
  assertUniquePorts(receipt.ports);

  const publicKeyBytes = await readOwnedRegularFile(
    join(input.paseoHome, PUBLIC_KEY_RELATIVE_PATH),
    0o444,
    PUBLIC_KEY_MAX_BYTES,
    "loopback receipt public key",
  );
  if (
    sha256(publicKeyBytes) !== receipt.keyId ||
    receipt.receiptPublicKeySha256 !== receipt.keyId
  ) {
    throw new OmpContainmentDeniedError("loopback receipt public key identity changed");
  }
  const { signature, ...unsigned } = receipt;
  let signatureValid = false;
  try {
    const publicKey = createPublicKey({ key: publicKeyBytes, format: "der", type: "spki" });
    signatureValid = verify(
      null,
      Buffer.concat([SIGNATURE_DOMAIN, Buffer.from(canonicalJson(unsigned), "utf8")]),
      publicKey,
      Buffer.from(signature, "base64"),
    );
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    throw new OmpContainmentDeniedError("loopback receipt Ed25519 signature is invalid");
  }

  const now = (input.now ?? (() => new Date()))().getTime();
  const issuedAt = Date.parse(receipt.issuedAt);
  if (issuedAt > now + CLOCK_SKEW_MS || now - issuedAt > RECEIPT_MAX_AGE_MS) {
    throw new OmpContainmentDeniedError("loopback receipt age is invalid");
  }
  const expectedBackend = platform === "darwin" ? "macos-seatbelt-pf" : "linux-private-namespace";
  if (
    receipt.authorizationSessionId !== input.authorizationSessionId ||
    receipt.agentId !== input.agentId ||
    receipt.backend !== expectedBackend ||
    receipt.supervisorPid !== input.supervisorPid
  ) {
    throw new OmpContainmentDeniedError("loopback receipt launch identity is invalid");
  }

  const registryBytes = await readOwnedRegularFile(
    join(input.paseoHome, REGISTRY_RELATIVE_PATH),
    0o600,
    REGISTRY_MAX_BYTES,
    "loopback lease registry",
  );
  let registry: z.infer<typeof LeaseRegistrySchema>;
  try {
    registry = LeaseRegistrySchema.parse(JSON.parse(registryBytes.toString("utf8")));
  } catch {
    throw new OmpContainmentDeniedError("loopback lease registry is malformed");
  }
  const matches = registry.leases.filter((lease) => lease.leaseId === receipt.leaseId);
  if (matches.length !== 1) {
    throw new OmpContainmentDeniedError("loopback receipt lease is not active");
  }
  const lease = matches[0];
  const processIdentity = await currentProcessIdentity(input.supervisorPid, platform);
  if (
    lease.state !== "active" ||
    lease.authorizationSessionId !== input.authorizationSessionId ||
    lease.agentId !== input.agentId ||
    lease.backend !== receipt.backend ||
    lease.generation !== receipt.leaseGeneration ||
    lease.process.pid !== input.supervisorPid ||
    lease.process.startIdentity !== receipt.supervisorStartIdentity ||
    lease.process.startIdentity !== processIdentity.startIdentity ||
    lease.process.bootSessionId !== processIdentity.bootSessionId ||
    canonicalJson(lease.ports) !== canonicalJson(receipt.ports) ||
    sha256(canonicalJson(lease)) !== receipt.leaseDigest ||
    sha256(canonicalJson(registry)) !== receipt.registryDigest ||
    lease.controlDigest !== receipt.controlDigest ||
    registry.generation < lease.generation
  ) {
    throw new OmpContainmentDeniedError("loopback receipt does not match the active lease");
  }

  const receiptSha256 = sha256(receiptBytes);
  if (replayedReceiptDigests.has(receiptSha256)) {
    throw new OmpContainmentDeniedError("loopback receipt was replayed");
  }
  if (input.markConsumed !== false) replayedReceiptDigests.add(receiptSha256);

  return {
    protocol: RECEIPT_PROTOCOL,
    receiptSha256,
    keyId: receipt.keyId,
    authorizationSessionId: receipt.authorizationSessionId,
    leaseId: receipt.leaseId,
    backend: receipt.backend,
    ports: receipt.ports,
    supervisorPid: receipt.supervisorPid,
    supervisorStartIdentity: receipt.supervisorStartIdentity,
    leaseGeneration: receipt.leaseGeneration,
    leaseDigest: receipt.leaseDigest,
    loopbackControlSha256: lease.controlDigest,
  };
}

export function clearLeaseReceiptReplayStateForTests(): void {
  replayedReceiptDigests.clear();
}
