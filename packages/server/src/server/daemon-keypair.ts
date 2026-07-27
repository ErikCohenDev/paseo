import { existsSync, lstatSync, readFileSync } from "node:fs";
import { createPrivateKey, createPublicKey } from "node:crypto";
import path from "node:path";
import { z } from "zod";
import type pino from "pino";

import {
  generateKeyPair,
  exportPublicKey,
  exportSecretKey,
  importPublicKey,
  importSecretKey,
  type KeyPair,
} from "@getpaseo/relay/e2ee";
import { ensurePrivateFile, writePrivateFileAtomicSync } from "./private-files.js";

const KeyPairSchema = z
  .object({
    v: z.literal(2),
    publicKeyB64: z.string().min(1),
    secretKeyB64: z.string().min(1),
  })
  .strict();

type StoredKeyPair = z.infer<typeof KeyPairSchema>;

const KEYPAIR_FILENAME = "daemon-keypair.json";

export interface DaemonKeyPairBundle {
  keyPair: KeyPair;
  publicKeyB64: string;
}

function assertPrivatePath(pathname: string, kind: "directory" | "file", mode: number): void {
  if (typeof process.getuid !== "function") throw new Error("Daemon key validation requires Unix");
  const metadata = lstatSync(pathname);
  if (metadata.isSymbolicLink()) throw new Error(`${pathname} must not be a symbolic link`);
  if (kind === "directory" ? !metadata.isDirectory() : !metadata.isFile()) {
    throw new Error(`${pathname} must be a regular ${kind}`);
  }
  if (metadata.uid !== process.getuid()) throw new Error(`${pathname} has an unexpected owner`);
  if ((metadata.mode & 0o777) !== mode) {
    throw new Error(`${pathname} must have mode ${mode.toString(8)}`);
  }
}

function assertCanonicalKeyPair(keyPair: KeyPair): void {
  const pkcs8Prefix = Buffer.from("302e020100300506032b656e04220420", "hex");
  const privateKey = createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(keyPair.secretKey)]),
    format: "der",
    type: "pkcs8",
  });
  const derived = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const derivedRaw = new Uint8Array(
    derived.subarray(derived.byteLength - keyPair.publicKey.byteLength),
  );
  if (
    derivedRaw.byteLength !== keyPair.publicKey.byteLength ||
    !derivedRaw.every((byte, index) => byte === keyPair.publicKey[index])
  ) {
    throw new Error("Daemon keypair public key does not match its secret key");
  }
}

export function validateDaemonKeyPairBytes(raw: Uint8Array): DaemonKeyPairBundle {
  const parsed = KeyPairSchema.parse(JSON.parse(Buffer.from(raw).toString("utf8")));
  const keyPair = {
    publicKey: importPublicKey(parsed.publicKeyB64),
    secretKey: importSecretKey(parsed.secretKeyB64),
  };
  assertCanonicalKeyPair(keyPair);
  return { keyPair, publicKeyB64: exportPublicKey(keyPair.publicKey) };
}

export function loadDaemonKeyPair(paseoHome: string): DaemonKeyPairBundle {
  const filePath = path.join(paseoHome, KEYPAIR_FILENAME);
  assertPrivatePath(paseoHome, "directory", 0o700);
  assertPrivatePath(filePath, "file", 0o600);
  return validateDaemonKeyPairBytes(readFileSync(filePath));
}

export async function loadOrCreateDaemonKeyPair(
  paseoHome: string,
  logger?: pino.Logger,
): Promise<DaemonKeyPairBundle> {
  const log = logger?.child({ module: "daemon-keypair" });
  const filePath = path.join(paseoHome, KEYPAIR_FILENAME);

  if (existsSync(filePath)) {
    try {
      ensurePrivateFile(filePath);
      const raw = readFileSync(filePath, "utf8");
      const parsed = KeyPairSchema.parse(JSON.parse(raw));

      const publicKey = importPublicKey(parsed.publicKeyB64);
      const secretKey = importSecretKey(parsed.secretKeyB64);
      const publicKeyB64 = exportPublicKey(publicKey);

      log?.info({ filePath }, "Loaded daemon keypair");
      return { keyPair: { publicKey, secretKey }, publicKeyB64 };
    } catch (error) {
      log?.warn({ err: error, filePath }, "Failed to load daemon keypair, regenerating");
    }
  }

  const keyPair = generateKeyPair();
  const publicKeyB64 = exportPublicKey(keyPair.publicKey);
  const secretKeyB64 = exportSecretKey(keyPair.secretKey);

  const payload: StoredKeyPair = {
    v: 2,
    publicKeyB64,
    secretKeyB64,
  };

  writePrivateFileAtomicSync(filePath, JSON.stringify(payload, null, 2) + "\n");
  log?.info({ filePath }, "Saved daemon keypair");

  return { keyPair, publicKeyB64 };
}
