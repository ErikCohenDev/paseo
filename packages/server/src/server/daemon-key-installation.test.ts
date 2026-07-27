import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import {
  initializeDaemonKeyInstallation,
  loadDaemonKeyInstallation,
} from "./daemon-key-installation.js";
import { loadDaemonKeyPair, loadOrCreateDaemonKeyPair } from "./daemon-keypair.js";

const homes: string[] = [];
const originalIsTTY = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
function home(): string {
  const value = mkdtempSync(join(tmpdir(), "paseo-key-installation-"));
  homes.push(value);
  chmodSync(value, 0o700);
  return value;
}
function tty(value: boolean): void {
  Object.defineProperty(process.stdin, "isTTY", { configurable: true, value });
}
afterEach(() => {
  if (originalIsTTY) Object.defineProperty(process.stdin, "isTTY", originalIsTTY);
  else delete (process.stdin as { isTTY?: boolean }).isTTY;
  for (const value of homes.splice(0)) rmSync(value, { recursive: true, force: true });
});

describe("daemon key installation", () => {
  it("creates one private key and an idempotent sealed receipt", async () => {
    const paseoHome = home();
    tty(true);
    const first = await initializeDaemonKeyInstallation(paseoHome);
    const keyBefore = readFileSync(join(paseoHome, "daemon-keypair.json"));
    const second = await initializeDaemonKeyInstallation(paseoHome);
    expect(second).toEqual(first);
    expect(readFileSync(join(paseoHome, "daemon-keypair.json"))).toEqual(keyBefore);
    expect(first.initializationMode).toBe("create");
    expect(statSync(join(paseoHome, "daemon-keypair.json")).mode & 0o777).toBe(0o600);
    expect(statSync(join(paseoHome, "state")).mode & 0o777).toBe(0o700);
    expect(loadDaemonKeyInstallation(paseoHome)).toEqual(first);
  });

  it("refuses non-interactive initialization and legacy state without its key", async () => {
    const paseoHome = home();
    tty(false);
    await expect(initializeDaemonKeyInstallation(paseoHome)).rejects.toThrow("real TTY");
    tty(true);
    const auditDirectory = join(paseoHome, "audit");
    mkdirSync(auditDirectory, { mode: 0o700 });
    writeFileSync(join(auditDirectory, "authorization.jsonl"), "legacy\n", { mode: 0o600 });
    await expect(initializeDaemonKeyInstallation(paseoHome)).rejects.toThrow("legacy audit");
  });
  it("adopts an existing canonical daemon key without rewriting it", async () => {
    const paseoHome = home();
    tty(true);
    await loadOrCreateDaemonKeyPair(paseoHome);
    const before = readFileSync(join(paseoHome, "daemon-keypair.json"));
    const receipt = await initializeDaemonKeyInstallation(paseoHome);
    expect(receipt.initializationMode).toBe("adopt");
    expect(readFileSync(join(paseoHome, "daemon-keypair.json"))).toEqual(before);
  });

  it("fails closed for modified receipt and key material", async () => {
    const paseoHome = home();
    tty(true);
    await initializeDaemonKeyInstallation(paseoHome);
    const receiptPath = join(paseoHome, "state", "daemon-key-installation.json");
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8")) as Record<string, unknown>;
    receipt.initializationMode = "adopt";
    writeFileSync(receiptPath, `${JSON.stringify(receipt)}\n`, { mode: 0o600 });
    expect(() => loadDaemonKeyInstallation(paseoHome)).toThrow("seal is invalid");
    const keyPath = join(paseoHome, "daemon-keypair.json");
    writeFileSync(keyPath, "{}\n", { mode: 0o600 });
    expect(() => loadDaemonKeyPair(paseoHome)).toThrow();
  });
});
