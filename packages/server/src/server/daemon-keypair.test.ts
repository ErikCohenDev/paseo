import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, test } from "vitest";

import { loadDaemonKeyPair, loadOrCreateDaemonKeyPair } from "./daemon-keypair.js";
import { PRIVATE_FILE_MODE } from "./private-files.js";

const MODE_MASK = 0o777;
const PERMISSIVE_FILE_MODE = 0o644;

function createTempHome(): string {
  return mkdtempSync(path.join(tmpdir(), "paseo-keypair-"));
}

function modeOf(filePath: string): number {
  return statSync(filePath).mode & MODE_MASK;
}

describe.skipIf(process.platform === "win32")("daemon keypair file permissions", () => {
  test("creates daemon-keypair.json with private permissions", async () => {
    const home = createTempHome();
    try {
      await loadOrCreateDaemonKeyPair(home);

      expect(modeOf(path.join(home, "daemon-keypair.json"))).toBe(PRIVATE_FILE_MODE);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  test("repairs existing daemon-keypair.json permissions when loading", async () => {
    const home = createTempHome();
    const keypairPath = path.join(home, "daemon-keypair.json");
    try {
      const created = await loadOrCreateDaemonKeyPair(home);
      chmodSync(keypairPath, PERMISSIVE_FILE_MODE);

      const loaded = await loadOrCreateDaemonKeyPair(home);

      expect(loaded.publicKeyB64).toBe(created.publicKeyB64);
      expect(modeOf(keypairPath)).toBe(PRIVATE_FILE_MODE);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  test("read-only loading validates the canonical pair without rewriting it", async () => {
    const home = createTempHome();
    const otherHome = createTempHome();
    const keypairPath = path.join(home, "daemon-keypair.json");
    try {
      await loadOrCreateDaemonKeyPair(home);
      await loadOrCreateDaemonKeyPair(otherHome);
      const before = readFileSync(keypairPath);
      expect(loadDaemonKeyPair(home).publicKeyB64).toBe(JSON.parse(before.toString()).publicKeyB64);
      expect(readFileSync(keypairPath)).toEqual(before);

      const own = JSON.parse(before.toString());
      const other = JSON.parse(readFileSync(path.join(otherHome, "daemon-keypair.json"), "utf8"));
      writeFileSync(keypairPath, JSON.stringify({ ...own, publicKeyB64: other.publicKeyB64 }), {
        mode: PRIVATE_FILE_MODE,
      });
      expect(() => loadDaemonKeyPair(home)).toThrow("does not match");
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(otherHome, { recursive: true, force: true });
    }
  });
});
