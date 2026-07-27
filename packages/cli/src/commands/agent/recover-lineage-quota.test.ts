import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { loadOrCreateDaemonKeyPair } from "../../../../server/src/server/daemon-keypair.js";
import { recoverLineageQuota } from "../../../../server/src/server/agent/authorization/lineage-quota-recovery.js";

const EPOCH = "11111111-1111-4111-8111-111111111111";
const STATE = `${JSON.stringify({
  version: "paseo-lineage-quota-v1",
  blocked: false,
  blockedRootQuotaEpochIds: [],
  epochs: {},
})}\n`;

const originalIsTTY = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");

function setIsTTY(value: boolean): void {
  Object.defineProperty(process.stdin, "isTTY", { configurable: true, value });
}
async function fixture() {
  const paseoHome = await mkdtemp(join(tmpdir(), "paseo-quota-recovery-"));
  await mkdir(join(paseoHome, "state"), { mode: 0o700 });
  await mkdir(join(paseoHome, "agents", "project"), { recursive: true, mode: 0o700 });
  await writeFile(join(paseoHome, "state", "authorization-lineage-quotas.json"), STATE, {
    mode: 0o600,
  });
  await writeFile(
    join(paseoHome, "agents", "project", "agent.json"),
    `${JSON.stringify({
      id: "agent",
      provider: "omp",
      rootQuotaEpochId: EPOCH,
      cwd: "/workspace",
      createdAt: "2026-07-26T00:00:00.000Z",
      updatedAt: "2026-07-26T00:00:00.000Z",
      labels: {},
      lastStatus: "closed",
      config: {},
      persistence: null,
    })}\n`,
    { mode: 0o600 },
  );
  await loadOrCreateDaemonKeyPair(paseoHome);
  return paseoHome;
}

afterEach(() => {
  if (originalIsTTY) Object.defineProperty(process.stdin, "isTTY", originalIsTTY);
  else delete (process.stdin as { isTTY?: boolean }).isTTY;
});
describe.skipIf(process.platform === "win32")("lineage quota recovery", () => {
  it("requires a real TTY", async () => {
    const paseoHome = await fixture();
    setIsTTY(false);
    await expect(
      recoverLineageQuota({
        paseoHome,
        corruptSha256: "0".repeat(64),
        confirmedSha256: "0".repeat(64),
      }),
    ).rejects.toThrow("real TTY");
  });

  it("preserves the input, seals a receipt, and blocks persisted root epochs", async () => {
    const paseoHome = await fixture();
    const corruptSha256 = createHash("sha256").update(STATE).digest("hex");
    setIsTTY(true);
    const result = await recoverLineageQuota({
      paseoHome,
      corruptSha256,
      confirmedSha256: corruptSha256,
    });
    expect(await readFile(result.corruptCopyPath, "utf8")).toBe(STATE);
    expect((await stat(result.corruptCopyPath)).mode & 0o777).toBe(0o600);
    const receipt = JSON.parse(await readFile(result.receiptPath, "utf8"));
    expect(receipt).toMatchObject({ corruptSha256, blockedRootQuotaEpochIds: [EPOCH] });
    expect(receipt.seal).toMatch(/^[a-f0-9]{64}$/);
    const replacement = JSON.parse(
      await readFile(join(paseoHome, "state", "authorization-lineage-quotas.json"), "utf8"),
    );
    expect(replacement).toEqual({
      version: "paseo-lineage-quota-v1",
      blocked: false,
      blockedRootQuotaEpochIds: [EPOCH],
      epochs: {},
    });
  });
});
