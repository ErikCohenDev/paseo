import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";

import { recoverLineageQuota } from "@getpaseo/server";
import { resolveLocalDaemonState } from "../daemon/local-daemon.js";

export async function runRecoverLineageQuotaCommand(corruptSha256: string): Promise<void> {
  if (!stdin.isTTY || !stdout.isTTY) {
    throw new Error("Lineage quota recovery requires an interactive TTY");
  }
  const local = resolveLocalDaemonState();
  if (local.running) throw new Error(`Stop the Paseo daemon (PID ${local.pidInfo?.pid}) first`);

  const prompt = createInterface({ input: stdin, output: stdout });
  let confirmedSha256: string;
  try {
    confirmedSha256 = await prompt.question(
      `Re-enter the full corrupt lineage quota SHA-256 (${corruptSha256}): `,
    );
  } finally {
    prompt.close();
  }
  const result = await recoverLineageQuota({
    paseoHome: local.home,
    corruptSha256,
    confirmedSha256,
  });
  stdout.write(
    `Recovered lineage quota state; blocked ${result.blockedRootQuotaEpochIds.length} persisted root epoch(s).\n` +
      `Corrupt copy: ${result.corruptCopyPath}\n` +
      `Receipt: ${result.receiptPath}\n`,
  );
}
