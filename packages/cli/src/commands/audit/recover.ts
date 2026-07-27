import { stdin, stdout } from "node:process";
import { createInterface } from "node:readline/promises";

import { recoverAuthorizationAudit } from "@getpaseo/server";
import { resolveLocalDaemonState } from "../daemon/local-daemon.js";

export async function runAuditRecoverCommand(
  corruptSha256: string,
  lastSequence: string,
  lastRecordHash: string,
  options: { home?: string },
): Promise<void> {
  if (!stdin.isTTY || !stdout.isTTY)
    throw new Error("Authorization audit recovery requires an interactive TTY");
  const local = resolveLocalDaemonState({ home: options.home });
  if (local.running) throw new Error(`Stop the Paseo daemon (PID ${local.pidInfo?.pid}) first`);
  const parsedSequence = Number(lastSequence);
  if (!Number.isSafeInteger(parsedSequence) || parsedSequence < 0)
    throw new Error("Last sequence must be a non-negative integer");
  const prompt = createInterface({ input: stdin, output: stdout });
  let confirmedSha256: string;
  try {
    confirmedSha256 = await prompt.question(
      `Re-enter the full corrupt audit SHA-256 (${corruptSha256}): `,
    );
  } finally {
    prompt.close();
  }
  const result = await recoverAuthorizationAudit({
    paseoHome: local.home,
    corruptFileSha256: corruptSha256,
    confirmedSha256,
    lastVerifiedSequence: parsedSequence,
    lastVerifiedRecordHash: lastRecordHash,
  });
  stdout.write(
    `Authorization audit recovered.\nCorrupt file: ${result.corruptPath}\nReceipt: ${result.receiptPath}\n`,
  );
}
