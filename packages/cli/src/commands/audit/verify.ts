import { stdout } from "node:process";

import { verifyAuthorizationAudit } from "@getpaseo/server";
import { resolveLocalDaemonState } from "../daemon/local-daemon.js";

export async function runAuditVerifyCommand(options: {
  home?: string;
  format?: string;
}): Promise<void> {
  const local = resolveLocalDaemonState({ home: options.home });
  const result = await verifyAuthorizationAudit(local.home);
  if (options.format === "json") {
    stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }
  stdout.write(
    `Authorization audit verified.\nInstallation: ${result.installation.installationId}\nSequence: ${result.head.sequence}\nRecord hash: ${result.head.recordHash}\n`,
  );
}
