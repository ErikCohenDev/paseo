import { stdin, stdout } from "node:process";

import { initializeAuthorizationAudit } from "@getpaseo/server";
import { resolveLocalDaemonState } from "../daemon/local-daemon.js";

export async function runAuditInitCommand(options: { home?: string }): Promise<void> {
  if (!stdin.isTTY || !stdout.isTTY)
    throw new Error("Authorization audit initialization requires an interactive TTY");
  const local = resolveLocalDaemonState({ home: options.home });
  if (local.running) throw new Error(`Stop the Paseo daemon (PID ${local.pidInfo?.pid}) first`);
  const marker = await initializeAuthorizationAudit(local.home);
  stdout.write(`Authorization audit installation: ${marker.installationId}\n`);
}
