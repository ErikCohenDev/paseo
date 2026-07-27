import { stdin, stdout } from "node:process";

import { initializeDaemonKeyInstallation } from "@getpaseo/server";
import { resolveLocalDaemonState } from "./local-daemon.js";

export async function runDaemonKeyInitCommand(options: { home?: string }): Promise<void> {
  if (!stdin.isTTY || !stdout.isTTY)
    throw new Error("Daemon key initialization requires an interactive TTY");
  const local = resolveLocalDaemonState({ home: options.home });
  if (local.running) throw new Error(`Stop the Paseo daemon (PID ${local.pidInfo?.pid}) first`);
  const receipt = await initializeDaemonKeyInstallation(local.home);
  stdout.write(`Daemon key installation: ${receipt.installationId}\n`);
}
