import { Command } from "commander";

import { runAuditInitCommand } from "./init.js";
import { runAuditRecoverCommand } from "./recover.js";
import { runAuditVerifyCommand } from "./verify.js";

export function createAuditCommand(): Command {
  const audit = new Command("audit").description("Manage the authorization audit journal");
  audit
    .command("init")
    .description("Initialize the authorization audit while the daemon is stopped")
    .option("--home <path>", "Paseo home directory (default: ~/.paseo)")
    .action(runAuditInitCommand);
  audit
    .command("verify")
    .description("Verify the complete authorization audit journal")
    .option("--home <path>", "Paseo home directory (default: ~/.paseo)")
    .option("--format <format>", "Output format (text or json)", "text")
    .action(runAuditVerifyCommand);
  audit
    .command("recover")
    .description("Recover a corrupt active authorization audit segment")
    .argument("<corrupt-sha256>", "Exact SHA-256 of the corrupt active segment")
    .argument("<last-sequence>", "Last verified authorization sequence")
    .argument("<last-record-hash>", "Last verified authorization record hash")
    .option("--home <path>", "Paseo home directory (default: ~/.paseo)")
    .action(runAuditRecoverCommand);
  return audit;
}
