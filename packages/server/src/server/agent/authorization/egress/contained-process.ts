import { createHash } from "node:crypto";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { lstat, readFile, realpath } from "node:fs/promises";
import { isAbsolute } from "node:path";

import { RestrictedConnectProxy } from "./restricted-connect-proxy.js";

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const DEFAULT_TIMEOUT_MS = 5 * 60_000;
const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
const SAFE_ENVIRONMENT_NAMES = [
  "COLORTERM",
  "DEVELOPER_DIR",
  "FORCE_COLOR",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "NO_COLOR",
  "PATH",
  "SDKROOT",
  "TERM",
  "TZ",
] as const;
const MODE_ENVIRONMENT_NAMES: Readonly<Record<ContainedEgressMode, ReadonlySet<string>>> = {
  "package-install": new Set([
    "HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "TMP",
    "TEMP",
    "TMPDIR",
    "npm_config_audit",
    "npm_config_cache",
    "npm_config_fund",
    "npm_config_ignore_scripts",
    "npm_config_offline",
    "npm_config_registry",
    "npm_config_userconfig",
  ]),
  "git-capture": new Set([
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_OPTIONAL_LOCKS",
    "GIT_TERMINAL_PROMPT",
    "HOME",
    "TMP",
    "TEMP",
    "TMPDIR",
  ]),
  "git-push": new Set([
    "GIT_ASKPASS",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_OPTIONAL_LOCKS",
    "GIT_TERMINAL_PROMPT",
    "HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "PASEO_GIT_CREDENTIAL_HELPER",
    "PASEO_GIT_CREDENTIAL_SOCKET",
    "TMP",
    "TEMP",
    "TMPDIR",
  ]),
};

export type ContainedEgressMode = "package-install" | "git-capture" | "git-push";

export interface ContainedEgressControls {
  launcherPath: string;
  launcherSha256: string;
  profilePath: string;
  profileSha256: string;
  executablePath: string;
  executableSha256: string;
}

export interface ContainedEgressRun {
  mode: ContainedEgressMode;
  readRoot: string;
  stateRoot: string;
  cwd: string;
  argv: readonly string[];
  environment: Readonly<Record<string, string>>;
  destinationOrigin?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface ContainedEgressResult {
  stdout: string;
  stderr: string;
}

export class ContainedEgressDeniedError extends Error {
  readonly code = "EGRESS_CONTAINMENT_DENIED";

  constructor(message: string) {
    super(`EGRESS_CONTAINMENT_DENIED: ${message}`);
    this.name = "ContainedEgressDeniedError";
  }
}

function safeEnvironment(
  input: Readonly<Record<string, string>>,
  mode: ContainedEgressMode,
): NodeJS.ProcessEnv {
  const environment: NodeJS.ProcessEnv = {};
  for (const name of SAFE_ENVIRONMENT_NAMES) {
    const value = process.env[name];
    if (value !== undefined) environment[name] = value;
  }
  const allowed = MODE_ENVIRONMENT_NAMES[mode];
  for (const [name, value] of Object.entries(input)) {
    if (
      !allowed.has(name) ||
      !name ||
      name.includes("\0") ||
      typeof value !== "string" ||
      value.includes("\0")
    ) {
      throw new ContainedEgressDeniedError("Egress process environment is invalid");
    }
    environment[name] = value;
  }
  return environment;
}

async function attestFile(
  path: string,
  expectedSha256: string,
  executable: boolean,
  allowCanonicalSymlink = false,
): Promise<string> {
  if (!isAbsolute(path) || !SHA256_PATTERN.test(expectedSha256)) {
    throw new ContainedEgressDeniedError("Egress control identity is invalid");
  }
  let sourceMetadata;
  let metadata;
  let resolved: string;
  let contents: Buffer;
  try {
    sourceMetadata = await lstat(path);
    resolved = await realpath(path);
    [metadata, contents] = await Promise.all([lstat(resolved), readFile(resolved)]);
  } catch {
    throw new ContainedEgressDeniedError("Egress control file is unavailable");
  }
  if (
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    (!allowCanonicalSymlink && (sourceMetadata.isSymbolicLink() || resolved !== path))
  ) {
    throw new ContainedEgressDeniedError("Egress control file is not canonical");
  }
  if (
    (typeof process.getuid === "function" &&
      metadata.uid !== 0 &&
      metadata.uid !== process.getuid()) ||
    (metadata.mode & 0o022) !== 0 ||
    (executable && (metadata.mode & 0o100) === 0)
  ) {
    throw new ContainedEgressDeniedError("Egress control file permissions are unsafe");
  }
  const actualSha256 = createHash("sha256").update(contents).digest("hex");
  if (actualSha256 !== expectedSha256) {
    throw new ContainedEgressDeniedError("Egress control digest mismatch");
  }
  return resolved;
}

function terminateProcessTree(child: ChildProcessWithoutNullStreams): void {
  if (child.exitCode !== null || child.signalCode !== null) return;
  if (child.pid && process.platform !== "win32") {
    try {
      process.kill(-child.pid, "SIGTERM");
      return;
    } catch {
      // The process may have exited between the state check and the signal.
    }
  }
  child.kill("SIGTERM");
}

export class ContainedEgressRunner {
  constructor(private readonly controls: ContainedEgressControls) {}

  async run(input: ContainedEgressRun): Promise<ContainedEgressResult> {
    if (process.platform !== "darwin" && process.platform !== "linux") {
      throw new ContainedEgressDeniedError(
        `Unsupported egress containment platform: ${process.platform}`,
      );
    }
    if (input.signal?.aborted) {
      throw input.signal.reason instanceof Error
        ? input.signal.reason
        : new ContainedEgressDeniedError("Egress operation was canceled");
    }
    const timeoutMs = input.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > DEFAULT_TIMEOUT_MS) {
      throw new ContainedEgressDeniedError("Egress operation timeout is invalid");
    }
    const [launcherPath, profilePath, executablePath] = await Promise.all([
      attestFile(this.controls.launcherPath, this.controls.launcherSha256, true),
      attestFile(this.controls.profilePath, this.controls.profileSha256, false),
      attestFile(this.controls.executablePath, this.controls.executableSha256, true, true),
    ]);

    const proxy = input.destinationOrigin
      ? new RestrictedConnectProxy({
          destinationOrigin: input.destinationOrigin,
          ...(process.platform === "linux" ? { socketDirectory: input.stateRoot } : {}),
        })
      : null;
    const endpoint = proxy ? await proxy.start() : null;
    try {
      const args = [
        "--profile",
        profilePath,
        "--mode",
        input.mode,
        "--read-root",
        input.readRoot,
        "--state-root",
        input.stateRoot,
        ...(endpoint
          ? [
              "--proxy-port",
              String(endpoint.relayPort),
              ...(endpoint.socketPath
                ? ["--proxy-socket", endpoint.socketPath]
                : ["--direct-proxy"]),
            ]
          : []),
        "--",
        executablePath,
        ...input.argv,
      ];
      return await this.spawn(launcherPath, args, {
        cwd: input.cwd,
        env: safeEnvironment(
          {
            ...input.environment,
            ...(endpoint
              ? {
                  HTTP_PROXY: endpoint.proxyUrl,
                  HTTPS_PROXY: endpoint.proxyUrl,
                  NO_PROXY: "",
                }
              : {}),
          },
          input.mode,
        ),
        signal: input.signal,
        timeoutMs,
      });
    } finally {
      await proxy?.close();
    }
  }

  private async spawn(
    command: string,
    args: string[],
    options: { cwd: string; env: NodeJS.ProcessEnv; signal?: AbortSignal; timeoutMs: number },
  ): Promise<ContainedEgressResult> {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env,
      stdio: ["pipe", "pipe", "pipe"],
      detached: process.platform !== "win32",
      windowsHide: true,
    });
    child.stdin.end();
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let outputBytes = 0;
    let outputExceeded = false;
    let timedOut = false;
    const append = (target: Buffer[], chunk: Buffer) => {
      outputBytes += chunk.byteLength;
      if (outputBytes > MAX_OUTPUT_BYTES) {
        outputExceeded = true;
        terminateProcessTree(child);
        return;
      }
      target.push(chunk);
    };
    child.stdout.on("data", (chunk: Buffer) => append(stdout, chunk));
    child.stderr.on("data", (chunk: Buffer) => append(stderr, chunk));

    const onAbort = () => terminateProcessTree(child);
    options.signal?.addEventListener("abort", onAbort, { once: true });
    const timeout = setTimeout(() => {
      timedOut = true;
      terminateProcessTree(child);
    }, options.timeoutMs);
    try {
      const exit = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
        (resolve, reject) => {
          child.once("error", reject);
          child.once("exit", (code, signal) => resolve({ code, signal }));
        },
      );
      if (options.signal?.aborted) {
        throw options.signal.reason instanceof Error
          ? options.signal.reason
          : new ContainedEgressDeniedError("Egress operation was canceled");
      }
      if (timedOut) {
        throw new ContainedEgressDeniedError("Egress operation timed out");
      }
      if (outputExceeded) {
        throw new ContainedEgressDeniedError("Egress process output exceeded its byte limit");
      }
      if (exit.code !== 0) {
        throw new ContainedEgressDeniedError(
          `Contained ${args[args.indexOf("--mode") + 1] ?? "egress"} process failed with ${
            exit.code === null ? (exit.signal ?? "unknown signal") : `exit ${exit.code}`
          }`,
        );
      }
      return {
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
      };
    } finally {
      clearTimeout(timeout);
      options.signal?.removeEventListener("abort", onAbort);
    }
  }
}
