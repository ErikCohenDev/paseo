import { spawn, type ChildProcess } from "node:child_process";

import { findExecutable } from "../../../../executable-resolution/executable-resolution.js";
import type { GitBranchProtection, GitPushAuthorization, GitPushCredential } from "./git-push.js";

const COMMAND_TIMEOUT_MS = 15_000;
const MAX_OUTPUT_BYTES = 64 * 1024;
const SAFE_ENVIRONMENT_NAMES = [
  "GH_CONFIG_DIR",
  "GH_ENTERPRISE_TOKEN",
  "GH_HOST",
  "GH_TOKEN",
  "GITHUB_TOKEN",
  "HOME",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "PATH",
  "XDG_CONFIG_HOME",
] as const;

interface GitHubRepositoryCoordinates {
  hostname: string;
  owner: string;
  repository: string;
}

interface HostCommandResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: Buffer;
  stderr: Buffer;
  timedOut: boolean;
  outputExceeded: boolean;
}

export interface GitHubGitPushControl {
  branchProtection: GitBranchProtection;
  acquireCredential(authorization: GitPushAuthorization): Promise<GitPushCredential>;
}

function repositoryCoordinates(remoteUrl: string): GitHubRepositoryCoordinates {
  let url: URL;
  try {
    url = new URL(remoteUrl);
  } catch {
    throw new Error("GitHub credential request has an invalid remote URL");
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    (url.port && url.port !== "443") ||
    url.search ||
    url.hash
  ) {
    throw new Error("GitHub credential request requires a credential-free HTTPS remote");
  }
  const components = url.pathname.split("/").filter(Boolean);
  if (components.length !== 2) {
    throw new Error("GitHub credential request requires an owner/repository remote");
  }
  const owner = decodeURIComponent(components[0]!);
  const repository = decodeURIComponent(components[1]!).replace(/\.git$/, "");
  if (!owner || !repository || owner.includes("/") || repository.includes("/")) {
    throw new Error("GitHub repository coordinates are invalid");
  }
  return { hostname: url.hostname, owner, repository };
}

function commandEnvironment(hostname: string): NodeJS.ProcessEnv {
  const environment: NodeJS.ProcessEnv = {};
  for (const name of SAFE_ENVIRONMENT_NAMES) {
    const value = name === "GH_HOST" ? hostname : process.env[name];
    if (value !== undefined) environment[name] = value;
  }
  return environment;
}

function terminateProcessTree(child: ChildProcess): void {
  if (child.exitCode !== null || child.signalCode !== null) return;
  if (child.pid && process.platform !== "win32") {
    try {
      process.kill(-child.pid, "SIGKILL");
      return;
    } catch {
      // The process may have exited between the state check and the signal.
    }
  }
  child.kill("SIGKILL");
}

async function runHostCommand(
  executable: string,
  argv: readonly string[],
  cwd: string,
  environment: NodeJS.ProcessEnv,
): Promise<HostCommandResult> {
  const child = spawn(executable, argv, {
    cwd,
    env: environment,
    detached: process.platform !== "win32",
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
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
  const timeout = setTimeout(() => {
    timedOut = true;
    terminateProcessTree(child);
  }, COMMAND_TIMEOUT_MS);
  try {
    const exit = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
      (resolveExit, reject) => {
        child.once("error", reject);
        child.once("exit", (code, signal) => resolveExit({ code, signal }));
      },
    );
    return {
      ...exit,
      stdout: Buffer.concat(stdout),
      stderr: Buffer.concat(stderr),
      timedOut,
      outputExceeded,
    };
  } finally {
    clearTimeout(timeout);
  }
}

function trimSecret(contents: Buffer): Buffer {
  let start = 0;
  let end = contents.byteLength;
  while (
    start < end &&
    (contents[start] === 10 || contents[start] === 13 || contents[start] === 32)
  )
    start += 1;
  while (
    end > start &&
    (contents[end - 1] === 10 || contents[end - 1] === 13 || contents[end - 1] === 32)
  )
    end -= 1;
  const secret = Buffer.from(contents.subarray(start, end));
  contents.fill(0);
  if (secret.byteLength === 0 || secret.byteLength > 16_384) {
    secret.fill(0);
    throw new Error("GitHub credential broker returned an invalid token");
  }
  return secret;
}

export async function createGitHubGitPushControl(): Promise<GitHubGitPushControl | null> {
  const ghPath = await findExecutable("gh");
  if (!ghPath) return null;

  return {
    branchProtection: {
      protocol: "paseo-git-branch-protection-v1",
      async isProtected(input) {
        const coordinates = repositoryCoordinates(input.remoteUrl);
        const endpoint = `repos/${encodeURIComponent(coordinates.owner)}/${encodeURIComponent(
          coordinates.repository,
        )}/branches/${encodeURIComponent(input.branch)}/protection`;
        const result = await runHostCommand(
          ghPath,
          ["api", "--hostname", coordinates.hostname, "--method", "GET", "--silent", endpoint],
          input.repositoryPath,
          commandEnvironment(coordinates.hostname),
        );
        try {
          if (result.timedOut || result.outputExceeded) return true;
          if (result.code === 0) return true;
          return !result.stderr.toString("utf8").includes("HTTP 404");
        } finally {
          result.stdout.fill(0);
          result.stderr.fill(0);
        }
      },
    },
    async acquireCredential(authorization) {
      const coordinates = repositoryCoordinates(authorization.remoteUrl);
      const result = await runHostCommand(
        ghPath,
        ["auth", "token", "--hostname", coordinates.hostname],
        authorization.repositoryPath,
        commandEnvironment(coordinates.hostname),
      );
      try {
        if (result.timedOut) throw new Error("GitHub credential broker timed out");
        if (result.outputExceeded)
          throw new Error("GitHub credential broker exceeded its output limit");
        if (result.code !== 0) throw new Error("GitHub credential broker is unavailable");
        return {
          username: Buffer.from("x-access-token"),
          password: trimSecret(result.stdout),
        };
      } finally {
        result.stdout.fill(0);
        result.stderr.fill(0);
      }
    },
  };
}
