import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { ContainedEgressRunner } from "./contained-process.js";

export interface GitPushAuthorization {
  repositoryPath: string;
  repositoryIdentity?: string;
  remoteName: string;
  remoteUrl: string;
  branch: string;
  beforeCommit: string;
  afterCommit: string;
}

export interface GitPushCredential {
  username: Uint8Array;
  password: Uint8Array;
}

export interface GitPushInspection {
  repositoryPath: string;
  repositoryIdentity: string;
  remoteName: string;
  remoteUrl: string;
  branch: string;
  beforeCommit: string;
  afterCommit: string;
  isFastForward: boolean;
}

export interface GitPushExecution {
  executable: "git";
  argv: readonly string[];
  cwd: string;
  stateRoot: string;
  environment: Readonly<Record<string, string>>;
  remoteOrigin: string;
  destinationRef: string;
}

export interface GitPushExecutionResult {
  remoteAfterCommit: string;
}

export interface GitPushSandbox {
  readonly protocol: "paseo-git-push-sandbox-v1";
  readonly contained: true;
  inspect(input: {
    repositoryPath: string;
    remoteName: string;
    branch: string;
  }): Promise<GitPushInspection>;
  push(execution: GitPushExecution): Promise<GitPushExecutionResult>;
}

export interface GitBranchProtection {
  readonly protocol: "paseo-git-branch-protection-v1";
  isProtected(input: {
    repositoryPath: string;
    repositoryIdentity: string;
    remoteName: string;
    remoteUrl: string;
    branch: string;
  }): boolean | Promise<boolean>;
}

export interface GitPushResult extends GitPushInspection {
  completed: true;
}

const COMMIT_PATTERN = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const REMOTE_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });
const CREDENTIAL_SOCKET_ENV = "PASEO_GIT_CREDENTIAL_SOCKET";

export class GitPushDeniedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GitPushDeniedError";
  }
}

export class ContainedGitPushSandbox implements GitPushSandbox {
  readonly protocol = "paseo-git-push-sandbox-v1" as const;
  readonly contained = true as const;

  constructor(
    private readonly captureRunner: ContainedEgressRunner,
    private readonly pushRunner: ContainedEgressRunner,
  ) {}

  private async git(
    runner: ContainedEgressRunner,
    repositoryPath: string,
    stateRoot: string,
    argv: readonly string[],
    environment: Readonly<Record<string, string>> = {},
    destinationOrigin?: string,
  ): Promise<string> {
    const result = await runner.run({
      mode: destinationOrigin ? "git-push" : "git-capture",
      readRoot: repositoryPath,
      stateRoot,
      cwd: repositoryPath,
      argv,
      environment: {
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_OPTIONAL_LOCKS: "0",
        GIT_TERMINAL_PROMPT: "0",
        HOME: stateRoot,
        PATH: process.env.PATH ?? "",
        ...environment,
      },
      ...(destinationOrigin ? { destinationOrigin } : {}),
    });
    return result.stdout.trim();
  }

  async inspect(input: {
    repositoryPath: string;
    remoteName: string;
    branch: string;
  }): Promise<GitPushInspection> {
    const stateRoot = await mkdtemp(join(tmpdir(), "paseo-git-capture-"));
    try {
      const root = await this.git(this.captureRunner, input.repositoryPath, stateRoot, [
        "rev-parse",
        "--show-toplevel",
      ]);
      const repositoryPath = await realpath(root).catch(() => {
        throw new GitPushDeniedError("Inspected Git repository root is invalid");
      });
      if (repositoryPath !== input.repositoryPath) {
        throw new GitPushDeniedError("Inspected path is not the Git repository root");
      }
      const commonDirectory = await this.git(this.captureRunner, repositoryPath, stateRoot, [
        "rev-parse",
        "--path-format=absolute",
        "--git-common-dir",
      ]);
      const canonicalCommonDirectory = await realpath(commonDirectory).catch(() => {
        throw new GitPushDeniedError("Git repository identity is unavailable");
      });
      const remoteUrl = await this.git(this.captureRunner, repositoryPath, stateRoot, [
        "config",
        "--get",
        `remote.${input.remoteName}.url`,
      ]);
      const branchRef = `refs/heads/${input.branch}`;
      const beforeCommit = await this.git(this.captureRunner, repositoryPath, stateRoot, [
        "rev-parse",
        `refs/remotes/${input.remoteName}/${input.branch}^{commit}`,
      ]);
      const afterCommit = await this.git(this.captureRunner, repositoryPath, stateRoot, [
        "rev-parse",
        `${branchRef}^{commit}`,
      ]);
      let isFastForward = false;
      try {
        await this.git(this.captureRunner, repositoryPath, stateRoot, [
          "merge-base",
          "--is-ancestor",
          beforeCommit,
          afterCommit,
        ]);
        isFastForward = true;
      } catch {
        isFastForward = false;
      }
      return {
        repositoryPath,
        repositoryIdentity: createHash("sha256").update(canonicalCommonDirectory).digest("hex"),
        remoteName: input.remoteName,
        remoteUrl,
        branch: input.branch,
        beforeCommit,
        afterCommit,
        isFastForward,
      };
    } finally {
      await rm(stateRoot, { recursive: true, force: true });
    }
  }

  async push(execution: GitPushExecution): Promise<GitPushExecutionResult> {
    await this.git(
      this.pushRunner,
      execution.cwd,
      execution.stateRoot,
      execution.argv,
      execution.environment,
      execution.remoteOrigin,
    );
    const output = await this.git(
      this.pushRunner,
      execution.cwd,
      execution.stateRoot,
      [
        "-c",
        "credential.helper=",
        ...credentialHelperArguments(execution.environment),
        "ls-remote",
        "--exit-code",
        execution.argv.at(-2)!,
        execution.destinationRef,
      ],
      execution.environment,
      execution.remoteOrigin,
    );
    const match = /^(\S+)\s+(\S+)$/.exec(output);
    if (!match || match[2] !== execution.destinationRef) {
      throw new GitPushDeniedError("Git push remote postcondition is invalid");
    }
    return { remoteAfterCommit: match[1] };
  }
}

function runtimeSandboxIsValid(sandbox: GitPushSandbox): boolean {
  return (
    sandbox?.protocol === "paseo-git-push-sandbox-v1" &&
    sandbox.contained === true &&
    typeof sandbox.inspect === "function" &&
    typeof sandbox.push === "function"
  );
}

function runtimeProtectionIsValid(protection: GitBranchProtection): boolean {
  return (
    protection?.protocol === "paseo-git-branch-protection-v1" &&
    typeof protection.isProtected === "function"
  );
}

function requireCommit(name: string, value: string): string {
  if (typeof value !== "string" || !COMMIT_PATTERN.test(value)) {
    throw new GitPushDeniedError(`${name} must be a full lowercase commit ID`);
  }
  return value;
}

function requireRemoteName(value: string): string {
  if (
    typeof value !== "string" ||
    !REMOTE_NAME_PATTERN.test(value) ||
    value === "." ||
    value === ".."
  ) {
    throw new GitPushDeniedError("Git remote name is invalid");
  }
  return value;
}

function requireBranch(value: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 1_024 ||
    value.startsWith("-") ||
    value.startsWith("/") ||
    value.endsWith("/") ||
    value.endsWith(".") ||
    value.includes("..") ||
    value.includes("@{") ||
    value.includes("//") ||
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u0020~^:?*[\\]/.test(value) ||
    value.split("/").some((component) => component.startsWith(".") || component.endsWith(".lock"))
  ) {
    throw new GitPushDeniedError("Git branch is invalid");
  }
  return value;
}

function canonicalRemoteUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 4_096) {
    throw new GitPushDeniedError("Git remote URL is invalid");
  }
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new GitPushDeniedError("Git push requires a credential-free HTTPS remote");
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.port && url.port !== "443") ||
    !url.hostname
  ) {
    throw new GitPushDeniedError("Git push requires a credential-free HTTPS remote on port 443");
  }
  return url.toString();
}

function requireRepositoryIdentity(value: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 1_024 ||
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u001f]/.test(value)
  ) {
    throw new GitPushDeniedError("Git repository identity is invalid");
  }
  return value;
}

function validateCredential(name: string, value: Uint8Array): void {
  if (!(value instanceof Uint8Array) || value.byteLength === 0 || value.byteLength > 16_384) {
    throw new GitPushDeniedError(`${name} is invalid`);
  }
  try {
    UTF8_DECODER.decode(value);
  } catch {
    throw new GitPushDeniedError(`${name} is invalid UTF-8`);
  }
  if (value.some((byte) => byte === 0 || byte === 10 || byte === 13)) {
    throw new GitPushDeniedError(`${name} contains invalid characters`);
  }
}

function clearCredential(credential: GitPushCredential): void {
  if (credential?.username instanceof Uint8Array) credential.username.fill(0);
  if (credential?.password instanceof Uint8Array) credential.password.fill(0);
}

function sameInspection(expected: GitPushInspection, actual: GitPushInspection): boolean {
  return (
    actual.repositoryPath === expected.repositoryPath &&
    actual.repositoryIdentity === expected.repositoryIdentity &&
    actual.remoteName === expected.remoteName &&
    actual.remoteUrl === expected.remoteUrl &&
    actual.branch === expected.branch &&
    actual.beforeCommit === expected.beforeCommit &&
    actual.afterCommit === expected.afterCommit &&
    actual.isFastForward === expected.isFastForward
  );
}

function credentialHelperSource(): string {
  return `#!${process.execPath}\nconst net = require("node:net");\nif (process.argv[2] === "get") {\n  const socket = net.createConnection(process.env.${CREDENTIAL_SOCKET_ENV});\n  socket.on("data", (chunk) => process.stdout.write(chunk));\n  socket.on("error", () => process.exit(1));\n}\n`;
}

function credentialHelperArguments(environment: Readonly<Record<string, string>>): string[] {
  const helperPath = environment.PASEO_GIT_CREDENTIAL_HELPER;
  if (!helperPath) throw new GitPushDeniedError("Git credential helper is unavailable");
  return ["-c", `credential.helper=${helperPath}`];
}

async function startCredentialPipe(
  socketPath: string,
  credential: GitPushCredential,
): Promise<{ server: Server; sockets: Set<Socket> }> {
  const sockets = new Set<Socket>();
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    socket.write("username=");
    socket.write(credential.username);
    socket.write("\npassword=");
    socket.write(credential.password);
    socket.end("\n");
  });
  await new Promise<void>((resolveListen, reject) => {
    const onError = (error: Error) => {
      server.off("listening", onListening);
      reject(error);
    };
    const onListening = () => {
      server.off("error", onError);
      resolveListen();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(socketPath);
  });
  return { server, sockets };
}

async function stopCredentialPipe(
  pipe: { server: Server; sockets: Set<Socket> } | undefined,
): Promise<void> {
  if (!pipe) return;
  for (const socket of pipe.sockets) socket.destroy();
  await new Promise<void>((resolveClose) => pipe.server.close(() => resolveClose()));
}

export class GitPushBroker {
  constructor(
    private readonly sandbox: GitPushSandbox,
    private readonly branchProtection: GitBranchProtection,
  ) {
    if (!runtimeSandboxIsValid(sandbox)) {
      throw new GitPushDeniedError("Contained git-push sandbox is unavailable");
    }
    if (!runtimeProtectionIsValid(branchProtection)) {
      throw new GitPushDeniedError("Git branch protection resolver is unavailable");
    }
  }

  async canonicalize(authorization: GitPushAuthorization): Promise<GitPushInspection> {
    if (!runtimeSandboxIsValid(this.sandbox)) {
      throw new GitPushDeniedError("Contained git-push sandbox is unavailable");
    }
    const repositoryPath = await realpath(resolve(authorization.repositoryPath)).catch(() => {
      throw new GitPushDeniedError("Git repository does not exist");
    });
    const requestedRepositoryIdentity =
      authorization.repositoryIdentity === undefined
        ? undefined
        : requireRepositoryIdentity(authorization.repositoryIdentity);
    const expected: Omit<GitPushInspection, "repositoryIdentity"> = {
      repositoryPath,
      remoteName: requireRemoteName(authorization.remoteName),
      remoteUrl: canonicalRemoteUrl(authorization.remoteUrl),
      branch: requireBranch(authorization.branch),
      beforeCommit: requireCommit("beforeCommit", authorization.beforeCommit),
      afterCommit: requireCommit("afterCommit", authorization.afterCommit),
      isFastForward: true,
    };
    if (expected.beforeCommit === expected.afterCommit) {
      throw new GitPushDeniedError("Git push must advance the authorized branch");
    }

    const inspected = await this.sandbox.inspect({
      repositoryPath: expected.repositoryPath,
      remoteName: expected.remoteName,
      branch: expected.branch,
    });
    const actual: GitPushInspection = {
      repositoryPath: await realpath(resolve(inspected.repositoryPath)).catch(() => {
        throw new GitPushDeniedError("Inspected Git repository does not exist");
      }),
      repositoryIdentity: requireRepositoryIdentity(inspected.repositoryIdentity),
      remoteName: requireRemoteName(inspected.remoteName),
      remoteUrl: canonicalRemoteUrl(inspected.remoteUrl),
      branch: requireBranch(inspected.branch),
      beforeCommit: requireCommit("inspected beforeCommit", inspected.beforeCommit),
      afterCommit: requireCommit("inspected afterCommit", inspected.afterCommit),
      isFastForward: inspected.isFastForward === true,
    };
    if (
      !sameInspection(
        {
          ...expected,
          repositoryIdentity: requestedRepositoryIdentity ?? actual.repositoryIdentity,
        },
        actual,
      )
    ) {
      throw new GitPushDeniedError(
        "Git repository, remote, branch, or commit changed after authorization",
      );
    }
    return actual;
  }

  async execute(
    authorization: GitPushAuthorization,
    credential: GitPushCredential,
  ): Promise<GitPushResult> {
    let stateDirectory: string | undefined;
    let credentialPipe: { server: Server; sockets: Set<Socket> } | undefined;
    try {
      validateCredential("Git credential username", credential.username);
      validateCredential("Git credential password", credential.password);
      const facts = await this.canonicalize(authorization);
      if (!runtimeProtectionIsValid(this.branchProtection)) {
        throw new GitPushDeniedError("Git branch protection resolver is unavailable");
      }
      const protectedBranch = await this.branchProtection.isProtected({
        repositoryPath: facts.repositoryPath,
        repositoryIdentity: facts.repositoryIdentity,
        remoteName: facts.remoteName,
        remoteUrl: facts.remoteUrl,
        branch: facts.branch,
      });
      if (protectedBranch !== false) {
        throw new GitPushDeniedError("Git push to a protected branch is denied");
      }

      stateDirectory = await mkdtemp(join(tmpdir(), "paseo-git-push-"));
      const helperPath = join(stateDirectory, "credential-helper");
      const credentialSocket = join(stateDirectory, "credential.sock");
      const hooksPath = join(stateDirectory, "hooks-disabled");
      await mkdir(hooksPath, { mode: 0o700 });
      await writeFile(helperPath, credentialHelperSource(), { mode: 0o700, flag: "wx" });
      credentialPipe = await startCredentialPipe(credentialSocket, credential);
      const environment: Record<string, string> = {
        GIT_ASKPASS: "/usr/bin/false",
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_OPTIONAL_LOCKS: "0",
        GIT_TERMINAL_PROMPT: "0",
        HOME: stateDirectory,
        PATH: process.env.PATH ?? "",
        PASEO_GIT_CREDENTIAL_HELPER: helperPath,
        [CREDENTIAL_SOCKET_ENV]: credentialSocket,
      };
      const branchRef = `refs/heads/${facts.branch}`;
      const result = await this.sandbox.push({
        executable: "git",
        argv: [
          "-c",
          "credential.helper=",
          ...credentialHelperArguments(environment),
          "-c",
          `core.hooksPath=${hooksPath}`,
          "-c",
          "core.fsmonitor=false",
          "-c",
          "protocol.file.allow=never",
          "-c",
          "protocol.ext.allow=never",
          "push",
          "--porcelain",
          "--no-verify",
          `--force-with-lease=${branchRef}:${facts.beforeCommit}`,
          facts.remoteUrl,
          `${facts.afterCommit}:${branchRef}`,
        ],
        cwd: facts.repositoryPath,
        stateRoot: stateDirectory,
        environment,
        remoteOrigin: new URL(facts.remoteUrl).origin,
        destinationRef: branchRef,
      });
      if (requireCommit("remoteAfterCommit", result.remoteAfterCommit) !== facts.afterCommit) {
        throw new GitPushDeniedError("Git push postcondition did not match the authorized commit");
      }
      return { ...facts, completed: true };
    } finally {
      await stopCredentialPipe(credentialPipe);
      clearCredential(credential);
      if (stateDirectory) await rm(stateDirectory, { recursive: true, force: true });
    }
  }
}
