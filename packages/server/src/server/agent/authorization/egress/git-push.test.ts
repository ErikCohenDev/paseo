import { execFile } from "node:child_process";
import { access, mkdtemp, realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { describe, expect, it, vi } from "vitest";

import { GitPushBroker } from "./git-push.js";
import type {
  GitBranchProtection,
  GitPushAuthorization,
  GitPushExecution,
  GitPushInspection,
  GitPushSandbox,
} from "./git-push.js";

const execFileAsync = promisify(execFile);

const BEFORE_COMMIT = "1".repeat(40);
const AFTER_COMMIT = "2".repeat(40);
const OTHER_COMMIT = "3".repeat(40);

async function fixture(): Promise<{
  authorization: GitPushAuthorization;
  inspection: GitPushInspection;
}> {
  const repositoryPath = await realpath(await mkdtemp(join(tmpdir(), "paseo-git-push-test-")));
  const authorization: GitPushAuthorization = {
    repositoryPath,
    repositoryIdentity: "repo:immutable-123",
    remoteName: "origin",
    remoteUrl: "https://github.com/getpaseo/paseo.git",
    branch: "feature/typed-egress",
    beforeCommit: BEFORE_COMMIT,
    afterCommit: AFTER_COMMIT,
  };
  return { authorization, inspection: { ...authorization, isFastForward: true } };
}

function sandbox(
  inspection: GitPushInspection,
  push: GitPushSandbox["push"] = async (_execution) => ({ remoteAfterCommit: AFTER_COMMIT }),
): GitPushSandbox {
  return {
    protocol: "paseo-git-push-sandbox-v1",
    contained: true,
    inspect: vi.fn(async () => inspection),
    push: vi.fn(push),
  };
}

function protection(isProtected = false): GitBranchProtection {
  return {
    protocol: "paseo-git-branch-protection-v1",
    isProtected: vi.fn(async () => isProtected),
  };
}

function credential() {
  return {
    username: Buffer.from("x-access-token"),
    password: Buffer.from("secret-token"),
  };
}

function expectDestroyed(value: Uint8Array): void {
  expect([...value]).toEqual(Array.from({ length: value.byteLength }).fill(0));
}

function helperPath(execution: GitPushExecution): string {
  const argument = execution.argv.find((value) => value.startsWith("credential.helper=/"));
  if (!argument) throw new Error("credential helper argument missing");
  return argument.slice("credential.helper=".length);
}

describe("GitPushBroker", () => {
  it("denies a protected named branch before push dispatch", async () => {
    const data = await fixture();
    const contained = sandbox(data.inspection);
    const broker = new GitPushBroker(contained, protection(true));
    const secret = credential();

    await expect(broker.execute(data.authorization, secret)).rejects.toThrow("protected branch");
    expect(contained.push).not.toHaveBeenCalled();
    expectDestroyed(secret.username);
    expectDestroyed(secret.password);
  });

  it("derives repository identity inside containment when the request omits it", async () => {
    const data = await fixture();
    const { repositoryIdentity: _omitted, ...authorization } = data.authorization;
    const broker = new GitPushBroker(sandbox(data.inspection), protection());

    await expect(broker.execute(authorization, credential())).resolves.toMatchObject({
      repositoryIdentity: data.inspection.repositoryIdentity,
      completed: true,
    });
  });

  it.each([
    ["repository", { repositoryIdentity: "repo:other" }],
    ["remote name", { remoteName: "upstream" }],
    ["remote URL", { remoteUrl: "https://github.com/getpaseo/other.git" }],
    ["branch", { branch: "feature/other" }],
    ["before commit", { beforeCommit: OTHER_COMMIT }],
    ["after commit", { afterCommit: OTHER_COMMIT }],
    ["non-fast-forward", { isFastForward: false }],
  ])("denies %s drift before push dispatch", async (_name, inspectionChange) => {
    const data = await fixture();
    const contained = sandbox({ ...data.inspection, ...inspectionChange });
    const branchProtection = protection();
    const broker = new GitPushBroker(contained, branchProtection);

    await expect(broker.execute(data.authorization, credential())).rejects.toThrow(
      "changed after authorization",
    );
    expect(branchProtection.isProtected).not.toHaveBeenCalled();
    expect(contained.push).not.toHaveBeenCalled();
  });

  it("uses an exact URL, lease, and refspec while serving credentials over a private socket", async () => {
    const data = await fixture();
    let ephemeralHelperPath = "";
    let ephemeralEnvironment: Readonly<Record<string, string>> | undefined;
    const push = vi.fn(async (execution: GitPushExecution) => {
      ephemeralHelperPath = helperPath(execution);
      ephemeralEnvironment = execution.environment;
      await expect(access(ephemeralHelperPath)).resolves.toBeUndefined();
      expect(execution.executable).toBe("git");
      expect(execution.cwd).toBe(data.authorization.repositoryPath);
      expect(execution.argv).toContain(
        `--force-with-lease=refs/heads/${data.authorization.branch}:${BEFORE_COMMIT}`,
      );
      expect(execution.argv).toContain(`${AFTER_COMMIT}:refs/heads/${data.authorization.branch}`);
      expect(execution.argv.at(-2)).toBe("https://github.com/getpaseo/paseo.git");
      expect(execution.argv).not.toContain("origin");
      expect(execution.argv).toContain("--no-verify");
      expect(execution.remoteOrigin).toBe("https://github.com");
      expect(execution.destinationRef).toBe(`refs/heads/${data.authorization.branch}`);
      expect(execution.environment).toMatchObject({
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_TERMINAL_PROMPT: "0",
        HOME: expect.stringContaining("paseo-git-push-"),
        PASEO_GIT_CREDENTIAL_SOCKET: expect.stringContaining("credential.sock"),
      });
      expect(execution.environment).not.toHaveProperty("PASEO_GIT_CREDENTIAL_USERNAME_B64");
      expect(execution.environment).not.toHaveProperty("PASEO_GIT_CREDENTIAL_PASSWORD_B64");
      const helperResult = await execFileAsync(ephemeralHelperPath, ["get"], {
        encoding: "utf8",
        env: execution.environment,
      });
      expect(helperResult.stdout).toBe("username=x-access-token\npassword=secret-token\n");
      return { remoteAfterCommit: AFTER_COMMIT };
    });
    const contained = sandbox(data.inspection, push);
    const broker = new GitPushBroker(contained, protection());
    const secret = credential();

    await expect(broker.execute(data.authorization, secret)).resolves.toMatchObject({
      completed: true,
      isFastForward: true,
    });
    expectDestroyed(secret.username);
    expectDestroyed(secret.password);
    await expect(access(ephemeralHelperPath)).rejects.toThrow();
    expect(ephemeralEnvironment).not.toHaveProperty("PASEO_GIT_CREDENTIAL_USERNAME_B64");
    expect(ephemeralEnvironment).not.toHaveProperty("PASEO_GIT_CREDENTIAL_PASSWORD_B64");
  });

  it("fails when the remote postcondition does not equal the authorized after commit", async () => {
    const data = await fixture();
    const push = vi.fn(async () => ({ remoteAfterCommit: OTHER_COMMIT }));
    const contained = sandbox(data.inspection, push);
    const broker = new GitPushBroker(contained, protection());

    await expect(broker.execute(data.authorization, credential())).rejects.toThrow("postcondition");
  });

  it.each([
    { branch: "main..escape" },
    { branch: "-force" },
    { remoteName: "--upload-pack" },
    { remoteUrl: "ssh://git@github.com/getpaseo/paseo.git" },
    { remoteUrl: "https://token@github.com/getpaseo/paseo.git" },
    { remoteUrl: "https://github.com:8443/getpaseo/paseo.git" },
    { beforeCommit: "HEAD" },
  ])("does not push invalid authorization %#", async (change) => {
    const data = await fixture();
    const contained = sandbox(data.inspection);
    const broker = new GitPushBroker(contained, protection());
    const secret = credential();

    await expect(broker.execute({ ...data.authorization, ...change }, secret)).rejects.toThrow();
    expect(contained.push).not.toHaveBeenCalled();
    expectDestroyed(secret.username);
    expectDestroyed(secret.password);
  });

  it("fails closed when containment or branch protection is missing", async () => {
    const data = await fixture();
    expect(
      () =>
        new GitPushBroker({ ...sandbox(data.inspection), contained: false } as never, protection()),
    ).toThrow("sandbox is unavailable");
    expect(
      () =>
        new GitPushBroker(sandbox(data.inspection), {
          protocol: "paseo-git-branch-protection-v1",
        } as never),
    ).toThrow("resolver is unavailable");
  });
});
