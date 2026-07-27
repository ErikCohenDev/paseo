import { createHash } from "node:crypto";
import { chmod, mkdtemp, readFile, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { ContainedEgressRunner } from "./contained-process.js";

function sha256(contents: Uint8Array | string): string {
  return createHash("sha256").update(contents).digest("hex");
}

async function fixture(executable: string): Promise<{
  root: string;
  runner: ContainedEgressRunner;
}> {
  const root = await realpath(await mkdtemp(join(tmpdir(), "paseo-contained-egress-test-")));
  const launcher = join(root, "launcher");
  const profile = join(root, "profile");
  const launcherContents = `#!/bin/sh\nwhile [ "$#" -gt 0 ]; do\n  if [ "$1" = "--" ]; then shift; break; fi\n  shift\ndone\nexec "$@"\n`;
  const profileContents = "test-profile\n";
  await Promise.all([
    writeFile(launcher, launcherContents, { mode: 0o700 }),
    writeFile(profile, profileContents, { mode: 0o600 }),
  ]);
  await Promise.all([chmod(launcher, 0o700), chmod(profile, 0o600)]);
  const canonicalExecutable = await realpath(executable);
  const executableContents = await readFile(canonicalExecutable);
  return {
    root,
    runner: new ContainedEgressRunner({
      launcherPath: launcher,
      launcherSha256: sha256(launcherContents),
      profilePath: profile,
      profileSha256: sha256(profileContents),
      executablePath: executable,
      executableSha256: sha256(executableContents),
    }),
  };
}

describe("ContainedEgressRunner", () => {
  it("runs only the attested executable through the attested launcher", async () => {
    const data = await fixture("/usr/bin/true");
    const result = await data.runner.run({
      mode: "git-capture",
      readRoot: data.root,
      stateRoot: data.root,
      cwd: data.root,
      argv: [],
      environment: {},
    });

    expect(result).toEqual({ stdout: "", stderr: "" });
  });

  it("rejects a changed launcher before spawning", async () => {
    const data = await fixture("/usr/bin/true");
    await writeFile(join(data.root, "launcher"), "#!/bin/sh\nexit 0\n", { mode: 0o700 });

    await expect(
      data.runner.run({
        mode: "git-capture",
        readRoot: data.root,
        stateRoot: data.root,
        cwd: data.root,
        argv: [],
        environment: {},
      }),
    ).rejects.toThrow("digest mismatch");
  });

  it("injects only the restricted proxy endpoint for networked execution", async () => {
    const data = await fixture("/usr/bin/env");
    const result = await data.runner.run({
      mode: "package-install",
      readRoot: data.root,
      stateRoot: data.root,
      cwd: data.root,
      argv: [],
      environment: {
        npm_config_registry: "https://registry.npmjs.org/",
      },
      destinationOrigin: "https://registry.npmjs.org",
    });

    expect(result.stdout).toMatch(/HTTPS_PROXY=http:\/\/(?:localhost|127\.0\.0\.1):\d+/);
    expect(result.stdout).toMatch(/HTTP_PROXY=http:\/\/(?:localhost|127\.0\.0\.1):\d+/);
  });

  it("rejects credentials outside the mode-specific environment allowlist", async () => {
    const data = await fixture("/usr/bin/env");
    await expect(
      data.runner.run({
        mode: "package-install",
        readRoot: data.root,
        stateRoot: data.root,
        cwd: data.root,
        argv: [],
        environment: { AWS_SECRET_ACCESS_KEY: "must-not-survive" },
      }),
    ).rejects.toThrow("environment is invalid");
  });

  it("terminates the complete spawned process group on timeout", async () => {
    const data = await fixture("/bin/sh");
    const pidPath = join(data.root, "child.pid");

    await expect(
      data.runner.run({
        mode: "git-capture",
        readRoot: data.root,
        stateRoot: data.root,
        cwd: data.root,
        argv: ["-c", `sleep 30 & echo $! > ${pidPath}; wait`],
        environment: {},
        timeoutMs: 500,
      }),
    ).rejects.toThrow("timed out");
    const childPid = Number((await readFile(pidPath, "utf8")).trim());
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(() => process.kill(childPid, 0)).toThrow();
  });
});
