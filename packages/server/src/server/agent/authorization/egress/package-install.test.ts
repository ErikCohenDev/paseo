import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, realpath, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { describe, expect, it, vi } from "vitest";

import { PackageInstallBroker } from "./package-install.js";
import type {
  PackageInstallAuthorization,
  PackageInstallExecution,
  PackageInstallSandbox,
} from "./package-install.js";

function sha256(contents: string): string {
  return createHash("sha256").update(contents).digest("hex");
}

async function workspace(): Promise<{
  root: string;
  manifest: string;
  lockfile: string;
  authorization: PackageInstallAuthorization;
}> {
  const root = await realpath(await mkdtemp(join(tmpdir(), "paseo-package-test-")));
  const manifest = '{"name":"fixture","version":"1.0.0"}\n';
  const lockfile = '{"name":"fixture","lockfileVersion":3,"packages":{}}\n';
  await Promise.all([
    writeFile(join(root, "package.json"), manifest),
    writeFile(join(root, "package-lock.json"), lockfile),
  ]);
  return {
    root,
    manifest,
    lockfile,
    authorization: {
      ecosystem: "npm",
      registry: "https://registry.npmjs.org",
      workspacePath: root,
      manifestDigest: sha256(manifest),
      lockfileDigest: sha256(lockfile),
    },
  };
}

function sandbox(
  run: PackageInstallSandbox["run"] = async (execution: PackageInstallExecution) => {
    await mkdir(join(execution.cwd, "node_modules"));
  },
): PackageInstallSandbox {
  return {
    protocol: "paseo-package-install-sandbox-v1",
    contained: true,
    run: vi.fn(run),
  };
}

describe("PackageInstallBroker", () => {
  it.each(["manifest", "lockfile"] as const)(
    "denies %s drift before dispatch",
    async (changedFile) => {
      const fixture = await workspace();
      const contained = sandbox();
      const broker = new PackageInstallBroker(contained);
      await writeFile(
        join(fixture.root, changedFile === "manifest" ? "package.json" : "package-lock.json"),
        changedFile === "manifest"
          ? '{"name":"changed","version":"1.0.0"}\n'
          : '{"name":"changed","lockfileVersion":3,"packages":{}}\n',
      );

      await expect(broker.execute(fixture.authorization)).rejects.toThrow(
        "changed after authorization",
      );
      expect(contained.run).not.toHaveBeenCalled();
    },
  );

  it("denies lifecycle scripts before dispatch", async () => {
    const fixture = await workspace();
    const contained = sandbox();
    const broker = new PackageInstallBroker(contained);

    await expect(
      broker.execute({ ...fixture.authorization, lifecycleScripts: "enabled" }),
    ).rejects.toThrow("unavailable in the v1 package-install broker");
    expect(contained.run).not.toHaveBeenCalled();
  });

  it("derives a fixed staged npm ci invocation with scripts and ambient credentials disabled", async () => {
    const fixture = await workspace();
    const run = vi.fn(async (execution: PackageInstallExecution) => {
      expect(execution.executable).toBe("npm");
      expect(execution.argv).toEqual([
        "ci",
        "--registry",
        "https://registry.npmjs.org/",
        "--no-audit",
        "--no-fund",
        "--ignore-scripts",
      ]);
      expect(execution.cwd).not.toBe(fixture.root);
      expect(basename(execution.cwd)).toBe("workspace");
      expect(execution.cwd.startsWith(`${execution.stateRoot}/`)).toBe(true);
      expect(execution.registryOrigin).toBe("https://registry.npmjs.org");
      expect(execution.environment).toMatchObject({
        HOME: expect.stringContaining(".paseo-package-install-"),
        npm_config_ignore_scripts: "true",
        npm_config_registry: "https://registry.npmjs.org/",
      });
      expect(execution.environment).not.toHaveProperty("NPM_TOKEN");
      expect(await readFile(execution.environment.npm_config_userconfig, "utf8")).toBe("");
      expect(await readFile(join(execution.cwd, "package.json"), "utf8")).toBe(fixture.manifest);
      expect(await readFile(join(execution.cwd, "package-lock.json"), "utf8")).toBe(
        fixture.lockfile,
      );
      await mkdir(join(execution.cwd, "node_modules"));
      await writeFile(join(execution.cwd, "node_modules", "installed.txt"), "contained");
    });
    const broker = new PackageInstallBroker(sandbox(run));

    await expect(broker.execute(fixture.authorization)).resolves.toMatchObject({
      completed: true,
      lifecycleScripts: "disabled",
    });
    expect(await readFile(join(fixture.root, "node_modules", "installed.txt"), "utf8")).toBe(
      "contained",
    );
    expect(run).toHaveBeenCalledOnce();
  });

  it("leaves the live dependency tree unchanged when contained installation fails", async () => {
    const fixture = await workspace();
    await mkdir(join(fixture.root, "node_modules"));
    await writeFile(join(fixture.root, "node_modules", "marker"), "original");
    const broker = new PackageInstallBroker(
      sandbox(async (execution) => {
        await mkdir(join(execution.cwd, "node_modules"));
        await writeFile(join(execution.cwd, "node_modules", "marker"), "replacement");
        throw new Error("npm failed");
      }),
    );

    await expect(broker.execute(fixture.authorization)).rejects.toThrow("npm failed");
    expect(await readFile(join(fixture.root, "node_modules", "marker"), "utf8")).toBe("original");
  });

  it("rejects an installed symlink that escapes the staged dependency tree", async () => {
    const fixture = await workspace();
    const broker = new PackageInstallBroker(
      sandbox(async (execution) => {
        await mkdir(join(execution.cwd, "node_modules"));
        await symlink(fixture.root, join(execution.cwd, "node_modules", "escape"));
      }),
    );

    await expect(broker.execute(fixture.authorization)).rejects.toThrow("escaping symlink");
  });

  it("detects live manifest mutation by the contained install as a failed postcondition", async () => {
    const fixture = await workspace();
    const run = vi.fn(async () => {
      await writeFile(join(fixture.root, "package.json"), "mutated");
    });
    const broker = new PackageInstallBroker(sandbox(run));

    await expect(broker.execute(fixture.authorization)).rejects.toThrow(
      "changed its authorized inputs",
    );
  });

  it.each([
    { registry: "http://registry.npmjs.org/" },
    { registry: "https://token@registry.npmjs.org/" },
    { manifestDigest: "agent-supplied" },
    { lockfileDigest: "agent-supplied" },
  ])("does not dispatch invalid authorization %#", async (change) => {
    const fixture = await workspace();
    const contained = sandbox();
    const broker = new PackageInstallBroker(contained);

    await expect(broker.execute({ ...fixture.authorization, ...change })).rejects.toThrow();
    expect(contained.run).not.toHaveBeenCalled();
  });

  it("denies workspaces, unbound npm configuration, and non-registry lockfile sources", async () => {
    const workspaces = await workspace();
    const workspaceManifest = '{"name":"fixture","workspaces":["packages/*"]}\n';
    await writeFile(join(workspaces.root, "package.json"), workspaceManifest);
    await expect(
      new PackageInstallBroker(sandbox()).execute({
        ...workspaces.authorization,
        manifestDigest: sha256(workspaceManifest),
      }),
    ).rejects.toThrow("manifest-set authorization");

    const configured = await workspace();
    const configuredSandbox = sandbox();
    await writeFile(join(configured.root, ".npmrc"), "//registry.npmjs.org/:_authToken=secret");
    await expect(
      new PackageInstallBroker(configuredSandbox).execute(configured.authorization),
    ).rejects.toThrow("not bound");
    expect(configuredSandbox.run).not.toHaveBeenCalled();

    const external = await workspace();
    const externalLockfile =
      '{"name":"fixture","lockfileVersion":3,"packages":{"node_modules/x":{"resolved":"https://evil.test/x.tgz","integrity":"sha512-YWJjZA=="}}}\n';
    await writeFile(join(external.root, "package-lock.json"), externalLockfile);
    const externalSandbox = sandbox();
    await expect(
      new PackageInstallBroker(externalSandbox).execute({
        ...external.authorization,
        lockfileDigest: sha256(externalLockfile),
      }),
    ).rejects.toThrow("non-registry package");
    expect(externalSandbox.run).not.toHaveBeenCalled();
  });

  it("requires a strong integrity binding for every resolved lockfile package", async () => {
    const fixture = await workspace();
    const lockfile =
      '{"name":"fixture","lockfileVersion":3,"packages":{"node_modules/x":{"resolved":"https://registry.npmjs.org/x/-/x-1.0.0.tgz"}}}\n';
    await writeFile(join(fixture.root, "package-lock.json"), lockfile);

    await expect(
      new PackageInstallBroker(sandbox()).execute({
        ...fixture.authorization,
        lockfileDigest: sha256(lockfile),
      }),
    ).rejects.toThrow("strong integrity binding");
  });

  it("fails closed when the package sandbox attestation is missing", () => {
    expect(
      () =>
        new PackageInstallBroker({
          protocol: "paseo-package-install-sandbox-v1",
          contained: false,
          run: vi.fn(),
        } as never),
    ).toThrow("sandbox is unavailable");
  });
});
