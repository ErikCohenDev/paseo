import { createHash } from "node:crypto";
import {
  lstat,
  mkdir,
  mkdtemp,
  opendir,
  readFile,
  realpath,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

import { ContainedEgressRunner } from "./contained-process.js";

export type PackageEcosystem = "npm";
export type LifecycleScriptMode = "disabled" | "enabled";

export interface PackageInstallAuthorization {
  ecosystem: PackageEcosystem;
  registry: string;
  workspacePath: string;
  manifestDigest: string;
  lockfileDigest: string;
  lifecycleScripts?: LifecycleScriptMode;
}

export interface PackageInstallCanonicalFacts {
  ecosystem: PackageEcosystem;
  registry: string;
  workspacePath: string;
  manifestPath: string;
  lockfilePath: string;
  manifestDigest: string;
  lockfileDigest: string;
  lifecycleScripts: "disabled";
}

export interface PackageInstallExecution {
  executable: "npm";
  argv: readonly string[];
  cwd: string;
  stateRoot: string;
  environment: Readonly<Record<string, string>>;
  registryOrigin: string;
}

export interface PackageInstallSandbox {
  readonly protocol: "paseo-package-install-sandbox-v1";
  readonly contained: true;
  run(execution: PackageInstallExecution): Promise<void>;
}

export interface PackageInstallResult extends PackageInstallCanonicalFacts {
  completed: true;
}

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const STRONG_SRI_PATTERN = /^(?:sha256|sha384|sha512)-[A-Za-z0-9+/]+={0,2}(?:\s+\S+)?$/;
const MAX_INSTALLED_ENTRIES = 250_000;
const MAX_INSTALLED_BYTES = 2 * 1024 * 1024 * 1024;

export class PackageInstallDeniedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PackageInstallDeniedError";
  }
}

export class ContainedPackageInstallSandbox implements PackageInstallSandbox {
  readonly protocol = "paseo-package-install-sandbox-v1" as const;
  readonly contained = true as const;

  constructor(private readonly runner: ContainedEgressRunner) {}

  async run(execution: PackageInstallExecution): Promise<void> {
    await this.runner.run({
      mode: "package-install",
      readRoot: execution.stateRoot,
      stateRoot: execution.stateRoot,
      cwd: execution.cwd,
      argv: execution.argv,
      environment: {
        ...execution.environment,
        HTTP_PROXY: "",
        HTTPS_PROXY: "",
        NO_PROXY: "",
      },
      destinationOrigin: execution.registryOrigin,
    });
  }
}

function digest(contents: Uint8Array): string {
  return createHash("sha256").update(contents).digest("hex");
}

function requireDigest(name: string, value: string): string {
  if (typeof value !== "string" || !SHA256_PATTERN.test(value)) {
    throw new PackageInstallDeniedError(`${name} must be a lowercase SHA-256 digest`);
  }
  return value;
}

function canonicalRegistry(rawRegistry: string): { url: string; origin: string } {
  if (typeof rawRegistry !== "string" || rawRegistry.length === 0 || rawRegistry.length > 2_048) {
    throw new PackageInstallDeniedError("Package registry is invalid");
  }
  let registry: URL;
  try {
    registry = new URL(rawRegistry);
  } catch {
    throw new PackageInstallDeniedError("Package registry is invalid");
  }
  if (
    registry.protocol !== "https:" ||
    registry.username ||
    registry.password ||
    registry.search ||
    registry.hash ||
    (registry.port && registry.port !== "443")
  ) {
    throw new PackageInstallDeniedError(
      "Package install requires a credential-free HTTPS registry on port 443",
    );
  }
  if (!registry.hostname) throw new PackageInstallDeniedError("Package registry has no hostname");
  if (!registry.pathname.endsWith("/")) registry.pathname += "/";
  return { url: registry.toString(), origin: registry.origin };
}

function runtimeSandboxIsValid(sandbox: PackageInstallSandbox): boolean {
  return (
    sandbox?.protocol === "paseo-package-install-sandbox-v1" &&
    sandbox.contained === true &&
    typeof sandbox.run === "function"
  );
}

async function requireAbsent(path: string, description: string): Promise<void> {
  try {
    await lstat(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw new PackageInstallDeniedError(`Cannot verify absence of ${description}`);
  }
  throw new PackageInstallDeniedError(
    `${description} is not bound by this package-install authorization`,
  );
}

function parseJsonObject(contents: Uint8Array, description: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(contents).toString("utf8"));
  } catch {
    throw new PackageInstallDeniedError(`${description} is not valid JSON`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PackageInstallDeniedError(`${description} is not a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function validateManifest(manifest: Uint8Array): void {
  const parsed = parseJsonObject(manifest, "npm manifest");
  if (parsed.workspaces !== undefined) {
    throw new PackageInstallDeniedError(
      "npm workspaces require manifest-set authorization and are unavailable in v1",
    );
  }
}

function validateLockfileRegistry(
  lockfile: Uint8Array,
  registry: { url: string; origin: string },
): void {
  const parsed = parseJsonObject(lockfile, "npm lockfile");
  if (parsed.lockfileVersion !== 2 && parsed.lockfileVersion !== 3) {
    throw new PackageInstallDeniedError("npm lockfile version is unsupported");
  }
  const pending: unknown[] = [parsed];
  while (pending.length > 0) {
    const value = pending.pop();
    if (!value || typeof value !== "object" || Array.isArray(value)) continue;
    for (const [key, child] of Object.entries(value)) {
      if (key === "resolved") {
        if (typeof child !== "string") {
          throw new PackageInstallDeniedError("npm lockfile contains an invalid resolved package");
        }
        const record = value as Record<string, unknown>;
        if (record.link === true) {
          throw new PackageInstallDeniedError(
            "npm lockfile contains an unsupported workspace link",
          );
        }
        let resolved: URL;
        try {
          resolved = new URL(child);
        } catch {
          throw new PackageInstallDeniedError("npm lockfile contains a non-registry package");
        }
        if (
          resolved.protocol !== "https:" ||
          resolved.username ||
          resolved.password ||
          resolved.origin !== registry.origin ||
          !resolved.pathname.startsWith(new URL(registry.url).pathname)
        ) {
          throw new PackageInstallDeniedError("npm lockfile contains a non-registry package");
        }
        if (typeof record.integrity !== "string" || !STRONG_SRI_PATTERN.test(record.integrity)) {
          throw new PackageInstallDeniedError(
            "npm lockfile package has no strong integrity binding",
          );
        }
      } else {
        pending.push(child);
      }
    }
  }
}

async function readCanonicalFacts(
  authorization: PackageInstallAuthorization,
): Promise<PackageInstallCanonicalFacts> {
  if (authorization.ecosystem !== "npm") {
    throw new PackageInstallDeniedError("Unsupported package ecosystem");
  }
  if ((authorization.lifecycleScripts ?? "disabled") !== "disabled") {
    throw new PackageInstallDeniedError(
      "Lifecycle scripts are unavailable in the v1 package-install broker",
    );
  }
  const expectedWorkspace = resolve(authorization.workspacePath);
  const workspacePath = await realpath(expectedWorkspace).catch(() => {
    throw new PackageInstallDeniedError("Package workspace does not exist");
  });
  if (workspacePath !== expectedWorkspace) {
    throw new PackageInstallDeniedError("Package workspace identity changed");
  }

  const manifestPath = join(workspacePath, "package.json");
  const lockfilePath = join(workspacePath, "package-lock.json");
  await Promise.all([
    requireAbsent(join(workspacePath, ".npmrc"), "workspace npm configuration"),
    requireAbsent(join(workspacePath, "npm-shrinkwrap.json"), "npm shrinkwrap"),
  ]);
  const [canonicalManifest, canonicalLockfile] = await Promise.all([
    realpath(manifestPath).catch(() => {
      throw new PackageInstallDeniedError("npm manifest does not exist");
    }),
    realpath(lockfilePath).catch(() => {
      throw new PackageInstallDeniedError("npm lockfile does not exist");
    }),
  ]);
  if (canonicalManifest !== manifestPath || canonicalLockfile !== lockfilePath) {
    throw new PackageInstallDeniedError(
      "Package manifest or lockfile is not a canonical workspace file",
    );
  }

  const [manifest, lockfile] = await Promise.all([
    readFile(canonicalManifest),
    readFile(canonicalLockfile),
  ]);
  validateManifest(manifest);
  const registry = canonicalRegistry(authorization.registry);
  validateLockfileRegistry(lockfile, registry);
  return {
    ecosystem: "npm",
    registry: registry.url,
    workspacePath,
    manifestPath,
    lockfilePath,
    manifestDigest: digest(manifest),
    lockfileDigest: digest(lockfile),
    lifecycleScripts: "disabled",
  };
}

async function pathExists(path: string): Promise<boolean> {
  try {
    await lstat(path);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

async function validateInstalledTree(root: string): Promise<void> {
  const canonicalRoot = await realpath(root).catch(() => {
    throw new PackageInstallDeniedError("Contained npm install produced no node_modules tree");
  });
  if (canonicalRoot !== root) {
    throw new PackageInstallDeniedError(
      "Contained npm install produced a non-canonical node_modules tree",
    );
  }
  let entries = 0;
  let bytes = 0;
  const pending = [root];
  while (pending.length > 0) {
    const directory = pending.pop()!;
    const handle = await opendir(directory);
    for await (const entry of handle) {
      entries += 1;
      if (entries > MAX_INSTALLED_ENTRIES) {
        throw new PackageInstallDeniedError("Installed package tree exceeds its entry limit");
      }
      const path = join(directory, entry.name);
      const metadata = await lstat(path);
      if (metadata.isDirectory()) {
        pending.push(path);
      } else if (metadata.isFile()) {
        bytes += metadata.size;
        if (bytes > MAX_INSTALLED_BYTES) {
          throw new PackageInstallDeniedError("Installed package tree exceeds its byte limit");
        }
      } else if (metadata.isSymbolicLink()) {
        const target = await realpath(path).catch(() => {
          throw new PackageInstallDeniedError("Installed package tree contains a broken symlink");
        });
        if (target !== root && !target.startsWith(`${root}/`)) {
          throw new PackageInstallDeniedError(
            "Installed package tree contains an escaping symlink",
          );
        }
      } else {
        throw new PackageInstallDeniedError(
          "Installed package tree contains an unsupported file type",
        );
      }
    }
  }
}

export class PackageInstallBroker {
  constructor(private readonly sandbox: PackageInstallSandbox) {
    if (!runtimeSandboxIsValid(sandbox)) {
      throw new PackageInstallDeniedError("Contained package-install sandbox is unavailable");
    }
  }

  async canonicalize(
    authorization: PackageInstallAuthorization,
  ): Promise<PackageInstallCanonicalFacts> {
    return await readCanonicalFacts(authorization);
  }

  async execute(authorization: PackageInstallAuthorization): Promise<PackageInstallResult> {
    if (!runtimeSandboxIsValid(this.sandbox)) {
      throw new PackageInstallDeniedError("Contained package-install sandbox is unavailable");
    }
    const expectedManifestDigest = requireDigest("manifestDigest", authorization.manifestDigest);
    const expectedLockfileDigest = requireDigest("lockfileDigest", authorization.lockfileDigest);
    const facts = await readCanonicalFacts(authorization);
    if (
      facts.manifestDigest !== expectedManifestDigest ||
      facts.lockfileDigest !== expectedLockfileDigest
    ) {
      throw new PackageInstallDeniedError(
        "Package manifest or lockfile changed after authorization",
      );
    }

    const stateDirectory = await mkdtemp(
      join(dirname(facts.workspacePath), ".paseo-package-install-"),
    );
    const stagedWorkspace = join(stateDirectory, "workspace");
    const homeDirectory = join(stateDirectory, "home");
    const userConfig = join(stateDirectory, "npmrc");
    const cacheDirectory = join(stateDirectory, "cache");
    const stagedNodeModules = join(stagedWorkspace, "node_modules");
    const targetNodeModules = join(facts.workspacePath, "node_modules");
    const previousNodeModules = join(stateDirectory, "previous-node_modules");
    let previousMoved = false;
    try {
      await Promise.all([
        mkdir(stagedWorkspace, { mode: 0o700 }),
        mkdir(homeDirectory, { mode: 0o700 }),
        mkdir(cacheDirectory, { mode: 0o700 }),
        writeFile(userConfig, "", { mode: 0o600, flag: "wx" }),
      ]);
      const [manifest, lockfile] = await Promise.all([
        readFile(facts.manifestPath),
        readFile(facts.lockfilePath),
      ]);
      if (digest(manifest) !== facts.manifestDigest || digest(lockfile) !== facts.lockfileDigest) {
        throw new PackageInstallDeniedError(
          "Package manifest or lockfile changed during snapshot creation",
        );
      }
      await Promise.all([
        writeFile(join(stagedWorkspace, "package.json"), manifest, { mode: 0o600, flag: "wx" }),
        writeFile(join(stagedWorkspace, "package-lock.json"), lockfile, {
          mode: 0o600,
          flag: "wx",
        }),
      ]);

      const environment: Record<string, string> = {
        HOME: homeDirectory,
        PATH: process.env.PATH ?? "",
        TMPDIR: `${stateDirectory}/`,
        TMP: stateDirectory,
        TEMP: stateDirectory,
        npm_config_audit: "false",
        npm_config_cache: cacheDirectory,
        npm_config_fund: "false",
        npm_config_ignore_scripts: "true",
        npm_config_offline: "false",
        npm_config_registry: facts.registry,
        npm_config_userconfig: userConfig,
      };
      await this.sandbox.run({
        executable: "npm",
        argv: ["ci", "--registry", facts.registry, "--no-audit", "--no-fund", "--ignore-scripts"],
        cwd: stagedWorkspace,
        stateRoot: stateDirectory,
        environment,
        registryOrigin: canonicalRegistry(facts.registry).origin,
      });

      const [stagedManifest, stagedLockfile] = await Promise.all([
        readFile(join(stagedWorkspace, "package.json")),
        readFile(join(stagedWorkspace, "package-lock.json")),
      ]);
      const postcondition = await readCanonicalFacts(authorization).catch(() => {
        throw new PackageInstallDeniedError("Package install changed its authorized inputs");
      });
      if (
        digest(stagedManifest) !== facts.manifestDigest ||
        digest(stagedLockfile) !== facts.lockfileDigest ||
        postcondition.workspacePath !== facts.workspacePath ||
        postcondition.manifestDigest !== facts.manifestDigest ||
        postcondition.lockfileDigest !== facts.lockfileDigest
      ) {
        throw new PackageInstallDeniedError("Package install changed its authorized inputs");
      }
      await validateInstalledTree(stagedNodeModules);

      if (await pathExists(targetNodeModules)) {
        const metadata = await lstat(targetNodeModules);
        if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
          throw new PackageInstallDeniedError("Existing node_modules is not a canonical directory");
        }
        await rename(targetNodeModules, previousNodeModules);
        previousMoved = true;
      }
      try {
        await rename(stagedNodeModules, targetNodeModules);
      } catch (error) {
        if (previousMoved && !(await pathExists(targetNodeModules))) {
          await rename(previousNodeModules, targetNodeModules).catch(() => undefined);
        }
        throw error;
      }
      previousMoved = false;
      return { ...facts, completed: true };
    } finally {
      if (previousMoved && !(await pathExists(targetNodeModules))) {
        await rename(previousNodeModules, targetNodeModules).catch(() => undefined);
      }
      await rm(stateDirectory, { recursive: true, force: true });
    }
  }
}
