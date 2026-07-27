import {
  spawn,
  type ChildProcessWithoutNullStreams,
  type SpawnOptionsWithoutStdio,
} from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { OmpRuntimeLaunch } from "../providers/omp/runtime.js";
import {
  attestOmpContainment,
  OmpContainmentDeniedError,
  type OmpContainmentAttestation,
} from "./attestation.js";
import {
  resolveOmpModelGateway,
  writeOmpGatewayConfiguration,
  type OmpModelGatewayConfig,
} from "./model-gateway.js";

const SAFE_ENVIRONMENT_NAMES = new Set([
  "CI",
  "COLORTERM",
  "DEVELOPER_DIR",
  "FORCE_COLOR",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "NO_COLOR",
  "NODE_ENV",
  "PATH",
  "SDKROOT",
  "TERM",
  "TZ",
]);

export interface ContainedOmpLaunch {
  command: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
  sessionRoot: string;
  attestation: OmpContainmentAttestation;
  gateway: OmpModelGatewayConfig;
}

export interface BuildContainedOmpLaunchOptions {
  environment?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  sessionRoot?: string;
}

type SpawnContainedProcess = (
  command: string,
  args: readonly string[],
  options: SpawnOptionsWithoutStdio & { stdio: ["pipe", "pipe", "pipe"] },
) => ChildProcessWithoutNullStreams;

function createPrivateSessionRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "paseo-omp-"));
  mkdirSync(join(root, "home"), { mode: 0o700 });
  mkdirSync(join(root, "tmp"), { mode: 0o700 });
  return root;
}

function containedEnvironment(
  environment: NodeJS.ProcessEnv,
  launchEnvironment: Record<string, string> | undefined,
  sessionRoot: string,
): NodeJS.ProcessEnv {
  const merged = { ...environment, ...launchEnvironment };
  const result: NodeJS.ProcessEnv = {};
  for (const name of SAFE_ENVIRONMENT_NAMES) {
    const value = merged[name];
    if (value !== undefined) {
      result[name] = value;
    }
  }
  const home = join(sessionRoot, "home");
  const temporary = join(sessionRoot, "tmp");
  return {
    ...result,
    HOME: home,
    TMPDIR: `${temporary}/`,
    TMP: temporary,
    TEMP: temporary,
    XDG_CACHE_HOME: join(home, ".cache"),
    XDG_CONFIG_HOME: join(home, ".config"),
    XDG_DATA_HOME: join(home, ".local", "share"),
    XDG_STATE_HOME: join(home, ".local", "state"),
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    PASEO_CONTAINMENT_PROTOCOL: "paseo-session-sandbox-v1",
  };
}

export function buildContainedOmpLaunch(
  launch: OmpRuntimeLaunch,
  options: BuildContainedOmpLaunchOptions = {},
): ContainedOmpLaunch {
  if (!launch.argv[0]) {
    throw new OmpContainmentDeniedError("OMP command is unavailable");
  }
  const environment = options.environment ?? process.env;
  const platform = options.platform ?? process.platform;
  if (platform !== "darwin" && platform !== "linux") {
    throw new OmpContainmentDeniedError(`unsupported containment platform: ${platform}`);
  }
  const attestation = attestOmpContainment(environment);
  const gateway = resolveOmpModelGateway(environment, platform);
  const sessionRoot = options.sessionRoot ?? createPrivateSessionRoot();
  const home = join(sessionRoot, "home");
  try {
    mkdirSync(home, { recursive: true, mode: 0o700 });
    mkdirSync(join(sessionRoot, "tmp"), { recursive: true, mode: 0o700 });
    writeOmpGatewayConfiguration(home, gateway);
  } catch (error) {
    if (!options.sessionRoot) {
      rmSync(sessionRoot, { recursive: true, force: true });
    }
    if (error instanceof OmpContainmentDeniedError) {
      throw error;
    }
    throw new OmpContainmentDeniedError("private OMP home could not be initialized");
  }

  const args = [
    "--profile",
    attestation.profilePath,
    "--workspace",
    launch.cwd,
    "--session-root",
    sessionRoot,
    "--gateway-port",
    String(gateway.port),
    ...(platform === "linux" && gateway.socketPath
      ? ["--gateway-socket", gateway.socketPath]
      : []),
    "--",
    ...launch.argv,
  ];
  return {
    command: attestation.launcherPath,
    args,
    cwd: launch.cwd,
    env: containedEnvironment(environment, launch.env, sessionRoot),
    sessionRoot,
    attestation,
    gateway,
  };
}

function spawnPreparedOmp(
  contained: ContainedOmpLaunch,
  spawnProcess: SpawnContainedProcess,
): ChildProcessWithoutNullStreams {
  let child: ChildProcessWithoutNullStreams;
  try {
    child = spawnProcess(contained.command, contained.args, {
      cwd: contained.cwd,
      env: contained.env,
      stdio: ["pipe", "pipe", "pipe"],
      detached: process.platform !== "win32",
      windowsHide: true,
    });
  } catch {
    rmSync(contained.sessionRoot, { recursive: true, force: true });
    throw new OmpContainmentDeniedError("governed launcher could not start");
  }
  const cleanup = () => rmSync(contained.sessionRoot, { recursive: true, force: true });
  child.once("exit", cleanup);
  child.once("error", cleanup);
  return child;
}

export function spawnContainedOmp(
  launch: OmpRuntimeLaunch,
  spawnProcess: SpawnContainedProcess = spawn,
): ChildProcessWithoutNullStreams {
  return spawnPreparedOmp(buildContainedOmpLaunch(launch), spawnProcess);
}

export function createContainedOmpSpawner(
  environment: NodeJS.ProcessEnv,
  spawnProcess: SpawnContainedProcess = spawn,
): (launch: OmpRuntimeLaunch) => ChildProcessWithoutNullStreams {
  const pinnedEnvironment = { ...environment };
  return (launch) =>
    spawnPreparedOmp(buildContainedOmpLaunch(launch, { environment: pinnedEnvironment }), spawnProcess);
}
