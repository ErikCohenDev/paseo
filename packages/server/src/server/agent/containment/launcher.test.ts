import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { OMP_CONTAINMENT_DENIAL } from "./attestation.js";
import { buildContainedOmpLaunch } from "./launcher.js";

const roots: string[] = [];

function sha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function fixtureEnvironment(root: string): NodeJS.ProcessEnv {
  const launcher = join(root, "paseo-contained-session");
  const profile = join(root, "omp-session.sb");
  writeFileSync(launcher, "#!/bin/sh\nexit 126\n", { mode: 0o700 });
  chmodSync(launcher, 0o700);
  writeFileSync(profile, "(version 1)\n(deny default)\n", { mode: 0o600 });
  return {
    PATH: "/usr/bin:/bin",
    PASEO_OMP_CONTAINMENT_LAUNCHER: launcher,
    PASEO_OMP_CONTAINMENT_LAUNCHER_SHA256: sha256(launcher),
    PASEO_OMP_CONTAINMENT_PROFILE: profile,
    PASEO_OMP_CONTAINMENT_PROFILE_SHA256: sha256(profile),
    PASEO_OMP_CONTAINMENT_PROTOCOL: "paseo-session-sandbox-v2",
    PASEO_OMP_MODEL_GATEWAY_PROTOCOL: "paseo-model-gateway-v1",
    PASEO_OMP_MODEL_GATEWAY_URL: "http://localhost:47653",
  };
}

afterEach(() => {
  for (const root of roots.splice(0)) {
    rmSync(root, { recursive: true, force: true });
  }
});

describe("OMP whole-process containment", () => {
  it("wraps the complete OMP argv and strips host credentials", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "paseo-containment-test-")));
    roots.push(root);
    const workspace = join(root, "workspace");
    const sessionRoot = join(root, "session");
    mkdirSync(workspace);
    mkdirSync(sessionRoot);
    const environment = {
      ...fixtureEnvironment(root),
      ANTHROPIC_API_KEY: "anthropic-secret",
      AWS_SECRET_ACCESS_KEY: "aws-secret",
      SSH_AUTH_SOCK: "/tmp/agent.sock",
    };

    const contained = buildContainedOmpLaunch(
      {
        argv: ["omp", "--mode", "rpc-ui", "--model", "anthropic/claude-sonnet"],
        cwd: workspace,
        env: { OPENAI_API_KEY: "openai-secret", TERM: "xterm-256color" },
      },
      { environment, platform: "darwin", sessionRoot },
    );

    expect(contained.command).toBe(environment.PASEO_OMP_CONTAINMENT_LAUNCHER);
    expect(contained.args.slice(-6)).toEqual([
      "--",
      "omp",
      "--mode",
      "rpc-ui",
      "--model",
      "anthropic/claude-sonnet",
    ]);
    expect(contained.args).toContain(environment.PASEO_OMP_CONTAINMENT_PROFILE);
    expect(contained.env.HOME).toBe(join(sessionRoot, "home"));
    expect(contained.env.TMPDIR).toBe(`${join(sessionRoot, "tmp")}/`);
    expect(contained.env.TERM).toBe("xterm-256color");
    expect(contained.env.ANTHROPIC_API_KEY).toBeUndefined();
    expect(contained.env.OPENAI_API_KEY).toBeUndefined();
    expect(contained.env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(contained.env.SSH_AUTH_SOCK).toBeUndefined();

    const models = JSON.parse(
      readFileSync(join(sessionRoot, "home", ".omp", "agent", "models.json"), "utf8"),
    );
    expect(models).toEqual({
      providers: {
        anthropic: { auth: "none", baseUrl: "http://localhost:47653/anthropic" },
        openai: { auth: "none", baseUrl: "http://localhost:47653/openai/v1" },
      },
    });
  });

  it("canonicalizes the private session root before deriving lease paths", () => {
    const rawRoot = mkdtempSync(join(tmpdir(), "paseo-containment-alias-test-"));
    roots.push(rawRoot);
    const root = realpathSync(rawRoot);
    const workspace = join(root, "workspace");
    const sessionRoot = join(rawRoot, "session");
    mkdirSync(workspace);
    mkdirSync(sessionRoot);

    const contained = buildContainedOmpLaunch(
      {
        argv: ["omp"],
        cwd: workspace,
        authorizationSessionId: "11111111-1111-4111-8111-111111111111",
        agentId: "22222222-2222-4222-8222-222222222222",
      },
      { environment: fixtureEnvironment(root), platform: "darwin", sessionRoot },
    );

    const canonicalSessionRoot = realpathSync(sessionRoot);
    expect(contained.sessionRoot).toBe(canonicalSessionRoot);
    expect(contained.loopback?.receiptPath).toBe(
      join(canonicalSessionRoot, "loopback-lease-receipt.json"),
    );
    expect(contained.args).toContain(canonicalSessionRoot);
  });

  it("denies with a stable read-only result when attestation is missing", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "paseo-containment-test-")));
    roots.push(root);
    const workspace = join(root, "workspace");
    const sessionRoot = join(root, "session");
    mkdirSync(workspace);
    mkdirSync(sessionRoot);

    expect(() =>
      buildContainedOmpLaunch(
        { argv: ["omp"], cwd: workspace },
        { environment: {}, platform: "darwin", sessionRoot },
      ),
    ).toThrow(OMP_CONTAINMENT_DENIAL);
  });

  it("denies modified launcher controls instead of falling back to native OMP", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "paseo-containment-test-")));
    roots.push(root);
    const workspace = join(root, "workspace");
    const sessionRoot = join(root, "session");
    mkdirSync(workspace);
    mkdirSync(sessionRoot);
    const environment = fixtureEnvironment(root);
    writeFileSync(environment.PASEO_OMP_CONTAINMENT_LAUNCHER!, "#!/bin/sh\nexit 0\n");

    expect(() =>
      buildContainedOmpLaunch(
        { argv: ["omp"], cwd: workspace },
        { environment, platform: "darwin", sessionRoot },
      ),
    ).toThrow("containment control digest mismatch");
  });

  it("constructs Linux launch arguments with only the agent gateway socket", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "paseo-containment-test-")));
    roots.push(root);
    const workspace = join(root, "workspace");
    const sessionRoot = join(root, "session");
    mkdirSync(workspace);
    mkdirSync(sessionRoot);
    const environment = {
      ...fixtureEnvironment(root),
      PASEO_OMP_MODEL_GATEWAY_SOCKET: "/run/user/1000/paseo-agent/model-gateway.sock",
    };

    const contained = buildContainedOmpLaunch(
      { argv: ["omp"], cwd: workspace },
      { environment, platform: "linux", sessionRoot },
    );

    expect(contained.args).toContain("--gateway-socket");
    expect(contained.args).toContain(environment.PASEO_OMP_MODEL_GATEWAY_SOCKET);
    expect(contained.args).not.toContain("--share-net");
  });
});
