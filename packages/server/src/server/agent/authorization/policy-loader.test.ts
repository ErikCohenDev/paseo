import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import {
  canonicalizePolicyValue,
  loadPermissionPolicy,
  parsePermissionPolicy,
} from "./policy-loader.js";

const policy = {
  version: "paseo-permission-policy-v1",
  profiles: {
    "review-readonly": {
      allowed_actions: ["agent.inspect"],
      automatic_actions: ["agent.inspect"],
    },
    "developer-default": {
      allowed_actions: ["agent.inspect", "agent.create.child"],
      automatic_actions: ["agent.inspect", "agent.create.child"],
    },
  },
  provider_admission: {
    claude: { profiles: ["review-readonly"], protocol: "claude-v1", readonly_mode: "plan" },
    codex: { profiles: ["review-readonly"], protocol: "codex-v1", readonly_mode: "read-only" },
    copilot: { profiles: ["review-readonly"], protocol: "acp-v1", readonly_mode: "plan" },
    opencode: { profiles: ["review-readonly"], protocol: "opencode-v1", readonly_mode: "plan" },
    omp: { profiles: ["developer-default"], protocol: "omp-rpc-v17" },
  },
  canonical_actions: ["agent.create.child", "agent.inspect"],
  host_routes: {
    get_agent_status: { action: "agent.inspect", canonicalizer: "agent-id-v1" },
  },
  risk_rules: {
    "agent.create.child": { tier: "R1", treatment: "AUTOMATIC" },
    "agent.inspect": { tier: "R0", treatment: "AUTOMATIC" },
  },
  grant_maxima: {
    default_r2: { ttl_seconds: 1800, uses: 20 },
    git_push_branch: { ttl_seconds: 600, uses: 3 },
  },
  sandbox: {
    profile_protocol: "paseo-session-sandbox-v1",
    model_gateway_protocol: "paseo-model-gateway-v1",
    agent_socket_protocol: "paseo-agent-control-v1",
    egress_protocol: "paseo-contained-egress-v1",
    package_install_protocol: "paseo-package-install-sandbox-v1",
    git_push_protocol: "paseo-git-push-sandbox-v1",
    writable_provider: "omp",
  },
  defaults: {
    unknown_action: "DENY",
    unsupported_provider: "READ_ONLY",
    missing_containment: "READ_ONLY",
    missing_policy: "READ_ONLY",
  },
} as const;

describe("permission policy loader", () => {
  it("parses the normative contract and derives a deterministic digest", () => {
    const first = parsePermissionPolicy(policy);
    const second = parsePermissionPolicy({ ...policy });

    expect(first.policy.version).toBe("paseo-permission-policy-v1");
    expect(first.digest).toMatch(/^[0-9a-f]{64}$/);
    expect(first.digest).toBe(second.digest);
  });

  it("rejects unknown fields, wildcard actions, and incomplete risk rules", () => {
    expect(() => parsePermissionPolicy({ ...policy, unknown: true })).toThrow();
    expect(() =>
      parsePermissionPolicy({
        ...policy,
        canonical_actions: [...policy.canonical_actions, "agent.*"],
      }),
    ).toThrow();
    expect(() =>
      parsePermissionPolicy({
        ...policy,
        risk_rules: { "agent.inspect": policy.risk_rules["agent.inspect"] },
      }),
    ).toThrow();
  });

  it("returns an unavailable state for missing and invalid policy files", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-policy-"));
    const missing = await loadPermissionPolicy(join(directory, "missing.json"));
    expect(missing).toMatchObject({ status: "unavailable", reason: "missing" });

    const invalidPath = join(directory, "invalid.json");
    await writeFile(invalidPath, "{\"version\":\"wrong\"}", "utf8");
    const invalid = await loadPermissionPolicy(invalidPath);
    expect(invalid).toMatchObject({ status: "unavailable", reason: "invalid" });
  });

  it("rejects credential material", () => {
    expect(() =>
      parsePermissionPolicy({
        ...policy,
        profiles: {
          ...policy.profiles,
          "sk-1234567890abcdefghijklmnop": {
            automatic_actions: ["agent.inspect"],
          },
        },
      }),
    ).toThrow("must not contain credential material");
  });

  it("matches the shared canonicalization contract", () => {
    expect(canonicalizePolicyValue({ z: 0, a: true, m: null })).toBe('{"a":true,"m":null,"z":0}');
    expect(
      canonicalizePolicyValue({
        profiles: ["review-readonly", "developer-default"],
        limits: { uses: 3, seconds: 600 },
      }),
    ).toBe(
      '{"limits":{"seconds":600,"uses":3},"profiles":["review-readonly","developer-default"]}',
    );
  });
});
