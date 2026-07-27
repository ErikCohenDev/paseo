import { createHash } from "node:crypto";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import {
  canonicalizePolicyValue,
  loadInstalledPermissionPolicy,
  loadPermissionPolicy,
  parsePermissionPolicy,
} from "./policy-loader.js";

const actionSchema = {
  type: "string",
  pattern: "^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$",
};
const profileSchema = {
  type: "object",
  additionalProperties: false,
  required: ["allowed_actions", "automatic_actions"],
  properties: {
    allowed_actions: { type: "array", uniqueItems: true, items: actionSchema },
    automatic_actions: { type: "array", uniqueItems: true, items: actionSchema },
  },
};
const schemaContents = JSON.stringify({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: [
    "version",
    "profiles",
    "provider_admission",
    "canonical_actions",
    "host_routes",
    "risk_rules",
    "non_executable_actions",
    "audit_controls",
    "agent_lineage",
    "package_install",
    "grant_maxima",
    "sandbox",
    "defaults",
  ],
  properties: {
    version: { const: "paseo-permission-policy-v1" },
    profiles: {
      type: "object",
      additionalProperties: false,
      required: ["review-readonly", "developer-default"],
      properties: {
        "review-readonly": profileSchema,
        "developer-default": profileSchema,
      },
    },
    provider_admission: { type: "object", minProperties: 1 },
    canonical_actions: {
      type: "array",
      minItems: 1,
      uniqueItems: true,
      items: actionSchema,
    },
    host_routes: { type: "object" },
    risk_rules: { type: "object" },
    non_executable_actions: { type: "object" },
    audit_controls: { type: "object" },
    agent_lineage: { type: "object" },
    package_install: { type: "object" },
    grant_maxima: { type: "object" },
    sandbox: { type: "object" },
    defaults: { type: "object" },
  },
});
const schemaDigest = createHash("sha256").update(schemaContents, "utf8").digest("hex");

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
  canonical_actions: [
    "agent.create.child",
    "agent.inspect",
    "cloud.golden.mutate",
    "github.pr.create",
  ],
  host_routes: {
    create_agent: { action: "agent.create.child", canonicalizer: "agent-create-v1" },
    get_agent_status: { action: "agent.inspect", canonicalizer: "agent-id-v1" },
  },
  risk_rules: {
    "agent.create.child": { tier: "R1", treatment: "AUTOMATIC" },
    "agent.inspect": { tier: "R0", treatment: "AUTOMATIC" },
    "cloud.golden.mutate": { tier: "R4", treatment: "DENY" },
    "github.pr.create": { tier: "R2", treatment: "TASK_GRANT" },
  },
  non_executable_actions: {
    "cloud.golden.mutate": "DENY_ONLY",
    "github.pr.create": "PLANNED",
  },
  audit_controls: {
    durable_actions: ["agent.create.child"],
    public_read: {
      max_requests_per_session: 256,
      max_concurrent_requests_per_session: 8,
      max_response_bytes_per_request: 8_388_608,
      max_response_bytes_per_session: 67_108_864,
      max_transport_overread_bytes_per_request: 65_536,
    },
  },
  agent_lineage: {
    max_depth: 4,
    max_live_descendants: 16,
    max_descendants_per_root_agent_epoch: 1024,
  },
  package_install: { baseline_registries: ["https://registry.npmjs.org/"] },
  grant_maxima: {
    default_r2: { ttl_seconds: 1800, uses: 20 },
    git_push_branch: { ttl_seconds: 600, uses: 3 },
  },
  sandbox: {
    profile_protocol: "paseo-session-sandbox-v2",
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

function parse(value: unknown = policy) {
  return parsePermissionPolicy(value, schemaContents, schemaDigest);
}

describe("permission policy loader", () => {
  it("parses the normative contract and derives a deterministic digest", () => {
    const first = parse();
    const second = parse({ ...policy });

    expect(first.policy.version).toBe("paseo-permission-policy-v1");
    expect(first.digest).toMatch(/^[0-9a-f]{64}$/);
    expect(first.digest).toBe(second.digest);
  });

  it("rejects schema drift before validating policy", () => {
    expect(() => parsePermissionPolicy(policy, schemaContents, "0".repeat(64))).toThrow(
      "schema digest mismatch",
    );
  });

  it("rejects unknown fields, wildcard actions, and incomplete risk rules", () => {
    expect(() => parse({ ...policy, unknown: true })).toThrow();
    expect(() =>
      parse({
        ...policy,
        canonical_actions: [...policy.canonical_actions, "agent.*"],
      }),
    ).toThrow();
    expect(() =>
      parse({
        ...policy,
        risk_rules: { "agent.inspect": policy.risk_rules["agent.inspect"] },
      }),
    ).toThrow("exactly cover canonical actions");
  });

  it.each([
    [
      "route/classification coverage",
      { ...policy, non_executable_actions: { "cloud.golden.mutate": "DENY_ONLY" } },
      "must be routed or classified",
    ],
    [
      "deny-only treatment",
      {
        ...policy,
        risk_rules: {
          ...policy.risk_rules,
          "cloud.golden.mutate": { tier: "R4", treatment: "BROKER_ONLY" },
        },
      },
      "must use DENY treatment",
    ],
    [
      "planned action advertisement",
      {
        ...policy,
        profiles: {
          ...policy.profiles,
          "developer-default": {
            ...policy.profiles["developer-default"],
            allowed_actions: [
              ...policy.profiles["developer-default"].allowed_actions,
              "github.pr.create",
            ],
          },
        },
      },
      "advertises planned action",
    ],
    [
      "route targeting non-executable action",
      {
        ...policy,
        host_routes: {
          ...policy.host_routes,
          create_pr: { action: "github.pr.create", canonicalizer: "pr-create-v1" },
        },
      },
      "targets non-executable action",
    ],
  ])("rejects the %s invariant", (_label, value, message) => {
    expect(() => parse(value)).toThrow(message);
  });

  it("rejects invalid durable actions, registry URLs, lineage bounds, and public-read ceilings", () => {
    expect(() =>
      parse({
        ...policy,
        audit_controls: { ...policy.audit_controls, durable_actions: ["unknown.action"] },
      }),
    ).toThrow("not canonical");
    expect(() =>
      parse({
        ...policy,
        package_install: { baseline_registries: ["https://token@example.com/"] },
      }),
    ).toThrow("public HTTPS origin");
    expect(() =>
      parse({
        ...policy,
        agent_lineage: {
          ...policy.agent_lineage,
          max_live_descendants: 17,
          max_descendants_per_root_agent_epoch: 16,
        },
      }),
    ).toThrow("epoch ceiling");
    expect(() =>
      parse({
        ...policy,
        audit_controls: {
          ...policy.audit_controls,
          public_read: {
            ...policy.audit_controls.public_read,
            max_response_bytes_per_request: 1024,
            max_response_bytes_per_session: 512,
          },
        },
      }),
    ).toThrow("internally inconsistent");
  });

  it("loads policy only when the installed security manifest attests the schema", async () => {
    const paseoHome = await mkdtemp(join(tmpdir(), "paseo-policy-"));
    const policyRoot = join(paseoHome, "policy");
    const stateRoot = join(paseoHome, "product-context", "install-state");
    await mkdir(policyRoot, { recursive: true });
    await mkdir(stateRoot, { recursive: true });
    await writeFile(join(policyRoot, "permission-policy.json"), JSON.stringify(policy), "utf8");
    await writeFile(join(policyRoot, "permission-policy.schema.json"), schemaContents, "utf8");
    await writeFile(
      join(stateRoot, "security.json"),
      JSON.stringify({
        files: [
          {
            target: ".paseo/policy/permission-policy.schema.json",
            sha256: schemaDigest,
          },
        ],
      }),
      "utf8",
    );

    await expect(loadInstalledPermissionPolicy(paseoHome)).resolves.toMatchObject({
      status: "ready",
    });
  });

  it("returns an unavailable state for missing and invalid policy files", async () => {
    const directory = await mkdtemp(join(tmpdir(), "paseo-policy-"));
    const schemaPath = join(directory, "schema.json");
    await writeFile(schemaPath, schemaContents, "utf8");
    const missing = await loadPermissionPolicy(
      join(directory, "missing.json"),
      schemaPath,
      schemaDigest,
    );
    expect(missing).toMatchObject({ status: "unavailable", reason: "missing" });

    const invalidPath = join(directory, "invalid.json");
    await writeFile(invalidPath, '{"version":"wrong"}', "utf8");
    const invalid = await loadPermissionPolicy(invalidPath, schemaPath, schemaDigest);
    expect(invalid).toMatchObject({ status: "unavailable", reason: "invalid" });
  });

  it("rejects credential material", () => {
    expect(() =>
      parse({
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
