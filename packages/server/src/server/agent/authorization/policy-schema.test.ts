import { describe, expect, it } from "vitest";

import {
  PERMISSION_POLICY_SCHEMA_SHA256,
  PermissionPolicySchema,
} from "./policy-schema.generated.js";

const validPolicy = {
  version: "paseo-permission-policy-v1",
  profiles: {
    "review-readonly": {
      allowed_actions: ["agent.inspect"],
      automatic_actions: ["agent.inspect"],
    },
    "developer-default": {
      allowed_actions: ["agent.inspect"],
      automatic_actions: ["agent.inspect"],
    },
  },
  provider_admission: {
    claude: { profiles: ["review-readonly"], protocol: "claude-v1" },
    codex: { profiles: ["review-readonly"], protocol: "codex-v1" },
    copilot: { profiles: ["review-readonly"], protocol: "acp-v1" },
    opencode: { profiles: ["review-readonly"], protocol: "opencode-v1" },
    pi: { profiles: ["review-readonly"], protocol: "pi-v1" },
    omp: { profiles: ["developer-default"], protocol: "omp-rpc-v17" },
  },
  canonical_actions: ["agent.inspect"],
  host_routes: {
    get_agent_status: { action: "agent.inspect", canonicalizer: "agent-id-v1" },
  },
  risk_rules: {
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

describe("generated permission policy schema", () => {
  it("accepts the supported provider matrix", () => {
    expect(PermissionPolicySchema.parse(validPolicy)).toEqual(validPolicy);
    expect(PERMISSION_POLICY_SCHEMA_SHA256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("rejects unknown fields and wildcard actions", () => {
    expect(() => PermissionPolicySchema.parse({ ...validPolicy, extra: true })).toThrow();
    expect(() =>
      PermissionPolicySchema.parse({
        ...validPolicy,
        canonical_actions: ["agent.*"],
      }),
    ).toThrow();
  });
});
