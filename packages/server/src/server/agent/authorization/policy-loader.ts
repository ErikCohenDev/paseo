import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

import {
  PermissionPolicySchema,
  type PermissionPolicy,
} from "./policy-schema.generated.js";

const SECRET_VALUE_PATTERN = /(?:sk-[A-Za-z0-9_-]{16,}|gh[opsu]_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

export interface LoadedPermissionPolicy {
  status: "ready";
  policy: PermissionPolicy;
  digest: string;
}

export interface UnavailablePermissionPolicy {
  status: "unavailable";
  reason: "missing" | "invalid" | "unreadable";
  detail: string;
}

export type PermissionPolicyLoadResult =
  | LoadedPermissionPolicy
  | UnavailablePermissionPolicy;

export function canonicalizePolicyValue(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Canonical JSON does not support non-finite numbers");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizePolicyValue).join(",")}]`;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(
        ([key, item]) =>
          `${JSON.stringify(key)}:${canonicalizePolicyValue(item)}`,
      );
    return `{${entries.join(",")}}`;
  }
  throw new TypeError(`Unsupported canonical JSON value: ${typeof value}`);
}

function rejectEmbeddedSecrets(value: unknown): void {
  if (typeof value === "string") {
    if (SECRET_VALUE_PATTERN.test(value)) {
      throw new Error("Permission policy must not contain credential material");
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) rejectEmbeddedSecrets(item);
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      rejectEmbeddedSecrets(key);
      rejectEmbeddedSecrets(item);
    }
  }
}

function validatePolicyInvariants(policy: PermissionPolicy): void {
  const actions = new Set(policy.canonical_actions);
  const riskActions = new Set(Object.keys(policy.risk_rules));
  if (
    actions.size !== riskActions.size ||
    [...actions].some((action) => !riskActions.has(action))
  ) {
    throw new Error("Permission policy risk rules must exactly cover canonical actions");
  }

  for (const [profileName, profile] of Object.entries(policy.profiles)) {
    const allowed = new Set(profile.allowed_actions);
    for (const action of allowed) {
      if (!actions.has(action)) {
        throw new Error(`Permission profile ${profileName} references unknown action ${action}`);
      }
    }
    for (const action of profile.automatic_actions) {
      const rule = policy.risk_rules[action];
      if (!allowed.has(action)) {
        throw new Error(`Permission profile ${profileName} exceeds its action ceiling`);
      }
      if (!rule || rule.treatment !== "AUTOMATIC") {
        throw new Error(
          `Permission profile ${profileName} automatically grants non-automatic action ${action}`,
        );
      }
    }
  }

  for (const [routeName, route] of Object.entries(policy.host_routes)) {
    if (!actions.has(route.action)) {
      throw new Error(`Host route ${routeName} references unknown action ${route.action}`);
    }
  }

  for (const [provider, admission] of Object.entries(policy.provider_admission)) {
    for (const profile of admission.profiles) {
      if (!(profile in policy.profiles)) {
        throw new Error(`Provider ${provider} references unknown profile ${profile}`);
      }
    }
    if (
      provider !== policy.sandbox.writable_provider &&
      admission.profiles.includes("developer-default")
    ) {
      throw new Error(`Unsupported writable provider admission: ${provider}`);
    }
    if (admission.profiles.includes("review-readonly") && !admission.readonly_mode) {
      throw new Error(`Provider ${provider} lacks an enforced read-only runtime mode`);
    }
  }
}

export function parsePermissionPolicy(value: unknown): LoadedPermissionPolicy {
  rejectEmbeddedSecrets(value);
  const policy = PermissionPolicySchema.parse(value);
  validatePolicyInvariants(policy);
  const digest = createHash("sha256")
    .update(canonicalizePolicyValue(policy), "utf8")
    .digest("hex");
  return { status: "ready", policy, digest };
}

export async function loadPermissionPolicy(
  policyPath: string,
): Promise<PermissionPolicyLoadResult> {
  let contents: string;
  try {
    contents = await readFile(policyPath, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return {
      status: "unavailable",
      reason: code === "ENOENT" ? "missing" : "unreadable",
      detail: error instanceof Error ? error.message : String(error),
    };
  }

  try {
    return parsePermissionPolicy(JSON.parse(contents));
  } catch (error) {
    return {
      status: "unavailable",
      reason: "invalid",
      detail: error instanceof Error ? error.message : String(error),
    };
  }
}
