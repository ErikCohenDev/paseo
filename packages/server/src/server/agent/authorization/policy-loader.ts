import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";

import Ajv, { type Options as AjvOptions, type ValidateFunction } from "ajv";

import type { PermissionPolicy } from "./types.js";

const SECRET_VALUE_PATTERN =
  /(?:sk-[A-Za-z0-9_-]{16,}|gh[opsu]_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const INSTALLED_SCHEMA_TARGET = ".paseo/policy/permission-policy.schema.json";
// Ajv's CommonJS default export is constructable at runtime but not under tsgo's NodeNext interop types.
const AjvConstructor = Ajv as unknown as {
  new (options?: AjvOptions): {
    compile<T>(schema: object): ValidateFunction<T>;
  };
};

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

export type PermissionPolicyLoadResult = LoadedPermissionPolicy | UnavailablePermissionPolicy;

function compareCanonicalKeys(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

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
      .sort(([left], [right]) => compareCanonicalKeys(left, right))
      .map(([key, item]) => `${JSON.stringify(key)}:${canonicalizePolicyValue(item)}`);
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

function routeActions(routeName: string, route: PermissionPolicy["host_routes"][string]): string[] {
  if (route.action !== undefined) return [route.action];
  if (route.allowed_actions !== undefined) return route.allowed_actions;
  throw new Error(`Host route ${routeName} has no action mapping`);
}

// eslint-disable-next-line complexity
function validatePolicyInvariants(policy: PermissionPolicy): void {
  const actions = new Set(policy.canonical_actions);
  const riskActions = new Set(Object.keys(policy.risk_rules));
  if (
    actions.size !== riskActions.size ||
    [...actions].some((action) => !riskActions.has(action))
  ) {
    throw new Error("Permission policy risk rules must exactly cover canonical actions");
  }

  const classified = new Set(Object.keys(policy.non_executable_actions));
  const routed = new Set<string>();
  for (const [routeName, route] of Object.entries(policy.host_routes)) {
    for (const action of routeActions(routeName, route)) {
      if (!actions.has(action)) {
        throw new Error(`Host route ${routeName} references unknown action ${action}`);
      }
      if (classified.has(action)) {
        throw new Error(`Host route ${routeName} targets non-executable action ${action}`);
      }
      routed.add(action);
    }
  }
  for (const action of actions) {
    if (!routed.has(action) && !classified.has(action)) {
      throw new Error(`Canonical action ${action} must be routed or classified non-executable`);
    }
  }
  for (const action of classified) {
    if (!actions.has(action)) {
      throw new Error(`Non-executable classification references unknown action ${action}`);
    }
    const classification = policy.non_executable_actions[action];
    if (classification === "DENY_ONLY" && policy.risk_rules[action]?.treatment !== "DENY") {
      throw new Error(`DENY_ONLY action ${action} must use DENY treatment`);
    }
  }

  for (const [profileName, profile] of Object.entries(policy.profiles)) {
    const allowed = new Set(profile.allowed_actions);
    for (const action of allowed) {
      if (!actions.has(action)) {
        throw new Error(`Permission profile ${profileName} references unknown action ${action}`);
      }
      if (policy.non_executable_actions[action] === "PLANNED") {
        throw new Error(`Permission profile ${profileName} advertises planned action ${action}`);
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

  for (const action of policy.audit_controls.durable_actions) {
    if (!actions.has(action)) {
      throw new Error(`Durable audit action ${action} is not canonical`);
    }
  }
  const publicRead = policy.audit_controls.public_read;
  if (
    publicRead.max_concurrent_requests_per_session > publicRead.max_requests_per_session ||
    publicRead.max_response_bytes_per_request > publicRead.max_response_bytes_per_session ||
    publicRead.max_transport_overread_bytes_per_request > publicRead.max_response_bytes_per_request
  ) {
    throw new Error("Public-read ceilings are internally inconsistent");
  }
  if (
    policy.agent_lineage.max_live_descendants >
    policy.agent_lineage.max_descendants_per_root_agent_epoch
  ) {
    throw new Error("Agent lineage live ceiling exceeds its epoch ceiling");
  }
  for (const registry of policy.package_install.baseline_registries) {
    let parsed: URL;
    try {
      parsed = new URL(registry);
    } catch {
      throw new Error(`Package registry URL is invalid: ${registry}`);
    }
    if (
      parsed.protocol !== "https:" ||
      parsed.hostname.length === 0 ||
      parsed.username.length !== 0 ||
      parsed.password.length !== 0 ||
      parsed.search.length !== 0 ||
      parsed.hash.length !== 0
    ) {
      throw new Error(`Package registry URL is not a public HTTPS origin: ${registry}`);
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

function compilePolicyValidator(
  schemaContents: string,
  expectedSchemaDigest: string,
): ValidateFunction<PermissionPolicy> {
  if (!SHA256_PATTERN.test(expectedSchemaDigest)) {
    throw new Error("Permission policy schema digest is invalid");
  }
  const actualSchemaDigest = createHash("sha256").update(schemaContents, "utf8").digest("hex");
  if (actualSchemaDigest !== expectedSchemaDigest) {
    throw new Error("Permission policy schema digest mismatch");
  }
  const schema: unknown = JSON.parse(schemaContents);
  if (schema === null || typeof schema !== "object" || Array.isArray(schema)) {
    throw new Error("Permission policy schema must be an object");
  }
  const dialectNeutralSchema = Object.fromEntries(
    Object.entries(schema).filter(([key]) => key !== "$schema"),
  );
  return new AjvConstructor({ allErrors: true, strict: true }).compile<PermissionPolicy>(
    dialectNeutralSchema,
  );
}

function validatesPermissionPolicy(
  validate: ValidateFunction<PermissionPolicy>,
  value: unknown,
): value is PermissionPolicy {
  return validate(value);
}

export function parsePermissionPolicy(
  value: unknown,
  schemaContents: string,
  expectedSchemaDigest: string,
): LoadedPermissionPolicy {
  rejectEmbeddedSecrets(value);
  const validate = compilePolicyValidator(schemaContents, expectedSchemaDigest);
  if (!validatesPermissionPolicy(validate, value)) {
    throw new Error(
      `Permission policy schema validation failed: ${JSON.stringify(validate.errors)}`,
    );
  }
  validatePolicyInvariants(value);
  const digest = createHash("sha256").update(canonicalizePolicyValue(value), "utf8").digest("hex");
  return { status: "ready", policy: value, digest };
}

function unavailable(
  reason: UnavailablePermissionPolicy["reason"],
  error: unknown,
): UnavailablePermissionPolicy {
  return {
    status: "unavailable",
    reason,
    detail: error instanceof Error ? error.message : String(error),
  };
}

export async function loadPermissionPolicy(
  policyPath: string,
  schemaPath: string,
  expectedSchemaDigest: string,
): Promise<PermissionPolicyLoadResult> {
  let policyContents: string;
  try {
    policyContents = await readFile(policyPath, "utf8");
  } catch (error) {
    const reason =
      error !== null && typeof error === "object" && "code" in error && error.code === "ENOENT"
        ? "missing"
        : "unreadable";
    return unavailable(reason, error);
  }
  try {
    const schemaContents = await readFile(schemaPath, "utf8");
    return parsePermissionPolicy(JSON.parse(policyContents), schemaContents, expectedSchemaDigest);
  } catch (error) {
    return unavailable("invalid", error);
  }
}

function installedSchemaDigest(manifest: unknown): string {
  if (
    manifest === null ||
    typeof manifest !== "object" ||
    !("files" in manifest) ||
    !Array.isArray(manifest.files)
  ) {
    throw new Error("Installed security manifest is invalid");
  }
  for (const entry of manifest.files) {
    if (
      entry !== null &&
      typeof entry === "object" &&
      "target" in entry &&
      entry.target === INSTALLED_SCHEMA_TARGET &&
      "sha256" in entry &&
      typeof entry.sha256 === "string" &&
      SHA256_PATTERN.test(entry.sha256)
    ) {
      return entry.sha256;
    }
  }
  throw new Error("Installed security manifest does not attest the permission policy schema");
}

export async function loadInstalledPermissionPolicy(
  paseoHome: string,
): Promise<PermissionPolicyLoadResult> {
  const manifestPath = join(paseoHome, "product-context", "install-state", "security.json");
  try {
    const manifest: unknown = JSON.parse(await readFile(manifestPath, "utf8"));
    const policyPath = join(paseoHome, "policy", "permission-policy.json");
    const schemaPath = join(dirname(policyPath), "permission-policy.schema.json");
    return loadPermissionPolicy(policyPath, schemaPath, installedSchemaDigest(manifest));
  } catch (error) {
    return unavailable("invalid", error);
  }
}
