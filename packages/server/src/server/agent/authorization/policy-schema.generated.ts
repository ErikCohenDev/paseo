// Generated from config/paseo/permission-policy.schema.json. Do not edit.
import { z } from "zod";

export const PERMISSION_POLICY_SCHEMA_SHA256 = "d71f882abfe6e9494f47640606c38dcae11435c03fdd7c353836b3f973895754";

export const PermissionPolicySchema = z.object({
  "version": z.literal("paseo-permission-policy-v1"),
  "profiles": z.object({
  "review-readonly": z.object({
  "allowed_actions": z.array(z.string().regex(new RegExp("^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$"))).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "automatic_actions": z.array(z.string().regex(new RegExp("^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$"))).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
}).strict(),
  "developer-default": z.object({
  "allowed_actions": z.array(z.string().regex(new RegExp("^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$"))).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "automatic_actions": z.array(z.string().regex(new RegExp("^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$"))).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
}).strict(),
}).strict(),
  "provider_admission": z.object({
  "claude": z.object({
  "profiles": z.array(z.enum(["review-readonly", "developer-default"])).min(1).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "protocol": z.string().min(1).max(80).regex(new RegExp("^[A-Za-z0-9._-]+$")),
  "readonly_mode": z.string().min(1).max(120).optional(),
}).strict(),
  "codex": z.object({
  "profiles": z.array(z.enum(["review-readonly", "developer-default"])).min(1).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "protocol": z.string().min(1).max(80).regex(new RegExp("^[A-Za-z0-9._-]+$")),
  "readonly_mode": z.string().min(1).max(120).optional(),
}).strict(),
  "copilot": z.object({
  "profiles": z.array(z.enum(["review-readonly", "developer-default"])).min(1).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "protocol": z.string().min(1).max(80).regex(new RegExp("^[A-Za-z0-9._-]+$")),
  "readonly_mode": z.string().min(1).max(120).optional(),
}).strict(),
  "opencode": z.object({
  "profiles": z.array(z.enum(["review-readonly", "developer-default"])).min(1).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "protocol": z.string().min(1).max(80).regex(new RegExp("^[A-Za-z0-9._-]+$")),
  "readonly_mode": z.string().min(1).max(120).optional(),
}).strict(),
  "pi": z.object({
  "profiles": z.array(z.enum(["review-readonly", "developer-default"])).min(1).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "protocol": z.string().min(1).max(80).regex(new RegExp("^[A-Za-z0-9._-]+$")),
  "readonly_mode": z.string().min(1).max(120).optional(),
}).strict().optional(),
  "omp": z.object({
  "profiles": z.array(z.enum(["review-readonly", "developer-default"])).min(1).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "protocol": z.string().min(1).max(80).regex(new RegExp("^[A-Za-z0-9._-]+$")),
  "readonly_mode": z.string().min(1).max(120).optional(),
}).strict(),
}).strict(),
  "canonical_actions": z.array(z.string().regex(new RegExp("^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$"))).min(1).refine((items) => new Set(items.map((item) => JSON.stringify(item))).size === items.length, "items must be unique"),
  "host_routes": z.record(z.string().regex(new RegExp("^[a-z][a-z0-9_]*$")), z.object({
  "action": z.string().regex(new RegExp("^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$")),
  "canonicalizer": z.string().regex(new RegExp("^[a-z][a-z0-9-]*-v[1-9][0-9]*$")),
}).strict()).refine((value) => Object.keys(value).length >= 1, "must contain at least 1 properties"),
  "risk_rules": z.record(z.string().regex(new RegExp("^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$")), z.object({
  "tier": z.enum(["R0", "R1", "R2", "R3", "R4"]),
  "treatment": z.enum(["AUTOMATIC", "TASK_GRANT", "BROKER_ONLY", "DENY"]),
}).strict()).refine((value) => Object.keys(value).length >= 1, "must contain at least 1 properties"),
  "grant_maxima": z.object({
  "default_r2": z.object({
  "ttl_seconds": z.number().int().min(1).max(1800),
  "uses": z.number().int().min(1).max(20),
}).strict(),
  "git_push_branch": z.object({
  "ttl_seconds": z.number().int().min(1).max(1800),
  "uses": z.number().int().min(1).max(20),
}).strict(),
}).strict(),
  "sandbox": z.object({
  "profile_protocol": z.literal("paseo-session-sandbox-v1"),
  "model_gateway_protocol": z.literal("paseo-model-gateway-v1"),
  "agent_socket_protocol": z.literal("paseo-agent-control-v1"),
  "egress_protocol": z.literal("paseo-contained-egress-v1"),
  "package_install_protocol": z.literal("paseo-package-install-sandbox-v1"),
  "git_push_protocol": z.literal("paseo-git-push-sandbox-v1"),
  "writable_provider": z.literal("omp"),
}).strict(),
  "defaults": z.object({
  "unknown_action": z.literal("DENY"),
  "unsupported_provider": z.literal("READ_ONLY"),
  "missing_containment": z.literal("READ_ONLY"),
  "missing_policy": z.literal("READ_ONLY"),
}).strict(),
}).strict();

export type PermissionPolicy = z.infer<typeof PermissionPolicySchema>;
