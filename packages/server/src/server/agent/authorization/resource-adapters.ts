import { realpath } from "node:fs/promises";
import { relative, resolve } from "node:path";

import type {
  AuthorizationEnvelope,
  AuthorizationResource,
} from "@getpaseo/protocol/authorization";

export type ResourceProtectionLevel = AuthorizationResource["protectionLevel"];

function pathIsWithin(root: string, candidate: string): boolean {
  const relation = relative(root, candidate);
  return relation === "" || (!relation.startsWith("..") && !relation.startsWith("/"));
}

function scopeForOwner(
  caller: AuthorizationEnvelope,
  ownerAgentId: string,
  targetEnvelope?: AuthorizationEnvelope,
): AuthorizationResource["scope"] {
  if (ownerAgentId === caller.agentId) return "OWNED";
  if (targetEnvelope?.lineage.includes(caller.agentId)) return "OWNED";
  return "UNOWNED";
}

export function canonicalizeAgentResource(
  caller: AuthorizationEnvelope,
  target: AuthorizationEnvelope,
): AuthorizationResource {
  return {
    kind: "agent",
    canonicalId: target.agentId,
    scope: scopeForOwner(caller, target.agentId, target),
    protectionLevel: "STANDARD",
  };
}

export function canonicalizeWorkspaceResource(input: {
  caller: AuthorizationEnvelope;
  workspaceId: string;
  createdByAgentId: string | null;
  archivedAt: string | null;
  operation: "archive" | "rename";
  protectionLevel?: ResourceProtectionLevel;
}): AuthorizationResource {
  const active = input.archivedAt === null;
  const callerCreated = input.createdByAgentId === input.caller.agentId;
  const owned =
    active &&
    (input.operation === "archive"
      ? callerCreated && input.workspaceId !== input.caller.workspaceId
      : input.workspaceId === input.caller.workspaceId || callerCreated);
  return {
    kind: "workspace",
    canonicalId: input.workspaceId,
    scope: owned ? "OWNED" : "UNOWNED",
    protectionLevel: input.protectionLevel ?? "STANDARD",
  };
}

export function canonicalizeOwnedResource(input: {
  caller: AuthorizationEnvelope;
  kind: "permission" | "schedule" | "terminal";
  resourceId: string;
  ownerAgentId: string;
}): AuthorizationResource {
  return {
    kind: input.kind,
    canonicalId: input.resourceId,
    scope: scopeForOwner(input.caller, input.ownerAgentId),
    protectionLevel: "STANDARD",
  };
}

export async function canonicalizeFilesystemResource(
  caller: AuthorizationEnvelope,
  candidatePath: string,
): Promise<AuthorizationResource> {
  const [workspaceRoot, canonicalPath] = await Promise.all([
    realpath(caller.workspaceRoot),
    realpath(resolve(caller.cwd, candidatePath)),
  ]);
  return {
    kind: "workspace.path",
    canonicalId: canonicalPath,
    scope: pathIsWithin(workspaceRoot, canonicalPath) ? "OWNED" : "UNOWNED",
    protectionLevel: "STANDARD",
  };
}

export function canonicalizePublicUrl(rawUrl: string): AuthorizationResource {
  const url = new URL(rawUrl);
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password) {
    throw new Error("Public reads require an unauthenticated HTTP(S) URL");
  }
  url.hash = "";
  return {
    kind: "public.url",
    canonicalId: url.toString(),
    scope: "PUBLIC",
    protectionLevel: "NONE",
  };
}

export function canonicalizeCloudResource(input: {
  provider: string;
  resourceType: string;
  immutableId: string;
  protectionLevel: ResourceProtectionLevel;
  delegated: boolean;
}): AuthorizationResource {
  return {
    kind: `cloud.${input.resourceType}`,
    canonicalId: `${input.provider}:${input.immutableId}`,
    scope: input.delegated ? "DELEGATED" : "UNOWNED",
    protectionLevel: input.protectionLevel,
  };
}
