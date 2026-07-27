import type {
  AuthorizationEnvelope,
  AuthorizationResource,
} from "@getpaseo/protocol/authorization";

import type { TerminalManager } from "../../../terminal/terminal-manager.js";
import type { ScheduleService } from "../../schedule/service.js";
import type { AuthorizationEngine } from "./engine.js";
import type { CanonicalizedInvocation } from "./gateway.js";
import type { GitPushBroker } from "./egress/git-push.js";
import type { PackageInstallBroker } from "./egress/package-install.js";
import type { WorkspaceRegistry } from "../../workspace-registry.js";
import type { PublicReadBroker } from "./egress/public-read.js";
import {
  canonicalizeAgentResource,
  canonicalizeFilesystemResource,
  canonicalizeOwnedResource,
  canonicalizeWorkspaceResource,
  canonicalizePublicUrl,
} from "./resource-adapters.js";

export interface HostToolCanonicalizerDependencies {
  engine: AuthorizationEngine;
  terminalManager?: TerminalManager | null;
  scheduleService?: ScheduleService | null;
  workspaceRegistry?: Pick<WorkspaceRegistry, "get"> | null;
  publicReadBroker?: PublicReadBroker | null;
  packageInstallBroker?: PackageInstallBroker | null;
  gitPushBroker?: GitPushBroker | null;
}

function inputRecord(input: unknown): Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Host tool input must be an object");
  }
  return input as Record<string, unknown>;
}

function requiredString(input: Record<string, unknown>, key: string): string {
  const value = input[key];
  if (typeof value !== "string" || !value.trim()) throw new Error(`${key} is required`);
  return value.trim();
}

function callerResource(caller: AuthorizationEnvelope, kind = "agent"): AuthorizationResource {
  return {
    kind,
    canonicalId: caller.agentId,
    scope: "OWNED",
    protectionLevel: "STANDARD",
  };
}

function unownedResource(kind: string, canonicalId: string): AuthorizationResource {
  return { kind, canonicalId, scope: "UNOWNED", protectionLevel: "STANDARD" };
}

async function canonicalizeAgentTarget(
  input: Record<string, unknown>,
  caller: AuthorizationEnvelope,
  engine: AuthorizationEngine,
): Promise<AuthorizationResource> {
  const targetAgentId = requiredString(input, "agentId");
  const target = engine.getEnvelope(targetAgentId);
  return target
    ? canonicalizeAgentResource(caller, target)
    : unownedResource("agent", targetAgentId);
}

async function canonicalizePathInput(
  input: Record<string, unknown>,
  caller: AuthorizationEnvelope,
  key: "cwd" | "path" | "repositoryPath" | "workspacePath" = "cwd",
): Promise<CanonicalizedInvocation> {
  const requested =
    typeof input[key] === "string" && input[key].trim() ? input[key].trim() : caller.cwd;
  const resource = await canonicalizeFilesystemResource(caller, requested);
  return { value: { ...input, [key]: resource.canonicalId }, resource };
}
async function canonicalizeAgentCreate(
  value: Record<string, unknown>,
  caller: AuthorizationEnvelope,
): Promise<CanonicalizedInvocation> {
  const relationship = value.relationship as { kind?: unknown } | undefined;
  if (relationship?.kind === "detached") {
    return {
      value,
      resource: unownedResource("agent.detached", "detached"),
    };
  }

  if (typeof value.workspaceId === "string" && value.workspaceId !== caller.workspaceId) {
    return { value, resource: unownedResource("workspace", value.workspaceId) };
  }

  const workspace = value.workspace;
  if (workspace && typeof workspace === "object" && !Array.isArray(workspace)) {
    const workspaceInput = workspace as Record<string, unknown>;
    if (
      workspaceInput.kind === "existing" &&
      typeof workspaceInput.workspaceId === "string" &&
      workspaceInput.workspaceId !== caller.workspaceId
    ) {
      return {
        value,
        resource: unownedResource("workspace", workspaceInput.workspaceId),
      };
    }

    if (workspaceInput.kind === "create") {
      const source = workspaceInput.source;
      if (source && typeof source === "object" && !Array.isArray(source)) {
        const sourceInput = source as Record<string, unknown>;
        const key = sourceInput.kind === "directory" ? "path" : "cwd";
        const canonical = await canonicalizePathInput(sourceInput, caller, key);
        return {
          value: {
            ...value,
            workspace: {
              ...workspaceInput,
              source: canonical.value,
            },
          },
          resource: canonical.resource,
        };
      }
    }

    const canonical = await canonicalizePathInput(workspaceInput, caller);
    return {
      value: { ...value, workspace: canonical.value },
      resource: canonical.resource,
    };
  }

  const canonical = await canonicalizePathInput(value, caller);
  return {
    value: typeof value.cwd === "string" ? canonical.value : value,
    resource: canonical.resource,
  };
}

async function canonicalizeSchedule(
  input: Record<string, unknown>,
  caller: AuthorizationEnvelope,
  dependencies: HostToolCanonicalizerDependencies,
): Promise<AuthorizationResource> {
  const id = requiredString(input, "id");
  const schedule = await dependencies.scheduleService?.inspect(id).catch(() => null);
  if (!schedule) return unownedResource("schedule", id);
  if (schedule.createdByAgentId) {
    return canonicalizeOwnedResource({
      caller,
      kind: "schedule",
      resourceId: id,
      ownerAgentId: schedule.createdByAgentId,
    });
  }
  if (schedule.target.type === "agent") {
    const target = dependencies.engine.getEnvelope(schedule.target.agentId);
    return target
      ? {
          ...canonicalizeAgentResource(caller, target),
          kind: "schedule",
          canonicalId: id,
        }
      : unownedResource("schedule", id);
  }
  return unownedResource("schedule", id);
}

// eslint-disable-next-line complexity
export async function canonicalizeHostToolInvocation(input: {
  canonicalizer: string;
  toolName: string;
  value: unknown;
  caller: AuthorizationEnvelope;
  dependencies: HostToolCanonicalizerDependencies;
}): Promise<CanonicalizedInvocation> {
  const value = inputRecord(input.value);
  const { caller, dependencies } = input;

  switch (input.canonicalizer) {
    case "agent-id-v1":
    case "agent-mode-v1":
    case "agent-update-v1":
      return {
        value,
        resource: await canonicalizeAgentTarget(value, caller, dependencies.engine),
      };
    case "agent-prompt-v1":
      if (value.sessionMode !== undefined) {
        return {
          value,
          resource: unownedResource("agent.runtime-change", requiredString(value, "agentId")),
        };
      }
      return {
        value,
        resource: await canonicalizeAgentTarget(value, caller, dependencies.engine),
      };
    case "agent-create-v1": {
      return canonicalizeAgentCreate(value, caller);
    }
    case "workspace-path-v1":
    case "workspace-script-v1":
    case "terminal-create-v1":
    case "terminal-list-v1":
      return canonicalizePathInput(value, caller);
    case "workspace-create-v1": {
      const sourcePath =
        typeof value.path === "string" && value.path.trim()
          ? value.path.trim()
          : caller.workspaceRoot;
      const source = await canonicalizeFilesystemResource(caller, sourcePath);
      const workspace = await dependencies.workspaceRegistry?.get(caller.workspaceId);
      const canonicalValue =
        typeof value.path === "string" ? { ...value, path: source.canonicalId } : value;
      return {
        value: canonicalValue,
        ...(workspace
          ? {
              dispatchValue: {
                ...canonicalValue,
                sourceWorkspaceId: workspace.workspaceId,
                rootIdentity: workspace.rootIdentity,
              },
            }
          : {}),
        resource: {
          ...source,
          kind: "workspace.delegation",
          scope: workspace && source.scope === "OWNED" ? "DELEGATED" : "UNOWNED",
        },
      };
    }
    case "workspace-id-v1":
    case "workspace-rename-v1": {
      const workspaceId =
        typeof value.workspaceId === "string" && value.workspaceId.trim()
          ? value.workspaceId.trim()
          : caller.workspaceId;
      const workspace = await dependencies.workspaceRegistry?.get(workspaceId);
      if (!workspace) {
        return {
          value: { ...value, workspaceId },
          resource: unownedResource("workspace", workspaceId),
        };
      }
      return {
        value: { ...value, workspaceId },
        dispatchValue: {
          ...value,
          workspaceId: workspace.workspaceId,
          rootIdentity: workspace.rootIdentity,
        },
        resource: canonicalizeWorkspaceResource({
          caller,
          workspaceId,
          createdByAgentId: workspace.createdByAgentId,
          archivedAt: workspace.archivedAt,
          operation: input.canonicalizer === "workspace-id-v1" ? "archive" : "rename",
        }),
      };
    }
    case "terminal-id-v1":
    case "terminal-send-v1": {
      const terminalId = requiredString(value, "terminalId");
      const terminal = dependencies.terminalManager?.getTerminal(terminalId);
      return {
        value,
        resource: terminal?.ownerAgentId
          ? canonicalizeOwnedResource({
              caller,
              kind: "terminal",
              resourceId: terminalId,
              ownerAgentId: terminal.ownerAgentId,
            })
          : unownedResource("terminal", terminalId),
      };
    }
    case "schedule-id-v1":
    case "schedule-update-v1":
      return { value, resource: await canonicalizeSchedule(value, caller, dependencies) };
    case "schedule-create-v1": {
      if (typeof value.cwd === "string" && value.cwd.trim()) {
        return canonicalizePathInput(value, caller);
      }
      return { value, resource: callerResource(caller, "schedule") };
    }
    case "public-read-v1": {
      if (!dependencies.publicReadBroker) throw new Error("Public-read broker is unavailable");
      const method = requiredString(value, "method");
      if (method !== "GET" && method !== "HEAD") {
        return {
          value,
          resource: unownedResource("public.url", requiredString(value, "url")),
        };
      }
      const facts = dependencies.publicReadBroker.canonicalize({
        method,
        url: requiredString(value, "url"),
      });
      const resource = canonicalizePublicUrl(facts.url);
      return { value: facts, resource };
    }
    case "package-install-v1": {
      if (!dependencies.packageInstallBroker)
        throw new Error("Package-install broker is unavailable");
      const ecosystem = requiredString(value, "ecosystem");
      if (ecosystem !== "npm") throw new Error("Unsupported package ecosystem");
      const facts = await dependencies.packageInstallBroker.canonicalize({
        ecosystem,
        registry: requiredString(value, "registry"),
        workspacePath: requiredString(value, "workspacePath"),
        manifestDigest: requiredString(value, "manifestDigest"),
        lockfileDigest: requiredString(value, "lockfileDigest"),
        lifecycleScripts: "disabled",
      });
      const resource = await canonicalizeFilesystemResource(caller, facts.workspacePath);
      return { value: facts, resource };
    }
    case "git-push-v1": {
      if (!dependencies.gitPushBroker) throw new Error("Git-push broker is unavailable");
      const repositoryIdentity =
        typeof value.repositoryIdentity === "string" && value.repositoryIdentity.trim()
          ? value.repositoryIdentity.trim()
          : undefined;
      const facts = await dependencies.gitPushBroker.canonicalize({
        repositoryPath: requiredString(value, "repositoryPath"),
        ...(repositoryIdentity ? { repositoryIdentity } : {}),
        remoteName: requiredString(value, "remoteName"),
        remoteUrl: requiredString(value, "remoteUrl"),
        branch: requiredString(value, "branch"),
        beforeCommit: requiredString(value, "beforeCommit"),
        afterCommit: requiredString(value, "afterCommit"),
      });
      const resource = await canonicalizeFilesystemResource(caller, facts.repositoryPath);
      return { value: facts, resource };
    }
    case "permission-response-v1": {
      const targetAgentId = requiredString(value, "agentId");
      const behavior = (value.response as { behavior?: unknown } | undefined)?.behavior;
      if (behavior !== "deny" || targetAgentId !== caller.agentId) {
        return {
          value,
          resource: unownedResource("permission", requiredString(value, "requestId")),
        };
      }
      return {
        value,
        resource: canonicalizeOwnedResource({
          caller,
          kind: "permission",
          resourceId: requiredString(value, "requestId"),
          ownerAgentId: targetAgentId,
        }),
      };
    }
    case "browser-v1":
      return { value, resource: callerResource(caller, "browser") };
    case "speech-v1":
      return { value, resource: callerResource(caller, "voice") };
    case "empty-v1":
    case "agent-list-v1":
    case "provider-inspect-v1":
    case "provider-list-v1":
      return { value, resource: callerResource(caller) };
    case "unrouted-v1":
      return {
        value,
        resource: unownedResource("unknown.host.tool", input.toolName),
      };
    default:
      return {
        value,
        resource: unownedResource("unknown.canonicalizer", input.canonicalizer),
      };
  }
}
