import { realpath, stat } from "node:fs/promises";
import { isAbsolute, relative, resolve } from "node:path";

import {
  AuthorizationEnvelopeSchema,
  type AuthorizationEnvelope,
  type RuntimeAttestation,
} from "@getpaseo/protocol/authorization";

import type { ProviderAdmissionDecision } from "./provider-admission.js";

function assertSameOrDescendant(root: string, candidate: string, label: string): void {
  const relativePath = relative(root, candidate);
  if (relativePath === "" || (!relativePath.startsWith("..") && !isAbsolute(relativePath))) {
    return;
  }
  throw new Error(`${label} must stay within the workspace root`);
}

export interface DeriveAuthorizationEnvelopeInput {
  policyDigest: string;
  agentId: string;
  sessionId: string;
  providerSessionGeneration?: string;
  rootQuotaEpochId?: string;
  provider: string;
  workspaceId: string;
  workspaceRoot: string;
  cwd: string;
  admission: ProviderAdmissionDecision;
  runtimeAttestation: RuntimeAttestation;
  workspaceManaged: boolean;
  workspaceClean: boolean;
  recoveryPoint: string | null;
  parent?: AuthorizationEnvelope;
  delegatedWorkspace?: boolean;
  issuedAt?: Date;
}

export async function deriveAuthorizationEnvelope(
  input: DeriveAuthorizationEnvelopeInput,
): Promise<AuthorizationEnvelope> {
  const workspaceRoot = await realpath(resolve(input.workspaceRoot));
  const cwd = await realpath(resolve(input.cwd));
  assertSameOrDescendant(workspaceRoot, cwd, "Agent cwd");

  const rootStat = await stat(workspaceRoot);
  if (!rootStat.isDirectory()) {
    throw new Error("Workspace root must be a directory");
  }

  if (input.parent) {
    if (input.parent.lineage.includes(input.agentId)) {
      throw new Error("Agent lineage must be acyclic");
    }
    if (!input.delegatedWorkspace && input.parent.workspaceId !== input.workspaceId) {
      throw new Error("Child workspace widening requires a daemon-issued delegation");
    }
    if (!input.delegatedWorkspace) {
      assertSameOrDescendant(input.parent.workspaceRoot, workspaceRoot, "Child workspace root");
    }
  }
  if (
    input.parent?.rootQuotaEpochId &&
    input.rootQuotaEpochId &&
    input.parent.rootQuotaEpochId !== input.rootQuotaEpochId
  ) {
    throw new Error("Child root quota epoch must match its parent");
  }

  const rootQuotaEpochId = input.parent?.rootQuotaEpochId ?? input.rootQuotaEpochId;
  const parentActions = input.parent ? new Set(input.parent.allowedActions) : null;
  const allowedActions = input.admission.allowedActions.filter(
    (action) => parentActions === null || parentActions.has(action),
  );
  const envelope = {
    version: "paseo-authorization-envelope-v1" as const,
    policyDigest: input.policyDigest,
    agentId: input.agentId,
    sessionId: input.sessionId,
    ...(input.providerSessionGeneration
      ? { providerSessionGeneration: input.providerSessionGeneration }
      : {}),
    provider: input.provider,
    protocol: input.admission.protocol,
    profile: input.admission.profile,
    ...(rootQuotaEpochId ? { rootQuotaEpochId } : {}),
    parentAgentId: input.parent?.agentId ?? null,
    lineage: input.parent ? [...input.parent.lineage, input.agentId] : [input.agentId],
    workspaceId: input.workspaceId,
    workspaceRoot,
    cwd,
    allowedActions,
    runtimeAttestation: input.runtimeAttestation,
    workspaceAttestation: {
      managed: input.workspaceManaged,
      clean: input.workspaceClean,
      recoveryPoint: input.recoveryPoint,
      rootRealpath: workspaceRoot,
      device: rootStat.dev,
      inode: rootStat.ino,
    },
    issuedAt: (input.issuedAt ?? new Date()).toISOString(),
  };
  return AuthorizationEnvelopeSchema.parse(envelope);
}

export class AuthorizationEnvelopeRegistry {
  private readonly envelopes = new Map<string, AuthorizationEnvelope>();

  register(envelope: AuthorizationEnvelope): void {
    this.envelopes.set(envelope.agentId, AuthorizationEnvelopeSchema.parse(envelope));
  }

  get(agentId: string): AuthorizationEnvelope | undefined {
    return this.envelopes.get(agentId);
  }

  list(): AuthorizationEnvelope[] {
    return [...this.envelopes.values()];
  }

  revoke(agentId: string): string[] {
    const revoked: string[] = [];
    for (const envelope of this.envelopes.values()) {
      if (envelope.agentId === agentId || envelope.lineage.includes(agentId)) {
        this.envelopes.delete(envelope.agentId);
        revoked.push(envelope.agentId);
      }
    }
    return revoked;
  }

  clear(): void {
    this.envelopes.clear();
  }
}
