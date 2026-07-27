import { randomUUID } from "node:crypto";

import {
  AuthorizationGrantSchema,
  type AuthorizationEnvelope,
  type AuthorizationGrant,
  type AuthorizationRequest,
} from "@getpaseo/protocol/authorization";

export interface GrantBounds {
  ttlSeconds: number;
  uses: number;
}

export interface IssueGrantInput {
  request: AuthorizationRequest;
  requestDigest: string;
  envelope: AuthorizationEnvelope;
  approvalId: string;
  bounds: GrantBounds;
}

export type GrantConsumeResult =
  | { status: "consumed"; grant: AuthorizationGrant }
  | { status: "missing" }
  | { status: "expired" };

export class AuthorizationGrantStore {
  private readonly grants = new Map<string, AuthorizationGrant>();

  constructor(
    private readonly idFactory: () => string = randomUUID,
    private readonly now: () => Date = () => new Date(),
  ) {}

  issue(input: IssueGrantInput): AuthorizationGrant {
    if (input.bounds.ttlSeconds < 1 || input.bounds.ttlSeconds > 1800) {
      throw new Error("Grant TTL exceeds the policy ceiling");
    }
    if (input.bounds.uses < 1 || input.bounds.uses > 20) {
      throw new Error("Grant use count exceeds the policy ceiling");
    }
    if (
      input.request.agentId !== input.envelope.agentId ||
      input.request.sessionId !== input.envelope.sessionId ||
      input.request.workspaceId !== input.envelope.workspaceId ||
      input.request.cwd !== input.envelope.cwd
    ) {
      throw new Error("Grant request does not match its authorization envelope");
    }

    const issuedAt = this.now();
    const grant = AuthorizationGrantSchema.parse({
      version: "paseo-authorization-grant-v1",
      grantId: this.idFactory(),
      requestDigest: input.requestDigest,
      policyDigest: input.envelope.policyDigest,
      agentId: input.request.agentId,
      sessionId: input.request.sessionId,
      workspaceId: input.request.workspaceId,
      action: input.request.action,
      resource: input.request.resource,
      parametersDigest: input.request.parametersDigest,
      issuedBy: "human-client",
      approvalId: input.approvalId,
      issuedAt: issuedAt.toISOString(),
      expiresAt: new Date(issuedAt.getTime() + input.bounds.ttlSeconds * 1000).toISOString(),
      remainingUses: input.bounds.uses,
    });
    this.grants.set(grant.grantId, grant);
    return grant;
  }

  consumeMatching(input: {
    request: AuthorizationRequest;
    requestDigest: string;
    envelope: AuthorizationEnvelope;
  }): GrantConsumeResult {
    let sawExpired = false;
    const now = this.now().getTime();
    for (const grant of this.grants.values()) {
      if (Date.parse(grant.expiresAt) <= now) {
        this.grants.delete(grant.grantId);
        sawExpired = true;
        continue;
      }
      if (
        grant.requestDigest !== input.requestDigest ||
        grant.policyDigest !== input.envelope.policyDigest ||
        grant.agentId !== input.request.agentId ||
        grant.sessionId !== input.request.sessionId ||
        grant.workspaceId !== input.request.workspaceId ||
        grant.action !== input.request.action ||
        grant.parametersDigest !== input.request.parametersDigest ||
        grant.resource.kind !== input.request.resource.kind ||
        grant.resource.canonicalId !== input.request.resource.canonicalId
      ) {
        continue;
      }

      const consumed = AuthorizationGrantSchema.parse({
        ...grant,
        remainingUses: grant.remainingUses - 1,
      });
      if (consumed.remainingUses === 0) {
        this.grants.delete(grant.grantId);
      } else {
        this.grants.set(grant.grantId, consumed);
      }
      return { status: "consumed", grant: consumed };
    }
    return sawExpired ? { status: "expired" } : { status: "missing" };
  }

  revokeGrant(grantId: string): boolean {
    return this.grants.delete(grantId);
  }

  revokeAgent(agentId: string): number {
    let revoked = 0;
    for (const grant of this.grants.values()) {
      if (grant.agentId === agentId) {
        this.grants.delete(grant.grantId);
        revoked += 1;
      }
    }
    return revoked;
  }

  revokeSession(sessionId: string): number {
    let revoked = 0;
    for (const grant of this.grants.values()) {
      if (grant.sessionId === sessionId) {
        this.grants.delete(grant.grantId);
        revoked += 1;
      }
    }
    return revoked;
  }

  revokeAll(): number {
    const count = this.grants.size;
    this.grants.clear();
    return count;
  }

  listForAgent(agentId: string): AuthorizationGrant[] {
    return [...this.grants.values()].filter((grant) => grant.agentId === agentId);
  }
}
