import { createHash } from "node:crypto";

import {
  AuthorizationDecisionSchema,
  AuthorizationRequestSchema,
  type AuthorizationDecision,
  type AuthorizationEnvelope,
  type AuthorizationGrant,
  type AuthorizationRequest,
  type AuthorizationRiskTier,
} from "@getpaseo/protocol/authorization";

import type { AuthorizationAuditWriter } from "./audit-writer.js";
import { AuthorizationEnvelopeRegistry } from "./envelope.js";
import { AuthorizationGrantStore, type GrantBounds } from "./grant-store.js";
import {
  canonicalizePolicyValue,
  type PermissionPolicyLoadResult,
} from "./policy-loader.js";

const EMERGENCY_READ_ONLY_ACTIONS = new Set([
  "agent.inspect",
  "permission.inspect.owned",
  "schedule.inspect.owned",
  "terminal.inspect.owned",
  "workspace.inspect",
]);

export interface AuthorizationEvaluation {
  request: AuthorizationRequest;
  requestDigest: string;
  envelope: AuthorizationEnvelope | null;
  decision: AuthorizationDecision;
}

function requestBindingDigest(
  request: AuthorizationRequest,
  policyDigest: string,
): string {
  return createHash("sha256")
    .update(
      canonicalizePolicyValue({
        policyDigest,
        action: request.action,
        toolName: request.toolName,
        agentId: request.agentId,
        sessionId: request.sessionId,
        workspaceId: request.workspaceId,
        cwd: request.cwd,
        parametersDigest: request.parametersDigest,
        resource: request.resource,
      }),
      "utf8",
    )
    .digest("hex");
}

export class AuthorizationEngine {
  readonly envelopes = new AuthorizationEnvelopeRegistry();
  readonly grants: AuthorizationGrantStore;
  private policy: PermissionPolicyLoadResult;
  private readonly pendingEvaluations = new Map<string, AuthorizationEvaluation>();

  constructor(input: {
    policy: PermissionPolicyLoadResult;
    audit: AuthorizationAuditWriter;
    grants?: AuthorizationGrantStore;
    now?: () => Date;
  }) {
    this.policy = input.policy;
    this.audit = input.audit;
    this.grants = input.grants ?? new AuthorizationGrantStore();
    this.now = input.now ?? (() => new Date());
  }

  private readonly audit: AuthorizationAuditWriter;
  private readonly now: () => Date;

  registerEnvelope(envelope: AuthorizationEnvelope): void {
    this.envelopes.register(envelope);
  }
  getEnvelope(agentId: string): AuthorizationEnvelope | null {
    return this.envelopes.get(agentId) ?? null;
  }

  getPendingEvaluation(requestId: string): AuthorizationEvaluation | null {
    return this.pendingEvaluations.get(requestId) ?? null;
  }

  listPendingEvaluations(agentId?: string): AuthorizationEvaluation[] {
    return [...this.pendingEvaluations.values()].filter(
      (evaluation) => agentId === undefined || evaluation.request.agentId === agentId,
    );
  }

  resolveHostRoute(toolName: string): { action: string; canonicalizer: string } | null {
    if (this.policy.status !== "ready") return null;
    return this.policy.policy.host_routes[toolName] ?? null;
  }

  getTaskGrantBounds(action: string): {
    policyDigest: string;
    ttlSeconds: number;
    uses: number;
  } | null {
    if (this.policy.status !== "ready") return null;
    const rule = this.policy.policy.risk_rules[action];
    if (!rule || rule.tier !== "R2" || rule.treatment !== "TASK_GRANT") return null;
    const ceiling =
      action === "git.push.branch"
        ? this.policy.policy.grant_maxima.git_push_branch
        : this.policy.policy.grant_maxima.default_r2;
    return {
      policyDigest: this.policy.digest,
      ttlSeconds: ceiling.ttl_seconds,
      uses: 1,
    };
  }


  revokeAgent(agentId: string): string[] {
    const revokedAgents = this.envelopes.revoke(agentId);
    for (const revokedAgentId of revokedAgents) this.grants.revokeAgent(revokedAgentId);
    for (const [requestId, evaluation] of this.pendingEvaluations) {
      if (revokedAgents.includes(evaluation.request.agentId)) {
        this.pendingEvaluations.delete(requestId);
      }
    }
    return revokedAgents;
  }

  reloadPolicy(policy: PermissionPolicyLoadResult): string[] {
    const affectedAgents = this.envelopes.list().map((envelope) => envelope.agentId);
    this.grants.revokeAll();
    this.pendingEvaluations.clear();
    this.envelopes.clear();
    this.policy = policy;
    return affectedAgents;
  }

  async authorize(rawRequest: unknown): Promise<AuthorizationEvaluation> {
    const request = AuthorizationRequestSchema.parse(rawRequest);
    const envelope = this.envelopes.get(request.agentId) ?? null;
    const policyDigest = this.policy.status === "ready" ? this.policy.digest : "0".repeat(64);
    const requestDigest = requestBindingDigest(request, policyDigest);

    if (!envelope) {
      const decision = this.decision(requestDigest, "DENY", "missing-envelope", "R4");
      await this.audit.appendDecision({
        request,
        requestDigest,
        envelope: null,
        decision,
        durable: true,
      });
      return { request, requestDigest, envelope: null, decision };
    }

    let decision: AuthorizationDecision;
    if (
      request.agentId !== envelope.agentId ||
      request.sessionId !== envelope.sessionId ||
      request.workspaceId !== envelope.workspaceId ||
      request.cwd !== envelope.cwd
    ) {
      decision = this.decision(requestDigest, "DENY", "envelope-binding-mismatch", "R4");
    } else if (
      request.action === "cloud.golden.mutate" ||
      request.resource.kind === "cloud.golden" ||
      request.resource.protectionLevel === "GOLDEN"
    ) {
      decision = this.decision(requestDigest, "DENY", "golden-resource-permanent-deny", "R4");
    } else if (request.resource.scope === "UNOWNED") {
      decision = this.decision(requestDigest, "DENY", "resource-scope-denied", "R4");
    } else if (this.policy.status !== "ready") {
      decision = EMERGENCY_READ_ONLY_ACTIONS.has(request.action)
        ? this.decision(requestDigest, "ALLOW", "emergency-readonly", "R0")
        : this.decision(requestDigest, "DENY", "policy-unavailable-readonly", "R4");
    } else if (envelope.policyDigest !== this.policy.digest) {
      decision = this.decision(requestDigest, "DENY", "stale-policy-envelope", "R4");
    } else {
      decision = this.evaluateReadyPolicy(request, requestDigest, envelope);
    }

    const riskTier = decision.riskTier;
    await this.audit.appendDecision({
      request,
      requestDigest,
      envelope,
      decision,
      durable: riskTier === "R2" || riskTier === "R3" || riskTier === "R4",
    });
    if (
      decision.reasonCode === "task-grant-required" ||
      decision.reasonCode === "task-grant-expired"
    ) {
      this.pendingEvaluations.set(request.requestId, {
        request,
        requestDigest,
        envelope,
        decision,
      });
    } else {
      this.pendingEvaluations.delete(request.requestId);
    }
    return { request, requestDigest, envelope, decision };
  }

  async recordResult(
    evaluation: AuthorizationEvaluation,
    status: "cancelled" | "failure" | "success",
    reasonCode: string,
  ): Promise<void> {
    if (!evaluation.envelope) return;
    await this.audit.appendResult({
      request: evaluation.request,
      requestDigest: evaluation.requestDigest,
      envelope: evaluation.envelope,
      riskTier: evaluation.decision.riskTier,
      grantId: evaluation.decision.grantId,
      status,
      reasonCode,
    });
  }

  async issueGrant(input: {
    evaluation: AuthorizationEvaluation;
    approvalId: string;
    requestedBounds?: Partial<GrantBounds>;
  }): Promise<AuthorizationGrant> {
    const { evaluation } = input;
    if (!evaluation.envelope || this.policy.status !== "ready") {
      throw new Error("Cannot issue a grant without a current authorization envelope");
    }
    const rule = this.policy.policy.risk_rules[evaluation.request.action];
    if (!rule || rule.tier !== "R2" || rule.treatment !== "TASK_GRANT") {
      throw new Error("Only R2 task-grant actions can receive capability grants");
    }

    const ceiling =
      evaluation.request.action === "git.push.branch"
        ? this.policy.policy.grant_maxima.git_push_branch
        : this.policy.policy.grant_maxima.default_r2;
    const bounds = {
      ttlSeconds: Math.min(input.requestedBounds?.ttlSeconds ?? ceiling.ttl_seconds, ceiling.ttl_seconds),
      uses: Math.min(input.requestedBounds?.uses ?? ceiling.uses, ceiling.uses),
    };
    const grant = this.grants.issue({
      request: evaluation.request,
      requestDigest: evaluation.requestDigest,
      envelope: evaluation.envelope,
      approvalId: input.approvalId,
      bounds,
    });
    await this.audit.appendGrant({
      request: evaluation.request,
      requestDigest: evaluation.requestDigest,
      envelope: evaluation.envelope,
      grantId: grant.grantId,
      approvalId: input.approvalId,
    });
    return grant;
  }

  async respondToCapabilityPermission(input: {
    agentId: string;
    requestId: string;
    behavior: "allow" | "deny";
    approvalId: string;
  }): Promise<AuthorizationGrant | null> {
    const evaluation = this.pendingEvaluations.get(input.requestId);
    if (!evaluation) {
      throw new Error(`No pending capability request with id '${input.requestId}'`);
    }
    if (evaluation.request.agentId !== input.agentId) {
      throw new Error(`Capability request '${input.requestId}' does not belong to agent ${input.agentId}`);
    }
    try {
      if (input.behavior === "deny") {
        await this.recordResult(evaluation, "cancelled", "human-denied");
        return null;
      }
      return await this.issueGrant({
        evaluation,
        approvalId: input.approvalId,
        requestedBounds: { uses: 1 },
      });
    } finally {
      this.pendingEvaluations.delete(input.requestId);
    }
  }


  private evaluateReadyPolicy(
    request: AuthorizationRequest,
    requestDigest: string,
    envelope: AuthorizationEnvelope,
  ): AuthorizationDecision {
    if (this.policy.status !== "ready") {
      return this.decision(requestDigest, "DENY", "policy-unavailable-readonly", "R4");
    }
    const policy = this.policy.policy;
    const admission = Object.entries(policy.provider_admission).find(
      ([provider]) => provider === envelope.provider,
    )?.[1];
    if (!admission || !admission.profiles.some((profile) => profile === envelope.profile)) {
      return this.decision(requestDigest, "DENY", "provider-not-admitted", "R4");
    }
    if (
      envelope.profile === "developer-default" &&
      (!envelope.runtimeAttestation.contained || envelope.provider !== policy.sandbox.writable_provider)
    ) {
      return this.decision(requestDigest, "DENY", "writable-provider-not-contained", "R4");
    }

    const route = policy.host_routes[request.toolName];
    if (!route) {
      return this.decision(requestDigest, "DENY", "unknown-host-route", "R4");
    }
    if (route.action !== request.action) {
      return this.decision(requestDigest, "DENY", "host-route-action-mismatch", "R4");
    }
    const rule = policy.risk_rules[request.action];
    if (!rule) {
      return this.decision(requestDigest, "DENY", "unknown-action", "R4");
    }
    if (!envelope.allowedActions.includes(request.action)) {
      return this.decision(requestDigest, "DENY", "envelope-action-denied", rule.tier);
    }
    if (rule.treatment === "DENY") {
      return this.decision(requestDigest, "DENY", "explicit-policy-deny", rule.tier);
    }
    if (rule.treatment === "BROKER_ONLY") {
      return this.decision(requestDigest, "BROKER_ONLY", "broker-only", rule.tier);
    }
    if (rule.treatment === "AUTOMATIC") {
      const profile = policy.profiles[envelope.profile as keyof typeof policy.profiles];
      return profile.automatic_actions.includes(request.action)
        ? this.decision(requestDigest, "ALLOW", "automatic-policy-allow", rule.tier)
        : this.decision(requestDigest, "DENY", "profile-automatic-deny", rule.tier);
    }

    const consumed = this.grants.consumeMatching({ request, requestDigest, envelope });
    return consumed.status === "consumed"
      ? this.decision(
          requestDigest,
          "ALLOW",
          "task-grant-consumed",
          rule.tier,
          consumed.grant.grantId,
        )
      : this.decision(
          requestDigest,
          "DENY",
          consumed.status === "expired" ? "task-grant-expired" : "task-grant-required",
          rule.tier,
        );
  }

  private decision(
    requestDigest: string,
    outcome: "ALLOW" | "BROKER_ONLY" | "DENY",
    reasonCode: string,
    riskTier: AuthorizationRiskTier,
    grantId?: string,
  ): AuthorizationDecision {
    return AuthorizationDecisionSchema.parse({
      version: "paseo-authorization-decision-v1",
      requestDigest,
      outcome,
      reasonCode,
      riskTier,
      ...(grantId ? { grantId } : {}),
      decidedAt: this.now().toISOString(),
    });
  }
}
