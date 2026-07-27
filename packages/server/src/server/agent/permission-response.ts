import type { Logger } from "pino";

import type { AgentPermissionResponse, AgentPermissionResult } from "./agent-sdk-types.js";
import { startAgentRun, type AgentRunController } from "./agent-prompt.js";

export interface HumanApprovalContext {
  readonly approvalId: string;
}

export interface AgentPermissionDenialContext {
  readonly agentId: string;
}

const authenticatedHumanApprovalContexts = new WeakSet<HumanApprovalContext>();
const authenticatedAgentDenialContexts = new WeakSet<AgentPermissionDenialContext>();

export function createAuthenticatedHumanApprovalContext(connectionId: string): HumanApprovalContext {
  if (!connectionId) {
    throw new Error("Authenticated human approval context requires a connection id");
  }
  const context = Object.freeze({
    approvalId: `human-transport:${connectionId}`,
  });
  authenticatedHumanApprovalContexts.add(context);
  return context;
}

export function createAuthenticatedAgentDenialContext(
  agentId: string,
): AgentPermissionDenialContext {
  if (!agentId) {
    throw new Error("Authenticated agent denial context requires an agent id");
  }
  const context = Object.freeze({ agentId });
  authenticatedAgentDenialContexts.add(context);
  return context;
}

export interface PermissionResponseAgentManager extends AgentRunController {
  respondToPermission(
    agentId: string,
    requestId: string,
    response: AgentPermissionResponse,
    options?: {
      origin?: "agent-socket" | "human-client";
      approvalId?: string;
    },
  ): Promise<AgentPermissionResult | void>;
}

export interface RespondToAgentPermissionParams {
  agentManager: PermissionResponseAgentManager;
  agentId: string;
  requestId: string;
  response: AgentPermissionResponse;
  logger: Logger;
  approvalContext?: HumanApprovalContext | null;
  agentDenialContext?: AgentPermissionDenialContext | null;
}

export async function respondToAgentPermission(
  params: RespondToAgentPermissionParams,
): Promise<void> {
  const {
    agentManager,
    agentId,
    requestId,
    response,
    logger,
    approvalContext,
    agentDenialContext,
  } = params;
  logger.debug(
    { agentId, requestId },
    `Handling permission response for agent ${agentId}, request ${requestId}`,
  );

  const trustedHuman = isAuthenticatedHumanApprovalContext(approvalContext);
  const trustedAgentDenial = isAuthenticatedAgentDenialContext(agentDenialContext);
  if (response.behavior === "allow" && !trustedHuman) {
    throw new Error("Permission approval requires an authenticated human transport");
  }
  if (trustedAgentDenial && agentDenialContext.agentId !== agentId) {
    throw new Error("Agent permission denial context does not own this request");
  }
  if (!trustedHuman && !trustedAgentDenial) {
    throw new Error("Permission response requires an authenticated human or owning agent");
  }

  const provenance = trustedHuman
    ? {
        origin: "human-client" as const,
        approvalId: approvalContext.approvalId,
      }
    : { origin: "agent-socket" as const };
  const result = await agentManager.respondToPermission(
    agentId,
    requestId,
    response,
    provenance,
  );
  logger.debug({ agentId }, `Permission response forwarded to agent ${agentId}`);

  if (result?.followUpPrompt) {
    logger.debug({ agentId }, "Permission response requires follow-up turn, starting agent stream");
    await startAgentRun(agentManager, agentId, result.followUpPrompt, logger, {
      replaceRunning: true,
    });
  }
}

function isAuthenticatedHumanApprovalContext(
  context: HumanApprovalContext | null | undefined,
): context is HumanApprovalContext {
  return (
    typeof context === "object" &&
    context !== null &&
    authenticatedHumanApprovalContexts.has(context)
  );
}

function isAuthenticatedAgentDenialContext(
  context: AgentPermissionDenialContext | null | undefined,
): context is AgentPermissionDenialContext {
  return (
    typeof context === "object" &&
    context !== null &&
    authenticatedAgentDenialContexts.has(context)
  );
}
