import { createHash } from "node:crypto";

import type {
  AuthorizationActionId,
  AuthorizationDecision,
  AuthorizationResource,
  AuthorizationRequest,
} from "@getpaseo/protocol/authorization";

import type { AuthorizationEngine } from "./engine.js";

export interface AuthorizationCallerContext {
  agentId: string;
  sessionId: string;
  workspaceId: string;
  cwd: string;
}

export interface CanonicalizedInvocation<T = unknown> {
  value: T;
  resource: AuthorizationResource;
}

export interface AuthorizationRoute<TInput = unknown, TCanonical = unknown, TResult = unknown> {
  action: AuthorizationActionId;
  canonicalize: (
    input: TInput,
    context: AuthorizationCallerContext,
  ) => CanonicalizedInvocation<TCanonical> | Promise<CanonicalizedInvocation<TCanonical>>;
  handle: (input: TCanonical, context: AuthorizationCallerContext) => TResult | Promise<TResult>;
}

export interface GatewayExecution<TResult = unknown> {
  decision: AuthorizationDecision;
  request: AuthorizationRequest;
  value?: TResult;
}

function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Invocation contains a non-finite number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalizeJson).join(",")}]`;
  if (typeof value === "object") {
    return `{${Object.entries(value as Record<string, unknown>)
      .filter(([, item]) => item !== undefined)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(([key, item]) => `${JSON.stringify(key)}:${canonicalizeJson(item)}`)
      .join(",")}}`;
  }
  throw new TypeError(`Invocation contains unsupported ${typeof value} value`);
}

function parametersDigest(value: unknown): string {
  return createHash("sha256").update(canonicalizeJson(value), "utf8").digest("hex");
}

export class AuthorizationGateway {
  private readonly routes = new Map<string, AuthorizationRoute>();

  constructor(private readonly engine: AuthorizationEngine) {}

  register<TInput, TCanonical, TResult>(
    toolName: string,
    route: AuthorizationRoute<TInput, TCanonical, TResult>,
  ): void {
    if (this.routes.has(toolName)) throw new Error(`Authorization route already registered: ${toolName}`);
    this.routes.set(toolName, route as AuthorizationRoute);
  }

  registeredTools(): string[] {
    return [...this.routes.keys()].sort();
  }

  async execute<TResult>(input: {
    toolName: string;
    toolCallId: string;
    rawInput: unknown;
    context: AuthorizationCallerContext;
    handle?: (value: unknown, context: AuthorizationCallerContext) => TResult | Promise<TResult>;
  }): Promise<GatewayExecution<TResult>> {
    const route = this.routes.get(input.toolName);
    let canonicalized: CanonicalizedInvocation | null = null;
    if (route) {
      try {
        canonicalized = await route.canonicalize(input.rawInput, input.context);
      } catch {
        canonicalized = null;
      }
    }

    const digest = parametersDigest(canonicalized?.value ?? input.rawInput);
    const resource: AuthorizationResource = canonicalized?.resource ?? {
      kind: "invalid.invocation",
      canonicalId: `invalid:${input.toolName}`,
      scope: "UNOWNED",
      protectionLevel: "STANDARD",
    };
    const evaluation = await this.engine.authorize({
      version: "paseo-authorization-request-v1",
      requestId: `${input.context.sessionId}:${input.toolCallId}`,
      toolCallId: input.toolCallId,
      action: route?.action ?? "unknown.action",
      toolName: input.toolName,
      agentId: input.context.agentId,
      sessionId: input.context.sessionId,
      workspaceId: input.context.workspaceId,
      cwd: input.context.cwd,
      parametersDigest: digest,
      resource,
      requestedAt: new Date().toISOString(),
    });
    if (evaluation.decision.outcome !== "ALLOW" || !route || !canonicalized) {
      return { decision: evaluation.decision, request: evaluation.request };
    }

    try {
      const value = (await (input.handle ?? route.handle)(canonicalized.value, input.context)) as TResult;
      await this.engine.recordResult(evaluation, "success", "handler-completed");
      return { decision: evaluation.decision, request: evaluation.request, value };
    } catch (error) {
      await this.engine.recordResult(evaluation, "failure", "handler-failed");
      throw error;
    }
  }
}
