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
  dispatchValue?: unknown;
}

export interface AuthorizationRoute<TInput = unknown, TCanonical = unknown, TResult = unknown> {
  action: AuthorizationActionId;
  requiresOpaqueDispatch?: boolean;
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

function compareCanonicalKeys(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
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
      .sort(([left], [right]) => compareCanonicalKeys(left, right))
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
    if (this.routes.has(toolName))
      throw new Error(`Authorization route already registered: ${toolName}`);
    this.routes.set(toolName, route as AuthorizationRoute);
  }

  registeredTools(): string[] {
    return [...this.routes.keys()].sort();
  }

  // eslint-disable-next-line complexity
  async execute<TResult>(input: {
    toolName: string;
    toolCallId: string;
    rawInput: unknown;
    context: AuthorizationCallerContext;
    handle?: (value: unknown, context: AuthorizationCallerContext) => TResult | Promise<TResult>;
    resolveChildAgentId?: (value: TResult) => string | null;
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

    let createdChildAgentId: string | null = null;
    try {
      const current = await route.canonicalize(input.rawInput, input.context);
      const dispatchChanged =
        (canonicalized.dispatchValue === undefined) !== (current.dispatchValue === undefined) ||
        (canonicalized.dispatchValue !== undefined &&
          current.dispatchValue !== undefined &&
          canonicalizeJson(canonicalized.dispatchValue) !==
            canonicalizeJson(current.dispatchValue));
      const bindingChanged =
        parametersDigest(current.value) !== digest ||
        canonicalizeJson(current.resource) !== canonicalizeJson(evaluation.request.resource) ||
        dispatchChanged;
      if (bindingChanged || (route.requiresOpaqueDispatch && current.dispatchValue === undefined)) {
        await this.engine.recordResult(evaluation, "failure", "authorization-binding-changed");
        throw new Error("Authorization binding changed before dispatch");
      }
      if (evaluation.childReservation) this.engine.markChildHandlerStarted(evaluation);
      const dispatchValue = current.dispatchValue ?? current.value;
      const value = (await (input.handle ?? route.handle)(dispatchValue, input.context)) as TResult;
      if (evaluation.childReservation) {
        const childAgentId = input.resolveChildAgentId?.(value) ?? null;
        if (!childAgentId) throw new Error("Child creation returned no registered agent identity");
        createdChildAgentId = childAgentId;
        await this.engine.commitChildReservation(evaluation, childAgentId);
      }
      await this.engine.recordResult(evaluation, "success", "handler-completed");
      return { decision: evaluation.decision, request: evaluation.request, value };
    } catch (error) {
      const possibleChildAgentId =
        createdChildAgentId ??
        (error && typeof error === "object" && "paseoChildAgentId" in error
          ? String((error as { paseoChildAgentId: unknown }).paseoChildAgentId)
          : null);
      if (evaluation.childReservation) {
        if (possibleChildAgentId) {
          await this.engine.commitChildReservation(evaluation, possibleChildAgentId);
        } else {
          await this.engine.releaseChildReservation(evaluation);
        }
      }
      if (
        !(
          error instanceof Error &&
          error.message === "Authorization binding changed before dispatch"
        )
      ) {
        await this.engine.recordResult(evaluation, "failure", "handler-failed");
      }
      throw error;
    }
  }
}
