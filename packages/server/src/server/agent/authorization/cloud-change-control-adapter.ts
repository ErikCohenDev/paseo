import type { AuthorizationEvaluation } from "./engine.js";

const CLOUD_CHANGE_PROPOSE_ACTION = "cloud.change.propose";

export interface CloudChangeAuthorizationEngine {
  authorize(request: unknown): Promise<AuthorizationEvaluation>;
  recordResult(
    evaluation: AuthorizationEvaluation,
    status: "cancelled" | "failure" | "success",
    reasonCode: string,
  ): Promise<void>;
}

export interface CloudChangeProposalBroker<TProposal = unknown, TResult = unknown> {
  submitProposal(proposal: TProposal, signal?: AbortSignal): Promise<TResult>;
}

export type CloudChangeControlAdapterResult<TResult> =
  | {
      evaluation: AuthorizationEvaluation;
      submitted: false;
    }
  | {
      evaluation: AuthorizationEvaluation;
      submitted: true;
      proposal: TResult;
    };

/**
 * Routes an authorized cloud change to the proposal-only control plane.
 * Provider credentials and execution APIs are deliberately absent from this boundary.
 */
export class CloudChangeControlAdapter<TProposal = unknown, TResult = unknown> {
  constructor(
    private readonly engine: CloudChangeAuthorizationEngine,
    private readonly broker: CloudChangeProposalBroker<TProposal, TResult>,
  ) {}

  async execute(
    authorizationRequest: unknown,
    proposal: TProposal,
    signal?: AbortSignal,
  ): Promise<CloudChangeControlAdapterResult<TResult>> {
    const evaluation = await this.engine.authorize(authorizationRequest);
    if (evaluation.decision.outcome !== "BROKER_ONLY") {
      return { evaluation, submitted: false };
    }

    if (evaluation.request.action !== CLOUD_CHANGE_PROPOSE_ACTION) {
      await this.engine.recordResult(evaluation, "failure", "cloud-change-action-mismatch");
      throw new Error("Cloud Change Control adapter received a non-cloud proposal action");
    }

    try {
      const submitted = await this.broker.submitProposal(proposal, signal);
      await this.engine.recordResult(evaluation, "success", "cloud-change-proposal-submitted");
      return { evaluation, submitted: true, proposal: submitted };
    } catch (error) {
      const cancelled = signal?.aborted === true;
      await this.engine.recordResult(
        evaluation,
        cancelled ? "cancelled" : "failure",
        cancelled ? "cloud-change-proposal-cancelled" : "cloud-change-proposal-failed",
      );
      throw error;
    }
  }
}
