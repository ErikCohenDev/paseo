import type { PermissionPolicyLoadResult } from "./policy-loader.js";

export type AdmissionReason =
  | "admitted"
  | "missing-containment"
  | "missing-readonly-mode"
  | "policy-unavailable"
  | "profile-not-admitted"
  | "unsupported-provider";

export interface ProviderAdmissionDecision {
  profile: "developer-default" | "review-readonly";
  protocol: string;
  writable: boolean;
  runtimeMode: string | null;
  allowedActions: string[];
  automaticActions: string[];
  reason: AdmissionReason;
}

const EMERGENCY_READ_ONLY_ACTIONS = [
  "agent.inspect",
  "permission.inspect.owned",
  "schedule.inspect.owned",
  "terminal.inspect.owned",
  "workspace.inspect",
] as const;

export function admitProvider(input: {
  policy: PermissionPolicyLoadResult;
  provider: string;
  requestedProfile?: "developer-default" | "review-readonly";
  contained: boolean;
}): ProviderAdmissionDecision {
  if (input.policy.status !== "ready") {
    return {
      profile: "review-readonly",
      protocol: "unavailable",
      writable: false,
      runtimeMode: null,
      allowedActions: [...EMERGENCY_READ_ONLY_ACTIONS],
      automaticActions: [...EMERGENCY_READ_ONLY_ACTIONS],
      reason: "policy-unavailable",
    };
  }

  const admission = Object.entries(input.policy.policy.provider_admission).find(
    ([provider]) => provider === input.provider,
  )?.[1];
  if (!admission) {
    return {
      profile: "review-readonly",
      protocol: "unsupported",
      writable: false,
      runtimeMode: null,
      allowedActions: [...EMERGENCY_READ_ONLY_ACTIONS],
      automaticActions: [...EMERGENCY_READ_ONLY_ACTIONS],
      reason: "unsupported-provider",
    };
  }

  const requestedProfile =
    input.requestedProfile ??
    (input.provider === input.policy.policy.sandbox.writable_provider
      ? "developer-default"
      : "review-readonly");
  if (!admission.profiles.includes(requestedProfile)) {
    const profile = input.policy.policy.profiles["review-readonly"];
    return {
      profile: "review-readonly",
      protocol: admission.protocol,
      runtimeMode: admission.readonly_mode ?? null,
      writable: false,
      allowedActions: [...profile.allowed_actions],
      automaticActions: [...profile.automatic_actions],
      reason: "profile-not-admitted",
    };
  }

  if (requestedProfile === "review-readonly" && !admission.readonly_mode) {
    const profile = input.policy.policy.profiles["review-readonly"];
    return {
      profile: "review-readonly",
      protocol: admission.protocol,
      runtimeMode: null,
      writable: false,
      allowedActions: [...profile.allowed_actions],
      automaticActions: [...profile.automatic_actions],
      reason: "missing-readonly-mode",
    };
  }

  if (requestedProfile === "developer-default" && !input.contained) {
    const profile = input.policy.policy.profiles["review-readonly"];
    return {
      profile: "review-readonly",
      protocol: admission.protocol,
      runtimeMode: admission.readonly_mode ?? null,
      writable: false,
      allowedActions: [...profile.allowed_actions],
      automaticActions: [...profile.automatic_actions],
      reason: "missing-containment",
    };
  }

  const profile = input.policy.policy.profiles[requestedProfile];
  return {
    profile: requestedProfile,
    protocol: admission.protocol,
    runtimeMode: requestedProfile === "review-readonly" ? (admission.readonly_mode ?? null) : null,
    writable: requestedProfile === "developer-default",
    allowedActions: [...profile.allowed_actions],
    automaticActions: [...profile.automatic_actions],
    reason: "admitted",
  };
}
