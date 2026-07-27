export type {
  AuthorizationDecision,
  AuthorizationEnvelope,
  AuthorizationGrant,
  AuthorizationRequest,
  AuthorizationRiskTier,
  AuthorizationTreatment,
} from "@getpaseo/protocol/authorization";

export type PermissionProfileName = "review-readonly" | "developer-default";

export interface PermissionProfile {
  allowed_actions: string[];
  automatic_actions: string[];
}

export interface ProviderAdmissionPolicy {
  profiles: PermissionProfileName[];
  protocol: string;
  readonly_mode?: string;
}

export interface HostRoutePolicy {
  action?: string;
  canonicalizer: string;
  action_selector?: string;
  allowed_actions?: string[];
}

export interface PermissionRiskRule {
  tier: "R0" | "R1" | "R2" | "R3" | "R4";
  treatment: "AUTOMATIC" | "TASK_GRANT" | "BROKER_ONLY" | "DENY";
}

export interface PermissionPolicy {
  version: "paseo-permission-policy-v1";
  profiles: Record<PermissionProfileName, PermissionProfile>;
  provider_admission: Record<string, ProviderAdmissionPolicy>;
  canonical_actions: string[];
  non_executable_actions: Record<string, "PLANNED" | "DENY_ONLY">;
  host_routes: Record<string, HostRoutePolicy>;
  risk_rules: Record<string, PermissionRiskRule>;
  audit_controls: {
    durable_actions: string[];
    public_read: {
      max_requests_per_session: number;
      max_concurrent_requests_per_session: number;
      max_response_bytes_per_request: number;
      max_response_bytes_per_session: number;
      max_transport_overread_bytes_per_request: number;
    };
  };
  agent_lineage: {
    max_depth: number;
    max_live_descendants: number;
    max_descendants_per_root_agent_epoch: number;
  };
  package_install: {
    baseline_registries: string[];
  };
  grant_maxima: {
    default_r2: { ttl_seconds: number; uses: number };
    git_push_branch: { ttl_seconds: number; uses: number };
  };
  sandbox: {
    profile_protocol: "paseo-session-sandbox-v2";
    model_gateway_protocol: "paseo-model-gateway-v1";
    agent_socket_protocol: "paseo-agent-control-v1";
    egress_protocol: "paseo-contained-egress-v1";
    package_install_protocol: "paseo-package-install-sandbox-v1";
    git_push_protocol: "paseo-git-push-sandbox-v1";
    writable_provider: "omp";
  };
  defaults: {
    unknown_action: "DENY";
    unsupported_provider: "READ_ONLY";
    missing_containment: "READ_ONLY";
    missing_policy: "READ_ONLY";
  };
}
