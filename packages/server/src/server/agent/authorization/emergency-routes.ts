export interface EmergencyHostRoute {
  readonly action:
    | "agent.inspect"
    | "permission.inspect.owned"
    | "schedule.inspect.owned"
    | "workspace.inspect";
  readonly canonicalizer: string;
}

const EMERGENCY_HOST_ROUTES: Readonly<Record<string, EmergencyHostRoute>> = Object.freeze({
  get_agent_activity: { action: "agent.inspect", canonicalizer: "agent-id-v1" },
  get_agent_status: { action: "agent.inspect", canonicalizer: "agent-id-v1" },
  inspect_provider: { action: "agent.inspect", canonicalizer: "provider-inspect-v1" },
  list_agents: { action: "agent.inspect", canonicalizer: "agent-list-v1" },
  list_models: { action: "agent.inspect", canonicalizer: "provider-list-v1" },
  list_pending_permissions: {
    action: "permission.inspect.owned",
    canonicalizer: "empty-v1",
  },
  list_providers: { action: "agent.inspect", canonicalizer: "empty-v1" },
  inspect_schedule: { action: "schedule.inspect.owned", canonicalizer: "schedule-id-v1" },
  list_schedules: { action: "schedule.inspect.owned", canonicalizer: "empty-v1" },
  schedule_logs: { action: "schedule.inspect.owned", canonicalizer: "schedule-id-v1" },
  list_workspace_scripts: { action: "workspace.inspect", canonicalizer: "workspace-path-v1" },
  list_workspaces: { action: "workspace.inspect", canonicalizer: "empty-v1" },
});

export function resolveEmergencyHostRoute(toolName: string): EmergencyHostRoute | null {
  return EMERGENCY_HOST_ROUTES[toolName] ?? null;
}
