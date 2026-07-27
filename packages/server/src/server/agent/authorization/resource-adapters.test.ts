import { mkdir, mkdtemp, realpath, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import type { AuthorizationEnvelope } from "@getpaseo/protocol/authorization";

import {
  canonicalizeAgentResource,
  canonicalizeFilesystemResource,
  canonicalizePublicUrl,
  canonicalizeWorkspaceResource,
} from "./resource-adapters.js";

const DIGEST = "0".repeat(64);

function envelope(input: {
  agentId: string;
  workspaceId: string;
  workspaceRoot: string;
  lineage: string[];
}): AuthorizationEnvelope {
  return {
    version: "paseo-authorization-envelope-v1",
    policyDigest: DIGEST,
    agentId: input.agentId,
    sessionId: `${input.agentId}-session`,
    provider: "omp",
    protocol: "omp-rpc-v17",
    profile: "developer-default",
    parentAgentId: input.lineage.length > 1 ? input.lineage.at(-2)! : null,
    lineage: input.lineage,
    workspaceId: input.workspaceId,
    workspaceRoot: input.workspaceRoot,
    cwd: input.workspaceRoot,
    allowedActions: ["agent.inspect"],
    runtimeAttestation: {
      protocol: "paseo-session-sandbox-v2",
      contained: true,
      launcherDigest: DIGEST,
      sandboxProfileDigest: DIGEST,
      modelGatewayProtocol: "paseo-model-gateway-v1",
      runtimeConfigDigest: DIGEST,
      daemonKeyInstallationId: "11111111-1111-4111-8111-111111111111",
      auditInstallationId: "22222222-2222-4222-8222-222222222222",
      auditSegment: 1,
      auditSequence: 0,
      auditRecordHash: DIGEST,
    },
    workspaceAttestation: {
      managed: true,
      cleanAtLaunch: true,
      recoveryPoint: "commit:0123456789abcdef",
    },
    issuedAt: "2026-07-25T12:00:00.000Z",
  };
}

describe("authorization resource adapters", () => {
  it("treats descendants as owned but ancestors and siblings as unowned", async () => {
    const root = await mkdtemp(join(tmpdir(), "paseo-resource-"));
    const parent = envelope({
      agentId: "parent",
      workspaceId: "w1",
      workspaceRoot: root,
      lineage: ["parent"],
    });
    const child = envelope({
      agentId: "child",
      workspaceId: "w1",
      workspaceRoot: root,
      lineage: ["parent", "child"],
    });
    const sibling = envelope({
      agentId: "sibling",
      workspaceId: "w2",
      workspaceRoot: root,
      lineage: ["sibling"],
    });

    expect(canonicalizeAgentResource(parent, child).scope).toBe("OWNED");
    expect(canonicalizeAgentResource(child, parent).scope).toBe("UNOWNED");
    expect(canonicalizeAgentResource(parent, sibling).scope).toBe("UNOWNED");
  });

  it("owns only the current or caller-created active workspace for each operation", () => {
    const caller = envelope({
      agentId: "parent",
      workspaceId: "current",
      workspaceRoot: "/workspace",
      lineage: ["parent"],
    });
    const scope = (
      workspaceId: string,
      createdByAgentId: string | null,
      archivedAt: string | null,
      operation: "archive" | "rename",
    ) =>
      canonicalizeWorkspaceResource({
        caller,
        workspaceId,
        createdByAgentId,
        archivedAt,
        operation,
      }).scope;

    expect(scope("current", null, null, "rename")).toBe("OWNED");
    expect(scope("current", "parent", null, "archive")).toBe("UNOWNED");
    expect(scope("child", "parent", null, "rename")).toBe("OWNED");
    expect(scope("child", "parent", null, "archive")).toBe("OWNED");
    expect(scope("legacy", null, null, "rename")).toBe("UNOWNED");
    expect(scope("foreign", "other", null, "archive")).toBe("UNOWNED");
    expect(scope("child", "parent", "2026-07-26T00:00:00.000Z", "rename")).toBe("UNOWNED");
  });

  it("resolves symlinks before deciding workspace containment", async () => {
    const root = await mkdtemp(join(tmpdir(), "paseo-workspace-"));
    const outside = await mkdtemp(join(tmpdir(), "paseo-outside-"));
    const outsideFile = join(outside, "secret.txt");
    await writeFile(outsideFile, "secret");
    await mkdir(join(root, "nested"));
    await symlink(outsideFile, join(root, "nested", "escape"));
    const canonicalOutsideFile = await realpath(outsideFile);
    const caller = envelope({
      agentId: "agent",
      workspaceId: "w",
      workspaceRoot: root,
      lineage: ["agent"],
    });

    await expect(canonicalizeFilesystemResource(caller, "nested/escape")).resolves.toMatchObject({
      canonicalId: canonicalOutsideFile,
      scope: "UNOWNED",
    });
  });

  it("accepts only credential-free public HTTP URLs", () => {
    expect(canonicalizePublicUrl("https://example.com/path#fragment")).toEqual({
      kind: "public.url",
      canonicalId: "https://example.com/path",
      scope: "PUBLIC",
      protectionLevel: "NONE",
    });
    expect(() => canonicalizePublicUrl("https://token@example.com/path")).toThrow(
      "unauthenticated HTTP(S)",
    );
    expect(() => canonicalizePublicUrl("ssh://example.com/path")).toThrow(
      "unauthenticated HTTP(S)",
    );
  });
});
