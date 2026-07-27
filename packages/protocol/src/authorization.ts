import { z } from "zod";

export const AuthorizationRiskTierSchema = z.enum(["R0", "R1", "R2", "R3", "R4"]);
export const AuthorizationTreatmentSchema = z.enum([
  "AUTOMATIC",
  "TASK_GRANT",
  "BROKER_ONLY",
  "DENY",
]);
export const AuthorizationActionIdSchema = z.string().regex(/^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/);

export const AuthorizationResourceSchema = z
  .object({
    kind: z.string().min(1),
    canonicalId: z.string().min(1),
    scope: z.enum(["DELEGATED", "OWNED", "PUBLIC", "UNOWNED"]),
    protectionLevel: z.enum(["GOLDEN", "NONE", "STANDARD"]),
    display: z.string().optional(),
  })
  .strict();

const DigestSchema = z.string().regex(/^[a-f0-9]{64}$/);

export const RuntimeLoopbackAttestationSchema = z.discriminatedUnion("backend", [
  z
    .object({
      backend: z.literal("macos-seatbelt-pf"),
      authorizationSessionId: z.string().min(1),
      leaseId: z.string().uuid(),
      ports: z.array(z.number().int().min(1024).max(65535)).length(16),
      supervisorPid: z.number().int().positive(),
      supervisorStartIdentity: z.string().min(1),
      leaseGeneration: z.number().int().positive(),
      leaseDigest: DigestSchema,
      loopbackControlSha256: DigestSchema,
    })
    .strict(),
  z
    .object({
      backend: z.literal("linux-private-namespace"),
      authorizationSessionId: z.string().min(1),
      leaseId: z.string().uuid(),
      ports: z.array(z.number().int().min(1024).max(65535)).length(16),
      supervisorPid: z.number().int().positive(),
      supervisorStartIdentity: z.string().min(1),
      leaseGeneration: z.number().int().positive(),
      leaseDigest: DigestSchema,
      loopbackControlSha256: DigestSchema,
    })
    .strict(),
]);

export const RuntimeAttestationSchema = z
  .object({
    protocol: z.literal("paseo-session-sandbox-v2"),
    contained: z.boolean(),
    launcherDigest: DigestSchema.nullable(),
    sandboxProfileDigest: DigestSchema.nullable(),
    modelGatewayProtocol: z.literal("paseo-model-gateway-v1"),
    runtimeConfigDigest: DigestSchema,
    daemonKeyInstallationId: z.string().uuid(),
    auditInstallationId: z.string().uuid(),
    auditSegment: z.number().int().positive(),
    auditSequence: z.number().int().nonnegative(),
    auditRecordHash: DigestSchema,
    paseoSourceRevision: z
      .string()
      .regex(/^[a-f0-9]{40}$/)
      .nullable(),
    productContextInstallManifestSha256: DigestSchema.nullable(),
    ompExecutablePath: z.string().min(1).nullable(),
    ompExecutableSha256: DigestSchema.nullable(),
    ompExtensionSha256: DigestSchema.nullable(),
    runtimeCapsuleInputSha256: DigestSchema.nullable().optional(),
    runtimeCapsuleSha256: DigestSchema.nullable().optional(),
    leaseReceiptKeyId: DigestSchema.nullable(),
    leaseReceiptSha256: DigestSchema.nullable(),
    loopbackControlSha256: DigestSchema.nullable(),
    loopback: RuntimeLoopbackAttestationSchema.nullable(),
  })
  .strict();

export const WorkspaceAttestationSchema = z
  .object({
    managed: z.boolean(),
    clean: z.boolean(),
    recoveryPoint: z.string().min(1).nullable(),
    rootRealpath: z.string().min(1),
    device: z.number().int().nonnegative(),
    inode: z.number().int().nonnegative(),
  })
  .strict();

export const AuthorizationEnvelopeSchema = z
  .object({
    version: z.literal("paseo-authorization-envelope-v1"),
    policyDigest: z.string().regex(/^[a-f0-9]{64}$/),
    agentId: z.string().min(1),
    sessionId: z.string().min(1),
    providerSessionGeneration: z.string().uuid().optional(),
    provider: z.string().min(1),
    protocol: z.string().min(1),
    profile: z.string().min(1),
    parentAgentId: z.string().min(1).nullable(),
    rootQuotaEpochId: z.string().uuid().optional(),
    lineage: z.array(z.string().min(1)).min(1),
    workspaceId: z.string().min(1),
    workspaceRoot: z.string().min(1),
    cwd: z.string().min(1),
    allowedActions: z.array(AuthorizationActionIdSchema),
    runtimeAttestation: RuntimeAttestationSchema,
    workspaceAttestation: WorkspaceAttestationSchema,
    issuedAt: z.string().datetime(),
  })
  .strict();

export const AuthorizationRequestSchema = z
  .object({
    version: z.literal("paseo-authorization-request-v1"),
    requestId: z.string().min(1),
    toolCallId: z.string().min(1),
    action: AuthorizationActionIdSchema,
    toolName: z.string().min(1),
    agentId: z.string().min(1),
    sessionId: z.string().min(1),
    workspaceId: z.string().min(1),
    cwd: z.string().min(1),
    parametersDigest: z.string().regex(/^[a-f0-9]{64}$/),
    resource: AuthorizationResourceSchema,
    requestedAt: z.string().datetime(),
  })
  .strict();

export const AuthorizationDecisionSchema = z
  .object({
    version: z.literal("paseo-authorization-decision-v1"),
    requestDigest: z.string().regex(/^[a-f0-9]{64}$/),
    outcome: z.enum(["ALLOW", "DENY", "BROKER_ONLY"]),
    reasonCode: z.string().min(1),
    riskTier: AuthorizationRiskTierSchema,
    grantId: z.string().min(1).optional(),
    decidedAt: z.string().datetime(),
  })
  .strict();

export const AuthorizationGrantSchema = z
  .object({
    version: z.literal("paseo-authorization-grant-v1"),
    grantId: z.string().min(1),
    requestDigest: z.string().regex(/^[a-f0-9]{64}$/),
    policyDigest: z.string().regex(/^[a-f0-9]{64}$/),
    agentId: z.string().min(1),
    sessionId: z.string().min(1),
    workspaceId: z.string().min(1),
    action: AuthorizationActionIdSchema,
    resource: AuthorizationResourceSchema,
    parametersDigest: z.string().regex(/^[a-f0-9]{64}$/),
    issuedBy: z.literal("human-client"),
    approvalId: z.string().min(1),
    issuedAt: z.string().datetime(),
    expiresAt: z.string().datetime(),
    remainingUses: z.number().int().min(0).max(20),
  })
  .strict();

export type AuthorizationActionId = z.infer<typeof AuthorizationActionIdSchema>;
export type AuthorizationResource = z.infer<typeof AuthorizationResourceSchema>;
export type RuntimeAttestation = z.infer<typeof RuntimeAttestationSchema>;
export type RuntimeLoopbackAttestation = z.infer<typeof RuntimeLoopbackAttestationSchema>;
export type WorkspaceAttestation = z.infer<typeof WorkspaceAttestationSchema>;
export type AuthorizationRiskTier = z.infer<typeof AuthorizationRiskTierSchema>;
export type AuthorizationTreatment = z.infer<typeof AuthorizationTreatmentSchema>;
export type AuthorizationEnvelope = z.infer<typeof AuthorizationEnvelopeSchema>;
export type AuthorizationRequest = z.infer<typeof AuthorizationRequestSchema>;
export type AuthorizationDecision = z.infer<typeof AuthorizationDecisionSchema>;
export type AuthorizationGrant = z.infer<typeof AuthorizationGrantSchema>;
