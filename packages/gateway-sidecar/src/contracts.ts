import { z } from "zod";
import {
  AgentOwnerTypeSchema,
  PdpAccessModeSchema,
  PdpArgConditionSchema,
  PdpArgOperatorSchema,
  PdpArgumentRuleSchema,
  PdpDecisionEventIngestItemSchema,
  PdpDecisionSchema,
  PdpEffectiveAccessModeSchema,
  PdpEvaluateRequestSchema,
  PdpEvaluateResponseSchema,
  PdpEventsIngestBatchSchema,
  PdpExtAuthzMetadataSchema,
  PdpPolicyModeSchema,
  PdpRateLimitsSchema,
  PdpSignedSnapshotEnvelopeSchema,
  PdpSlugSchema,
  PdpSnapshotAgentSchema,
  PdpSnapshotGatewayResourceSchema,
  PdpSnapshotOrgSchema,
  PdpSnapshotPayloadSchema as SharedPdpSnapshotPayloadSchema,
  PdpSnapshotPolicyRuleSchema,
  PdpSnapshotPublicEc384JwkSchema,
  PdpSnapshotPublicEs256JwkSchema,
  PdpSnapshotPublicOkpJwkSchema,
  PdpSnapshotPublicRsaJwkSchema,
  PdpSnapshotPublicWagJwkSchema,
  PdpSnapshotTargetSchema,
  PdpSnapshotTargetToolSchema,
  PdpSnapshotTeamSchema,
  PdpSnapshotTrustedWorkloadIssuerSchema,
  PdpSqlInspectionResultSchema,
  PdpSqlPolicySchema,
  PdpStepupContextSchema,
  PolicyRuleScopeTypeSchema,
  PropagationModeSchema,
  SqlDialectSchema,
  SqlInspectionClassSchema,
  SqlStatementClassSchema,
  StepupArgsHashSchema,
  ToolCapabilityKindSchema,
  WorkloadIssuerProfileSchema,
} from "@agentregistrar/shared/schemas/pdp";
import {
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  GW_ACCESS_TOKEN_TYP,
  SUPPORTED_INBOUND_WAG_ALGS,
  WAG_MAX_CLOCK_SKEW_SECONDS,
  WAG_MAX_TTL_SECONDS,
  WAG_TYP,
  isKnownSharedWagIssuer,
  type SupportedInboundWagAlg,
} from "@agentregistrar/shared/constants/wag";

/** ES256 algorithm identifier enforced across all Agent Registrar PDP JWTs. */
export const PDP_ES256_ALG = "ES256";

/** Audience claim shared by Gateway Control Plane v1 ES256 tokens. */
export const PDP_JWT_AUDIENCE = "agentregistrar:pdp";

/** JWS `typ` header for Mode C `X-Agent-Token` credentials. */
export const PDP_AGENT_TOKEN_TYP = "ar-agent+jwt";

/** JWS `typ` header for short-lived `X-Stepup-Token` approvals. */
export const PDP_STEPUP_TOKEN_TYP = "ar-stepup+jwt";

/** JWS `typ` header for signed organization policy snapshots. */
export const PDP_SNAPSHOT_JWT_TYP = "ar-pdp-snapshot+jwt";

export {
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  GW_ACCESS_TOKEN_TYP,
  SUPPORTED_INBOUND_WAG_ALGS,
  WAG_MAX_CLOCK_SKEW_SECONDS,
  WAG_MAX_TTL_SECONDS,
  WAG_TYP,
  isKnownSharedWagIssuer,
};
export type { SupportedInboundWagAlg };

const JWT_LIKE_PATTERN =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
const BEARER_LIKE_PATTERN = /\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/i;

/** Returns true if `value` looks like a raw JWT or Bearer credential. */
export function containsSecretLikeToken(value: string): boolean {
  return JWT_LIKE_PATTERN.test(value) || BEARER_LIKE_PATTERN.test(value);
}

const BoundedIdentifierSchema = z.string().trim().min(1).max(128);
const BoundedSubjectSchema = z.string().trim().min(1).max(256);
const ToolNameSchema = z.string().trim().min(1).max(128);
const NonEmptyBoundedString = (max: number) => z.string().trim().min(1).max(max);

export {
  AgentOwnerTypeSchema,
  PdpAccessModeSchema,
  PdpArgConditionSchema,
  PdpArgOperatorSchema,
  PdpArgumentRuleSchema,
  PdpDecisionEventIngestItemSchema,
  PdpDecisionSchema,
  PdpEffectiveAccessModeSchema,
  PdpEvaluateRequestSchema,
  PdpEvaluateResponseSchema,
  PdpEventsIngestBatchSchema,
  PdpExtAuthzMetadataSchema,
  PdpPolicyModeSchema,
  PdpRateLimitsSchema,
  PdpSignedSnapshotEnvelopeSchema,
  PdpSlugSchema,
  PdpSnapshotAgentSchema,
  PdpSnapshotGatewayResourceSchema,
  PdpSnapshotOrgSchema,
  PdpSnapshotPolicyRuleSchema,
  PdpSnapshotPublicEc384JwkSchema,
  PdpSnapshotPublicEs256JwkSchema,
  PdpSnapshotPublicOkpJwkSchema,
  PdpSnapshotPublicRsaJwkSchema,
  PdpSnapshotPublicWagJwkSchema,
  PdpSnapshotTargetSchema,
  PdpSnapshotTargetToolSchema,
  PdpSnapshotTeamSchema,
  PdpSnapshotTrustedWorkloadIssuerSchema,
  PdpSqlInspectionResultSchema,
  PdpSqlPolicySchema,
  PdpStepupContextSchema,
  PolicyRuleScopeTypeSchema,
  PropagationModeSchema,
  SqlDialectSchema,
  SqlInspectionClassSchema,
  SqlStatementClassSchema,
  StepupArgsHashSchema,
  ToolCapabilityKindSchema,
  WorkloadIssuerProfileSchema,
};

export const SidecarEvaluateRequestSchema = PdpEvaluateRequestSchema.extend({
  caller_sub: z.string().trim().max(256).default(""),
}).refine(
  (data) => data.caller_sub.length > 0 || Boolean(data.authorization_token),
  {
    message: "Either caller_sub or authorization_token is required.",
    path: ["caller_sub"],
  },
);

export const LegacyEvaluateRequestSchema = z
  .object({
    human: z
      .object({
        sub: BoundedSubjectSchema,
        scopes: z
          .union([z.array(BoundedIdentifierSchema).max(128), z.string()])
          .default([]),
      })
      .strict(),
    agent_id: BoundedIdentifierSchema.optional(),
    target: z.string().trim().min(1).max(64),
    requested_tool: ToolNameSchema.optional(),
    agent_token: z.string().trim().min(1).max(4096).optional(),
    stepup_token: z.string().trim().min(1).max(4096).optional(),
    requested_tool_arguments: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

export const PdpSnapshotPayloadSchema = SharedPdpSnapshotPayloadSchema.extend({
  expires_at: z.string().datetime({ offset: true }).optional(),
  max_staleness_seconds: z.number().positive().optional(),
  iat: z.number().int().nonnegative().optional(),
  exp: z.number().int().positive().optional(),
  iss: z.string().optional(),
}).strict();

export const PdpAgentTokenClaimsSchema = z
  .object({
    iss: NonEmptyBoundedString(512),
    aud: z.union([
      z.literal(PDP_JWT_AUDIENCE),
      z.array(z.string()).refine((vals) => vals.includes(PDP_JWT_AUDIENCE)),
    ]),
    sub: NonEmptyBoundedString(128),
    org_id: z.string().uuid(),
    owner_type: AgentOwnerTypeSchema,
    steward_sub: NonEmptyBoundedString(256),
    jti: NonEmptyBoundedString(128),
    iat: z.number().int().nonnegative(),
    exp: z.number().int().positive(),
  })
  .strict();

export const PdpStepupTokenClaimsSchema = z
  .object({
    iss: NonEmptyBoundedString(512),
    aud: z.union([
      z.literal(PDP_JWT_AUDIENCE),
      z.array(z.string()).refine((vals) => vals.includes(PDP_JWT_AUDIENCE)),
    ]),
    sub: NonEmptyBoundedString(256),
    agent_id: NonEmptyBoundedString(128),
    target_slug: PdpSlugSchema,
    tools: z.array(NonEmptyBoundedString(128)).min(1).max(500),
    args_hash: StepupArgsHashSchema.optional(),
    jti: NonEmptyBoundedString(128),
    iat: z.number().int().nonnegative(),
    exp: z.number().int().positive(),
  })
  .strict();

export type {
  AgentOwnerType,
  PdpAccessMode,
  PdpArgCondition,
  PdpArgOperator,
  PdpArgumentRule,
  PdpDecision,
  PdpDecisionEventIngestItem,
  PdpEffectiveAccessMode,
  PdpEvaluateRequest,
  PdpEvaluateResponse,
  PdpEventsIngestBatch,
  PdpExtAuthzMetadata,
  PdpPolicyMode,
  PdpRateLimits,
  PdpSignedSnapshotEnvelope,
  PdpSnapshotAgent,
  PdpSnapshotGatewayResource,
  PdpSnapshotOrg,
  PdpSnapshotPolicyRule,
  PdpSnapshotPublicEs256Jwk,
  PdpSnapshotTarget,
  PdpSnapshotTargetTool,
  PdpSnapshotTeam,
  PdpSnapshotTrustedWorkloadIssuer,
  PdpSqlInspectionResult,
  PdpSqlPolicy,
  PdpStepupContext,
  PolicyRuleScopeType,
  PropagationMode,
  SqlDialect,
  SqlInspectionClass,
  SqlStatementClass,
  StepupArgsHash,
  ToolCapabilityKind,
  WorkloadIssuerProfile,
} from "@agentregistrar/shared/schemas/pdp";

export type PdpSnapshotPublicWagJwk = z.infer<typeof PdpSnapshotPublicWagJwkSchema>;
export type LegacyEvaluateRequest = z.infer<typeof LegacyEvaluateRequestSchema>;
export type PdpSnapshotPayload = z.infer<typeof PdpSnapshotPayloadSchema>;
export type PdpAgentTokenClaims = z.infer<typeof PdpAgentTokenClaimsSchema>;
export type PdpStepupTokenClaims = z.infer<typeof PdpStepupTokenClaimsSchema>;
