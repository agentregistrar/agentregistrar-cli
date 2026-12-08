/**
 * Gateway Control Plane v1 (Path A) — PDP, Policy Snapshot, Catalog Sync,
 * Sanitized Audit Ingest, and Org/Team/Gateway Portal Zod wire schemas.
 *
 * SQL constraints and row interfaces live in `../db/types.ts` and
 * `supabase/migrations/0042_gateway_control_plane_v1.sql`.
 */
import { z } from "zod";
import { ORG_API_KEY_SCOPES } from "../org/scopes";

const JWT_LIKE_PATTERN =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
const BEARER_LIKE_PATTERN = /\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/i;

function containsSecretLikeToken(value: string): boolean {
  return JWT_LIKE_PATTERN.test(value) || BEARER_LIKE_PATTERN.test(value);
}

const BoundedIdentifierSchema = z.string().trim().min(1).max(128);
const BoundedSubjectSchema = z.string().trim().min(1).max(256);
const ToolNameSchema = z.string().trim().min(1).max(128);
const DatabaseNameSchema = z.string().trim().min(1).max(256);

// ----------------------------------------------------------------------------
// Core Enum Vocabularies
// ----------------------------------------------------------------------------

export const PdpAccessModeSchema = z.enum(["read", "write"]);
export const PdpEffectiveAccessModeSchema = z.enum(["none", "read", "write"]);
export const AgentOwnerTypeSchema = z.enum(["human", "team"]);
export const PropagationModeSchema = z.enum([
  "mode_a",
  "mode_b",
  "mode_c",
  "mode_d_wag",
  "none",
]);
export const WorkloadIssuerProfileSchema = z.enum(["wag", "claude_tag"]);
export const OrgIssuerKeyStatusSchema = z.enum([
  "active",
  "retired",
  "revoked",
]);
export const OrgTrustedWorkloadIssuerStatusSchema = z.enum([
  "active",
  "disabled",
]);
export const GatewayPlatformSchema = z.enum([
  "agentgateway",
  "bedrock_agentcore",
  "envoy_grpc",
  "custom",
]);
export const GatewayModeSchema = z.enum(["hosted_pdp", "sidecar_sync"]);
export const GatewayConnectionStatusSchema = z.enum(["active", "revoked"]);
export const PdpDecisionSchema = z.enum(["allow", "deny"]);
export const DecisionEventSourceSchema = z.enum([
  "hosted_pdp",
  "sidecar_sync",
]);
export const OrgMemberRoleSchema = z.enum(["owner", "admin", "member"]);
export const OrgMemberStatusSchema = z.enum(["active", "suspended"]);
export const TeamMemberRoleSchema = z.enum(["lead", "member"]);
export const TeamMemberStatusSchema = z.enum(["active", "suspended"]);
export const PolicyRuleScopeTypeSchema = z.enum(["org", "team", "agent"]);
export const OrgMemberInviteStatusSchema = z.enum([
  "pending",
  "accepted",
  "revoked",
  "expired",
]);
export const OrgVerifiedDomainStatusSchema = z.enum(["pending", "verified"]);
export const OrgDomainOAuthProviderSchema = z.enum(["google", "github", "any"]);
export const GatewayStepupApprovalStatusSchema = z.enum([
  "pending",
  "approved",
  "denied",
  "expired",
]);

export const PdpSlugSchema = z
  .string()
  .trim()
  .min(2)
  .max(64)
  .regex(
    /^[a-z0-9][a-z0-9_-]*$/,
    "Slug must start with a lowercase letter or digit and contain only lowercase letters, digits, '-' or '_'",
  );

export const ToolCapabilityKindSchema = z.enum(["standard", "sql_query"]);

export const PdpPolicyModeSchema = z.enum(["enforce", "monitor"]);

export const SqlDialectSchema = z.enum([
  "auto",
  "postgres",
  "clickhouse",
  "mysql",
  "sqlite",
]);

export const StepupArgsHashSchema = z
  .string()
  .trim()
  .regex(
    /^(?:sha256:)?[a-fA-F0-9]{64}$/,
    "args_hash must be a SHA-256 hex digest (optionally prefixed with sha256:)",
  );

export const SqlStatementClassSchema = z.enum([
  "read_only",
  "write",
  "ddl_destructive",
]);

export const SqlInspectionClassSchema = z.enum([
  "read_only",
  "write",
  "ddl_destructive",
  "multi_statement",
  "ambiguous",
]);

export const PdpSqlPolicySchema = z
  .object({
    mode: PdpPolicyModeSchema.optional(),
    dialect: SqlDialectSchema.optional(),
    allowed_statement_classes: z.array(SqlStatementClassSchema).min(1).optional(),
    stepup_statement_classes: z.array(SqlStatementClassSchema).optional(),
    allowed_databases: z.array(z.string().trim().min(1).max(128)).nullable().optional(),
    denied_databases: z.array(z.string().trim().min(1).max(128)).optional(),
    allowed_tables: z.array(z.string().trim().min(1).max(256)).nullable().optional(),
    denied_tables: z.array(z.string().trim().min(1).max(256)).optional(),
    stepup_tables: z.array(z.string().trim().min(1).max(256)).optional(),
    denied_columns: z.array(z.string().trim().min(1).max(256)).max(256).optional(),
    require_where_on_write: z.boolean().optional(),
    require_limit_on_select: z.boolean().optional(),
    allow_multi_statement: z.literal(false).optional(),
    on_ambiguous: z.enum(["deny", "stepup"]).optional(),
  })
  .strict();

export const PdpArgOperatorSchema = z.enum([
  "eq",
  "neq",
  "in",
  "not_in",
  "glob",
  "not_glob",
  "prefix",
  "contains",
  "gt",
  "gte",
  "lt",
  "lte",
  "exists",
]);

export const PdpArgConditionSchema = z
  .object({
    path: z.string().trim().min(1).max(128),
    op: PdpArgOperatorSchema,
    value: z
      .union([
        z.string().max(256),
        z.number(),
        z.boolean(),
        z.array(z.union([z.string().max(256), z.number(), z.boolean()])).max(64),
      ])
      .optional(),
    case_insensitive: z.boolean().optional(),
  })
  .strict();

export const PdpArgumentRuleSchema = z
  .object({
    id: z.string().trim().min(1).max(64),
    tool_pattern: z.string().trim().min(1).max(128),
    when: z.array(PdpArgConditionSchema).min(1).max(16),
    action: z.enum(["deny", "stepup", "allow_only"]),
    mode: PdpPolicyModeSchema.optional(),
    reason: z.string().trim().max(200).optional(),
  })
  .strict();

export const PdpRateLimitsSchema = z
  .object({
    max_calls_per_minute: z.number().int().positive().max(100_000).optional(),
    max_writes_per_hour: z.number().int().positive().max(100_000).optional(),
    max_consecutive_denies: z.number().int().positive().max(10_000).optional(),
  })
  .strict();

export const PdpSqlInspectionResultSchema = z
  .object({
    statement_class: SqlInspectionClassSchema,
    referenced_databases: z.array(DatabaseNameSchema),
    referenced_tables: z.array(DatabaseNameSchema),
    referenced_columns: z.array(DatabaseNameSchema).optional(),
    has_wildcard_select: z.boolean().optional(),
    has_where_clause: z.boolean().optional(),
    has_limit_clause: z.boolean().optional(),
    dialect: SqlDialectSchema.optional(),
  })
  .strict();

export const PdpStepupContextSchema = z
  .object({
    summary: z.string().trim().max(256),
    matched_rule_id: BoundedIdentifierSchema.nullable().optional(),
  })
  .strict();

export const OrgApprovalChannelTypeSchema = z.enum([
  "slack",
  "telegram",
  "webhook",
]);


// ----------------------------------------------------------------------------
// Hosted & Sidecar PDP Evaluation Contracts
// ----------------------------------------------------------------------------

export const PdpEvaluateRequestSchema = z
  .object({
    caller_sub: BoundedSubjectSchema,
    caller_scopes: z.array(BoundedIdentifierSchema).max(128).default([]),
    target_slug: z.string().trim().min(1).max(64),
    requested_tool: ToolNameSchema.optional(),
    mode_a_agent_id: BoundedIdentifierSchema.optional(),
    mode_b_agent_id: BoundedIdentifierSchema.optional(),
    header_agent_id: BoundedIdentifierSchema.optional(),
    agent_token: z.string().trim().min(1).max(4096).optional(),
    authorization_token: z.string().trim().min(1).max(8192).optional(),
    gateway_resource_uri: z.string().trim().min(1).max(2048).optional(),
    stepup_token: z.string().trim().min(1).max(4096).optional(),
    requested_tool_arguments: z.record(z.string(), z.unknown()).optional(),
    args_hash: StepupArgsHashSchema.optional(),
  })
  .strict();

export const PdpExtAuthzMetadataSchema = z
  .object({
    decision_id: BoundedIdentifierSchema,
    reason_code: BoundedIdentifierSchema,
    agent_id: BoundedIdentifierSchema.nullable(),
    agent_status: z.enum(["active", "revoked", "suspended"]).nullable(),
    owner_type: AgentOwnerTypeSchema.nullable(),
    human_sub: z.string().max(256),
    steward_sub: BoundedSubjectSchema.nullable(),
    effective_mode: PdpEffectiveAccessModeSchema,
    allowed_tools: z.array(ToolNameSchema),
    allowed_tools_by_target: z.record(z.string(), z.array(ToolNameSchema)),
    denied_databases: z.array(DatabaseNameSchema),
    stepup_tools: z.array(ToolNameSchema),
    stepup_approved: z.boolean(),
    policy_version: z.number().int().nonnegative().nullable(),
    matched_rule_id: BoundedIdentifierSchema.nullable().optional(),
    sql_inspection: PdpSqlInspectionResultSchema.nullable().optional(),
    stepup_context: PdpStepupContextSchema.nullable().optional(),
    would_deny: z.boolean().optional(),
    monitor_would_deny: z.boolean().optional(),
    shadow_reason_code: BoundedIdentifierSchema.nullable().optional(),
    external_iss: z.string().trim().min(1).max(2048).nullable().optional(),
    external_sub: z.string().trim().min(1).max(512).nullable().optional(),
  })
  .strict();

export const PdpEvaluateResponseSchema = PdpExtAuthzMetadataSchema.extend({
  decision: PdpDecisionSchema,
  propagation_mode: PropagationModeSchema,
}).strict();

// ----------------------------------------------------------------------------
// MCP Tool Catalog Sync Contracts (Fail-Closed Metadata Only)
// ----------------------------------------------------------------------------

export const PdpCatalogToolAnnotationsSchema = z
  .object({
    readOnlyHint: z.boolean().optional(),
    destructiveHint: z.boolean().optional(),
  })
  .strict();

export const PdpCatalogToolInputSchema = z
  .object({
    name: ToolNameSchema,
    description: z.string().trim().max(2048).nullable().optional(),
    annotations: PdpCatalogToolAnnotationsSchema.optional(),
    inputSchema: z.record(z.string(), z.unknown()).optional(),
    capability_kind: ToolCapabilityKindSchema.optional(),
    sql_arg_path: BoundedIdentifierSchema.nullable().optional(),
    database_arg_path: BoundedIdentifierSchema.nullable().optional(),
  })
  .strict();

export const PdpCatalogSyncRequestSchema = z
  .object({
    target_name: z.string().trim().min(1).max(128).optional(),
    upstream_url: z
      .string()
      .trim()
      .min(1)
      .max(2048)
      .refine(
        (value) => !/\s/.test(value) && /^https?:\/\//i.test(value),
        "upstream_url must be an absolute http(s) URL",
      )
      .optional(),
    tools: z.array(PdpCatalogToolInputSchema).max(500),
  })
  .strict();

// ----------------------------------------------------------------------------
// Signed Policy Snapshot Sync Contracts (`GET /api/pdp/v1/sync/snapshot`)
// ----------------------------------------------------------------------------

export const PdpSnapshotOrgSchema = z
  .object({
    id: z.string().uuid(),
    slug: PdpSlugSchema,
    name: z.string().min(1).max(128),
    policy_version: z.number().int().positive(),
    default_max_access: PdpAccessModeSchema,
    denied_tools: z.array(ToolNameSchema),
    denied_databases: z.array(DatabaseNameSchema),
    stepup_tools: z.array(ToolNameSchema),
    mode: PdpPolicyModeSchema.optional(),
    sql_policy: PdpSqlPolicySchema.optional(),
    argument_rules: z.array(PdpArgumentRuleSchema).max(200).optional(),
    rate_limits: PdpRateLimitsSchema.optional(),
  })
  .strict();

export const PdpSnapshotTeamSchema = z
  .object({
    id: z.string().uuid(),
    slug: PdpSlugSchema,
    name: z.string().min(1).max(128),
    max_access: PdpAccessModeSchema,
    denied_tools: z.array(ToolNameSchema),
    member_subs: z.array(BoundedSubjectSchema),
    mode: PdpPolicyModeSchema.optional(),
    sql_policy: PdpSqlPolicySchema.optional(),
    argument_rules: z.array(PdpArgumentRuleSchema).max(200).optional(),
    rate_limits: PdpRateLimitsSchema.optional(),
  })
  .strict();

export const PdpSnapshotAgentSchema = z
  .object({
    id: BoundedIdentifierSchema,
    slug: z.string().min(1).max(128),
    status: z.enum(["active", "revoked", "suspended"]),
    owner_type: AgentOwnerTypeSchema,
    human_id: z.string().uuid(),
    owner_human_sub: BoundedSubjectSchema,
    org_id: z.string().uuid(),
    team_id: z.string().uuid().nullable(),
    steward_human_id: z.string().uuid().nullable(),
    steward_sub: BoundedSubjectSchema.nullable(),
    allowed_caller_subjects: z.array(BoundedSubjectSchema),
    scopes: z.array(BoundedIdentifierSchema),
    external_issuer_id: z.string().uuid().nullable().optional(),
    external_sub: z.string().trim().min(1).max(512).nullable().optional(),
    external_platform: z.string().trim().min(1).max(64).nullable().optional(),
  })
  .strict();

export const PdpSnapshotPublicEs256JwkSchema = z
  .object({
    kty: z.literal("EC"),
    crv: z.literal("P-256"),
    x: z.string().min(1),
    y: z.string().min(1),
    kid: z.string().min(1).max(256).optional(),
    alg: z.literal("ES256").optional(),
    use: z.literal("sig").optional(),
  })
  .strict();

export const PdpSnapshotPublicEc384JwkSchema = z
  .object({
    kty: z.literal("EC"),
    crv: z.literal("P-384"),
    x: z.string().min(1),
    y: z.string().min(1),
    kid: z.string().min(1).max(256).optional(),
    alg: z.literal("ES384").optional(),
    use: z.literal("sig").optional(),
  })
  .strict();

export const PdpSnapshotPublicRsaJwkSchema = z
  .object({
    kty: z.literal("RSA"),
    n: z.string().min(1),
    e: z.string().min(1),
    kid: z.string().min(1).max(256).optional(),
    alg: z.enum(["RS256", "PS256"]).optional(),
    use: z.literal("sig").optional(),
  })
  .strict();

export const PdpSnapshotPublicOkpJwkSchema = z
  .object({
    kty: z.literal("OKP"),
    crv: z.literal("Ed25519"),
    x: z.string().min(1),
    kid: z.string().min(1).max(256).optional(),
    alg: z.literal("EdDSA").optional(),
    use: z.literal("sig").optional(),
  })
  .strict();

export const PdpSnapshotPublicWagJwkSchema = z.union([
  PdpSnapshotPublicEs256JwkSchema,
  PdpSnapshotPublicEc384JwkSchema,
  PdpSnapshotPublicRsaJwkSchema,
  PdpSnapshotPublicOkpJwkSchema,
]);

export const PdpSnapshotTrustedWorkloadIssuerSchema = z
  .object({
    id: z.string().uuid(),
    label: z.string().min(1).max(128),
    profile: WorkloadIssuerProfileSchema,
    issuer_url: z.string().url().max(2048),
    jwks_uri: z.string().url().max(2048).nullable().optional(),
    discovered_jwks_uri: z.string().url().max(2048).nullable().optional(),
    cached_jwks: z
      .object({
        keys: z.array(PdpSnapshotPublicWagJwkSchema),
      })
      .strict()
      .nullable()
      .optional(),
    cached_jwks_fetched_at: z
      .string()
      .datetime({ offset: true })
      .nullable()
      .optional(),
    tenant_claim_name: z.string().min(1).max(128).nullable().optional(),
    tenant_claim_value: z.string().min(1).max(512).nullable().optional(),
    subject_prefix: z.string().min(1).max(512).nullable().optional(),
    expected_aud_tenant: z.string().min(1).max(256).nullable().optional(),
    default_team_id: z.string().uuid(),
    default_steward_human_id: z.string().uuid(),
    default_steward_sub: BoundedSubjectSchema.nullable().optional(),
    allowed_scopes: z.array(BoundedIdentifierSchema),
    allow_outbound_wag: z.boolean().optional(),
    allowed_outbound_audiences: z.array(z.string().url().max(2048)).optional(),
    allowed_outbound_scopes: z.array(BoundedIdentifierSchema).optional(),
    auto_provision_agents: z.boolean(),
    claim_team_map: z.record(z.string(), z.string().uuid()).optional(),
  })
  .strict();

export const PdpSnapshotGatewayResourceSchema = z
  .object({
    gateway_connection_id: z.string().uuid(),
    slug: PdpSlugSchema,
    resource_uri: z.string().url().max(2048),
  })
  .strict();

export const PdpSnapshotTargetToolSchema = z
  .object({
    tool_name: ToolNameSchema,
    access_class: PdpAccessModeSchema,
    read_only_hint: z.boolean(),
    destructive_hint: z.boolean(),
    capability_kind: ToolCapabilityKindSchema.optional(),
    sql_arg_path: BoundedIdentifierSchema.nullable().optional(),
    database_arg_path: BoundedIdentifierSchema.nullable().optional(),
  })
  .strict();

export const PdpSnapshotTargetSchema = z
  .object({
    id: z.string().uuid(),
    slug: PdpSlugSchema,
    name: z.string().min(1).max(128),
    catalog_version: z.number().int().positive(),
    tools: z.array(PdpSnapshotTargetToolSchema),
  })
  .strict();

export const PdpSnapshotPolicyRuleSchema = z
  .object({
    id: z.string().uuid(),
    scope_type: PolicyRuleScopeTypeSchema,
    team_id: z.string().uuid().nullable(),
    agent_id: BoundedIdentifierSchema.nullable(),
    target_id: z.string().uuid().nullable(),
    target_slug: PdpSlugSchema.nullable(),
    max_access: PdpAccessModeSchema,
    allowed_tools: z.array(ToolNameSchema).nullable(),
    denied_tools: z.array(ToolNameSchema),
    denied_databases: z.array(DatabaseNameSchema),
    stepup_tools: z.array(ToolNameSchema),
    require_signed_agent_token: z.boolean(),
    priority: z.number().int(),
    mode: PdpPolicyModeSchema.optional(),
    sql_policy: PdpSqlPolicySchema.optional(),
    argument_rules: z.array(PdpArgumentRuleSchema).max(200).optional(),
    rate_limits: PdpRateLimitsSchema.optional(),
  })
  .strict();

export const PdpSnapshotPayloadSchema = z
  .object({
    schema_version: z.literal(1),
    generated_at: z.string().datetime({ offset: true }),
    org: PdpSnapshotOrgSchema,
    teams: z.array(PdpSnapshotTeamSchema),
    agents: z.array(PdpSnapshotAgentSchema),
    targets: z.array(PdpSnapshotTargetSchema),
    policy_rules: z.array(PdpSnapshotPolicyRuleSchema),
    trusted_workload_issuers: z
      .array(PdpSnapshotTrustedWorkloadIssuerSchema)
      .optional(),
    gateway_resources: z
      .array(PdpSnapshotGatewayResourceSchema)
      .optional(),
  })
  .strict();

export const PdpSignedSnapshotEnvelopeSchema = z
  .object({
    snapshot_jwt: z.string().min(16),
    policy_version: z.number().int().positive(),
    etag: z.string().min(1).max(256),
    generated_at: z.string().datetime({ offset: true }),
  })
  .strict();

// ----------------------------------------------------------------------------
// Sanitized Decision Events Batch Ingest (`POST /api/pdp/v1/events/ingest`)
// ----------------------------------------------------------------------------

const SanitizedEventField = (maxLen: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(maxLen)
    .refine(
      (value) => !containsSecretLikeToken(value),
      "Raw tokens or Authorization credentials cannot be ingested",
    );

export const PdpDecisionEventIngestItemSchema = z
  .object({
    decision_id: SanitizedEventField(128),
    agent_id: SanitizedEventField(128).nullable().optional(),
    owner_type: AgentOwnerTypeSchema.nullable().optional(),
    caller_sub: SanitizedEventField(256).nullable().optional(),
    steward_human_id: z.string().uuid().nullable().optional(),
    target_slug: SanitizedEventField(64),
    propagation_mode: PropagationModeSchema,
    decision: PdpDecisionSchema,
    reason_code: SanitizedEventField(128),
    effective_mode: PdpAccessModeSchema.nullable().optional(),
    requested_tool: SanitizedEventField(128).nullable().optional(),
    allowed_tools_count: z.number().int().min(0).max(10000),
    policy_version: z.number().int().positive().nullable().optional(),
    matched_rule_id: SanitizedEventField(128).nullable().optional(),
    sql_statement_class: SqlInspectionClassSchema.nullable().optional(),
    referenced_tables: z.array(SanitizedEventField(256)).max(64).optional(),
    would_deny: z.boolean().optional(),
    monitor_would_deny: z.boolean().optional(),
    shadow_reason_code: SanitizedEventField(128).nullable().optional(),
    evaluated_at: z.string().datetime({ offset: true }),
  })
  .strict();

export const PdpEventsIngestBatchSchema = z
  .object({
    events: z.array(PdpDecisionEventIngestItemSchema).min(1).max(500),
  })
  .strict();

// ----------------------------------------------------------------------------
// Portal & Control-Plane CRUD Schemas
// ----------------------------------------------------------------------------

export const CreateOrgInputSchema = z
  .object({
    slug: PdpSlugSchema,
    name: z.string().trim().min(1).max(128),
    default_max_access: PdpAccessModeSchema.default("write"),
  })
  .strict();

export const UpdateOrgCeilingInputSchema = z
  .object({
    default_max_access: PdpAccessModeSchema.optional(),
    denied_tools: z.array(ToolNameSchema).max(500).optional(),
    denied_databases: z.array(DatabaseNameSchema).max(200).optional(),
    stepup_tools: z.array(ToolNameSchema).max(500).optional(),
    mode: PdpPolicyModeSchema.optional(),
    sql_policy: PdpSqlPolicySchema.optional(),
    argument_rules: z.array(PdpArgumentRuleSchema).max(200).optional(),
    rate_limits: PdpRateLimitsSchema.optional(),
  })
  .strict()
  .refine(
    (value) =>
      value.default_max_access !== undefined ||
      value.denied_tools !== undefined ||
      value.denied_databases !== undefined ||
      value.stepup_tools !== undefined ||
      value.mode !== undefined ||
      value.sql_policy !== undefined ||
      value.argument_rules !== undefined ||
      value.rate_limits !== undefined,
    "At least one ceiling field must be provided",
  );

export const UpsertOrgMemberInputSchema = z
  .object({
    human_id: z.string().uuid().optional(),
    email: z.string().trim().email().max(320).optional(),
    role: OrgMemberRoleSchema,
    status: OrgMemberStatusSchema.default("active"),
  })
  .strict()
  .refine(
    (value) => value.human_id !== undefined || value.email !== undefined,
    "Either human_id or email is required",
  );

export const CreateTeamInputSchema = z
  .object({
    slug: PdpSlugSchema,
    name: z.string().trim().min(1).max(128),
    max_access: PdpAccessModeSchema.default("write"),
    denied_tools: z.array(ToolNameSchema).max(500).default([]),
    mode: PdpPolicyModeSchema.optional(),
    sql_policy: PdpSqlPolicySchema.optional(),
    argument_rules: z.array(PdpArgumentRuleSchema).max(200).optional(),
    rate_limits: PdpRateLimitsSchema.optional(),
  })
  .strict();

export const UpdateTeamInputSchema = z
  .object({
    name: z.string().trim().min(1).max(128).optional(),
    max_access: PdpAccessModeSchema.optional(),
    denied_tools: z.array(ToolNameSchema).max(500).optional(),
    mode: PdpPolicyModeSchema.optional(),
    sql_policy: PdpSqlPolicySchema.optional(),
    argument_rules: z.array(PdpArgumentRuleSchema).max(200).optional(),
    rate_limits: PdpRateLimitsSchema.optional(),
  })
  .strict()
  .refine(
    (value) =>
      value.name !== undefined ||
      value.max_access !== undefined ||
      value.denied_tools !== undefined ||
      value.mode !== undefined ||
      value.sql_policy !== undefined ||
      value.argument_rules !== undefined ||
      value.rate_limits !== undefined,
    "At least one team field must be provided",
  );

export const UpsertTeamMemberInputSchema = z
  .object({
    human_id: z.string().uuid(),
    role: TeamMemberRoleSchema.default("member"),
    status: TeamMemberStatusSchema.default("active"),
    action: z.enum(["upsert", "remove"]).default("upsert"),
  })
  .strict();

export const CreateTeamAgentInputSchema = z
  .object({
    name: z.string().trim().min(1).max(128),
    slug: PdpSlugSchema.optional(),
    harness: z.string().trim().min(1).max(64).default("mcp-gateway"),
    team_id: z.string().uuid(),
    steward_human_id: z.string().uuid(),
    allowed_caller_subjects: z.array(BoundedSubjectSchema).max(200).default([]),
    scopes: z.array(BoundedIdentifierSchema).max(64).optional(),
  })
  .strict();

export const RevokeTeamAgentInputSchema = z
  .object({
    reason: z.string().trim().min(1).max(500).optional(),
  })
  .strict();

export const MintAgentTokenInputSchema = z
  .object({
    ttl_seconds: z.number().int().min(60).max(3600).default(300),
  })
  .strict();

function normalizeOptionalHttpsUrl(
  value: string | null | undefined,
  ctx: z.RefinementCtx,
): string | null {
  if (value == null) return null;
  const trimmed = value.trim();
  if (trimmed === "") return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    ctx.addIssue({
      code: "custom",
      message: "public_base_url must be a valid https:// URL",
    });
    return z.NEVER;
  }
  if (parsed.protocol !== "https:" || !parsed.hostname) {
    ctx.addIssue({
      code: "custom",
      message: "public_base_url must use https://",
    });
    return z.NEVER;
  }
  if (parsed.username || parsed.password) {
    ctx.addIssue({
      code: "custom",
      message: "public_base_url cannot include credentials",
    });
    return z.NEVER;
  }
  if (trimmed.length > 2048) {
    ctx.addIssue({
      code: "custom",
      message: "public_base_url must be at most 2048 characters",
    });
    return z.NEVER;
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}${parsed.search}`;
}

function normalizeOptionalResourceUri(
  value: string | null | undefined,
  ctx: z.RefinementCtx,
): string | null {
  if (value == null) return null;
  const trimmed = value.trim();
  if (trimmed === "") return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    ctx.addIssue({
      code: "custom",
      message: "resource_uri must be a valid https:// URL",
    });
    return z.NEVER;
  }
  if (parsed.protocol !== "https:" || !parsed.hostname) {
    ctx.addIssue({
      code: "custom",
      message: "resource_uri must use https://",
    });
    return z.NEVER;
  }
  if (parsed.username || parsed.password) {
    ctx.addIssue({
      code: "custom",
      message: "resource_uri cannot include credentials",
    });
    return z.NEVER;
  }
  if (parsed.hash || /\s/.test(trimmed)) {
    ctx.addIssue({
      code: "custom",
      message: "resource_uri cannot include fragments or whitespace",
    });
    return z.NEVER;
  }
  if (trimmed.length > 2048) {
    ctx.addIssue({
      code: "custom",
      message: "resource_uri must be at most 2048 characters",
    });
    return z.NEVER;
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}${parsed.search}`;
}

export const CreateGatewayConnectionInputSchema = z
  .object({
    name: z.string().trim().min(1).max(128),
    slug: PdpSlugSchema,
    platform: GatewayPlatformSchema,
    mode: GatewayModeSchema,
    public_base_url: z
      .string()
      .nullable()
      .optional()
      .transform(normalizeOptionalHttpsUrl),
    resource_uri: z
      .string()
      .nullable()
      .optional()
      .transform(normalizeOptionalResourceUri),
  })
  .strict();

export const CreateMcpTargetInputSchema = z
  .object({
    slug: PdpSlugSchema,
    name: z.string().trim().min(1).max(128),
    upstream_url: z
      .string()
      .trim()
      .min(1)
      .max(2048)
      .refine(
        (value) => !/\s/.test(value) && /^https?:\/\//i.test(value),
        "upstream_url must be an absolute http(s) URL",
      ),
    gateway_connection_id: z.string().uuid().nullable().optional(),
  })
  .strict();

export const CreatePolicyRuleInputSchema = z
  .object({
    id: z.string().uuid().optional(),
    scope_type: PolicyRuleScopeTypeSchema,
    team_id: z.string().uuid().nullable().optional(),
    agent_id: BoundedIdentifierSchema.nullable().optional(),
    target_id: z.string().uuid().nullable().optional(),
    max_access: PdpAccessModeSchema.default("read"),
    allowed_tools: z.array(ToolNameSchema).max(500).nullable().optional(),
    denied_tools: z.array(ToolNameSchema).max(500).default([]),
    denied_databases: z.array(DatabaseNameSchema).max(200).default([]),
    stepup_tools: z.array(ToolNameSchema).max(500).default([]),
    require_signed_agent_token: z.boolean().default(false),
    priority: z.number().int().min(0).max(10000).default(100),
    enabled: z.boolean().default(true),
    mode: PdpPolicyModeSchema.optional(),
    sql_policy: PdpSqlPolicySchema.optional(),
    argument_rules: z.array(PdpArgumentRuleSchema).max(200).optional(),
    rate_limits: PdpRateLimitsSchema.optional(),
  })
  .strict()
  .superRefine((value, ctx) => {
    if (value.scope_type === "org") {
      if (value.team_id != null || value.agent_id != null) {
        ctx.addIssue({
          code: "custom",
          message: "org-scoped policy_rules must omit team_id and agent_id",
        });
      }
    } else if (value.scope_type === "team") {
      if (!value.team_id || value.agent_id != null) {
        ctx.addIssue({
          code: "custom",
          message:
            "team-scoped policy_rules require team_id and must omit agent_id",
        });
      }
    } else if (value.scope_type === "agent") {
      if (!value.agent_id || value.team_id != null) {
        ctx.addIssue({
          code: "custom",
          message:
            "agent-scoped policy_rules require agent_id and must omit team_id",
        });
      }
    }
  });

export const DecisionEventsQuerySchema = z.object({
  agent_id: BoundedIdentifierSchema.optional(),
  decision: PdpDecisionSchema.optional(),
  target_slug: z.string().trim().min(1).max(64).optional(),
  since: z.string().datetime({ offset: true }).optional(),
  until: z.string().datetime({ offset: true }).optional(),
  cursor: z.string().trim().min(1).max(256).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
});

// ----------------------------------------------------------------------------
// Scoped Org Management API & Org API Keys (`0049`)
// ----------------------------------------------------------------------------

export const OrgApiKeyScopeSchema = z.enum(ORG_API_KEY_SCOPES);

export const CreateOrgApiKeyInputSchema = z
  .object({
    name: z.string().trim().min(1).max(128),
    scopes: z
      .array(OrgApiKeyScopeSchema)
      .min(1)
      .max(ORG_API_KEY_SCOPES.length)
      .refine(
        (items) => new Set(items).size === items.length,
        "Duplicate scopes are not allowed",
      ),
    expires_at: z.string().datetime({ offset: true }).nullable().optional(),
    expires_in_days: z.number().int().min(1).max(3650).optional(),
  })
  .strict()
  .refine(
    (value) =>
      !(value.expires_at !== undefined && value.expires_in_days !== undefined),
    "Provide either expires_at or expires_in_days, not both",
  );

export const OrgApiKeySafeSchema = z
  .object({
    id: z.string().uuid(),
    org_id: z.string().uuid(),
    name: z.string().min(1).max(128),
    prefix: z.string().regex(/^ar_org_[A-Za-z0-9_-]{12}$/),
    scopes: z.array(OrgApiKeyScopeSchema),
    created_by: z.string().uuid(),
    expires_at: z.string().nullable(),
    last_used_at: z.string().nullable(),
    revoked_at: z.string().nullable(),
    created_at: z.string(),
  })
  .strict();

export const OrgAdminEventTargetTypeSchema = z.enum([
  "org",
  "team",
  "agent",
  "gateway",
  "target",
  "policy",
  "api_key",
]);

export const OrgAdminEventsQuerySchema = z.object({
  action: BoundedIdentifierSchema.optional(),
  target_type: OrgAdminEventTargetTypeSchema.optional(),
  since: z.string().datetime({ offset: true }).optional(),
  until: z.string().datetime({ offset: true }).optional(),
  cursor: z.string().trim().min(1).max(256).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
});

export const OrgPolicyExplainInputSchema = z
  .object({
    agent_id: z
      .string()
      .trim()
      .regex(/^agt_[A-Za-z0-9_-]{1,64}$/, "agent_id must match agt_..."),
    target_slug: PdpSlugSchema,
    requested_tool: ToolNameSchema.optional(),
    caller_sub: BoundedSubjectSchema.optional(),
    caller_scopes: z.array(BoundedIdentifierSchema).max(128).optional(),
    has_signed_agent_token: z.boolean().optional(),
    has_stepup_approval: z.boolean().optional(),
    requested_tool_arguments: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

export const UpdateOrgAgentEmailInputSchema = z
  .object({
    domain_id: z
      .string()
      .trim()
      .refine(
        (value) => value === "" || z.string().uuid().safeParse(value).success,
        "Invalid domain_id.",
      )
      .nullish(),
    local_part: z.string().max(128).nullish(),
    allow_reply: z.boolean().optional(),
    allow_draft: z.boolean().optional(),
    outbound_hourly_cap: z.number().int().min(0).max(500).optional(),
  })
  .strict();

// ----------------------------------------------------------------------------
// Enterprise Org UX Schemas (`0043`)
// ----------------------------------------------------------------------------

const DomainHostnameRegex =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export const CreateOrgInviteInputSchema = z
  .object({
    email: z.string().trim().toLowerCase().email().max(320),
    role: OrgMemberRoleSchema,
  })
  .strict();

export const CreateOrgDomainInputSchema = z
  .object({
    domain: z
      .string()
      .trim()
      .toLowerCase()
      .min(3)
      .max(253)
      .refine(
        (value) => DomainHostnameRegex.test(value),
        "domain must be a valid DNS hostname (for example, example.com)",
      ),
  })
  .strict();

export const UpdateOrgDomainSettingsInputSchema = z
  .object({
    auto_join_enabled: z.boolean().optional(),
    required_oauth_provider: OrgDomainOAuthProviderSchema.optional(),
  })
  .strict()
  .refine(
    (value) =>
      value.auto_join_enabled !== undefined ||
      value.required_oauth_provider !== undefined,
    "At least one domain setting must be provided",
  );

export const CreateStepupApprovalInputSchema = z
  .object({
    agent_id: BoundedIdentifierSchema,
    target_slug: z.string().trim().min(1).max(64),
    tool_name: ToolNameSchema,
    caller_sub: BoundedSubjectSchema,
    args_hash: StepupArgsHashSchema.optional(),
    reason: z.string().trim().min(1).max(500).optional(),
    ttl_seconds: z.number().int().min(60).max(300).default(180),
  })
  .strict();

export const ResolveStepupApprovalInputSchema = z
  .object({
    decision: z.enum(["approve", "deny"]),
    ttl_seconds: z.number().int().min(60).max(300).optional(),
  })
  .strict();

export const OperatorCreateOrgInputSchema = z
  .object({
    name: z.string().trim().min(1).max(128),
    slug: PdpSlugSchema,
    owner_email: z.string().trim().toLowerCase().email().max(320),
    default_max_access: PdpAccessModeSchema.default("write"),
  })
  .strict();

// ----------------------------------------------------------------------------
// Inferred TypeScript Types
// ----------------------------------------------------------------------------

export type PdpAccessMode = z.infer<typeof PdpAccessModeSchema>;
export type PdpEffectiveAccessMode = z.infer<
  typeof PdpEffectiveAccessModeSchema
>;
export type AgentOwnerType = z.infer<typeof AgentOwnerTypeSchema>;
export type PropagationMode = z.infer<typeof PropagationModeSchema>;
export type WorkloadIssuerProfile = z.infer<typeof WorkloadIssuerProfileSchema>;
export type OrgIssuerKeyStatus = z.infer<typeof OrgIssuerKeyStatusSchema>;
export type OrgTrustedWorkloadIssuerStatus = z.infer<
  typeof OrgTrustedWorkloadIssuerStatusSchema
>;
export type GatewayPlatform = z.infer<typeof GatewayPlatformSchema>;
export type GatewayMode = z.infer<typeof GatewayModeSchema>;
export type GatewayConnectionStatus = z.infer<
  typeof GatewayConnectionStatusSchema
>;
export type PdpDecision = z.infer<typeof PdpDecisionSchema>;
export type DecisionEventSource = z.infer<typeof DecisionEventSourceSchema>;
export type OrgMemberRole = z.infer<typeof OrgMemberRoleSchema>;
export type OrgMemberStatus = z.infer<typeof OrgMemberStatusSchema>;
export type TeamMemberRole = z.infer<typeof TeamMemberRoleSchema>;
export type TeamMemberStatus = z.infer<typeof TeamMemberStatusSchema>;
export type PolicyRuleScopeType = z.infer<typeof PolicyRuleScopeTypeSchema>;
export type OrgMemberInviteStatus = z.infer<typeof OrgMemberInviteStatusSchema>;
export type OrgVerifiedDomainStatus = z.infer<
  typeof OrgVerifiedDomainStatusSchema
>;
export type OrgDomainOAuthProvider = z.infer<
  typeof OrgDomainOAuthProviderSchema
>;
export type GatewayStepupApprovalStatus = z.infer<
  typeof GatewayStepupApprovalStatusSchema
>;

export type PdpEvaluateRequest = z.infer<typeof PdpEvaluateRequestSchema>;
export type PdpExtAuthzMetadata = z.infer<typeof PdpExtAuthzMetadataSchema>;
export type PdpEvaluateResponse = z.infer<typeof PdpEvaluateResponseSchema>;
export type PdpCatalogToolAnnotations = z.infer<
  typeof PdpCatalogToolAnnotationsSchema
>;
export type PdpCatalogToolInput = z.infer<typeof PdpCatalogToolInputSchema>;
export type PdpCatalogSyncRequest = z.infer<typeof PdpCatalogSyncRequestSchema>;

export type PdpSnapshotOrg = z.infer<typeof PdpSnapshotOrgSchema>;
export type PdpSnapshotTeam = z.infer<typeof PdpSnapshotTeamSchema>;
export type PdpSnapshotAgent = z.infer<typeof PdpSnapshotAgentSchema>;
export type PdpSnapshotPublicEs256Jwk = z.infer<
  typeof PdpSnapshotPublicEs256JwkSchema
>;
export type PdpSnapshotPublicWagJwk = z.infer<
  typeof PdpSnapshotPublicWagJwkSchema
>;
export type PdpSnapshotTrustedWorkloadIssuer = z.infer<
  typeof PdpSnapshotTrustedWorkloadIssuerSchema
>;
export type PdpSnapshotGatewayResource = z.infer<
  typeof PdpSnapshotGatewayResourceSchema
>;
export type PdpSnapshotTargetTool = z.infer<typeof PdpSnapshotTargetToolSchema>;
export type PdpSnapshotTarget = z.infer<typeof PdpSnapshotTargetSchema>;
export type PdpSnapshotPolicyRule = z.infer<typeof PdpSnapshotPolicyRuleSchema>;
export type PdpSnapshotPayload = z.infer<typeof PdpSnapshotPayloadSchema>;
export type PdpSignedSnapshotEnvelope = z.infer<
  typeof PdpSignedSnapshotEnvelopeSchema
>;

export type PdpDecisionEventIngestItem = z.infer<
  typeof PdpDecisionEventIngestItemSchema
>;
export type PdpEventsIngestBatch = z.infer<typeof PdpEventsIngestBatchSchema>;

export type CreateOrgInput = z.infer<typeof CreateOrgInputSchema>;
export type UpdateOrgCeilingInput = z.infer<typeof UpdateOrgCeilingInputSchema>;
export type UpsertOrgMemberInput = z.infer<typeof UpsertOrgMemberInputSchema>;
export type CreateTeamInput = z.infer<typeof CreateTeamInputSchema>;
export type UpdateTeamInput = z.infer<typeof UpdateTeamInputSchema>;
export type UpsertTeamMemberInput = z.infer<typeof UpsertTeamMemberInputSchema>;
export type CreateTeamAgentInput = z.infer<typeof CreateTeamAgentInputSchema>;
export type RevokeTeamAgentInput = z.infer<typeof RevokeTeamAgentInputSchema>;
export type MintAgentTokenInput = z.infer<typeof MintAgentTokenInputSchema>;
export type CreateGatewayConnectionInput = z.infer<
  typeof CreateGatewayConnectionInputSchema
>;
export type CreateMcpTargetInput = z.infer<typeof CreateMcpTargetInputSchema>;
export type CreatePolicyRuleInput = z.infer<typeof CreatePolicyRuleInputSchema>;
export type DecisionEventsQuery = z.infer<typeof DecisionEventsQuerySchema>;
export type CreateOrgInviteInput = z.infer<typeof CreateOrgInviteInputSchema>;
export type CreateOrgDomainInput = z.infer<typeof CreateOrgDomainInputSchema>;
export type UpdateOrgDomainSettingsInput = z.infer<
  typeof UpdateOrgDomainSettingsInputSchema
>;
export type CreateStepupApprovalInput = z.infer<
  typeof CreateStepupApprovalInputSchema
>;
export type ResolveStepupApprovalInput = z.infer<
  typeof ResolveStepupApprovalInputSchema
>;
export type OperatorCreateOrgInput = z.infer<
  typeof OperatorCreateOrgInputSchema
>;
export type CreateOrgApiKeyInput = z.infer<typeof CreateOrgApiKeyInputSchema>;
export type OrgApiKeySafe = z.infer<typeof OrgApiKeySafeSchema>;
export type OrgAdminEventsQuery = z.infer<typeof OrgAdminEventsQuerySchema>;
export type OrgPolicyExplainInput = z.infer<typeof OrgPolicyExplainInputSchema>;
export type UpdateOrgAgentEmailInput = z.infer<
  typeof UpdateOrgAgentEmailInputSchema
>;

export type ToolCapabilityKind = z.infer<typeof ToolCapabilityKindSchema>;
export type PdpPolicyMode = z.infer<typeof PdpPolicyModeSchema>;
export type SqlDialect = z.infer<typeof SqlDialectSchema>;
export type StepupArgsHash = z.infer<typeof StepupArgsHashSchema>;
export type SqlStatementClass = z.infer<typeof SqlStatementClassSchema>;
export type SqlInspectionClass = z.infer<typeof SqlInspectionClassSchema>;
export type PdpSqlPolicy = z.infer<typeof PdpSqlPolicySchema>;
export type PdpArgOperator = z.infer<typeof PdpArgOperatorSchema>;
export type PdpArgCondition = z.infer<typeof PdpArgConditionSchema>;
export type PdpArgumentRule = z.infer<typeof PdpArgumentRuleSchema>;
export type PdpRateLimits = z.infer<typeof PdpRateLimitsSchema>;
export type PdpSqlInspectionResult = z.infer<typeof PdpSqlInspectionResultSchema>;
export type PdpStepupContext = z.infer<typeof PdpStepupContextSchema>;
export type OrgApprovalChannelType = z.infer<typeof OrgApprovalChannelTypeSchema>;
