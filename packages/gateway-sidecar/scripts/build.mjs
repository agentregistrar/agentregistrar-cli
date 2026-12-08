import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = path.resolve(pkgRoot, "../..");

function resolveEsbuild() {
  const pnpmDir = path.join(repoRoot, "node_modules/.pnpm");
  const entry = fs
    .readdirSync(pnpmDir)
    .find((name) => name.startsWith("esbuild@"));
  if (!entry) {
    throw new Error("Could not locate esbuild inside node_modules/.pnpm");
  }
  return require(path.join(pnpmDir, entry, "node_modules/esbuild"));
}

const esbuild = resolveEsbuild();
const distDir = path.join(pkgRoot, "dist");
fs.rmSync(distDir, { recursive: true, force: true });

const outfile = path.join(distDir, "index.js");
await esbuild.build({
  entryPoints: [path.join(pkgRoot, "src/index.ts")],
  outfile,
  bundle: true,
  platform: "node",
  target: "node22",
  format: "esm",
  sourcemap: false,
  treeShaking: true,
  banner: {
    js: "#!/usr/bin/env node",
  },
  external: [
    "@grpc/grpc-js",
    "@grpc/proto-loader",
    "@hono/node-server",
    "hono",
    "jose",
    "zod",
  ],
  alias: {
    "@agentregistrar/broker-core": path.join(repoRoot, "packages/broker-core/src"),
    "@agentregistrar/shared": path.join(repoRoot, "packages/shared/src"),
  },
});

fs.chmodSync(outfile, 0o755);

const dtsContent = `import type { ServerType } from "@hono/node-server";
import type * as grpc from "@grpc/grpc-js";
import type { Context, Hono } from "hono";
import type { z } from "zod";

export declare const PDP_ES256_ALG = "ES256";
export declare const PDP_JWT_AUDIENCE = "agentregistrar:pdp";
export declare const PDP_AGENT_TOKEN_TYP = "ar-agent+jwt";
export declare const PDP_STEPUP_TOKEN_TYP = "ar-stepup+jwt";
export declare const PDP_SNAPSHOT_JWT_TYP = "ar-pdp-snapshot+jwt";
export declare const WAG_TYP = "oauth-wag+jwt";
export declare const GW_ACCESS_TOKEN_TYP = "ar-gw-access+jwt";
export declare const WAG_MAX_TTL_SECONDS = 900;
export declare const WAG_MAX_CLOCK_SKEW_SECONDS = 60;
export declare const CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS: readonly (string | null)[];
export declare const SUPPORTED_INBOUND_WAG_ALGS: readonly ["ES256", "ES384", "RS256", "PS256", "EdDSA"];
export type SupportedInboundWagAlg = (typeof SUPPORTED_INBOUND_WAG_ALGS)[number];
export declare function isKnownSharedWagIssuer(issuerUrl: string): boolean;

export type PdpAccessMode = "read" | "write";
export type PdpEffectiveAccessMode = "none" | "read" | "write";
export type AgentOwnerType = "human" | "team";
export type PropagationMode = "mode_a" | "mode_b" | "mode_c" | "mode_d_wag" | "none";
export type WorkloadIssuerProfile = "wag" | "claude_tag";
export type PdpDecision = "allow" | "deny";
export type PdpPolicyMode = "enforce" | "monitor";
export type PolicyRuleScopeType = "org" | "team" | "agent";
export type ToolCapabilityKind = "standard" | "sql_query";
export type SqlDialect = "auto" | "postgres" | "clickhouse" | "mysql" | "sqlite";
export type SqlStatementClass = "read_only" | "write" | "ddl_destructive";
export type SqlInspectionClass = "read_only" | "write" | "ddl_destructive" | "multi_statement" | "ambiguous";
export type StepupArgsHash = string;
export type PdpArgOperator =
  | "eq"
  | "neq"
  | "in"
  | "not_in"
  | "glob"
  | "not_glob"
  | "prefix"
  | "contains"
  | "gt"
  | "gte"
  | "lt"
  | "lte"
  | "exists";

export interface PdpSqlPolicy {
  mode?: PdpPolicyMode;
  dialect?: SqlDialect;
  allowed_statement_classes?: SqlStatementClass[];
  stepup_statement_classes?: SqlStatementClass[];
  allowed_databases?: string[] | null;
  denied_databases?: string[];
  allowed_tables?: string[] | null;
  denied_tables?: string[];
  stepup_tables?: string[];
  denied_columns?: string[];
  require_where_on_write?: boolean;
  require_limit_on_select?: boolean;
  allow_multi_statement?: false;
  on_ambiguous?: "deny" | "stepup";
}

export interface PdpArgCondition {
  path: string;
  op: PdpArgOperator;
  value?: string | number | boolean | Array<string | number | boolean>;
  case_insensitive?: boolean;
}

export interface PdpArgumentRule {
  id: string;
  tool_pattern: string;
  when: PdpArgCondition[];
  action: "deny" | "stepup" | "allow_only";
  mode?: PdpPolicyMode;
  reason?: string;
}

export interface PdpRateLimits {
  max_calls_per_minute?: number;
  max_writes_per_hour?: number;
  max_consecutive_denies?: number;
}

export interface PdpSqlInspectionResult {
  statement_class: SqlInspectionClass;
  referenced_databases: string[];
  referenced_tables: string[];
  referenced_columns?: string[];
  has_wildcard_select?: boolean;
  has_where_clause?: boolean;
  has_limit_clause?: boolean;
  dialect?: SqlDialect;
}

export interface PdpStepupContext {
  summary: string;
  matched_rule_id?: string | null;
}

export interface PdpSnapshotOrg {
  id: string;
  slug: string;
  name: string;
  policy_version: number;
  mode?: PdpPolicyMode;
  default_max_access: PdpAccessMode;
  denied_tools: string[];
  denied_databases: string[];
  stepup_tools: string[];
  sql_policy?: PdpSqlPolicy;
  argument_rules?: PdpArgumentRule[];
  rate_limits?: PdpRateLimits;
}

export interface PdpSnapshotTeam {
  id: string;
  slug: string;
  name: string;
  mode?: PdpPolicyMode;
  max_access: PdpAccessMode;
  denied_tools: string[];
  member_subs: string[];
  sql_policy?: PdpSqlPolicy;
  argument_rules?: PdpArgumentRule[];
  rate_limits?: PdpRateLimits;
}

export interface PdpSnapshotAgent {
  id: string;
  slug: string;
  status: "active" | "revoked" | "suspended";
  owner_type: AgentOwnerType;
  human_id: string;
  owner_human_sub: string;
  org_id: string;
  team_id: string | null;
  steward_human_id: string | null;
  steward_sub: string | null;
  allowed_caller_subjects: string[];
  scopes: string[];
  external_issuer_id?: string | null;
  external_sub?: string | null;
  external_platform?: string | null;
}

export interface PdpSnapshotPublicEs256Jwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid?: string;
  alg?: "ES256";
  use?: "sig";
}

export interface PdpSnapshotPublicEc384Jwk {
  kty: "EC";
  crv: "P-384";
  x: string;
  y: string;
  kid?: string;
  alg?: "ES384";
  use?: "sig";
}

export interface PdpSnapshotPublicRsaJwk {
  kty: "RSA";
  n: string;
  e: string;
  kid?: string;
  alg?: "RS256" | "PS256";
  use?: "sig";
}

export interface PdpSnapshotPublicOkpJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid?: string;
  alg?: "EdDSA";
  use?: "sig";
}

export type PdpSnapshotPublicWagJwk =
  | PdpSnapshotPublicEs256Jwk
  | PdpSnapshotPublicEc384Jwk
  | PdpSnapshotPublicRsaJwk
  | PdpSnapshotPublicOkpJwk;

export interface PdpSnapshotTrustedWorkloadIssuer {
  id: string;
  label: string;
  profile: WorkloadIssuerProfile;
  issuer_url: string;
  jwks_uri?: string | null;
  discovered_jwks_uri?: string | null;
  cached_jwks?: { keys: PdpSnapshotPublicWagJwk[] } | null;
  cached_jwks_fetched_at?: string | null;
  tenant_claim_name?: string | null;
  tenant_claim_value?: string | null;
  subject_prefix?: string | null;
  expected_aud_tenant?: string | null;
  default_team_id: string;
  default_steward_human_id: string;
  default_steward_sub?: string | null;
  allowed_scopes: string[];
  allow_outbound_wag?: boolean;
  allowed_outbound_audiences?: string[];
  allowed_outbound_scopes?: string[];
  auto_provision_agents: boolean;
  claim_team_map?: Record<string, string>;
}

export interface PdpSnapshotGatewayResource {
  gateway_connection_id: string;
  slug: string;
  resource_uri: string;
}

export interface PdpSnapshotTargetTool {
  tool_name: string;
  access_class: PdpAccessMode;
  read_only_hint: boolean;
  destructive_hint: boolean;
  capability_kind?: ToolCapabilityKind;
  sql_arg_path?: string | null;
  database_arg_path?: string | null;
}

export interface PdpSnapshotTarget {
  id: string;
  slug: string;
  name: string;
  catalog_version: number;
  tools: PdpSnapshotTargetTool[];
}

export interface PdpSnapshotPolicyRule {
  id: string;
  scope_type: PolicyRuleScopeType;
  team_id: string | null;
  agent_id: string | null;
  target_id: string | null;
  target_slug: string | null;
  mode?: PdpPolicyMode;
  max_access: PdpAccessMode;
  allowed_tools: string[] | null;
  denied_tools: string[];
  denied_databases: string[];
  stepup_tools: string[];
  require_signed_agent_token: boolean;
  priority: number;
  sql_policy?: PdpSqlPolicy;
  argument_rules?: PdpArgumentRule[];
  rate_limits?: PdpRateLimits;
}

export interface PdpSnapshotPayload {
  schema_version: 1;
  generated_at: string;
  org: PdpSnapshotOrg;
  teams: PdpSnapshotTeam[];
  agents: PdpSnapshotAgent[];
  targets: PdpSnapshotTarget[];
  policy_rules: PdpSnapshotPolicyRule[];
  trusted_workload_issuers?: PdpSnapshotTrustedWorkloadIssuer[];
  gateway_resources?: PdpSnapshotGatewayResource[];
  expires_at?: string;
  max_staleness_seconds?: number;
  iat?: number;
  exp?: number;
  iss?: string;
}

export interface PdpSignedSnapshotEnvelope {
  snapshot_jwt: string;
  policy_version: number;
  etag: string;
  generated_at: string;
}

export interface PdpEvaluateRequest {
  caller_sub: string;
  caller_scopes: string[];
  target_slug: string;
  requested_tool?: string;
  mode_a_agent_id?: string;
  mode_b_agent_id?: string;
  header_agent_id?: string;
  agent_token?: string;
  authorization_token?: string;
  gateway_resource_uri?: string;
  stepup_token?: string;
  args_hash?: StepupArgsHash;
  requested_tool_arguments?: Record<string, unknown>;
}

export interface PdpExtAuthzMetadata {
  decision_id: string;
  reason_code: string;
  agent_id: string | null;
  agent_status: "active" | "revoked" | "suspended" | null;
  owner_type: AgentOwnerType | null;
  human_sub: string;
  steward_sub: string | null;
  effective_mode: PdpEffectiveAccessMode;
  allowed_tools: string[];
  allowed_tools_by_target: Record<string, string[]>;
  denied_databases: string[];
  stepup_tools: string[];
  stepup_approved: boolean;
  policy_version: number | null;
  matched_rule_id?: string | null;
  sql_inspection?: PdpSqlInspectionResult | null;
  stepup_context?: PdpStepupContext | null;
  would_deny?: boolean;
  monitor_would_deny?: boolean;
  shadow_reason_code?: string | null;
  external_iss?: string | null;
  external_sub?: string | null;
}

export interface PdpEvaluateResponse extends PdpExtAuthzMetadata {
  decision: PdpDecision;
  propagation_mode: PropagationMode;
}

export interface PdpDecisionEventIngestItem {
  decision_id: string;
  agent_id?: string | null;
  owner_type?: AgentOwnerType | null;
  caller_sub?: string | null;
  steward_human_id?: string | null;
  target_slug: string;
  propagation_mode: PropagationMode;
  decision: PdpDecision;
  reason_code: string;
  effective_mode?: PdpAccessMode | null;
  requested_tool?: string | null;
  allowed_tools_count: number;
  policy_version?: number | null;
  matched_rule_id?: string | null;
  sql_statement_class?: SqlInspectionClass | null;
  referenced_tables?: string[];
  would_deny?: boolean;
  monitor_would_deny?: boolean;
  shadow_reason_code?: string | null;
  evaluated_at: string;
}

export interface PdpEventsIngestBatch {
  events: PdpDecisionEventIngestItem[];
}

export interface LegacyEvaluateRequest {
  human: {
    sub: string;
    scopes: string[] | string;
  };
  agent_id?: string;
  target: string;
  requested_tool?: string;
  agent_token?: string;
  stepup_token?: string;
  requested_tool_arguments?: Record<string, unknown>;
}

export interface PdpAgentTokenClaims {
  iss: string;
  aud: string | string[];
  sub: string;
  org_id: string;
  owner_type: AgentOwnerType;
  steward_sub: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface PdpStepupTokenClaims {
  iss: string;
  aud: string | string[];
  sub: string;
  agent_id: string;
  target_slug: string;
  tools: string[];
  args_hash?: StepupArgsHash;
  jti: string;
  iat: number;
  exp: number;
}

export declare function containsSecretLikeToken(value: string): boolean;

export declare const AgentOwnerTypeSchema: z.ZodType<AgentOwnerType>;
export declare const PdpAccessModeSchema: z.ZodType<PdpAccessMode>;
export declare const PdpArgConditionSchema: z.ZodType<PdpArgCondition>;
export declare const PdpArgOperatorSchema: z.ZodType<PdpArgOperator>;
export declare const PdpArgumentRuleSchema: z.ZodType<PdpArgumentRule>;
export declare const PdpDecisionEventIngestItemSchema: z.ZodType<PdpDecisionEventIngestItem>;
export declare const PdpDecisionSchema: z.ZodType<PdpDecision>;
export declare const PdpEffectiveAccessModeSchema: z.ZodType<PdpEffectiveAccessMode>;
export declare const PdpEvaluateRequestSchema: z.ZodType<PdpEvaluateRequest>;
export declare const PdpEvaluateResponseSchema: z.ZodType<PdpEvaluateResponse>;
export declare const PdpEventsIngestBatchSchema: z.ZodType<PdpEventsIngestBatch>;
export declare const PdpExtAuthzMetadataSchema: z.ZodType<PdpExtAuthzMetadata>;
export declare const PdpPolicyModeSchema: z.ZodType<PdpPolicyMode>;
export declare const PdpRateLimitsSchema: z.ZodType<PdpRateLimits>;
export declare const PdpSignedSnapshotEnvelopeSchema: z.ZodType<PdpSignedSnapshotEnvelope>;
export declare const PdpSlugSchema: z.ZodType<string>;
export declare const PdpSnapshotAgentSchema: z.ZodType<PdpSnapshotAgent>;
export declare const PdpSnapshotGatewayResourceSchema: z.ZodType<PdpSnapshotGatewayResource>;
export declare const PdpSnapshotOrgSchema: z.ZodType<PdpSnapshotOrg>;
export declare const PdpSnapshotPayloadSchema: z.ZodType<PdpSnapshotPayload>;
export declare const PdpSnapshotPolicyRuleSchema: z.ZodType<PdpSnapshotPolicyRule>;
export declare const PdpSnapshotPublicEc384JwkSchema: z.ZodType<PdpSnapshotPublicEc384Jwk>;
export declare const PdpSnapshotPublicEs256JwkSchema: z.ZodType<PdpSnapshotPublicEs256Jwk>;
export declare const PdpSnapshotPublicOkpJwkSchema: z.ZodType<PdpSnapshotPublicOkpJwk>;
export declare const PdpSnapshotPublicRsaJwkSchema: z.ZodType<PdpSnapshotPublicRsaJwk>;
export declare const PdpSnapshotPublicWagJwkSchema: z.ZodType<PdpSnapshotPublicWagJwk>;
export declare const PdpSnapshotTargetSchema: z.ZodType<PdpSnapshotTarget>;
export declare const PdpSnapshotTargetToolSchema: z.ZodType<PdpSnapshotTargetTool>;
export declare const PdpSnapshotTeamSchema: z.ZodType<PdpSnapshotTeam>;
export declare const PdpSnapshotTrustedWorkloadIssuerSchema: z.ZodType<PdpSnapshotTrustedWorkloadIssuer>;
export declare const PdpSqlInspectionResultSchema: z.ZodType<PdpSqlInspectionResult>;
export declare const PdpSqlPolicySchema: z.ZodType<PdpSqlPolicy>;
export declare const PdpStepupContextSchema: z.ZodType<PdpStepupContext>;
export declare const PolicyRuleScopeTypeSchema: z.ZodType<PolicyRuleScopeType>;
export declare const PropagationModeSchema: z.ZodType<PropagationMode>;
export declare const SidecarEvaluateRequestSchema: z.ZodType<PdpEvaluateRequest>;
export declare const SqlDialectSchema: z.ZodType<SqlDialect>;
export declare const SqlInspectionClassSchema: z.ZodType<SqlInspectionClass>;
export declare const SqlStatementClassSchema: z.ZodType<SqlStatementClass>;
export declare const StepupArgsHashSchema: z.ZodType<StepupArgsHash>;
export declare const ToolCapabilityKindSchema: z.ZodType<ToolCapabilityKind>;
export declare const WorkloadIssuerProfileSchema: z.ZodType<WorkloadIssuerProfile>;
export declare const LegacyEvaluateRequestSchema: z.ZodType<LegacyEvaluateRequest>;
export declare const PdpAgentTokenClaimsSchema: z.ZodType<PdpAgentTokenClaims>;
export declare const PdpStepupTokenClaimsSchema: z.ZodType<PdpStepupTokenClaims>;

export interface SidecarConfig {
  controlPlaneUrl: string;
  jwksUrl: string;
  tokenIssuer: string | null;
  gatewaySyncToken: string;
  gatewaySharedKey: string | null;
  httpHost: string;
  httpPort: number;
  grpcEnabled: boolean;
  grpcHost: string;
  grpcPort: number;
  syncIntervalSeconds: number;
  maxStalenessSeconds: number;
  jwksCacheTtlSeconds: number;
  requestTimeoutMs: number;
  invalidateHmacSecret: string | null;
  invalidateMaxSkewSeconds: number;
  auditEnabled: boolean;
  auditFlushIntervalMs: number;
  auditBatchSize: number;
  auditQueueMaxSize: number;
  sidecarInstanceId: string;
  defaultMcpTarget: string;
  gatewayResourceUri: string | null;
  allowLiveWagJwksRefresh: boolean;
  wagAllowLocalhost: boolean;
}

export declare function loadConfig(env?: NodeJS.ProcessEnv): SidecarConfig;
export declare function timingSafeEqualStrings(a: string, b: string): boolean;

export interface ParsedModeAPath {
  agentId: string;
  targetSlug: string;
}

export interface VerifiedAgentTokenSignal {
  present: boolean;
  valid: boolean;
  agentId?: string | null;
  orgId?: string | null;
  ownerType?: AgentOwnerType | null;
  stewardSub?: string | null;
}

export interface VerifiedStepupTokenSignal {
  present: boolean;
  valid: boolean;
  callerSub?: string | null;
  agentId?: string | null;
  targetSlug?: string | null;
  tools?: readonly string[];
  argsHash?: string | null;
}

export interface VerifiedModeDSignal {
  present: boolean;
  valid: boolean;
  path?: "gateway_access_token" | "direct_wag" | null;
  errorCode?: string | null;
  agentId?: string | null;
  orgId?: string | null;
  trustedIssuerId?: string | null;
  stewardSub?: string | null;
  stewardHumanId?: string | null;
  teamId?: string | null;
  autoProvisionAgents?: boolean;
  scopes?: readonly string[];
  externalIss?: string | null;
  externalSub?: string | null;
  aud?: string | null;
}

export interface EvaluatePolicyInput {
  snapshot: PdpSnapshotPayload;
  callerSub: string;
  callerScopes: readonly string[];
  targetSlug: string;
  requestedTool?: string | null;
  requestedToolArguments?: Record<string, unknown> | null;
  argsHash?: string | null;
  modeAAgentId?: string | null;
  modeBAgentId?: string | null;
  headerAgentId?: string | null;
  agentToken?: VerifiedAgentTokenSignal | null;
  modeDToken?: VerifiedModeDSignal | null;
  stepupToken?: VerifiedStepupTokenSignal | null;
  decisionId?: string;
}

export interface EvaluatePolicyResult extends PdpEvaluateResponse {
  status_code: 200 | 403;
  steward_human_id: string | null;
}

export interface ExtAuthzRequestSignals {
  callerSub: string;
  callerScopes: string[];
  originalPath: string | null;
  modeBCandidates: string[];
  headerAgentId: string | null;
  rawAgentToken: string | null;
  rawStepupToken: string | null;
  rawAuthorizationToken?: string | null;
  explicitAuthorizationToken?: boolean;
  gatewayResourceUri?: string | null;
  requestedTool: string | null;
  requestedToolArguments?: Record<string, unknown> | null;
  argsHash?: string | null;
  targetSlug: string;
}

export interface ExtAuthzTokenVerifier {
  verifyAgentTokenSignal(
    rawToken: string | null | undefined,
  ): Promise<VerifiedAgentTokenSignal | null>;
  verifyStepupTokenSignal(
    rawToken: string | null | undefined,
  ): Promise<VerifiedStepupTokenSignal | null>;
  verifyModeDTokenSignal?(params: {
    rawToken: string | null | undefined;
    snapshot: PdpSnapshotPayload;
    hasOtherAgentSignal: boolean;
    hasHumanSub: boolean;
    explicitAuthorizationToken?: boolean;
    gatewayResourceUri?: string | null;
  }): Promise<VerifiedModeDSignal | null>;
}

export declare const ACCESS_RANK: Readonly<Record<PdpEffectiveAccessMode, number>>;
export declare function parseModeAAgentPath(requestPath: string | null | undefined): ParsedModeAPath | null;
export declare function minAccessMode(...modes: readonly PdpEffectiveAccessMode[]): PdpEffectiveAccessMode;
export declare function maxAccessMode(...modes: readonly PdpEffectiveAccessMode[]): PdpEffectiveAccessMode;
export declare function classifySnapshotTool(
  tool: Pick<PdpSnapshotTargetTool, "read_only_hint" | "destructive_hint">,
): PdpAccessMode;
export declare function evaluatePolicy(input: EvaluatePolicyInput): EvaluatePolicyResult;
export declare function toExtAuthzMetadata(result: EvaluatePolicyResult): PdpExtAuthzMetadata;
export declare function toEvaluateResponse(result: EvaluatePolicyResult): PdpEvaluateResponse;
export declare function buildExtAuthzHeaders(result: EvaluatePolicyResult): Record<string, string>;
export declare function evaluateExtAuthzSignals(params: {
  snapshot: PdpSnapshotPayload;
  signals: ExtAuthzRequestSignals;
  jwksVerifier: ExtAuthzTokenVerifier;
}): Promise<{
  result: EvaluatePolicyResult;
  targetSlug: string;
  requestedTool: string | null;
}>;

export declare class AuditShipper {
  constructor(config: SidecarConfig);
  start(): void;
  stop(): Promise<void>;
  getStats(): { queued: number; droppedOverflow: number };
  enqueueDecision(params: {
    result: EvaluatePolicyResult;
    targetSlug: string;
    requestedTool: string | null;
  }): void;
  flush(): Promise<void>;
}

export declare class JwksVerifier implements ExtAuthzTokenVerifier {
  constructor(config: SidecarConfig);
  verifySnapshotJwt(snapshotJwt: string): Promise<PdpSnapshotPayload>;
  verifyAgentToken(jwt: string): Promise<PdpAgentTokenClaims>;
  verifyStepupToken(jwt: string): Promise<PdpStepupTokenClaims>;
  verifyAgentTokenSignal(rawToken: string | null | undefined): Promise<VerifiedAgentTokenSignal | null>;
  verifyStepupTokenSignal(rawToken: string | null | undefined): Promise<VerifiedStepupTokenSignal | null>;
  verifyModeDTokenSignal(params: {
    rawToken: string | null | undefined;
    snapshot: PdpSnapshotPayload;
    hasOtherAgentSignal: boolean;
    hasHumanSub: boolean;
    explicitAuthorizationToken?: boolean;
    gatewayResourceUri?: string | null;
  }): Promise<VerifiedModeDSignal | null>;
}

export interface SnapshotSyncResult {
  ok: boolean;
  changed: boolean;
  policyVersion: number | null;
  error: string | null;
}

export interface SnapshotState {
  ready: boolean;
  stale: boolean;
  snapshot: PdpSnapshotPayload | null;
  etag: string | null;
  policyVersion: number | null;
  ageSeconds: number | null;
  lastError: string | null;
}

export declare class SnapshotSyncManager {
  constructor(config: SidecarConfig, jwksVerifier: JwksVerifier);
  start(): Promise<void>;
  stop(): void;
  triggerImmediateSync(): Promise<SnapshotSyncResult>;
  syncOnce(): Promise<SnapshotSyncResult>;
  getSnapshotState(nowMs?: number): SnapshotState;
}

export interface VerifyInvalidateSignatureParams {
  secret: string;
  signatureHeader: string | undefined;
  timestampHeader: string | undefined;
  rawBody: string;
  maxSkewSeconds: number;
  nowMs?: number;
}

export type VerifyInvalidateSignatureResult =
  | { ok: true; timestampSeconds: number }
  | { ok: false; code: string; message: string };

export declare function verifyInvalidateSignature(
  params: VerifyInvalidateSignatureParams,
): VerifyInvalidateSignatureResult;
export declare function createInvalidateHandler(
  config: SidecarConfig,
  snapshotSync: SnapshotSyncManager,
): (c: Context) => Promise<Response>;

export interface HttpServerDeps {
  config: SidecarConfig;
  jwksVerifier: JwksVerifier;
  snapshotSync: SnapshotSyncManager;
  auditShipper: AuditShipper;
}

export interface RunningHttpServer {
  server: ServerType;
  close: () => Promise<void>;
}

export declare function createSidecarHttpApp(deps: HttpServerDeps): Hono;
export declare function startHttpServer(deps: HttpServerDeps): Promise<RunningHttpServer>;

export interface GrpcServerDeps {
  config: SidecarConfig;
  jwksVerifier: JwksVerifier;
  snapshotSync: SnapshotSyncManager;
  auditShipper: AuditShipper;
}

export interface RunningGrpcServer {
  server: grpc.Server;
  close: () => Promise<void>;
}

export declare function decodeProtoValue(val: Record<string, unknown> | undefined): unknown;
export declare function decodeProtoStruct(struct: Record<string, unknown> | undefined): Record<string, unknown>;
export declare function encodeProtoValue(val: unknown): Record<string, unknown>;
export declare function encodeProtoStruct(obj: Record<string, unknown>): Record<string, unknown>;
export declare function startGrpcServer(deps: GrpcServerDeps): Promise<RunningGrpcServer>;

export interface SidecarRuntime {
  config: SidecarConfig;
  jwksVerifier: JwksVerifier;
  snapshotSync: SnapshotSyncManager;
  auditShipper: AuditShipper;
  httpServer: RunningHttpServer;
  grpcServer: RunningGrpcServer | null;
  shutdown: () => Promise<void>;
}

export declare function startSidecar(env?: NodeJS.ProcessEnv): Promise<SidecarRuntime>;
`;

fs.writeFileSync(path.join(distDir, "index.d.ts"), dtsContent, "utf8");
console.log("Built @agentregistrar/gateway-sidecar -> dist/index.js + dist/index.d.ts");
