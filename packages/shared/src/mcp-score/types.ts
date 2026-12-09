/**
 * Pure TypeScript types for the Agent Registrar MCP Policy-Readiness Scorecard.
 * Zero Node, DB, or HTTP dependencies.
 */

export type McpTransportKind = "http" | "stdio" | "unknown";

export type McpScoreMode = "full" | "static_schema";

export type WagSupportStatus =
  | "supported"
  | "partial_jwt_bearer"
  | "unsupported"
  | "not_applicable";

export type McpScoreGrade =
  | "A+"
  | "A"
  | "A-"
  | "B+"
  | "B"
  | "B-"
  | "C+"
  | "C"
  | "C-"
  | "D"
  | "F";

export type ScoreCheckSeverity = "pass" | "info" | "warn" | "fail" | "critical";

export type PillarId =
  | "annotation_hygiene"
  | "context_efficiency"
  | "scopeability"
  | "auth_transport";

export type ToolAuditFlag =
  | "missing_annotations"
  | "secret_read_marked_readonly"
  | "read_misannotated_destructive"
  | "write_misannotated_readonly"
  | "read_marked_non_readonly"
  | "destructive_marked_nondestructive"
  | "redundant_destructive_on_readonly"
  | "mega_schema"
  | "verbose_description"
  | "god_upsert_tool"
  | "sql_query_tool"
  | "unbounded_sql_tool"
  | "shell_or_code_exec_tool"
  | "loose_input_schema"
  | "optional_scope_on_write"
  | "missing_description";

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

export interface McpRawTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
  _meta?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface McpHttpProbeMetadata {
  url: string;
  usesHttps: boolean;
  isLocalhost: boolean;
  /** HTTP status returned by an unauthenticated probe (null if not probed). */
  unauthenticatedStatus: number | null;
  /** True when the 401 response included a WWW-Authenticate header. */
  hasWwwAuthenticate: boolean;
  /** True when WWW-Authenticate advertised RFC 9728 resource_metadata. */
  hasResourceMetadataHeader: boolean;
  /** True when /.well-known/oauth-protected-resource returned valid RFC 9728 metadata. */
  hasOauthPrm: boolean;
  /** Authorization server advertises S256 in code_challenge_methods_supported. */
  supportsPkceS256: boolean;
  /** Authorization server advertises Dynamic Client Registration (registration_endpoint). */
  supportsDcr: boolean;
  /** Authorization server advertises SEP-991 CIMD (client_id_metadata_document_supported). */
  supportsCimd: boolean;
  /** Authorization server advertises RFC 7523 jwt-bearer grant type. */
  supportsJwtBearer?: boolean;
  /** Authorization server advertises Workload Authorization Grant (WAG) (`urn:ietf:params:oauth:grant-profile:wag`) with a valid token endpoint. */
  supportsWag?: boolean;
  /** Validated HTTPS (or localhost) token_endpoint from AS metadata when available. */
  wagTokenEndpoint?: string | null;
  /** Connect + tools/list latency in milliseconds. */
  introspectLatencyMs: number | null;
  /** True when tools/list or MCP access succeeded without authentication. */
  allowsUnauthenticatedAccess: boolean;
  /** True when headers or OAuth credentials were used to authenticate. */
  authUsed?: boolean;
}

export interface McpStdioProbeMetadata {
  command: string;
  args: string[];
  /** Environment variable key names only (never literal secret values). */
  envKeys?: string[];
  /** Cold-start connect + tools/list latency in milliseconds. */
  coldStartLatencyMs: number | null;
  /** Redacted descriptions of any secret-like CLI flags or tokens found in process argv. */
  secretArgFindings: string[];
  /** Outcome of unauthenticated tools/list startup. */
  unauthenticatedListingStatus: "clean" | "requires_creds" | "hang_or_crash";
  /** True when the child process terminated cleanly within 2,000 ms of transport close. */
  cleanShutdown: boolean;
  /** Observed shutdown duration in milliseconds. */
  shutdownDurationMs?: number | null;
}

export type McpTransportProbe =
  | { transport: "http"; http: McpHttpProbeMetadata }
  | { transport: "stdio"; stdio: McpStdioProbeMetadata };

export interface McpScoreInput {
  serverName?: string;
  slug?: string;
  version?: string | null;
  transport?: McpTransportKind;
  tools: readonly McpRawTool[];
  probe?: McpTransportProbe;
  testedAt?: string;
}

export interface ScoreCheckResult {
  id: string;
  pillar: PillarId;
  title: string;
  pointsAwarded: number;
  pointsMax: number;
  /** Points deducted by a security gate check (`pointsMax === 0`). */
  pointsDeducted?: number;
  severity: ScoreCheckSeverity;
  passed: boolean;
  criticalFlag: boolean;
  summary: string;
  affectedTools: string[];
  remediation?: string;
  fixSnippet?: string;
  notEvaluated?: boolean;
}

export interface PillarSummary {
  id: PillarId;
  label: string;
  pointsAwarded: number;
  pointsMax: number;
  percentage: number;
  evaluated: boolean;
  note?: string;
  checks: ScoreCheckResult[];
}

export interface ToolAuditRow {
  name: string;
  title: string | null;
  descriptionLength: number;
  estimatedTokens: number;
  hasAnnotations: boolean;
  rawReadOnlyHint: boolean | null;
  rawDestructiveHint: boolean | null;
  rawIdempotentHint: boolean | null;
  rawOpenWorldHint: boolean | null;
  /** Fail-closed Agent Registrar classifier result ("read" only when readOnlyHint === true and not secret-read). */
  effectiveAccessClass: "read" | "write";
  /** Advisory verb-based classification for audit comparison only. */
  heuristicAccessClass: "read" | "write";
  capabilityKind: "standard" | "sql_query" | "exec";
  sqlArgPath: string | null;
  databaseArgPath: string | null;
  propertyCount: number;
  requiredCount: number;
  metaBytes: number;
  flags: ToolAuditFlag[];
}

export interface ProjectedPolicySavings {
  rawTools: number;
  scopedTools: number;
  rawTokens: number;
  scopedTokens: number;
  savedTokens: number;
  savingsPercent: number;
  posture: "read_only_baseline" | "guarded_write_baseline";
}

export interface McpScoreMetrics {
  totalTools: number;
  annotatedTools: number;
  annotationCoveragePct: number;
  effectiveReadTools: number;
  effectiveWriteTools: number;
  sqlTools: number;
  execTools: number;
  secretReadFlaggedTools: number;
  misannotatedReadTools: number;
  misannotatedWriteTools: number;
  totalTokens: number;
  maxSingleToolTokens: number;
  maxSingleToolName: string | null;
  medianDescriptionChars: number;
  metaBytesPct: number;
  driftingParamFamilies: string[][];
}

export interface McpProbeSummary {
  transport: "http" | "stdio";
  usesHttps?: boolean;
  hasOauthPrm?: boolean;
  supportsPkceS256?: boolean;
  supportsDcr?: boolean;
  supportsCimd?: boolean;
  supportsJwtBearer?: boolean;
  supportsWag?: boolean;
  wagTokenEndpoint?: string | null;
  wagStatus?: WagSupportStatus;
  latencyMs?: number | null;
  cleanShutdown?: boolean;
}

export interface McpScoreReport {
  rubricVersion: string;
  mode: McpScoreMode;
  serverName: string;
  slug: string;
  version: string | null;
  transport: McpTransportKind;
  testedAt: string;
  /** Normalized 0-100 score. */
  score: number;
  /** Raw points awarded before static-schema normalization. */
  rawPointsAwarded: number;
  /** Raw max points (100 in full mode, 80 in static_schema mode). */
  rawPointsMax: number;
  /** Final letter grade after critical hard cap. */
  grade: McpScoreGrade;
  /** Uncapped letter grade from numeric score alone. */
  uncappedGrade: McpScoreGrade;
  /** Obsidian hex accent color for the final grade. */
  gradeColor: string;
  /** True when a critical check reduced the grade to C+. */
  hardCapped: boolean;
  /** Explicit human-readable reasons for any active critical flags. */
  criticalReasons: string[];
  /** Crisp single-line empirical summary for OG cards and leaderboards. */
  headlineFinding: string;
  /** Top 1-3 empirical findings ordered by point impact. */
  topIssues: string[];
  metrics: McpScoreMetrics;
  projectedSavings: ProjectedPolicySavings;
  pillars: [PillarSummary, PillarSummary, PillarSummary, PillarSummary];
  checks: ScoreCheckResult[];
  tools: ToolAuditRow[];
  probeSummary?: McpProbeSummary;
}

export interface LabFieldNote {
  id: string;
  title: string;
  summary: string;
  mitigation?: string;
  verifiedAt?: string;
}

export interface ScorecardServerEntry {
  schemaVersion: 1;
  slug: string;
  name: string;
  vendor: string;
  category: string;
  transport: McpTransportKind;
  version: string;
  repoUrl: string | null;
  endpoint: string | null;
  packageName: string | null;
  testedAt: string;
  yamlSource: "curated" | "auto-generated";
  addCommand: string;
  reproduceCommand: string;
  compatibilityId?: string | null;
  report: McpScoreReport;
  labFieldNotes: LabFieldNote[];
}

export interface ParsedToolsListInput {
  tools: McpRawTool[];
  sourceFormat:
    | "jsonrpc"
    | "tools_object"
    | "tools_array"
    | "scorecard_entry"
    | "score_report";
  existingEntry?: ScorecardServerEntry;
  existingReport?: McpScoreReport;
  metadata?: {
    serverName?: string;
    slug?: string;
    version?: string | null;
    transport?: McpTransportKind;
  };
}

export interface GenerateAgentRegistrarYamlOptions {
  report: McpScoreReport;
  slug?: string;
  serverName?: string;
  transport?: McpTransportKind;
  /** Remote HTTP URL (automatically sanitized of query, fragment, and userinfo). */
  url?: string;
  /** Set true if the HTTP server requires auth headers so a safe $ENV placeholder is emitted. */
  authUsed?: boolean;
  /** Optional custom header names to emit as safe $ENV placeholders. */
  headerNames?: readonly string[];
  /** Stdio executable command. */
  command?: string;
  /** Stdio command arguments (any secret-like arg values are automatically redacted). */
  args?: readonly string[];
  /** Stdio env var names (values are always emitted as "$ENV_KEY", never literal values). */
  envKeys?: readonly string[];
  /** Optional explicit SQL dialect override when SQL tools are detected. */
  sqlDialect?: "auto" | "postgres" | "clickhouse" | "mysql" | "sqlite";
}

export interface SecretScanMatch {
  rule: string;
  redactedSample: string;
}

export interface ScrubSecretsResult {
  sanitized: string;
  findings: SecretScanMatch[];
}

export interface GradeBadgeOptions {
  grade: McpScoreGrade;
  score: number;
  label?: string;
  serverName?: string;
  testedAt?: string;
  rubricVersion?: string;
  hardCapped?: boolean;
}
