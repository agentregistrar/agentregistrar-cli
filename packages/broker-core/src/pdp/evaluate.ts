/**
 * Pure, fail-closed Gateway Control Plane v1 Policy Decision Point (PDP).
 *
 * Hard invariants:
 * - Zero DB, HTTP, or Node/env I/O imports: executes identically in hosted
 *   `apps/broker-api`, in-VPC `packages/gateway-sidecar`, and `arctl router`.
 * - Fail-closed cross-channel agent identity resolution (Mode A path, Mode B
 *   JWT `act.sub` / `agent_id`, Mode C `X-Agent-Id` / verified `X-Agent-Token`).
 * - Four-layer strict permission intersection (`caller_scopes ∩ org_ceiling ∩
 *   team_ceiling ∩ agent_policy`) with zero privilege escalation, including
 *   monotonic narrowing of `sql_policy` and `argument_rules`.
 * - Tool classification defaults fail-closed to `"write"` unless
 *   `read_only_hint === true` (per MCP spec, `destructive_hint` is only
 *   meaningful when `read_only_hint === false`).
 * - Never embeds raw SQL text or raw tool argument values in decision outputs.
 */
import type {
  AgentOwnerType,
  PdpAccessMode,
  PdpArgumentRule,
  PdpEffectiveAccessMode,
  PdpEvaluateResponse,
  PdpExtAuthzMetadata,
  PdpPolicyMode,
  PdpSnapshotAgent,
  PdpSnapshotPayload,
  PdpSnapshotPolicyRule,
  PdpSnapshotTarget,
  PdpSnapshotTargetTool,
  PdpSnapshotTeam,
  PdpSqlInspectionResult,
  PdpSqlPolicy,
  PdpStepupContext,
  PropagationMode,
  SqlDialect,
  SqlStatementClass,
} from "@agentregistrar/shared";
import { evaluateArgumentRules, readArgPath } from "./arg-rules";
import { globMatch } from "./glob";
import {
  inspectSqlQuery,
  matchSqlColumnRef,
  matchSqlGlob,
  matchSqlTableRef,
} from "./sql-inspector";

/** Ordinal rank for strict permission ceiling intersection (`none < read < write`). */
export const ACCESS_RANK: Readonly<Record<PdpEffectiveAccessMode, number>> = {
  none: 0,
  read: 1,
  write: 2,
};

const MODE_A_PATH_PATTERN =
  /^\/a\/([A-Za-z0-9_-]{1,128})\/([a-z0-9][a-z0-9_-]{0,63})(?:\/.*)?$/;

const FALLBACK_SQL_ARG_PATHS = ["sql", "query", "statement", "sql_query"] as const;

/** Result of parsing a Mode A request path (`/a/<agent_id>/<target>[/...]`). */
export interface ParsedModeAPath {
  agentId: string;
  targetSlug: string;
}

/**
 * Extracts `agent_id` and `target_slug` from a Mode A path (`/a/<agent_id>/<target>`).
 * Returns `null` when the path does not match Mode A format.
 */
export function parseModeAAgentPath(
  requestPath: string | null | undefined,
): ParsedModeAPath | null {
  if (!requestPath) {
    return null;
  }
  const cleanPath = requestPath.split(/[?#]/, 1)[0]?.trim() ?? "";
  const match = MODE_A_PATH_PATTERN.exec(cleanPath);
  if (!match?.[1] || !match[2]) {
    return null;
  }
  return {
    agentId: match[1],
    targetSlug: match[2],
  };
}

/** Returns the strictest (lowest) effective access mode among `modes`. */
export function minAccessMode(
  ...modes: readonly PdpEffectiveAccessMode[]
): PdpEffectiveAccessMode {
  let current: PdpEffectiveAccessMode = "write";
  for (const mode of modes) {
    if (ACCESS_RANK[mode] < ACCESS_RANK[current]) {
      current = mode;
    }
  }
  return current;
}

/** Returns the highest effective access mode among `modes`. */
export function maxAccessMode(
  ...modes: readonly PdpEffectiveAccessMode[]
): PdpEffectiveAccessMode {
  let current: PdpEffectiveAccessMode = "none";
  for (const mode of modes) {
    if (ACCESS_RANK[mode] > ACCESS_RANK[current]) {
      current = mode;
    }
  }
  return current;
}

/**
 * Fail-closed snapshot tool classification: `"read"` iff
 * `read_only_hint === true`; otherwise `"write"`. Per the MCP specification,
 * `destructive_hint` defaults to `true` and is only meaningful when
 * `read_only_hint` is `false`.
 */
export function classifySnapshotTool(
  tool: Pick<PdpSnapshotTargetTool, "read_only_hint" | "destructive_hint">,
): PdpAccessMode {
  return tool.read_only_hint === true ? "read" : "write";
}

/** Pre-verified `X-Agent-Token` signal passed into {@link evaluatePolicy}. */
export interface VerifiedAgentTokenSignal {
  /** True when an `X-Agent-Token` header/field was supplied by the caller. */
  present: boolean;
  /** True iff signature, `typ`, `alg`, `iss`, `aud`, and `exp` verified. */
  valid: boolean;
  /** Verified `sub` (`agent_id`) claim when `valid === true`. */
  agentId?: string | null;
  /** Verified `org_id` claim when `valid === true`. */
  orgId?: string | null;
  /** Verified `owner_type` claim when `valid === true`. */
  ownerType?: AgentOwnerType | null;
  /** Verified `steward_sub` claim when `valid === true`. */
  stewardSub?: string | null;
}

/** Normalizes a SHA-256 `args_hash` string to `sha256:<64 lowercase hex>`, or `null` if invalid. */
export function normalizeArgsHash(
  value: string | null | undefined,
): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) {
    return null;
  }
  const hex = trimmed.startsWith("sha256:") ? trimmed.slice(7) : trimmed;
  return /^[a-f0-9]{64}$/.test(hex) ? `sha256:${hex}` : null;
}

function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) =>
      item === undefined ? null : canonicalizeValue(item),
    );
  }
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>).sort()) {
    const entry = (value as Record<string, unknown>)[key];
    if (entry !== undefined) {
      sorted[key] = canonicalizeValue(entry);
    }
  }
  return sorted;
}

/** Deterministically serializes MCP tool arguments with recursively sorted keys. */
export function canonicalizeToolArguments(
  args: Record<string, unknown> | null | undefined,
): string {
  if (!args || typeof args !== "object") {
    return "{}";
  }
  return JSON.stringify(canonicalizeValue(args));
}

/** Computes a `sha256:<hex>` digest over canonicalized MCP tool arguments (Web Crypto, zero Node deps). */
export async function computeToolArgsHash(
  args: Record<string, unknown> | null | undefined,
): Promise<string> {
  const canonical = canonicalizeToolArguments(args);
  const bytes = new TextEncoder().encode(canonical);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `sha256:${hex}`;
}

/** Pre-verified `X-Stepup-Token` signal passed into {@link evaluatePolicy}. */
export interface VerifiedStepupTokenSignal {
  /** True when an `X-Stepup-Token` header/field was supplied by the caller. */
  present: boolean;
  /** True iff signature, `typ`, `alg`, `iss`, `aud`, and `exp` verified. */
  valid: boolean;
  /** Verified `sub` (`caller_sub`) claim when `valid === true`. */
  callerSub?: string | null;
  /** Verified `agent_id` claim when `valid === true`. */
  agentId?: string | null;
  /** Verified `target_slug` claim when `valid === true`. */
  targetSlug?: string | null;
  /** Tool names explicitly approved by the step-up token. */
  tools?: readonly string[];
  /** Optional SHA-256 `args_hash` claim binding this token to specific arguments. */
  argsHash?: string | null;
}

/** Pre-verified Mode D (`mode_d_wag`) signal passed into {@link evaluatePolicy}. */
export interface VerifiedModeDSignal {
  /** True when a Mode D gateway access token or direct WAG was detected. */
  present: boolean;
  /** True iff cryptographic signature, issuer, audience, claims, and expiry verified. */
  valid: boolean;
  /** Mode D verification path (`ar-gw-access+jwt` vs direct inbound WAG). */
  path?: "gateway_access_token" | "direct_wag" | null;
  /** Canonical PDP deny reason code when `valid === false`. */
  errorCode?: string | null;
  /** Resolved Agent Registrar `agent_id` (`agt_*`), if matched/asserted. */
  agentId?: string | null;
  /** Verified organization UUID (`org_id`). */
  orgId?: string | null;
  /** Matched `org_trusted_workload_issuers.id` UUID (Path D2). */
  trustedIssuerId?: string | null;
  /** Accountable human steward subject (`steward_sub`). */
  stewardSub?: string | null;
  /** Accountable human steward UUID (`default_steward_human_id`, Path D2). */
  stewardHumanId?: string | null;
  /** Default or claim-mapped team UUID (`default_team_id` / `claim_team_map`, Path D2). */
  teamId?: string | null;
  /** Whether the matched Path D2 issuer allows unsynced read-safe auto-provisioned evaluation. */
  autoProvisionAgents?: boolean;
  /** Effective granted scopes from the verified token (or intersected with `issuer.allowed_scopes`). */
  scopes?: readonly string[];
  /** External workload issuer URL (`external_iss` / `iss`). */
  externalIss?: string | null;
  /** External workload subject (`external_sub` / `sub`). */
  externalSub?: string | null;
  /** Verified audience string (`aud`). */
  aud?: string | null;
}

/** Input contract for pure {@link evaluatePolicy}. */
export interface EvaluatePolicyInput {
  snapshot: PdpSnapshotPayload;
  callerSub: string;
  callerScopes: readonly string[];
  targetSlug: string;
  requestedTool?: string | null;
  requestedToolArguments?: Record<string, unknown> | null;
  /** Optional precomputed SHA-256 `args_hash` for step-up token binding verification. */
  argsHash?: string | null;
  modeAAgentId?: string | null;
  modeBAgentId?: string | null;
  headerAgentId?: string | null;
  agentToken?: VerifiedAgentTokenSignal | null;
  modeDToken?: VerifiedModeDSignal | null;
  stepupToken?: VerifiedStepupTokenSignal | null;
  /** Optional pre-generated decision ID (defaults to `dec_<uuid>`). */
  decisionId?: string;
}

/** Pure PDP evaluation outcome (aligns with `PdpEvaluateResponse` + HTTP status). */
export interface EvaluatePolicyResult extends PdpEvaluateResponse {
  status_code: 200 | 403;
  steward_human_id: string | null;
}

/** Normalized request signals extracted by `extAuthz` HTTP/gRPC adapters. */
export interface ExtAuthzRequestSignals {
  callerSub: string;
  callerScopes: string[];
  originalPath: string | null;
  modeBCandidates: string[];
  headerAgentId: string | null;
  rawAgentToken: string | null;
  rawStepupToken: string | null;
  /** Optional inbound `Authorization: Bearer <jwt>` or `X-Ar-Wag-Token` for Mode D. */
  rawAuthorizationToken?: string | null;
  /** True when `rawAuthorizationToken` came from an explicit Mode D field/header. */
  explicitAuthorizationToken?: boolean;
  /** Optional canonical gateway resource URI enforced against Mode D `aud`. */
  gatewayResourceUri?: string | null;
  requestedTool: string | null;
  requestedToolArguments?: Record<string, unknown> | null;
  argsHash?: string | null;
  targetSlug: string;
}

/** Structural JWKS token verifier contract shared with sidecar and routers. */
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

interface ComposedSqlPolicy {
  dialect: SqlDialect;
  allowedStatementClasses: Set<SqlStatementClass>;
  stepupStatementClasses: Set<SqlStatementClass>;
  allowedDatabaseLists: string[][];
  deniedDatabases: string[];
  allowedTableLists: string[][];
  deniedTables: string[];
  stepupTables: string[];
  deniedColumns: string[];
  requireWhereOnWrite: boolean;
  requireLimitOnSelect: boolean;
  onAmbiguous: "deny" | "stepup";
}

function normalizeScopes(scopes: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (const entry of scopes) {
    for (const token of entry.split(/[\s,]+/)) {
      const trimmed = token.trim();
      if (trimmed.length > 0) {
        out.add(trimmed);
      }
    }
  }
  return out;
}

function buildDenyResult(params: {
  decisionId: string;
  reasonCode: string;
  agentId: string | null;
  agentStatus: "active" | "revoked" | "suspended" | null;
  ownerType: AgentOwnerType | null;
  humanSub: string;
  stewardSub: string | null;
  stewardHumanId: string | null;
  propagationMode: PropagationMode;
  policyVersion: number | null;
  effectiveMode?: PdpEffectiveAccessMode;
  allowedTools?: string[];
  allowedToolsByTarget?: Record<string, string[]>;
  deniedDatabases?: string[];
  stepupTools?: string[];
  stepupApproved?: boolean;
  matchedRuleId?: string | null;
  sqlInspection?: PdpSqlInspectionResult | null;
  stepupContext?: PdpStepupContext | null;
  externalIss?: string | null;
  externalSub?: string | null;
}): EvaluatePolicyResult {
  const result: EvaluatePolicyResult = {
    decision: "deny",
    status_code: 403,
    reason_code: params.reasonCode,
    decision_id: params.decisionId,
    agent_id: params.agentId,
    agent_status: params.agentStatus,
    owner_type: params.ownerType,
    human_sub: params.humanSub,
    steward_sub: params.stewardSub,
    steward_human_id: params.stewardHumanId,
    propagation_mode: params.propagationMode,
    effective_mode: params.effectiveMode ?? "none",
    allowed_tools: params.allowedTools ?? [],
    allowed_tools_by_target: params.allowedToolsByTarget ?? {},
    denied_databases: params.deniedDatabases ?? [],
    stepup_tools: params.stepupTools ?? [],
    stepup_approved: params.stepupApproved ?? false,
    policy_version: params.policyVersion,
  };
  if (params.matchedRuleId !== undefined) {
    result.matched_rule_id = params.matchedRuleId;
  }
  if (params.sqlInspection !== undefined) {
    result.sql_inspection = params.sqlInspection;
  }
  if (params.stepupContext !== undefined) {
    result.stepup_context = params.stepupContext;
  }
  if (params.externalIss) {
    result.external_iss = params.externalIss;
  }
  if (params.externalSub) {
    result.external_sub = params.externalSub;
  }
  return result;
}

function ruleMatchesContext(
  rule: PdpSnapshotPolicyRule,
  agent: PdpSnapshotAgent,
  targetSlug: string,
  targetId: string | null,
): boolean {
  if (rule.target_slug !== null && rule.target_slug !== targetSlug) {
    return false;
  }
  if (rule.target_id !== null && targetId !== null && rule.target_id !== targetId) {
    return false;
  }
  if (rule.target_id !== null && targetId === null && rule.target_slug === null) {
    return false;
  }

  switch (rule.scope_type) {
    case "org":
      return true;
    case "team":
      return (
        agent.owner_type === "team" &&
        agent.team_id !== null &&
        rule.team_id === agent.team_id
      );
    case "agent":
      return rule.agent_id === agent.id;
  }
}

function matchesAnyToolPattern(
  patterns: Iterable<string>,
  toolName: string,
  caseInsensitive = true,
): boolean {
  for (const pattern of patterns) {
    if (globMatch(pattern, toolName, caseInsensitive)) {
      return true;
    }
  }
  return false;
}

function composeSqlPolicy(
  effectiveMode: PdpEffectiveAccessMode,
  layers: readonly (PdpSqlPolicy | undefined)[],
  legacyDeniedDatabases: ReadonlySet<string>,
): ComposedSqlPolicy {
  let allowedStatementClasses: Set<SqlStatementClass>;
  if (effectiveMode === "none") {
    allowedStatementClasses = new Set();
  } else if (effectiveMode === "read") {
    allowedStatementClasses = new Set(["read_only"]);
  } else {
    allowedStatementClasses = new Set([
      "read_only",
      "write",
      "ddl_destructive",
    ]);
  }

  const stepupStatementClasses = new Set<SqlStatementClass>();
  const allowedDatabaseLists: string[][] = [];
  const deniedDatabaseSet = new Set<string>(legacyDeniedDatabases);
  const allowedTableLists: string[][] = [];
  const deniedTableSet = new Set<string>();
  const stepupTableSet = new Set<string>();
  const deniedColumnSet = new Set<string>();
  const explicitDialects = new Set<Exclude<SqlDialect, "auto">>();
  let requireWhereOnWrite = false;
  let requireLimitOnSelect = false;

  let sawExplicitDenyAmbiguous = false;
  let sawExplicitStepupAmbiguous = false;

  for (const layer of layers) {
    if (!layer) {
      continue;
    }
    if (layer.dialect && layer.dialect !== "auto") {
      explicitDialects.add(layer.dialect);
    }
    if (layer.allowed_statement_classes !== undefined) {
      const layerAllowed = new Set(layer.allowed_statement_classes);
      const next = new Set<SqlStatementClass>();
      for (const cls of allowedStatementClasses) {
        if (layerAllowed.has(cls)) {
          next.add(cls);
        }
      }
      allowedStatementClasses = next;
    }
    for (const cls of layer.stepup_statement_classes ?? []) {
      stepupStatementClasses.add(cls);
    }
    if (layer.allowed_databases !== undefined && layer.allowed_databases !== null) {
      allowedDatabaseLists.push([...layer.allowed_databases]);
    }
    for (const db of layer.denied_databases ?? []) {
      deniedDatabaseSet.add(db);
    }
    if (layer.allowed_tables !== undefined && layer.allowed_tables !== null) {
      allowedTableLists.push([...layer.allowed_tables]);
    }
    for (const tbl of layer.denied_tables ?? []) {
      deniedTableSet.add(tbl);
    }
    for (const tbl of layer.stepup_tables ?? []) {
      stepupTableSet.add(tbl);
    }
    for (const col of layer.denied_columns ?? []) {
      deniedColumnSet.add(col);
    }
    if (layer.require_where_on_write === true) {
      requireWhereOnWrite = true;
    }
    if (layer.require_limit_on_select === true) {
      requireLimitOnSelect = true;
    }
    if (layer.on_ambiguous === "deny") {
      sawExplicitDenyAmbiguous = true;
    } else if (layer.on_ambiguous === "stepup") {
      sawExplicitStepupAmbiguous = true;
    }
  }

  const dialect: SqlDialect =
    explicitDialects.size === 1 ? Array.from(explicitDialects)[0]! : "auto";

  const onAmbiguous: "deny" | "stepup" =
    sawExplicitDenyAmbiguous || !sawExplicitStepupAmbiguous ? "deny" : "stepup";

  return {
    dialect,
    allowedStatementClasses,
    stepupStatementClasses,
    allowedDatabaseLists,
    deniedDatabases: [...deniedDatabaseSet].sort(),
    allowedTableLists,
    deniedTables: [...deniedTableSet].sort(),
    stepupTables: [...stepupTableSet].sort(),
    deniedColumns: [...deniedColumnSet].sort(),
    requireWhereOnWrite,
    requireLimitOnSelect,
    onAmbiguous,
  };
}

function resolveEffectivePolicyMode(
  ownMode: PdpPolicyMode | undefined,
  parentMode: PdpPolicyMode,
): PdpPolicyMode {
  return ownMode ?? parentMode;
}

function hasAnyMonitorPolicy(params: {
  snapshot: PdpSnapshotPayload;
  agent: PdpSnapshotAgent;
  team: PdpSnapshotTeam | null;
  targetSlug: string;
  targetId: string | null;
}): boolean {
  const { snapshot, agent, team, targetSlug, targetId } = params;
  if (
    snapshot.org.mode === "monitor" ||
    snapshot.org.sql_policy?.mode === "monitor" ||
    (snapshot.org.argument_rules ?? []).some((r) => r.mode === "monitor")
  ) {
    return true;
  }
  if (
    agent.owner_type === "team" &&
    team &&
    (team.mode === "monitor" ||
      team.sql_policy?.mode === "monitor" ||
      (team.argument_rules ?? []).some((r) => r.mode === "monitor"))
  ) {
    return true;
  }
  for (const rule of snapshot.policy_rules) {
    if (!ruleMatchesContext(rule, agent, targetSlug, targetId)) {
      continue;
    }
    if (
      rule.mode === "monitor" ||
      rule.sql_policy?.mode === "monitor" ||
      (rule.argument_rules ?? []).some((r) => r.mode === "monitor")
    ) {
      return true;
    }
  }
  return false;
}

function evaluateTargetPermissions(params: {
  snapshot: PdpSnapshotPayload;
  agent: PdpSnapshotAgent;
  team: PdpSnapshotTeam | null;
  callerScopeSet: Set<string>;
  hasExplicitCallerScopes: boolean;
  modeDScopes?: readonly string[] | null;
  modeDAccessCeiling?: PdpEffectiveAccessMode | null;
  targetSlug: string;
  target: PdpSnapshotTarget | null;
  includeMonitor?: boolean;
}): {
  effectiveMode: PdpEffectiveAccessMode;
  allowedTools: string[];
  deniedDatabases: string[];
  stepupTools: string[];
  requireSignedAgentToken: boolean;
  composedSqlPolicy: ComposedSqlPolicy;
  argumentRules: PdpArgumentRule[];
} {
  const { snapshot, agent, team, callerScopeSet, targetSlug, target } = params;
  const includeMonitor = params.includeMonitor ?? true;

  // Layer 1: caller scopes (`<target>:write` > `<target>:read` > `none`),
  // intersected with verified Mode D WAG / gateway token scopes and agent target scopes when present.
  let callerAccess: PdpEffectiveAccessMode = "none";
  if (callerScopeSet.has(`${targetSlug}:write`)) {
    callerAccess = "write";
  } else if (callerScopeSet.has(`${targetSlug}:read`)) {
    callerAccess = "read";
  }

  if (params.modeDScopes) {
    const modeDScopeSet = normalizeScopes(params.modeDScopes);
    let modeDAccess: PdpEffectiveAccessMode = "none";
    if (modeDScopeSet.has(`${targetSlug}:write`)) {
      modeDAccess = "write";
    } else if (modeDScopeSet.has(`${targetSlug}:read`)) {
      modeDAccess = "read";
    } else if (
      modeDScopeSet.has("mcp:tools") ||
      modeDScopeSet.has("mcp:tools:write")
    ) {
      modeDAccess = "write";
    } else if (modeDScopeSet.has("mcp:tools:read")) {
      modeDAccess = "read";
    }

    // Intersect with agent.scopes whenever the agent explicitly specifies MCP/target scopes.
    const NON_TARGET_AGENT_SCOPES = new Set([
      "tos:accept",
      "signup:free_tier",
      "inbox:read",
      "inbox:send",
      "inbox:reply",
      "inbox:draft",
      "org:read",
      "org:write",
      "gateways:read",
      "gateways:write",
      "agents:read",
      "agents:write",
      "wag:write",
      "attest",
      "wag",
    ]);
    const agentTargetScopes = normalizeScopes(agent.scopes ?? []);
    for (const nonTarget of NON_TARGET_AGENT_SCOPES) {
      agentTargetScopes.delete(nonTarget);
    }
    if (agentTargetScopes.size > 0) {
      let agentScopeAccess: PdpEffectiveAccessMode = "none";
      if (agentTargetScopes.has(`${targetSlug}:write`)) {
        agentScopeAccess = "write";
      } else if (agentTargetScopes.has(`${targetSlug}:read`)) {
        agentScopeAccess = "read";
      } else if (
        agentTargetScopes.has("mcp:tools") ||
        agentTargetScopes.has("mcp:tools:write")
      ) {
        agentScopeAccess = "write";
      } else if (agentTargetScopes.has("mcp:tools:read")) {
        agentScopeAccess = "read";
      }
      modeDAccess = minAccessMode(modeDAccess, agentScopeAccess);
    }

    callerAccess = params.hasExplicitCallerScopes
      ? minAccessMode(callerAccess, modeDAccess)
      : modeDAccess;
  }

  if (params.modeDAccessCeiling) {
    callerAccess = minAccessMode(callerAccess, params.modeDAccessCeiling);
  }

  const orgMode: PdpPolicyMode = snapshot.org.mode ?? "enforce";
  const teamMode: PdpPolicyMode = resolveEffectivePolicyMode(
    team?.mode,
    orgMode,
  );
  const applyOrgLayer = includeMonitor || orgMode !== "monitor";
  const applyTeamLayer = includeMonitor || teamMode !== "monitor";

  const targetId = target?.id ?? null;
  const allMatchingRules = snapshot.policy_rules
    .filter((rule) => ruleMatchesContext(rule, agent, targetSlug, targetId))
    .slice()
    .sort((a, b) =>
      a.priority !== b.priority
        ? a.priority - b.priority
        : a.id.localeCompare(b.id),
    );

  const matchingRules = includeMonitor
    ? allMatchingRules
    : allMatchingRules.filter((rule) => {
        const parentMode = rule.scope_type === "team" ? teamMode : orgMode;
        return resolveEffectivePolicyMode(rule.mode, parentMode) !== "monitor";
      });

  // Layer 2: org ceiling.
  let orgMaxAccess: PdpEffectiveAccessMode = applyOrgLayer
    ? snapshot.org.default_max_access
    : "write";
  const deniedTools = new Set<string>(
    applyOrgLayer ? snapshot.org.denied_tools : [],
  );
  const deniedDatabases = new Set<string>(
    applyOrgLayer ? snapshot.org.denied_databases : [],
  );
  const stepupTools = new Set<string>(
    applyOrgLayer ? snapshot.org.stepup_tools : [],
  );
  const allowedToolLists: string[][] = [];
  let requireSignedAgentToken = false;

  for (const rule of matchingRules) {
    if (rule.require_signed_agent_token) {
      requireSignedAgentToken = true;
    }
    for (const tool of rule.denied_tools) {
      deniedTools.add(tool);
    }
    for (const db of rule.denied_databases) {
      deniedDatabases.add(db);
    }
    for (const tool of rule.stepup_tools) {
      stepupTools.add(tool);
    }
    if (rule.allowed_tools !== null) {
      allowedToolLists.push([...rule.allowed_tools]);
    }

    if (rule.scope_type === "org") {
      orgMaxAccess = minAccessMode(orgMaxAccess, rule.max_access);
    }
  }

  // Layer 3: team ceiling (applied for team-owned agents).
  let teamMaxAccess: PdpEffectiveAccessMode = "write";
  if (agent.owner_type === "team") {
    if (!team) {
      teamMaxAccess = "none";
    } else {
      if (applyTeamLayer) {
        teamMaxAccess = team.max_access;
        for (const tool of team.denied_tools) {
          deniedTools.add(tool);
        }
      }
      for (const rule of matchingRules) {
        if (rule.scope_type === "team") {
          teamMaxAccess = minAccessMode(teamMaxAccess, rule.max_access);
        }
      }
    }
  }

  // Layer 4: agent-specific policy rules.
  let agentMaxAccess: PdpEffectiveAccessMode = "write";
  for (const rule of matchingRules) {
    if (rule.scope_type === "agent") {
      agentMaxAccess = minAccessMode(agentMaxAccess, rule.max_access);
    }
  }

  const effectiveMode = minAccessMode(
    callerAccess,
    orgMaxAccess,
    teamMaxAccess,
    agentMaxAccess,
  );

  const filterSqlLayer = (
    sqlPolicy: PdpSqlPolicy | undefined,
    parentMode: PdpPolicyMode,
  ): PdpSqlPolicy | undefined => {
    if (!sqlPolicy) {
      return undefined;
    }
    if (
      !includeMonitor &&
      resolveEffectivePolicyMode(sqlPolicy.mode, parentMode) === "monitor"
    ) {
      return undefined;
    }
    return sqlPolicy;
  };

  const filterArgRules = (
    rules: readonly PdpArgumentRule[] | undefined,
    parentMode: PdpPolicyMode,
  ): PdpArgumentRule[] => {
    if (!rules || rules.length === 0) {
      return [];
    }
    if (includeMonitor) {
      return [...rules];
    }
    return rules.filter(
      (r) => resolveEffectivePolicyMode(r.mode, parentMode) !== "monitor",
    );
  };

  // Compose 4-layer SQL policy & argument rules monotonically.
  const sqlPolicyLayers: Array<PdpSqlPolicy | undefined> = [
    filterSqlLayer(snapshot.org.sql_policy, orgMode),
    ...matchingRules
      .filter((r) => r.scope_type === "org")
      .map((r) =>
        filterSqlLayer(
          r.sql_policy,
          resolveEffectivePolicyMode(r.mode, orgMode),
        ),
      ),
    agent.owner_type === "team"
      ? filterSqlLayer(team?.sql_policy, teamMode)
      : undefined,
    ...matchingRules
      .filter((r) => r.scope_type === "team")
      .map((r) =>
        filterSqlLayer(
          r.sql_policy,
          resolveEffectivePolicyMode(r.mode, teamMode),
        ),
      ),
    ...matchingRules
      .filter((r) => r.scope_type === "agent")
      .map((r) =>
        filterSqlLayer(
          r.sql_policy,
          resolveEffectivePolicyMode(r.mode, orgMode),
        ),
      ),
  ];

  const composedSqlPolicy = composeSqlPolicy(
    effectiveMode,
    sqlPolicyLayers,
    deniedDatabases,
  );

  const argumentRules: PdpArgumentRule[] = [
    ...filterArgRules(snapshot.org.argument_rules, orgMode),
    ...(agent.owner_type === "team"
      ? filterArgRules(team?.argument_rules, teamMode)
      : []),
    ...matchingRules.flatMap((r) => {
      const parentMode = r.scope_type === "team" ? teamMode : orgMode;
      return filterArgRules(
        r.argument_rules,
        resolveEffectivePolicyMode(r.mode, parentMode),
      );
    }),
  ];

  const hasExplicitAllowlist = allowedToolLists.length > 0;
  const allowedTools: string[] = [];
  if (effectiveMode !== "none" && target) {
    for (const tool of target.tools) {
      if (matchesAnyToolPattern(deniedTools, tool.tool_name, true)) {
        continue;
      }
      const matchesExplicitAllowlist =
        hasExplicitAllowlist &&
        allowedToolLists.every((patterns) =>
          matchesAnyToolPattern(patterns, tool.tool_name, true),
        );
      if (hasExplicitAllowlist && !matchesExplicitAllowlist) {
        continue;
      }
      if (tool.capability_kind === "sql_query") {
        // SQL query tools remain visible in `read` mode when `read_only` SQL is permitted.
        if (
          effectiveMode === "read" &&
          composedSqlPolicy.allowedStatementClasses.has("read_only")
        ) {
          allowedTools.push(tool.tool_name);
        } else if (
          effectiveMode === "write" &&
          composedSqlPolicy.allowedStatementClasses.size > 0
        ) {
          allowedTools.push(tool.tool_name);
        }
        continue;
      }
      // Explicitly allowlisted tools remain accessible even in `read` mode when
      // an upstream server mis-annotates read/search tools as write/destructive
      // (while `denied_tools`, `stepup_tools`, `sql_policy`, and `argument_rules`
      // remain strictly enforced).
      if (matchesExplicitAllowlist) {
        allowedTools.push(tool.tool_name);
        continue;
      }
      const toolAccess = classifySnapshotTool(tool);
      if (ACCESS_RANK[toolAccess] <= ACCESS_RANK[effectiveMode]) {
        allowedTools.push(tool.tool_name);
      }
    }
  }

  const resolvedStepupTools = new Set<string>(stepupTools);
  if (target) {
    for (const tool of target.tools) {
      if (matchesAnyToolPattern(stepupTools, tool.tool_name, true)) {
        resolvedStepupTools.add(tool.tool_name);
      }
    }
  }

  return {
    effectiveMode,
    allowedTools,
    deniedDatabases: composedSqlPolicy.deniedDatabases,
    stepupTools: [...resolvedStepupTools].sort(),
    requireSignedAgentToken,
    composedSqlPolicy,
    argumentRules,
  };
}

function isStepupApproved(params: {
  stepupToken: VerifiedStepupTokenSignal | null | undefined;
  callerSub: string;
  agentId: string;
  targetSlug: string;
  requestedTool: string | null;
  argsHash?: string | null;
  stepupTools: readonly string[];
  requiresToolStepup: boolean;
}): boolean {
  const token = params.stepupToken;
  if (!token || !token.present || !token.valid) {
    return false;
  }
  if (
    token.callerSub !== undefined &&
    token.callerSub !== null &&
    token.callerSub !== params.callerSub
  ) {
    return false;
  }
  if (
    token.agentId !== undefined &&
    token.agentId !== null &&
    token.agentId !== params.agentId
  ) {
    return false;
  }
  if (
    token.targetSlug !== undefined &&
    token.targetSlug !== null &&
    token.targetSlug !== params.targetSlug
  ) {
    return false;
  }

  // If the step-up token is bound to a specific SHA-256 args_hash, verify exact match fail-closed.
  const tokenArgsHash = normalizeArgsHash(token.argsHash);
  if (token.argsHash !== undefined && token.argsHash !== null) {
    const requestArgsHash = normalizeArgsHash(params.argsHash);
    if (!tokenArgsHash || !requestArgsHash || tokenArgsHash !== requestArgsHash) {
      return false;
    }
  }

  const approvedTools = token.tools ?? [];
  if (params.requestedTool) {
    if (
      params.requiresToolStepup ||
      matchesAnyToolPattern(params.stepupTools, params.requestedTool, true)
    ) {
      return approvedTools.includes(params.requestedTool);
    }
    return approvedTools.length > 0;
  }

  return approvedTools.length > 0;
}

function extractSqlStringArg(
  toolObj: PdpSnapshotTargetTool,
  args: Record<string, unknown> | null | undefined,
): string | null {
  if (!args || typeof args !== "object") {
    return null;
  }
  if (toolObj.sql_arg_path) {
    const val = readArgPath(args, toolObj.sql_arg_path);
    return typeof val === "string" && val.trim().length > 0 ? val : null;
  }
  for (const key of FALLBACK_SQL_ARG_PATHS) {
    const val = readArgPath(args, key);
    if (typeof val === "string" && val.trim().length > 0) {
      return val;
    }
  }
  return null;
}

function extractDatabaseArg(
  toolObj: PdpSnapshotTargetTool,
  args: Record<string, unknown> | null | undefined,
): string | null {
  if (!args || typeof args !== "object" || !toolObj.database_arg_path) {
    return null;
  }
  const val = readArgPath(args, toolObj.database_arg_path);
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : null;
}

/**
 * Pure, fail-closed policy evaluation function shared between Hosted PDP
 * (`apps/broker-api`), In-VPC Sidecar (`packages/gateway-sidecar`), and `arctl router`.
 */
export function evaluatePolicy(
  input: EvaluatePolicyInput,
): EvaluatePolicyResult {
  const decisionId =
    input.decisionId?.trim() || `dec_${globalThis.crypto.randomUUID()}`;
  const explicitCallerSub = input.callerSub.trim();
  const targetSlug = input.targetSlug.trim();
  const requestedTool = input.requestedTool?.trim() || null;
  const policyVersion = input.snapshot.org.policy_version ?? null;
  const modeDToken = input.modeDToken ?? null;
  const externalIss = modeDToken?.externalIss?.trim() || null;
  const externalSub = modeDToken?.externalSub?.trim() || null;

  // 0. Validate Mode D (`mode_d_wag`) signal before identity resolution.
  if (modeDToken?.present && !modeDToken.valid) {
    return buildDenyResult({
      decisionId,
      reasonCode: modeDToken.errorCode?.trim() || "invalid_wag_token",
      agentId: null,
      agentStatus: null,
      ownerType: null,
      humanSub: explicitCallerSub,
      stewardSub: null,
      stewardHumanId: null,
      propagationMode: "mode_d_wag",
      policyVersion,
      externalIss,
      externalSub,
    });
  }

  if (
    modeDToken?.present &&
    modeDToken.valid &&
    modeDToken.orgId &&
    modeDToken.orgId !== input.snapshot.org.id
  ) {
    return buildDenyResult({
      decisionId,
      reasonCode: "wag_org_mismatch",
      agentId: modeDToken.agentId?.trim() || null,
      agentStatus: null,
      ownerType: null,
      humanSub: explicitCallerSub,
      stewardSub: null,
      stewardHumanId: null,
      propagationMode: "mode_d_wag",
      policyVersion,
      externalIss,
      externalSub,
    });
  }

  if (!explicitCallerSub && !modeDToken?.present) {
    return buildDenyResult({
      decisionId,
      reasonCode: "missing_human_identity",
      agentId: null,
      agentStatus: null,
      ownerType: null,
      humanSub: "",
      stewardSub: null,
      stewardHumanId: null,
      propagationMode: "none",
      policyVersion,
    });
  }

  // 1. Validate Mode C X-Agent-Token verification result before resolving identity.
  const agentToken = input.agentToken ?? null;
  if (agentToken?.present && !agentToken.valid) {
    return buildDenyResult({
      decisionId,
      reasonCode: "invalid_agent_token",
      agentId: null,
      agentStatus: null,
      ownerType: null,
      humanSub: explicitCallerSub,
      stewardSub: null,
      stewardHumanId: null,
      propagationMode: "mode_c",
      policyVersion,
    });
  }

  if (agentToken?.present && agentToken.valid) {
    const tokenAgentId = agentToken.agentId?.trim() || "";
    if (!tokenAgentId) {
      return buildDenyResult({
        decisionId,
        reasonCode: "invalid_agent_token",
        agentId: null,
        agentStatus: null,
        ownerType: null,
        humanSub: explicitCallerSub,
        stewardSub: null,
        stewardHumanId: null,
        propagationMode: "mode_c",
        policyVersion,
      });
    }
    if (agentToken.orgId && agentToken.orgId !== input.snapshot.org.id) {
      return buildDenyResult({
        decisionId,
        reasonCode: "invalid_agent_token",
        agentId: tokenAgentId,
        agentStatus: null,
        ownerType: null,
        humanSub: explicitCallerSub,
        stewardSub: null,
        stewardHumanId: null,
        propagationMode: "mode_c",
        policyVersion,
      });
    }
  }

  // 2. Collect non-empty agent identity candidates across Mode A / B / C / D.
  const modeA = input.modeAAgentId?.trim() || "";
  const modeB = input.modeBAgentId?.trim() || "";
  const headerId = input.headerAgentId?.trim() || "";
  const tokenId =
    agentToken?.present && agentToken.valid
      ? agentToken.agentId?.trim() || ""
      : "";

  const candidates: Array<{ mode: Exclude<PropagationMode, "none">; id: string }> =
    [];
  if (modeA) {
    candidates.push({ mode: "mode_a", id: modeA });
  }
  if (modeB) {
    candidates.push({ mode: "mode_b", id: modeB });
  }
  if (headerId) {
    candidates.push({ mode: "mode_c", id: headerId });
  }
  if (tokenId) {
    candidates.push({ mode: "mode_c", id: tokenId });
  }

  const isModeDActive = Boolean(modeDToken?.present && modeDToken.valid);
  let propagationMode: PropagationMode;
  let agent: PdpSnapshotAgent | null = null;
  let isUnsyncedModeDAgent = false;
  let modeDAccessCeiling: PdpEffectiveAccessMode | null = null;
  let modeDScopes: readonly string[] | null = null;
  let resolvedExternalIss: string | null = externalIss;
  let resolvedExternalSub: string | null = externalSub;

  if (isModeDActive && modeDToken) {
    propagationMode = "mode_d_wag";
    modeDScopes = modeDToken.scopes ?? [];

    if (modeDToken.path === "gateway_access_token") {
      const gwAgentId = modeDToken.agentId?.trim() || "";
      if (!gwAgentId) {
        return buildDenyResult({
          decisionId,
          reasonCode: "invalid_wag_token",
          agentId: null,
          agentStatus: null,
          ownerType: null,
          humanSub: explicitCallerSub,
          stewardSub: modeDToken.stewardSub ?? null,
          stewardHumanId: null,
          propagationMode,
          policyVersion,
          externalIss: resolvedExternalIss,
          externalSub: resolvedExternalSub,
        });
      }

      if (candidates.some((c) => c.id !== gwAgentId)) {
        return buildDenyResult({
          decisionId,
          reasonCode: "agent_identity_mismatch",
          agentId: null,
          agentStatus: null,
          ownerType: null,
          humanSub: explicitCallerSub,
          stewardSub: modeDToken.stewardSub ?? null,
          stewardHumanId: null,
          propagationMode,
          policyVersion,
          externalIss: resolvedExternalIss,
          externalSub: resolvedExternalSub,
        });
      }

      agent =
        input.snapshot.agents.find((entry) => entry.id === gwAgentId) ?? null;
      if (!agent) {
        // Path D1 fail-closed kill-switch: missing or revoked agent blocks immediately.
        return buildDenyResult({
          decisionId,
          reasonCode: "agent_revoked",
          agentId: gwAgentId,
          agentStatus: "revoked",
          ownerType: null,
          humanSub: explicitCallerSub || modeDToken.stewardSub?.trim() || "",
          stewardSub: modeDToken.stewardSub ?? null,
          stewardHumanId: null,
          propagationMode,
          policyVersion,
          externalIss: resolvedExternalIss,
          externalSub: resolvedExternalSub,
        });
      }

      if (!resolvedExternalSub && agent.external_sub) {
        resolvedExternalSub = agent.external_sub;
      }
    } else {
      // Path D2: Direct inbound WAG mapped by `(external_issuer_id, external_sub)`.
      const directAgentId = modeDToken.agentId?.trim() || "";
      agent = directAgentId
        ? (input.snapshot.agents.find((entry) => entry.id === directAgentId) ??
          null)
        : modeDToken.trustedIssuerId && resolvedExternalSub
          ? (input.snapshot.agents.find(
              (entry) =>
                entry.external_issuer_id === modeDToken.trustedIssuerId &&
                entry.external_sub === resolvedExternalSub,
            ) ?? null)
          : null;

      if (candidates.length > 0) {
        if (!agent || candidates.some((c) => c.id !== agent!.id)) {
          return buildDenyResult({
            decisionId,
            reasonCode: "agent_identity_mismatch",
            agentId: null,
            agentStatus: null,
            ownerType: null,
            humanSub: explicitCallerSub,
            stewardSub: modeDToken.stewardSub ?? null,
            stewardHumanId: modeDToken.stewardHumanId ?? null,
            propagationMode,
            policyVersion,
            externalIss: resolvedExternalIss,
            externalSub: resolvedExternalSub,
          });
        }
      }

      if (!agent) {
        if (!modeDToken.autoProvisionAgents) {
          return buildDenyResult({
            decisionId,
            reasonCode: "agent_not_found",
            agentId: null,
            agentStatus: null,
            ownerType: null,
            humanSub: explicitCallerSub || modeDToken.stewardSub?.trim() || "",
            stewardSub: modeDToken.stewardSub ?? null,
            stewardHumanId: modeDToken.stewardHumanId ?? null,
            propagationMode,
            policyVersion,
            externalIss: resolvedExternalIss,
            externalSub: resolvedExternalSub,
          });
        }

        const defaultStewardSub = modeDToken.stewardSub?.trim() || "";
        const defaultStewardHumanId = modeDToken.stewardHumanId?.trim() || "";
        const defaultTeamId = modeDToken.teamId?.trim() || "";
        if (!defaultStewardSub || !defaultStewardHumanId || !defaultTeamId) {
          return buildDenyResult({
            decisionId,
            reasonCode: "missing_accountable_steward",
            agentId: null,
            agentStatus: null,
            ownerType: "team",
            humanSub: explicitCallerSub || defaultStewardSub,
            stewardSub: null,
            stewardHumanId: defaultStewardHumanId || null,
            propagationMode,
            policyVersion,
            externalIss: resolvedExternalIss,
            externalSub: resolvedExternalSub,
          });
        }

        const mappedTeam =
          input.snapshot.teams.find((entry) => entry.id === defaultTeamId) ??
          null;
        if (!mappedTeam) {
          return buildDenyResult({
            decisionId,
            reasonCode: "owner_mismatch",
            agentId: null,
            agentStatus: null,
            ownerType: "team",
            humanSub: explicitCallerSub || defaultStewardSub,
            stewardSub: defaultStewardSub,
            stewardHumanId: defaultStewardHumanId,
            propagationMode,
            policyVersion,
            externalIss: resolvedExternalIss,
            externalSub: resolvedExternalSub,
          });
        }

        // Unseen auto-provisioned Path D2 agent: evaluate in fail-closed read-safe
        // mode under default team + accountable steward + org ceilings until synced.
        isUnsyncedModeDAgent = true;
        modeDAccessCeiling = "read";
        agent = {
          id: "",
          slug: "wag-pending",
          status: "active",
          owner_type: "team",
          human_id: defaultStewardHumanId,
          owner_human_sub: defaultStewardSub,
          org_id: input.snapshot.org.id,
          team_id: mappedTeam.id,
          steward_human_id: defaultStewardHumanId,
          steward_sub: defaultStewardSub,
          allowed_caller_subjects: [],
          scopes: [...(modeDToken.scopes ?? [])],
          external_issuer_id: modeDToken.trustedIssuerId ?? null,
          external_sub: resolvedExternalSub,
        };
      }
    }
  } else {
    if (candidates.length === 0) {
      return buildDenyResult({
        decisionId,
        reasonCode: "missing_agent_identity",
        agentId: null,
        agentStatus: null,
        ownerType: null,
        humanSub: explicitCallerSub,
        stewardSub: null,
        stewardHumanId: null,
        propagationMode: "none",
        policyVersion,
      });
    }

    propagationMode = tokenId
      ? "mode_c"
      : modeA
        ? "mode_a"
        : modeB
          ? "mode_b"
          : "mode_c";

    const distinctIds = new Set(candidates.map((c) => c.id));
    if (distinctIds.size > 1) {
      return buildDenyResult({
        decisionId,
        reasonCode: "agent_identity_mismatch",
        agentId: null,
        agentStatus: null,
        ownerType: null,
        humanSub: explicitCallerSub,
        stewardSub: null,
        stewardHumanId: null,
        propagationMode,
        policyVersion,
      });
    }

    const resolvedAgentId = candidates[0]!.id;

    // 3. Look up agent and verify active status.
    agent =
      input.snapshot.agents.find((entry) => entry.id === resolvedAgentId) ??
      null;

    if (!agent) {
      return buildDenyResult({
        decisionId,
        reasonCode: "agent_not_found",
        agentId: resolvedAgentId,
        agentStatus: null,
        ownerType: null,
        humanSub: explicitCallerSub,
        stewardSub: null,
        stewardHumanId: null,
        propagationMode,
        policyVersion,
      });
    }
  }

  const publicAgentId: string | null = isUnsyncedModeDAgent ? null : agent.id;
  const resolvedAgent = agent;

  const callerSub =
    explicitCallerSub ||
    (resolvedAgent.owner_type === "human"
      ? resolvedAgent.owner_human_sub
      : (resolvedAgent.steward_sub?.trim() ||
          modeDToken?.stewardSub?.trim() ||
          ""));

  if (agentToken?.present && agentToken.valid) {
    if (agentToken.ownerType && agentToken.ownerType !== resolvedAgent.owner_type) {
      return buildDenyResult({
        decisionId,
        reasonCode: "invalid_agent_token",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub: resolvedAgent.steward_sub ?? null,
        stewardHumanId: resolvedAgent.steward_human_id ?? null,
        propagationMode,
        policyVersion,
        externalIss: resolvedExternalIss,
        externalSub: resolvedExternalSub,
      });
    }
    if (
      agentToken.stewardSub &&
      resolvedAgent.steward_sub &&
      agentToken.stewardSub !== resolvedAgent.steward_sub
    ) {
      return buildDenyResult({
        decisionId,
        reasonCode: "invalid_agent_token",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub: resolvedAgent.steward_sub,
        stewardHumanId: resolvedAgent.steward_human_id ?? null,
        propagationMode,
        policyVersion,
        externalIss: resolvedExternalIss,
        externalSub: resolvedExternalSub,
      });
    }
  }

  if (resolvedAgent.status === "suspended") {
    return buildDenyResult({
      decisionId,
      reasonCode: "agent_suspended",
      agentId: publicAgentId,
      agentStatus: resolvedAgent.status,
      ownerType: resolvedAgent.owner_type,
      humanSub: callerSub,
      stewardSub:
        resolvedAgent.owner_type === "human"
          ? resolvedAgent.owner_human_sub
          : (resolvedAgent.steward_sub ?? null),
      stewardHumanId:
        resolvedAgent.owner_type === "human"
          ? resolvedAgent.human_id
          : (resolvedAgent.steward_human_id ?? null),
      propagationMode,
      policyVersion,
      externalIss: resolvedExternalIss,
      externalSub: resolvedExternalSub,
    });
  }

  if (resolvedAgent.status !== "active") {
    return buildDenyResult({
      decisionId,
      reasonCode: "agent_revoked",
      agentId: publicAgentId,
      agentStatus: resolvedAgent.status,
      ownerType: resolvedAgent.owner_type,
      humanSub: callerSub,
      stewardSub:
        resolvedAgent.owner_type === "human"
          ? resolvedAgent.owner_human_sub
          : (resolvedAgent.steward_sub ?? null),
      stewardHumanId:
        resolvedAgent.owner_type === "human"
          ? resolvedAgent.human_id
          : (resolvedAgent.steward_human_id ?? null),
      propagationMode,
      policyVersion,
      externalIss: resolvedExternalIss,
      externalSub: resolvedExternalSub,
    });
  }

  // 4. Human-owned vs Team-owned caller authorization.
  let stewardSub: string | null = null;
  let stewardHumanId: string | null = null;
  let team: PdpSnapshotTeam | null = null;

  if (resolvedAgent.owner_type === "human") {
    stewardSub = resolvedAgent.owner_human_sub;
    stewardHumanId = resolvedAgent.human_id;
    if (
      !resolvedAgent.owner_human_sub ||
      callerSub !== resolvedAgent.owner_human_sub
    ) {
      return buildDenyResult({
        decisionId,
        reasonCode: "owner_mismatch",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub,
        stewardHumanId,
        propagationMode,
        policyVersion,
        externalIss: resolvedExternalIss,
        externalSub: resolvedExternalSub,
      });
    }
  } else {
    if (
      resolvedAgent.org_id !== input.snapshot.org.id ||
      !resolvedAgent.team_id ||
      !resolvedAgent.steward_human_id ||
      !resolvedAgent.steward_sub?.trim()
    ) {
      return buildDenyResult({
        decisionId,
        reasonCode: "missing_accountable_steward",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub: null,
        stewardHumanId: resolvedAgent.steward_human_id ?? null,
        propagationMode,
        policyVersion,
        externalIss: resolvedExternalIss,
        externalSub: resolvedExternalSub,
      });
    }

    stewardSub = resolvedAgent.steward_sub.trim();
    stewardHumanId = resolvedAgent.steward_human_id;
    team =
      input.snapshot.teams.find((entry) => entry.id === resolvedAgent.team_id) ??
      null;

    if (!team) {
      return buildDenyResult({
        decisionId,
        reasonCode: "owner_mismatch",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub,
        stewardHumanId,
        propagationMode,
        policyVersion,
        externalIss: resolvedExternalIss,
        externalSub: resolvedExternalSub,
      });
    }

    const callerAuthorized =
      (isModeDActive && (!explicitCallerSub || callerSub === stewardSub)) ||
      resolvedAgent.allowed_caller_subjects.includes(callerSub) ||
      resolvedAgent.allowed_caller_subjects.includes("*") ||
      team.member_subs.includes(callerSub);

    if (!callerAuthorized) {
      return buildDenyResult({
        decisionId,
        reasonCode: "owner_mismatch",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub,
        stewardHumanId,
        propagationMode,
        policyVersion,
        externalIss: resolvedExternalIss,
        externalSub: resolvedExternalSub,
      });
    }
  }

  // 5. Evaluate 4-layer permission intersection across all org targets + requested target.
  const callerScopeSet = normalizeScopes(input.callerScopes);
  const hasExplicitCallerScopes = callerScopeSet.size > 0;
  const targetsBySlug = new Map<string, PdpSnapshotTarget>();
  for (const t of input.snapshot.targets) {
    targetsBySlug.set(t.slug, t);
  }

  const requestedTargetObj = targetSlug
    ? (targetsBySlug.get(targetSlug) ?? null)
    : null;

  const finalizeResult = (res: EvaluatePolicyResult): EvaluatePolicyResult => {
    const out: EvaluatePolicyResult = isUnsyncedModeDAgent
      ? { ...res, agent_id: null }
      : { ...res };
    if (resolvedExternalIss) {
      out.external_iss = resolvedExternalIss;
    }
    if (resolvedExternalSub) {
      out.external_sub = resolvedExternalSub;
    }
    return out;
  };

  const evaluatePolicyPass = (includeMonitor: boolean): EvaluatePolicyResult => {
    const allowedToolsByTarget: Record<string, string[]> = {};
    for (const t of input.snapshot.targets) {
      const res = evaluateTargetPermissions({
        snapshot: input.snapshot,
        agent: resolvedAgent,
        team,
        callerScopeSet,
        hasExplicitCallerScopes,
        modeDScopes,
        modeDAccessCeiling,
        targetSlug: t.slug,
        target: t,
        includeMonitor,
      });
      allowedToolsByTarget[t.slug] = res.allowedTools;
    }

    const requestedEval = evaluateTargetPermissions({
      snapshot: input.snapshot,
      agent: resolvedAgent,
      team,
      callerScopeSet,
      hasExplicitCallerScopes,
      modeDScopes,
      modeDAccessCeiling,
      targetSlug,
      target: requestedTargetObj,
      includeMonitor,
    });

    if (targetSlug && !(targetSlug in allowedToolsByTarget)) {
      allowedToolsByTarget[targetSlug] = requestedEval.allowedTools;
    }

    // Enforce signed agent token requirement if any active policy rule sets it.
    // Mode D verified ES256 tokens (`ar-gw-access+jwt` / `oauth-wag+jwt`) satisfy
    // cryptographic agent authentication alongside Mode C `X-Agent-Token`.
    const hasCryptographicAgentAuth =
      (agentToken?.present === true && agentToken.valid === true) ||
      isModeDActive;
    if (requestedEval.requireSignedAgentToken && !hasCryptographicAgentAuth) {
      return buildDenyResult({
        decisionId,
        reasonCode: "signed_agent_token_required",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub,
        stewardHumanId,
        propagationMode,
        policyVersion,
        effectiveMode: "none",
        allowedTools: [],
        allowedToolsByTarget: {},
        deniedDatabases: requestedEval.deniedDatabases,
        stepupTools: requestedEval.stepupTools,
        stepupApproved: false,
      });
    }

    if (!requestedTargetObj) {
      return buildDenyResult({
        decisionId,
        reasonCode: "target_not_found",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub,
        stewardHumanId,
        propagationMode,
        policyVersion,
        effectiveMode: "none",
        allowedTools: [],
        allowedToolsByTarget,
        deniedDatabases: requestedEval.deniedDatabases,
        stepupTools: requestedEval.stepupTools,
        stepupApproved: false,
      });
    }

    if (requestedEval.effectiveMode === "none") {
      return buildDenyResult({
        decisionId,
        reasonCode: "insufficient_access",
        agentId: publicAgentId,
        agentStatus: resolvedAgent.status,
        ownerType: resolvedAgent.owner_type,
        humanSub: callerSub,
        stewardSub,
        stewardHumanId,
        propagationMode,
        policyVersion,
        effectiveMode: "none",
        allowedTools: [],
        allowedToolsByTarget,
        deniedDatabases: requestedEval.deniedDatabases,
        stepupTools: requestedEval.stepupTools,
        stepupApproved: false,
      });
    }

    let sqlInspectionMeta: PdpSqlInspectionResult | null = null;
    let matchedRuleId: string | null = null;
    let stepupApproved = isStepupApproved({
      stepupToken: input.stepupToken,
      callerSub,
      agentId: resolvedAgent.id,
      targetSlug,
      requestedTool,
      argsHash: input.argsHash,
      stepupTools: requestedEval.stepupTools,
      requiresToolStepup: false,
    });

    if (requestedTool) {
      if (!requestedEval.allowedTools.includes(requestedTool)) {
        return buildDenyResult({
          decisionId,
          reasonCode: "tool_not_allowed",
          agentId: publicAgentId,
          agentStatus: resolvedAgent.status,
          ownerType: resolvedAgent.owner_type,
          humanSub: callerSub,
          stewardSub,
          stewardHumanId,
          propagationMode,
          policyVersion,
          effectiveMode: requestedEval.effectiveMode,
          allowedTools: requestedEval.allowedTools,
          allowedToolsByTarget,
          deniedDatabases: requestedEval.deniedDatabases,
          stepupTools: requestedEval.stepupTools,
          stepupApproved,
        });
      }

      const toolObj =
        requestedTargetObj.tools.find((t) => t.tool_name === requestedTool) ??
        null;

      let sqlStepupSummary: string | null = null;

      // 6. SQL & Database-Object Inspection (`sql_query` tools)
      if (toolObj?.capability_kind === "sql_query") {
        const sqlText = extractSqlStringArg(
          toolObj,
          input.requestedToolArguments,
        );
        if (!sqlText) {
          return buildDenyResult({
            decisionId,
            reasonCode: "sql_argument_missing",
            agentId: publicAgentId,
            agentStatus: resolvedAgent.status,
            ownerType: resolvedAgent.owner_type,
            humanSub: callerSub,
            stewardSub,
            stewardHumanId,
            propagationMode,
            policyVersion,
            effectiveMode: requestedEval.effectiveMode,
            allowedTools: requestedEval.allowedTools,
            allowedToolsByTarget,
            deniedDatabases: requestedEval.deniedDatabases,
            stepupTools: requestedEval.stepupTools,
            stepupApproved,
          });
        }

        const sqlPolicy = requestedEval.composedSqlPolicy;
        const defaultDatabase = extractDatabaseArg(
          toolObj,
          input.requestedToolArguments,
        );
        const sqlResult = inspectSqlQuery(sqlText, {
          defaultDatabase,
          dialect: sqlPolicy.dialect,
        });
        sqlInspectionMeta = {
          statement_class: sqlResult.statement_class,
          referenced_databases: sqlResult.referenced_databases,
          referenced_tables: sqlResult.referenced_tables,
          referenced_columns: sqlResult.referenced_columns,
          has_wildcard_select: sqlResult.has_wildcard_select,
          has_where_clause: sqlResult.has_where_clause,
          has_limit_clause: sqlResult.has_limit_clause,
          dialect: sqlResult.dialect,
        };

        const denyWithSql = (reasonCode: string): EvaluatePolicyResult =>
          buildDenyResult({
            decisionId,
            reasonCode,
            agentId: publicAgentId,
            agentStatus: resolvedAgent.status,
            ownerType: resolvedAgent.owner_type,
            humanSub: callerSub,
            stewardSub,
            stewardHumanId,
            propagationMode,
            policyVersion,
            effectiveMode: requestedEval.effectiveMode,
            allowedTools: requestedEval.allowedTools,
            allowedToolsByTarget,
            deniedDatabases: requestedEval.deniedDatabases,
            stepupTools: requestedEval.stepupTools,
            stepupApproved,
            sqlInspection: sqlInspectionMeta,
          });

        if (sqlResult.statement_class === "multi_statement") {
          return denyWithSql("sql_multi_statement_denied");
        }

        if (
          sqlResult.statement_class === "ambiguous" &&
          sqlPolicy.onAmbiguous === "deny"
        ) {
          return denyWithSql("sql_ambiguous_denied");
        }

        for (const db of sqlResult.referenced_databases) {
          if (sqlPolicy.deniedDatabases.some((pat) => matchSqlGlob(pat, db))) {
            return denyWithSql("sql_database_denied");
          }
          for (const allowedList of sqlPolicy.allowedDatabaseLists) {
            if (!allowedList.some((pat) => matchSqlGlob(pat, db))) {
              return denyWithSql("sql_database_denied");
            }
          }
        }
        if (
          sqlPolicy.allowedDatabaseLists.length > 0 &&
          sqlResult.referenced_databases.length === 0
        ) {
          return denyWithSql("sql_database_denied");
        }

        for (const tableRef of sqlResult.tables) {
          if (
            sqlPolicy.deniedTables.some((pat) => matchSqlTableRef(pat, tableRef))
          ) {
            return denyWithSql("sql_table_denied");
          }
          for (const allowedList of sqlPolicy.allowedTableLists) {
            if (!allowedList.some((pat) => matchSqlTableRef(pat, tableRef))) {
              return denyWithSql("sql_table_denied");
            }
          }
        }

        if (sqlPolicy.deniedColumns.length > 0) {
          if (sqlResult.has_wildcard_select) {
            return denyWithSql("sql_denied_column");
          }
          for (const col of sqlResult.referenced_columns) {
            if (
              sqlPolicy.deniedColumns.some((pat) =>
                matchSqlColumnRef(pat, col, sqlResult.tables),
              )
            ) {
              return denyWithSql("sql_denied_column");
            }
          }
        }

        if (sqlPolicy.requireWhereOnWrite && sqlResult.has_write_without_where) {
          return denyWithSql("sql_where_required");
        }

        if (
          sqlPolicy.requireLimitOnSelect &&
          sqlResult.has_select_without_limit
        ) {
          return denyWithSql("sql_limit_required");
        }

        if (
          sqlResult.statement_class !== "ambiguous" &&
          !sqlPolicy.allowedStatementClasses.has(sqlResult.statement_class)
        ) {
          return denyWithSql("sql_statement_denied");
        }

        if (
          sqlResult.statement_class === "ambiguous" &&
          sqlPolicy.onAmbiguous === "stepup"
        ) {
          sqlStepupSummary =
            "SQL query requires step-up approval (ambiguous statement)";
        } else if (
          sqlResult.statement_class !== "ambiguous" &&
          sqlPolicy.stepupStatementClasses.has(sqlResult.statement_class)
        ) {
          const targetLabel = sqlResult.referenced_tables[0] ?? targetSlug;
          sqlStepupSummary = `SQL ${sqlResult.statement_class} on ${targetLabel}`;
        } else if (
          sqlResult.tables.some((ref) =>
            sqlPolicy.stepupTables.some((pat) => matchSqlTableRef(pat, ref)),
          )
        ) {
          const targetLabel = sqlResult.referenced_tables[0] ?? targetSlug;
          sqlStepupSummary = `SQL access on protected table ${targetLabel}`;
        }
      } else if (toolObj?.database_arg_path) {
        // Enforce database-level allowlist/denylist on non-SQL metadata/schema tools
        // (e.g. `list_tables({ database: "system" })`).
        const sqlPolicy = requestedEval.composedSqlPolicy;
        if (
          sqlPolicy.deniedDatabases.length > 0 ||
          sqlPolicy.allowedDatabaseLists.length > 0
        ) {
          const targetDb = extractDatabaseArg(
            toolObj,
            input.requestedToolArguments,
          );
          const denyDb = (reasonCode: string): EvaluatePolicyResult =>
            buildDenyResult({
              decisionId,
              reasonCode,
              agentId: publicAgentId,
              agentStatus: resolvedAgent.status,
              ownerType: resolvedAgent.owner_type,
              humanSub: callerSub,
              stewardSub,
              stewardHumanId,
              propagationMode,
              policyVersion,
              effectiveMode: requestedEval.effectiveMode,
              allowedTools: requestedEval.allowedTools,
              allowedToolsByTarget,
              deniedDatabases: requestedEval.deniedDatabases,
              stepupTools: requestedEval.stepupTools,
              stepupApproved,
            });

          if (targetDb !== null) {
            if (
              sqlPolicy.deniedDatabases.some((pat) =>
                matchSqlGlob(pat, targetDb),
              )
            ) {
              return denyDb("sql_database_denied");
            }
            for (const allowedList of sqlPolicy.allowedDatabaseLists) {
              if (!allowedList.some((pat) => matchSqlGlob(pat, targetDb))) {
                return denyDb("sql_database_denied");
              }
            }
          } else if (sqlPolicy.allowedDatabaseLists.length > 0) {
            return denyDb("sql_database_denied");
          }
        }
      }

      // 7. Generic Declarative Argument Rules (`deny` -> `allow_only` -> `stepup`)
      const argOutcome = evaluateArgumentRules({
        rules: requestedEval.argumentRules,
        requestedTool,
        args: input.requestedToolArguments,
      });

      if (argOutcome.decision === "deny") {
        return buildDenyResult({
          decisionId,
          reasonCode: argOutcome.reason_code,
          agentId: publicAgentId,
          agentStatus: resolvedAgent.status,
          ownerType: resolvedAgent.owner_type,
          humanSub: callerSub,
          stewardSub,
          stewardHumanId,
          propagationMode,
          policyVersion,
          effectiveMode: requestedEval.effectiveMode,
          allowedTools: requestedEval.allowedTools,
          allowedToolsByTarget,
          deniedDatabases: requestedEval.deniedDatabases,
          stepupTools: requestedEval.stepupTools,
          stepupApproved,
          matchedRuleId: argOutcome.matched_rule_id,
          sqlInspection: sqlInspectionMeta,
        });
      }

      // 8. Combined Step-up Gate (`stepup_tools`, `sql_policy`, `argument_rules`)
      const requiresToolStepup =
        matchesAnyToolPattern(requestedEval.stepupTools, requestedTool, true) ||
        sqlStepupSummary !== null ||
        argOutcome.decision === "stepup";

      if (requiresToolStepup) {
        stepupApproved = isStepupApproved({
          stepupToken: input.stepupToken,
          callerSub,
          agentId: resolvedAgent.id,
          targetSlug,
          requestedTool,
          argsHash: input.argsHash,
          stepupTools: requestedEval.stepupTools,
          requiresToolStepup: true,
        });

        if (!stepupApproved) {
          const stepupRuleId =
            argOutcome.decision === "stepup"
              ? argOutcome.matched_rule_id
              : null;
          const summary =
            argOutcome.decision === "stepup"
              ? argOutcome.summary
              : sqlStepupSummary ??
                `Step-up approval required for tool '${requestedTool}' on '${targetSlug}'`;

          return buildDenyResult({
            decisionId,
            reasonCode: "stepup_required",
            agentId: publicAgentId,
            agentStatus: resolvedAgent.status,
            ownerType: resolvedAgent.owner_type,
            humanSub: callerSub,
            stewardSub,
            stewardHumanId,
            propagationMode,
            policyVersion,
            effectiveMode: requestedEval.effectiveMode,
            allowedTools: requestedEval.allowedTools,
            allowedToolsByTarget,
            deniedDatabases: requestedEval.deniedDatabases,
            stepupTools: requestedEval.stepupTools,
            stepupApproved: false,
            matchedRuleId: stepupRuleId,
            sqlInspection: sqlInspectionMeta,
            stepupContext: {
              summary,
              matched_rule_id: stepupRuleId,
            },
          });
        }
      }

      if (argOutcome.decision === "stepup") {
        matchedRuleId = argOutcome.matched_rule_id;
      }
    }

    const allowResult: EvaluatePolicyResult = {
      decision: "allow",
      status_code: 200,
      reason_code: "allowed",
      decision_id: decisionId,
      agent_id: publicAgentId,
      agent_status: resolvedAgent.status,
      owner_type: resolvedAgent.owner_type,
      human_sub: callerSub,
      steward_sub: stewardSub,
      steward_human_id: stewardHumanId,
      propagation_mode: propagationMode,
      effective_mode: requestedEval.effectiveMode,
      allowed_tools: requestedEval.allowedTools,
      allowed_tools_by_target: allowedToolsByTarget,
      denied_databases: requestedEval.deniedDatabases,
      stepup_tools: requestedEval.stepupTools,
      stepup_approved: stepupApproved,
      policy_version: policyVersion,
    };
    if (matchedRuleId !== null) {
      allowResult.matched_rule_id = matchedRuleId;
    }
    if (sqlInspectionMeta !== null) {
      allowResult.sql_inspection = sqlInspectionMeta;
    }
    return allowResult;
  };

  const hasMonitor = hasAnyMonitorPolicy({
    snapshot: input.snapshot,
    agent: resolvedAgent,
    team,
    targetSlug,
    targetId: requestedTargetObj?.id ?? null,
  });

  if (!hasMonitor) {
    return finalizeResult(evaluatePolicyPass(true));
  }

  const enforceResult = finalizeResult(evaluatePolicyPass(false));
  if (enforceResult.decision === "deny") {
    return enforceResult;
  }

  const fullResult = finalizeResult(evaluatePolicyPass(true));
  if (fullResult.decision === "allow") {
    return fullResult;
  }

  // Shadow mode (`mode: "monitor"`): emit structured `would_deny` / `monitor_would_deny`
  // metadata while allowing execution through.
  const shadowAllow: EvaluatePolicyResult = {
    ...enforceResult,
    decision: "allow",
    status_code: 200,
    reason_code: "monitor_would_deny",
    would_deny: true,
    monitor_would_deny: true,
    shadow_reason_code: fullResult.reason_code,
  };
  if (fullResult.matched_rule_id !== undefined) {
    shadowAllow.matched_rule_id = fullResult.matched_rule_id;
  }
  if (fullResult.sql_inspection !== undefined) {
    shadowAllow.sql_inspection = fullResult.sql_inspection;
  }
  if (fullResult.stepup_context !== undefined) {
    shadowAllow.stepup_context = fullResult.stepup_context;
  }
  return finalizeResult(shadowAllow);
}

/** Projects an evaluation result into the `extAuthz` metadata JSON contract. */
export function toExtAuthzMetadata(
  result: EvaluatePolicyResult,
): PdpExtAuthzMetadata {
  const metadata: PdpExtAuthzMetadata = {
    decision_id: result.decision_id,
    reason_code: result.reason_code,
    agent_id: result.agent_id,
    agent_status: result.agent_status,
    owner_type: result.owner_type,
    human_sub: result.human_sub,
    steward_sub: result.steward_sub,
    effective_mode: result.effective_mode,
    allowed_tools: result.allowed_tools,
    allowed_tools_by_target: result.allowed_tools_by_target,
    denied_databases: result.denied_databases,
    stepup_tools: result.stepup_tools,
    stepup_approved: result.stepup_approved,
    policy_version: result.policy_version,
  };
  if (result.matched_rule_id !== undefined) {
    metadata.matched_rule_id = result.matched_rule_id;
  }
  if (result.sql_inspection !== undefined) {
    metadata.sql_inspection = result.sql_inspection;
  }
  if (result.stepup_context !== undefined) {
    metadata.stepup_context = result.stepup_context;
  }
  if (result.would_deny !== undefined) {
    metadata.would_deny = result.would_deny;
  }
  if (result.monitor_would_deny !== undefined) {
    metadata.monitor_would_deny = result.monitor_would_deny;
  }
  if (result.shadow_reason_code !== undefined) {
    metadata.shadow_reason_code = result.shadow_reason_code;
  }
  if (result.external_iss !== undefined) {
    metadata.external_iss = result.external_iss;
  }
  if (result.external_sub !== undefined) {
    metadata.external_sub = result.external_sub;
  }
  return metadata;
}

/** Projects an evaluation result into the gateway-agnostic JSON contract. */
export function toEvaluateResponse(
  result: EvaluatePolicyResult,
): PdpEvaluateResponse {
  return {
    ...toExtAuthzMetadata(result),
    decision: result.decision,
    propagation_mode: result.propagation_mode,
  };
}

/** Builds downstream attribution headers propagated by `extAuthz`. */
export function buildExtAuthzHeaders(
  result: EvaluatePolicyResult,
): Record<string, string> {
  const headers: Record<string, string> = {
    "x-ar-decision-id": result.decision_id,
  };
  if (result.agent_id) {
    headers["x-ar-agent-id"] = result.agent_id;
  }
  if (result.human_sub) {
    headers["x-ar-human-sub"] = result.human_sub;
  }
  if (result.steward_sub) {
    headers["x-ar-steward-sub"] = result.steward_sub;
  }
  if (result.external_iss) {
    headers["x-ar-external-iss"] = result.external_iss;
  }
  if (result.external_sub) {
    headers["x-ar-external-sub"] = result.external_sub;
  }
  if (result.monitor_would_deny) {
    headers["x-ar-monitor-would-deny"] = "true";
    if (result.shadow_reason_code) {
      headers["x-ar-shadow-reason"] = result.shadow_reason_code;
    }
  }
  return headers;
}

/**
 * Shared evaluation pipeline for both HTTP `/v1/ext-authz/check` and Envoy v3
 * gRPC `Authorization/Check`.
 */
export async function evaluateExtAuthzSignals(params: {
  snapshot: PdpSnapshotPayload;
  signals: ExtAuthzRequestSignals;
  jwksVerifier: ExtAuthzTokenVerifier;
}): Promise<{
  result: EvaluatePolicyResult;
  targetSlug: string;
  requestedTool: string | null;
}> {
  const { snapshot, signals, jwksVerifier } = params;
  const parsedModeA = parseModeAAgentPath(signals.originalPath);
  const modeAAgentId = parsedModeA?.agentId ?? null;
  const targetSlug = signals.targetSlug || parsedModeA?.targetSlug || "";
  const requestedTool = signals.requestedTool?.trim() || null;
  const hasOtherAgentSignal = Boolean(
    modeAAgentId ||
      signals.modeBCandidates.length > 0 ||
      signals.headerAgentId ||
      signals.rawAgentToken?.trim(),
  );

  const [agentToken, stepupToken, modeDToken, computedArgsHash] =
    await Promise.all([
      jwksVerifier.verifyAgentTokenSignal(signals.rawAgentToken),
      jwksVerifier.verifyStepupTokenSignal(signals.rawStepupToken),
      jwksVerifier.verifyModeDTokenSignal && signals.rawAuthorizationToken
        ? jwksVerifier.verifyModeDTokenSignal({
            rawToken: signals.rawAuthorizationToken,
            snapshot,
            hasOtherAgentSignal,
            hasHumanSub: Boolean(signals.callerSub.trim()),
            explicitAuthorizationToken: signals.explicitAuthorizationToken,
            gatewayResourceUri: signals.gatewayResourceUri ?? null,
          })
        : Promise.resolve(null),
      signals.argsHash
        ? Promise.resolve(signals.argsHash)
        : signals.requestedToolArguments
          ? computeToolArgsHash(signals.requestedToolArguments)
          : Promise.resolve(null),
    ]);

  let result: EvaluatePolicyResult;
  if (signals.modeBCandidates.length > 1) {
    result = buildDenyResult({
      decisionId: `dec_${globalThis.crypto.randomUUID()}`,
      reasonCode: "agent_identity_mismatch",
      agentId: null,
      agentStatus: null,
      ownerType: null,
      humanSub: signals.callerSub.trim(),
      stewardSub: null,
      stewardHumanId: null,
      propagationMode: "mode_b",
      policyVersion: snapshot.org.policy_version ?? null,
    });
  } else {
    result = evaluatePolicy({
      snapshot,
      callerSub: signals.callerSub,
      callerScopes: signals.callerScopes,
      targetSlug,
      requestedTool,
      requestedToolArguments: signals.requestedToolArguments ?? null,
      argsHash: computedArgsHash,
      modeAAgentId,
      modeBAgentId: signals.modeBCandidates[0] ?? null,
      headerAgentId: signals.headerAgentId,
      agentToken,
      modeDToken,
      stepupToken,
    });
  }

  return { result, targetSlug, requestedTool };
}
