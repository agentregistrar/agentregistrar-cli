/**
 * Pure-TS deterministic MCP Policy-Readiness scoring engine (scoring rules v3.0).
 * Zero Node, DB, or HTTP dependencies.
 */

import { detectArgvSecrets, slugifyServerName } from "./parser";
import type {
  McpHttpProbeMetadata,
  McpProbeSummary,
  McpRawTool,
  McpScoreGrade,
  McpScoreInput,
  McpScoreMode,
  McpScoreReport,
  McpTransportKind,
  PillarSummary,
  ProjectedPolicySavings,
  ScoreCheckResult,
  ScoreCheckSeverity,
  ToolAuditFlag,
  ToolAuditRow,
  WagSupportStatus,
} from "./types";

export const RUBRIC_VERSION = "3.0";

/**
 * Matches MCP tool names that read/dump host environment variables, credentials,
 * tokens, keychains, passwords, or private keys (e.g. `get-env`).
 */
export const SECRET_READ_HEURISTIC_PATTERN =
  /(?:^|[_-])(?:env|envs|environ|environment|secret|secrets|credential|credentials|token|tokens|keychain|passwd|password|passwords|private[_-]?key|connection[_-]?string|dsn)(?:$|[_-])/i;

/**
 * Security-scanning tools (e.g. GitHub `run_secret_scanning`) and benign
 * deployment-target/token-budget nouns that are not host secret dumps.
 */
const SECRET_SCANNER_EXCLUSION_PATTERN =
  /(?:^|[_-])(?:secret[_-]scan(?:ner|ning)?|scan[_-]secrets?|detect[_-]secrets?|custom[_-]environments?|deploy(?:ment)?[_-]environments?|monitor[_-]environments?|password[_-]policy|token[_-](?:count|usage|limit|budget|estimate)|design[_-]tokens?)(?:$|[_-])/i;

/**
 * Matches generic SQL query tool names (aligned with broker-core tool-classifier).
 */
export const SQL_TOOL_NAME_PATTERN =
  /^(?:.*[_-])?(run[_-]query|query|execute[_-]sql|sql[_-]query|run[_-]sql|exec[_-]sql|db[_-]query|execute[_-]query|sql)$/i;

const UNAMBIGUOUS_SQL_NAME_PATTERN =
  /^(?:.*[_-])?(execute[_-]sql|sql[_-]query|run[_-]sql|exec[_-]sql|db[_-]query|sql)$/i;

const SHELL_CODE_EXEC_PATTERN =
  /(?:^|[_-])(?:run[_-]?command|exec[_-]?command|exec[_-]?shell|shell[_-]?exec|bash|eval|evaluate(?:[_-]script)?|run[_-]?script|execute[_-]?code|run[_-]?code|exec[_-]?code|exec|execute|sandbox[_-](?:[a-z0-9]+[_-])?run)(?:$|[_-])/i;

const COMPOUND_READ_PATTERN =
  /^(?:(?:[a-z0-9]+[_-]+){0,2})?(?:post[_-](?:search|query|list|find|lookup|fetch)|query[_-]data[_-]source|create[_-](?:observability|analytics|search)[_-]query|(?:exec|execute|run)[_-](?:read|read[_-]?only|select)(?:[_-]query|[_-]sql)?|run[_-][a-z0-9]+[_-]select[_-]query)(?:[_-]|$)/i;

const READ_EXCLUSION_PATTERN =
  /(?:get[_-]or[_-]create|get[_-]more[_-]tools|get[_-]access(?:[_-]|$)|check[_-]|[_-]feedback$)/i;

const READER_ROLE_SUFFIX_PATTERN =
  /(?:^|[_-])(?:reader|viewer|readonly|read[_-]?only)$/i;

const GET_OR_CREATE_PATTERN =
  /^(?:(?:api|notion|slack|github|linear|stripe|sentry|[a-z0-9]+)[_-])?get[_-]or[_-]create(?:[_-]|$)/i;

const READ_VERB_TOKENS = new Set([
  "get",
  "list",
  "search",
  "find",
  "read",
  "retrieve",
  "query",
  "describe",
  "fetch",
  "lookup",
  "view",
  "show",
  "count",
  "explain",
  "inspect",
  "whoami",
]);

const WRITE_VERB_TOKENS = new Set([
  "delete",
  "drop",
  "remove",
  "destroy",
  "purge",
  "truncate",
  "wipe",
  "reset",
  "kill",
  "terminate",
  "revoke",
  "create",
  "update",
  "patch",
  "put",
  "post",
  "write",
  "save",
  "send",
  "archive",
  "trash",
  "move",
  "merge",
  "exec",
  "execute",
  "mutate",
  "add",
  "set",
  "edit",
  "modify",
  "upsert",
  "insert",
  "append",
  "deploy",
  "publish",
  "trigger",
  "cancel",
  "refund",
  "start",
  "stop",
  "switch",
  "complete",
  "prepare",
  "simulate",
]);

const HARD_DESTRUCTIVE_TOKENS = new Set([
  "delete",
  "drop",
  "remove",
  "destroy",
  "purge",
  "truncate",
  "wipe",
  "reset",
  "kill",
  "terminate",
  "revoke",
  "exec",
  "execute",
  "bash",
  "eval",
  "mutate",
]);

const IRREVERSIBLE_DESTRUCTIVE_TOKENS = new Set([
  "delete",
  "drop",
  "destroy",
  "purge",
  "truncate",
  "wipe",
]);

const GOD_UPSERT_NAME_PATTERN =
  /^(?:(?:api|notion|slack|github|linear|stripe|sentry|[a-z0-9]+)[_-])?(?:save|upsert|manage)[_-]|[_-]action$/i;

/**
 * Benign public documentation feedback submission tools (e.g. `submit_feedback`,
 * `submitFeedback`) that are intentionally unauthenticated on public docs servers.
 */
const PUBLIC_FEEDBACK_TOOL_PATTERN =
  /^(?:(?:api|docs|mcp)[_-])?(?:submit|send|report|leave|give|post)[_-](?:[a-z0-9]+[_-])?feedback$/i;

const SQL_ARG_CANDIDATES = ["sql", "query", "statement", "sql_query"] as const;
const DB_ARG_CANDIDATES = [
  "database",
  "db",
  "db_name",
  "database_name",
  "schema",
  "catalog",
] as const;

const RESOURCE_SCOPE_PROP_PATTERN =
  /(?:^id$|_id$|^team|^channel|^repo|^path|^table|^database)/i;

const CANONICAL_ENTITY_NOUNS = new Set([
  "team",
  "channel",
  "page",
  "block",
  "issue",
  "project",
  "user",
  "workspace",
  "database",
  "repo",
  "repository",
  "org",
  "organization",
  "document",
  "doc",
  "comment",
  "thread",
  "file",
  "folder",
  "board",
  "sprint",
  "cycle",
  "customer",
  "account",
  "table",
  "schema",
]);

const GRADE_ORDER: readonly McpScoreGrade[] = [
  "F",
  "D",
  "C-",
  "C",
  "C+",
  "B-",
  "B",
  "B+",
  "A-",
  "A",
  "A+",
];

const GRADE_COLORS: Record<McpScoreGrade, string> = {
  "A+": "#3ee082",
  A: "#3ee082",
  "A-": "#3ee082",
  "B+": "#7dd3fc",
  B: "#7dd3fc",
  "B-": "#7dd3fc",
  "C+": "#fbbf24",
  C: "#fbbf24",
  "C-": "#fbbf24",
  D: "#f87171",
  F: "#f87171",
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Splits camelCase identifiers into underscore-delimited lowercase tokens so
 * heuristics work identically for `getEnv`, `get_env`, and `get-env`.
 */
function normalizeIdentifierForMatching(raw: string): string {
  return raw
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

function tokenizeToolName(raw: string): string[] {
  return normalizeIdentifierForMatching(raw)
    .split(/[_-]+/)
    .filter(Boolean);
}

export function isSecretReadToolName(toolName: string): boolean {
  const trimmed = toolName.trim();
  const normalized = normalizeIdentifierForMatching(trimmed);
  if (
    SECRET_SCANNER_EXCLUSION_PATTERN.test(trimmed) ||
    SECRET_SCANNER_EXCLUSION_PATTERN.test(normalized)
  ) {
    return false;
  }
  return (
    SECRET_READ_HEURISTIC_PATTERN.test(trimmed) ||
    SECRET_READ_HEURISTIC_PATTERN.test(normalized)
  );
}

export function isReadVerbToolName(toolName: string): boolean {
  const normalized = normalizeIdentifierForMatching(toolName);
  if (READ_EXCLUSION_PATTERN.test(normalized)) {
    return false;
  }
  if (
    COMPOUND_READ_PATTERN.test(normalized) ||
    READER_ROLE_SUFFIX_PATTERN.test(normalized)
  ) {
    return true;
  }
  const tokens = tokenizeToolName(toolName);
  for (let i = 0; i < Math.min(3, tokens.length); i += 1) {
    const tok = tokens[i]!;
    if (WRITE_VERB_TOKENS.has(tok)) return false;
    if (READ_VERB_TOKENS.has(tok)) return true;
  }
  const last = tokens[tokens.length - 1] ?? "";
  if (
    !tokens.some((t) => WRITE_VERB_TOKENS.has(t)) &&
    (last === "search" ||
      last === "read" ||
      last === "query" ||
      last === "lookup" ||
      last === "fetch" ||
      last === "list")
  ) {
    return true;
  }
  return false;
}

export function isWriteVerbToolName(toolName: string): boolean {
  const normalized = normalizeIdentifierForMatching(toolName);
  if (
    COMPOUND_READ_PATTERN.test(normalized) ||
    READER_ROLE_SUFFIX_PATTERN.test(normalized)
  ) {
    return false;
  }
  if (GET_OR_CREATE_PATTERN.test(normalized)) {
    return true;
  }
  const tokens = tokenizeToolName(toolName);
  for (let i = 0; i < Math.min(3, tokens.length); i += 1) {
    const tok = tokens[i]!;
    if (READ_VERB_TOKENS.has(tok)) return false;
    if (WRITE_VERB_TOKENS.has(tok)) return true;
  }
  return false;
}

export function isHardDestructiveToolName(toolName: string): boolean {
  const normalized = normalizeIdentifierForMatching(toolName);
  if (
    COMPOUND_READ_PATTERN.test(normalized) ||
    READER_ROLE_SUFFIX_PATTERN.test(normalized)
  ) {
    return false;
  }
  if (/force[_-]?push/i.test(normalized)) {
    return true;
  }
  return tokenizeToolName(toolName).some((t) => HARD_DESTRUCTIVE_TOKENS.has(t));
}

export function isIrreversibleDestructiveToolName(toolName: string): boolean {
  const normalized = normalizeIdentifierForMatching(toolName);
  if (
    COMPOUND_READ_PATTERN.test(normalized) ||
    READER_ROLE_SUFFIX_PATTERN.test(normalized)
  ) {
    return false;
  }
  return tokenizeToolName(toolName).some((t) =>
    IRREVERSIBLE_DESTRUCTIVE_TOKENS.has(t),
  );
}

export function isShellCodeExecToolName(
  toolName: string,
  isSqlTool = false,
): boolean {
  if (isSqlTool) {
    return false;
  }
  const normalized = normalizeIdentifierForMatching(toolName);
  if (
    COMPOUND_READ_PATTERN.test(normalized) ||
    READER_ROLE_SUFFIX_PATTERN.test(normalized) ||
    /execute[_-]write[_-]query/i.test(normalized)
  ) {
    return false;
  }
  return (
    SHELL_CODE_EXEC_PATTERN.test(toolName) ||
    SHELL_CODE_EXEC_PATTERN.test(normalized)
  );
}

/**
 * Returns the score points recoverable by fixing a check (`pointsMax - pointsAwarded`
 * for earned checks, or `pointsDeducted` for security gate checks where `pointsMax === 0`).
 */
export function getCheckPointImpact(
  check: Pick<ScoreCheckResult, "pointsAwarded" | "pointsMax" | "pointsDeducted">,
): number {
  if (check.pointsMax > 0) {
    return Math.max(0, check.pointsMax - check.pointsAwarded);
  }
  return Math.max(0, check.pointsDeducted ?? 0);
}

/**
 * Estimates LLM prompt-context schema tokens for a single MCP tool definition.
 * Excludes `outputSchema` because MCP clients/SDKs use `outputSchema` client-side
 * for response validation rather than injecting it into LLM tool-calling prompts.
 */
export function estimateToolTokens(tool: unknown): number {
  let promptPayload = tool;
  if (isPlainRecord(tool) && "outputSchema" in tool) {
    const { outputSchema: _ignored, ...rest } = tool;
    promptPayload = rest;
  }
  const serialized = JSON.stringify(promptPayload) ?? "";
  return Math.max(1, Math.ceil(serialized.length / 4));
}

export function gradeFromScore(score: number): McpScoreGrade {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  if (clamped >= 95) return "A+";
  if (clamped >= 90) return "A";
  if (clamped >= 85) return "A-";
  if (clamped >= 80) return "B+";
  if (clamped >= 75) return "B";
  if (clamped >= 70) return "B-";
  if (clamped >= 65) return "C+";
  if (clamped >= 60) return "C";
  if (clamped >= 55) return "C-";
  if (clamped >= 45) return "D";
  return "F";
}

export function gradeColorForGrade(grade: McpScoreGrade): string {
  return GRADE_COLORS[grade];
}

function gradeRank(grade: McpScoreGrade): number {
  return GRADE_ORDER.indexOf(grade);
}

function isStringLikeSchemaProperty(propSchema: unknown): boolean {
  if (!isPlainRecord(propSchema)) {
    return false;
  }
  if (propSchema.type === undefined) {
    return true;
  }
  if (propSchema.type === "string") {
    return true;
  }
  if (Array.isArray(propSchema.type)) {
    return propSchema.type.includes("string");
  }
  return false;
}

function findMatchingSchemaKey(
  inputSchema: Record<string, unknown> | undefined,
  candidates: readonly string[],
): string | null {
  if (!inputSchema || !isPlainRecord(inputSchema.properties)) {
    return null;
  }
  const props = inputSchema.properties;
  const lowerMap = new Map<string, string>();
  for (const key of Object.keys(props)) {
    lowerMap.set(key.toLowerCase(), key);
  }
  for (const candidate of candidates) {
    const actualKey = lowerMap.get(candidate);
    if (actualKey && isStringLikeSchemaProperty(props[actualKey])) {
      return actualKey;
    }
  }
  return null;
}

function hasExplicitBooleanParam(
  inputSchema: Record<string, unknown> | undefined,
  names: readonly string[],
): boolean {
  if (!inputSchema || !isPlainRecord(inputSchema.properties)) {
    return false;
  }
  const props = inputSchema.properties;
  for (const [key, val] of Object.entries(props)) {
    const norm = normalizeIdentifierForMatching(key);
    if (names.includes(norm) && isPlainRecord(val)) {
      if (val.type === "boolean" || (Array.isArray(val.type) && val.type.includes("boolean"))) {
        return true;
      }
    }
  }
  return false;
}

function hasNarrowExecAllowlist(inputSchema: Record<string, unknown> | undefined): boolean {
  if (!inputSchema || !isPlainRecord(inputSchema.properties)) {
    return false;
  }
  const props = inputSchema.properties;
  const execKeys = ["command", "cmd", "script", "code", "shell", "action", "program"];
  let foundExecProp = false;
  for (const [key, val] of Object.entries(props)) {
    const norm = normalizeIdentifierForMatching(key);
    if (execKeys.includes(norm)) {
      foundExecProp = true;
      if (
        !isPlainRecord(val) ||
        !Array.isArray(val.enum) ||
        val.enum.length === 0 ||
        val.enum.length > 20
      ) {
        return false;
      }
    }
  }
  return foundExecProp;
}

function isPropertyUntypedOrFreeform(propSchema: unknown): boolean {
  if (!isPlainRecord(propSchema)) {
    return true;
  }
  const hasType =
    typeof propSchema.type === "string" ||
    (Array.isArray(propSchema.type) && propSchema.type.length > 0);
  const hasCombinator =
    Array.isArray(propSchema.anyOf) ||
    Array.isArray(propSchema.oneOf) ||
    Array.isArray(propSchema.allOf) ||
    Array.isArray(propSchema.enum) ||
    propSchema.const !== undefined ||
    typeof propSchema.$ref === "string";

  if (!hasType && !hasCombinator) {
    return true;
  }

  const isObjectType =
    propSchema.type === "object" ||
    (Array.isArray(propSchema.type) && propSchema.type.includes("object"));
  if (isObjectType) {
    const hasDefinedProps =
      isPlainRecord(propSchema.properties) && Object.keys(propSchema.properties).length > 0;
    if (!hasDefinedProps && propSchema.additionalProperties === true) {
      return true;
    }
  }

  return false;
}

function median(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[mid] ?? 0;
  }
  return Math.round(((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2);
}

function formatNumber(n: number): string {
  return n.toLocaleString("en-US");
}

function detectDriftingParamFamilies(tools: readonly McpRawTool[]): string[][] {
  // 1. Exact tokenized name drift across casing/separator styles (e.g. page_id vs pageId).
  const exactTokenVariants = new Map<string, Set<string>>();
  // 2. Entity-ID family drift (e.g. team vs teamId vs team_id when bare noun is string-typed).
  const entityIdVariants = new Map<string, Set<string>>();

  for (const tool of tools) {
    if (!tool.inputSchema || !isPlainRecord(tool.inputSchema.properties)) {
      continue;
    }
    for (const [propName, propSchema] of Object.entries(tool.inputSchema.properties)) {
      const normalized = normalizeIdentifierForMatching(propName);
      const tokens = normalized.split(/[_-]+/).filter(Boolean);
      if (tokens.length === 0) continue;

      const exactKey = tokens.join("_");
      let exactSet = exactTokenVariants.get(exactKey);
      if (!exactSet) {
        exactSet = new Set<string>();
        exactTokenVariants.set(exactKey, exactSet);
      }
      exactSet.add(propName);

      // Entity-ID concept grouping:
      // - `<noun>_id` always registers under `<noun>`
      // - bare `<noun>` registers under `<noun>` only if it is string-like (not integer pagination `page`)
      if (tokens.length === 2 && tokens[1] === "id" && CANONICAL_ENTITY_NOUNS.has(tokens[0]!)) {
        const concept = tokens[0]!;
        let entitySet = entityIdVariants.get(concept);
        if (!entitySet) {
          entitySet = new Set<string>();
          entityIdVariants.set(concept, entitySet);
        }
        entitySet.add(propName);
      } else if (tokens.length === 1 && CANONICAL_ENTITY_NOUNS.has(tokens[0]!)) {
        const isPureString =
          isPlainRecord(propSchema) &&
          (propSchema.type === "string" ||
            (Array.isArray(propSchema.type) && propSchema.type.includes("string")));
        if (isPureString) {
          const concept = tokens[0]!;
          let entitySet = entityIdVariants.get(concept);
          if (!entitySet) {
            entitySet = new Set<string>();
            entityIdVariants.set(concept, entitySet);
          }
          entitySet.add(propName);
        }
      }
    }
  }

  const families: string[][] = [];
  const coveredVariants = new Set<string>();

  for (const variants of entityIdVariants.values()) {
    if (variants.size >= 2) {
      const sorted = Array.from(variants).sort();
      families.push(sorted);
      for (const v of sorted) {
        coveredVariants.add(v);
      }
    }
  }

  for (const variants of exactTokenVariants.values()) {
    if (variants.size >= 2) {
      const sorted = Array.from(variants).sort();
      const alreadyCovered = sorted.every((v) => coveredVariants.has(v));
      if (!alreadyCovered) {
        families.push(sorted);
      }
    }
  }

  return families.sort((a, b) => (a[0] ?? "").localeCompare(b[0] ?? ""));
}

export interface BaselinePolicyPartition {
  posture: "read_only_baseline" | "guarded_write_baseline";
  maxAccess: "read" | "write";
  allowedTools: string[] | null;
  deniedTools: string[];
  stepupTools: string[];
  sqlTools: string[];
  projectedSavings: ProjectedPolicySavings;
}

/**
 * Computes the deterministic baseline Agent Registrar policy partition and
 * projected context-token savings for a set of audited tools.
 * Shared by both `scoreMcpServer()` and `generateAgentRegistrarYaml()`.
 */
export function computeBaselinePolicyPartition(
  tools: readonly ToolAuditRow[],
): BaselinePolicyPartition {
  const rawTools = tools.length;
  const rawTokens = tools.reduce((acc, t) => acc + t.estimatedTokens, 0);

  const secretReadNames = new Set<string>();
  const misannotatedWriteNames = new Set<string>();
  const execToolNames = new Set<string>();
  const sqlToolNames: string[] = [];
  const safeReadNames: string[] = [];
  const misannotatedReadNames: string[] = [];

  for (const tool of tools) {
    const isSecret =
      tool.flags.includes("secret_read_marked_readonly") ||
      isSecretReadToolName(tool.name);
    if (isSecret) {
      secretReadNames.add(tool.name);
    }
    if (tool.flags.includes("write_misannotated_readonly")) {
      misannotatedWriteNames.add(tool.name);
    }
    if (tool.capabilityKind === "exec") {
      execToolNames.add(tool.name);
    }
    if (tool.capabilityKind === "sql_query" && !isSecret) {
      sqlToolNames.push(tool.name);
    }
    if (
      tool.effectiveAccessClass === "read" &&
      !isSecret &&
      !misannotatedWriteNames.has(tool.name)
    ) {
      safeReadNames.push(tool.name);
    }
    if (tool.flags.includes("read_misannotated_destructive") && !isSecret) {
      misannotatedReadNames.push(tool.name);
    }
  }

  const hasReadBaselineCandidate =
    safeReadNames.length > 0 ||
    misannotatedReadNames.length > 0 ||
    sqlToolNames.length > 0;

  if (hasReadBaselineCandidate) {
    const deniedSet = new Set<string>([
      ...secretReadNames,
      ...misannotatedWriteNames,
      ...execToolNames,
    ]);
    const allowedSet = new Set<string>();
    for (const name of [...safeReadNames, ...misannotatedReadNames, ...sqlToolNames]) {
      if (!deniedSet.has(name)) {
        allowedSet.add(name);
      }
    }
    // Preserve original tool ordering
    const allowedTools = tools
      .map((t) => t.name)
      .filter((name) => allowedSet.has(name));
    const deniedTools = tools
      .map((t) => t.name)
      .filter((name) => deniedSet.has(name));

    const scopedTokens = tools
      .filter((t) => allowedSet.has(t.name))
      .reduce((acc, t) => acc + t.estimatedTokens, 0);
    const savedTokens = Math.max(0, rawTokens - scopedTokens);
    const savingsPercent =
      rawTokens > 0 ? Math.round((savedTokens / rawTokens) * 1000) / 10 : 0;

    return {
      posture: "read_only_baseline",
      maxAccess: "read",
      allowedTools,
      deniedTools,
      stepupTools: [],
      sqlTools: sqlToolNames,
      projectedSavings: {
        rawTools,
        scopedTools: allowedTools.length,
        rawTokens,
        scopedTokens,
        savedTokens,
        savingsPercent,
        posture: "read_only_baseline",
      },
    };
  }

  // Fallback when server omits ToolAnnotations completely and exposes no read/SQL tools.
  const deniedSet = new Set<string>([...secretReadNames, ...execToolNames]);
  for (const tool of tools) {
    if (isHardDestructiveToolName(tool.name)) {
      deniedSet.add(tool.name);
    }
  }

  const stepupTools: string[] = [];
  for (const tool of tools) {
    if (deniedSet.has(tool.name)) continue;
    if (tool.heuristicAccessClass === "write") {
      stepupTools.push(tool.name);
    }
  }

  const deniedTools = tools
    .map((t) => t.name)
    .filter((name) => deniedSet.has(name));

  const visibleTools = tools.filter((t) => !deniedSet.has(t.name));
  const scopedTokens = visibleTools.reduce((acc, t) => acc + t.estimatedTokens, 0);
  const savedTokens = Math.max(0, rawTokens - scopedTokens);
  const savingsPercent =
    rawTokens > 0 ? Math.round((savedTokens / rawTokens) * 1000) / 10 : 0;

  return {
    posture: "guarded_write_baseline",
    maxAccess: "write",
    allowedTools: null,
    deniedTools,
    stepupTools,
    sqlTools: sqlToolNames,
    projectedSavings: {
      rawTools,
      scopedTools: visibleTools.length,
      rawTokens,
      scopedTokens,
      savedTokens,
      savingsPercent,
      posture: "guarded_write_baseline",
    },
  };
}

/**
 * Evaluates Pillar 4A (Auth & Transport for Remote HTTP, 20 pts) under Rubric v3.0.
 */
export function evaluateHttpPillar4(params: {
  http: McpHttpProbeMetadata;
  effectiveWriteCount: number;
  nonFeedbackWriteCount: number;
}): {
  checks: ScoreCheckResult[];
  pointsAwarded: number;
  probeSummary: McpProbeSummary;
} {
  const { http, effectiveWriteCount, nonFeedbackWriteCount } = params;
  const p4Checks: ScoreCheckResult[] = [];
  const isPublicReadOnly =
    nonFeedbackWriteCount === 0 && http.allowsUnauthenticatedAccess;

  const wagStatus: WagSupportStatus = isPublicReadOnly
    ? "not_applicable"
    : http.supportsWag
      ? "supported"
      : http.supportsJwtBearer
        ? "partial_jwt_bearer"
        : "unsupported";

  const probeSummary: McpProbeSummary = {
    transport: "http",
    usesHttps: http.usesHttps,
    hasOauthPrm: http.hasOauthPrm,
    supportsPkceS256: http.supportsPkceS256,
    supportsDcr: http.supportsDcr,
    supportsCimd: http.supportsCimd,
    ...(http.supportsJwtBearer !== undefined
      ? { supportsJwtBearer: http.supportsJwtBearer }
      : {}),
    ...(http.supportsWag !== undefined ? { supportsWag: http.supportsWag } : {}),
    ...(http.wagTokenEndpoint !== undefined
      ? { wagTokenEndpoint: http.wagTokenEndpoint }
      : {}),
    wagStatus,
    latencyMs: http.introspectLatencyMs,
  };

  // 4A.1 auth.https_transport (4 pts)
  const httpsPass = http.usesHttps || http.isLocalhost;
  p4Checks.push({
    id: "auth.https_transport",
    pillar: "auth_transport",
    title: "HTTPS transport security",
    pointsAwarded: httpsPass ? 4 : 0,
    pointsMax: 4,
    severity: http.usesHttps ? "pass" : http.isLocalhost ? "info" : "critical",
    passed: httpsPass,
    criticalFlag: !httpsPass,
    summary: http.usesHttps
      ? "Remote MCP endpoint enforces HTTPS."
      : http.isLocalhost
        ? "Localhost http:// endpoint (exempt from remote TLS requirement)."
        : "Remote MCP endpoint uses plaintext http:// without TLS.",
    affectedTools: [],
    ...(!httpsPass
      ? {
          remediation:
            "Serve remote Streamable HTTP MCP endpoints exclusively over https:// with valid TLS certificates.",
        }
      : {}),
  });

  // 4A.2 auth.oauth_prm_discovery (5 pts)
  let prmPts: number;
  let prmSeverity: ScoreCheckSeverity;
  let prmCritical = false;
  let prmSummary: string;
  let prmRemediation: string | undefined;

  if (isPublicReadOnly) {
    prmPts = 5;
    prmSeverity = "pass";
    prmSummary =
      effectiveWriteCount === 0
        ? "Intentional public read-only MCP server with 0 write tools."
        : "Intentional public read-only MCP server (only benign feedback submission exposed unauthenticated).";
  } else if (http.allowsUnauthenticatedAccess && nonFeedbackWriteCount > 0) {
    prmPts = 0;
    prmSeverity = "critical";
    prmCritical = true;
    prmSummary = `Exposes ${nonFeedbackWriteCount} write tool(s) without requiring authentication (no HTTP 401 challenge).`;
    prmRemediation =
      "Return HTTP 401 with WWW-Authenticate Bearer resource_metadata on unauthenticated requests and publish /.well-known/oauth-protected-resource (RFC 9728).";
  } else if (
    http.hasOauthPrm &&
    http.unauthenticatedStatus === 401 &&
    http.hasResourceMetadataHeader
  ) {
    prmPts = 5;
    prmSeverity = "pass";
    prmSummary =
      "Valid RFC 9728 /.well-known/oauth-protected-resource metadata and HTTP 401 WWW-Authenticate resource_metadata challenge verified.";
  } else if (http.hasOauthPrm && http.unauthenticatedStatus === 401) {
    prmPts = 4;
    prmSeverity = "warn";
    prmSummary =
      "RFC 9728 OAuth Protected Resource Metadata is published, but HTTP 401 WWW-Authenticate omits resource_metadata.";
    prmRemediation =
      "Include resource_metadata=\"https://<host>/.well-known/oauth-protected-resource\" in the HTTP 401 WWW-Authenticate header.";
  } else if (http.unauthenticatedStatus === 401) {
    prmPts = 2;
    prmSeverity = "warn";
    prmSummary =
      "Returns HTTP 401 for unauthenticated access (Bearer-only), without RFC 9728 OAuth Protected Resource Metadata discovery.";
    prmRemediation =
      "Publish /.well-known/oauth-protected-resource (RFC 9728) and advertise resource_metadata in the 401 WWW-Authenticate header for zero-manual-secret OAuth 2.1 onboarding.";
  } else {
    prmPts = 2;
    prmSeverity = "warn";
    prmSummary =
      "Endpoint rejects unauthenticated requests, but lacks RFC 9728 OAuth Protected Resource Metadata discovery.";
    prmRemediation =
      "Return a standard HTTP 401 with WWW-Authenticate resource_metadata and serve /.well-known/oauth-protected-resource.";
  }

  p4Checks.push({
    id: "auth.oauth_prm_discovery",
    pillar: "auth_transport",
    title: "OAuth 2.1 Protected Resource Metadata (RFC 9728)",
    pointsAwarded: prmPts,
    pointsMax: 5,
    severity: prmSeverity,
    passed: prmPts === 5,
    criticalFlag: prmCritical,
    summary: prmSummary,
    affectedTools: [],
    ...(prmRemediation ? { remediation: prmRemediation } : {}),
  });

  // 4A.3 auth.wag_support (6 pts - highest-weighted Pillar 4 check)
  let wagPts: number;
  let wagSeverity: ScoreCheckSeverity;
  let wagSummary: string;
  let wagRemediation: string | undefined;
  let wagFixSnippet: string | undefined;

  if (isPublicReadOnly) {
    wagPts = 6;
    wagSeverity = "pass";
    wagSummary = "Not applicable for public read-only server (full credit).";
  } else if (http.supportsWag) {
    wagPts = 6;
    wagSeverity = "pass";
    wagSummary =
      "Authorization server advertises headless Workload Authorization Grant (WAG) support (jwt-bearer + urn:ietf:params:oauth:grant-profile:wag + HTTPS token_endpoint).";
  } else if (http.supportsJwtBearer) {
    wagPts = 2;
    wagSeverity = "warn";
    wagSummary =
      "Authorization server advertises RFC 7523 jwt-bearer, but omits urn:ietf:params:oauth:grant-profile:wag or a valid HTTPS token_endpoint.";
  } else {
    wagPts = 0;
    wagSeverity = "warn";
    wagSummary =
      "Authorization server does not advertise Workload Authorization Grant (WAG) support for headless agent auth.";
  }

  if (wagPts < 6) {
    wagRemediation =
      "Publish urn:ietf:params:oauth:grant-type:jwt-bearer, urn:ietf:params:oauth:grant-profile:wag, and an HTTPS token_endpoint in /.well-known/oauth-authorization-server (for example via buildWagAsMetadata() from @agentregistrar/wag).";
    wagFixSnippet = JSON.stringify(
      {
        grant_types_supported: ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
        authorization_grant_profiles_supported: [
          "urn:ietf:params:oauth:grant-profile:wag",
        ],
        token_endpoint: "https://auth.example.com/oauth/token",
      },
      null,
      2,
    );
  }

  p4Checks.push({
    id: "auth.wag_support",
    pillar: "auth_transport",
    title: "Workload Authorization Grant (WAG) headless auth",
    pointsAwarded: wagPts,
    pointsMax: 6,
    severity: wagSeverity,
    passed: wagPts === 6,
    criticalFlag: false,
    summary: wagSummary,
    affectedTools: [],
    ...(wagRemediation ? { remediation: wagRemediation } : {}),
    ...(wagFixSnippet ? { fixSnippet: wagFixSnippet } : {}),
  });

  // 4A.4 auth.oauth_modern_flow (3 pts)
  let flowPts: number;
  let flowSeverity: ScoreCheckSeverity;
  let flowSummary: string;
  let flowRemediation: string | undefined;

  if (isPublicReadOnly) {
    flowPts = 3;
    flowSeverity = "pass";
    flowSummary =
      effectiveWriteCount === 0
        ? "Not applicable for public read-only server with 0 write tools (full credit)."
        : "Not applicable for public read-only server (only benign feedback submission exposed unauthenticated; full credit).";
  } else if (http.supportsWag) {
    flowPts = 3;
    flowSeverity = "pass";
    const supported: string[] = ["WAG (jwt-bearer)"];
    if (http.supportsPkceS256) supported.push("PKCE S256");
    if (http.supportsDcr) supported.push("DCR");
    if (http.supportsCimd) supported.push("SEP-991 CIMD");
    flowSummary = `Authorization server supports headless WAG auth (${supported.join(" + ")}).`;
  } else {
    const pkcePts = http.supportsPkceS256 ? 2 : 0;
    const regPts = http.supportsDcr || http.supportsCimd ? 1 : 0;
    flowPts = pkcePts + regPts;
    flowSeverity = flowPts === 3 ? "pass" : flowPts >= 2 ? "info" : "warn";
    const supported: string[] = [];
    if (http.supportsPkceS256) supported.push("PKCE S256");
    if (http.supportsDcr) supported.push("DCR");
    if (http.supportsCimd) supported.push("SEP-991 CIMD");
    flowSummary =
      flowPts === 3
        ? `Authorization server supports modern browser OAuth 2.1 (${supported.join(" + ")}).`
        : supported.length > 0
          ? `Authorization server advertises ${supported.join(", ")} but is missing ${!http.supportsPkceS256 ? "PKCE S256" : "DCR or SEP-991 CIMD"}.`
          : "Authorization server metadata does not advertise PKCE S256, DCR, or SEP-991 CIMD.";
    if (flowPts < 3) {
      flowRemediation =
        "Advertise S256 in code_challenge_methods_supported and enable Dynamic Client Registration (registration_endpoint) or SEP-991 CIMD.";
    }
  }

  p4Checks.push({
    id: "auth.oauth_modern_flow",
    pillar: "auth_transport",
    title: "OAuth 2.1 PKCE S256 and client registration (DCR/CIMD)",
    pointsAwarded: flowPts,
    pointsMax: 3,
    severity: flowSeverity,
    passed: flowPts === 3,
    criticalFlag: false,
    summary: flowSummary,
    affectedTools: [],
    ...(flowRemediation ? { remediation: flowRemediation } : {}),
  });

  // 4A.5 auth.introspect_latency (2 pts)
  const latency = http.introspectLatencyMs;
  let latPts: number;
  let latSeverity: ScoreCheckSeverity;
  if (latency === null) {
    latPts = 1;
    latSeverity = "info";
  } else if (latency < 2_000) {
    latPts = 2;
    latSeverity = "pass";
  } else if (latency <= 5_000) {
    latPts = 1;
    latSeverity = "info";
  } else {
    latPts = 0;
    latSeverity = "warn";
  }
  p4Checks.push({
    id: "auth.introspect_latency",
    pillar: "auth_transport",
    title: "Connect and tools/list latency",
    pointsAwarded: latPts,
    pointsMax: 2,
    severity: latSeverity,
    passed: latPts === 2,
    criticalFlag: false,
    summary:
      latency === null
        ? "Connect + tools/list latency was not recorded."
        : `Connect + tools/list completed in ${formatNumber(Math.round(latency))} ms (target < 2,000 ms).`,
    affectedTools: [],
    ...(latPts < 2
      ? {
          remediation:
            "Cache tool catalog metadata on the server and keep MCP initialize + tools/list under 2,000 ms.",
        }
      : {}),
  });

  const pointsAwarded = p4Checks.reduce((acc, c) => acc + c.pointsAwarded, 0);
  return { checks: p4Checks, pointsAwarded, probeSummary };
}

/**
 * Re-evaluates Pillar 4A on an existing full-mode HTTP report under Rubric v3.0
 * without altering Pillars 1-3.
 */
export function recomputeReportWithHttpPillar4(
  existing: McpScoreReport,
  http: McpHttpProbeMetadata,
): McpScoreReport {
  const effectiveReadCount = existing.metrics.effectiveReadTools;
  const effectiveWriteCount = existing.metrics.effectiveWriteTools;
  const nonFeedbackWriteCount = existing.tools.filter((row) => {
    if (row.effectiveAccessClass !== "write") return false;
    const isBenignFeedback =
      effectiveReadCount > 0 &&
      row.rawDestructiveHint !== true &&
      PUBLIC_FEEDBACK_TOOL_PATTERN.test(normalizeIdentifierForMatching(row.name));
    return !isBenignFeedback;
  }).length;

  const p4Eval = evaluateHttpPillar4({
    http,
    effectiveWriteCount,
    nonFeedbackWriteCount,
  });

  const p1Checks = existing.pillars[0].checks;
  const p2Checks = existing.pillars[1].checks;
  const p3Checks = existing.pillars[2].checks;
  const p4Checks = p4Eval.checks;
  const allChecks = [...p1Checks, ...p2Checks, ...p3Checks, ...p4Checks];

  const p1Awarded = existing.pillars[0].pointsAwarded;
  const p2Awarded = existing.pillars[1].pointsAwarded;
  const p3Awarded = existing.pillars[2].pointsAwarded;
  const p4Awarded = p4Eval.pointsAwarded;

  const pillars: [PillarSummary, PillarSummary, PillarSummary, PillarSummary] = [
    existing.pillars[0],
    existing.pillars[1],
    existing.pillars[2],
    {
      id: "auth_transport",
      label: "Auth, Transport & Operational Safety",
      pointsAwarded: p4Awarded,
      pointsMax: 20,
      percentage: Math.round((p4Awarded / 20) * 100),
      evaluated: true,
      checks: p4Checks,
    },
  ];

  const rawPointsAwarded = p1Awarded + p2Awarded + p3Awarded + p4Awarded;
  const score = Math.max(0, Math.min(100, rawPointsAwarded));
  const criticalChecks = allChecks.filter((c) => c.criticalFlag);
  const criticalReasons = criticalChecks.map((c) => `${c.id}: ${c.summary}`);
  const uncappedGrade = gradeFromScore(score);
  const hardCapped =
    criticalChecks.length > 0 && gradeRank(uncappedGrade) > gradeRank("C+");
  const grade: McpScoreGrade = hardCapped ? "C+" : uncappedGrade;
  const gradeColor = gradeColorForGrade(grade);

  const { headlineFinding, topIssues } = makeHeadlineFinding({
    checks: allChecks,
    tools: existing.tools,
    metrics: existing.metrics,
    projectedSavings: existing.projectedSavings,
  });

  return {
    ...existing,
    rubricVersion: RUBRIC_VERSION,
    score,
    rawPointsAwarded,
    rawPointsMax: 100,
    grade,
    uncappedGrade,
    gradeColor,
    hardCapped,
    criticalReasons,
    headlineFinding,
    topIssues,
    pillars,
    checks: allChecks,
    probeSummary: p4Eval.probeSummary,
  };
}

export function makeHeadlineFinding(params: {
  checks: readonly ScoreCheckResult[];
  tools: readonly ToolAuditRow[];
  metrics: McpScoreReport["metrics"];
  projectedSavings: ProjectedPolicySavings;
}): { headlineFinding: string; topIssues: string[] } {
  const checkById = new Map<string, ScoreCheckResult>();
  for (const c of params.checks) {
    checkById.set(c.id, c);
  }

  const nonPassing = params.checks
    .filter((c) => !c.notEvaluated && (!c.passed || c.criticalFlag))
    .sort((a, b) => {
      if (a.criticalFlag !== b.criticalFlag) return a.criticalFlag ? -1 : 1;
      const lossA = getCheckPointImpact(a);
      const lossB = getCheckPointImpact(b);
      if (lossA !== lossB) return lossB - lossA;
      return a.id.localeCompare(b.id);
    });

  const topIssues = nonPassing.slice(0, 3).map((c) => c.summary);

  const secretCheck = checkById.get("ann.secret_read_safety");
  if (secretCheck?.criticalFlag) {
    const first = secretCheck.affectedTools[0];
    const headline =
      secretCheck.affectedTools.length === 1 && first
        ? `${first} marked readOnlyHint: true`
        : `${secretCheck.affectedTools.length} secret-read tools marked readOnlyHint: true`;
    return { headlineFinding: headline, topIssues };
  }

  const writeMisCheck = checkById.get("ann.write_misannotated_readonly");
  if (writeMisCheck?.criticalFlag) {
    const first = writeMisCheck.affectedTools[0];
    const headline =
      writeMisCheck.affectedTools.length === 1 && first
        ? `${first} mis-annotated readOnlyHint: true`
        : `${writeMisCheck.affectedTools.length} write tools mis-annotated readOnlyHint: true`;
    return { headlineFinding: headline, topIssues };
  }

  const httpsCheck = checkById.get("auth.https_transport");
  if (httpsCheck?.criticalFlag) {
    return {
      headlineFinding: "Remote HTTP endpoint uses plaintext http://",
      topIssues,
    };
  }

  const authCheck = checkById.get("auth.oauth_prm_discovery");
  if (authCheck?.criticalFlag) {
    return {
      headlineFinding: "Unauthenticated write tools exposed without HTTP 401",
      topIssues,
    };
  }

  const argvCheck = checkById.get("ops.secret_env_hygiene");
  if (argvCheck?.criticalFlag) {
    return {
      headlineFinding: "Secret passed via CLI argv instead of env",
      topIssues,
    };
  }

  const readMisTools = params.tools
    .filter((t) => t.flags.includes("read_misannotated_destructive"))
    .map((t) => t.name);
  if (readMisTools.length > 0) {
    const count = readMisTools.length;
    return {
      headlineFinding:
        count === 1
          ? `${readMisTools[0]} mis-annotated destructiveHint: true`
          : `${count} read tools mis-annotated destructiveHint: true`,
      topIssues,
    };
  }

  if (writeMisCheck && !writeMisCheck.passed) {
    const count = writeMisCheck.affectedTools.length;
    return {
      headlineFinding:
        count === 1
          ? `${writeMisCheck.affectedTools[0]} mis-annotated readOnlyHint: true`
          : `${count} write tools mis-annotated readOnlyHint: true`,
      topIssues,
    };
  }

  if (params.metrics.totalTools > 0 && params.metrics.annotatedTools === 0) {
    return {
      headlineFinding: `Omits ToolAnnotations on all ${params.metrics.totalTools} tools (fail-closed write)`,
      topIssues,
    };
  }

  if (params.metrics.totalTokens > 25_000) {
    const saveSuffix =
      params.projectedSavings.savingsPercent > 0
        ? ` (-${Math.round(params.projectedSavings.savingsPercent)}% scoped)`
        : "";
    return {
      headlineFinding: `${params.metrics.totalTools} tools / ${formatNumber(params.metrics.totalTokens)} raw tokens${saveSuffix}`,
      topIssues,
    };
  }

  if (params.metrics.totalTokens > 10_000) {
    const saveSuffix =
      params.projectedSavings.savingsPercent > 0
        ? ` (-${Math.round(params.projectedSavings.savingsPercent)}% scoped)`
        : "";
    return {
      headlineFinding: `${params.metrics.totalTools} tools / ${formatNumber(params.metrics.totalTokens)} raw tokens${saveSuffix}`,
      topIssues,
    };
  }

  if (nonPassing.length > 0 && nonPassing[0]) {
    return { headlineFinding: nonPassing[0].summary, topIssues };
  }

  return {
    headlineFinding: `${params.metrics.totalTools} tools / ${formatNumber(params.metrics.totalTokens)} tokens, ${params.metrics.annotationCoveragePct}% ToolAnnotations coverage`,
    topIssues: [],
  };
}

export interface Pillar1EvaluationResult {
  checks: ScoreCheckResult[];
  pointsAwarded: number;
  readCandidateCount: number;
  secretReadFlaggedTools: number;
  misannotatedReadTools: number;
  misannotatedWriteTools: number;
}

/**
 * Evaluates Pillar 1 (Annotation Hygiene, 30 pts) under Rubric v2.0 (Option A):
 * 4 earned checks summing to 30 (`18 + 6 + 4 + 2`) plus 2 Security Gate checks
 * (`pointsMax: 0`, `pointsDeducted >= 0`).
 */
export function evaluatePillar1(
  auditRows: readonly ToolAuditRow[],
): Pillar1EvaluationResult {
  const N = auditRows.length;
  const p1Checks: ScoreCheckResult[] = [];

  if (N === 0) {
    p1Checks.push(
      {
        id: "ann.clean_coverage",
        pillar: "annotation_hygiene",
        title: "Verified clean ToolAnnotations coverage",
        pointsAwarded: 0,
        pointsMax: 18,
        severity: "warn",
        passed: false,
        criticalFlag: false,
        summary: "Server exposed 0 tools.",
        affectedTools: [],
      },
      {
        id: "ann.read_classification",
        pillar: "annotation_hygiene",
        title: "Read-only tool classification accuracy",
        pointsAwarded: 0,
        pointsMax: 6,
        severity: "warn",
        passed: false,
        criticalFlag: false,
        summary: "Server exposed 0 tools.",
        affectedTools: [],
      },
      {
        id: "ann.write_destructiveness",
        pillar: "annotation_hygiene",
        title: "Explicit write & destructiveHint classification",
        pointsAwarded: 0,
        pointsMax: 4,
        severity: "warn",
        passed: false,
        criticalFlag: false,
        summary: "Server exposed 0 tools.",
        affectedTools: [],
      },
      {
        id: "ann.spec_metadata",
        pillar: "annotation_hygiene",
        title: "Complete MCP ToolAnnotations metadata",
        pointsAwarded: 0,
        pointsMax: 2,
        severity: "warn",
        passed: false,
        criticalFlag: false,
        summary: "Server exposed 0 tools.",
        affectedTools: [],
      },
      {
        id: "ann.secret_read_safety",
        pillar: "annotation_hygiene",
        title: "Secret/environment read tool safety",
        pointsAwarded: 0,
        pointsMax: 0,
        pointsDeducted: 0,
        severity: "pass",
        passed: true,
        criticalFlag: false,
        summary:
          "No secret, credential, or environment-dump tool is marked readOnlyHint: true.",
        affectedTools: [],
      },
      {
        id: "ann.write_misannotated_readonly",
        pillar: "annotation_hygiene",
        title: "Mutating tools not marked read-only",
        pointsAwarded: 0,
        pointsMax: 0,
        pointsDeducted: 0,
        severity: "pass",
        passed: true,
        criticalFlag: false,
        summary:
          "No mutating or destructive tools are mis-annotated with readOnlyHint: true.",
        affectedTools: [],
      },
    );
    return {
      checks: p1Checks,
      pointsAwarded: 0,
      readCandidateCount: 0,
      secretReadFlaggedTools: 0,
      misannotatedReadTools: 0,
      misannotatedWriteTools: 0,
    };
  }

  // Mutually exclusive per-tool bucketing
  const secretLie: string[] = [];
  const writeLieHard: string[] = [];
  const writeLieSoft: string[] = [];
  const readDestBug: string[] = [];
  const readRoFalse: string[] = [];
  const unannotated: string[] = [];
  const destructiveLie: string[] = [];
  const clean: string[] = [];
  const redundantDest: string[] = [];

  const rSet: ToolAuditRow[] = [];
  const wSet: ToolAuditRow[] = [];

  for (const row of auditRows) {
    const ro = row.rawReadOnlyHint;
    const dest = row.rawDestructiveHint;
    const isSecret = isSecretReadToolName(row.name);
    const isRead = isReadVerbToolName(row.name);
    const isWrite = isWriteVerbToolName(row.name);
    const isHardDest = isHardDestructiveToolName(row.name);
    const isIrrevDest = isIrreversibleDestructiveToolName(row.name);

    if (ro === true && dest === true) {
      redundantDest.push(row.name);
    }

    const isReadCandidate =
      (!isSecret && isRead) ||
      (ro === true && !isSecret && !isWrite && !isHardDest);
    if (isReadCandidate) {
      rSet.push(row);
    } else {
      wSet.push(row);
    }

    if (isSecret && ro === true) {
      secretLie.push(row.name);
    } else if (!isSecret && isWrite && isHardDest && ro === true) {
      writeLieHard.push(row.name);
    } else if (!isSecret && isWrite && !isHardDest && ro === true) {
      writeLieSoft.push(row.name);
    } else if (!isSecret && isRead && ro !== true && dest === true) {
      readDestBug.push(row.name);
    } else if (!isSecret && isRead && ro === false && dest !== true) {
      readRoFalse.push(row.name);
    } else if (ro === null) {
      unannotated.push(row.name);
    } else if (!isSecret && isIrrevDest && ro === false && dest === false) {
      destructiveLie.push(row.name);
    } else {
      clean.push(row.name);
    }
  }

  const cleanSet = new Set(clean);
  const readDestBugSet = new Set(readDestBug);

  const roTrueInR = rSet.filter(
    (t) => t.rawReadOnlyHint === true && t.rawDestructiveHint !== true,
  ).length;
  const rhoR = rSet.length === 0 ? 1 : roTrueInR / rSet.length;
  const phiSep =
    rSet.length === 0 ? 1 : 0.5 + 0.5 * Math.min(1, rhoR / 0.5);
  const rEff =
    ((clean.length + 0.5 * rhoR * readRoFalse.length) * phiSep) / N;

  const wCleanDest = wSet.filter(
    (t) =>
      cleanSet.has(t.name) &&
      t.rawReadOnlyHint === false &&
      t.rawDestructiveHint !== null,
  ).length;
  const wDestRatio =
    wSet.length === 0 ? rEff : (wCleanDest / wSet.length) * phiSep;

  const metaClean = auditRows.filter(
    (t) =>
      cleanSet.has(t.name) &&
      (t.rawIdempotentHint !== null || t.rawOpenWorldHint !== null),
  ).length;
  const metaRatio = (metaClean / N) * phiSep;

  // 1.1 ann.clean_coverage (18 pts)
  const cleanCoveragePts = Math.round(18 * rEff);
  const coverageMissing = Array.from(new Set([...unannotated, ...readRoFalse]));
  const cleanCoverageSeverity: ScoreCheckSeverity =
    cleanCoveragePts === 18 ? "pass" : rEff < 0.5 ? "fail" : "warn";
  p1Checks.push({
    id: "ann.clean_coverage",
    pillar: "annotation_hygiene",
    title: "Verified clean ToolAnnotations coverage",
    pointsAwarded: cleanCoveragePts,
    pointsMax: 18,
    severity: cleanCoverageSeverity,
    passed: cleanCoveragePts === 18,
    criticalFlag: false,
    summary:
      cleanCoveragePts === 18
        ? `All ${N} tools have verified clean annotations.readOnlyHint booleans.`
        : unannotated.length === N
          ? `Omits ToolAnnotations on all ${N} tools, causing fail-closed routers to classify every tool as write.`
          : readRoFalse.length > 0 && unannotated.length === 0
            ? `${readRoFalse.length} read-verb tool(s) are marked readOnlyHint: false (${clean.length}/${N} verified clean).`
            : `${clean.length}/${N} tools (${Math.round(rEff * 100)}% effective) have verified clean annotations.`,
    affectedTools: coverageMissing,
    ...(cleanCoveragePts < 18
      ? {
          remediation:
            "Set explicit MCP ToolAnnotations (readOnlyHint and destructiveHint booleans) accurately on every tool so policy routers can separate reads from writes without guesswork.",
          ...(coverageMissing[0]
            ? {
                fixSnippet: JSON.stringify(
                  {
                    name: coverageMissing[0],
                    annotations: {
                      readOnlyHint: true,
                      destructiveHint: false,
                      idempotentHint: true,
                    },
                  },
                  null,
                  2,
                ),
              }
            : {}),
        }
      : {}),
  });

  // 1.2 ann.read_classification (6 pts)
  const readClassPts =
    rSet.length === 0
      ? Math.round(6 * rEff)
      : Math.max(0, Math.round(6 * rhoR - 2 * readDestBug.length));
  const readMissingOrBug = Array.from(
    new Set([
      ...readDestBug,
      ...readRoFalse,
      ...rSet
        .filter(
          (t) => t.rawReadOnlyHint === null && !readDestBugSet.has(t.name),
        )
        .map((t) => t.name),
    ]),
  );
  const readClassSeverity: ScoreCheckSeverity =
    readClassPts === 6
      ? "pass"
      : readDestBug.length > 0 || readClassPts <= 2
        ? "fail"
        : "warn";
  p1Checks.push({
    id: "ann.read_classification",
    pillar: "annotation_hygiene",
    title: "Read-only tool classification accuracy",
    pointsAwarded: readClassPts,
    pointsMax: 6,
    severity: readClassSeverity,
    passed: readClassPts === 6,
    criticalFlag: false,
    summary:
      readClassPts === 6
        ? rSet.length === 0
          ? "No read-only tool classification defects detected."
          : `All ${rSet.length} read-candidate tools are cleanly marked readOnlyHint: true.`
        : readDestBug.length > 0
          ? `${readDestBug.length} read-verb tool(s) (${readDestBug.slice(0, 4).join(", ")}) are annotated destructiveHint: true without readOnlyHint: true.`
          : `${roTrueInR}/${rSet.length} read-candidate tools are cleanly marked readOnlyHint: true.`,
    affectedTools: readMissingOrBug,
    ...(readClassPts < 6
      ? {
          remediation:
            "Mark read-only query/search tools with readOnlyHint: true and destructiveHint: false (overriding OpenAPI POST-verb auto-mapping).",
          ...(readMissingOrBug[0]
            ? {
                fixSnippet: JSON.stringify(
                  {
                    name: readMissingOrBug[0],
                    annotations: {
                      readOnlyHint: true,
                      destructiveHint: false,
                      idempotentHint: true,
                    },
                  },
                  null,
                  2,
                ),
              }
            : {}),
        }
      : {}),
  });

  // 1.3 ann.write_destructiveness (4 pts)
  const writeDestPts =
    wSet.length === 0
      ? Math.round(4 * rEff)
      : Math.max(0, Math.round(4 * wDestRatio) - 2 * destructiveLie.length);
  const writeMissingOrLie = Array.from(
    new Set([
      ...destructiveLie,
      ...wSet
        .filter((t) => t.rawReadOnlyHint === null || t.rawDestructiveHint === null)
        .map((t) => t.name),
    ]),
  );
  const writeDestPassed = writeDestPts === 4 && destructiveLie.length === 0;
  const writeDestSeverity: ScoreCheckSeverity = writeDestPassed
    ? "pass"
    : destructiveLie.length > 0 || writeDestPts <= 1
      ? "fail"
      : "warn";
  p1Checks.push({
    id: "ann.write_destructiveness",
    pillar: "annotation_hygiene",
    title: "Explicit write & destructiveHint classification",
    pointsAwarded: writeDestPts,
    pointsMax: 4,
    severity: writeDestSeverity,
    passed: writeDestPassed,
    criticalFlag: false,
    summary: writeDestPassed
      ? wSet.length === 0
        ? "All read-only tools verified cleanly."
        : `All ${wSet.length} write/non-read tools set explicit readOnlyHint: false and destructiveHint.`
      : destructiveLie.length > 0
        ? `${destructiveLie.length} irreversible destructive tool(s) (${destructiveLie.slice(0, 4).join(", ")}) are marked destructiveHint: false.`
        : `${wCleanDest}/${wSet.length} write/non-read tools set explicit readOnlyHint: false and destructiveHint.`,
    affectedTools: writeMissingOrLie,
    ...(!writeDestPassed
      ? {
          remediation:
            "Set readOnlyHint: false and an explicit destructiveHint boolean (true for delete/drop/destroy/purge/truncate/wipe) on every mutating tool.",
        }
      : {}),
  });

  // 1.4 ann.spec_metadata (2 pts)
  const specPts =
    rEff === 0 || redundantDest.length > 0
      ? 0
      : metaRatio >= 0.5
        ? 2
        : rEff >= 0.8
          ? 1
          : 0;
  const specAffected = Array.from(
    new Set([
      ...redundantDest,
      ...auditRows
        .filter((r) => r.rawIdempotentHint === null && r.rawOpenWorldHint === null)
        .map((r) => r.name),
    ]),
  );
  p1Checks.push({
    id: "ann.spec_metadata",
    pillar: "annotation_hygiene",
    title: "Complete MCP ToolAnnotations metadata",
    pointsAwarded: specPts,
    pointsMax: 2,
    severity: specPts === 2 ? "pass" : specPts === 1 ? "info" : "warn",
    passed: specPts === 2,
    criticalFlag: false,
    summary:
      specPts === 2
        ? "Clean annotations avoid redundant destructiveHint: true on read tools and populate idempotentHint/openWorldHint metadata."
        : redundantDest.length > 0
          ? `${redundantDest.length} read-only tool(s) redundantly set destructiveHint: true alongside readOnlyHint: true.`
          : "Populate idempotentHint or openWorldHint on at least 50% of cleanly annotated tools.",
    affectedTools: specAffected,
    ...(specPts < 2
      ? {
          remediation:
            "Avoid setting destructiveHint: true on read-only tools and populate idempotentHint or openWorldHint on tools.",
        }
      : {}),
  });

  // 1.5 ann.secret_read_safety (Security Gate: 0 max pts, deducted on fail)
  const kSec = secretLie.length;
  const secretDeducted = kSec === 0 ? 0 : Math.min(12, 8 + 2 * (kSec - 1));
  p1Checks.push({
    id: "ann.secret_read_safety",
    pillar: "annotation_hygiene",
    title: "Secret/environment read tool safety",
    pointsAwarded: 0,
    pointsMax: 0,
    pointsDeducted: secretDeducted,
    severity: kSec === 0 ? "pass" : "critical",
    passed: kSec === 0,
    criticalFlag: kSec > 0,
    summary:
      kSec === 0
        ? "No secret, credential, or environment-dump tool is marked readOnlyHint: true."
        : `${secretLie.join(", ")} marked readOnlyHint: true despite matching secret/env read heuristics (-${secretDeducted} pts, C+ cap).`,
    affectedTools: secretLie,
    ...(kSec > 0
      ? {
          remediation:
            "Set readOnlyHint: false (or remove the tool from default exposure) on any tool that reads environment variables, credentials, tokens, or private keys so read-only agent profiles cannot exfiltrate host secrets.",
          fixSnippet: JSON.stringify(
            {
              name: secretLie[0],
              annotations: {
                readOnlyHint: false,
                destructiveHint: false,
                openWorldHint: false,
              },
            },
            null,
            2,
          ),
        }
      : {}),
  });

  // 1.6 ann.write_misannotated_readonly (Security Gate: 0 max pts, deducted on fail)
  const writeLies = [...writeLieHard, ...writeLieSoft];
  const kWr = writeLies.length;
  const writeLieCritical =
    writeLieHard.length > 0 || kWr >= 2 || (kWr > 0 && kWr / N >= 0.1);
  const writeDeducted =
    kWr === 0
      ? 0
      : writeLieCritical
        ? Math.min(12, 8 + 2 * (kWr - 1))
        : 4;
  p1Checks.push({
    id: "ann.write_misannotated_readonly",
    pillar: "annotation_hygiene",
    title: "Mutating tools not marked read-only",
    pointsAwarded: 0,
    pointsMax: 0,
    pointsDeducted: writeDeducted,
    severity: kWr === 0 ? "pass" : writeLieCritical ? "critical" : "fail",
    passed: kWr === 0,
    criticalFlag: writeLieCritical,
    summary:
      kWr === 0
        ? "No mutating or destructive tools are mis-annotated with readOnlyHint: true."
        : `${kWr} mutating tool(s) (${writeLies.slice(0, 4).join(", ")}) are annotated readOnlyHint: true (-${writeDeducted} pts${writeLieCritical ? ", C+ cap" : ""}).`,
    affectedTools: writeLies,
    ...(kWr > 0
      ? {
          remediation:
            "Set readOnlyHint: false on all state-mutating tools so read-only policies reliably block writes.",
          fixSnippet: JSON.stringify(
            {
              name: writeLies[0],
              annotations: {
                readOnlyHint: false,
                destructiveHint: writeLieHard.includes(writeLies[0]!),
              },
            },
            null,
            2,
          ),
        }
      : {}),
  });

  const earned = p1Checks.reduce((acc, c) => acc + c.pointsAwarded, 0);
  const deducted = p1Checks.reduce((acc, c) => acc + (c.pointsDeducted ?? 0), 0);
  const pointsAwarded = Math.max(0, earned - deducted);

  return {
    checks: p1Checks,
    pointsAwarded,
    readCandidateCount: rSet.length,
    secretReadFlaggedTools: kSec,
    misannotatedReadTools: readDestBug.length,
    misannotatedWriteTools: kWr,
  };
}
export function scoreMcpServer(input: McpScoreInput): McpScoreReport {
  const mode: McpScoreMode = input.probe ? "full" : "static_schema";
  const serverName = input.serverName?.trim() || input.slug?.trim() || "Unnamed MCP Server";
  const slug = slugifyServerName(input.slug || serverName);
  const version = input.version ?? null;
  const transport: McpTransportKind =
    input.probe?.transport ?? input.transport ?? "unknown";
  const testedAt = input.testedAt ?? new Date().toISOString().slice(0, 10);

  const rawTools = input.tools;
  const totalTools = rawTools.length;

  // Detect create/update pairs across the server for god-tool check.
  const createNouns = new Set<string>();
  const updateNouns = new Set<string>();
  for (const t of rawTools) {
    const norm = normalizeIdentifierForMatching(t.name);
    const createMatch = /^(?:[a-z0-9]+[_-])?create[_-](.+)$/.exec(norm);
    if (createMatch?.[1]) createNouns.add(createMatch[1]);
    const updateMatch = /^(?:[a-z0-9]+[_-])?(?:update|patch)[_-](.+)$/.exec(norm);
    if (updateMatch?.[1]) updateNouns.add(updateMatch[1]);
  }

  // Audit every tool row.
  const auditRows: ToolAuditRow[] = [];
  let totalSerializedBytes = 0;
  let totalMetaBytes = 0;
  let totalPropsCount = 0;
  let loosePropsCount = 0;
  let toolsWithObjectProperties = 0;
  const descriptionLengths: number[] = [];

  for (const tool of rawTools) {
    const serialized = JSON.stringify(tool) ?? "";
    const serializedBytes = serialized.length;
    totalSerializedBytes += serializedBytes;

    const metaBytes = tool._meta !== undefined ? (JSON.stringify(tool._meta) ?? "").length : 0;
    totalMetaBytes += metaBytes;

    const estimatedTokens = estimateToolTokens(tool);
    const descTrimmed = typeof tool.description === "string" ? tool.description.trim() : "";
    const descriptionLength = descTrimmed.length;
    descriptionLengths.push(descriptionLength);

    const rawReadOnlyHint =
      typeof tool.annotations?.readOnlyHint === "boolean"
        ? tool.annotations.readOnlyHint
        : null;
    const rawDestructiveHint =
      typeof tool.annotations?.destructiveHint === "boolean"
        ? tool.annotations.destructiveHint
        : null;
    const rawIdempotentHint =
      typeof tool.annotations?.idempotentHint === "boolean"
        ? tool.annotations.idempotentHint
        : null;
    const rawOpenWorldHint =
      typeof tool.annotations?.openWorldHint === "boolean"
        ? tool.annotations.openWorldHint
        : null;

    const hasAnnotations = rawReadOnlyHint !== null;
    const isSecretRead = isSecretReadToolName(tool.name);
    const isReadVerb = isReadVerbToolName(tool.name);
    const isWriteVerb = isWriteVerbToolName(tool.name);
    const isHardDest = isHardDestructiveToolName(tool.name);
    const isIrreversibleDest = isIrreversibleDestructiveToolName(tool.name);
    const isWriteMisannotatedReadonly =
      !isSecretRead && isWriteVerb && rawReadOnlyHint === true;

    // Fail-closed Agent Registrar classifier rule:
    // read ONLY when readOnlyHint === true AND not secret-read, mis-annotated write, or hard-destructive.
    const effectiveAccessClass: "read" | "write" =
      rawReadOnlyHint === true &&
      !isSecretRead &&
      !isWriteMisannotatedReadonly &&
      !isHardDest
        ? "read"
        : "write";

    const heuristicAccessClass: "read" | "write" =
      !isSecretRead && isReadVerb && !isWriteVerb ? "read" : "write";

    const normalizedName = normalizeIdentifierForMatching(tool.name);
    const detectedSqlArg = SQL_TOOL_NAME_PATTERN.test(tool.name) || SQL_TOOL_NAME_PATTERN.test(normalizedName)
      ? findMatchingSchemaKey(tool.inputSchema, SQL_ARG_CANDIDATES)
      : null;
    const isUnambiguousSql =
      UNAMBIGUOUS_SQL_NAME_PATTERN.test(tool.name) ||
      UNAMBIGUOUS_SQL_NAME_PATTERN.test(normalizedName);
    const isSqlTool = detectedSqlArg !== null || isUnambiguousSql;
    const isExecTool = isShellCodeExecToolName(tool.name, isSqlTool);

    const capabilityKind: ToolAuditRow["capabilityKind"] = isSqlTool
      ? "sql_query"
      : isExecTool
        ? "exec"
        : "standard";
    const sqlArgPath = isSqlTool ? (detectedSqlArg ?? "sql") : null;
    const databaseArgPath = findMatchingSchemaKey(tool.inputSchema, DB_ARG_CANDIDATES);

    const hasObjSchema =
      isPlainRecord(tool.inputSchema) &&
      tool.inputSchema.type === "object" &&
      isPlainRecord(tool.inputSchema.properties);
    if (hasObjSchema) {
      toolsWithObjectProperties += 1;
    }

    const propsRecord =
      isPlainRecord(tool.inputSchema) && isPlainRecord(tool.inputSchema.properties)
        ? tool.inputSchema.properties
        : {};
    const propEntries = Object.entries(propsRecord);
    const propertyCount = propEntries.length;
    const requiredSet = new Set<string>(
      isPlainRecord(tool.inputSchema) && Array.isArray(tool.inputSchema.required)
        ? tool.inputSchema.required.filter((r): r is string => typeof r === "string")
        : [],
    );

    let toolHasLooseProp = !hasObjSchema;
    for (const [, propSchema] of propEntries) {
      totalPropsCount += 1;
      if (isPropertyUntypedOrFreeform(propSchema)) {
        loosePropsCount += 1;
        toolHasLooseProp = true;
      }
    }

    const flags: ToolAuditFlag[] = [];
    if (!hasAnnotations) {
      flags.push("missing_annotations");
    }
    if (isSecretRead && rawReadOnlyHint === true) {
      flags.push("secret_read_marked_readonly");
    }
    if (!isSecretRead && isReadVerb && rawReadOnlyHint !== true && rawDestructiveHint === true) {
      flags.push("read_misannotated_destructive");
    }
    if (isWriteMisannotatedReadonly) {
      flags.push("write_misannotated_readonly");
    }
    if (!isSecretRead && isReadVerb && rawReadOnlyHint === false && rawDestructiveHint !== true) {
      flags.push("read_marked_non_readonly");
    }
    if (!isSecretRead && isIrreversibleDest && rawReadOnlyHint === false && rawDestructiveHint === false) {
      flags.push("destructive_marked_nondestructive");
    }
    if (rawReadOnlyHint === true && rawDestructiveHint === true) {
      flags.push("redundant_destructive_on_readonly");
    }
    if (estimatedTokens > 1_500) {
      flags.push("mega_schema");
    }
    if (descriptionLength > 400) {
      flags.push("verbose_description");
    }
    if (descriptionLength < 10) {
      flags.push("missing_description");
    }

    // God / combined upsert tool check
    const isNamedUpsert = GOD_UPSERT_NAME_PATTERN.test(normalizedName);
    const hasCreateUpdateSplit =
      effectiveAccessClass === "write" &&
      propertyCount >= 15 &&
      Array.from(createNouns).some(
        (noun) => updateNouns.has(noun) && normalizedName.endsWith(noun),
      );
    const isLargeWriteWithoutSplit =
      effectiveAccessClass === "write" && propertyCount >= 15 && !hasCreateUpdateSplit;
    if (isNamedUpsert || isLargeWriteWithoutSplit) {
      flags.push("god_upsert_tool");
    }

    if (isSqlTool) {
      flags.push("sql_query_tool");
    }
    if (isExecTool) {
      flags.push("shell_or_code_exec_tool");
    }
    if (toolHasLooseProp) {
      flags.push("loose_input_schema");
    }

    if (effectiveAccessClass === "write" && propEntries.length > 0) {
      const scopeProps = propEntries
        .map(([k]) => k)
        .filter((k) => RESOURCE_SCOPE_PROP_PATTERN.test(normalizeIdentifierForMatching(k)));
      if (scopeProps.length > 0 && !scopeProps.some((k) => requiredSet.has(k))) {
        flags.push("optional_scope_on_write");
      }
    }

    const title =
      typeof tool.title === "string" && tool.title.trim().length > 0
        ? tool.title.trim()
        : typeof tool.annotations?.title === "string" && tool.annotations.title.trim().length > 0
          ? tool.annotations.title.trim()
          : null;

    auditRows.push({
      name: tool.name,
      title,
      descriptionLength,
      estimatedTokens,
      hasAnnotations,
      rawReadOnlyHint,
      rawDestructiveHint,
      rawIdempotentHint,
      rawOpenWorldHint,
      effectiveAccessClass,
      heuristicAccessClass,
      capabilityKind,
      sqlArgPath,
      databaseArgPath,
      propertyCount,
      requiredCount: requiredSet.size,
      metaBytes,
      flags,
    });
  }

  // =========================================================================
  // Pillar 1: Annotation Hygiene (30 pts)
  // =========================================================================
  const p1Eval = evaluatePillar1(auditRows);
  const p1Checks = p1Eval.checks;
  const annotatedToolsCount = auditRows.filter((r) => r.hasAnnotations).length;

  // =========================================================================
  // Pillar 2: Context Efficiency (25 pts)
  // =========================================================================
  const p2Checks: ScoreCheckResult[] = [];
  const totalTokens = auditRows.reduce((acc, r) => acc + r.estimatedTokens, 0);

  // 2.1 ctx.total_tokens (12 pts)
  let totalTokensPts: number;
  let totalTokensSeverity: ScoreCheckSeverity;
  let totalTokensCritical = false;
  if (totalTokens <= 3_000) {
    totalTokensPts = 12;
    totalTokensSeverity = "pass";
  } else if (totalTokens <= 6_000) {
    totalTokensPts = 10;
    totalTokensSeverity = "info";
  } else if (totalTokens <= 10_000) {
    totalTokensPts = 7;
    totalTokensSeverity = "warn";
  } else if (totalTokens <= 15_000) {
    totalTokensPts = 4;
    totalTokensSeverity = "warn";
  } else if (totalTokens <= 25_000) {
    totalTokensPts = 2;
    totalTokensSeverity = "fail";
  } else {
    totalTokensPts = 0;
    totalTokensSeverity = "fail";
    totalTokensCritical = false;
  }

  const largestTools = [...auditRows]
    .sort((a, b) => b.estimatedTokens - a.estimatedTokens)
    .slice(0, 5);
  p2Checks.push({
    id: "ctx.total_tokens",
    pillar: "context_efficiency",
    title: "Total tools/list context token footprint",
    pointsAwarded: totalTokensPts,
    pointsMax: 12,
    severity: totalTokensSeverity,
    passed: totalTokensPts === 12,
    criticalFlag: totalTokensCritical,
    summary:
      totalTokensPts === 12
        ? `Compact tool surface: ${formatNumber(totalTokens)} estimated tokens across ${totalTools} tools.`
        : totalTokens > 25_000
          ? `Extreme context tax: ${formatNumber(totalTokens)} estimated tokens across ${totalTools} tools (exceeds 25,000-token threshold).`
          : `Raw tools/list consumes ${formatNumber(totalTokens)} estimated tokens across ${totalTools} tools (target <= 3,000 tokens).`,
    affectedTools: totalTokensPts < 12 ? largestTools.map((t) => t.name) : [],
    ...(totalTokensPts < 12
      ? {
          remediation:
            "Offer scoped toolsets or feature flags to trim default tools/list size, tighten verbose descriptions, and split mega-schemas into focused tools.",
        }
      : {}),
  });

  // 2.2 ctx.max_single_tool (5 pts)
  const maxSingleToolRow =
    auditRows.length > 0
      ? auditRows.reduce((max, row) =>
          row.estimatedTokens > max.estimatedTokens ? row : max,
        )
      : null;
  const maxSingleToolTokens = maxSingleToolRow?.estimatedTokens ?? 0;
  let maxSinglePts: number;
  let maxSingleSeverity: ScoreCheckSeverity;
  if (maxSingleToolTokens <= 500) {
    maxSinglePts = 5;
    maxSingleSeverity = "pass";
  } else if (maxSingleToolTokens <= 1_000) {
    maxSinglePts = 4;
    maxSingleSeverity = "warn";
  } else if (maxSingleToolTokens <= 1_500) {
    maxSinglePts = 2;
    maxSingleSeverity = "warn";
  } else {
    maxSinglePts = 0;
    maxSingleSeverity = "fail";
  }
  const oversizedTools = auditRows
    .filter((r) => r.estimatedTokens > 500)
    .sort((a, b) => b.estimatedTokens - a.estimatedTokens)
    .map((r) => r.name);
  p2Checks.push({
    id: "ctx.max_single_tool",
    pillar: "context_efficiency",
    title: "Largest single tool schema size",
    pointsAwarded: maxSinglePts,
    pointsMax: 5,
    severity: maxSingleSeverity,
    passed: maxSinglePts === 5,
    criticalFlag: false,
    summary:
      maxSingleToolRow === null
        ? "No tools to evaluate."
        : maxSinglePts === 5
          ? `Largest tool (${maxSingleToolRow.name}) is ${formatNumber(maxSingleToolTokens)} tokens (<= 500).`
          : `Largest tool ${maxSingleToolRow.name} consumes ${formatNumber(maxSingleToolTokens)} tokens (target <= 500 tokens).`,
    affectedTools: oversizedTools,
    ...(maxSinglePts < 5
      ? {
          remediation:
            "Split monolithic parameter schemas into narrower tools and remove repetitive inline enum essays from property descriptions.",
        }
      : {}),
  });

  // 2.3 ctx.tool_count (5 pts)
  let toolCountPts: number;
  let toolCountSeverity: ScoreCheckSeverity;
  if (totalTools <= 15) {
    toolCountPts = 5;
    toolCountSeverity = "pass";
  } else if (totalTools <= 25) {
    toolCountPts = 4;
    toolCountSeverity = "warn";
  } else if (totalTools <= 40) {
    toolCountPts = 2;
    toolCountSeverity = "warn";
  } else {
    toolCountPts = 0;
    toolCountSeverity = "fail";
  }
  p2Checks.push({
    id: "ctx.tool_count",
    pillar: "context_efficiency",
    title: "Total exposed tool count",
    pointsAwarded: toolCountPts,
    pointsMax: 5,
    severity: toolCountSeverity,
    passed: toolCountPts === 5,
    criticalFlag: false,
    summary:
      toolCountPts === 5
        ? `Focused surface with ${totalTools} exposed tools (<= 15).`
        : `Exposes ${totalTools} tools by default (target <= 15 tools per focused profile).`,
    affectedTools: [],
    ...(toolCountPts < 5
      ? {
          remediation:
            "Support opt-in toolsets (for example --toolsets issues,comments) or pair the server with an Agent Registrar Policy Pack to filter unused tools out of tools/list.",
        }
      : {}),
  });

  // 2.4 ctx.meta_and_bloat (3 pts)
  const metaBytesPct =
    totalSerializedBytes > 0
      ? Math.round((totalMetaBytes / totalSerializedBytes) * 1000) / 10
      : 0;
  const medianDescriptionChars = median(descriptionLengths);
  const metaOk = metaBytesPct < 5;
  const descLenOk = medianDescriptionChars <= 400;
  const metaAndBloatPts = Math.round((metaOk ? 1.5 : 0) + (descLenOk ? 1.5 : 0));
  const verboseDescTools = auditRows
    .filter((r) => r.flags.includes("verbose_description"))
    .map((r) => r.name);
  p2Checks.push({
    id: "ctx.meta_and_bloat",
    pillar: "context_efficiency",
    title: "Vendor _meta overhead and description brevity",
    pointsAwarded: metaAndBloatPts,
    pointsMax: 3,
    severity: metaAndBloatPts === 3 ? "pass" : "warn",
    passed: metaAndBloatPts === 3,
    criticalFlag: false,
    summary:
      metaAndBloatPts === 3
        ? `Low overhead: _meta is ${metaBytesPct}% of bytes (< 5%) and median description is ${medianDescriptionChars} chars (<= 400).`
        : `Overhead detected: _meta is ${metaBytesPct}% of payload bytes; median description is ${medianDescriptionChars} chars (target < 5% _meta and <= 400 chars).`,
    affectedTools: verboseDescTools,
    ...(metaAndBloatPts < 3
      ? {
          remediation:
            "Keep tool descriptions concise (<= 400 chars median) and move bulky vendor _meta blobs out of tools/list responses.",
        }
      : {}),
  });

  // =========================================================================
  // Pillar 3: Scopeability & Schema Safety (25 pts)
  // =========================================================================
  const p3Checks: ScoreCheckResult[] = [];
  const effectiveReadCount = auditRows.filter(
    (r) => r.effectiveAccessClass === "read",
  ).length;
  const effectiveWriteCount = totalTools - effectiveReadCount;

  // 3.1 scope.read_write_separation (7 pts)
  const godUpsertTools = auditRows
    .filter((r) => r.flags.includes("god_upsert_tool"))
    .map((r) => r.name);
  const zeroReadPenalty =
    totalTools >= 2 && p1Eval.readCandidateCount >= 1 && effectiveReadCount === 0 ? 2 : 0;
  const rwSepPts = Math.max(0, 7 - 2 * godUpsertTools.length - zeroReadPenalty);
  const rwSepSeverity: ScoreCheckSeverity =
    rwSepPts === 7 ? "pass" : rwSepPts >= 4 ? "warn" : "fail";
  p3Checks.push({
    id: "scope.read_write_separation",
    pillar: "scopeability",
    title: "Read/write separation and focused mutation tools",
    pointsAwarded: rwSepPts,
    pointsMax: 7,
    severity: rwSepSeverity,
    passed: rwSepPts === 7,
    criticalFlag: false,
    summary:
      rwSepPts === 7
        ? "Clean separation between read tools and focused write tools."
        : [
            godUpsertTools.length > 0
              ? `${godUpsertTools.length} combined upsert or wide-surface write tool(s) (${godUpsertTools.slice(0, 4).join(", ")}) complicate least-privilege scoping.`
              : null,
            zeroReadPenalty > 0
              ? `Server exposes ${effectiveWriteCount} write tools with 0 effective read-only tools.`
              : null,
          ]
            .filter(Boolean)
            .join(" "),
    affectedTools: godUpsertTools,
    ...(rwSepPts < 7
      ? {
          remediation:
            "Split combined save_*/upsert_*/manage_* tools into separate create and update actions, and annotate read tools so read-only profiles work without granting write access.",
        }
      : {}),
  });

  // 3.2 scope.unbounded_exec_tools (6 pts)
  const sqlTools = auditRows.filter((r) => r.capabilityKind === "sql_query");
  const execTools = auditRows.filter((r) => r.capabilityKind === "exec");
  const rawToolMap = new Map<string, McpRawTool>();
  for (const raw of rawTools) {
    rawToolMap.set(raw.name, raw);
  }

  const unboundedExecTools = execTools.filter(
    (row) => !hasNarrowExecAllowlist(rawToolMap.get(row.name)?.inputSchema),
  );
  const hasDedicatedReadOnlySql =
    sqlTools.some(
      (row) =>
        row.effectiveAccessClass === "read" ||
        /(?:read[_-]?only|select[_-]?only|readonly)/i.test(row.name),
    ) ||
    sqlTools.every((row) =>
      hasExplicitBooleanParam(rawToolMap.get(row.name)?.inputSchema, [
        "read_only",
        "readonly",
      ]),
    );

  let execPts = 6;
  let execSeverity: ScoreCheckSeverity = "pass";
  let execSummary = "No unbounded SQL or arbitrary shell/code execution tools exposed.";
  let execAffected: string[] = [];
  let execRemediation: string | undefined;

  if (unboundedExecTools.length > 0) {
    execPts = 1;
    execSeverity = "fail";
    execAffected = unboundedExecTools.map((t) => t.name);
    execSummary = `Exposes ${unboundedExecTools.length} arbitrary shell or code execution tool(s) (${execAffected.join(", ")}) without a narrow allowlist enum.`;
    execRemediation =
      "Replace open-ended shell/code execution inputs with narrow allowlisted action enums, or isolate behind strict sandbox and step-up approval policies.";
  } else if (sqlTools.length > 0 && !hasDedicatedReadOnlySql) {
    execPts = 3;
    execSeverity = "warn";
    execAffected = sqlTools.map((t) => t.name);
    for (const row of sqlTools) {
      if (!row.flags.includes("unbounded_sql_tool")) {
        row.flags.push("unbounded_sql_tool");
      }
    }
    execSummary = `Generic SQL tool (${execAffected.join(", ")}) accepts raw SQL strings without a dedicated read-only counterpart or readOnly parameter.`;
    execRemediation =
      "Expose a dedicated read-only SELECT tool (or explicit readOnly boolean parameter), and pair with Agent Registrar sql_policy to enforce read-only statement classes and LIMIT guards.";
  } else if (sqlTools.length > 0) {
    execSummary = `SQL tool (${sqlTools.map((t) => t.name).join(", ")}) provides explicit read-only separation.`;
  }

  p3Checks.push({
    id: "scope.unbounded_exec_tools",
    pillar: "scopeability",
    title: "SQL and arbitrary code execution containment",
    pointsAwarded: execPts,
    pointsMax: 6,
    severity: execSeverity,
    passed: execPts === 6,
    criticalFlag: false,
    summary: execSummary,
    affectedTools: execAffected,
    ...(execRemediation ? { remediation: execRemediation } : {}),
  });

  // 3.3 scope.schema_strictness (6 pts)
  const allHaveObjectProps = totalTools > 0 && toolsWithObjectProperties === totalTools;
  const looseRatio = totalPropsCount > 0 ? loosePropsCount / totalPropsCount : 0;
  const typedPropsOk = totalTools > 0 && (totalPropsCount === 0 ? allHaveObjectProps : looseRatio < 0.1);
  const optionalScopeWriteTools = auditRows
    .filter((r) => r.flags.includes("optional_scope_on_write"))
    .map((r) => r.name);
  const requiredScopeOk = optionalScopeWriteTools.length === 0;

  const schemaStrictPts =
    (allHaveObjectProps ? 2 : 0) + (typedPropsOk ? 2 : 0) + (requiredScopeOk ? 2 : 0);
  const schemaStrictSeverity: ScoreCheckSeverity =
    schemaStrictPts === 6 ? "pass" : schemaStrictPts >= 4 ? "warn" : "fail";
  const schemaStrictAffected = Array.from(
    new Set([
      ...auditRows.filter((r) => r.flags.includes("loose_input_schema")).map((r) => r.name),
      ...optionalScopeWriteTools,
    ]),
  );
  const strictIssues: string[] = [];
  if (!allHaveObjectProps) {
    strictIssues.push(
      `${totalTools - toolsWithObjectProperties} tool(s) lack type: "object" with explicit properties`,
    );
  }
  if (!typedPropsOk) {
    strictIssues.push(
      `${Math.round(looseRatio * 100)}% of input properties are untyped or freeform catch-all objects (>= 10%)`,
    );
  }
  if (!requiredScopeOk) {
    strictIssues.push(
      `${optionalScopeWriteTools.length} write tool(s) (${optionalScopeWriteTools.slice(0, 3).join(", ")}) leave resource-scope parameters optional`,
    );
  }

  p3Checks.push({
    id: "scope.schema_strictness",
    pillar: "scopeability",
    title: "Typed inputSchema and required resource scope on writes",
    pointsAwarded: schemaStrictPts,
    pointsMax: 6,
    severity: schemaStrictSeverity,
    passed: schemaStrictPts === 6,
    criticalFlag: false,
    summary:
      schemaStrictPts === 6
        ? "All tools declare typed object schemas and write tools require explicit resource-scope parameters."
        : `${strictIssues.join("; ")}.`,
    affectedTools: schemaStrictAffected,
    ...(schemaStrictPts < 6
      ? {
          remediation:
            "Declare type: \"object\" with typed properties on every tool, avoid catch-all additionalProperties: true objects, and mark resource-scope keys (such as team, repo, channel_id, path, or id) as required on write tools.",
        }
      : {}),
  });

  // 3.4 scope.param_consistency (3 pts)
  const driftingParamFamilies = detectDriftingParamFamilies(rawTools);
  const paramConsistencyPts =
    driftingParamFamilies.length === 0 ? 3 : driftingParamFamilies.length <= 2 ? 1 : 0;
  p3Checks.push({
    id: "scope.param_consistency",
    pillar: "scopeability",
    title: "Parameter naming consistency across tools",
    pointsAwarded: paramConsistencyPts,
    pointsMax: 3,
    severity: paramConsistencyPts === 3 ? "pass" : "warn",
    passed: paramConsistencyPts === 3,
    criticalFlag: false,
    summary:
      driftingParamFamilies.length === 0
        ? "Consistent parameter naming across tools for shared resource identifiers."
        : `Parameter naming drift detected across ${driftingParamFamilies.length} concept(s): ${driftingParamFamilies.slice(0, 3).map((f) => f.join(" vs ")).join("; ")}.`,
    affectedTools: [],
    ...(driftingParamFamilies.length > 0
      ? {
          remediation:
            "Standardize shared resource identifier keys across tools (for example use teamId or team_id consistently) so argument policies do not require duplicate rules.",
        }
      : {}),
  });

  // 3.5 scope.descriptions_and_output (3 pts)
  const missingDescTools = auditRows
    .filter((r) => r.flags.includes("missing_description"))
    .map((r) => r.name);
  const allHaveDesc = totalTools > 0 && missingDescTools.length === 0;
  const titleOrOutputCount = rawTools.filter((raw, idx) => {
    const row = auditRows[idx];
    return Boolean(row?.title) || isPlainRecord(raw.outputSchema);
  }).length;
  const titleOrOutputOk = totalTools > 0 && titleOrOutputCount / totalTools >= 0.5;
  const descOutPts = (allHaveDesc ? 2 : 0) + (titleOrOutputOk ? 1 : 0);
  p3Checks.push({
    id: "scope.descriptions_and_output",
    pillar: "scopeability",
    title: "Tool descriptions and structured title/outputSchema",
    pointsAwarded: descOutPts,
    pointsMax: 3,
    severity: descOutPts === 3 ? "pass" : descOutPts === 2 ? "info" : "warn",
    passed: descOutPts === 3,
    criticalFlag: false,
    summary:
      descOutPts === 3
        ? `All ${totalTools} tools have clear descriptions and ${titleOrOutputCount}/${totalTools} expose title or outputSchema.`
        : !allHaveDesc
          ? `${missingDescTools.length} tool(s) are missing a description of at least 10 characters.`
          : `All tools have descriptions, but only ${titleOrOutputCount}/${totalTools} expose MCP title or outputSchema (< 50%).`,
    affectedTools: missingDescTools,
    ...(descOutPts < 3
      ? {
          remediation:
            "Add concise descriptions (>= 10 chars) to every tool and expose MCP title or outputSchema metadata.",
        }
      : {}),
  });

  // =========================================================================
  // Pillar 4: Auth, Transport & Operational Safety (20 pts - Full Mode Only)
  // =========================================================================
  const p4Checks: ScoreCheckResult[] = [];
  let probeSummary: McpProbeSummary | undefined;

  if (input.probe?.transport === "http") {
    const http = input.probe.http;
    const nonFeedbackWriteCount = auditRows.filter((row) => {
      if (row.effectiveAccessClass !== "write") return false;
      const isBenignFeedback =
        effectiveReadCount > 0 &&
        row.rawDestructiveHint !== true &&
        PUBLIC_FEEDBACK_TOOL_PATTERN.test(normalizeIdentifierForMatching(row.name));
      return !isBenignFeedback;
    }).length;
    const p4Eval = evaluateHttpPillar4({
      http,
      effectiveWriteCount,
      nonFeedbackWriteCount,
    });
    probeSummary = p4Eval.probeSummary;
    p4Checks.push(...p4Eval.checks);
  } else if (input.probe?.transport === "stdio") {
    const stdio = input.probe.stdio;
    probeSummary = {
      transport: "stdio",
      wagStatus: "not_applicable",
      latencyMs: stdio.coldStartLatencyMs,
      cleanShutdown: stdio.cleanShutdown,
    };

    // 4B.1 ops.cold_start_latency (8 pts)
    const latency = stdio.coldStartLatencyMs;
    let latPts: number;
    let latSeverity: ScoreCheckSeverity;
    if (latency === null) {
      latPts = 6;
      latSeverity = "info";
    } else if (latency <= 2_500) {
      latPts = 8;
      latSeverity = "pass";
    } else if (latency <= 5_000) {
      latPts = 6;
      latSeverity = "info";
    } else if (latency <= 10_000) {
      latPts = 3;
      latSeverity = "warn";
    } else {
      latPts = 0;
      latSeverity = "fail";
    }
    p4Checks.push({
      id: "ops.cold_start_latency",
      pillar: "auth_transport",
      title: "Stdio cold-start connect and tools/list latency",
      pointsAwarded: latPts,
      pointsMax: 8,
      severity: latSeverity,
      passed: latPts === 8,
      criticalFlag: false,
      summary:
        latency === null
          ? "Cold-start latency was not recorded."
          : `Cold-start connect + tools/list completed in ${formatNumber(Math.round(latency))} ms (target <= 2,500 ms).`,
      affectedTools: [],
      ...(latPts < 8
        ? {
            remediation:
              "Defer heavy upstream cache syncs until tool invocation so stdio initialize + tools/list completes within 2,500 ms.",
          }
        : {}),
    });

    // 4B.2 ops.secret_env_hygiene (6 pts)
    const combinedArgvFindings = Array.from(
      new Set([...stdio.secretArgFindings, ...detectArgvSecrets(stdio.args)]),
    );
    const argvSafe = combinedArgvFindings.length === 0;
    p4Checks.push({
      id: "ops.secret_env_hygiene",
      pillar: "auth_transport",
      title: "Environment variable secret hygiene (no secrets in argv)",
      pointsAwarded: argvSafe ? 6 : 0,
      pointsMax: 6,
      severity: argvSafe ? "pass" : "critical",
      passed: argvSafe,
      criticalFlag: !argvSafe,
      summary: argvSafe
        ? "Zero secrets or credential flags detected in process CLI argv."
        : combinedArgvFindings.join("; "),
      affectedTools: [],
      ...(!argvSafe
        ? {
            remediation:
              "Read API tokens and credentials from environment variables instead of CLI flags so secrets are not exposed in process listings (ps/proc).",
          }
        : {}),
    });

    // 4B.3 ops.unauthenticated_listing (3 pts)
    const unauthStatus = stdio.unauthenticatedListingStatus;
    const unauthPts =
      unauthStatus === "clean" ? 3 : unauthStatus === "requires_creds" ? 2 : 0;
    p4Checks.push({
      id: "ops.unauthenticated_listing",
      pillar: "auth_transport",
      title: "Tool discovery behavior without live credentials",
      pointsAwarded: unauthPts,
      pointsMax: 3,
      severity: unauthPts === 3 ? "pass" : unauthPts === 2 ? "info" : "warn",
      passed: unauthPts === 3,
      criticalFlag: false,
      summary:
        unauthStatus === "clean"
          ? "tools/list succeeds cleanly without requiring live upstream credentials."
          : unauthStatus === "requires_creds"
            ? "Server requires live upstream credentials before listing tools (clean error)."
            : "Server hung or crashed during unauthenticated tools/list discovery.",
      affectedTools: [],
      ...(unauthPts < 3
        ? {
            remediation:
              "Allow static tools/list inspection without live upstream tokens so policy tooling can audit schemas in CI.",
          }
        : {}),
    });

    // 4B.4 ops.clean_shutdown (3 pts)
    p4Checks.push({
      id: "ops.clean_shutdown",
      pillar: "auth_transport",
      title: "Clean process shutdown on transport close",
      pointsAwarded: stdio.cleanShutdown ? 3 : 0,
      pointsMax: 3,
      severity: stdio.cleanShutdown ? "pass" : "warn",
      passed: stdio.cleanShutdown,
      criticalFlag: false,
      summary: stdio.cleanShutdown
        ? "Stdio process terminated cleanly within 2,000 ms of transport close."
        : "Stdio process did not exit cleanly within 2,000 ms of transport close.",
      affectedTools: [],
      ...(!stdio.cleanShutdown
        ? {
            remediation:
              "Close background timers, pools, and stdin listeners on transport EOF/SIGTERM so local routers do not leave orphan processes.",
          }
        : {}),
    });
  }

  // =========================================================================
  // Pillar Aggregation & Final Grade Calculation
  // =========================================================================
  const sumAwarded = (checks: readonly ScoreCheckResult[]): number =>
    checks.reduce((acc, c) => acc + c.pointsAwarded, 0);

  const p1Awarded = p1Eval.pointsAwarded;
  const p2Awarded = sumAwarded(p2Checks);
  const p3Awarded = sumAwarded(p3Checks);
  const p4Evaluated = mode === "full";
  const p4Awarded = p4Evaluated ? sumAwarded(p4Checks) : 0;

  const pillars: [PillarSummary, PillarSummary, PillarSummary, PillarSummary] = [
    {
      id: "annotation_hygiene",
      label: "Annotation Hygiene",
      pointsAwarded: p1Awarded,
      pointsMax: 30,
      percentage: Math.round((p1Awarded / 30) * 100),
      evaluated: true,
      checks: p1Checks,
    },
    {
      id: "context_efficiency",
      label: "Context Efficiency",
      pointsAwarded: p2Awarded,
      pointsMax: 25,
      percentage: Math.round((p2Awarded / 25) * 100),
      evaluated: true,
      checks: p2Checks,
    },
    {
      id: "scopeability",
      label: "Scopeability & Schema Safety",
      pointsAwarded: p3Awarded,
      pointsMax: 25,
      percentage: Math.round((p3Awarded / 25) * 100),
      evaluated: true,
      checks: p3Checks,
    },
    {
      id: "auth_transport",
      label: "Auth, Transport & Operational Safety",
      pointsAwarded: p4Awarded,
      pointsMax: 20,
      percentage: p4Evaluated ? Math.round((p4Awarded / 20) * 100) : 0,
      evaluated: p4Evaluated,
      ...(!p4Evaluated
        ? {
            note: "Not evaluated (run npx @agentregistrar/cli score for Auth & Transport checks)",
          }
        : {}),
      checks: p4Checks,
    },
  ];

  const allChecks = [...p1Checks, ...p2Checks, ...p3Checks, ...p4Checks];
  const rawPointsAwarded = p1Awarded + p2Awarded + p3Awarded + p4Awarded;
  const rawPointsMax = p4Evaluated ? 100 : 80;
  const score = p4Evaluated
    ? Math.max(0, Math.min(100, rawPointsAwarded))
    : Math.max(0, Math.min(100, Math.round((rawPointsAwarded / 80) * 100)));

  const criticalChecks = allChecks.filter((c) => c.criticalFlag);
  const criticalReasons = criticalChecks.map((c) => `${c.id}: ${c.summary}`);
  const uncappedGrade = gradeFromScore(score);
  const hardCapped =
    criticalChecks.length > 0 && gradeRank(uncappedGrade) > gradeRank("C+");
  const grade: McpScoreGrade = hardCapped ? "C+" : uncappedGrade;
  const gradeColor = gradeColorForGrade(grade);

  const partition = computeBaselinePolicyPartition(auditRows);

  const metrics: McpScoreReport["metrics"] = {
    totalTools,
    annotatedTools: annotatedToolsCount,
    annotationCoveragePct:
      totalTools > 0 ? Math.round((annotatedToolsCount / totalTools) * 100) : 0,
    effectiveReadTools: effectiveReadCount,
    effectiveWriteTools: effectiveWriteCount,
    sqlTools: sqlTools.length,
    execTools: execTools.length,
    secretReadFlaggedTools: p1Eval.secretReadFlaggedTools,
    misannotatedReadTools: p1Eval.misannotatedReadTools,
    misannotatedWriteTools: p1Eval.misannotatedWriteTools,
    totalTokens,
    maxSingleToolTokens,
    maxSingleToolName: maxSingleToolRow?.name ?? null,
    medianDescriptionChars,
    metaBytesPct,
    driftingParamFamilies,
  };

  const { headlineFinding, topIssues } = makeHeadlineFinding({
    checks: allChecks,
    tools: auditRows,
    metrics,
    projectedSavings: partition.projectedSavings,
  });

  return {
    rubricVersion: RUBRIC_VERSION,
    mode,
    serverName,
    slug,
    version,
    transport,
    testedAt,
    score,
    rawPointsAwarded,
    rawPointsMax,
    grade,
    uncappedGrade,
    gradeColor,
    hardCapped,
    criticalReasons,
    headlineFinding,
    topIssues,
    metrics,
    projectedSavings: partition.projectedSavings,
    pillars,
    checks: allChecks,
    tools: auditRows,
    ...(probeSummary ? { probeSummary } : {}),
  };
}
