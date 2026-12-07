/**
 * Pure-TS MCP `tools/list` auto-classifier and policy-based tool filter.
 * Zero Node, DB, or HTTP dependencies.
 */
import type {
  PdpAccessMode,
  PdpCatalogToolInput,
  ToolCapabilityKind,
} from "@agentregistrar/shared";
import type { EvaluatePolicyResult } from "./evaluate";

const SQL_TOOL_NAME_PATTERN =
  /^(?:.*_)?(run_query|query|execute_sql|sql_query|run_sql|exec_sql|db_query|execute_query|sql)$/i;

const SQL_ARG_CANDIDATES = ["sql", "query", "statement", "sql_query"] as const;
const DB_ARG_CANDIDATES = [
  "database",
  "db",
  "db_name",
  "database_name",
  "schema",
  "catalog",
] as const;

const READ_HEURISTIC_PATTERN =
  /^(?:(?:api|notion|slack|github|linear|stripe|sentry)[_-])?(?:get|list|search|find|read|retrieve|query|describe|fetch|lookup|view|show|check|count)(?:[_-]|$)/i;
const DESTRUCTIVE_HEURISTIC_PATTERN =
  /^(?:(?:api|notion|slack|github|linear|stripe|sentry)[_-])?(?:delete|drop|remove|destroy|purge|truncate|merge|push|send|post|put|patch|create|update|append|move|archive|trash|write|save|share|unshare|retire|restore|mark|prepare|exec|execute|run)(?:[_-]|$)|(?:[_-](?:delete|drop|remove|destroy|purge|truncate|create|update|append|write)(?:[_-]|$))/i;

export interface ClassifiedCatalogTool {
  tool_name: string;
  access_class: PdpAccessMode;
  read_only_hint: boolean;
  destructive_hint: boolean;
  description: string | null;
  heuristic_access_class: PdpAccessMode;
  heuristic_destructive: boolean;
  capability_kind: ToolCapabilityKind;
  sql_arg_path: string | null;
  database_arg_path: string | null;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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

/**
 * Deterministically classifies an MCP tool from its annotations, name
 * heuristics, and `inputSchema` (auto-detecting generic SQL query tools).
 *
 * Fail-closed MCP spec invariant: `access_class` is `"read"` ONLY when
 * `annotations.readOnlyHint === true`. Per the MCP specification,
 * `destructiveHint` defaults to `true` and is only meaningful when
 * `readOnlyHint` is `false`. Secret-read tools are kept safe by forcing
 * `readOnlyHint: false` in `hardenToolAnnotations`. Advisory heuristics never
 * relax `access_class`.
 */
export function classifyCatalogTool(
  tool: PdpCatalogToolInput,
): ClassifiedCatalogTool {
  const toolName = tool.name.trim();
  const readOnlyHint = tool.annotations?.readOnlyHint === true;
  const destructiveHint =
    !readOnlyHint && tool.annotations?.destructiveHint === true;
  const accessClass: PdpAccessMode = readOnlyHint ? "read" : "write";

  const heuristicDestructive = DESTRUCTIVE_HEURISTIC_PATTERN.test(toolName);
  const heuristicRead =
    !heuristicDestructive &&
    !destructiveHint &&
    (readOnlyHint || READ_HEURISTIC_PATTERN.test(toolName));

  const detectedSqlArg = SQL_TOOL_NAME_PATTERN.test(toolName)
    ? findMatchingSchemaKey(tool.inputSchema, SQL_ARG_CANDIDATES)
    : null;
  const detectedDbArg = findMatchingSchemaKey(
    tool.inputSchema,
    DB_ARG_CANDIDATES,
  );

  const capabilityKind: ToolCapabilityKind =
    tool.capability_kind ?? (detectedSqlArg ? "sql_query" : "standard");

  const sqlArgPath =
    tool.sql_arg_path !== undefined
      ? tool.sql_arg_path
      : capabilityKind === "sql_query"
        ? (detectedSqlArg ?? "sql")
        : null;

  const databaseArgPath =
    tool.database_arg_path !== undefined
      ? tool.database_arg_path
      : detectedDbArg;

  const description =
    typeof tool.description === "string" && tool.description.trim().length > 0
      ? tool.description.trim()
      : null;

  return {
    tool_name: toolName,
    access_class: accessClass,
    read_only_hint: readOnlyHint,
    destructive_hint: destructiveHint,
    description,
    heuristic_access_class: heuristicRead ? "read" : "write",
    heuristic_destructive: heuristicDestructive,
    capability_kind: capabilityKind,
    sql_arg_path: sqlArgPath,
    database_arg_path: databaseArgPath,
  };
}

export interface McpToolDefinitionLike {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface FilterToolsForPolicyResult<T extends McpToolDefinitionLike> {
  tools: T[];
  total_tools: number;
  allowed_tools_count: number;
  removed_tools_count: number;
  estimated_tokens_before: number;
  estimated_tokens_after: number;
  estimated_tokens_saved: number;
  savings_percent: number;
}

function estimateToolTokens(tool: unknown): number {
  const serialized = JSON.stringify(tool);
  return Math.max(1, Math.ceil(serialized.length / 4));
}

/**
 * Filters an upstream MCP `tools/list` payload using a {@link EvaluatePolicyResult},
 * optionally annotating allowed `sql_query` tools with `[Scoped: read-only SQL]`
 * when `effective_mode === "read"`, and returning an estimated token savings report.
 */
export function filterToolsForPolicy<T extends McpToolDefinitionLike>(params: {
  tools: readonly T[];
  evaluation: EvaluatePolicyResult;
  targetSlug?: string;
  sqlToolNames?: ReadonlySet<string>;
  annotateSqlScope?: boolean;
}): FilterToolsForPolicyResult<T> {
  const allowedList =
    params.targetSlug &&
    params.targetSlug in params.evaluation.allowed_tools_by_target
      ? (params.evaluation.allowed_tools_by_target[params.targetSlug] ?? [])
      : params.evaluation.allowed_tools;

  const allowedSet = new Set(allowedList);
  const annotateSql =
    params.annotateSqlScope !== false &&
    params.evaluation.effective_mode === "read";

  let tokensBefore = 0;
  let tokensAfter = 0;
  const filtered: T[] = [];

  for (const tool of params.tools) {
    tokensBefore += estimateToolTokens(tool);
    if (!allowedSet.has(tool.name)) {
      continue;
    }

    let outTool = tool;
    const isSqlTool =
      params.sqlToolNames?.has(tool.name) ||
      (SQL_TOOL_NAME_PATTERN.test(tool.name) &&
        findMatchingSchemaKey(tool.inputSchema, SQL_ARG_CANDIDATES) !== null);

    if (annotateSql && isSqlTool) {
      const hint = "[Scoped: read-only SQL]";
      const existingDesc = tool.description?.trim() ?? "";
      if (!existingDesc.includes(hint)) {
        outTool = {
          ...tool,
          description: existingDesc ? `${existingDesc} ${hint}` : hint,
        };
      }
    }

    tokensAfter += estimateToolTokens(outTool);
    filtered.push(outTool);
  }

  const totalTools = params.tools.length;
  const allowedToolsCount = filtered.length;
  const removedToolsCount = Math.max(0, totalTools - allowedToolsCount);
  const tokensSaved = Math.max(0, tokensBefore - tokensAfter);
  const savingsPercent =
    tokensBefore > 0
      ? Math.round((tokensSaved / tokensBefore) * 1000) / 10
      : 0;

  return {
    tools: filtered,
    total_tools: totalTools,
    allowed_tools_count: allowedToolsCount,
    removed_tools_count: removedToolsCount,
    estimated_tokens_before: tokensBefore,
    estimated_tokens_after: tokensAfter,
    estimated_tokens_saved: tokensSaved,
    savings_percent: savingsPercent,
  };
}
