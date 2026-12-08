/**
 * Pure-TS parser and URL/argv hygiene helpers for MCP Policy-Readiness scoring.
 * Zero Node, DB, or HTTP dependencies.
 */

import type {
  McpRawTool,
  McpScoreReport,
  McpToolAnnotations,
  McpTransportKind,
  ParsedToolsListInput,
  ScorecardServerEntry,
  ToolAuditRow,
} from "./types";

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Converts a display name, npm package, or hostname into a valid target slug
 * matching LocalPolicyTargetEntrySchema (`[a-z0-9][a-z0-9_-]*`, 2-64 chars).
 */
export function slugifyServerName(raw: string, fallback = "mcp-server"): string {
  const normalized = raw
    .trim()
    .toLowerCase()
    .replace(/^@/, "")
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "")
    .replace(/-{2,}/g, "-");

  if (normalized.length < 2 || !/^[a-z0-9][a-z0-9_-]*$/.test(normalized)) {
    return fallback;
  }
  return normalized.slice(0, 64);
}

/**
 * Strips query parameters, fragments, and userinfo from an HTTP(S) URL so
 * embedded credentials or tokens never leak into exported reports or YAML.
 */
export function sanitizeHttpUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid HTTP URL: ${rawUrl}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("MCP HTTP URL must use http:// or https://.");
  }
  parsed.username = "";
  parsed.password = "";
  parsed.search = "";
  parsed.hash = "";
  return parsed.toString().replace(/\/+$/, "");
}

const SECRET_FLAG_NAMES = new Set([
  "--token",
  "-token",
  "--api-key",
  "--apikey",
  "--api_key",
  "--password",
  "--passwd",
  "--pass",
  "--secret",
  "--client-secret",
  "--access-token",
  "--auth-token",
  "--bearer",
  "--authorization",
  "--private-key",
  "--key",
]);

const SECRET_FLAG_PREFIX_PATTERN =
  /^--?(?:api[-_]?key|token|access[-_]?token|auth[-_]?token|password|passwd|secret|client[-_]?secret|private[-_]?key|bearer|authorization)=(.+)$/i;

const RAW_SECRET_VALUE_PATTERN =
  /^(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|ntn_[A-Za-z0-9]{20,}|lin_api_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})$/;

const CONNECTION_STRING_CREDS_PATTERN =
  /^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?):\/\/[^/\s:@]+:[^/\s@]+@/i;

function isPlaceholderValue(value: string): boolean {
  const trimmed = value.trim();
  return (
    trimmed.length === 0 ||
    trimmed.startsWith("$") ||
    trimmed.startsWith("${") ||
    trimmed === "REDACTED" ||
    trimmed === "<REDACTED>" ||
    /^<[A-Z0-9_]+>$/.test(trimmed)
  );
}

/**
 * Inspects stdio CLI arguments for secret-like flags or literal credential values.
 * Returns redacted finding descriptions (never includes raw secret values).
 */
export function detectArgvSecrets(args: readonly string[]): string[] {
  const findings: string[] = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? "";
    const lower = arg.toLowerCase();

    const eqMatch = SECRET_FLAG_PREFIX_PATTERN.exec(arg);
    if (eqMatch) {
      const flagName = arg.slice(0, arg.indexOf("="));
      const val = eqMatch[1] ?? "";
      if (!isPlaceholderValue(val)) {
        findings.push(`CLI argument ${flagName}=<redacted> passes a secret via process argv`);
      }
      continue;
    }

    if (SECRET_FLAG_NAMES.has(lower)) {
      const nextVal = args[i + 1];
      if (nextVal !== undefined && !nextVal.startsWith("-") && !isPlaceholderValue(nextVal)) {
        findings.push(`CLI flag ${arg} <redacted> passes a secret via process argv`);
        i += 1;
      } else {
        findings.push(`CLI flag ${arg} passes a secret parameter via process argv`);
      }
      continue;
    }

    if (!isPlaceholderValue(arg) && RAW_SECRET_VALUE_PATTERN.test(arg)) {
      findings.push(`CLI arg[${i}] contains a raw credential token in process argv`);
      continue;
    }

    if (!isPlaceholderValue(arg) && CONNECTION_STRING_CREDS_PATTERN.test(arg)) {
      findings.push(`CLI arg[${i}] contains embedded credentials in a connection URI`);
    }
  }

  return findings;
}

/**
 * Returns a copy of stdio `args` with any secret-like flag values or literal
 * credential tokens replaced by a safe `$ENV_VAR` placeholder.
 */
export function redactStdioArgs(args: readonly string[], slug: string): string[] {
  const upperPrefix = slugifyServerName(slug, "mcp")
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "_");
  const placeholder = `$${upperPrefix}_TOKEN`;
  const out: string[] = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? "";
    const lower = arg.toLowerCase();

    const eqMatch = SECRET_FLAG_PREFIX_PATTERN.exec(arg);
    if (eqMatch) {
      const flagName = arg.slice(0, arg.indexOf("="));
      const val = eqMatch[1] ?? "";
      out.push(isPlaceholderValue(val) ? arg : `${flagName}=${placeholder}`);
      continue;
    }

    if (SECRET_FLAG_NAMES.has(lower)) {
      out.push(arg);
      const nextVal = args[i + 1];
      if (nextVal !== undefined && !nextVal.startsWith("-")) {
        out.push(isPlaceholderValue(nextVal) ? nextVal : placeholder);
        i += 1;
      }
      continue;
    }

    if (!isPlaceholderValue(arg) && RAW_SECRET_VALUE_PATTERN.test(arg)) {
      out.push(placeholder);
      continue;
    }

    if (!isPlaceholderValue(arg) && CONNECTION_STRING_CREDS_PATTERN.test(arg)) {
      out.push(
        arg.replace(
          /^([a-z0-9+.-]+:\/\/)([^/\s:@]+):([^/\s@]+)@/i,
          `$1$2:${placeholder}@`,
        ),
      );
      continue;
    }

    out.push(arg);
  }

  return out;
}

function normalizeAnnotations(raw: unknown): McpToolAnnotations | undefined {
  if (!isPlainRecord(raw)) {
    return undefined;
  }
  const out: McpToolAnnotations = {};
  for (const [k, v] of Object.entries(raw)) {
    out[k] = v;
  }
  return out;
}

function normalizeRawTool(candidate: unknown, index: number): McpRawTool {
  if (!isPlainRecord(candidate)) {
    throw new Error(`Tool at index ${index} must be a JSON object.`);
  }
  const rawName = candidate.name;
  if (typeof rawName !== "string" || rawName.trim().length === 0) {
    throw new Error(`Tool at index ${index} is missing a non-empty string "name".`);
  }

  const tool: McpRawTool = {
    name: rawName.trim(),
  };

  if (typeof candidate.title === "string" && candidate.title.trim().length > 0) {
    tool.title = candidate.title.trim();
  }
  if (typeof candidate.description === "string") {
    tool.description = candidate.description;
  }
  if (isPlainRecord(candidate.inputSchema)) {
    tool.inputSchema = candidate.inputSchema;
  } else if (isPlainRecord(candidate.input_schema)) {
    tool.inputSchema = candidate.input_schema;
  }
  if (isPlainRecord(candidate.outputSchema)) {
    tool.outputSchema = candidate.outputSchema;
  } else if (isPlainRecord(candidate.output_schema)) {
    tool.outputSchema = candidate.output_schema;
  }
  const annotations = normalizeAnnotations(candidate.annotations);
  if (annotations) {
    tool.annotations = annotations;
  }
  if (isPlainRecord(candidate._meta)) {
    tool._meta = candidate._meta;
  }

  // Preserve any extra vendor properties so token estimation matches raw payload.
  for (const [key, value] of Object.entries(candidate)) {
    if (
      key === "name" ||
      key === "title" ||
      key === "description" ||
      key === "inputSchema" ||
      key === "input_schema" ||
      key === "outputSchema" ||
      key === "output_schema" ||
      key === "annotations" ||
      key === "_meta"
    ) {
      continue;
    }
    tool[key] = value;
  }

  return tool;
}

function isToolAuditRow(candidate: unknown): candidate is ToolAuditRow {
  if (!isPlainRecord(candidate)) return false;
  return (
    typeof candidate.name === "string" &&
    typeof candidate.estimatedTokens === "number" &&
    typeof candidate.effectiveAccessClass === "string" &&
    Array.isArray(candidate.flags)
  );
}

function isScoreReportShape(candidate: unknown): candidate is McpScoreReport {
  if (!isPlainRecord(candidate)) return false;
  return (
    typeof candidate.rubricVersion === "string" &&
    typeof candidate.score === "number" &&
    typeof candidate.grade === "string" &&
    Array.isArray(candidate.pillars) &&
    Array.isArray(candidate.checks) &&
    Array.isArray(candidate.tools)
  );
}

function isScorecardEntryShape(candidate: unknown): candidate is ScorecardServerEntry {
  if (!isPlainRecord(candidate)) return false;
  return (
    candidate.schemaVersion === 1 &&
    typeof candidate.slug === "string" &&
    typeof candidate.name === "string" &&
    isScoreReportShape(candidate.report)
  );
}

function auditRowsToApproxRawTools(rows: readonly ToolAuditRow[]): McpRawTool[] {
  return rows.map((row) => {
    const annotations: McpToolAnnotations = {};
    if (typeof row.rawReadOnlyHint === "boolean") {
      annotations.readOnlyHint = row.rawReadOnlyHint;
    }
    if (typeof row.rawDestructiveHint === "boolean") {
      annotations.destructiveHint = row.rawDestructiveHint;
    }
    if (typeof row.rawIdempotentHint === "boolean") {
      annotations.idempotentHint = row.rawIdempotentHint;
    }
    if (typeof row.rawOpenWorldHint === "boolean") {
      annotations.openWorldHint = row.rawOpenWorldHint;
    }

    return {
      name: row.name,
      ...(row.title ? { title: row.title } : {}),
      ...(Object.keys(annotations).length > 0 ? { annotations } : {}),
    };
  });
}

/**
 * Parses arbitrary MCP `tools/list` inputs for both CLI offline grading and
 * browser-side paste grading.
 *
 * Accepts:
 * 1. JSON-RPC envelope: `{ result: { tools: [...] } }`
 * 2. Plain object: `{ tools: [...] }`
 * 3. Raw array: `[ { name: "...", ... }, ... ]`
 * 4. Exported `report.json` (`ScorecardServerEntry` or `McpScoreReport`)
 */
export function parseToolsListInput(raw: string | unknown): ParsedToolsListInput {
  let parsed: unknown = raw;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error("Input is empty. Paste MCP tools/list JSON or a report.json file.");
    }
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`Invalid JSON input: ${msg}`);
    }
  }

  if (Array.isArray(parsed)) {
    return {
      tools: parsed.map((item, idx) => normalizeRawTool(item, idx)),
      sourceFormat: "tools_array",
    };
  }

  if (!isPlainRecord(parsed)) {
    throw new Error(
      "Expected a JSON array of tools, { tools: [...] }, JSON-RPC { result: { tools: [...] } }, or an exported report.json.",
    );
  }

  // Case 4a: Exported ScorecardServerEntry (servers/<slug>/report.json)
  if (isScorecardEntryShape(parsed)) {
    const reportTools: readonly unknown[] = parsed.report.tools;
    const rawTools = reportTools.every(isToolAuditRow)
      ? auditRowsToApproxRawTools(reportTools)
      : reportTools.map((item, idx) => normalizeRawTool(item, idx));
    return {
      tools: rawTools,
      sourceFormat: "scorecard_entry",
      existingEntry: parsed,
      existingReport: parsed.report,
      metadata: {
        serverName: parsed.name,
        slug: parsed.slug,
        version: parsed.version,
        transport: parsed.transport,
      },
    };
  }

  // Case 4b: Standalone McpScoreReport JSON
  if (isScoreReportShape(parsed)) {
    const reportTools: readonly unknown[] = parsed.tools;
    const rawTools = reportTools.every(isToolAuditRow)
      ? auditRowsToApproxRawTools(reportTools)
      : reportTools.map((item, idx) => normalizeRawTool(item, idx));
    return {
      tools: rawTools,
      sourceFormat: "score_report",
      existingReport: parsed,
      metadata: {
        serverName: parsed.serverName,
        slug: parsed.slug,
        version: parsed.version,
        transport: parsed.transport,
      },
    };
  }

  // Case 1: JSON-RPC { result: { tools: [...] } }
  if (isPlainRecord(parsed.result) && Array.isArray(parsed.result.tools)) {
    return {
      tools: parsed.result.tools.map((item, idx) => normalizeRawTool(item, idx)),
      sourceFormat: "jsonrpc",
    };
  }

  // Case 2: Plain { tools: [...] } (with optional metadata hints)
  if (Array.isArray(parsed.tools)) {
    const metadata: ParsedToolsListInput["metadata"] = {};
    if (typeof parsed.serverName === "string" && parsed.serverName.trim()) {
      metadata.serverName = parsed.serverName.trim();
    } else if (typeof parsed.name === "string" && parsed.name.trim()) {
      metadata.serverName = parsed.name.trim();
    }
    if (typeof parsed.slug === "string" && parsed.slug.trim()) {
      metadata.slug = parsed.slug.trim();
    }
    if (typeof parsed.version === "string" && parsed.version.trim()) {
      metadata.version = parsed.version.trim();
    }
    if (
      parsed.transport === "http" ||
      parsed.transport === "stdio" ||
      parsed.transport === "unknown"
    ) {
      metadata.transport = parsed.transport as McpTransportKind;
    }

    return {
      tools: parsed.tools.map((item, idx) => normalizeRawTool(item, idx)),
      sourceFormat: "tools_object",
      ...(Object.keys(metadata).length > 0 ? { metadata } : {}),
    };
  }

  throw new Error(
    "Unrecognized JSON shape. Expected { result: { tools: [...] } }, { tools: [...] }, a tool array, or an exported report.json.",
  );
}
