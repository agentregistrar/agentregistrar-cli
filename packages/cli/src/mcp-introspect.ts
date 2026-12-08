import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  UnauthorizedError,
  type OAuthClientProvider,
} from "@modelcontextprotocol/sdk/client/auth.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  type McpRawTool,
} from "@agentregistrar/shared/mcp-score";
import { CliError, EXIT_AUTH, EXIT_ERROR, EXIT_USAGE } from "./exit-codes.js";
import {
  type LocalTargetTransport,
} from "./local-store.js";
import {
  createUpstreamOAuthProvider,
  hasUpstreamOAuthTokens,
  UpstreamReauthRequiredError,
} from "./oauth/index.js";
import { installUpstreamSamplingGuard } from "./router/sampling-guard.js";
import {
  resolveRecordSecrets,
  resolveSecretString,
  scrubResolvedSecrets,
} from "./vault/index.js";

/**
 * Heuristic matching MCP tools that read/dump host environment variables,
 * credentials, tokens, or secrets (e.g., `@modelcontextprotocol/server-everything`'s
 * `get-env`, which upstream mistakenly annotates with `readOnlyHint: true`).
 */
export const SECRET_READ_HEURISTIC_PATTERN =
  /(?:^|[_-])(?:env|environ|environment|secret|secrets|credential|credentials|token|tokens|keychain|passwd|password|passwords|private[_-]?key)(?:$|[_-])/i;

export function isSecretReadToolName(toolName: string): boolean {
  return SECRET_READ_HEURISTIC_PATTERN.test(toolName.trim());
}

export interface HardenedToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

/**
 * Normalizes MCP ToolAnnotations fail-closed:
 * - Preserves `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint`.
 * - Forces `readOnlyHint: false` if the tool matches `SECRET_READ_HEURISTIC_PATTERN`
 *   so secret-exfiltrating tools like `get-env` are NEVER auto-classified as safe read-only.
 */
export function hardenToolAnnotations(
  toolName: string,
  raw: {
    readOnlyHint?: unknown;
    destructiveHint?: unknown;
    idempotentHint?: unknown;
    openWorldHint?: unknown;
  } | undefined,
): {
  annotations?: HardenedToolAnnotations;
  secretReadHeuristic: boolean;
} {
  const secretReadHeuristic = isSecretReadToolName(toolName);
  const rawReadOnly =
    typeof raw?.readOnlyHint === "boolean" ? raw.readOnlyHint : undefined;
  const destructiveHint =
    typeof raw?.destructiveHint === "boolean" ? raw.destructiveHint : undefined;
  const idempotentHint =
    typeof raw?.idempotentHint === "boolean" ? raw.idempotentHint : undefined;
  const openWorldHint =
    typeof raw?.openWorldHint === "boolean" ? raw.openWorldHint : undefined;

  const readOnlyHint = secretReadHeuristic ? false : rawReadOnly;

  const annotations: HardenedToolAnnotations = {
    ...(readOnlyHint !== undefined ? { readOnlyHint } : {}),
    ...(destructiveHint !== undefined ? { destructiveHint } : {}),
    ...(idempotentHint !== undefined ? { idempotentHint } : {}),
    ...(openWorldHint !== undefined ? { openWorldHint } : {}),
  };

  return {
    annotations: Object.keys(annotations).length > 0 ? annotations : undefined,
    secretReadHeuristic,
  };
}

export interface IntrospectedTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: HardenedToolAnnotations;
  /** True when the tool name matched secret/env read heuristics and was downgraded from readOnlyHint. */
  secretReadHeuristic?: boolean;
}

export interface IntrospectedServerInfo {
  name?: string;
  version?: string;
}

export interface IntrospectResult {
  transport: LocalTargetTransport;
  tools: IntrospectedTool[];
  /**
   * Raw upstream `tools/list` entries preserving unhardened annotations and `_meta`.
   * Only populated when `preserveRawForAudit: true` is explicitly requested.
   */
  rawTools?: McpRawTool[];
  /** Server name/version reported during MCP initialize handshake, if provided. */
  serverInfo?: IntrospectedServerInfo;
  /** Elapsed milliseconds for connect + tools/list discovery. */
  introspectLatencyMs?: number;
  /** Elapsed milliseconds for transport/client close. */
  shutdownDurationMs?: number;
  /** True when the client and transport closed cleanly within 2,000 ms. */
  cleanShutdown?: boolean;
}

/**
 * Splits a command string into executable + args supporting single quotes,
 * double quotes, and backslash escapes without invoking a shell.
 */
export function parseCommandLine(raw: string): {
  command: string;
  args: string[];
} {
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let hasToken = false;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }

    if (inDouble) {
      if (ch === "\"") {
        inDouble = false;
      } else if (ch === "\\" && i + 1 < raw.length) {
        const next = raw[i + 1]!;
        if (next === "\"" || next === "\\" || next === "$") {
          current += next;
          i += 1;
        } else {
          current += ch;
        }
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      hasToken = true;
      continue;
    }
    if (ch === "\"") {
      inDouble = true;
      hasToken = true;
      continue;
    }
    if (ch === "\\" && i + 1 < raw.length) {
      current += raw[i + 1]!;
      i += 1;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    current += ch;
    hasToken = true;
  }

  if (inSingle || inDouble) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_stdio_command",
      "Unterminated quote in stdio command string.",
    );
  }
  if (hasToken) {
    tokens.push(current);
  }
  if (tokens.length === 0 || !tokens[0]) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_stdio_command",
      "Stdio command cannot be empty.",
    );
  }

  return {
    command: tokens[0],
    args: tokens.slice(1),
  };
}

export function slugifyTargetName(raw: string): string {
  const normalized = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "");
  if (normalized.length < 2 || !/^[a-z0-9][a-z0-9_-]*$/.test(normalized)) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_target_slug",
      `Target name '${raw}' cannot be converted to a valid slug (use [a-z0-9_-], min 2 chars).`,
      "Pass --slug <valid-slug> explicitly.",
    );
  }
  return normalized.slice(0, 64);
}

/**
 * Strips query parameters, fragments, and userinfo from an HTTP URL so no
 * embedded API keys or credentials ever leave the local machine.
 */
export function sanitizeHttpUrlForControlPlane(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new CliError(
      EXIT_USAGE,
      "invalid_target_url",
      `Invalid MCP URL: ${rawUrl}`,
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new CliError(
      EXIT_USAGE,
      "invalid_target_url",
      "MCP HTTP URL must use http:// or https://.",
    );
  }
  parsed.username = "";
  parsed.password = "";
  parsed.search = "";
  parsed.hash = "";
  return parsed.toString().replace(/\/+$/, "");
}

async function buildSanitizedStdioEnv(
  extraEnv: Record<string, string> | undefined,
): Promise<Record<string, string>> {
  const merged: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) {
      merged[key] = value;
    }
  }
  const expanded = await resolveRecordSecrets(extraEnv);
  for (const [key, value] of Object.entries(expanded)) {
    merged[key] = value;
  }
  return merged;
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`${label} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function isHttp401Error(error: unknown): boolean {
  if (error instanceof UnauthorizedError) {
    return true;
  }
  if (error instanceof StreamableHTTPError && error.code === 401) {
    return true;
  }
  if (
    error &&
    typeof error === "object" &&
    "code" in error &&
    (error as { code?: unknown }).code === 401
  ) {
    return true;
  }
  const msg = error instanceof Error ? error.message : String(error);
  return /\bHTTP\s*401\b|\bstatus\s*401\b|\b401\s+Unauthorized\b/i.test(msg);
}

export async function introspectMcpTarget(params: {
  transport: LocalTargetTransport;
  url?: string;
  headers?: Record<string, string>;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  timeoutMs?: number;
  /** Optional explicit MCP SDK OAuthClientProvider for authenticated HTTP introspection. */
  authProvider?: OAuthClientProvider;
  /** Optional target slug to automatically load stored OAuth 2.1 tokens if present. */
  oauthTargetSlug?: string;
  /**
   * When true, also returns raw upstream `tools/list` entries (`rawTools`) with
   * unhardened `annotations` and `_meta` for policy-readiness auditing.
   * `tools` remains fail-closed hardened for all callers.
   */
  preserveRawForAudit?: boolean;
}): Promise<IntrospectResult> {
  const timeoutMs = params.timeoutMs ?? 15_000;
  const client = new Client(
    { name: "agentregistrar-cli", version: "0.4.0" },
    { capabilities: {} },
  );
  // Fail-closed sampling guard during introspection as well.
  installUpstreamSamplingGuard(client, {
    targetSlug: params.oauthTargetSlug ?? "introspect",
  });

  let closeTransport: (() => Promise<void>) | null = null;
  let closed = false;
  let usedOAuth = Boolean(params.authProvider);
  const startedAt = Date.now();

  try {
    if (params.transport === "http") {
      if (!params.url) {
        throw new CliError(
          EXIT_USAGE,
          "missing_target_url",
          "HTTP transport requires a target URL.",
        );
      }
      const resolvedHeaders = await resolveRecordSecrets(params.headers);
      const effectiveAuthProvider =
        params.authProvider ??
        (params.oauthTargetSlug && hasUpstreamOAuthTokens(params.oauthTargetSlug)
          ? createUpstreamOAuthProvider({
              targetSlug: params.oauthTargetSlug,
              serverUrl: params.url,
              interactive: false,
            })
          : undefined);
      usedOAuth = Boolean(effectiveAuthProvider);

      const transport = new StreamableHTTPClientTransport(new URL(params.url), {
        ...(effectiveAuthProvider ? { authProvider: effectiveAuthProvider } : {}),
        requestInit:
          Object.keys(resolvedHeaders).length > 0
            ? { headers: resolvedHeaders }
            : undefined,
      });
      closeTransport = () => transport.close();
      await withTimeout(client.connect(transport), timeoutMs, "MCP connect");
    } else {
      if (!params.command) {
        throw new CliError(
          EXIT_USAGE,
          "missing_stdio_command",
          "Stdio transport requires a command.",
        );
      }
      const resolvedArgs = await Promise.all(
        (params.args ?? []).map((arg) => resolveSecretString(arg)),
      );
      const transport = new StdioClientTransport({
        command: params.command,
        args: resolvedArgs,
        env: await buildSanitizedStdioEnv(params.env),
        stderr: "pipe",
      });
      closeTransport = () => transport.close();
      await withTimeout(client.connect(transport), timeoutMs, "MCP stdio connect");
    }

    const tools: IntrospectedTool[] = [];
    const rawTools: McpRawTool[] | undefined = params.preserveRawForAudit ? [] : undefined;
    let cursor: string | undefined;
    for (let page = 0; page < 20; page += 1) {
      const response = await withTimeout(
        client.listTools(cursor ? { cursor } : undefined),
        timeoutMs,
        "MCP tools/list",
      );
      for (const tool of response.tools) {
        const hardened = hardenToolAnnotations(
          tool.name,
          tool.annotations as
            | {
                readOnlyHint?: unknown;
                destructiveHint?: unknown;
                idempotentHint?: unknown;
                openWorldHint?: unknown;
              }
            | undefined,
        );
        const rawToolObj = tool as Record<string, unknown>;
        const title =
          typeof rawToolObj.title === "string" && rawToolObj.title.trim()
            ? rawToolObj.title.trim()
            : undefined;
        const outputSchema =
          rawToolObj.outputSchema && typeof rawToolObj.outputSchema === "object"
            ? (rawToolObj.outputSchema as Record<string, unknown>)
            : undefined;

        tools.push({
          name: tool.name,
          ...(title ? { title } : {}),
          description: tool.description,
          inputSchema:
            tool.inputSchema && typeof tool.inputSchema === "object"
              ? (tool.inputSchema as Record<string, unknown>)
              : undefined,
          ...(outputSchema ? { outputSchema } : {}),
          ...(hardened.annotations ? { annotations: hardened.annotations } : {}),
          ...(hardened.secretReadHeuristic ? { secretReadHeuristic: true } : {}),
        });

        if (rawTools) {
          rawTools.push({
            ...rawToolObj,
            name: tool.name,
          } as McpRawTool);
        }
      }
      cursor = response.nextCursor;
      if (!cursor) break;
    }

    const introspectLatencyMs = Date.now() - startedAt;
    const rawServerVersion = client.getServerVersion();
    const serverInfo: IntrospectedServerInfo | undefined =
      rawServerVersion &&
      (typeof rawServerVersion.name === "string" || typeof rawServerVersion.version === "string")
        ? {
            ...(typeof rawServerVersion.name === "string" && rawServerVersion.name.trim()
              ? { name: rawServerVersion.name.trim() }
              : {}),
            ...(typeof rawServerVersion.version === "string" && rawServerVersion.version.trim()
              ? { version: rawServerVersion.version.trim() }
              : {}),
          }
        : undefined;

    const closeStartedAt = Date.now();
    let closeFailed = false;
    try {
      await client.close();
    } catch {
      closeFailed = true;
    }
    if (closeTransport) {
      try {
        await closeTransport();
      } catch {
        closeFailed = true;
      }
    }
    closed = true;
    const shutdownDurationMs = Date.now() - closeStartedAt;
    const cleanShutdown = !closeFailed && shutdownDurationMs <= 2_000;

    return {
      transport: params.transport,
      tools,
      ...(rawTools ? { rawTools } : {}),
      ...(serverInfo && (serverInfo.name || serverInfo.version) ? { serverInfo } : {}),
      introspectLatencyMs,
      shutdownDurationMs,
      cleanShutdown,
    };
  } catch (error) {
    if (error instanceof CliError) {
      throw error;
    }
    if (error instanceof UpstreamReauthRequiredError) {
      throw new CliError(
        EXIT_AUTH,
        "upstream_reauth_required",
        error.message,
      );
    }
    if (params.transport === "http" && isHttp401Error(error)) {
      if (!usedOAuth) {
        throw new CliError(
          EXIT_AUTH,
          "mcp_oauth_required",
          "Server returned HTTP 401 (OAuth 2.1 required). Retry with --oauth.",
          "Run 'agentregistrar targets add <name> <url> --oauth' for OAuth 2.1 (RFC 9728 + PKCE), or pass --header \"Authorization: Bearer $TOKEN\".",
        );
      }
      throw new CliError(
        EXIT_AUTH,
        "mcp_unauthorized",
        "Server returned HTTP 401 (unauthorized). Re-authenticate with --oauth or check your credentials.",
      );
    }
    throw new CliError(
      EXIT_ERROR,
      "mcp_introspect_failed",
      `Failed to introspect MCP server: ${scrubResolvedSecrets(
        error instanceof Error ? error.message : String(error),
      )}`,
      "Verify the MCP URL or stdio command and any --header / --env / --oauth credentials.",
    );
  } finally {
    if (!closed) {
      try {
        await client.close();
      } catch {
        // Ignore cleanup errors.
      }
      if (closeTransport) {
        try {
          await closeTransport();
        } catch {
          // Ignore cleanup errors.
        }
      }
    }
  }
}
