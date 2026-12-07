import { parseArgs } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { z } from "zod";
import { resolveCliSettings } from "../config.js";
import { CliError, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { printJson, renderTable } from "../output.js";

const SlugSchema = z
  .string()
  .trim()
  .min(2)
  .max(64)
  .regex(
    /^[a-z0-9][a-z0-9_-]*$/,
    "Target slug must start with [a-z0-9] and contain only [a-z0-9_-]",
  );

const HttpUrlSchema = z
  .string()
  .trim()
  .min(1)
  .max(2048)
  .refine(
    (value) => {
      if (/\s/.test(value)) return false;
      try {
        const parsed = new URL(value);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
      } catch {
        return false;
      }
    },
    { message: "Must be an absolute http:// or https:// URL without spaces" },
  );

const SyncCatalogArgsSchema = z.object({
  controlPlane: HttpUrlSchema.transform((val) => val.replace(/\/+$/, "")),
  org: z.string().trim().min(1).max(128).optional(),
  target: SlugSchema,
  targetName: z.string().trim().min(1).max(128).optional(),
  mcpUrl: HttpUrlSchema,
  token: z.string().trim().min(1, "Gateway token (--token) is required"),
  mcpBearer: z.string().trim().min(1).optional(),
  timeoutMs: z.coerce.number().int().min(1000).max(120000).default(15000),
  json: z.boolean().default(false),
});

interface DiscoveredTool {
  name: string;
  description?: string;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
  };
}

interface CatalogSyncApiResponse {
  target: {
    id: string;
    slug: string;
    name: string;
    catalog_version: number;
    last_synced_at: string;
  };
  changed: boolean;
  tools_count: number;
  tools: Array<{
    tool_name: string;
    access_class: "read" | "write";
    read_only_hint: boolean;
    destructive_hint: boolean;
  }>;
}

function printSyncCatalogHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar gateway sync-catalog [options]

Options:
  --control-plane <url>  Agent Registrar base URL (env: AR_API_URL / AGENTREGISTRAR_CONTROL_PLANE_URL,
                         default: https://agentregistrar.dev)
  --org <slug|id>        Organization slug or UUID label for audit output (env: AR_ORG / AGENTREGISTRAR_ORG)
  --target <slug>        Target MCP slug in Agent Registrar (env: AGENTREGISTRAR_TARGET)
  --target-name <name>   Optional human-readable target name
  --mcp-url <url>        Upstream MCP Streamable HTTP endpoint URL (env: MCP_URL)
  --token <key>          Agent Registrar gateway key ar_gw_... (env: AR_GATEWAY_KEY / AGENTREGISTRAR_GATEWAY_KEY)
  --mcp-bearer <token>   Optional bearer token used ONLY locally for --mcp-url tools/list;
                         NEVER sent to Agent Registrar (env: MCP_BEARER_TOKEN)
  --timeout-ms <ms>      Request timeout in milliseconds (default: 15000)
  --json                 Output machine-readable JSON
  -h, --help             Show this help message
`);
}

/**
 * Fail-closed classification matching `packages/broker-core/src/pdp`:
 * `"read"` iff `readOnlyHint === true && destructiveHint !== true`; otherwise `"write"`.
 */
export function classifyToolFailClosed(annotations?: {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
}): "read" | "write" {
  return annotations?.readOnlyHint === true &&
    annotations?.destructiveHint !== true
    ? "read"
    : "write";
}

function sanitizeDiscoveredTools(
  rawTools: Array<{
    name: string;
    description?: string;
    annotations?: {
      readOnlyHint?: unknown;
      destructiveHint?: unknown;
    };
  }>,
): DiscoveredTool[] {
  const seen = new Set<string>();
  const sanitized: DiscoveredTool[] = [];

  for (const raw of rawTools) {
    const name = raw.name.trim();
    if (!name || seen.has(name)) {
      continue;
    }
    seen.add(name);

    const description =
      typeof raw.description === "string" && raw.description.trim().length > 0
        ? raw.description.trim().slice(0, 2048)
        : undefined;

    const readOnlyHint =
      typeof raw.annotations?.readOnlyHint === "boolean"
        ? raw.annotations.readOnlyHint
        : undefined;
    const destructiveHint =
      typeof raw.annotations?.destructiveHint === "boolean"
        ? raw.annotations.destructiveHint
        : undefined;

    const annotations =
      readOnlyHint !== undefined || destructiveHint !== undefined
        ? {
            ...(readOnlyHint !== undefined ? { readOnlyHint } : {}),
            ...(destructiveHint !== undefined ? { destructiveHint } : {}),
          }
        : undefined;

    sanitized.push({
      name: name.slice(0, 128),
      ...(description !== undefined ? { description } : {}),
      ...(annotations !== undefined ? { annotations } : {}),
    });
  }

  return sanitized;
}

async function discoverMcpTools(
  mcpUrl: string,
  mcpBearer: string | undefined,
  timeoutMs: number,
): Promise<DiscoveredTool[]> {
  const client = new Client({
    name: "agentregistrar-cli",
    version: "0.1.0",
  });

  const headers: Record<string, string> = {};
  if (mcpBearer) {
    // Strictly scoped to the local MCP server request; never forwarded to Agent Registrar.
    headers.Authorization = `Bearer ${mcpBearer}`;
  }

  const transport = new StreamableHTTPClientTransport(new URL(mcpUrl), {
    requestInit: {
      headers,
      signal: AbortSignal.timeout(timeoutMs),
    },
  });

  try {
    await client.connect(transport);

    const collected: Array<{
      name: string;
      description?: string;
      annotations?: {
        readOnlyHint?: unknown;
        destructiveHint?: unknown;
      };
    }> = [];

    let cursor: string | undefined;
    do {
      const page = await client.listTools(cursor ? { cursor } : undefined);
      collected.push(...page.tools);
      cursor = page.nextCursor;
    } while (cursor);

    return sanitizeDiscoveredTools(collected);
  } finally {
    await client.close().catch(() => undefined);
    await transport.close().catch(() => undefined);
  }
}

/** Executes `agentregistrar gateway sync-catalog`. Returns process exit code. */
export async function runSyncCatalogCommand(
  argv: string[],
  globals: { json: boolean; profile?: string; apiUrl?: string } = { json: false },
): Promise<number> {
  const parsedArgs = parseArgs({
    args: argv,
    options: {
      "control-plane": { type: "string" },
      org: { type: "string" },
      target: { type: "string" },
      "target-name": { type: "string" },
      "mcp-url": { type: "string" },
      token: { type: "string" },
      "mcp-bearer": { type: "string" },
      "timeout-ms": { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsedArgs.values.help) {
    printSyncCatalogHelp();
    return EXIT_OK;
  }

  const env = process.env;
  const resolved = resolveCliSettings({
    profile: globals.profile,
    apiUrl: parsedArgs.values["control-plane"] ?? globals.apiUrl,
    gatewayKey: parsedArgs.values.token,
    org: parsedArgs.values.org,
  });

  const candidate = {
    controlPlane: resolved.apiUrl,
    org: resolved.org,
    target: parsedArgs.values.target ?? env.AGENTREGISTRAR_TARGET,
    targetName: parsedArgs.values["target-name"],
    mcpUrl: parsedArgs.values["mcp-url"] ?? env.MCP_URL,
    token: resolved.gatewayKey ?? "",
    mcpBearer: parsedArgs.values["mcp-bearer"] ?? env.MCP_BEARER_TOKEN,
    timeoutMs: parsedArgs.values["timeout-ms"] ?? 15000,
    json: globals.json || parsedArgs.values.json,
  };

  const validated = SyncCatalogArgsSchema.safeParse(candidate);
  if (!validated.success) {
    const issue = validated.error.issues[0];
    const pathLabel = issue && issue.path.length > 0 ? `${issue.path.join(".")}: ` : "";
    throw new CliError(
      EXIT_USAGE,
      "invalid_arguments",
      `Invalid argument: ${pathLabel}${issue?.message ?? "Invalid input"}`,
    );
  }

  const opts = validated.data;

  let discoveredTools: DiscoveredTool[];
  try {
    discoveredTools = await discoverMcpTools(
      opts.mcpUrl,
      opts.mcpBearer,
      opts.timeoutMs,
    );
  } catch (error) {
    throw new CliError(
      EXIT_ERROR,
      "mcp_discovery_failed",
      `Failed to discover MCP tools from ${opts.mcpUrl}: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  if (discoveredTools.length > 500) {
    throw new CliError(
      EXIT_USAGE,
      "catalog_limit_exceeded",
      `MCP server returned ${discoveredTools.length} tools, exceeding the 500-tool catalog limit.`,
    );
  }

  const syncEndpoint = `${opts.controlPlane}/api/pdp/v1/targets/${encodeURIComponent(
    opts.target,
  )}/catalog`;

  // Strictly sanitized payload: zero --mcp-bearer, zero argument schemas, zero sample inputs.
  const payload = {
    ...(opts.targetName ? { target_name: opts.targetName } : {}),
    upstream_url: opts.mcpUrl,
    tools: discoveredTools,
  };

  let response: Response;
  try {
    response = await fetch(syncEndpoint, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-ar-gateway-key": opts.token,
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(opts.timeoutMs),
    });
  } catch (error) {
    throw new CliError(
      EXIT_ERROR,
      "sync_request_failed",
      `Failed to push catalog to ${syncEndpoint}: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  const responseText = await response.text();
  if (!response.ok) {
    throw new CliError(
      EXIT_ERROR,
      "sync_rejected",
      `Catalog sync rejected by ${syncEndpoint} (HTTP ${response.status}): ${responseText}`,
    );
  }

  let parsedResponse: CatalogSyncApiResponse;
  try {
    parsedResponse = JSON.parse(responseText) as CatalogSyncApiResponse;
  } catch {
    throw new CliError(
      EXIT_ERROR,
      "invalid_response",
      "Control plane returned non-JSON catalog sync response.",
    );
  }

  const resolvedTools =
    Array.isArray(parsedResponse.tools) && parsedResponse.tools.length > 0
      ? parsedResponse.tools
      : discoveredTools.map((tool) => ({
          tool_name: tool.name,
          access_class: classifyToolFailClosed(tool.annotations),
          read_only_hint: tool.annotations?.readOnlyHint === true,
          destructive_hint: tool.annotations?.destructiveHint === true,
        }));

  if (opts.json) {
    printJson({
      ok: true,
      ...(opts.org ? { org: opts.org } : {}),
      control_plane: opts.controlPlane,
      target: parsedResponse.target,
      changed: parsedResponse.changed,
      tools_count: parsedResponse.tools_count ?? resolvedTools.length,
      tools: resolvedTools,
    });
    return EXIT_OK;
  }

  const readCount = resolvedTools.filter((t) => t.access_class === "read").length;
  const writeCount = resolvedTools.length - readCount;
  process.stdout.write(
    `Synced ${resolvedTools.length} tool(s) for target '${opts.target}'` +
      (opts.org ? ` (org: ${opts.org})` : "") +
      ` -> ${opts.controlPlane}\n`,
  );
  process.stdout.write(
    `Catalog version: ${parsedResponse.target?.catalog_version ?? "?"} | changed: ${String(
      parsedResponse.changed,
    )} | read: ${readCount} | write (fail-closed): ${writeCount}\n\n`,
  );

  if (resolvedTools.length === 0) {
    process.stdout.write("(no tools returned by MCP server)\n");
  } else {
    process.stdout.write(
      `${renderTable(
        ["TOOL", "CLASS", "READ_ONLY_HINT", "DESTRUCTIVE_HINT"],
        resolvedTools.map((t) => [
          t.tool_name,
          t.access_class,
          String(t.read_only_hint),
          String(t.destructive_hint),
        ]),
      )}\n`,
    );
  }

  return EXIT_OK;
}
