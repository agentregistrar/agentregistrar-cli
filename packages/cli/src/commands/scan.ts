import path from "node:path";
import { parseArgs } from "node:util";
import { globMatch } from "@agentregistrar/broker-core/pdp/glob";
import { classifyCatalogTool } from "@agentregistrar/broker-core/pdp/tool-classifier";
import { scoreMcpServer, type McpScoreGrade } from "@agentregistrar/shared/mcp-score";
import type { GlobalCliOptions } from "../client.js";
import { EXIT_OK, EXIT_USAGE, CliError } from "../exit-codes.js";
import {
  scanIdeConfigs,
  type DiscoveredMcpServer,
  type IdeClientKind,
} from "../ide-configs.js";
import { introspectMcpTarget } from "../mcp-introspect.js";
import { probeHttpMcpServer } from "../mcp-probe.js";
import { parseCsvList, printJson, renderTable } from "../output.js";
import {
  recommendPolicyPackForServer,
  type PolicyPack,
} from "../policy-packs/index.js";

function printScanHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar scan [options]",
    "",
    "Description:",
    "  Zero-account local audit of Cursor, Claude Code, Codex, and VS Code MCP configs.",
    "  Reports tool surface area, estimated context tokens, write/SQL blast radius,",
    "  plaintext secrets in config files, and projected token savings with Policy Packs.",
    "",
    "Options:",
    "  --project-dir <dir>   Project root to scan (default: cwd)",
    "  --client <csv>        Filter clients: cursor,claude-code,codex,vscode,openclaw",
    "  --no-introspect       Static config scan only (do not connect to MCP servers)",
    "  --no-global           Skip user-global configs (~/.cursor, ~/.claude.json, ~/.codex)",
    "  --timeout-ms <ms>     Per-server introspection timeout in ms (default: 8000)",
    "  --json                Machine-readable JSON output",
    "  -h, --help            Show help",
  ].join("\n") + "\n");
}

function estimateTokens(tool: unknown): number {
  return Math.max(1, Math.ceil(JSON.stringify(tool).length / 4));
}

function parseClientFilter(raw: string | undefined): IdeClientKind[] | undefined {
  if (!raw?.trim()) return undefined;
  const items = parseCsvList(raw) ?? [];
  const valid: IdeClientKind[] = [];
  for (const item of items) {
    const lower = item.toLowerCase();
    if (
      lower === "cursor" ||
      lower === "claude-code" ||
      lower === "codex" ||
      lower === "vscode" ||
      lower === "openclaw"
    ) {
      valid.push(lower);
    } else {
      throw new CliError(
        EXIT_USAGE,
        "invalid_client",
        "Unknown --client value '" + item + "'. Expected cursor, claude-code, codex, vscode, or openclaw.",
      );
    }
  }
  return valid;
}

interface ScannedServerReport {
  client: IdeClientKind;
  config_path: string;
  server_name: string;
  slug: string;
  transport: "http" | "stdio";
  already_wrapped: boolean;
  introspected: boolean;
  introspection_error: string | null;
  grade: McpScoreGrade | null;
  score: number | null;
  total_tools: number;
  read_only_tools: number;
  write_or_destructive_tools: number;
  destructive_tools: number;
  sql_tools: string[];
  estimated_tokens: number;
  projected_tokens_after_pack: number;
  projected_savings_percent: number;
  recommended_pack: string | null;
  secret_findings: string[];
  supports_wag: boolean;
  authorization_grant_profiles_supported: string[];
}

function estimateTokensAfterPack(params: {
  tools: Array<{
    name: string;
    access_class: "read" | "write";
    destructive_hint: boolean;
    capability_kind: string;
    tokens: number;
  }>;
  pack: PolicyPack | null;
}): number {
  if (params.tools.length === 0) return 0;
  const rule = params.pack?.rules[0];
  if (!rule) {
    // Default standard posture: keep read-only + non-destructive tools.
    return params.tools
      .filter((t) => t.access_class === "read" || !t.destructive_hint)
      .reduce((acc, t) => acc + t.tokens, 0);
  }
  const deniedPatterns = rule.denied_tools;
  const allowedPatterns = rule.allowed_tools ?? null;

  let after = 0;
  for (const t of params.tools) {
    if (deniedPatterns.some((pat) => globMatch(pat, t.name, true))) continue;
    const explicitlyAllowed = allowedPatterns
      ? allowedPatterns.some((pat) => globMatch(pat, t.name, true))
      : false;
    if (allowedPatterns && !explicitlyAllowed) continue;
    if (
      !explicitlyAllowed &&
      rule.max_access === "read" &&
      t.access_class !== "read" &&
      t.capability_kind !== "sql_query"
    ) {
      continue;
    }
    after += t.tokens;
  }
  return after;
}

export async function runScanCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      "project-dir": { type: "string" },
      client: { type: "string" },
      "no-introspect": { type: "boolean", default: false },
      "no-global": { type: "boolean", default: false },
      "timeout-ms": { type: "string", default: "8000" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsed.values.help) {
    printScanHelp();
    return EXIT_OK;
  }

  const json = globals.json || parsed.values.json;
  const projectDir = path.resolve(parsed.values["project-dir"]?.trim() || process.cwd());
  const clients = parseClientFilter(parsed.values.client);
  const skipIntrospect = parsed.values["no-introspect"];
  const timeoutMs = Math.min(60_000, Math.max(1000, Number(parsed.values["timeout-ms"]) || 8000));

  const configs = scanIdeConfigs({
    projectDir,
    clients,
    includeGlobal: !parsed.values["no-global"],
  });

  const allServers: DiscoveredMcpServer[] = configs.flatMap((c) => c.servers);
  const reports: ScannedServerReport[] = [];

  for (const server of allServers) {
    const endpoint =
      server.transport === "http"
        ? server.url
        : [server.command ?? "", ...(server.args ?? [])].join(" ").trim();

    if (server.alreadyWrapped || skipIntrospect) {
      const recPack = server.alreadyWrapped
        ? null
        : recommendPolicyPackForServer({ slug: server.slug, endpoint });
      reports.push({
        client: server.client,
        config_path: server.configPath,
        server_name: server.serverName,
        slug: server.slug,
        transport: server.transport,
        already_wrapped: server.alreadyWrapped,
        introspected: false,
        introspection_error: null,
        grade: null,
        score: null,
        total_tools: 0,
        read_only_tools: 0,
        write_or_destructive_tools: 0,
        destructive_tools: 0,
        sql_tools: [],
        estimated_tokens: 0,
        projected_tokens_after_pack: 0,
        projected_savings_percent: recPack?.estimated_token_savings_percent ?? 0,
        recommended_pack: recPack?.name ?? null,
        secret_findings: server.secretFindings,
        supports_wag: false,
        authorization_grant_profiles_supported: [],
      });
      continue;
    }

    const httpProbePromise =
      server.transport === "http" && server.url
        ? probeHttpMcpServer({
            url: server.url,
            introspectLatencyMs: null,
            authUsed: Boolean(
              server.headers && Object.keys(server.headers).length > 0,
            ),
            timeoutMs,
          }).catch(() => null)
        : Promise.resolve(null);

    try {
      const introspected = await introspectMcpTarget({
        transport: server.transport,
        url: server.url,
        headers: server.headers,
        command: server.command,
        args: server.args,
        env: server.env,
        timeoutMs,
        preserveRawForAudit: true,
      });

      const classifiedTools: Array<{
        name: string;
        access_class: "read" | "write";
        destructive_hint: boolean;
        capability_kind: string;
        tokens: number;
      }> = [];
      let readCount = 0;
      let writeCount = 0;
      let destructiveCount = 0;
      const sqlTools: string[] = [];
      let totalTokens = 0;

      for (const rawTool of introspected.tools) {
        const classified = classifyCatalogTool({
          name: rawTool.name,
          ...(rawTool.description ? { description: rawTool.description.slice(0, 2048) } : {}),
          ...(rawTool.annotations ? { annotations: rawTool.annotations } : {}),
          ...(rawTool.inputSchema ? { inputSchema: rawTool.inputSchema } : {}),
        });
        const tok = estimateTokens(rawTool);
        totalTokens += tok;
        if (classified.access_class === "read") {
          readCount += 1;
        } else {
          writeCount += 1;
          if (classified.destructive_hint || classified.heuristic_destructive) {
            destructiveCount += 1;
          }
        }
        if (classified.capability_kind === "sql_query") {
          sqlTools.push(classified.tool_name);
        }
        classifiedTools.push({
          name: classified.tool_name,
          access_class: classified.access_class,
          destructive_hint: classified.destructive_hint || classified.heuristic_destructive,
          capability_kind: classified.capability_kind,
          tokens: tok,
        });
      }

      const recPack = recommendPolicyPackForServer({
        slug: server.slug,
        endpoint,
        toolNames: classifiedTools.map((t) => t.name),
      });
      const afterTokens = estimateTokensAfterPack({
        tools: classifiedTools,
        pack: recPack,
      });
      const savingsPct =
        totalTokens > 0
          ? Math.round(((Math.max(0, totalTokens - afterTokens)) / totalTokens) * 1000) / 10
          : recPack?.estimated_token_savings_percent ?? 0;

      const scoreReport = scoreMcpServer({
        tools: introspected.rawTools ?? [],
        serverName: server.serverName,
        slug: server.slug,
        version: introspected.serverInfo?.version ?? null,
        transport: server.transport,
      });

      const httpProbe = await httpProbePromise;
      const supportsWag = httpProbe?.http.supportsWag ?? false;
      const authorizationGrantProfilesSupported =
        httpProbe?.http.authorizationGrantProfilesSupported ?? [];

      reports.push({
        client: server.client,
        config_path: server.configPath,
        server_name: server.serverName,
        slug: server.slug,
        transport: server.transport,
        already_wrapped: false,
        introspected: true,
        introspection_error: null,
        grade: scoreReport.grade,
        score: scoreReport.score,
        total_tools: classifiedTools.length,
        read_only_tools: readCount,
        write_or_destructive_tools: writeCount,
        destructive_tools: destructiveCount,
        sql_tools: sqlTools,
        estimated_tokens: totalTokens,
        projected_tokens_after_pack: afterTokens,
        projected_savings_percent: savingsPct,
        recommended_pack: recPack?.name ?? null,
        secret_findings: server.secretFindings,
        supports_wag: supportsWag,
        authorization_grant_profiles_supported: authorizationGrantProfilesSupported,
      });
    } catch (err) {
      const httpProbe = await httpProbePromise;
      const supportsWag = httpProbe?.http.supportsWag ?? false;
      const authorizationGrantProfilesSupported =
        httpProbe?.http.authorizationGrantProfilesSupported ?? [];
      const recPack = recommendPolicyPackForServer({ slug: server.slug, endpoint });
      reports.push({
        client: server.client,
        config_path: server.configPath,
        server_name: server.serverName,
        slug: server.slug,
        transport: server.transport,
        already_wrapped: false,
        introspected: false,
        introspection_error: err instanceof Error ? err.message : String(err),
        grade: null,
        score: null,
        total_tools: 0,
        read_only_tools: 0,
        write_or_destructive_tools: 0,
        destructive_tools: 0,
        sql_tools: [],
        estimated_tokens: 0,
        projected_tokens_after_pack: 0,
        projected_savings_percent: recPack?.estimated_token_savings_percent ?? 0,
        recommended_pack: recPack?.name ?? null,
        secret_findings: server.secretFindings,
        supports_wag: supportsWag,
        authorization_grant_profiles_supported: authorizationGrantProfilesSupported,
      });
    }
  }

  const totalTools = reports.reduce((acc, r) => acc + r.total_tools, 0);
  const totalWriteOrDestructive = reports.reduce((acc, r) => acc + r.write_or_destructive_tools, 0);
  const totalDestructive = reports.reduce((acc, r) => acc + r.destructive_tools, 0);
  const totalSqlTools = reports.reduce((acc, r) => acc + r.sql_tools.length, 0);
  const totalTokensBefore = reports.reduce((acc, r) => acc + r.estimated_tokens, 0);
  const totalTokensAfter = reports.reduce((acc, r) => acc + r.projected_tokens_after_pack, 0);
  const totalSecrets = reports.reduce((acc, r) => acc + r.secret_findings.length, 0);
  const recommendedPacks = Array.from(
    new Set(
      reports
        .map((r) => r.recommended_pack)
        .filter((p): p is string => Boolean(p)),
    ),
  );
  const overallSavingsPct =
    totalTokensBefore > 0
      ? Math.round(((Math.max(0, totalTokensBefore - totalTokensAfter)) / totalTokensBefore) * 1000) / 10
      : reports.length > 0
        ? Math.round(
            (reports.reduce((acc, r) => acc + r.projected_savings_percent, 0) / reports.length) *
              10,
          ) / 10
        : 0;

  const packFlags = recommendedPacks.map((p) => `--pack ${p}`).join(" ");
  const nextStepCommand =
    "agentregistrar wrap" +
    (packFlags ? " " + packFlags : "") +
    " --mode monitor";

  const summary = {
    project_dir: projectDir,
    configs_found: configs.length,
    servers_found: reports.length,
    unwrapped_servers: reports.filter((r) => !r.already_wrapped).length,
    wag_supported_servers: reports.filter((r) => r.supports_wag).length,
    introspected: !skipIntrospect,
    total_tools: totalTools,
    estimated_context_tokens: totalTokensBefore,
    blast_radius: {
      write_or_destructive_tools: totalWriteOrDestructive,
      destructive_tools: totalDestructive,
      sql_tools: totalSqlTools,
      plaintext_secrets_in_config: totalSecrets,
    },
    projected_tokens_after_packs: totalTokensAfter,
    projected_token_savings_percent: overallSavingsPct,
    recommended_packs: recommendedPacks,
    next_step: nextStepCommand,
  };

  if (json) {
    printJson({
      ok: true,
      summary,
      configs: configs.map((c) => ({
        client: c.client,
        path: c.path,
        scope: c.scope,
        servers_count: c.servers.length,
      })),
      servers: reports,
    });
    return EXIT_OK;
  }

  if (reports.length === 0) {
    process.stdout.write(
      "No local MCP servers found in Cursor, Claude Code, Codex, or VS Code configs.\n" +
        "Add a server with: agentregistrar targets add <name> <url-or-stdio-cmd> --local-only\n",
    );
    return EXIT_OK;
  }

  process.stdout.write(
    "Agent Registrar Local MCP Scan (" +
      configs.length +
      " config file(s), " +
      reports.length +
      " server(s))\n\n",
  );

  process.stdout.write(
    renderTable(
      ["CLIENT", "SERVER", "GRADE", "TOOLS", "WRITE/SQL", "TOKENS", "PACK", "SECRETS"],
      reports.map((r) => [
        r.client,
        r.already_wrapped ? r.server_name + " (wrapped)" : r.server_name,
        r.introspected && r.grade !== null && r.score !== null
          ? `${r.grade} (${r.score})`
          : "-",
        r.introspected
          ? String(r.total_tools)
          : r.introspection_error
            ? "err"
            : skipIntrospect
              ? "static"
              : "-",
        r.introspected
          ? `${r.write_or_destructive_tools} write / ${r.sql_tools.length} sql`
          : "-",
        r.introspected ? `~${r.estimated_tokens}` : "-",
        r.recommended_pack ?? "-",
        r.secret_findings.length > 0 ? `${r.secret_findings.length} plaintext` : "ok",
      ]),
    ) + "\n\n",
  );

  process.stdout.write(
    renderTable(
      ["METRIC", "VALUE"],
      [
        ["Total tools discovered", skipIntrospect ? "(skipped: --no-introspect)" : String(totalTools)],
        [
          "Estimated context tokens (~4 chars/tok)",
          skipIntrospect ? "(skipped: --no-introspect)" : `~${totalTokensBefore}`,
        ],
        [
          "Blast radius",
          `${totalWriteOrDestructive} write/destructive (${totalDestructive} high-risk), ${totalSqlTools} SQL tool(s), ${totalSecrets} plaintext secret(s)`,
        ],
        [
          "Projected token savings with Policy Packs",
          recommendedPacks.length > 0
            ? `~${overallSavingsPct}% (${recommendedPacks.join(", ")})`
            : `~${overallSavingsPct}%`,
        ],
      ],
    ) + "\n",
  );

  const wagServers = reports.filter((r) => r.supports_wag);
  if (wagServers.length > 0) {
    process.stdout.write(
      "\nWorkload Authorization Grant (WAG) support detected:\n" +
        wagServers
          .map(
            (r) =>
              `  - ${r.server_name}: WAG supported (headless zero-key auth available via --wag)`,
          )
          .join("\n") +
        "\n",
    );
  }

  const secretRows = reports.flatMap((r) =>
    r.secret_findings.map((f) => `  - ${r.server_name} (${r.config_path}): ${f}`),
  );
  if (secretRows.length > 0) {
    process.stdout.write(
      "\nPlaintext secrets detected in IDE config files:\n" +
        secretRows.join("\n") +
        "\n",
    );
  }

  const introspectErrors = reports.filter((r) => r.introspection_error);
  if (introspectErrors.length > 0) {
    process.stdout.write(
      "\nIntrospection notes:\n" +
        introspectErrors
          .map((r) => `  - ${r.server_name}: ${r.introspection_error}`)
          .join("\n") +
        "\n",
    );
  }

  process.stdout.write(
    "\nNext step (zero-account, reversible in 1 second with 'agentregistrar unwrap'):\n" +
      "  " +
      nextStepCommand +
      "\n",
  );

  return EXIT_OK;
}
