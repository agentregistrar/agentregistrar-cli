import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import YAML from "yaml";
import {
  generateAgentRegistrarYaml,
  generateFixMarkdown,
  generateServerReadmeMarkdown,
  getCheckPointImpact,
  parseToolsListInput,
  redactStdioArgs,
  sanitizeHttpUrl,
  scoreMcpServer,
  scrubPotentialSecrets,
  slugifyServerName,
  type LabFieldNote,
  type McpScoreReport,
  type McpTransportKind,
  type McpTransportProbe,
  type ScorecardServerEntry,
  type ScoreCheckResult,
} from "@agentregistrar/shared/mcp-score";
import type { GlobalCliOptions } from "../client.js";
import { CliError, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { discoverLocalPolicyFile, loadLocalPolicyFile, LocalPolicyFileSchema } from "../local-policy.js";
import {
  getTargetsStorePath,
  loadTargetsStore,
  type LocalTargetConfig,
} from "../local-store.js";
import {
  introspectMcpTarget,
  parseCommandLine,
  slugifyTargetName,
} from "../mcp-introspect.js";
import { probeHttpMcpServer, probeStdioMcpServer } from "../mcp-probe.js";
import { authenticateMcpOAuth, hasUpstreamOAuthTokens } from "../oauth/index.js";
import { printJson, renderTable } from "../output.js";
import {
  VaultError,
  resolveRecordSecrets,
  resolveSecretString,
  scrubResolvedSecrets,
} from "../vault/index.js";

function printScoreHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar score <url> [options]",
    "  agentregistrar score --stdio \"<command>\" [options]",
    "  agentregistrar score --slug <slug> [options]",
    "  agentregistrar score --input <file|-> [options]",
    "",
    "Description:",
    "  Audit any remote Streamable HTTP or local stdio MCP server (or offline",
    "  tools/list JSON) against the open Apache-2.0 MCP Policy-Readiness scoring rules",
    "  (v1.0): ToolAnnotations hygiene, context token tax, scopeability, and",
    "  OAuth 2.1 / operational safety.",
    "",
    "Target options:",
    "  <url>                      Remote Streamable HTTP MCP endpoint URL",
    "  --stdio <command>          Local stdio command to launch and audit",
    "  --slug <slug>              Score an existing local target, or override slug",
    "  --input <file|->           Score an offline tools/list JSON file (or - for stdin)",
    "",
    "Auth and environment options (local only; never written to exported files):",
    "  --oauth                         Authenticate against HTTP MCP server via OAuth 2.1 + PKCE",
    "  --oauth-scope <scope>           Optional OAuth scope (repeatable, used with --oauth)",
    "  --oauth-client-id <id>          Pre-registered OAuth client_id for non-DCR servers (e.g. Slack, GitHub)",
    "  --oauth-client-secret <secret>  Pre-registered OAuth client_secret (supports $ENV_VAR / vault URI)",
    "  --oauth-redirect-port <port>    Fixed loopback callback port on 127.0.0.1:<port>/callback",
    "  --oauth-client-metadata-url <u> SEP-991 Client ID Metadata Document HTTPS URL",
    "  --no-browser                    Do not auto-open browser during --oauth flow",
    "  --header <Name: Value>          HTTP header for introspection (repeatable)",
    "  --env <KEY=VALUE>               Stdio env var for introspection (repeatable)",
    "",
    "Output options:",
    "  --json                     Print full McpScoreReport JSON",
    "  --markdown                 Print GitHub issue/PR fix checklist in Markdown",
    "  --yaml                     Print auto-generated .agentregistrar.yaml only",
    "  --badge                    Print Markdown README badge snippet",
    "  --export-dir <dir>         Write scrubbed report.json, agentregistrar.yaml, and README.md",
    "  --overwrite-yaml           Overwrite an existing curated agentregistrar.yaml in --export-dir",
    "  --timeout-ms <ms>          Introspection timeout in ms (default: 15000)",
    "",
    "Metadata options (used with --export-dir):",
    "  --name <display>           Human-readable server name",
    "  --vendor <vendor>          Vendor or maintainer name",
    "  --category <category>      Server category (e.g. Issue tracking, Browser automation)",
    "  --repo-url <url>           Upstream source repository URL",
    "  --package-name <pkg>       npm/PyPI package name for stdio servers",
    "  --tested-version <ver>     Pinned server version string",
    "  --description <text>       Short server description",
    "  --reproduce-cmd <cmd>      Override reproduce command in exported report",
    "  -h, --help                 Show help",
  ].join("\n") + "\n");
}

function parseHeaderEntries(entries: string[] | undefined): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!entries) return headers;
  for (const entry of entries) {
    const colon = entry.indexOf(":");
    if (colon <= 0) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_header",
        "Invalid --header value '" + entry + "'. Expected 'Name: Value'.",
      );
    }
    const key = entry.slice(0, colon).trim();
    const val = entry.slice(colon + 1).trim();
    if (!key) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_header",
        "Header name cannot be empty in '" + entry + "'.",
      );
    }
    headers[key] = val;
  }
  return headers;
}

function parseEnvEntries(entries: string[] | undefined): Record<string, string> {
  const env: Record<string, string> = {};
  if (!entries) return env;
  for (const entry of entries) {
    const eq = entry.indexOf("=");
    if (eq <= 0) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_env",
        "Invalid --env value '" + entry + "'. Expected KEY=VALUE.",
      );
    }
    const key = entry.slice(0, eq).trim();
    const val = entry.slice(eq + 1);
    if (!key) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_env",
        "Environment variable name cannot be empty in '" + entry + "'.",
      );
    }
    env[key] = val;
  }
  return env;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeExportSlug(raw: string): string {
  const base = slugifyServerName(raw, "mcp-server").replace(/_/g, "-");
  const cleaned = base.replace(/-{2,}/g, "-").replace(/^-+|-+$/g, "");
  return cleaned.length >= 2 ? cleaned.slice(0, 64) : "mcp-server";
}

function inferPackageFromStdio(command: string, args: readonly string[]): {
  packageName: string | null;
  version: string | null;
} {
  const baseCmd = path.basename(command).toLowerCase();
  if (
    baseCmd === "npx" ||
    baseCmd === "pnpx" ||
    baseCmd === "bunx" ||
    baseCmd === "uvx"
  ) {
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i] ?? "";
      if (!arg) continue;
      if (arg === "-p" || arg === "--package" || arg === "--from") {
        const next = args[i + 1];
        if (next && !next.startsWith("-")) {
          return splitPackageAndVersion(next);
        }
        i += 1;
        continue;
      }
      if (arg.startsWith("-")) continue;
      return splitPackageAndVersion(arg);
    }
  }
  return { packageName: null, version: null };
}

function splitPackageAndVersion(spec: string): {
  packageName: string;
  version: string | null;
} {
  const trimmed = spec.trim();
  if (trimmed.startsWith("@")) {
    const slashIdx = trimmed.indexOf("/");
    const atIdx = slashIdx >= 0 ? trimmed.indexOf("@", slashIdx + 1) : -1;
    if (atIdx > slashIdx) {
      return {
        packageName: trimmed.slice(0, atIdx),
        version: trimmed.slice(atIdx + 1) || null,
      };
    }
    return { packageName: trimmed, version: null };
  }
  const atIdx = trimmed.indexOf("@");
  if (atIdx > 0) {
    return {
      packageName: trimmed.slice(0, atIdx),
      version: trimmed.slice(atIdx + 1) || null,
    };
  }
  return { packageName: trimmed, version: null };
}

function inferSlugFromPackage(packageName: string): string {
  const trimmed = packageName.trim();
  if (trimmed.startsWith("@modelcontextprotocol/")) {
    return normalizeExportSlug(trimmed.slice("@modelcontextprotocol/".length));
  }
  if (trimmed.startsWith("@")) {
    const [scope, pkg] = trimmed.slice(1).split("/");
    if (scope && pkg) {
      if (pkg === "mcp" || pkg === "mcp-server") {
        return normalizeExportSlug(`${scope}-mcp`);
      }
      return normalizeExportSlug(pkg);
    }
  }
  return normalizeExportSlug(trimmed);
}

function quoteShellArg(arg: string): string {
  if (/^[A-Za-z0-9_./:@=-]+$/.test(arg)) {
    return arg;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

function toEnvPrefix(slug: string): string {
  const cleaned = slugifyServerName(slug, "mcp")
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return cleaned || "MCP";
}

function buildSanitizedStdioCommandLine(
  command: string,
  args: readonly string[],
  slug: string,
): string {
  const safeArgs = redactStdioArgs(args, slug);
  return [command, ...safeArgs].map(quoteShellArg).join(" ");
}

function readStdinUtf8(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on("data", (chunk: Buffer | string) => {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
    });
    process.stdin.on("end", () => {
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    process.stdin.on("error", (err) => {
      reject(err);
    });
  });
}

async function resolveConfiguredTargetBySlug(rawSlug: string): Promise<LocalTargetConfig> {
  const store = loadTargetsStore();
  let candidateSlug = rawSlug.trim();
  let found = store.targets[candidateSlug];
  if (!found) {
    try {
      const normalized = slugifyTargetName(candidateSlug);
      found = store.targets[normalized];
      if (found) candidateSlug = normalized;
    } catch {
      // Ignore slugify errors when searching.
    }
  }
  if (found) {
    return found;
  }

  const localPolicyPath = discoverLocalPolicyFile();
  if (localPolicyPath) {
    try {
      const resolved = await loadLocalPolicyFile(localPolicyPath, {
        existingLocalTargets: store.targets,
      });
      const fromYaml = resolved.targets.find(
        (t) => t.slug === rawSlug.trim() || t.slug === candidateSlug,
      );
      if (fromYaml) {
        return fromYaml;
      }
    } catch {
      // Fall through to not_found error below.
    }
  }

  throw new CliError(
    EXIT_USAGE,
    "target_not_found",
    `Local target '${rawSlug}' not found in ${getTargetsStorePath()} or .agentregistrar.yaml.`,
    "Run 'agentregistrar targets list --local' to view saved targets, or pass a URL or --stdio command directly.",
  );
}

function isPlaceholderSecretValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^\$\{?[A-Za-z0-9_]+\}?$/.test(trimmed)) return true;
  if (/^<[A-Za-z0-9_.-]+>$/.test(trimmed)) return true;
  if (/^(?:keychain|op|bw|bws):\/\//i.test(trimmed)) return true;
  return false;
}

function collectProvidedSecretValues(params: {
  rawHeaders: Record<string, string>;
  resolvedHeaders: Record<string, string>;
  rawEnv: Record<string, string>;
  resolvedEnv: Record<string, string>;
  extraSecrets?: readonly (string | undefined)[];
}): string[] {
  const secrets = new Set<string>();
  const addCandidate = (rawVal: string) => {
    const trimmed = rawVal.trim();
    if (trimmed.length < 8 || isPlaceholderSecretValue(trimmed)) return;
    secrets.add(trimmed);
    const bearerMatch = /^Bearer\s+(.+)$/i.exec(trimmed);
    if (bearerMatch?.[1]) {
      const tok = bearerMatch[1].trim();
      if (tok.length >= 8 && !isPlaceholderSecretValue(tok)) {
        secrets.add(tok);
      }
    }
  };

  for (const val of Object.values(params.rawHeaders)) addCandidate(val);
  for (const val of Object.values(params.resolvedHeaders)) addCandidate(val);
  for (const val of Object.values(params.rawEnv)) addCandidate(val);
  for (const val of Object.values(params.resolvedEnv)) addCandidate(val);
  for (const extra of params.extraSecrets ?? []) {
    if (extra) addCandidate(extra);
  }
  return Array.from(secrets);
}

function parseOptionalRedirectPort(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (!/^\d+$/.test(trimmed)) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_oauth_redirect_port",
      `Invalid --oauth-redirect-port '${raw}'. Expected an integer between 1 and 65535.`,
    );
  }
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_oauth_redirect_port",
      `Invalid --oauth-redirect-port '${raw}'. Expected an integer between 1 and 65535.`,
    );
  }
  return port;
}

function checkExportedContentForSecrets(
  files: ReadonlyArray<{ filename: string; content: string }>,
  providedSecretValues: readonly string[],
): string[] {
  const violations: string[] = [];

  for (const file of files) {
    const scan = scrubPotentialSecrets(file.content);
    for (const finding of scan.findings) {
      violations.push(
        `${file.filename}: matched secret rule '${finding.rule}' (${finding.redactedSample})`,
      );
    }
    for (const rawSecret of providedSecretValues) {
      if (file.content.includes(rawSecret)) {
        violations.push(
          `${file.filename}: contains a literal credential value passed via --header or --env`,
        );
        break;
      }
    }
  }

  return violations;
}

function formatNumber(n: number): string {
  return n.toLocaleString("en-US");
}

function sortNonPassingChecks(checks: readonly ScoreCheckResult[]): ScoreCheckResult[] {
  return checks
    .filter((c) => !c.notEvaluated && (!c.passed || c.criticalFlag))
    .sort((a, b) => {
      if (a.criticalFlag !== b.criticalFlag) return a.criticalFlag ? -1 : 1;
      const gainA = getCheckPointImpact(a);
      const gainB = getCheckPointImpact(b);
      if (gainA !== gainB) return gainB - gainA;
      return a.id.localeCompare(b.id);
    });
}

function printTerminalReport(params: {
  report: McpScoreReport;
  exportedPaths?: string[];
  preservedCuratedYaml?: boolean;
}): void {
  const { report } = params;
  const modeText =
    report.mode === "full"
      ? "full (4 pillars, 100 pts)"
      : "static_schema (3 pillars normalized from 80 to 100)";
  const gradeLine = report.hardCapped
    ? `${report.grade} (${report.score}/100, capped at C+ from ${report.uncappedGrade})`
    : `${report.grade} (${report.score}/100)`;

  process.stdout.write(
    `Agent Registrar MCP Policy-Readiness Scorecard (v${report.rubricVersion})\n\n`,
  );

  const summaryRows: string[][] = [
    ["Server", `${report.serverName} (${report.slug})`],
    ["Transport", report.transport],
    ...(report.version ? [["Version", report.version]] : []),
    ["Mode", modeText],
    ["Grade", gradeLine],
    ["Headline finding", report.headlineFinding],
    [
      "Tool surface",
      `${report.metrics.totalTools} tools (${report.metrics.effectiveReadTools} read / ${report.metrics.effectiveWriteTools} write fail-closed), ${report.metrics.annotationCoveragePct}% ToolAnnotations`,
    ],
    [
      "Context tokens",
      `${formatNumber(report.metrics.totalTokens)} raw -> ${formatNumber(report.projectedSavings.scopedTokens)} scoped (-${report.projectedSavings.savingsPercent}%, ${report.projectedSavings.scopedTools} tools)`,
    ],
  ];
  if (report.probeSummary?.latencyMs !== undefined && report.probeSummary.latencyMs !== null) {
    summaryRows.push(["Introspect latency", `${formatNumber(Math.round(report.probeSummary.latencyMs))} ms`]);
  }

  process.stdout.write(renderTable(["FIELD", "VALUE"], summaryRows) + "\n\n");

  process.stdout.write(
    renderTable(
      ["PILLAR", "SCORE", "PCT", "STATUS"],
      report.pillars.map((pillar) => [
        pillar.label,
        pillar.evaluated ? `${pillar.pointsAwarded}/${pillar.pointsMax}` : "N/A",
        pillar.evaluated ? `${pillar.percentage}%` : "-",
        pillar.evaluated ? "evaluated" : "not evaluated (offline)",
      ]),
    ) + "\n",
  );

  if (report.criticalReasons.length > 0) {
    process.stdout.write("\nCritical flags (hard cap at C+):\n");
    for (const reason of report.criticalReasons) {
      process.stdout.write(`  - ${reason}\n`);
    }
  }

  const fixes = sortNonPassingChecks(report.checks);
  if (fixes.length > 0) {
    process.stdout.write("\nFindings and maintainer fixes (highest point impact first):\n");
    for (const check of fixes) {
      const gain = getCheckPointImpact(check);
      const capSuffix = check.criticalFlag ? ", removes C+ cap" : "";
      const ptsText =
        check.pointsMax === 0 ? `+${gain} pts penalty removed` : `+${gain} pts`;
      process.stdout.write(
        `  - [${check.severity}] ${check.title} (${ptsText}${capSuffix}, ${check.id})\n`,
      );
      process.stdout.write(`    ${check.summary}\n`);
      if (check.affectedTools.length > 0) {
        const preview = check.affectedTools.slice(0, 6).join(", ");
        const extra =
          check.affectedTools.length > 6
            ? ` (+${check.affectedTools.length - 6} more)`
            : "";
        process.stdout.write(`    Affected tools: ${preview}${extra}\n`);
      }
      if (check.remediation) {
        process.stdout.write(`    Fix: ${check.remediation}\n`);
      }
    }
  } else {
    process.stdout.write("\nAll evaluated checks passed with full credit.\n");
  }

  if (params.exportedPaths && params.exportedPaths.length > 0) {
    process.stdout.write("\nExported scorecard bundle:\n");
    for (const filePath of params.exportedPaths) {
      process.stdout.write(`  - ${filePath}\n`);
    }
    if (params.preservedCuratedYaml) {
      process.stdout.write(
        "  Note: preserved existing curated agentregistrar.yaml (pass --overwrite-yaml to regenerate).\n",
      );
    }
  }

  process.stdout.write(
    "\nNext steps:\n" +
      "  - Print ready-to-use .agentregistrar.yaml: re-run with --yaml\n" +
      "  - Print GitHub issue/PR fix checklist: re-run with --markdown\n" +
      "  - Export PR bundle for agentregistrar/mcp-scorecard: re-run with --export-dir <dir>\n",
  );
}

function readExistingExportEntry(dirPath: string): Partial<ScorecardServerEntry> | null {
  const reportPath = path.join(dirPath, "report.json");
  if (!existsSync(reportPath)) {
    return null;
  }
  try {
    const parsed = JSON.parse(readFileSync(reportPath, "utf8")) as unknown;
    return isPlainRecord(parsed) ? (parsed as Partial<ScorecardServerEntry>) : null;
  } catch {
    return null;
  }
}

export async function runScoreCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      stdio: { type: "string" },
      url: { type: "string" },
      slug: { type: "string" },
      input: { type: "string" },
      oauth: { type: "boolean", default: false },
      "oauth-scope": { type: "string", multiple: true },
      "oauth-client-id": { type: "string" },
      "oauth-client-secret": { type: "string" },
      "oauth-redirect-port": { type: "string" },
      "oauth-client-metadata-url": { type: "string" },
      "no-browser": { type: "boolean", default: false },
      header: { type: "string", multiple: true },
      env: { type: "string", multiple: true },
      name: { type: "string" },
      vendor: { type: "string" },
      category: { type: "string" },
      "repo-url": { type: "string" },
      "package-name": { type: "string" },
      "tested-version": { type: "string" },
      description: { type: "string" },
      "reproduce-cmd": { type: "string" },
      json: { type: "boolean", default: false },
      markdown: { type: "boolean", default: false },
      yaml: { type: "boolean", default: false },
      badge: { type: "boolean", default: false },
      "export-dir": { type: "string" },
      "overwrite-yaml": { type: "boolean", default: false },
      "timeout-ms": { type: "string", default: "15000" },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: true,
  });

  if (parsed.values.help) {
    printScoreHelp();
    return EXIT_OK;
  }

  const outputJson = globals.json || parsed.values.json;
  const outputMarkdown = parsed.values.markdown;
  const outputYaml = parsed.values.yaml;
  const outputBadge = parsed.values.badge;
  const activeOutputModes = [outputJson, outputMarkdown, outputYaml, outputBadge].filter(Boolean);
  if (activeOutputModes.length > 1) {
    throw new CliError(
      EXIT_USAGE,
      "conflicting_output_flags",
      "Pass at most one of --json, --markdown, --yaml, or --badge.",
    );
  }

  const positionalUrl = parsed.positionals[0]?.trim();
  const flagUrl = parsed.values.url?.trim();
  const flagStdio = parsed.values.stdio?.trim();
  const flagInput = parsed.values.input?.trim();
  const flagSlug = parsed.values.slug?.trim();
  const exportDir = parsed.values["export-dir"]?.trim()
    ? path.resolve(parsed.values["export-dir"].trim())
    : null;

  const urlArg = flagUrl || positionalUrl;
  if (positionalUrl && flagUrl) {
    throw new CliError(
      EXIT_USAGE,
      "conflicting_target_flags",
      "Provide either a positional <url> or --url, not both.",
    );
  }
  if (positionalUrl && !/^https?:\/\//i.test(positionalUrl)) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_target_url",
      `Positional argument '${positionalUrl}' is not an http:// or https:// URL.`,
      "Use --stdio \"<command>\" for local stdio servers, --slug <slug> for a saved target, or --input <file> for offline JSON.",
    );
  }

  const explicitModesCount = [Boolean(urlArg), Boolean(flagStdio), Boolean(flagInput)].filter(
    Boolean,
  ).length;
  if (explicitModesCount > 1) {
    throw new CliError(
      EXIT_USAGE,
      "conflicting_target_flags",
      "Specify only one target source: <url>, --stdio \"<cmd>\", or --input <file|->.",
    );
  }
  if (explicitModesCount === 0 && !flagSlug) {
    throw new CliError(
      EXIT_USAGE,
      "missing_target",
      "No MCP server target specified.",
      "Provide <url>, --stdio \"<command>\", --slug <slug>, or --input <file|->. Run 'agentregistrar score --help' for examples.",
    );
  }

  const timeoutMs = Math.min(
    120_000,
    Math.max(1_000, Number(parsed.values["timeout-ms"]) || 15_000),
  );
  const cliHeaders = parseHeaderEntries(parsed.values.header);
  const cliEnv = parseEnvEntries(parsed.values.env);
  const rawOAuthClientId = parsed.values["oauth-client-id"]?.trim() || undefined;
  const rawOAuthClientSecret = parsed.values["oauth-client-secret"] || undefined;
  const oauthRedirectPort = parseOptionalRedirectPort(parsed.values["oauth-redirect-port"]);
  const oauthClientMetadataUrl = parsed.values["oauth-client-metadata-url"]?.trim() || undefined;
  if (rawOAuthClientSecret && !rawOAuthClientId) {
    throw new CliError(
      EXIT_USAGE,
      "missing_oauth_client_id",
      "--oauth-client-secret requires --oauth-client-id.",
    );
  }
  const hasExplicitOAuthParams = Boolean(
    rawOAuthClientId || rawOAuthClientSecret || oauthRedirectPort !== undefined || oauthClientMetadataUrl,
  );
  const useOAuthFlag = parsed.values.oauth || hasExplicitOAuthParams;
  let resolvedOAuthClientSecret: string | undefined;

  const existingExportEntry = exportDir ? readExistingExportEntry(exportDir) : null;
  const exportDirSlugHint = exportDir ? normalizeExportSlug(path.basename(exportDir)) : null;

  let transport: McpTransportKind = "unknown";
  let targetUrl: string | undefined;
  let sanitizedUrl: string | undefined;
  let rawHeaders: Record<string, string> = { ...cliHeaders };
  let resolvedHeaders: Record<string, string> = {};
  let stdioCommand: string | undefined;
  let stdioRawArgs: string[] = [];
  let rawEnv: Record<string, string> = { ...cliEnv };
  let resolvedEnv: Record<string, string> = {};
  let authUsed = false;
  let oauthTargetSlug: string | undefined;
  let report: McpScoreReport;
  let inferredPackageName: string | null = null;
  let inferredVersion: string | null = null;
  let inferredName: string | null = null;
  let finalSlug = flagSlug
    ? normalizeExportSlug(flagSlug)
    : (exportDirSlugHint ?? "mcp-server");

  if (flagInput) {
    if (useOAuthFlag) {
      throw new CliError(
        EXIT_USAGE,
        "oauth_requires_http",
        "--oauth cannot be combined with --input.",
      );
    }

    let rawJsonText: string;
    if (flagInput === "-") {
      rawJsonText = await readStdinUtf8();
    } else {
      const absInputPath = path.resolve(flagInput);
      try {
        rawJsonText = readFileSync(absInputPath, "utf8");
      } catch (err) {
        throw new CliError(
          EXIT_USAGE,
          "input_read_failed",
          `Could not read input file '${absInputPath}': ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    let parsedInput;
    try {
      parsedInput = parseToolsListInput(rawJsonText);
    } catch (err) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_input_json",
        err instanceof Error ? err.message : String(err),
      );
    }

    const inputBaseName =
      flagInput === "-" ? "stdin-mcp" : path.basename(flagInput, path.extname(flagInput));
    inferredName =
      parsed.values.name?.trim() ||
      parsedInput.metadata?.serverName ||
      (typeof existingExportEntry?.name === "string" ? existingExportEntry.name : null) ||
      inputBaseName;
    finalSlug = flagSlug
      ? normalizeExportSlug(flagSlug)
      : exportDirSlugHint ||
        (parsedInput.metadata?.slug ? normalizeExportSlug(parsedInput.metadata.slug) : null) ||
        normalizeExportSlug(inferredName);
    transport =
      parsedInput.metadata?.transport ??
      (existingExportEntry?.transport === "http" || existingExportEntry?.transport === "stdio"
        ? existingExportEntry.transport
        : "unknown");
    inferredVersion =
      parsed.values["tested-version"]?.trim() ||
      parsedInput.metadata?.version ||
      (typeof existingExportEntry?.version === "string" ? existingExportEntry.version : null);
    inferredPackageName =
      parsed.values["package-name"]?.trim() ||
      parsedInput.existingEntry?.packageName ||
      (typeof existingExportEntry?.packageName === "string"
        ? existingExportEntry.packageName
        : null);

    if (
      parsedInput.existingReport &&
      (parsedInput.sourceFormat === "scorecard_entry" || parsedInput.sourceFormat === "score_report")
    ) {
      report = {
        ...parsedInput.existingReport,
        ...(parsed.values.name?.trim() ? { serverName: parsed.values.name.trim() } : {}),
        ...(flagSlug ? { slug: finalSlug } : {}),
        ...(parsed.values["tested-version"]?.trim()
          ? { version: parsed.values["tested-version"].trim() }
          : {}),
      };
      finalSlug = flagSlug ? finalSlug : normalizeExportSlug(report.slug);
      transport = report.transport;
    } else {
      report = scoreMcpServer({
        tools: parsedInput.tools,
        serverName: inferredName,
        slug: finalSlug,
        version: inferredVersion,
        transport,
      });
    }
  } else {
    // Live mode: resolve either <url>, --stdio, or configured --slug target.
    let configuredTarget: LocalTargetConfig | null = null;
    if (explicitModesCount === 0 && flagSlug) {
      configuredTarget = await resolveConfiguredTargetBySlug(flagSlug);
      finalSlug = normalizeExportSlug(configuredTarget.slug);
      inferredName = parsed.values.name?.trim() || configuredTarget.name;
      transport = configuredTarget.transport;

      if (configuredTarget.transport === "http") {
        targetUrl = configuredTarget.url;
        rawHeaders = { ...(configuredTarget.headers ?? {}), ...cliHeaders };
      } else {
        stdioCommand = configuredTarget.command;
        stdioRawArgs = [...(configuredTarget.args ?? [])];
        rawEnv = { ...(configuredTarget.env ?? {}), ...cliEnv };
      }
    } else if (urlArg) {
      transport = "http";
      targetUrl = urlArg;
    } else if (flagStdio) {
      transport = "stdio";
      const parsedCmd = parseCommandLine(flagStdio);
      stdioCommand = parsedCmd.command;
      stdioRawArgs = parsedCmd.args;
    }

    if (useOAuthFlag && transport !== "http") {
      throw new CliError(
        EXIT_USAGE,
        "oauth_requires_http",
        "--oauth can only be used with HTTP MCP targets.",
      );
    }

    if (transport === "http") {
      if (!targetUrl) {
        throw new CliError(
          EXIT_USAGE,
          "missing_target_url",
          "HTTP target requires a valid http:// or https:// URL.",
        );
      }

      try {
        sanitizedUrl = sanitizeHttpUrl(targetUrl);
      } catch (err) {
        throw new CliError(
          EXIT_USAGE,
          "invalid_target_url",
          err instanceof Error ? err.message : String(err),
        );
      }

      const parsedUrl = new URL(sanitizedUrl);
      if (!flagSlug && !exportDirSlugHint) {
        finalSlug = normalizeExportSlug(parsedUrl.hostname);
      }

      const hasStoredOAuth =
        configuredTarget?.auth?.type === "oauth2" || hasUpstreamOAuthTokens(finalSlug);

      if (useOAuthFlag) {
        if (rawOAuthClientSecret) {
          try {
            resolvedOAuthClientSecret = await resolveSecretString(rawOAuthClientSecret);
          } catch (err) {
            if (err instanceof VaultError) {
              throw new CliError(EXIT_ERROR, err.code, err.message, err.hint);
            }
            throw new CliError(
              EXIT_ERROR,
              "vault_resolve_failed",
              scrubResolvedSecrets(err instanceof Error ? err.message : String(err)),
            );
          }
        }
        if (!hasUpstreamOAuthTokens(finalSlug) || hasExplicitOAuthParams) {
          await authenticateMcpOAuth({
            targetSlug: finalSlug,
            serverUrl: targetUrl,
            scopes: parsed.values["oauth-scope"],
            clientId: rawOAuthClientId,
            clientSecret: resolvedOAuthClientSecret,
            redirectPort: oauthRedirectPort,
            clientMetadataUrl: oauthClientMetadataUrl,
            noBrowser: parsed.values["no-browser"],
          });
        }
        oauthTargetSlug = finalSlug;
      } else if (hasStoredOAuth) {
        oauthTargetSlug = finalSlug;
      }

      try {
        resolvedHeaders = await resolveRecordSecrets(rawHeaders);
      } catch (err) {
        if (err instanceof VaultError) {
          throw new CliError(EXIT_ERROR, err.code, err.message, err.hint);
        }
        throw new CliError(
          EXIT_ERROR,
          "vault_resolve_failed",
          scrubResolvedSecrets(err instanceof Error ? err.message : String(err)),
        );
      }

      authUsed = Boolean(oauthTargetSlug) || Object.keys(resolvedHeaders).length > 0;

      const introspected = await introspectMcpTarget({
        transport: "http",
        url: targetUrl,
        headers: resolvedHeaders,
        timeoutMs,
        preserveRawForAudit: true,
        ...(oauthTargetSlug ? { oauthTargetSlug } : {}),
      });

      const probe: McpTransportProbe = await probeHttpMcpServer({
        url: targetUrl,
        introspectLatencyMs: introspected.introspectLatencyMs ?? null,
        authUsed,
        timeoutMs,
      });

      inferredName =
        parsed.values.name?.trim() ||
        configuredTarget?.name ||
        introspected.serverInfo?.name ||
        (typeof existingExportEntry?.name === "string" ? existingExportEntry.name : null) ||
        parsedUrl.hostname;

      if (!flagSlug && !exportDirSlugHint) {
        finalSlug = normalizeExportSlug(introspected.serverInfo?.name || parsedUrl.hostname);
      }

      inferredVersion =
        parsed.values["tested-version"]?.trim() ||
        introspected.serverInfo?.version ||
        (typeof existingExportEntry?.version === "string" ? existingExportEntry.version : null);

      report = scoreMcpServer({
        tools: introspected.rawTools ?? [],
        serverName: inferredName,
        slug: finalSlug,
        version: inferredVersion,
        transport: "http",
        probe,
      });
    } else {
      if (!stdioCommand) {
        throw new CliError(
          EXIT_USAGE,
          "missing_stdio_command",
          "Stdio target requires a command string.",
        );
      }

      const pkgGuess = inferPackageFromStdio(stdioCommand, stdioRawArgs);
      inferredPackageName =
        parsed.values["package-name"]?.trim() ||
        pkgGuess.packageName ||
        (typeof existingExportEntry?.packageName === "string"
          ? existingExportEntry.packageName
          : null);

      if (!flagSlug && !exportDirSlugHint) {
        finalSlug = inferredPackageName
          ? inferSlugFromPackage(inferredPackageName)
          : normalizeExportSlug(path.basename(stdioCommand));
      }

      try {
        resolvedEnv = await resolveRecordSecrets(rawEnv);
      } catch (err) {
        if (err instanceof VaultError) {
          throw new CliError(EXIT_ERROR, err.code, err.message, err.hint);
        }
        throw new CliError(
          EXIT_ERROR,
          "vault_resolve_failed",
          scrubResolvedSecrets(err instanceof Error ? err.message : String(err)),
        );
      }

      const introspected = await introspectMcpTarget({
        transport: "stdio",
        command: stdioCommand,
        args: stdioRawArgs,
        env: resolvedEnv,
        timeoutMs,
        preserveRawForAudit: true,
      });

      const envKeys = Object.keys(rawEnv);
      const probe: McpTransportProbe = await probeStdioMcpServer({
        slug: finalSlug,
        command: stdioCommand,
        rawArgs: stdioRawArgs,
        envKeys,
        coldStartLatencyMs: introspected.introspectLatencyMs ?? null,
        cleanShutdown: introspected.cleanShutdown ?? true,
        shutdownDurationMs: introspected.shutdownDurationMs ?? null,
        timeoutMs,
      });

      inferredName =
        parsed.values.name?.trim() ||
        configuredTarget?.name ||
        introspected.serverInfo?.name ||
        inferredPackageName ||
        (typeof existingExportEntry?.name === "string" ? existingExportEntry.name : null) ||
        finalSlug;

      if (!flagSlug && !exportDirSlugHint && !inferredPackageName && introspected.serverInfo?.name) {
        finalSlug = normalizeExportSlug(introspected.serverInfo.name);
      }

      inferredVersion =
        parsed.values["tested-version"]?.trim() ||
        introspected.serverInfo?.version ||
        pkgGuess.version ||
        (typeof existingExportEntry?.version === "string" ? existingExportEntry.version : null);

      report = scoreMcpServer({
        tools: introspected.rawTools ?? [],
        serverName: inferredName,
        slug: finalSlug,
        version: inferredVersion,
        transport: "stdio",
        probe,
      });
    }
  }

  const headerNames = Object.keys(rawHeaders);
  const envKeys = Object.keys(rawEnv);
  const autoYamlText = generateAgentRegistrarYaml({
    report,
    slug: finalSlug,
    serverName: inferredName ?? report.serverName,
    transport,
    ...(transport === "http" && sanitizedUrl ? { url: sanitizedUrl } : {}),
    ...(transport === "http" ? { authUsed, headerNames } : {}),
    ...(transport === "stdio" && stdioCommand
      ? {
          command: stdioCommand,
          args: redactStdioArgs(stdioRawArgs, finalSlug),
          envKeys,
        }
      : {}),
  });

  // Verify auto-generated YAML strictly matches LocalPolicyFileSchema before printing or exporting.
  const yamlValidation = LocalPolicyFileSchema.safeParse(YAML.parse(autoYamlText));
  if (!yamlValidation.success) {
    const issue = yamlValidation.error.issues[0];
    throw new CliError(
      EXIT_ERROR,
      "invalid_generated_yaml",
      `Generated .agentregistrar.yaml failed schema validation (${issue?.path.join(".") || "root"}: ${issue?.message ?? "schema error"}).`,
    );
  }

  let exportedPaths: string[] | undefined;
  let preservedCuratedYaml = false;

  if (exportDir) {
    const existingYamlPath = path.join(exportDir, "agentregistrar.yaml");
    const isExistingCurated =
      existingExportEntry?.yamlSource === "curated" &&
      !parsed.values["overwrite-yaml"] &&
      existsSync(existingYamlPath);

    let finalYamlText = autoYamlText;
    let yamlSource: "curated" | "auto-generated" = "auto-generated";
    if (isExistingCurated) {
      finalYamlText = readFileSync(existingYamlPath, "utf8");
      yamlSource = "curated";
      preservedCuratedYaml = true;
    }

    const existingNotes: LabFieldNote[] = Array.isArray(existingExportEntry?.labFieldNotes)
      ? existingExportEntry.labFieldNotes
      : [];
    const existingCompatId =
      typeof existingExportEntry?.compatibilityId === "string"
        ? existingExportEntry.compatibilityId
        : null;

    const envPrefix = toEnvPrefix(finalSlug);
    const defaultAddCommand =
      transport === "http" && sanitizedUrl
        ? useOAuthFlag || report.probeSummary?.hasOauthPrm
          ? `npx @agentregistrar/cli targets add ${finalSlug} ${sanitizedUrl} --oauth`
          : headerNames.length > 0
            ? `npx @agentregistrar/cli targets add ${finalSlug} ${sanitizedUrl} --header "Authorization: Bearer $${envPrefix}_API_KEY"`
            : `npx @agentregistrar/cli targets add ${finalSlug} ${sanitizedUrl}`
        : transport === "stdio" && stdioCommand
          ? `npx @agentregistrar/cli targets add ${finalSlug} --stdio "${buildSanitizedStdioCommandLine(stdioCommand, stdioRawArgs, finalSlug)}"${
              envKeys.length > 0
                ? " " + envKeys.map((k) => `--env "${k}=$${k}"`).join(" ")
                : ""
            }`
          : `npx @agentregistrar/cli targets add ${finalSlug} <url-or-stdio-cmd>`;

    const defaultReproduceCommand =
      parsed.values["reproduce-cmd"]?.trim() ||
      (transport === "http" && sanitizedUrl
        ? useOAuthFlag || report.probeSummary?.hasOauthPrm
          ? `npx @agentregistrar/cli score ${sanitizedUrl} --oauth`
          : headerNames.length > 0
            ? `npx @agentregistrar/cli score ${sanitizedUrl} --header "Authorization: Bearer $${envPrefix}_API_KEY"`
            : `npx @agentregistrar/cli score ${sanitizedUrl}`
        : transport === "stdio" && stdioCommand
          ? `npx @agentregistrar/cli score --stdio "${buildSanitizedStdioCommandLine(stdioCommand, stdioRawArgs, finalSlug)}"${
              envKeys.length > 0
                ? " " + envKeys.map((k) => `--env "${k}=$${k}"`).join(" ")
                : ""
            }`
          : `npx @agentregistrar/cli score --input tools-list.json`);

    const entryName =
      parsed.values.name?.trim() ||
      (typeof existingExportEntry?.name === "string" ? existingExportEntry.name : null) ||
      report.serverName;
    const entryVendor =
      parsed.values.vendor?.trim() ||
      (typeof existingExportEntry?.vendor === "string" ? existingExportEntry.vendor : null) ||
      "Community";
    const entryCategory =
      parsed.values.category?.trim() ||
      (typeof existingExportEntry?.category === "string" ? existingExportEntry.category : null) ||
      "Developer tools";
    const entryRepoUrl =
      parsed.values["repo-url"]?.trim() ||
      (typeof existingExportEntry?.repoUrl === "string" ? existingExportEntry.repoUrl : null) ||
      null;
    const entryDescription = parsed.values.description?.trim() || null;

    const entry: ScorecardServerEntry & { description?: string } = {
      schemaVersion: 1,
      slug: finalSlug,
      name: entryName,
      vendor: entryVendor,
      category: entryCategory,
      transport,
      version: inferredVersion || report.version || "unversioned",
      repoUrl: entryRepoUrl,
      endpoint: transport === "http" ? (sanitizedUrl ?? null) : null,
      packageName: inferredPackageName,
      testedAt: report.testedAt,
      yamlSource,
      addCommand: defaultAddCommand,
      reproduceCommand: defaultReproduceCommand,
      ...(existingCompatId ? { compatibilityId: existingCompatId } : {}),
      ...(entryDescription ? { description: entryDescription } : {}),
      report: {
        ...report,
        slug: finalSlug,
        serverName: entryName,
      },
      labFieldNotes: existingNotes,
    };

    const reportJsonText = `${JSON.stringify(entry, null, 2)}\n`;
    const readmeText = generateServerReadmeMarkdown(entry, {
      yamlText: finalYamlText,
    });

    const providedSecretValues = collectProvidedSecretValues({
      rawHeaders,
      resolvedHeaders,
      rawEnv,
      resolvedEnv,
      extraSecrets: [rawOAuthClientSecret, resolvedOAuthClientSecret],
    });

    const leakViolations = checkExportedContentForSecrets(
      [
        { filename: "report.json", content: reportJsonText },
        { filename: "agentregistrar.yaml", content: finalYamlText },
        { filename: "README.md", content: readmeText },
      ],
      providedSecretValues,
    );

    if (leakViolations.length > 0) {
      throw new CliError(
        EXIT_ERROR,
        "secret_leak_prevented",
        "Refusing to write --export-dir bundle because potential raw secrets were detected:\n" +
          leakViolations.map((v) => `  - ${v}`).join("\n"),
        "Remove literal secrets from arguments, metadata flags, or tool payloads and use $ENV_VAR placeholders instead.",
      );
    }

    mkdirSync(exportDir, { recursive: true });
    const reportOutPath = path.join(exportDir, "report.json");
    const yamlOutPath = path.join(exportDir, "agentregistrar.yaml");
    const readmeOutPath = path.join(exportDir, "README.md");

    writeFileSync(reportOutPath, reportJsonText, "utf8");
    if (!preservedCuratedYaml) {
      writeFileSync(yamlOutPath, finalYamlText, "utf8");
    }
    writeFileSync(readmeOutPath, readmeText, "utf8");

    exportedPaths = [reportOutPath, yamlOutPath, readmeOutPath];
  }

  if (outputJson) {
    printJson(report);
    return EXIT_OK;
  }

  if (outputMarkdown) {
    process.stdout.write(generateFixMarkdown(report));
    return EXIT_OK;
  }

  if (outputYaml) {
    process.stdout.write(autoYamlText);
    return EXIT_OK;
  }

  if (outputBadge) {
    const badgeUrl = `https://agentregistrar.dev/scorecard/badge/${finalSlug}.svg`;
    const reportUrl = `https://agentregistrar.dev/scorecard/${finalSlug}`;
    process.stdout.write(`[![MCP Policy-Readiness Grade](${badgeUrl})](${reportUrl})\n`);
    return EXIT_OK;
  }

  printTerminalReport({
    report,
    exportedPaths,
    preservedCuratedYaml,
  });

  return EXIT_OK;
}
