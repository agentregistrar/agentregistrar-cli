import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { CliError, EXIT_USAGE } from "./exit-codes.js";
import { getAgentRegistrarHomeDir, type LocalTargetConfig } from "./local-store.js";
import { slugifyTargetName } from "./mcp-introspect.js";

export type IdeClientKind =
  | "cursor"
  | "claude-code"
  | "codex"
  | "vscode"
  | "openclaw";

export interface DiscoveredMcpServer {
  client: IdeClientKind;
  configPath: string;
  serverName: string;
  slug: string;
  transport: "http" | "stdio";
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
  alreadyWrapped: boolean;
  secretFindings: string[];
}

export interface DiscoveredIdeConfig {
  client: IdeClientKind;
  path: string;
  scope: "project" | "global";
  format: "json" | "toml";
  servers: DiscoveredMcpServer[];
}

export interface WrapBackupEntry {
  client: IdeClientKind;
  configPath: string;
  backupPath: string;
  existedBefore: boolean;
  sha256: string;
  wrappedAt: string;
}

export interface WrapBackupManifest {
  version: 1;
  projectDir: string;
  policyPath: string;
  entries: WrapBackupEntry[];
}

const SECRET_KEY_PATTERN =
  /(?:token|secret|api[_-]?key|password|passwd|auth|bearer|credential|private[_-]?key|database_url|db_url|connection_string)/i;
const PLAINTEXT_SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /^gh[pousr]_[A-Za-z0-9_]{20,}$/,
  /^sk-[A-Za-z0-9_-]{16,}$/,
  /^sk_(?:live|test)_[A-Za-z0-9]{16,}$/,
  /^rk_(?:live|test)_[A-Za-z0-9]{16,}$/,
  /^xox[baprs]-[A-Za-z0-9-]{10,}$/,
  /^lin_api_[A-Za-z0-9]{16,}$/,
  /^ntn_[A-Za-z0-9]{16,}$/,
  /^ar_(?:org|gw|cli)_[A-Za-z0-9_-]{12,}$/,
  /^postgres(?:ql)?:\/\/[^/\s:@]+:[^/\s@]+@/i,
  /^mysql:\/\/[^/\s:@]+:[^/\s@]+@/i,
  /^clickhouse:\/\/[^/\s:@]+:[^/\s@]+@/i,
  /^bearer\s+(?!\$)[A-Za-z0-9._~+/=-]{12,}$/i,
  /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/,
];

function isEnvReference(value: string): boolean {
  const t = value.trim();
  return (
    /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(t) ||
    /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(t) ||
    /^bearer\s+\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/i.test(t) ||
    /^(?:keychain|op|bw|bws):\/\//i.test(t)
  );
}

export function detectPlaintextSecretsInServer(server: {
  serverName: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
}): string[] {
  const findings: string[] = [];

  if (server.env) {
    for (const [key, val] of Object.entries(server.env)) {
      const trimmed = val.trim();
      if (!trimmed || isEnvReference(trimmed)) continue;
      if (
        SECRET_KEY_PATTERN.test(key) ||
        PLAINTEXT_SECRET_VALUE_PATTERNS.some((rx) => rx.test(trimmed))
      ) {
        findings.push(`env.${key} (plaintext credential in config)`);
      }
    }
  }

  if (server.headers) {
    for (const [key, val] of Object.entries(server.headers)) {
      const trimmed = val.trim();
      if (!trimmed || isEnvReference(trimmed)) continue;
      if (
        SECRET_KEY_PATTERN.test(key) ||
        PLAINTEXT_SECRET_VALUE_PATTERNS.some((rx) => rx.test(trimmed))
      ) {
        findings.push(`header.${key} (plaintext credential in config)`);
      }
    }
  }

  if (server.args) {
    for (const arg of server.args) {
      const trimmed = arg.trim();
      if (!trimmed || isEnvReference(trimmed)) continue;
      if (PLAINTEXT_SECRET_VALUE_PATTERNS.some((rx) => rx.test(trimmed))) {
        findings.push("args (embedded secret/DSN in CLI arguments)");
        break;
      }
    }
  }

  if (server.url) {
    try {
      const parsed = new URL(server.url);
      if (parsed.password || /[?&](?:api_?key|token|secret)=/i.test(parsed.search)) {
        findings.push("url (embedded credential in URL)");
      }
    } catch {
      // Ignore malformed URLs during static secret scan.
    }
  }

  return findings;
}

function isAgentRegistrarWrappedEntry(
  serverName: string,
  command?: string,
  args?: string[],
): boolean {
  if (serverName.toLowerCase() === "agentregistrar") {
    return true;
  }
  const joined = [command ?? "", ...(args ?? [])].join(" ").toLowerCase();
  return (
    (joined.includes("@agentregistrar/cli") ||
      joined.includes("agentregistrar") ||
      joined.includes("arctl")) &&
    joined.includes("router")
  );
}

function safeSlug(raw: string): string {
  try {
    return slugifyTargetName(raw);
  } catch {
    const cleaned = raw
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^[-_]+|[-_]+$/g, "");
    return cleaned.length >= 2 ? cleaned.slice(0, 64) : "mcp-" + (cleaned || "target");
  }
}

function parseJsonServerMap(
  client: IdeClientKind,
  configPath: string,
  rawDoc: Record<string, unknown>,
): DiscoveredMcpServer[] {
  let serversMap: Record<string, unknown> | null = null;
  if (
    rawDoc.mcpServers &&
    typeof rawDoc.mcpServers === "object" &&
    !Array.isArray(rawDoc.mcpServers)
  ) {
    serversMap = rawDoc.mcpServers as Record<string, unknown>;
  } else if (
    rawDoc.servers &&
    typeof rawDoc.servers === "object" &&
    !Array.isArray(rawDoc.servers)
  ) {
    serversMap = rawDoc.servers as Record<string, unknown>;
  } else if (
    rawDoc.mcp &&
    typeof rawDoc.mcp === "object" &&
    !Array.isArray(rawDoc.mcp) &&
    "servers" in (rawDoc.mcp as Record<string, unknown>) &&
    typeof (rawDoc.mcp as Record<string, unknown>).servers === "object"
  ) {
    serversMap = (rawDoc.mcp as Record<string, unknown>).servers as Record<string, unknown>;
  }

  if (!serversMap) return [];

  const out: DiscoveredMcpServer[] = [];
  for (const [serverName, rawEntry] of Object.entries(serversMap)) {
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) continue;
    const entry = rawEntry as Record<string, unknown>;
    const rawUrl =
      typeof entry.url === "string"
        ? entry.url.trim()
        : typeof entry.serverUrl === "string"
          ? entry.serverUrl.trim()
          : undefined;
    const rawCommand = typeof entry.command === "string" ? entry.command.trim() : undefined;
    const rawArgs = Array.isArray(entry.args)
      ? entry.args.filter((a): a is string => typeof a === "string")
      : undefined;
    const rawEnv =
      entry.env && typeof entry.env === "object" && !Array.isArray(entry.env)
        ? Object.fromEntries(
            Object.entries(entry.env as Record<string, unknown>).map(([k, v]) => [k, String(v)]),
          )
        : undefined;
    const rawHeaders =
      entry.headers && typeof entry.headers === "object" && !Array.isArray(entry.headers)
        ? Object.fromEntries(
            Object.entries(entry.headers as Record<string, unknown>).map(([k, v]) => [k, String(v)]),
          )
        : undefined;

    if (!rawUrl && !rawCommand) continue;
    const transport: "http" | "stdio" = rawUrl && !rawCommand ? "http" : "stdio";
    const alreadyWrapped = isAgentRegistrarWrappedEntry(serverName, rawCommand, rawArgs);

    const server: DiscoveredMcpServer = {
      client,
      configPath,
      serverName,
      slug: safeSlug(serverName),
      transport,
      ...(transport === "http"
        ? { url: rawUrl, ...(rawHeaders ? { headers: rawHeaders } : {}) }
        : {
            command: rawCommand,
            args: rawArgs ?? [],
            ...(rawEnv ? { env: rawEnv } : {}),
          }),
      alreadyWrapped,
      secretFindings: [],
    };
    server.secretFindings = detectPlaintextSecretsInServer(server);
    out.push(server);
  }
  return out;
}

function unquoteTomlString(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    try {
      if (trimmed.startsWith('"')) {
        return JSON.parse(trimmed) as string;
      }
      return trimmed.slice(1, -1);
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

function parseTomlStringArray(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) return [];
  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) {
      return parsed.map((v) => String(v));
    }
  } catch {
    // Fallback parser for single-quoted TOML arrays.
  }
  const inner = trimmed.slice(1, -1).trim();
  if (!inner) return [];
  const items: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i]!;
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < inner.length) {
        current += ch + inner[i + 1]!;
        i += 1;
      } else if (ch === quote) {
        current += ch;
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
    } else if (ch === ",") {
      if (current.trim()) items.push(unquoteTomlString(current));
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) items.push(unquoteTomlString(current));
  return items;
}

/**
 * Parses `[mcp_servers.<name>]` and `[mcp_servers.<name>.env]` sections from
 * Codex's `config.toml` without external TOML dependencies.
 */
export function parseCodexTomlServers(
  configPath: string,
  content: string,
): DiscoveredMcpServer[] {
  const lines = content.split(/\r?\n/);
  const entries = new Map<
    string,
    {
      command?: string;
      args?: string[];
      url?: string;
      env: Record<string, string>;
      headers: Record<string, string>;
    }
  >();

  let activeServer: string | null = null;
  let activeSubtable: "root" | "env" | "http_headers" | null = null;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    const headerMatch = /^\[([^\]]+)\]$/.exec(line);
    if (headerMatch?.[1]) {
      const section = headerMatch[1].trim();
      const mcpMatch = /^mcp_servers\.([A-Za-z0-9_"-]+)(?:\.(env|http_headers|headers))?$/.exec(
        section,
      );
      if (mcpMatch?.[1]) {
        activeServer = unquoteTomlString(mcpMatch[1]);
        const sub = mcpMatch[2];
        activeSubtable =
          sub === "env" ? "env" : sub === "http_headers" || sub === "headers" ? "http_headers" : "root";
        if (!entries.has(activeServer)) {
          entries.set(activeServer, { env: {}, headers: {} });
        }
      } else {
        activeServer = null;
        activeSubtable = null;
      }
      continue;
    }

    if (!activeServer || !activeSubtable) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = unquoteTomlString(line.slice(0, eqIdx));
    const valRaw = line.slice(eqIdx + 1).trim();
    const record = entries.get(activeServer)!;

    if (activeSubtable === "env") {
      record.env[key] = unquoteTomlString(valRaw);
    } else if (activeSubtable === "http_headers") {
      record.headers[key] = unquoteTomlString(valRaw);
    } else {
      if (key === "command") record.command = unquoteTomlString(valRaw);
      else if (key === "args") record.args = parseTomlStringArray(valRaw);
      else if (key === "url") record.url = unquoteTomlString(valRaw);
    }
  }

  const out: DiscoveredMcpServer[] = [];
  for (const [serverName, rec] of entries.entries()) {
    if (!rec.command && !rec.url) continue;
    const transport: "http" | "stdio" = rec.url && !rec.command ? "http" : "stdio";
    const alreadyWrapped = isAgentRegistrarWrappedEntry(serverName, rec.command, rec.args);
    const server: DiscoveredMcpServer = {
      client: "codex",
      configPath,
      serverName,
      slug: safeSlug(serverName),
      transport,
      ...(transport === "http"
        ? {
            url: rec.url,
            ...(Object.keys(rec.headers).length > 0 ? { headers: rec.headers } : {}),
          }
        : {
            command: rec.command,
            args: rec.args ?? [],
            ...(Object.keys(rec.env).length > 0 ? { env: rec.env } : {}),
          }),
      alreadyWrapped,
      secretFindings: [],
    };
    server.secretFindings = detectPlaintextSecretsInServer(server);
    out.push(server);
  }
  return out;
}

/**
 * Safely replaces or appends a TOML `[mcp_servers.<name>]` section using
 * line-based boundaries (never relies on PCRE `\z` which is invalid in JS RegExp).
 */
export function upsertCodexTomlSection(
  existingContent: string,
  sectionName: string,
  entry: { command: string; args: string[] },
): string {
  const targetHeader = `[mcp_servers.${sectionName}]`;
  const tomlArgs = entry.args.map((a) => JSON.stringify(a)).join(", ");
  const newLines = [
    targetHeader,
    "command = " + JSON.stringify(entry.command),
    "args = [" + tomlArgs + "]",
  ];

  const lines = existingContent.length > 0 ? existingContent.split(/\r?\n/) : [];
  const outLines: string[] = [];
  let replaced = false;
  let skipping = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (skipping) {
      if (/^\[[^\]]+\]$/.test(trimmed)) {
        skipping = false;
        outLines.push(line);
      }
      continue;
    }

    if (trimmed === targetHeader) {
      if (!replaced) {
        outLines.push(...newLines);
        replaced = true;
      }
      skipping = true;
      continue;
    }

    outLines.push(line);
  }

  if (!replaced) {
    while (outLines.length > 0 && outLines[outLines.length - 1] === "") {
      outLines.pop();
    }
    if (outLines.length > 0) {
      outLines.push("");
    }
    outLines.push(...newLines);
  }

  return outLines.join("\n").replace(/\n*$/, "\n");
}

/**
 * Removes all `[mcp_servers.*]` sections from a Codex TOML file and replaces
 * them with a single `[mcp_servers.agentregistrar]` entry (used by `wrap`).
 */
export function replaceAllCodexTomlMcpServers(
  existingContent: string,
  entry: { command: string; args: string[] },
): string {
  const lines = existingContent.length > 0 ? existingContent.split(/\r?\n/) : [];
  const kept: string[] = [];
  let skipping = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^\[[^\]]+\]$/.test(trimmed)) {
      skipping = /^\[mcp_servers(?:\.|\])/.test(trimmed);
      if (!skipping) {
        kept.push(line);
      }
      continue;
    }
    if (!skipping) {
      kept.push(line);
    }
  }

  return upsertCodexTomlSection(kept.join("\n"), "agentregistrar", entry);
}

export function getCandidateIdeConfigLocations(projectDir: string): Array<{
  client: IdeClientKind;
  path: string;
  scope: "project" | "global";
  format: "json" | "toml";
}> {
  const home = os.homedir();
  const codexHome = process.env.CODEX_HOME?.trim() || path.join(home, ".codex");
  const codexPath =
    process.env.CODEX_CONFIG_PATH?.trim() || path.join(codexHome, "config.toml");
  const openclawPath =
    process.env.OPENCLAW_CONFIG_PATH?.trim() ||
    path.join(
      process.env.OPENCLAW_HOME?.trim() || path.join(home, ".openclaw"),
      "openclaw.json",
    );

  return [
    {
      client: "cursor",
      path: path.join(projectDir, ".cursor", "mcp.json"),
      scope: "project",
      format: "json",
    },
    {
      client: "cursor",
      path: path.join(home, ".cursor", "mcp.json"),
      scope: "global",
      format: "json",
    },
    {
      client: "claude-code",
      path: path.join(projectDir, ".mcp.json"),
      scope: "project",
      format: "json",
    },
    {
      client: "claude-code",
      path: path.join(home, ".claude.json"),
      scope: "global",
      format: "json",
    },
    {
      client: "codex",
      path: codexPath,
      scope: "global",
      format: "toml",
    },
    {
      client: "vscode",
      path: path.join(projectDir, ".vscode", "mcp.json"),
      scope: "project",
      format: "json",
    },
    {
      client: "openclaw",
      path: openclawPath,
      scope: "global",
      format: "json",
    },
  ];
}

export function scanIdeConfigs(options: {
  projectDir: string;
  clients?: readonly IdeClientKind[];
  includeGlobal?: boolean;
}): DiscoveredIdeConfig[] {
  const includeGlobal = options.includeGlobal !== false;
  const clientFilter = options.clients ? new Set(options.clients) : null;
  const candidates = getCandidateIdeConfigLocations(options.projectDir);
  const seenPaths = new Set<string>();
  const configs: DiscoveredIdeConfig[] = [];

  for (const candidate of candidates) {
    if (!includeGlobal && candidate.scope === "global") continue;
    if (clientFilter && !clientFilter.has(candidate.client)) continue;
    const resolvedPath = path.resolve(candidate.path);
    if (seenPaths.has(resolvedPath)) continue;
    seenPaths.add(resolvedPath);
    if (!existsSync(resolvedPath)) continue;

    try {
      const raw = readFileSync(resolvedPath, "utf8");
      let servers: DiscoveredMcpServer[] = [];
      if (candidate.format === "toml") {
        servers = parseCodexTomlServers(resolvedPath, raw);
      } else if (raw.trim()) {
        const parsed = JSON.parse(raw) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          servers = parseJsonServerMap(
            candidate.client,
            resolvedPath,
            parsed as Record<string, unknown>,
          );
        }
      }
      if (servers.length > 0) {
        configs.push({
          client: candidate.client,
          path: resolvedPath,
          scope: candidate.scope,
          format: candidate.format,
          servers,
        });
      }
    } catch {
      // Skip unreadable or malformed config files cleanly during scan.
    }
  }

  return configs;
}

export function discoveredServerToLocalTarget(
  server: DiscoveredMcpServer,
): LocalTargetConfig {
  return {
    slug: server.slug,
    name: server.serverName,
    transport: server.transport,
    ...(server.transport === "http"
      ? {
          url: server.url,
          ...(server.headers && Object.keys(server.headers).length > 0
            ? { headers: server.headers }
            : {}),
        }
      : {
          command: server.command,
          args: server.args ?? [],
          ...(server.env && Object.keys(server.env).length > 0
            ? { env: server.env }
            : {}),
        }),
    preset: "standard",
    updated_at: new Date().toISOString(),
  };
}

export function getWrapBackupsDir(): string {
  return path.join(getAgentRegistrarHomeDir(), "backups");
}

export function getWrapManifestPath(projectDir: string): string {
  const hash = createHash("sha256")
    .update(path.resolve(projectDir))
    .digest("hex")
    .slice(0, 12);
  return path.join(getWrapBackupsDir(), `wrap-${hash}.json`);
}

export function backupConfigFile(params: {
  client: IdeClientKind;
  configPath: string;
  projectDir: string;
}): WrapBackupEntry {
  const backupsDir = getWrapBackupsDir();
  mkdirSync(backupsDir, { recursive: true, mode: 0o700 });
  const absConfig = path.resolve(params.configPath);
  const existedBefore = existsSync(absConfig);
  const rawBytes = existedBefore ? readFileSync(absConfig) : Buffer.alloc(0);
  const sha256 = createHash("sha256").update(rawBytes).digest("hex");
  const fileKey = createHash("sha256").update(absConfig).digest("hex").slice(0, 16);
  const backupPath = path.join(backupsDir, `${fileKey}.bak`);

  if (existedBefore) {
    writeFileSync(backupPath, rawBytes, { mode: 0o600 });
    try {
      chmodSync(backupPath, 0o600);
    } catch {}
  }

  return {
    client: params.client,
    configPath: absConfig,
    backupPath,
    existedBefore,
    sha256,
    wrappedAt: new Date().toISOString(),
  };
}

export function saveWrapManifest(manifest: WrapBackupManifest): string {
  const manifestPath = getWrapManifestPath(manifest.projectDir);
  mkdirSync(path.dirname(manifestPath), { recursive: true, mode: 0o700 });
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600,
  });
  return manifestPath;
}

export function loadWrapManifest(projectDir: string): WrapBackupManifest | null {
  const manifestPath = getWrapManifestPath(projectDir);
  if (!existsSync(manifestPath)) return null;
  try {
    return JSON.parse(readFileSync(manifestPath, "utf8")) as WrapBackupManifest;
  } catch {
    return null;
  }
}

export function restoreWrapManifest(projectDir: string): {
  restored: Array<{ client: IdeClientKind; configPath: string; action: "restored" | "removed" }>;
  manifestPath: string;
} {
  const manifestPath = getWrapManifestPath(projectDir);
  const manifest = loadWrapManifest(projectDir);
  if (!manifest) {
    throw new CliError(
      EXIT_USAGE,
      "no_wrap_backup",
      "No wrap backup manifest found for " + path.resolve(projectDir) + ".",
      "Run 'agentregistrar unwrap --project-dir <dir>' from the directory where you ran 'agentregistrar wrap'.",
    );
  }

  const restored: Array<{
    client: IdeClientKind;
    configPath: string;
    action: "restored" | "removed";
  }> = [];

  for (const entry of manifest.entries) {
    if (entry.existedBefore) {
      if (!existsSync(entry.backupPath)) {
        throw new CliError(
          EXIT_USAGE,
          "missing_backup_file",
          "Backup file missing for " + entry.configPath + ": " + entry.backupPath,
        );
      }
      const rawBytes = readFileSync(entry.backupPath);
      mkdirSync(path.dirname(entry.configPath), { recursive: true });
      writeFileSync(entry.configPath, rawBytes);
      restored.push({
        client: entry.client,
        configPath: entry.configPath,
        action: "restored",
      });
    } else if (existsSync(entry.configPath)) {
      unlinkSync(entry.configPath);
      restored.push({
        client: entry.client,
        configPath: entry.configPath,
        action: "removed",
      });
    }
  }

  return { restored, manifestPath };
}
