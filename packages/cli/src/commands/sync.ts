import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";
import { resolveCliMcpInvocation } from "../binary-resolve.js";
import type { GlobalCliOptions } from "../client.js";
import { resolveCliSettings } from "../config.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { upsertCodexTomlSection } from "../ide-configs.js";
import { discoverLocalPolicyFile } from "../local-policy.js";
import { printJson, renderTable } from "../output.js";

export type SyncClientKind = "cursor" | "claude-code" | "codex" | "vscode" | "openclaw";

function printSyncHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar sync --client <cursor|claude-code|codex|vscode|openclaw|all> [--agent <id>] [options]",
    "",
    "Options:",
    "  --client <name>       Target coding tool: cursor, claude-code, codex, vscode, openclaw, or all",
    "  --agent <id>          Agent ID (agt_...) passed to agentregistrar router --stdio (default: profile default)",
    "  --local               Configure router in zero-account --local mode (uses .agentregistrar.yaml)",
    "  --policy <path>       Path to .agentregistrar.yaml (auto-discovered in project root if present)",
    "  --mode <mode>         Optional enforcement mode override: enforce | monitor",
    "  --targets <csv>       Optional comma-separated target slugs to include",
    "  --caller <sub|email>  Optional caller subject passed to agentregistrar router",
    "  --project-dir <dir>   Project directory for .cursor/mcp.json, .mcp.json, .vscode/mcp.json (default: cwd)",
    "  --npx                 Force npx -y @agentregistrar/cli instead of resolved binary path",
    "  --dry-run             Preview config updates without modifying files",
    "  --json                Machine-readable JSON output",
    "  -h, --help            Show help",
  ].join("\n") + "\n");
}

function resolveClients(raw: string | undefined): SyncClientKind[] {
  const v = (raw ?? "").trim().toLowerCase();
  if (v === "all") {
    return ["cursor", "claude-code", "codex", "vscode", "openclaw"];
  }
  if (
    v === "cursor" ||
    v === "claude-code" ||
    v === "codex" ||
    v === "vscode" ||
    v === "openclaw"
  ) {
    return [v];
  }
  throw new CliError(
    EXIT_USAGE,
    "invalid_client",
    "Invalid --client value. Expected cursor, claude-code, codex, vscode, openclaw, or all.",
  );
}

function upsertJsonMcpConfig(
  filePath: string,
  entry: { command: string; args: string[] },
  mode: "mcpServers" | "vscodeServers" | "openclaw",
  dryRun: boolean,
): { path: string; key_path: string; action: string; preview: string } {
  let doc: Record<string, unknown> = {};
  const existed = existsSync(filePath);
  if (existed) {
    const raw = readFileSync(filePath, "utf8").trim();
    if (raw) {
      const parsed: unknown = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new CliError(EXIT_USAGE, "invalid_config_file", "Expected JSON object in " + filePath);
      }
      doc = parsed as Record<string, unknown>;
    }
  }

  let keyPath = "mcpServers.agentregistrar";
  if (mode === "vscodeServers") {
    const existing =
      doc.servers && typeof doc.servers === "object" && !Array.isArray(doc.servers)
        ? { ...(doc.servers as Record<string, unknown>) }
        : {};
    existing.agentregistrar = { type: "stdio", ...entry };
    doc.servers = existing;
    keyPath = "servers.agentregistrar";
  } else if (
    mode === "openclaw" &&
    doc.mcp &&
    typeof doc.mcp === "object" &&
    !Array.isArray(doc.mcp) &&
    "servers" in (doc.mcp as Record<string, unknown>)
  ) {
    const mcpObj = { ...(doc.mcp as Record<string, unknown>) };
    const existingServers =
      mcpObj.servers && typeof mcpObj.servers === "object" && !Array.isArray(mcpObj.servers)
        ? { ...(mcpObj.servers as Record<string, unknown>) }
        : {};
    existingServers.agentregistrar = entry;
    mcpObj.servers = existingServers;
    doc.mcp = mcpObj;
    keyPath = "mcp.servers.agentregistrar";
  } else {
    const existing =
      doc.mcpServers && typeof doc.mcpServers === "object" && !Array.isArray(doc.mcpServers)
        ? { ...(doc.mcpServers as Record<string, unknown>) }
        : {};
    existing.agentregistrar = entry;
    doc.mcpServers = existing;
  }

  const serialized = JSON.stringify(doc, null, 2) + "\n";
  if (!dryRun) {
    mkdirSync(path.dirname(filePath), { recursive: true });
    writeFileSync(filePath, serialized, "utf8");
  }
  return {
    path: filePath,
    key_path: keyPath,
    action: existed ? "merged" : "created",
    preview: serialized,
  };
}

function upsertCodexToml(
  filePath: string,
  entry: { command: string; args: string[] },
  dryRun: boolean,
): { path: string; key_path: string; action: string; preview: string } {
  const existed = existsSync(filePath);
  const existing = existed ? readFileSync(filePath, "utf8") : "";
  const nextContent = upsertCodexTomlSection(existing, "agentregistrar", entry);

  if (!dryRun) {
    mkdirSync(path.dirname(filePath), { recursive: true });
    writeFileSync(filePath, nextContent, "utf8");
  }
  return {
    path: filePath,
    key_path: "mcp_servers.agentregistrar",
    action: existed ? "merged" : "created",
    preview: nextContent,
  };
}

export async function runSyncCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      client: { type: "string" },
      agent: { type: "string" },
      local: { type: "boolean", default: false },
      policy: { type: "string" },
      mode: { type: "string" },
      targets: { type: "string" },
      caller: { type: "string" },
      "project-dir": { type: "string" },
      npx: { type: "boolean", default: false },
      "dry-run": { type: "boolean", default: false },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsed.values.help) {
    printSyncHelp();
    return EXIT_OK;
  }

  const json = globals.json || parsed.values.json;
  const clients = resolveClients(parsed.values.client);
  const settings = resolveCliSettings({
    profile: globals.profile,
    apiUrl: globals.apiUrl,
  });
  const projectDir = path.resolve(parsed.values["project-dir"]?.trim() || process.cwd());
  const discoveredPolicy =
    parsed.values.policy?.trim()
      ? path.resolve(projectDir, parsed.values.policy.trim())
      : discoverLocalPolicyFile(projectDir);

  const localMode = parsed.values.local || (!parsed.values.agent?.trim() && !settings.defaultAgentId && Boolean(discoveredPolicy));
  const agentId = parsed.values.agent?.trim() || settings.defaultAgentId;
  if (!localMode && !agentId) {
    throw new CliError(
      EXIT_USAGE,
      "missing_agent_id",
      "--agent <agt_...> is required unless running in --local mode with .agentregistrar.yaml.",
      "Run 'agentregistrar init', pass '--agent <agt_...>', or run 'agentregistrar wrap' for zero-account local mode.",
    );
  }

  const dryRun = parsed.values["dry-run"];
  const routerArgs = ["router", "--stdio"];
  if (localMode) {
    routerArgs.push("--local");
  }
  if (agentId) {
    routerArgs.push("--agent", agentId);
  }
  if (discoveredPolicy) {
    routerArgs.push("--policy", discoveredPolicy);
  }
  if (parsed.values.mode?.trim()) {
    const modeVal = parsed.values.mode.trim().toLowerCase();
    if (modeVal !== "enforce" && modeVal !== "monitor") {
      throw new CliError(EXIT_USAGE, "invalid_mode", "--mode must be 'enforce' or 'monitor'.");
    }
    routerArgs.push("--mode", modeVal);
  }
  if (parsed.values.targets?.trim()) {
    routerArgs.push("--targets", parsed.values.targets.trim());
  }
  if (parsed.values.caller?.trim()) {
    routerArgs.push("--caller", parsed.values.caller.trim());
  }

  const mcpEntry = resolveCliMcpInvocation(routerArgs, {
    forceNpx: parsed.values.npx,
  });

  const codexHome = process.env.CODEX_HOME?.trim() || path.join(os.homedir(), ".codex");
  const openclawConfig =
    process.env.OPENCLAW_CONFIG_PATH?.trim() ||
    path.join(
      process.env.OPENCLAW_HOME?.trim() || path.join(os.homedir(), ".openclaw"),
      "openclaw.json",
    );

  const results: Array<{ client: SyncClientKind; path: string; key_path: string; action: string; preview: string }> = [];
  for (const client of clients) {
    if (client === "cursor") {
      const res = upsertJsonMcpConfig(path.join(projectDir, ".cursor", "mcp.json"), mcpEntry, "mcpServers", dryRun);
      results.push({ client, ...res });
    } else if (client === "claude-code") {
      const res = upsertJsonMcpConfig(path.join(projectDir, ".mcp.json"), mcpEntry, "mcpServers", dryRun);
      results.push({ client, ...res });
    } else if (client === "codex") {
      const codexPath = process.env.CODEX_CONFIG_PATH?.trim() || path.join(codexHome, "config.toml");
      const res = upsertCodexToml(codexPath, mcpEntry, dryRun);
      results.push({ client, ...res });
    } else if (client === "vscode") {
      const res = upsertJsonMcpConfig(path.join(projectDir, ".vscode", "mcp.json"), mcpEntry, "vscodeServers", dryRun);
      results.push({ client, ...res });
    } else if (client === "openclaw") {
      const res = upsertJsonMcpConfig(openclawConfig, mcpEntry, "openclaw", dryRun);
      results.push({ client, ...res });
    }
  }

  if (json) {
    printJson({
      ok: true,
      dry_run: dryRun,
      local: localMode,
      agent_id: agentId ?? null,
      policy_file: discoveredPolicy,
      entry: mcpEntry,
      updates: results.map((r) => ({
        client: r.client,
        path: r.path,
        key_path: r.key_path,
        action: r.action,
        ...(dryRun ? { preview: r.preview } : {}),
      })),
    });
  } else {
    process.stdout.write(
      renderTable(
        ["CLIENT", "STATUS", "KEY_PATH", "FILE"],
        results.map((r) => [
          r.client,
          dryRun ? "dry-run (" + r.action + ")" : r.action,
          r.key_path,
          r.path,
        ]),
      ) + "\n",
    );
    if (discoveredPolicy) {
      process.stdout.write("Policy file wired: " + discoveredPolicy + "\n");
    }
  }

  return EXIT_OK;
}
