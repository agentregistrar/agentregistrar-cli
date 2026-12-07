import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import YAML from "yaml";
import { resolveCliMcpInvocation } from "../binary-resolve.js";
import type { GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  backupConfigFile,
  discoveredServerToLocalTarget,
  replaceAllCodexTomlMcpServers,
  restoreWrapManifest,
  saveWrapManifest,
  scanIdeConfigs,
  type DiscoveredIdeConfig,
  type DiscoveredMcpServer,
  type IdeClientKind,
  type WrapBackupEntry,
} from "../ide-configs.js";
import { upsertLocalTarget } from "../local-store.js";
import { parseCsvList, printJson, renderTable } from "../output.js";
import {
  loadPolicyPack,
  recommendPolicyPackForServer,
  type PolicyMode,
  type PolicyPack,
} from "../policy-packs/index.js";

function printWrapHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar wrap [options]",
    "  agentregistrar unwrap [--project-dir <dir>] [--json]",
    "",
    "Description:",
    "  Zero-account local MCP wrapper. Backs up your IDE MCP configs byte-for-byte,",
    "  writes a repo-committable .agentregistrar.yaml from Policy Packs, stores",
    "  upstream credentials locally in ~/.agentregistrar/targets.json (0600), and",
    "  routes IDE tool calls through 'agentregistrar router --local'.",
    "",
    "Options (wrap):",
    "  --client <csv>        Filter clients: cursor,claude-code,codex,vscode,openclaw",
    "  --pack <ref>          Policy Pack name, local file, or https:// URL (repeatable)",
    "  --mode <mode>         Policy enforcement mode: enforce | monitor (default: enforce)",
    "  --policy <path>       Output path for starter policy file (default: ./.agentregistrar.yaml)",
    "  --project-dir <dir>   Project root directory (default: cwd)",
    "  --include-global      Also wrap user-global configs (~/.cursor, ~/.claude.json, ~/.codex)",
    "  --npx                 Force npx -y @agentregistrar/cli in rewritten IDE configs",
    "  --dry-run             Preview changes without writing files",
    "  --json                Machine-readable JSON output",
    "  -h, --help            Show help",
  ].join("\n") + "\n");
}

function parseClients(raw: string | undefined): IdeClientKind[] | undefined {
  if (!raw?.trim()) return undefined;
  const items = parseCsvList(raw) ?? [];
  const out: IdeClientKind[] = [];
  for (const item of items) {
    const lower = item.toLowerCase();
    if (lower === "all") {
      return ["cursor", "claude-code", "codex", "vscode", "openclaw"];
    }
    if (
      lower === "cursor" ||
      lower === "claude-code" ||
      lower === "codex" ||
      lower === "vscode" ||
      lower === "openclaw"
    ) {
      out.push(lower);
    } else {
      throw new CliError(
        EXIT_USAGE,
        "invalid_client",
        "Unknown --client value '" + item + "'.",
      );
    }
  }
  return out;
}

function rewriteIdeConfigWrapped(
  cfg: DiscoveredIdeConfig,
  mcpEntry: { command: string; args: string[] },
  dryRun: boolean,
): string {
  const raw = existsSync(cfg.path) ? readFileSync(cfg.path, "utf8") : "";
  let nextContent: string;

  if (cfg.format === "toml") {
    nextContent = replaceAllCodexTomlMcpServers(raw, mcpEntry);
  } else {
    let doc: Record<string, unknown> = {};
    if (raw.trim()) {
      const parsed: unknown = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        doc = parsed as Record<string, unknown>;
      }
    }
    if (cfg.client === "vscode") {
      doc.servers = {
        agentregistrar: { type: "stdio", ...mcpEntry },
      };
    } else if (
      cfg.client === "openclaw" &&
      doc.mcp &&
      typeof doc.mcp === "object" &&
      !Array.isArray(doc.mcp) &&
      "servers" in (doc.mcp as Record<string, unknown>)
    ) {
      doc.mcp = {
        ...(doc.mcp as Record<string, unknown>),
        servers: { agentregistrar: mcpEntry },
      };
    } else {
      doc.mcpServers = {
        agentregistrar: mcpEntry,
      };
    }
    nextContent = JSON.stringify(doc, null, 2) + "\n";
  }

  if (!dryRun) {
    mkdirSync(path.dirname(cfg.path), { recursive: true });
    writeFileSync(cfg.path, nextContent, "utf8");
  }
  return nextContent;
}

function buildStarterPolicyYaml(params: {
  mode: PolicyMode;
  servers: readonly DiscoveredMcpServer[];
  explicitPacks: readonly PolicyPack[];
}): { yamlText: string; packNames: string[] } {
  const targetsDoc: Record<string, Record<string, unknown>> = {};
  const packNames = new Set<string>(params.explicitPacks.map((p) => p.name));

  for (const server of params.servers) {
    if (server.alreadyWrapped) continue;
    if (targetsDoc[server.slug]) continue;
    const endpoint =
      server.transport === "http"
        ? server.url
        : [server.command ?? "", ...(server.args ?? [])].join(" ").trim();
    const rec = recommendPolicyPackForServer({ slug: server.slug, endpoint });
    if (rec && params.explicitPacks.length === 0) {
      packNames.add(rec.name);
    }

    // Keep secrets strictly in ~/.agentregistrar/targets.json (0600);
    // .agentregistrar.yaml is safe to commit to git!
    const targetEntry: Record<string, unknown> = {
      name: server.serverName,
      transport: server.transport,
      ...(rec ? { pack: rec.name } : { preset: "standard" }),
    };
    targetsDoc[server.slug] = targetEntry;
  }

  const doc: Record<string, unknown> = {
    version: 1,
    mode: params.mode,
    ...(params.explicitPacks.length > 0
      ? { packs: params.explicitPacks.map((p) => p.name) }
      : {}),
    targets: targetsDoc,
    policy_rules: [],
  };

  const header = [
    "# Agent Registrar local MCP policy (.agentregistrar.yaml)",
    "# Safe to commit to git: upstream tokens and env vars stay in ~/.agentregistrar/targets.json (0600).",
    "# Switch between shadow observation and hard enforcement via: mode: monitor | enforce",
    "# Restore original IDE configs anytime with: agentregistrar unwrap",
    "",
  ].join("\n");

  return {
    yamlText: header + YAML.stringify(doc),
    packNames: Array.from(packNames),
  };
}

export async function runWrapCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      client: { type: "string" },
      pack: { type: "string", multiple: true },
      mode: { type: "string", default: "enforce" },
      policy: { type: "string" },
      "project-dir": { type: "string" },
      "include-global": { type: "boolean", default: false },
      npx: { type: "boolean", default: false },
      "dry-run": { type: "boolean", default: false },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsed.values.help) {
    printWrapHelp();
    return EXIT_OK;
  }

  const json = globals.json || parsed.values.json;
  const projectDir = path.resolve(parsed.values["project-dir"]?.trim() || process.cwd());
  const modeRaw = parsed.values.mode.trim().toLowerCase();
  if (modeRaw !== "enforce" && modeRaw !== "monitor") {
    throw new CliError(EXIT_USAGE, "invalid_mode", "--mode must be 'enforce' or 'monitor'.");
  }
  const mode: PolicyMode = modeRaw;
  const dryRun = parsed.values["dry-run"];
  const clients = parseClients(parsed.values.client);

  const explicitPacks: PolicyPack[] = [];
  for (const packRef of parsed.values.pack ?? []) {
    const loaded = await loadPolicyPack(packRef, { baseDir: projectDir });
    explicitPacks.push(loaded.pack);
  }

  let configs = scanIdeConfigs({
    projectDir,
    clients,
    includeGlobal: parsed.values["include-global"],
  });
  // If no project-level MCP configs exist and user didn't restrict to project-only, fall back to global configs.
  if (configs.length === 0 && !parsed.values["include-global"]) {
    configs = scanIdeConfigs({
      projectDir,
      clients,
      includeGlobal: true,
    });
  }

  if (configs.length === 0) {
    throw new CliError(
      EXIT_USAGE,
      "no_mcp_configs_found",
      "No IDE MCP config files found in " + projectDir + " (or global Cursor/Claude/Codex paths).",
      "Run 'agentregistrar scan' to inspect paths, or 'agentregistrar sync --client cursor --local' to create one.",
    );
  }

  const allServers = configs.flatMap((c) => c.servers);
  const unwrappedServers = allServers.filter((s) => !s.alreadyWrapped);

  const policyPath = path.resolve(
    projectDir,
    parsed.values.policy?.trim() || ".agentregistrar.yaml",
  );
  const { yamlText, packNames } = buildStarterPolicyYaml({
    mode,
    servers: unwrappedServers,
    explicitPacks,
  });

  const routerArgs = ["router", "--stdio", "--local", "--policy", policyPath];
  if (mode === "monitor") {
    routerArgs.push("--mode", "monitor");
  }
  const mcpEntry = resolveCliMcpInvocation(routerArgs, {
    forceNpx: parsed.values.npx,
  });

  const backups: WrapBackupEntry[] = [];
  const wrappedFiles: Array<{ client: IdeClientKind; path: string; servers_wrapped: number }> = [];
  const importedSlugs = new Set<string>();

  if (!dryRun) {
    for (const server of unwrappedServers) {
      if (importedSlugs.has(server.slug)) continue;
      upsertLocalTarget(discoveredServerToLocalTarget(server));
      importedSlugs.add(server.slug);
    }

    if (!existsSync(policyPath) || parsed.values.pack?.length) {
      mkdirSync(path.dirname(policyPath), { recursive: true });
      writeFileSync(policyPath, yamlText, "utf8");
    }

    for (const cfg of configs) {
      const backup = backupConfigFile({
        client: cfg.client,
        configPath: cfg.path,
        projectDir,
      });
      backups.push(backup);
      rewriteIdeConfigWrapped(cfg, mcpEntry, false);
      wrappedFiles.push({
        client: cfg.client,
        path: cfg.path,
        servers_wrapped: cfg.servers.filter((s) => !s.alreadyWrapped).length,
      });
    }

    saveWrapManifest({
      version: 1,
      projectDir,
      policyPath,
      entries: backups,
    });
  } else {
    for (const server of unwrappedServers) {
      importedSlugs.add(server.slug);
    }
    for (const cfg of configs) {
      wrappedFiles.push({
        client: cfg.client,
        path: cfg.path,
        servers_wrapped: cfg.servers.filter((s) => !s.alreadyWrapped).length,
      });
    }
  }

  if (json) {
    printJson({
      ok: true,
      dry_run: dryRun,
      mode,
      policy_path: policyPath,
      packs: packNames,
      targets_imported: Array.from(importedSlugs),
      mcp_entry: mcpEntry,
      wrapped_configs: wrappedFiles,
      restore_command: "agentregistrar unwrap",
    });
  } else {
    process.stdout.write(
      renderTable(
        ["CLIENT", "STATUS", "SERVERS_WRAPPED", "CONFIG_FILE"],
        wrappedFiles.map((w) => [
          w.client,
          dryRun ? "dry-run" : "wrapped",
          String(w.servers_wrapped),
          w.path,
        ]),
      ) + "\n\n",
    );
    process.stdout.write(
      [
        `Policy file:   ${policyPath} (mode: ${mode})`,
        `Policy packs:  ${packNames.length > 0 ? packNames.join(", ") : "(default standard posture)"}`,
        `Targets saved: ${importedSlugs.size} in ~/.agentregistrar/targets.json (0600)`,
        `Restore anytime: agentregistrar unwrap`,
      ].join("\n") + "\n",
    );
  }

  return EXIT_OK;
}

export async function runUnwrapCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      "project-dir": { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsed.values.help) {
    printWrapHelp();
    return EXIT_OK;
  }

  const json = globals.json || parsed.values.json;
  const projectDir = path.resolve(parsed.values["project-dir"]?.trim() || process.cwd());
  const { restored, manifestPath } = restoreWrapManifest(projectDir);

  if (json) {
    printJson({
      ok: true,
      project_dir: projectDir,
      manifest_path: manifestPath,
      restored,
    });
  } else {
    process.stdout.write(
      renderTable(
        ["CLIENT", "ACTION", "CONFIG_FILE"],
        restored.map((r) => [r.client, r.action, r.configPath]),
      ) + "\n",
    );
    process.stdout.write("Restored original IDE MCP configs byte-for-byte.\n");
  }

  return EXIT_OK;
}
