import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveCliMcpInvocation } from "../binary-resolve.js";
import { CliError, EXIT_USAGE } from "../exit-codes.js";
import { getAgentRegistrarHomeDir } from "../local-store.js";
import type { PolicyMode } from "../policy-packs/index.js";
import type { HookClientKind, HookInstallClientOption } from "./types.js";

export interface HookInstallResult {
  client: HookClientKind;
  config_path: string;
  backup_path: string | null;
  command: string;
  action: "installed" | "updated" | "removed" | "unchanged";
}

function shellQuote(arg: string): string {
  if (/^[A-Za-z0-9_./:@=-]+$/.test(arg)) {
    return arg;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export function buildHookRunCommandString(params: {
  client: HookClientKind;
  policyPath?: string;
  mode?: PolicyMode;
  forceNpx?: boolean;
}): string {
  const hookArgs = ["hook", "run", "--client", params.client];
  if (params.policyPath) {
    hookArgs.push("--policy", path.resolve(params.policyPath));
  }
  if (params.mode) {
    hookArgs.push("--mode", params.mode);
  }
  const invocation = resolveCliMcpInvocation(hookArgs, {
    forceNpx: params.forceNpx,
  });
  return [invocation.command, ...invocation.args].map(shellQuote).join(" ");
}

export function resolveHookConfigPath(
  client: HookClientKind,
  options: { global?: boolean; projectDir?: string } = {},
): string {
  const baseDir = options.global
    ? os.homedir()
    : path.resolve(options.projectDir ?? process.cwd());

  switch (client) {
    case "claude-code":
      return path.join(baseDir, ".claude", "settings.json");
    case "cursor":
      return path.join(baseDir, ".cursor", "hooks.json");
    case "codex":
      return path.join(baseDir, ".codex", "hooks.json");
  }
}

function isAgentRegistrarHookCommand(command: unknown): boolean {
  if (typeof command !== "string") return false;
  return (
    command.includes("agentregistrar") && command.includes("hook run")
  ) || (command.includes("arctl") && command.includes("hook run"));
}

function readJsonObjectOrEmpty(filePath: string): Record<string, unknown> {
  if (!existsSync(filePath)) {
    return {};
  }
  const raw = readFileSync(filePath, "utf8").trim();
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Root JSON value is not an object.");
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_hook_config_json",
      `Failed to parse existing hook config '${filePath}': ${err instanceof Error ? err.message : String(err)}`,
      "Fix the JSON syntax in the existing file before installing hooks.",
    );
  }
}

function backupConfigFile(
  filePath: string,
  client: HookClientKind,
): string | null {
  if (!existsSync(filePath)) {
    return null;
  }
  const backupDir = path.join(getAgentRegistrarHomeDir(), "hook-backups");
  mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const backupPath = path.join(
    backupDir,
    `${client}-${path.basename(filePath)}.${stamp}.bak`,
  );
  copyFileSync(filePath, backupPath);
  try {
    chmodSync(backupPath, 0o600);
  } catch {
    // Ignore on non-POSIX filesystems.
  }
  return backupPath;
}

function writeJsonFile(filePath: string, data: Record<string, unknown>): void {
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, JSON.stringify(data, null, 2) + "\n", "utf8");
}

function installClaudeOrCodexHook(params: {
  client: "claude-code" | "codex";
  configPath: string;
  command: string;
}): HookInstallResult {
  const root = readJsonObjectOrEmpty(params.configPath);
  const backupPath = backupConfigFile(params.configPath, params.client);

  const hooksObj: Record<string, unknown> =
    root.hooks && typeof root.hooks === "object" && !Array.isArray(root.hooks)
      ? { ...(root.hooks as Record<string, unknown>) }
      : {};

  const existingPreToolUse = Array.isArray(hooksObj.PreToolUse)
    ? (hooksObj.PreToolUse as unknown[])
    : [];

  let updatedExisting = false;
  const filtered = existingPreToolUse.filter((entry) => {
    if (!entry || typeof entry !== "object") return true;
    const entryHooks = (entry as { hooks?: unknown }).hooks;
    if (
      Array.isArray(entryHooks) &&
      entryHooks.some(
        (h) =>
          h &&
          typeof h === "object" &&
          isAgentRegistrarHookCommand((h as { command?: unknown }).command),
      )
    ) {
      updatedExisting = true;
      return false;
    }
    return true;
  });

  const matcher = params.client === "codex" ? "^Bash$" : "Bash";
  filtered.push({
    matcher,
    hooks: [
      {
        type: "command",
        command: params.command,
      },
    ],
  });

  hooksObj.PreToolUse = filtered;
  root.hooks = hooksObj;
  writeJsonFile(params.configPath, root);

  return {
    client: params.client,
    config_path: params.configPath,
    backup_path: backupPath,
    command: params.command,
    action: updatedExisting ? "updated" : "installed",
  };
}

function installCursorHook(params: {
  configPath: string;
  command: string;
}): HookInstallResult {
  const root = readJsonObjectOrEmpty(params.configPath);
  const backupPath = backupConfigFile(params.configPath, "cursor");

  if (typeof root.version !== "number") {
    root.version = 1;
  }

  const hooksObj: Record<string, unknown> =
    root.hooks && typeof root.hooks === "object" && !Array.isArray(root.hooks)
      ? { ...(root.hooks as Record<string, unknown>) }
      : {};

  const existing = Array.isArray(hooksObj.beforeShellExecution)
    ? (hooksObj.beforeShellExecution as unknown[])
    : [];

  let updatedExisting = false;
  const filtered = existing.filter((entry) => {
    if (
      entry &&
      typeof entry === "object" &&
      isAgentRegistrarHookCommand((entry as { command?: unknown }).command)
    ) {
      updatedExisting = true;
      return false;
    }
    return true;
  });

  filtered.push({
    command: params.command,
  });

  hooksObj.beforeShellExecution = filtered;
  root.hooks = hooksObj;
  writeJsonFile(params.configPath, root);

  return {
    client: "cursor",
    config_path: params.configPath,
    backup_path: backupPath,
    command: params.command,
    action: updatedExisting ? "updated" : "installed",
  };
}

function expandClients(client: HookInstallClientOption): HookClientKind[] {
  if (client === "all") {
    return ["claude-code", "cursor", "codex"];
  }
  return [client];
}

export function installClientHooks(params: {
  client: HookInstallClientOption;
  global?: boolean;
  projectDir?: string;
  policyPath?: string;
  mode?: PolicyMode;
  forceNpx?: boolean;
}): HookInstallResult[] {
  const clients = expandClients(params.client);
  return clients.map((c) => {
    const configPath = resolveHookConfigPath(c, {
      global: params.global,
      projectDir: params.projectDir,
    });
    const command = buildHookRunCommandString({
      client: c,
      policyPath: params.policyPath,
      mode: params.mode,
      forceNpx: params.forceNpx,
    });
    if (c === "cursor") {
      return installCursorHook({ configPath, command });
    }
    return installClaudeOrCodexHook({ client: c, configPath, command });
  });
}

export function uninstallClientHooks(params: {
  client: HookInstallClientOption;
  global?: boolean;
  projectDir?: string;
}): HookInstallResult[] {
  const clients = expandClients(params.client);
  return clients.map((c) => {
    const configPath = resolveHookConfigPath(c, {
      global: params.global,
      projectDir: params.projectDir,
    });
    if (!existsSync(configPath)) {
      return {
        client: c,
        config_path: configPath,
        backup_path: null,
        command: "",
        action: "unchanged",
      };
    }

    const root = readJsonObjectOrEmpty(configPath);
    const hooksObj =
      root.hooks && typeof root.hooks === "object" && !Array.isArray(root.hooks)
        ? { ...(root.hooks as Record<string, unknown>) }
        : null;

    if (!hooksObj) {
      return {
        client: c,
        config_path: configPath,
        backup_path: null,
        command: "",
        action: "unchanged",
      };
    }

    let removed = false;
    if (c === "cursor") {
      if (Array.isArray(hooksObj.beforeShellExecution)) {
        const before = hooksObj.beforeShellExecution as unknown[];
        const after = before.filter((entry) => {
          if (
            entry &&
            typeof entry === "object" &&
            isAgentRegistrarHookCommand((entry as { command?: unknown }).command)
          ) {
            removed = true;
            return false;
          }
          return true;
        });
        hooksObj.beforeShellExecution = after;
      }
    } else if (Array.isArray(hooksObj.PreToolUse)) {
      const before = hooksObj.PreToolUse as unknown[];
      const after = before.filter((entry) => {
        if (!entry || typeof entry !== "object") return true;
        const entryHooks = (entry as { hooks?: unknown }).hooks;
        if (
          Array.isArray(entryHooks) &&
          entryHooks.some(
            (h) =>
              h &&
              typeof h === "object" &&
              isAgentRegistrarHookCommand((h as { command?: unknown }).command),
          )
        ) {
          removed = true;
          return false;
        }
        return true;
      });
      hooksObj.PreToolUse = after;
    }

    if (!removed) {
      return {
        client: c,
        config_path: configPath,
        backup_path: null,
        command: "",
        action: "unchanged",
      };
    }

    const backupPath = backupConfigFile(configPath, c);
    root.hooks = hooksObj;
    writeJsonFile(configPath, root);

    return {
      client: c,
      config_path: configPath,
      backup_path: backupPath,
      command: "",
      action: "removed",
    };
  });
}
