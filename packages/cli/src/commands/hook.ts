import { parseArgs } from "node:util";
import type { GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  evaluateShellHookCommand,
  formatHookResponse,
  installClientHooks,
  parseHookStdinPayload,
  uninstallClientHooks,
  type HookClientKind,
  type HookClientOption,
  type HookInstallClientOption,
} from "../hooks/index.js";
import { printJson, renderTable } from "../output.js";
import type { PolicyMode } from "../policy-packs/index.js";

function printHookHelp(): void {
  process.stdout.write(
    [
      "Usage:",
      "  agentregistrar hook install --client <claude-code|cursor|codex|all> [--global] [--policy <path>] [--mode enforce|monitor] [--json]",
      "  agentregistrar hook uninstall --client <claude-code|cursor|codex|all> [--global] [--json]",
      "  agentregistrar hook run --client <claude-code|cursor|codex|auto> [--policy <path>] [--mode enforce|monitor]",
      "  agentregistrar hook test <shell-command> [--policy <path>] [--mode enforce|monitor] [--client <claude-code|cursor|codex>] [--json]",
      "",
      "Description:",
      "  Guards high-risk local shell commands (psql, clickhouse-client, mysql, sqlite3,",
      "  gh, git push, railway, aws, kubectl, terraform) using your local .agentregistrar.yaml",
      "  and Agent Registrar's SQL inspector + PDP engine.",
      "",
      "Options (install / uninstall):",
      "  --client <name>        Target client: claude-code | cursor | codex | all",
      "  --global               Write into global user config (~/.claude, ~/.cursor, ~/.codex)",
      "  --policy <path>        Explicit .agentregistrar.yaml path (default: auto-discover from cwd)",
      "  --mode <mode>          enforce (default) or monitor (Shadow Mode: allow + log would_deny)",
      "  --npx                  Use 'npx -y @agentregistrar/cli' in the hook command",
      "  --json                 Machine-readable JSON output",
      "",
      "Options (run):",
      "  --client <name>        Hook payload format: claude-code | cursor | codex | auto (default: auto)",
      "  --policy <path>        Explicit .agentregistrar.yaml path",
      "  --mode <mode>          Override policy mode: enforce | monitor",
    ].join("\n") + "\n",
  );
}

function parseModeOption(raw: string | undefined): PolicyMode | undefined {
  if (!raw) return undefined;
  const val = raw.trim().toLowerCase();
  if (val === "enforce" || val === "monitor") {
    return val;
  }
  throw new CliError(
    EXIT_USAGE,
    "invalid_mode",
    `Invalid --mode '${raw}'. Expected enforce or monitor.`,
  );
}

function parseRunClientOption(raw: string | undefined): HookClientOption {
  const val = (raw ?? "auto").trim().toLowerCase();
  if (
    val === "auto" ||
    val === "claude-code" ||
    val === "cursor" ||
    val === "codex"
  ) {
    return val;
  }
  throw new CliError(
    EXIT_USAGE,
    "invalid_client",
    `Invalid --client '${raw}'. Expected claude-code, cursor, codex, or auto.`,
  );
}

function parseInstallClientOption(
  raw: string | undefined,
): HookInstallClientOption {
  const val = (raw ?? "").trim().toLowerCase();
  if (
    val === "claude-code" ||
    val === "cursor" ||
    val === "codex" ||
    val === "all"
  ) {
    return val;
  }
  throw new CliError(
    EXIT_USAGE,
    "invalid_client",
    `--client is required and must be claude-code, cursor, codex, or all (got '${raw ?? ""}').`,
  );
}

async function readStdinText(): Promise<string> {
  if (process.stdin.isTTY) {
    return "";
  }
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function runHookCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printHookHelp();
    return EXIT_OK;
  }
  const rest = argv.slice(1);

  if (sub === "install") {
    const parsed = parseArgs({
      args: rest,
      options: {
        client: { type: "string" },
        global: { type: "boolean", default: false },
        policy: { type: "string" },
        mode: { type: "string" },
        npx: { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printHookHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = parseInstallClientOption(parsed.values.client);
    const mode = parseModeOption(parsed.values.mode);

    const results = installClientHooks({
      client,
      global: parsed.values.global,
      policyPath: parsed.values.policy,
      mode,
      forceNpx: parsed.values.npx,
    });

    if (json) {
      printJson({ ok: true, results });
    } else {
      process.stdout.write(
        renderTable(
          ["CLIENT", "ACTION", "CONFIG PATH", "BACKUP"],
          results.map((r) => [
            r.client,
            r.action,
            r.config_path,
            r.backup_path ?? "(new file)",
          ]),
        ) + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "uninstall") {
    const parsed = parseArgs({
      args: rest,
      options: {
        client: { type: "string" },
        global: { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printHookHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = parseInstallClientOption(parsed.values.client);

    const results = uninstallClientHooks({
      client,
      global: parsed.values.global,
    });

    if (json) {
      printJson({ ok: true, results });
    } else {
      process.stdout.write(
        renderTable(
          ["CLIENT", "ACTION", "CONFIG PATH", "BACKUP"],
          results.map((r) => [
            r.client,
            r.action,
            r.config_path,
            r.backup_path ?? "-",
          ]),
        ) + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "run") {
    const parsed = parseArgs({
      args: rest,
      options: {
        client: { type: "string", default: "auto" },
        policy: { type: "string" },
        mode: { type: "string" },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printHookHelp();
      return EXIT_OK;
    }

    const clientHint = parseRunClientOption(parsed.values.client);
    const modeOverride = parseModeOption(parsed.values.mode);
    const rawStdin = await readStdinText();

    let resolvedClient: HookClientKind =
      clientHint === "auto" ? "claude-code" : clientHint;

    try {
      const normalized = parseHookStdinPayload(rawStdin, clientHint);
      resolvedClient = normalized.client;

      // Non-shell tools (Read, Edit, Glob, etc.) pass immediately.
      if (!normalized.isShellTool || !normalized.command) {
        const allowResp = formatHookResponse(resolvedClient, {
          decision: "allow",
          effective_mode: modeOverride ?? "enforce",
          reason_code: "non_shell_tool_pass",
          message: "Non-shell tool ignored by shell hook.",
          policy_file: null,
          monitor_would_deny: false,
          shadow_reason_code: null,
          matched_rule_id: null,
          fast_path: true,
          duration_ms: 0,
          evaluations: [],
        });
        if (allowResp.stdout) process.stdout.write(allowResp.stdout);
        return allowResp.exitCode;
      }

      const verdict = await evaluateShellHookCommand({
        command: normalized.command,
        cwd: normalized.cwd,
        policyPath: parsed.values.policy,
        modeOverride,
        client: resolvedClient,
      });

      const formatted = formatHookResponse(resolvedClient, verdict);
      if (formatted.stdout) {
        process.stdout.write(formatted.stdout);
      }
      if (formatted.stderr) {
        process.stderr.write(formatted.stderr);
      }
      return formatted.exitCode;
    } catch (err) {
      // Fail-closed in enforce mode (never exit 1, which Claude Code / Codex treat as fail-open!).
      const errMsg = err instanceof Error ? err.message : String(err);
      if (modeOverride === "monitor") {
        process.stderr.write(
          `[Agent Registrar] Shadow Mode hook warning (fail-open in monitor): ${errMsg}\n`,
        );
        if (resolvedClient === "cursor") {
          process.stdout.write(JSON.stringify({ permission: "allow" }) + "\n");
        }
        return EXIT_OK;
      }
      const failClosed = formatHookResponse(resolvedClient, {
        decision: "deny",
        effective_mode: "enforce",
        reason_code: "hook_internal_fail_closed",
        message: `Hook failed closed: ${errMsg}`,
        policy_file: parsed.values.policy ?? null,
        monitor_would_deny: false,
        shadow_reason_code: null,
        matched_rule_id: null,
        fast_path: false,
        duration_ms: 0,
        evaluations: [],
      });
      if (failClosed.stdout) process.stdout.write(failClosed.stdout);
      if (failClosed.stderr) process.stderr.write(failClosed.stderr);
      return failClosed.exitCode === 0 ? 2 : failClosed.exitCode;
    }
  }

  if (sub === "test") {
    const parsed = parseArgs({
      args: rest,
      options: {
        policy: { type: "string" },
        mode: { type: "string" },
        client: { type: "string", default: "claude-code" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printHookHelp();
      return EXIT_OK;
    }

    const json = globals.json || parsed.values.json;
    const command = parsed.positionals.join(" ").trim();
    if (!command) {
      throw new CliError(
        EXIT_USAGE,
        "missing_command",
        'Provide a shell command to test: agentregistrar hook test "psql -c \'DROP TABLE users\'"',
      );
    }

    const clientRaw = parseRunClientOption(parsed.values.client);
    const client: HookClientKind =
      clientRaw === "auto" ? "claude-code" : clientRaw;
    const modeOverride = parseModeOption(parsed.values.mode);

    const verdict = await evaluateShellHookCommand({
      command,
      policyPath: parsed.values.policy,
      modeOverride,
      client,
      writeShadowAuditLog: false,
    });
    const nativeResponse = formatHookResponse(client, verdict);

    if (json) {
      printJson({
        ...verdict,
        client,
        native_exit_code: nativeResponse.exitCode,
        native_stdout: nativeResponse.stdout.trim() || null,
      });
    } else {
      process.stdout.write(
        renderTable(
          ["FIELD", "VALUE"],
          [
            ["Decision", verdict.decision.toUpperCase()],
            ["Mode", verdict.effective_mode],
            ["Reason code", verdict.reason_code],
            ["Message", verdict.message],
            ["Policy file", verdict.policy_file ?? "(built-in baseline)"],
            ["Monitor would deny", verdict.monitor_would_deny ? "yes" : "no"],
            ["Fast path", verdict.fast_path ? "yes" : "no"],
            ["Latency", `${verdict.duration_ms} ms`],
            ["Native exit code", String(nativeResponse.exitCode)],
          ],
        ) + "\n",
      );
    }

    return verdict.decision === "allow" ? EXIT_OK : 2;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown hook subcommand '${sub}'.`,
    "Run 'agentregistrar hook --help' for available subcommands.",
  );
}
