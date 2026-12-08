#!/usr/bin/env node
import type { GlobalCliOptions } from "./client.js";
import { runAgentsCommand } from "./commands/agents.js";
import { runAttestCommand } from "./commands/attest.js";
import { runAuditCommand } from "./commands/audit.js";
import { runAuthCommand } from "./commands/auth.js";
import { runDoctorCommand } from "./commands/gateway-doctor.js";
import { runGatewayEjectCommand } from "./commands/gateway-eject.js";
import { runSyncCatalogCommand } from "./commands/gateway-sync-catalog.js";
import { runGatewaysCommand } from "./commands/gateways.js";
import { runHookCommand } from "./commands/hook.js";
import { runInitCommand } from "./commands/init.js";
import { runOrgCommand, runWhoamiCommand } from "./commands/org.js";
import { runPacksCommand } from "./commands/packs.js";
import { runPoliciesCommand } from "./commands/policies.js";
import { runRouterCommand } from "./commands/router.js";
import { runScanCommand } from "./commands/scan.js";
import { runScoreCommand } from "./commands/score.js";
import { runSecretsCommand } from "./commands/secrets.js";
import { runSyncCommand } from "./commands/sync.js";
import { runTargetsCommand } from "./commands/targets.js";
import { runTeamsCommand } from "./commands/teams.js";
import { runWagCommand } from "./commands/wag.js";
import { runUnwrapCommand, runWrapCommand } from "./commands/wrap.js";
import {
  CliError,
  EXIT_ERROR,
  EXIT_OK,
  EXIT_USAGE,
} from "./exit-codes.js";
import { printCliError } from "./output.js";

const CLI_VERSION = "0.4.1";

function printRootHelp(): void {
  process.stdout.write([
    "agentregistrar (alias: arctl) v" + CLI_VERSION,
    "",
    "Usage:",
    "  agentregistrar <command> [subcommand] [options]",
    "  arctl <command> [subcommand] [options]",
    "",
    "Zero-Account Local Security:",
    "  scan      Audit local Cursor, Claude Code, Codex, and VS Code MCP configs (blast radius & token savings)",
    "  score     Grade any remote or local MCP server for policy-readiness, context tax, and OAuth 2.1",
    "  wrap      Back up IDE MCP configs and wrap servers behind local .agentregistrar.yaml guardrails",
    "  unwrap    Restore original IDE MCP configs byte-for-byte in one command",
    "  packs     List or inspect shareable community Policy Packs (list|show)",
    "  hook      Guard local shell commands via PreToolUse / beforeShellExecution hooks (install|uninstall|run|test)",
    "  secrets   Manage local secret vault backends and migrate plaintext secrets (status|set|migrate|test|delete)",
    "",
    "Cloud & Runtime Commands:",
    "  init      Sign in with GitHub or Google to provision your agent, inbox, and local router profile",
    "  auth      Configure profiles and scoped headless CLI tokens (configure|token|status|profile|logout)",
    "  whoami    Show authenticated organization and API key scopes",
    "  org       Inspect org overview and manage default access ceiling (show|ceiling)",
    "  teams     Manage teams and team ceilings (list|create|update)",
    "  agents    Manage service agents, email settings, and kill switches (list|get|create|revoke|reactivate|email)",
    "  gateways  Manage gateway connections (list|create|revoke)",
    "  targets   Onboard and manage MCP server targets (list|add|auth|remove|create)",
    "  router    Run customer-side Virtual MCP Router (--stdio, --port 4310, or --local) with PDP/SQL/arg enforcement",
    "  sync      Write agentregistrar router MCP config for Cursor, Claude Code, Codex, VS Code, or OpenClaw",
    "  wag       Workload Authorization Grant issuer info, mint, RFC 7523 exchange, and trusted issuers (info|mint|exchange|issuers)",
    "  attest    Mint an Ed25519 MPP request identity attestation for an API origin",
    "  policies  Manage, explain, diff, and apply access policies (list|set|delete|explain|export|diff|apply)",
    "  audit     Query decision and admin audit logs (decisions|admin)",
    "  gateway   Gateway operations (sync-catalog|doctor|eject)",
    "",
    "Global options:",
    "  --json                 Structured JSON output (stdout) and errors (stderr)",
    "  --profile <name>       Use a named config profile (~/.config/agentregistrar/config.json)",
    "  --api-url <url>        Override Agent Registrar base URL (env: AR_API_URL)",
    "  -h, --help             Show help",
    "  -v, --version          Print CLI version",
  ].join("\n") + "\n");
}

function extractGlobalFlags(argv: string[]): {
  globals: GlobalCliOptions;
  rest: string[];
  help: boolean;
  version: boolean;
} {
  const globals: GlobalCliOptions = { json: false };
  const rest: string[] = [];
  let help = false;
  let version = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--json") {
      globals.json = true;
      continue;
    }
    if (arg === "--profile" && i + 1 < argv.length) {
      globals.profile = argv[i + 1];
      i += 1;
      continue;
    }
    if (arg.startsWith("--profile=")) {
      globals.profile = arg.slice("--profile=".length);
      continue;
    }
    if (arg === "--api-url" && i + 1 < argv.length) {
      globals.apiUrl = argv[i + 1];
      i += 1;
      continue;
    }
    if (arg.startsWith("--api-url=")) {
      globals.apiUrl = arg.slice("--api-url=".length);
      continue;
    }
    if (rest.length === 0 && (arg === "-h" || arg === "--help")) {
      help = true;
      continue;
    }
    if (rest.length === 0 && (arg === "-v" || arg === "--version")) {
      version = true;
      continue;
    }
    rest.push(arg);
  }

  return { globals, rest, help, version };
}

async function main(): Promise<void> {
  const { globals, rest, help, version } = extractGlobalFlags(process.argv.slice(2));

  if (version && rest.length === 0) {
    process.stdout.write(CLI_VERSION + "\n");
    process.exit(EXIT_OK);
  }

  const command = rest[0];
  if (help || !command || command === "help") {
    printRootHelp();
    process.exit(EXIT_OK);
  }

  const subArgv = rest.slice(1);

  try {
    let exitCode = EXIT_OK;
    switch (command) {
      case "scan":
        exitCode = await runScanCommand(subArgv, globals);
        break;
      case "score":
        exitCode = await runScoreCommand(subArgv, globals);
        break;
      case "wrap":
        exitCode = await runWrapCommand(subArgv, globals);
        break;
      case "unwrap":
        exitCode = await runUnwrapCommand(subArgv, globals);
        break;
      case "packs":
        exitCode = await runPacksCommand(subArgv, globals);
        break;
      case "hook":
        exitCode = await runHookCommand(subArgv, globals);
        break;
      case "secrets":
        exitCode = await runSecretsCommand(subArgv, globals);
        break;
      case "init":
        exitCode = await runInitCommand(subArgv, globals);
        break;
      case "auth":
        exitCode = await runAuthCommand(subArgv, globals);
        break;
      case "whoami":
        exitCode = await runWhoamiCommand(subArgv, globals);
        break;
      case "org":
        exitCode = await runOrgCommand(subArgv, globals);
        break;
      case "teams":
        exitCode = await runTeamsCommand(subArgv, globals);
        break;
      case "agents":
        exitCode = await runAgentsCommand(subArgv, globals);
        break;
      case "gateways":
        exitCode = await runGatewaysCommand(subArgv, globals);
        break;
      case "targets":
        exitCode = await runTargetsCommand(subArgv, globals);
        break;
      case "router":
        exitCode = await runRouterCommand(subArgv, globals);
        break;
      case "sync":
        exitCode = await runSyncCommand(subArgv, globals);
        break;
      case "wag":
        exitCode = await runWagCommand(subArgv, globals);
        break;
      case "attest":
        exitCode = await runAttestCommand(subArgv, globals);
        break;
      case "policies":
        exitCode = await runPoliciesCommand(subArgv, globals);
        break;
      case "audit":
        exitCode = await runAuditCommand(subArgv, globals);
        break;
      case "gateway": {
        const gwSub = subArgv[0];
        const gwRest = subArgv.slice(1);
        if (!gwSub || gwSub === "-h" || gwSub === "--help" || gwSub === "help") {
          process.stdout.write(
            "Usage:\n  agentregistrar gateway sync-catalog [options]\n  agentregistrar gateway doctor [options]\n  agentregistrar gateway eject [options]\n",
          );
          exitCode = EXIT_OK;
        } else if (gwSub === "sync-catalog") {
          exitCode = await runSyncCatalogCommand(gwRest, globals);
        } else if (gwSub === "doctor") {
          exitCode = await runDoctorCommand(gwRest, globals);
        } else if (gwSub === "eject") {
          exitCode = await runGatewayEjectCommand(gwRest, globals);
        } else {
          throw new CliError(
            EXIT_USAGE,
            "unknown_subcommand",
            "Unknown gateway subcommand " + gwSub + ".",
            "Run agentregistrar gateway --help for usage.",
          );
        }
        break;
      }
      default:
        throw new CliError(
          EXIT_USAGE,
          "unknown_command",
          "Unknown command " + command + ".",
          "Run agentregistrar --help for available commands.",
        );
    }
    process.exit(exitCode);
  } catch (error) {
    if (error instanceof CliError) {
      printCliError({ code: error.code, message: error.message, hint: error.hint }, globals.json);
      process.exit(error.exitCode);
    }
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      (error as { code?: unknown }).code === "ERR_PARSE_ARGS_UNKNOWN_OPTION"
    ) {
      printCliError(
        {
          code: "invalid_arguments",
          message: error instanceof Error ? error.message : String(error),
          hint: "Run agentregistrar " + command + " --help for valid options.",
        },
        globals.json,
      );
      process.exit(EXIT_USAGE);
    }
    printCliError(
      {
        code: "internal_error",
        message: error instanceof Error ? error.message : String(error),
      },
      globals.json,
    );
    process.exit(EXIT_ERROR);
  }
}

void main();
