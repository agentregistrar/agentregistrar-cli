import { parseArgs } from "node:util";
import YAML from "yaml";
import type { GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { printJson, renderTable } from "../output.js";
import {
  listBuiltinPolicyPacks,
  loadPolicyPack,
} from "../policy-packs/index.js";

function printPacksHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar packs list [--json]",
    "  agentregistrar packs show <name|path|https-url> [--format yaml|json] [--json]",
    "",
    "Description:",
    "  Inspect built-in, local, or remote HTTPS Agent Registrar Policy Packs.",
    "  Use any pack with 'agentregistrar wrap --pack <name|path|url>'.",
  ].join("\n") + "\n");
}

export async function runPacksCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printPacksHelp();
    return EXIT_OK;
  }
  const rest = argv.slice(1);

  if (sub === "list") {
    const parsed = parseArgs({
      args: rest,
      options: {
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printPacksHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const packs = listBuiltinPolicyPacks();
    if (json) {
      printJson({
        packs: packs.map((p) => ({
          name: p.name,
          version: p.version,
          description: p.description,
          target_servers: p.target_servers,
          estimated_token_savings_percent: p.estimated_token_savings_percent ?? null,
          rules_count: p.rules.length,
        })),
      });
    } else {
      process.stdout.write(
        renderTable(
          ["PACK", "SERVERS", "EST_SAVINGS", "DESCRIPTION"],
          packs.map((p) => [
            p.name,
            p.target_servers.slice(0, 2).join(", "),
            p.estimated_token_savings_percent ? `~${p.estimated_token_savings_percent}%` : "-",
            p.description,
          ]),
        ) + "\n",
      );
      process.stdout.write(
        "\nApply a pack with: agentregistrar wrap --pack <name|path|https-url>\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "show") {
    const parsed = parseArgs({
      args: rest,
      options: {
        format: { type: "string", default: "yaml" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printPacksHelp();
      return EXIT_OK;
    }
    const source = parsed.positionals[0]?.trim();
    if (!source) {
      throw new CliError(
        EXIT_USAGE,
        "missing_pack_name",
        "Pack name, file path, or HTTPS URL is required: agentregistrar packs show <name>",
      );
    }
    const { pack, origin, resolved } = await loadPolicyPack(source);
    const useJson = globals.json || parsed.values.json || parsed.values.format === "json";
    if (useJson) {
      printJson({ origin, resolved, pack });
    } else {
      process.stdout.write(YAML.stringify(pack));
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    "Unknown packs subcommand '" + sub + "'.",
    "Run 'agentregistrar packs --help' for usage.",
  );
}
