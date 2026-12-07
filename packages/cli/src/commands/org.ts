import { parseArgs } from "node:util";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { parseCsvList, printJson } from "../output.js";

function printOrgHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar whoami
  agentregistrar org show
  agentregistrar org ceiling get
  agentregistrar org ceiling set [options]

Options (ceiling set):
  --max-access <read|write>     Default org access ceiling
  --denied-tools <csv>          Comma-separated denied tool names
  --denied-databases <csv>      Comma-separated denied database IDs
  --stepup-tools <csv>          Comma-separated tools requiring step-up approval
  --dry-run                     Preview payload without mutating
  --json                        Machine-readable JSON output
`);
}

export async function runWhoamiCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });
  if (parsed.values.help) {
    process.stdout.write("Usage: agentregistrar whoami [--json]\n");
    return EXIT_OK;
  }
  const json = globals.json || parsed.values.json;
  const client = OrgApiClient.fromGlobals(globals);
  const res = await client.get<{
    org: { id: string; slug: string; name: string; policy_version: number };
    api_key: { id: string; name: string; prefix: string; scopes: string[] };
  }>("/api/org/v1/whoami");

  if (json) {
    printJson(res);
  } else {
    process.stdout.write(
      [
        `Org:     ${res.org.name} (${res.org.slug}, ${res.org.id})`,
        `Policy:  v${res.org.policy_version}`,
        `Key:     ${res.api_key.name} (${res.api_key.prefix})`,
        `Scopes:  ${res.api_key.scopes.join(", ")}`,
      ].join("\n") + "\n",
    );
  }
  return EXIT_OK;
}

export async function runOrgCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printOrgHelp();
    return EXIT_OK;
  }

  const rest = argv.slice(1);

  if (sub === "show") {
    const parsed = parseArgs({
      args: rest,
      options: {
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printOrgHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.get<{
      org: {
        id: string;
        slug: string;
        name: string;
        policy_version: number;
        default_max_access: string;
        denied_tools: string[];
        denied_databases: string[];
        stepup_tools: string[];
      };
      counts: Record<string, number>;
      gateway_base_url: string | null;
    }>("/api/org/v1/org");

    if (json) {
      printJson(res);
    } else {
      process.stdout.write(
        [
          `Organization:   ${res.org.name} (${res.org.slug})`,
          `ID:             ${res.org.id}`,
          `Policy Version: ${res.org.policy_version}`,
          `Default Access: ${res.org.default_max_access}`,
          `Counts:         teams=${res.counts.teams ?? 0} agents=${res.counts.agents ?? 0} gateways=${res.counts.gateways ?? 0} targets=${res.counts.targets ?? 0} rules=${res.counts.policy_rules ?? 0}`,
          `Gateway URL:    ${res.gateway_base_url ?? "(not configured)"}`,
        ].join("\n") + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "ceiling") {
    const action = rest[0];
    const actionRest = rest.slice(1);
    if (!action || action === "-h" || action === "--help") {
      printOrgHelp();
      return EXIT_OK;
    }

    if (action === "get") {
      const parsed = parseArgs({
        args: actionRest,
        options: {
          json: { type: "boolean", default: false },
          help: { type: "boolean", short: "h", default: false },
        },
        allowPositionals: false,
      });
      if (parsed.values.help) {
        printOrgHelp();
        return EXIT_OK;
      }
      const json = globals.json || parsed.values.json;
      const client = OrgApiClient.fromGlobals(globals);
      const res = await client.get<{
        org: {
          id: string;
          slug: string;
          policy_version: number;
          default_max_access: string;
          denied_tools: string[];
          denied_databases: string[];
          stepup_tools: string[];
        };
      }>("/api/org/v1/org");
      const ceiling = {
        default_max_access: res.org.default_max_access,
        denied_tools: res.org.denied_tools,
        denied_databases: res.org.denied_databases,
        stepup_tools: res.org.stepup_tools,
        policy_version: res.org.policy_version,
      };
      if (json) {
        printJson(ceiling);
      } else {
        process.stdout.write(
          [
            `default_max_access: ${ceiling.default_max_access}`,
            `denied_tools:       ${ceiling.denied_tools.join(", ") || "(none)"}`,
            `denied_databases:   ${ceiling.denied_databases.join(", ") || "(none)"}`,
            `stepup_tools:       ${ceiling.stepup_tools.join(", ") || "(none)"}`,
            `policy_version:     ${ceiling.policy_version}`,
          ].join("\n") + "\n",
        );
      }
      return EXIT_OK;
    }

    if (action === "set") {
      const parsed = parseArgs({
        args: actionRest,
        options: {
          "max-access": { type: "string" },
          "denied-tools": { type: "string" },
          "denied-databases": { type: "string" },
          "stepup-tools": { type: "string" },
          "dry-run": { type: "boolean", default: false },
          json: { type: "boolean", default: false },
          help: { type: "boolean", short: "h", default: false },
        },
        allowPositionals: false,
      });
      if (parsed.values.help) {
        printOrgHelp();
        return EXIT_OK;
      }
      const json = globals.json || parsed.values.json;

      const payload: Record<string, unknown> = {};
      if (parsed.values["max-access"] !== undefined) {
        if (
          parsed.values["max-access"] !== "read" &&
          parsed.values["max-access"] !== "write"
        ) {
          throw new CliError(
            EXIT_USAGE,
            "invalid_arguments",
            "--max-access must be 'read' or 'write'.",
          );
        }
        payload.default_max_access = parsed.values["max-access"];
      }
      if (parsed.values["denied-tools"] !== undefined) {
        payload.denied_tools = parseCsvList(parsed.values["denied-tools"]);
      }
      if (parsed.values["denied-databases"] !== undefined) {
        payload.denied_databases = parseCsvList(
          parsed.values["denied-databases"],
        );
      }
      if (parsed.values["stepup-tools"] !== undefined) {
        payload.stepup_tools = parseCsvList(parsed.values["stepup-tools"]);
      }

      if (Object.keys(payload).length === 0) {
        throw new CliError(
          EXIT_USAGE,
          "invalid_arguments",
          "Provide at least one ceiling field (--max-access, --denied-tools, --denied-databases, --stepup-tools).",
        );
      }

      if (parsed.values["dry-run"]) {
        if (json) {
          printJson({
            dry_run: true,
            method: "PATCH",
            path: "/api/org/v1/org/ceiling",
            body: payload,
          });
        } else {
          process.stdout.write(
            `[dry-run] PATCH /api/org/v1/org/ceiling ${JSON.stringify(payload)}\n`,
          );
        }
        return EXIT_OK;
      }

      const client = OrgApiClient.fromGlobals(globals);
      const res = await client.patch<{ ok: true; org: Record<string, unknown> }>(
        "/api/org/v1/org/ceiling",
        payload,
      );
      if (json) {
        printJson(res);
      } else {
        process.stdout.write(
          `Updated organization ceiling (policy_version=${String(res.org.policy_version ?? "?")}).\n`,
        );
      }
      return EXIT_OK;
    }

    throw new CliError(
      EXIT_USAGE,
      "unknown_subcommand",
      `Unknown org ceiling action '${action}'.`,
    );
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown org subcommand '${sub}'.`,
    "Run 'agentregistrar org --help' for usage.",
  );
}
