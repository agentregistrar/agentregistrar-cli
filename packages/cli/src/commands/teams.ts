import { parseArgs } from "node:util";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { parseCsvList, printJson, renderTable } from "../output.js";

function printTeamsHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar teams list
  agentregistrar teams create --slug <slug> --name <name> [--max-access read|write] [--denied-tools <csv>] [--dry-run]
  agentregistrar teams update <teamId> [--name <name>] [--max-access read|write] [--denied-tools <csv>] [--dry-run]
`);
}

export async function runTeamsCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printTeamsHelp();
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
      printTeamsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.get<{
      teams: Array<{
        id: string;
        slug: string;
        name: string;
        max_access: string;
        denied_tools: string[];
        members: unknown[];
      }>;
    }>("/api/org/v1/teams");

    if (json) {
      printJson(res);
    } else if (res.teams.length === 0) {
      process.stdout.write("No teams found.\n");
    } else {
      process.stdout.write(
        `${renderTable(
          ["ID", "SLUG", "NAME", "MAX_ACCESS", "MEMBERS", "DENIED_TOOLS"],
          res.teams.map((t) => [
            t.id,
            t.slug,
            t.name,
            t.max_access,
            String(t.members.length),
            t.denied_tools.join(",") || "-",
          ]),
        )}\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "create") {
    const parsed = parseArgs({
      args: rest,
      options: {
        slug: { type: "string" },
        name: { type: "string" },
        "max-access": { type: "string", default: "write" },
        "denied-tools": { type: "string" },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printTeamsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    if (!parsed.values.slug?.trim() || !parsed.values.name?.trim()) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "--slug and --name are required.",
      );
    }

    const payload = {
      slug: parsed.values.slug.trim(),
      name: parsed.values.name.trim(),
      max_access: parsed.values["max-access"],
      denied_tools: parseCsvList(parsed.values["denied-tools"]) ?? [],
    };

    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({
          dry_run: true,
          method: "POST",
          path: "/api/org/v1/teams",
          body: payload,
        });
      } else {
        process.stdout.write(
          `[dry-run] POST /api/org/v1/teams ${JSON.stringify(payload)}\n`,
        );
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{ ok: true; team: { id: string; slug: string } }>(
      "/api/org/v1/teams",
      payload,
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`Created team '${res.team.slug}' (${res.team.id}).\n`);
    }
    return EXIT_OK;
  }

  if (sub === "update") {
    const parsed = parseArgs({
      args: rest,
      options: {
        name: { type: "string" },
        "max-access": { type: "string" },
        "denied-tools": { type: "string" },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printTeamsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const teamId = parsed.positionals[0]?.trim();
    if (!teamId) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "Team ID is required.");
    }

    const payload: Record<string, unknown> = {};
    if (parsed.values.name !== undefined) payload.name = parsed.values.name.trim();
    if (parsed.values["max-access"] !== undefined) {
      payload.max_access = parsed.values["max-access"];
    }
    if (parsed.values["denied-tools"] !== undefined) {
      payload.denied_tools = parseCsvList(parsed.values["denied-tools"]);
    }
    if (Object.keys(payload).length === 0) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "Provide at least one field (--name, --max-access, --denied-tools).",
      );
    }

    const apiPath = `/api/org/v1/teams/${encodeURIComponent(teamId)}`;
    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({ dry_run: true, method: "PATCH", path: apiPath, body: payload });
      } else {
        process.stdout.write(
          `[dry-run] PATCH ${apiPath} ${JSON.stringify(payload)}\n`,
        );
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.patch<{ ok: true; team: { id: string; slug: string } }>(
      apiPath,
      payload,
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`Updated team '${res.team.slug}' (${res.team.id}).\n`);
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown teams subcommand '${sub}'.`,
  );
}
