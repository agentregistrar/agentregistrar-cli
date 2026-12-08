import { parseArgs } from "node:util";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  parseCsvList,
  printJson,
  renderTable,
  requireConfirmation,
} from "../output.js";

function printAgentsHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar agents list
  agentregistrar agents get <agentId>
  agentregistrar agents create --name <name> --team-id <uuid> --steward-id <uuid> [options]
  agentregistrar agents revoke <agentId> [--reason <text>] [--dry-run] [--yes]
  agentregistrar agents reactivate <agentId> [--dry-run]
  agentregistrar agents email <agentId> [options]

Options (create):
  --slug <slug>                Optional agent slug
  --harness <name>             Harness label (default: mcp-gateway)
  --allowed-callers <csv>      Comma-separated caller subjects
  --scopes <csv>               Comma-separated agent scopes
  --dry-run                    Preview without mutating

Options (email):
  --domain-id <uuid>           Verified org domain ID
  --local-part <local>         Email local part
  --allow-reply <true|false>   Allow inbox:reply
  --allow-draft <true|false>   Allow inbox:draft
  --outbound-hourly-cap <n>    Hourly cap (0-500)
  --clear                      Clear custom email address
  --dry-run                    Preview without mutating
`);
}

function parseBoolFlag(value: string | undefined, flag: string): boolean | undefined {
  if (value === undefined) return undefined;
  const normalized = value.trim().toLowerCase();
  if (normalized === "true") return true;
  if (normalized === "false") return false;
  throw new CliError(
    EXIT_USAGE,
    "invalid_arguments",
    `${flag} must be 'true' or 'false'.`,
  );
}

export async function runAgentsCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printAgentsHelp();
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
      printAgentsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.get<{
      agents: Array<{
        id: string;
        name: string;
        status: string;
        owner_type: string;
        team_id: string | null;
        email_address: string;
        custom_email_address?: string | null;
        external_issuer_id?: string | null;
        external_sub?: string | null;
        external_platform?: string | null;
      }>;
    }>("/api/org/v1/agents");

    if (json) {
      printJson(res);
    } else if (res.agents.length === 0) {
      process.stdout.write("No organization agents found.\n");
    } else {
      const formatFederatedBadge = (a: {
        external_issuer_id?: string | null;
        external_sub?: string | null;
        external_platform?: string | null;
      }): string => {
        if (!a.external_issuer_id && !a.external_sub && !a.external_platform) {
          return "-";
        }
        const platform = a.external_platform?.trim() || "wag";
        return a.external_sub ? `${platform} (${a.external_sub})` : platform;
      };
      process.stdout.write(
        `${renderTable(
          ["ID", "NAME", "STATUS", "OWNER_TYPE", "FEDERATED_WAG", "EMAIL"],
          res.agents.map((a) => [
            a.id,
            a.name,
            a.status,
            a.owner_type,
            formatFederatedBadge(a),
            a.custom_email_address ?? a.email_address,
          ]),
        )}\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "get") {
    const parsed = parseArgs({
      args: rest,
      options: {
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printAgentsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const agentId = parsed.positionals[0]?.trim();
    if (!agentId) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "Agent ID is required.");
    }
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.get<{ agent: Record<string, unknown> }>(
      `/api/org/v1/agents/${encodeURIComponent(agentId)}`,
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`${JSON.stringify(res.agent, null, 2)}\n`);
    }
    return EXIT_OK;
  }

  if (sub === "create") {
    const parsed = parseArgs({
      args: rest,
      options: {
        name: { type: "string" },
        slug: { type: "string" },
        harness: { type: "string", default: "mcp-gateway" },
        "team-id": { type: "string" },
        "steward-id": { type: "string" },
        "allowed-callers": { type: "string" },
        scopes: { type: "string" },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printAgentsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    if (
      !parsed.values.name?.trim() ||
      !parsed.values["team-id"]?.trim() ||
      !parsed.values["steward-id"]?.trim()
    ) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "--name, --team-id, and --steward-id are required.",
      );
    }

    const payload: Record<string, unknown> = {
      name: parsed.values.name.trim(),
      harness: parsed.values.harness,
      team_id: parsed.values["team-id"].trim(),
      steward_human_id: parsed.values["steward-id"].trim(),
      allowed_caller_subjects:
        parseCsvList(parsed.values["allowed-callers"]) ?? [],
    };
    if (parsed.values.slug?.trim()) payload.slug = parsed.values.slug.trim();
    if (parsed.values.scopes !== undefined) {
      payload.scopes = parseCsvList(parsed.values.scopes);
    }

    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({
          dry_run: true,
          method: "POST",
          path: "/api/org/v1/agents",
          body: payload,
        });
      } else {
        process.stdout.write(
          `[dry-run] POST /api/org/v1/agents ${JSON.stringify(payload)}\n`,
        );
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{ ok: true; agent: { id: string; name: string } }>(
      "/api/org/v1/agents",
      payload,
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`Created agent '${res.agent.name}' (${res.agent.id}).\n`);
    }
    return EXIT_OK;
  }

  if (sub === "revoke") {
    const parsed = parseArgs({
      args: rest,
      options: {
        reason: { type: "string" },
        "dry-run": { type: "boolean", default: false },
        yes: { type: "boolean", short: "y", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printAgentsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const agentId = parsed.positionals[0]?.trim();
    if (!agentId) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "Agent ID is required.");
    }

    const payload = parsed.values.reason?.trim()
      ? { reason: parsed.values.reason.trim() }
      : {};
    const apiPath = `/api/org/v1/agents/${encodeURIComponent(agentId)}/revoke`;

    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({ dry_run: true, method: "POST", path: apiPath, body: payload });
      } else {
        process.stdout.write(
          `[dry-run] POST ${apiPath} ${JSON.stringify(payload)}\n`,
        );
      }
      return EXIT_OK;
    }

    await requireConfirmation({
      yes: parsed.values.yes,
      json,
      actionDescription: `revoke agent ${agentId}`,
    });

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{ ok: true; agent: { id: string; status: string } }>(
      apiPath,
      payload,
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`Revoked agent ${res.agent.id} (status=${res.agent.status}).\n`);
    }
    return EXIT_OK;
  }

  if (sub === "reactivate") {
    const parsed = parseArgs({
      args: rest,
      options: {
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printAgentsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const agentId = parsed.positionals[0]?.trim();
    if (!agentId) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "Agent ID is required.");
    }

    const apiPath = `/api/org/v1/agents/${encodeURIComponent(agentId)}/reactivate`;
    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({ dry_run: true, method: "POST", path: apiPath, body: {} });
      } else {
        process.stdout.write(`[dry-run] POST ${apiPath}\n`);
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{ ok: true; agent: { id: string; status: string } }>(
      apiPath,
      {},
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`Reactivated agent ${res.agent.id} (status=${res.agent.status}).\n`);
    }
    return EXIT_OK;
  }

  if (sub === "email") {
    const parsed = parseArgs({
      args: rest,
      options: {
        "domain-id": { type: "string" },
        "local-part": { type: "string" },
        "allow-reply": { type: "string" },
        "allow-draft": { type: "string" },
        "outbound-hourly-cap": { type: "string" },
        clear: { type: "boolean", default: false },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printAgentsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const agentId = parsed.positionals[0]?.trim();
    if (!agentId) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "Agent ID is required.");
    }

    const payload: Record<string, unknown> = {};
    if (parsed.values.clear) {
      payload.domain_id = null;
      payload.local_part = null;
    } else {
      if (parsed.values["domain-id"] !== undefined) {
        payload.domain_id = parsed.values["domain-id"].trim();
      }
      if (parsed.values["local-part"] !== undefined) {
        payload.local_part = parsed.values["local-part"].trim();
      }
    }
    const allowReply = parseBoolFlag(parsed.values["allow-reply"], "--allow-reply");
    if (allowReply !== undefined) payload.allow_reply = allowReply;
    const allowDraft = parseBoolFlag(parsed.values["allow-draft"], "--allow-draft");
    if (allowDraft !== undefined) payload.allow_draft = allowDraft;
    if (parsed.values["outbound-hourly-cap"] !== undefined) {
      const cap = Number(parsed.values["outbound-hourly-cap"]);
      if (!Number.isInteger(cap) || cap < 0 || cap > 500) {
        throw new CliError(
          EXIT_USAGE,
          "invalid_arguments",
          "--outbound-hourly-cap must be an integer between 0 and 500.",
        );
      }
      payload.outbound_hourly_cap = cap;
    }

    if (Object.keys(payload).length === 0) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "Provide at least one email option or --clear.",
      );
    }

    const apiPath = `/api/org/v1/agents/${encodeURIComponent(agentId)}/email`;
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
    const res = await client.patch<{
      ok: true;
      agent: { id: string; custom_email_address?: string | null };
    }>(apiPath, payload);
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(
        `Updated email for ${res.agent.id} (${res.agent.custom_email_address ?? "cleared"}).\n`,
      );
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown agents subcommand '${sub}'.`,
  );
}
