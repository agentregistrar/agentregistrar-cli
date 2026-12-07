import { parseArgs } from "node:util";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { printJson, renderTable } from "../output.js";

function printAuditHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar audit decisions [options]
  agentregistrar audit admin [options]

Options (decisions):
  --agent <agt_...>          Filter by agent ID
  --target <slug>            Filter by target slug
  --decision <allow|deny>    Filter by decision
  --since <iso>              Lower bound ISO-8601 timestamp
  --until <iso>              Upper bound ISO-8601 timestamp
  --limit <1-100>            Page size (default: 50)
  --cursor <cursor>          Pagination cursor
  --follow                   Poll continuously for new decisions (Ctrl-C to stop)
  --interval-ms <ms>         Poll interval for --follow (default: 3000)

Options (admin):
  --action <name>            Filter by admin action
  --target-type <type>       Filter by target type (org|team|agent|gateway|target|policy|api_key)
  --since <iso>              Lower bound ISO-8601 timestamp
  --until <iso>              Upper bound ISO-8601 timestamp
  --limit <1-100>            Page size (default: 50)
  --cursor <cursor>          Pagination cursor
`);
}

function buildQueryString(params: Record<string, string | undefined>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") {
      sp.set(k, v);
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}

export async function runAuditCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printAuditHelp();
    return EXIT_OK;
  }
  const rest = argv.slice(1);

  if (sub === "decisions") {
    const parsed = parseArgs({
      args: rest,
      options: {
        agent: { type: "string" },
        target: { type: "string" },
        decision: { type: "string" },
        since: { type: "string" },
        until: { type: "string" },
        limit: { type: "string" },
        cursor: { type: "string" },
        follow: { type: "boolean", default: false },
        "interval-ms": { type: "string", default: "3000" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printAuditHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);

    if (!parsed.values.follow) {
      const qs = buildQueryString({
        agent_id: parsed.values.agent?.trim(),
        target_slug: parsed.values.target?.trim(),
        decision: parsed.values.decision?.trim(),
        since: parsed.values.since?.trim(),
        until: parsed.values.until?.trim(),
        limit: parsed.values.limit?.trim(),
        cursor: parsed.values.cursor?.trim(),
      });
      const res = await client.get<{
        events: Array<{
          decision_id: string;
          evaluated_at: string;
          decision: string;
          reason_code: string;
          agent_id: string | null;
          target_slug: string;
          requested_tool: string | null;
        }>;
        next_cursor: string | null;
      }>(`/api/org/v1/decisions${qs}`);

      if (json) {
        printJson(res);
      } else if (res.events.length === 0) {
        process.stdout.write("No decision events found.\n");
      } else {
        process.stdout.write(
          `${renderTable(
            ["TIME", "DECISION", "REASON", "AGENT", "TARGET", "TOOL"],
            res.events.map((e) => [
              e.evaluated_at,
              e.decision,
              e.reason_code,
              e.agent_id ?? "-",
              e.target_slug,
              e.requested_tool ?? "-",
            ]),
          )}\n`,
        );
        if (res.next_cursor) {
          process.stdout.write(`\nNext cursor: ${res.next_cursor}\n`);
        }
      }
      return EXIT_OK;
    }

    const intervalMs = Math.max(
      1000,
      Number(parsed.values["interval-ms"]) || 3000,
    );
    const seen = new Set<string>();
    let since = parsed.values.since?.trim();

    for (;;) {
      const qs = buildQueryString({
        agent_id: parsed.values.agent?.trim(),
        target_slug: parsed.values.target?.trim(),
        decision: parsed.values.decision?.trim(),
        since,
        limit: parsed.values.limit?.trim() ?? "50",
      });
      const res = await client.get<{
        events: Array<{
          decision_id: string;
          evaluated_at: string;
          decision: string;
          reason_code: string;
          agent_id: string | null;
          target_slug: string;
          requested_tool: string | null;
        }>;
      }>(`/api/org/v1/decisions${qs}`);

      const ordered = [...res.events].reverse();
      for (const ev of ordered) {
        if (seen.has(ev.decision_id)) continue;
        seen.add(ev.decision_id);
        since = ev.evaluated_at;
        if (json) {
          process.stdout.write(`${JSON.stringify(ev)}\n`);
        } else {
          process.stdout.write(
            `${ev.evaluated_at} [${ev.decision.toUpperCase()}] ${ev.reason_code} agent=${ev.agent_id ?? "-"} target=${ev.target_slug} tool=${ev.requested_tool ?? "-"}\n`,
          );
        }
      }
      if (seen.size > 5000) {
        seen.clear();
      }
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  }

  if (sub === "admin") {
    const parsed = parseArgs({
      args: rest,
      options: {
        action: { type: "string" },
        "target-type": { type: "string" },
        since: { type: "string" },
        until: { type: "string" },
        limit: { type: "string" },
        cursor: { type: "string" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printAuditHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const qs = buildQueryString({
      action: parsed.values.action?.trim(),
      target_type: parsed.values["target-type"]?.trim(),
      since: parsed.values.since?.trim(),
      until: parsed.values.until?.trim(),
      limit: parsed.values.limit?.trim(),
      cursor: parsed.values.cursor?.trim(),
    });
    const res = await client.get<{
      events: Array<{
        id: string;
        created_at: string;
        action: string;
        target_type: string;
        target_id: string | null;
        actor_api_key_prefix: string | null;
        summary: string;
      }>;
      next_cursor: string | null;
    }>(`/api/org/v1/admin-events${qs}`);

    if (json) {
      printJson(res);
    } else if (res.events.length === 0) {
      process.stdout.write("No admin audit events found.\n");
    } else {
      process.stdout.write(
        `${renderTable(
          ["TIME", "ACTION", "TARGET_TYPE", "KEY", "SUMMARY"],
          res.events.map((e) => [
            e.created_at,
            e.action,
            e.target_type,
            e.actor_api_key_prefix ?? "human",
            e.summary,
          ]),
        )}\n`,
      );
      if (res.next_cursor) {
        process.stdout.write(`\nNext cursor: ${res.next_cursor}\n`);
      }
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown audit subcommand '${sub}'.`,
  );
}
