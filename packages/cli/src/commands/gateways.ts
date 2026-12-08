import { parseArgs } from "node:util";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { printJson, renderTable, requireConfirmation } from "../output.js";

function printGatewaysHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar gateways list
  agentregistrar gateways create --name <name> --slug <slug> --platform <p> --mode <m> [--public-base-url <https://...>] [--resource-uri <https://...>] [--dry-run]
  agentregistrar gateways update <gatewayId> [--name <name>] [--mode <m>] [--public-base-url <https://...>] [--resource-uri <https://...>] [--clear-resource-uri] [--dry-run]
  agentregistrar gateways revoke <gatewayId> [--dry-run] [--yes]

Platforms: agentgateway | bedrock_agentcore | envoy_grpc | custom
Modes:     hosted_pdp | sidecar_sync
`);
}

export async function runGatewaysCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printGatewaysHelp();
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
      printGatewaysHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.get<{
      gateways: Array<{
        id: string;
        slug: string;
        name: string;
        platform: string;
        mode: string;
        status: string;
        auth_key_prefix: string;
        resource_uri?: string | null;
      }>;
    }>("/api/org/v1/gateways");

    if (json) {
      printJson(res);
    } else if (res.gateways.length === 0) {
      process.stdout.write("No gateway connections found.\n");
    } else {
      process.stdout.write(
        `${renderTable(
          ["ID", "SLUG", "PLATFORM", "MODE", "STATUS", "RESOURCE_URI", "KEY_PREFIX"],
          res.gateways.map((g) => [
            g.id,
            g.slug,
            g.platform,
            g.mode,
            g.status,
            g.resource_uri ?? "-",
            g.auth_key_prefix,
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
        name: { type: "string" },
        slug: { type: "string" },
        platform: { type: "string" },
        mode: { type: "string" },
        "public-base-url": { type: "string" },
        "resource-uri": { type: "string" },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printGatewaysHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    if (
      !parsed.values.name?.trim() ||
      !parsed.values.slug?.trim() ||
      !parsed.values.platform?.trim() ||
      !parsed.values.mode?.trim()
    ) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "--name, --slug, --platform, and --mode are required.",
      );
    }

    const payload: Record<string, unknown> = {
      name: parsed.values.name.trim(),
      slug: parsed.values.slug.trim(),
      platform: parsed.values.platform.trim(),
      mode: parsed.values.mode.trim(),
    };
    if (parsed.values["public-base-url"]) {
      payload.public_base_url = parsed.values["public-base-url"].trim();
    }
    if (parsed.values["resource-uri"]) {
      payload.resource_uri = parsed.values["resource-uri"].trim();
    }

    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({
          dry_run: true,
          method: "POST",
          path: "/api/org/v1/gateways",
          body: payload,
        });
      } else {
        process.stdout.write(
          `[dry-run] POST /api/org/v1/gateways ${JSON.stringify(payload)}\n`,
        );
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{
      ok: true;
      gateway: { id: string; slug: string };
      gateway_secret: string;
    }>("/api/org/v1/gateways", payload);

    if (json) {
      printJson(res);
    } else {
      process.stdout.write(
        `Created gateway '${res.gateway.slug}' (${res.gateway.id}).\n`,
      );
      process.stdout.write(
        `Gateway secret (shown once): ${res.gateway_secret}\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "update") {
    const parsed = parseArgs({
      args: rest,
      options: {
        name: { type: "string" },
        mode: { type: "string" },
        "public-base-url": { type: "string" },
        "resource-uri": { type: "string" },
        "clear-resource-uri": { type: "boolean", default: false },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printGatewaysHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const gatewayId = parsed.positionals[0]?.trim();
    if (!gatewayId) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "Gateway ID is required.");
    }
    const payload: Record<string, unknown> = {};
    if (parsed.values.name?.trim()) payload.name = parsed.values.name.trim();
    if (parsed.values.mode?.trim()) payload.mode = parsed.values.mode.trim();
    if (parsed.values["public-base-url"] !== undefined) {
      payload.public_base_url = parsed.values["public-base-url"].trim() || null;
    }
    if (parsed.values["clear-resource-uri"]) {
      payload.resource_uri = null;
    } else if (parsed.values["resource-uri"] !== undefined) {
      payload.resource_uri = parsed.values["resource-uri"].trim() || null;
    }
    if (Object.keys(payload).length === 0) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "Provide at least one field to update (--name, --mode, --public-base-url, --resource-uri, or --clear-resource-uri).",
      );
    }

    const apiPath = `/api/org/v1/gateways/${encodeURIComponent(gatewayId)}`;
    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({ dry_run: true, method: "PATCH", path: apiPath, body: payload });
      } else {
        process.stdout.write(`[dry-run] PATCH ${apiPath} ${JSON.stringify(payload)}\n`);
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.patch<{
      ok: true;
      gateway: { id: string; slug: string; resource_uri?: string | null };
    }>(apiPath, payload);
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(
        `Updated gateway '${res.gateway.slug}' (${res.gateway.id})` +
          (res.gateway.resource_uri ? ` resource_uri=${res.gateway.resource_uri}` : "") +
          ".\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "revoke") {
    const parsed = parseArgs({
      args: rest,
      options: {
        "dry-run": { type: "boolean", default: false },
        yes: { type: "boolean", short: "y", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printGatewaysHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const gatewayId = parsed.positionals[0]?.trim();
    if (!gatewayId) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "Gateway ID is required.");
    }

    const apiPath = `/api/org/v1/gateways/${encodeURIComponent(gatewayId)}/revoke`;
    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({ dry_run: true, method: "POST", path: apiPath, body: {} });
      } else {
        process.stdout.write(`[dry-run] POST ${apiPath}\n`);
      }
      return EXIT_OK;
    }

    await requireConfirmation({
      yes: parsed.values.yes,
      json,
      actionDescription: `revoke gateway ${gatewayId}`,
    });

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{ ok: true; gateway: { id: string; status: string } }>(
      apiPath,
      {},
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`Revoked gateway ${res.gateway.id}.\n`);
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown gateways subcommand '${sub}'.`,
  );
}
