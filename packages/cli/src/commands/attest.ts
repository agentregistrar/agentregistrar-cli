import { parseArgs } from "node:util";
import type { GlobalCliOptions } from "../client.js";
import { resolveCliSettings } from "../config.js";
import { CliError, EXIT_AUTH, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  findCliToken,
  getCredentialsStorePath,
  getValidOAuthAccessToken,
} from "../local-store.js";
import { printJson } from "../output.js";

function printAttestHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar attest <origin> [--agent <id>] [--header] [--token <ar_cli_...>] [--json]",
    "",
    "Options:",
    "  --agent <id>     Agent ID (agt_...) to select stored CLI token",
    "  --header         Print ready-to-use Identity-Attestation HTTP header",
    "  --token <tok>    Explicit ar_cli_* or MCP bearer token (env: AR_CLI_TOKEN)",
    "  --json           Machine-readable JSON output",
    "  -h, --help       Show help",
  ].join("\n") + "\n");
}

function normalizeOrigin(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new CliError(
      EXIT_USAGE,
      "invalid_origin",
      "Invalid origin URL: " + raw + ". Expected e.g. https://api.example.com",
    );
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new CliError(
      EXIT_USAGE,
      "invalid_origin",
      "Attestation origin must use https:// (or http:// for localhost).",
    );
  }
  return parsed.origin;
}

export async function runAttestCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      agent: { type: "string" },
      header: { type: "boolean", default: false },
      token: { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: true,
  });

  if (parsed.values.help) {
    printAttestHelp();
    return EXIT_OK;
  }

  const rawOrigin = parsed.positionals[0]?.trim();
  if (!rawOrigin) {
    throw new CliError(
      EXIT_USAGE,
      "missing_origin",
      "Target origin is required: agentregistrar attest <origin> [--agent <id>] [--header]",
    );
  }

  const origin = normalizeOrigin(rawOrigin);
  const json = globals.json || parsed.values.json;
  const settings = resolveCliSettings({
    profile: globals.profile,
    apiUrl: globals.apiUrl,
  });
  const agentId = parsed.values.agent?.trim() || settings.defaultAgentId;
  const stored = findCliToken({ agentId, scope: "attest" });
  const effectiveApiUrl =
    globals.apiUrl?.trim().replace(/\/+$/, "") ||
    stored?.api_url?.trim().replace(/\/+$/, "") ||
    settings.apiUrl;

  const explicitToken =
    parsed.values.token?.trim() || process.env.AR_CLI_TOKEN?.trim();
  const nonMcaStoredToken =
    stored?.token && !stored.token.startsWith("mca_") ? stored.token : undefined;
  const oauthToken =
    !explicitToken && !nonMcaStoredToken
      ? await getValidOAuthAccessToken({
          profileName: settings.profileName,
          apiUrl: effectiveApiUrl,
        })
      : null;

  const bearerToken =
    explicitToken || nonMcaStoredToken || oauthToken || stored?.token;

  if (!bearerToken) {
    throw new CliError(
      EXIT_AUTH,
      "missing_cli_token",
      "No scoped attest token found in " + getCredentialsStorePath() + ".",
      "Run agentregistrar init, agentregistrar auth token --scope attest --agent <id>, or set AR_CLI_TOKEN.",
    );
  }

  const url = effectiveApiUrl + "/api/broker/attest";
  let resp: Response;
  try {
    resp = await fetch(url, {
      method: "POST",
      headers: {
        authorization: "Bearer " + bearerToken,
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({
        audience: origin,
        ...(agentId ? { agent_id: agentId } : {}),
      }),
      signal: AbortSignal.timeout(15_000),
    });
  } catch (err) {
    throw new CliError(
      EXIT_ERROR,
      "network_error",
      "Attestation request failed: " + (err instanceof Error ? err.message : String(err)),
    );
  }

  const bodyText = await resp.text();
  let bodyJson: Record<string, unknown> | null = null;
  try {
    bodyJson = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : null;
  } catch {
    bodyJson = null;
  }

  if (!resp.ok) {
    const code = String(bodyJson?.code ?? bodyJson?.error ?? "http_" + resp.status);
    const message = String(bodyJson?.error_description ?? bodyJson?.message ?? ("HTTP " + resp.status));
    const stepupUrl = typeof bodyJson?.stepup_url === "string" ? bodyJson.stepup_url : undefined;
    const hint = stepupUrl
      ? "Complete email/ToS verification at: " + stepupUrl
      : code === "jit_stepup_required"
        ? "Complete email verification and Master ToS in the Portal before minting MPP attestations."
        : undefined;
    throw new CliError(
      resp.status === 401 || resp.status === 403 ? EXIT_AUTH : EXIT_ERROR,
      code,
      message,
      hint,
    );
  }

  const attestation = typeof bodyJson?.attestation === "string" ? bodyJson.attestation : "";
  const expiresAt = typeof bodyJson?.expires_at === "string" ? bodyJson.expires_at : null;
  if (!attestation) {
    throw new CliError(EXIT_ERROR, "invalid_attestation_response", "Broker response omitted attestation token.");
  }

  const headerValue = "Identity-Attestation: " + attestation;
  if (json) {
    printJson({
      ok: true,
      audience: origin,
      agent_id: agentId ?? stored?.agent_id ?? null,
      attestation,
      expires_at: expiresAt,
      ...(parsed.values.header ? { header: headerValue } : {}),
    });
  } else if (parsed.values.header) {
    process.stdout.write(headerValue + "\n");
  } else {
    process.stdout.write(attestation + "\n");
  }
  return EXIT_OK;
}
