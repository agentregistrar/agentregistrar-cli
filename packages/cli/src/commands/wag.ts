import { parseArgs } from "node:util";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import {
  CliError,
  EXIT_AUTH,
  EXIT_ERROR,
  EXIT_OK,
  EXIT_USAGE,
} from "../exit-codes.js";
import {
  discoverTargetWagAuth,
  exchangeWagForAccessToken,
  mintBrokerWagAssertion,
  WagAuthError,
} from "../oauth/index.js";
import {
  parseCsvList,
  printJson,
  renderTable,
  requireConfirmation,
} from "../output.js";

interface WagIssuerKeySummaryResponse {
  id: string;
  kid: string;
  alg: string;
  status: string;
  created_at: string;
  rotated_at: string | null;
  expires_at: string | null;
}

interface OrgWagIssuerResponse {
  org_id: string;
  org_slug: string;
  issuer_url: string;
  oidc_discovery_url: string;
  oauth_as_metadata_url: string;
  jwks_url: string;
  token_endpoint: string;
  as_issuer_url: string;
  active_key: WagIssuerKeySummaryResponse | null;
  keys: WagIssuerKeySummaryResponse[];
  recent_issuance_count_24h: number;
  recent_events: Array<{
    id: string;
    agent_id: string;
    jti: string;
    aud: string;
    resource: string | null;
    scopes: string[] | null;
    issued_at: string;
    expires_at: string;
  }>;
}

interface TrustedWorkloadIssuerResponse {
  id: string;
  org_id: string;
  label: string;
  profile: "wag" | "claude_tag";
  issuer_url: string;
  jwks_uri: string | null;
  cached_jwks_fetched_at: string | null;
  cached_jwks_key_count: number;
  cached_jwks_kids: string[];
  tenant_claim_name: string | null;
  tenant_claim_value: string | null;
  subject_prefix: string | null;
  expected_aud_tenant: string | null;
  default_team_id: string;
  default_steward_human_id: string;
  allowed_scopes: string[];
  auto_provision_agents: boolean;
  max_auto_agents: number;
  claim_team_map: Record<string, string>;
  status: "active" | "disabled";
  provisioned_agents_count: number;
  created_at: string;
  updated_at: string;
}

function printWagHelp(): void {
  process.stdout.write(
    [
      "Usage:",
      "  agentregistrar wag info [--json]",
      "  agentregistrar wag mint --aud <as_issuer> [--resource <rs>] [--scope <scopes>] [--aud-tenant <id>] [--agent <id>] [--token <tok>] [--json]",
      "  agentregistrar wag exchange --resource <mcp_url> [--aud <as_issuer>] [--scope <scopes>] [--aud-tenant <id>] [--agent <id>] [--token <tok>] [--header] [--json]",
      "  agentregistrar wag issuers <list|add|remove|test> [options]",
      "",
      "Subcommands:",
      "  info       Show active org's WAG Issuer URL, OIDC Discovery URL, JWKS URL, and active kid",
      "  mint       Mint a 45s oauth-wag+jwt assertion via POST /api/broker/wag",
      "  exchange   Discover target AS (RFC 9728 + RFC 8414), mint a WAG, and exchange via RFC 7523 for a Bearer access_token",
      "  issuers    Manage trusted external WAG Workload Identity Providers (list|add|remove|test)",
      "",
      "Run 'agentregistrar wag <subcommand> --help' for subcommand options.",
    ].join("\n") + "\n",
  );
}

function printWagIssuersHelp(): void {
  process.stdout.write(
    [
      "Usage:",
      "  agentregistrar wag issuers list [--json]",
      "  agentregistrar wag issuers add --label <name> --issuer-url <https://...> --team <team_uuid> --steward <human_uuid> [options]",
      "  agentregistrar wag issuers remove <issuer_id> [--yes] [--json]",
      "  agentregistrar wag issuers test <issuer_id> [--json]",
      "",
      "Options (add):",
      "  --label <name>               Display label (e.g. 'Claude Managed Agents')",
      "  --issuer-url <url>           HTTPS Workload Identity Provider issuer URL",
      "  --team <uuid>                Default team UUID (alias: --default-team-id)",
      "  --steward <uuid>             Accountable steward human UUID (alias: --default-steward-human-id)",
      "  --profile <wag|claude_tag>   Issuer verification profile (default: wag)",
      "  --jwks-uri <url>             Optional explicit JWKS URI override",
      "  --tenant-claim <name=value>  Required tenant claim binding (e.g. tenant=org_123)",
      "  --tenant-claim-name <name>   Tenant claim name (paired with --tenant-claim-value)",
      "  --tenant-claim-value <val>   Tenant claim value (paired with --tenant-claim-name)",
      "  --subject-prefix <prefix>    Optional required subject prefix (e.g. wimse://...)",
      "  --aud-tenant <id>            Optional required aud_tenant claim value",
      "  --scopes <csv>               Allowed scopes (comma-separated, e.g. mcp:tools,inbox:read)",
      "  --no-auto-provision          Disable JIT auto-provisioning for unseen external agents",
      "  --max-auto-agents <n>        Max auto-provisioned agents (0..10000, default: 50)",
      "  --json                       Machine-readable JSON output",
    ].join("\n") + "\n",
  );
}

function mapWagAuthError(err: unknown): never {
  if (err instanceof CliError) {
    throw err;
  }
  if (err instanceof WagAuthError) {
    const exitCode =
      err.status === 401 ||
      err.status === 403 ||
      err.code === "missing_broker_credentials" ||
      err.code === "agent_revoked"
        ? EXIT_AUTH
        : err.code === "invalid_resource_url" ||
            err.code === "missing_agent_id" ||
            err.code === "wag_discovery_incomplete"
          ? EXIT_USAGE
          : EXIT_ERROR;
    throw new CliError(exitCode, err.code, err.message, err.hint);
  }
  throw err;
}

function validateHttpUrl(raw: string, flagName: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new CliError(
      EXIT_USAGE,
      "invalid_url",
      `Invalid ${flagName} URL '${raw}'. Expected an https:// (or http://) URL.`,
    );
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new CliError(
      EXIT_USAGE,
      "invalid_url",
      `${flagName} must use https:// or http://.`,
    );
  }
  return raw.trim();
}

async function runWagInfo(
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
    process.stdout.write(
      "Usage:\n  agentregistrar wag info [--json]\n\nShows the active organization's WAG Issuer URL, OIDC Discovery URL, JWKS URL, and active kid.\n",
    );
    return EXIT_OK;
  }

  const json = globals.json || parsed.values.json;
  const client = OrgApiClient.fromGlobals(globals);
  const info = await client.get<OrgWagIssuerResponse>("/api/org/v1/wag/issuer");

  if (json) {
    printJson(info);
  } else {
    process.stdout.write(
      renderTable(
        ["FIELD", "VALUE"],
        [
          ["Organization", `${info.org_slug} (${info.org_id})`],
          ["WAG Issuer URL", info.issuer_url],
          ["OIDC Discovery URL", info.oidc_discovery_url],
          ["OAuth AS Metadata URL", info.oauth_as_metadata_url],
          ["JWKS URL", info.jwks_url],
          [
            "Active Key",
            info.active_key
              ? `${info.active_key.kid} (${info.active_key.alg}, ${info.active_key.status})`
              : "(none)",
          ],
          ["AS Issuer URL", info.as_issuer_url],
          ["Token Endpoint", info.token_endpoint],
          ["WAG Issuances (24h)", String(info.recent_issuance_count_24h)],
        ],
      ) + "\n",
    );
  }
  return EXIT_OK;
}

async function runWagMint(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      aud: { type: "string" },
      resource: { type: "string" },
      scope: { type: "string" },
      "aud-tenant": { type: "string" },
      agent: { type: "string" },
      token: { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });
  if (parsed.values.help) {
    process.stdout.write(
      [
        "Usage:",
        "  agentregistrar wag mint --aud <as_issuer> [--resource <rs>] [--scope <scopes>] [--aud-tenant <id>] [--agent <id>] [--token <tok>] [--json]",
        "",
        "Mints a 45-second ES256 Workload Authorization Grant (oauth-wag+jwt) via POST /api/broker/wag.",
      ].join("\n") + "\n",
    );
    return EXIT_OK;
  }

  const rawAud = parsed.values.aud?.trim();
  if (!rawAud) {
    throw new CliError(
      EXIT_USAGE,
      "missing_audience",
      "--aud <as_issuer> is required: agentregistrar wag mint --aud https://as.example.com",
    );
  }
  const audience = validateHttpUrl(rawAud, "--aud").replace(/\/+$/, "");
  const resource = parsed.values.resource?.trim()
    ? validateHttpUrl(parsed.values.resource, "--resource")
    : undefined;
  const json = globals.json || parsed.values.json;

  let minted: Awaited<ReturnType<typeof mintBrokerWagAssertion>>;
  try {
    minted = await mintBrokerWagAssertion({
      audience,
      resource,
      scope: parsed.values.scope?.trim(),
      audTenant: parsed.values["aud-tenant"]?.trim(),
      agentId: parsed.values.agent?.trim(),
      apiUrl: globals.apiUrl,
      profile: globals.profile,
      token: parsed.values.token?.trim(),
    });
  } catch (err) {
    mapWagAuthError(err);
  }

  if (json) {
    printJson({
      ok: true,
      ...minted,
    });
  } else {
    process.stdout.write(minted.assertion + "\n");
  }
  return EXIT_OK;
}

async function runWagExchange(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      resource: { type: "string" },
      aud: { type: "string" },
      "token-endpoint": { type: "string" },
      scope: { type: "string" },
      "aud-tenant": { type: "string" },
      agent: { type: "string" },
      token: { type: "string" },
      header: { type: "boolean", default: false },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: true,
  });
  if (parsed.values.help) {
    process.stdout.write(
      [
        "Usage:",
        "  agentregistrar wag exchange --resource <mcp_url> [--aud <as_issuer>] [--scope <scopes>] [--aud-tenant <id>] [--agent <id>] [--token <tok>] [--header] [--json]",
        "",
        "Discovers the target Authorization Server via RFC 9728 + RFC 8414, mints a 45s oauth-wag+jwt,",
        "and performs an RFC 7523 jwt-bearer token exchange to return a short-lived Bearer access_token.",
      ].join("\n") + "\n",
    );
    return EXIT_OK;
  }

  const rawResource = parsed.values.resource?.trim() || parsed.positionals[0]?.trim();
  if (!rawResource) {
    throw new CliError(
      EXIT_USAGE,
      "missing_resource",
      "--resource <mcp_url> is required: agentregistrar wag exchange --resource https://mcp.example.com/mcp",
    );
  }
  const resourceUrl = validateHttpUrl(rawResource, "--resource");
  const audOverride = parsed.values.aud?.trim()
    ? validateHttpUrl(parsed.values.aud, "--aud").replace(/\/+$/, "")
    : undefined;
  const tokenEndpointOverride = parsed.values["token-endpoint"]?.trim()
    ? validateHttpUrl(parsed.values["token-endpoint"], "--token-endpoint")
    : undefined;
  const scope = parsed.values.scope?.trim() || undefined;
  const audTenant = parsed.values["aud-tenant"]?.trim() || undefined;
  const json = globals.json || parsed.values.json;

  let discovery: Awaited<ReturnType<typeof discoverTargetWagAuth>>;
  try {
    discovery = await discoverTargetWagAuth(resourceUrl, {
      audience: audOverride,
      tokenEndpoint: tokenEndpointOverride,
    });
  } catch (err) {
    mapWagAuthError(err);
  }

  if (!discovery.audience || !discovery.tokenEndpoint) {
    throw new CliError(
      EXIT_USAGE,
      "wag_discovery_failed",
      `Could not discover target Authorization Server issuer and token_endpoint for '${resourceUrl}'.`,
      "Confirm the server publishes RFC 9728 /.well-known/oauth-protected-resource and RFC 8414 metadata, or pass --aud and --token-endpoint.",
    );
  }

  let minted: Awaited<ReturnType<typeof mintBrokerWagAssertion>>;
  let exchanged: Awaited<ReturnType<typeof exchangeWagForAccessToken>>;
  try {
    minted = await mintBrokerWagAssertion({
      audience: discovery.audience,
      resource: discovery.resource,
      scope,
      audTenant,
      agentId: parsed.values.agent?.trim(),
      apiUrl: globals.apiUrl,
      profile: globals.profile,
      token: parsed.values.token?.trim(),
    });
    exchanged = await exchangeWagForAccessToken({
      tokenEndpoint: discovery.tokenEndpoint,
      assertion: minted.assertion,
      resource: discovery.resource,
      scope,
    });
  } catch (err) {
    mapWagAuthError(err);
  }

  const headerLine = `Authorization: Bearer ${exchanged.access_token}`;
  if (json) {
    printJson({
      ok: true,
      resource: discovery.resource,
      audience: discovery.audience,
      token_endpoint: discovery.tokenEndpoint,
      access_token: exchanged.access_token,
      token_type: exchanged.token_type,
      expires_in: exchanged.expires_in,
      ...(exchanged.scope ? { scope: exchanged.scope } : {}),
      wag_jti: minted.jti,
      wag_iss: minted.iss,
      wag_sub: minted.sub,
      ...(parsed.values.header ? { header: headerLine } : {}),
    });
  } else if (parsed.values.header) {
    process.stdout.write(headerLine + "\n");
  } else {
    process.stdout.write(exchanged.access_token + "\n");
  }
  return EXIT_OK;
}

async function runWagIssuers(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printWagIssuersHelp();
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
      printWagIssuersHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.get<{ issuers: TrustedWorkloadIssuerResponse[] }>(
      "/api/org/v1/wag/trusted-issuers",
    );
    if (json) {
      printJson(res);
    } else if (res.issuers.length === 0) {
      process.stdout.write("No trusted external WAG issuers configured.\n");
    } else {
      process.stdout.write(
        renderTable(
          ["ID", "LABEL", "PROFILE", "STATUS", "KEYS", "AGENTS", "ISSUER_URL"],
          res.issuers.map((item) => [
            item.id,
            item.label,
            item.profile,
            item.status,
            String(item.cached_jwks_key_count),
            String(item.provisioned_agents_count),
            item.issuer_url,
          ]),
        ) + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "add") {
    const parsed = parseArgs({
      args: rest,
      options: {
        label: { type: "string" },
        "issuer-url": { type: "string" },
        team: { type: "string" },
        "default-team-id": { type: "string" },
        steward: { type: "string" },
        "default-steward-human-id": { type: "string" },
        profile: { type: "string", default: "wag" },
        "jwks-uri": { type: "string" },
        "tenant-claim": { type: "string" },
        "tenant-claim-name": { type: "string" },
        "tenant-claim-value": { type: "string" },
        "subject-prefix": { type: "string" },
        "aud-tenant": { type: "string" },
        scopes: { type: "string" },
        "no-auto-provision": { type: "boolean", default: false },
        "max-auto-agents": { type: "string" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printWagIssuersHelp();
      return EXIT_OK;
    }

    const label = parsed.values.label?.trim();
    const issuerUrl = parsed.values["issuer-url"]?.trim();
    const defaultTeamId =
      parsed.values.team?.trim() || parsed.values["default-team-id"]?.trim();
    const defaultStewardHumanId =
      parsed.values.steward?.trim() ||
      parsed.values["default-steward-human-id"]?.trim();

    if (!label || !issuerUrl || !defaultTeamId || !defaultStewardHumanId) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "--label, --issuer-url, --team, and --steward are required.",
        "Run 'agentregistrar wag issuers --help' for usage.",
      );
    }

    const profile = parsed.values.profile.trim().toLowerCase();
    if (profile !== "wag" && profile !== "claude_tag") {
      throw new CliError(
        EXIT_USAGE,
        "invalid_profile",
        `Invalid --profile '${parsed.values.profile}'. Expected 'wag' or 'claude_tag'.`,
      );
    }

    let tenantClaimName = parsed.values["tenant-claim-name"]?.trim();
    let tenantClaimValue = parsed.values["tenant-claim-value"]?.trim();
    if (parsed.values["tenant-claim"]?.trim()) {
      const rawPair = parsed.values["tenant-claim"].trim();
      const eq = rawPair.indexOf("=");
      if (eq <= 0 || eq === rawPair.length - 1) {
        throw new CliError(
          EXIT_USAGE,
          "invalid_tenant_claim",
          `Invalid --tenant-claim '${rawPair}'. Expected name=value (e.g. tenant=org_123).`,
        );
      }
      tenantClaimName = rawPair.slice(0, eq).trim();
      tenantClaimValue = rawPair.slice(eq + 1).trim();
    }

    let maxAutoAgents: number | undefined;
    if (parsed.values["max-auto-agents"] !== undefined) {
      const n = Number(parsed.values["max-auto-agents"].trim());
      if (!Number.isInteger(n) || n < 0 || n > 10_000) {
        throw new CliError(
          EXIT_USAGE,
          "invalid_max_auto_agents",
          "--max-auto-agents must be an integer between 0 and 10000.",
        );
      }
      maxAutoAgents = n;
    }

    const allowedScopes = parsed.values.scopes
      ? parseCsvList(parsed.values.scopes)
      : undefined;

    const payload: Record<string, unknown> = {
      label,
      issuer_url: issuerUrl.replace(/\/+$/, ""),
      default_team_id: defaultTeamId,
      default_steward_human_id: defaultStewardHumanId,
      profile,
      auto_provision_agents: !parsed.values["no-auto-provision"],
      ...(parsed.values["jwks-uri"]?.trim()
        ? { jwks_uri: parsed.values["jwks-uri"].trim() }
        : {}),
      ...(tenantClaimName ? { tenant_claim_name: tenantClaimName } : {}),
      ...(tenantClaimValue ? { tenant_claim_value: tenantClaimValue } : {}),
      ...(parsed.values["subject-prefix"]?.trim()
        ? { subject_prefix: parsed.values["subject-prefix"].trim() }
        : {}),
      ...(parsed.values["aud-tenant"]?.trim()
        ? { expected_aud_tenant: parsed.values["aud-tenant"].trim() }
        : {}),
      ...(allowedScopes && allowedScopes.length > 0
        ? { allowed_scopes: allowedScopes }
        : {}),
      ...(maxAutoAgents !== undefined ? { max_auto_agents: maxAutoAgents } : {}),
    };

    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{
      ok: true;
      issuer: TrustedWorkloadIssuerResponse;
    }>("/api/org/v1/wag/trusted-issuers", payload);

    if (json) {
      printJson(res);
    } else {
      process.stdout.write(
        renderTable(
          ["FIELD", "VALUE"],
          [
            ["ID", res.issuer.id],
            ["Label", res.issuer.label],
            ["Profile", res.issuer.profile],
            ["Issuer URL", res.issuer.issuer_url],
            ["Status", res.issuer.status],
            ["Default Team", res.issuer.default_team_id],
            ["Default Steward", res.issuer.default_steward_human_id],
            ["Auto-Provision", res.issuer.auto_provision_agents ? "yes" : "no"],
          ],
        ) + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "remove" || sub === "rm" || sub === "delete") {
    const parsed = parseArgs({
      args: rest,
      options: {
        yes: { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printWagIssuersHelp();
      return EXIT_OK;
    }
    const issuerId = parsed.positionals[0]?.trim();
    if (!issuerId) {
      throw new CliError(
        EXIT_USAGE,
        "missing_issuer_id",
        "Trusted issuer ID is required: agentregistrar wag issuers remove <issuer_id> [--yes]",
      );
    }
    const json = globals.json || parsed.values.json;
    await requireConfirmation({
      yes: parsed.values.yes,
      json,
      actionDescription: `remove trusted WAG issuer ${issuerId}`,
    });

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.delete<{
      ok: true;
      deleted: true;
      issuer_id: string;
    }>(`/api/org/v1/wag/trusted-issuers/${encodeURIComponent(issuerId)}`);

    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`Removed trusted WAG issuer ${res.issuer_id}.\n`);
    }
    return EXIT_OK;
  }

  if (sub === "test") {
    const parsed = parseArgs({
      args: rest,
      options: {
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printWagIssuersHelp();
      return EXIT_OK;
    }
    const issuerId = parsed.positionals[0]?.trim();
    if (!issuerId) {
      throw new CliError(
        EXIT_USAGE,
        "missing_issuer_id",
        "Trusted issuer ID is required: agentregistrar wag issuers test <issuer_id>",
      );
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{
      ok: true;
      issuer: TrustedWorkloadIssuerResponse;
      discovery: {
        issuer: string;
        jwks_uri: string;
        discovery_url: string | null;
        key_count: number;
        kids: string[];
        algs: string[];
        fetched_at: string;
      };
    }>(`/api/org/v1/wag/trusted-issuers/${encodeURIComponent(issuerId)}/test`);

    if (json) {
      printJson(res);
    } else {
      process.stdout.write(
        renderTable(
          ["FIELD", "VALUE"],
          [
            ["Issuer ID", res.issuer.id],
            ["Label", res.issuer.label],
            ["Verified Issuer", res.discovery.issuer],
            ["Discovery URL", res.discovery.discovery_url ?? "(direct jwks_uri)"],
            ["JWKS URI", res.discovery.jwks_uri],
            ["ES256 Keys", String(res.discovery.key_count)],
            ["Key IDs (kid)", res.discovery.kids.join(", ") || "-"],
            ["Algorithms", res.discovery.algs.join(", ") || "ES256"],
            ["Fetched At", res.discovery.fetched_at],
          ],
        ) + "\n",
      );
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown wag issuers subcommand '${sub}'.`,
    "Run 'agentregistrar wag issuers --help' for usage.",
  );
}

export async function runWagCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printWagHelp();
    return EXIT_OK;
  }
  const rest = argv.slice(1);

  if (sub === "info") {
    return runWagInfo(rest, globals);
  }
  if (sub === "mint") {
    return runWagMint(rest, globals);
  }
  if (sub === "exchange") {
    return runWagExchange(rest, globals);
  }
  if (sub === "issuers") {
    return runWagIssuers(rest, globals);
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown wag subcommand '${sub}'.`,
    "Run 'agentregistrar wag --help' for usage.",
  );
}
