import { parseArgs } from "node:util";
import { classifyCatalogTool } from "@agentregistrar/broker-core/pdp/tool-classifier";
import type { PdpCatalogToolInput } from "@agentregistrar/shared";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import { resolveCliSettings } from "../config.js";
import { CliError, EXIT_AUTH, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  getTargetsStorePath,
  loadOAuthSession,
  loadTargetsStore,
  removeLocalTarget,
  upsertLocalTarget,
  type LocalTargetAuthConfig,
  type LocalTargetConfig,
  type LocalTargetToolSummary,
  type LocalTargetTransport,
  type TargetPreset,
} from "../local-store.js";
import {
  introspectMcpTarget,
  parseCommandLine,
  sanitizeHttpUrlForControlPlane,
  slugifyTargetName,
} from "../mcp-introspect.js";
import {
  authenticateMcpOAuth,
  deleteUpstreamOAuthRecord,
  discoverTargetWagAuth,
  WagAuthError,
  WagUpstreamAuthProvider,
  type TargetWagDiscoveryResult,
} from "../oauth/index.js";
import { printJson, renderTable } from "../output.js";
import {
  VaultError,
  buildKeychainUri,
  containsPlaintextSecret,
  containsVaultUri,
  resolveRecordSecrets,
  scrubResolvedSecrets,
  storeVaultSecret,
} from "../vault/index.js";
import { splitAuthPrefix } from "./secrets.js";

function printTargetsHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar targets list [--local] [--json]",
    "  agentregistrar targets add <name> <url-or-stdio-cmd> [options]",
    "  agentregistrar targets auth <slug> [--reauth] [--revoke] [--scope <scope>] [--oauth-client-id <id>] [--oauth-client-secret <secret>] [--oauth-redirect-port <port>] [--no-browser] [--json]",
    "  agentregistrar targets remove <name> [--json]",
    "  agentregistrar targets create --slug <slug> --name <name> --upstream-url <url> [--gateway-id <uuid>] [--dry-run]",
    "",
    "Options (list):",
    "  --local                    List local targets from ~/.agentregistrar/targets.json (no org token needed)",
    "",
    "Options (add):",
    "  --transport <http|stdio>   Transport protocol (auto-detected from URL or --stdio)",
    "  --url <url>                Streamable HTTP MCP endpoint URL",
    "  --stdio <command>          Local stdio command to launch MCP server",
    "  --header <Key: Value>      Local HTTP header (repeatable; supports keychain://, op://, bw://, bws://; never uploaded)",
    "  --env <KEY=VAL>            Local stdio env var (repeatable; supports keychain://, op://, bw://, bws://; never uploaded)",
    "  --vault <keychain|op|bw>   Store literal plaintext --header/--env secrets into a secret vault automatically",
    "  --oauth                    Authenticate against hosted MCP server via OAuth 2.1 + RFC 9728 + PKCE",
    "  --oauth-scope <scope>      Optional OAuth scope (repeatable, used with --oauth)",
    "  --oauth-client-id <id>     Pre-registered OAuth client_id for non-DCR servers (e.g. Slack, GitHub)",
    "  --oauth-client-secret <s>  Pre-registered OAuth client_secret (supports $ENV_VAR / vault URI)",
    "  --oauth-redirect-port <p>  Fixed loopback callback port on 127.0.0.1:<port>/callback",
    "  --no-browser               Do not auto-open browser during --oauth flow (prints authorization URL)",
    "  --wag                      Use Workload Authorization Grant (headless zero-key auth via RFC 7523)",
    "  --aud <as_issuer>          Override WAG target Authorization Server issuer URL (with --wag)",
    "  --scope <scopes>           Optional space-delimited OAuth scopes for WAG exchange (with --wag)",
    "  --aud-tenant <id>          Optional target account/tenant claim aud_tenant (with --wag)",
    "  --agent <id>               Optional Agent ID (agt_...) used for WAG introspection (with --wag)",
    "  --preset <mode>            Default posture: read-only | standard | strict (default: standard)",
    "  --slug <slug>              Target slug override (default: slugified <name>)",
    "  --name <display>           Human-readable target name",
    "  --gateway-id <uuid>        Optional gateway connection UUID",
    "  --local-only               Save local router config without calling Control Plane",
    "  --timeout-ms <ms>          Introspection timeout in ms (default: 15000)",
    "  --dry-run                  Discover and classify tools without saving or uploading",
    "  --json                     Machine-readable JSON output",
  ].join("\n") + "\n");
}

function parseHeaderEntries(entries: string[] | undefined): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!entries) return headers;
  for (const entry of entries) {
    const colon = entry.indexOf(":");
    if (colon <= 0) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_header",
        "Invalid --header value " + entry + ". Expected Key: Value.",
      );
    }
    const key = entry.slice(0, colon).trim();
    const val = entry.slice(colon + 1).trim();
    if (!key) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_header",
        "Header name cannot be empty in " + entry + ".",
      );
    }
    headers[key] = val;
  }
  return headers;
}

function parseEnvEntries(entries: string[] | undefined): Record<string, string> {
  const env: Record<string, string> = {};
  if (!entries) return env;
  for (const entry of entries) {
    const eq = entry.indexOf("=");
    if (eq <= 0) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_env",
        "Invalid --env value " + entry + ". Expected KEY=VAL.",
      );
    }
    const key = entry.slice(0, eq).trim();
    const val = entry.slice(eq + 1);
    if (!key) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_env",
        "Environment variable name cannot be empty in " + entry + ".",
      );
    }
    env[key] = val;
  }
  return env;
}

function parseOptionalRedirectPort(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (!/^\d+$/.test(trimmed)) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_oauth_redirect_port",
      `Invalid --oauth-redirect-port '${raw}'. Expected an integer between 1 and 65535.`,
    );
  }
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_oauth_redirect_port",
      `Invalid --oauth-redirect-port '${raw}'. Expected an integer between 1 and 65535.`,
    );
  }
  return port;
}

function parsePreset(raw: string | undefined): TargetPreset {
  const value = (raw ?? "standard").trim().toLowerCase();
  if (value === "read-only" || value === "standard" || value === "strict") {
    return value;
  }
  throw new CliError(
    EXIT_USAGE,
    "invalid_preset",
    "Unsupported preset " + String(raw) + ". Expected read-only, standard, or strict.",
  );
}

function describePresetPosture(preset: TargetPreset, sqlCount: number): string {
  const sqlSuffix = sqlCount > 0 ? " + SQL statement/table guardrails" : "";
  if (preset === "read-only") {
    return "read-only (writes blocked" + sqlSuffix + ")";
  }
  if (preset === "strict") {
    return "strict (read-only by default, step-up approval on writes" + sqlSuffix + ")";
  }
  return "standard (read allowed, destructive/DDL writes require step-up" + sqlSuffix + ")";
}

export async function runTargetsCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printTargetsHelp();
    return EXIT_OK;
  }
  const rest = argv.slice(1);

  if (sub === "list") {
    const parsed = parseArgs({
      args: rest,
      options: {
        local: { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printTargetsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const settings = resolveCliSettings({
      profile: globals.profile,
      apiUrl: globals.apiUrl,
      orgToken: globals.token,
    });

    if (parsed.values.local || !settings.orgToken) {
      const store = loadTargetsStore();
      const localTargets = Object.values(store.targets);
      if (json) {
        printJson({
          source: "local",
          store_path: getTargetsStorePath(),
          targets: localTargets.map((t) => ({
            slug: t.slug,
            name: t.name,
            transport: t.transport,
            endpoint:
              t.transport === "http"
                ? sanitizeHttpUrlForControlPlane(t.url ?? "https://unknown.invalid")
                : [t.command ?? "", ...(t.args ?? [])].join(" ").trim(),
            preset: t.preset ?? "standard",
            tools_count: t.tools_summary?.total ?? t.tools?.length ?? 0,
            sql_tools: t.tools_summary?.sql_tools ?? [],
            updated_at: t.updated_at,
          })),
        });
      } else if (localTargets.length === 0) {
        process.stdout.write(
          "No local MCP targets found in " + getTargetsStorePath() + ".\n" +
            "Run 'agentregistrar targets add <name> <url-or-cmd> --local-only' or 'agentregistrar wrap'.\n",
        );
      } else {
        process.stdout.write(
          renderTable(
            ["SLUG", "NAME", "TRANSPORT", "PRESET", "TOOLS", "ENDPOINT"],
            localTargets.map((t) => [
              t.slug,
              t.name,
              t.transport,
              t.preset ?? "standard",
              String(t.tools_summary?.total ?? t.tools?.length ?? 0),
              t.transport === "http"
                ? (t.url ? sanitizeHttpUrlForControlPlane(t.url) : "-")
                : [t.command ?? "", ...(t.args ?? [])].join(" ").trim(),
            ]),
          ) + "\n",
        );
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.get<{
      targets: Array<{
        id: string;
        slug: string;
        name: string;
        upstream_url: string;
        catalog_version: number;
        tools: unknown[];
      }>;
    }>("/api/org/v1/targets");

    if (json) {
      printJson(res);
    } else if (res.targets.length === 0) {
      process.stdout.write("No MCP targets found.\n");
    } else {
      process.stdout.write(
        renderTable(
          ["ID", "SLUG", "NAME", "TOOLS", "CATALOG_V", "UPSTREAM_URL"],
          res.targets.map((t) => [
            t.id,
            t.slug,
            t.name,
            String(t.tools.length),
            String(t.catalog_version),
            t.upstream_url,
          ]),
        ) + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "remove" || sub === "rm") {
    const parsed = parseArgs({
      args: rest,
      options: {
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printTargetsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const rawName = parsed.positionals[0]?.trim();
    if (!rawName) {
      throw new CliError(
        EXIT_USAGE,
        "missing_target_name",
        "Target name or slug is required: agentregistrar targets remove <name>",
      );
    }
    const store = loadTargetsStore();
    let targetKey = rawName;
    if (!(targetKey in store.targets)) {
      const slugged = slugifyTargetName(rawName);
      if (slugged in store.targets) {
        targetKey = slugged;
      }
    }
    const result = removeLocalTarget(targetKey);
    if (!result.removed) {
      throw new CliError(
        EXIT_USAGE,
        "target_not_found",
        "Local target '" + rawName + "' not found in " + result.path + ".",
        "Run 'agentregistrar targets list --local' to view saved targets.",
      );
    }
    if (json) {
      printJson({
        ok: true,
        removed: true,
        slug: targetKey,
        store_path: result.path,
      });
    } else {
      process.stdout.write(
        "Removed local target '" + targetKey + "' from " + result.path + ".\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "auth") {
    const parsed = parseArgs({
      args: rest,
      options: {
        reauth: { type: "boolean", default: false },
        revoke: { type: "boolean", default: false },
        scope: { type: "string", multiple: true },
        "client-id": { type: "string" },
        "oauth-client-id": { type: "string" },
        "client-secret": { type: "string" },
        "oauth-client-secret": { type: "string" },
        "redirect-port": { type: "string" },
        "oauth-redirect-port": { type: "string" },
        "client-metadata-url": { type: "string" },
        "oauth-client-metadata-url": { type: "string" },
        "no-browser": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printTargetsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const rawSlug = parsed.positionals[0]?.trim();
    if (!rawSlug) {
      throw new CliError(
        EXIT_USAGE,
        "missing_target_name",
        "Target slug is required: agentregistrar targets auth <slug>",
      );
    }

    const store = loadTargetsStore();
    const target =
      store.targets[rawSlug] ?? store.targets[slugifyTargetName(rawSlug)];
    if (!target) {
      throw new CliError(
        EXIT_USAGE,
        "target_not_found",
        `Local target '${rawSlug}' not found in ${getTargetsStorePath()}.`,
        "Run 'agentregistrar targets list --local' to view saved targets.",
      );
    }
    if (target.transport !== "http" || !target.url) {
      throw new CliError(
        EXIT_USAGE,
        "oauth_requires_http",
        `Target '${target.slug}' uses stdio transport; MCP OAuth 2.1 only applies to HTTP MCP targets.`,
      );
    }

    if (parsed.values.revoke) {
      const removed = deleteUpstreamOAuthRecord(target.slug);
      if (target.auth?.type === "oauth2") {
        target.auth = { type: "none" };
        target.updated_at = new Date().toISOString();
        upsertLocalTarget(target);
      }
      if (json) {
        printJson({ ok: true, slug: target.slug, revoked: removed });
      } else {
        process.stdout.write(
          removed
            ? `Revoked local OAuth tokens for target '${target.slug}'.\n`
            : `No local OAuth tokens found for target '${target.slug}'.\n`,
        );
      }
      return EXIT_OK;
    }

    const authClientId =
      parsed.values["oauth-client-id"]?.trim() ||
      parsed.values["client-id"]?.trim() ||
      undefined;
    const authClientSecret =
      parsed.values["oauth-client-secret"] ||
      parsed.values["client-secret"] ||
      undefined;
    const authRedirectPort = parseOptionalRedirectPort(
      parsed.values["oauth-redirect-port"] ?? parsed.values["redirect-port"],
    );
    const authClientMetadataUrl =
      parsed.values["oauth-client-metadata-url"]?.trim() ||
      parsed.values["client-metadata-url"]?.trim() ||
      undefined;

    const authResult = await authenticateMcpOAuth({
      targetSlug: target.slug,
      serverUrl: target.url,
      scopes: parsed.values.scope ?? target.auth?.oauth_scopes,
      clientId: authClientId,
      clientSecret: authClientSecret,
      redirectPort: authRedirectPort,
      clientMetadataUrl: authClientMetadataUrl,
      noBrowser: parsed.values["no-browser"],
      forceReauth: parsed.values.reauth,
    });

    target.auth = {
      type: "oauth2",
      ...(authResult.scope
        ? { oauth_scopes: authResult.scope.split(/\s+/).filter(Boolean) }
        : {}),
      ...(authResult.client_id ? { oauth_client_id: authResult.client_id } : {}),
      ...(authResult.issuer ? { oauth_issuer: authResult.issuer } : {}),
      ...(authResult.tokens_secret_ref
        ? { tokens_secret_ref: authResult.tokens_secret_ref }
        : {}),
    };
    target.updated_at = new Date().toISOString();
    upsertLocalTarget(target);

    if (json) {
      printJson(authResult);
    } else {
      process.stdout.write(
        renderTable(
          ["FIELD", "VALUE"],
          [
            ["Target", target.slug],
            ["Issuer", authResult.issuer ?? "-"],
            ["Client ID", authResult.client_id ?? "-"],
            ["Scopes", authResult.scope ?? "-"],
            ["Refresh token", authResult.has_refresh_token ? "yes" : "no"],
            ["Token store", authResult.tokens_secret_ref ?? authResult.storage_path],
          ],
        ) + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "add") {
    const parsed = parseArgs({
      args: rest,
      options: {
        transport: { type: "string" },
        url: { type: "string" },
        stdio: { type: "string" },
        header: { type: "string", multiple: true },
        env: { type: "string", multiple: true },
        vault: { type: "string" },
        oauth: { type: "boolean", default: false },
        "oauth-scope": { type: "string", multiple: true },
        "oauth-client-id": { type: "string" },
        "oauth-client-secret": { type: "string" },
        "oauth-redirect-port": { type: "string" },
        "oauth-client-metadata-url": { type: "string" },
        "no-browser": { type: "boolean", default: false },
        "force-reauth": { type: "boolean", default: false },
        wag: { type: "boolean", default: false },
        aud: { type: "string" },
        "token-endpoint": { type: "string" },
        scope: { type: "string" },
        "aud-tenant": { type: "string" },
        agent: { type: "string" },
        preset: { type: "string" },
        slug: { type: "string" },
        name: { type: "string" },
        "gateway-id": { type: "string" },
        "local-only": { type: "boolean", default: false },
        "timeout-ms": { type: "string", default: "15000" },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printTargetsHelp();
      return EXIT_OK;
    }

    const json = globals.json || parsed.values.json;
    const rawName = parsed.positionals[0]?.trim();
    if (!rawName) {
      throw new CliError(
        EXIT_USAGE,
        "missing_target_name",
        "Target name is required: agentregistrar targets add <name> <url-or-stdio-cmd>",
      );
    }

    const positionalTarget = parsed.positionals[1]?.trim();
    const flagUrl = parsed.values.url?.trim();
    const flagStdio = parsed.values.stdio?.trim();
    const targetInput = flagUrl || flagStdio || positionalTarget;
    if (!targetInput) {
      throw new CliError(
        EXIT_USAGE,
        "missing_target_endpoint",
        "Provide an HTTP URL or stdio command: agentregistrar targets add <name> <url-or-stdio-cmd>",
      );
    }

    let transport: LocalTargetTransport;
    if (parsed.values.transport) {
      const t = parsed.values.transport.trim().toLowerCase();
      if (t !== "http" && t !== "stdio") {
        throw new CliError(
          EXIT_USAGE,
          "invalid_transport",
          "Invalid --transport " + parsed.values.transport + ". Expected http or stdio.",
        );
      }
      transport = t;
    } else if (flagStdio) {
      transport = "stdio";
    } else if (flagUrl || /^https?:\/\//i.test(targetInput)) {
      transport = "http";
    } else {
      transport = "stdio";
    }

    const slug = parsed.values.slug?.trim()
      ? slugifyTargetName(parsed.values.slug.trim())
      : slugifyTargetName(rawName);
    const displayName = parsed.values.name?.trim() || rawName;
    const preset = parsePreset(parsed.values.preset);
    const headers = parseHeaderEntries(parsed.values.header);
    const envVars = parseEnvEntries(parsed.values.env);
    const timeoutMs = Math.min(
      120_000,
      Math.max(1000, Number(parsed.values["timeout-ms"]) || 15_000),
    );
    const dryRun = parsed.values["dry-run"];
    const localOnly = parsed.values["local-only"];
    const addOAuthClientId = parsed.values["oauth-client-id"]?.trim() || undefined;
    const addOAuthClientSecret = parsed.values["oauth-client-secret"] || undefined;
    const addOAuthRedirectPort = parseOptionalRedirectPort(
      parsed.values["oauth-redirect-port"],
    );
    const useOAuth =
      parsed.values.oauth ||
      Boolean(
        addOAuthClientId ||
          addOAuthClientSecret ||
          addOAuthRedirectPort !== undefined ||
          parsed.values["oauth-client-metadata-url"]?.trim(),
      );
    const useWag = parsed.values.wag;
    const wagAudOverride = parsed.values.aud?.trim() || undefined;
    const wagTokenEndpointOverride = parsed.values["token-endpoint"]?.trim() || undefined;
    const wagScope = parsed.values.scope?.trim() || undefined;
    const wagAudTenant = parsed.values["aud-tenant"]?.trim() || undefined;
    const wagAgentId = parsed.values.agent?.trim() || undefined;
    const vaultFlag = parsed.values.vault?.trim().toLowerCase();

    if (
      vaultFlag &&
      vaultFlag !== "keychain" &&
      vaultFlag !== "op" &&
      vaultFlag !== "bw"
    ) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_vault",
        `Invalid --vault '${parsed.values.vault}'. Expected keychain, op, or bw.`,
      );
    }

    if (useOAuth && useWag) {
      throw new CliError(
        EXIT_USAGE,
        "conflicting_auth_modes",
        "Cannot combine --oauth and --wag on the same target.",
        "Use --wag for headless Workload Authorization Grant auth, or --oauth for interactive OAuth 2.1.",
      );
    }

    if (useOAuth && transport !== "http") {
      throw new CliError(
        EXIT_USAGE,
        "oauth_requires_http",
        "--oauth can only be used with HTTP MCP targets.",
      );
    }

    if (useWag && transport !== "http") {
      throw new CliError(
        EXIT_USAGE,
        "wag_requires_http",
        "--wag can only be used with HTTP MCP targets.",
      );
    }

    // Store literal plaintext --header / --env credentials into the requested vault
    // while keeping vault URIs untouched in targets.json.
    const storedHeaders: Record<string, string> = { ...headers };
    const storedEnvVars: Record<string, string> = { ...envVars };
    const plaintextWarnings: string[] = [];
    const vaultedReferences: string[] = [];

    const vaultKeySegment = (label: string): string =>
      label
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 64);

    if (vaultFlag === "bw") {
      // Bitwarden CLI is read-only; guide user to pass bw:// or bws:// URIs directly.
      const hasPlaintext =
        Object.entries(storedHeaders).some(([k, v]) =>
          containsPlaintextSecret(v, k),
        ) ||
        Object.entries(storedEnvVars).some(([k, v]) =>
          containsPlaintextSecret(v, k),
        );
      if (hasPlaintext) {
        throw new CliError(
          EXIT_USAGE,
          "vault_write_unsupported",
          "Bitwarden (--vault bw) is read-only when storing new secrets.",
          'Store the secret in Bitwarden and pass a URI directly, e.g. --header "Authorization: Bearer bw://<item>/<field>" or --vault keychain.',
        );
      }
    } else if (vaultFlag === "keychain" || vaultFlag === "op") {
      const storeLiteral = async (
        location: "header" | "env",
        key: string,
        secret: string,
      ): Promise<string> => {
        const account = `target-${slug}-${location}-${vaultKeySegment(key)}`;
        const uri =
          vaultFlag === "keychain"
            ? buildKeychainUri("agentregistrar", account)
            : `op://Private/agentregistrar-${slug}/${vaultKeySegment(key)}`;
        if (!dryRun) {
          try {
            await storeVaultSecret(uri, secret);
          } catch (err) {
            if (err instanceof VaultError) {
              throw new CliError(EXIT_ERROR, err.code, err.message, err.hint);
            }
            throw err;
          }
        }
        vaultedReferences.push(uri);
        return uri;
      };

      for (const [key, val] of Object.entries(storedHeaders)) {
        if (!containsPlaintextSecret(val, key)) continue;
        const { prefix, secret } = splitAuthPrefix(val);
        const uri = await storeLiteral("header", key, secret);
        storedHeaders[key] = `${prefix}${uri}`;
      }
      for (const [key, val] of Object.entries(storedEnvVars)) {
        if (!containsPlaintextSecret(val, key)) continue;
        const uri = await storeLiteral("env", key, val);
        storedEnvVars[key] = uri;
      }
    } else {
      for (const [key, val] of Object.entries(storedHeaders)) {
        if (containsPlaintextSecret(val, key)) {
          plaintextWarnings.push(`header.${key}`);
        }
      }
      for (const [key, val] of Object.entries(storedEnvVars)) {
        if (containsPlaintextSecret(val, key)) {
          plaintextWarnings.push(`env.${key}`);
        }
      }
    }

    const settings = resolveCliSettings({
      profile: globals.profile,
      apiUrl: globals.apiUrl,
      orgToken: globals.token,
    });

    let oauthAuthConfig: LocalTargetAuthConfig | undefined;
    let wagDiscovery: TargetWagDiscoveryResult | null = null;
    let wagHintDetected = false;
    let wagIntrospectAccessToken: string | null = null;

    if (useWag) {
      try {
        wagDiscovery = await discoverTargetWagAuth(targetInput, {
          audience: wagAudOverride,
          tokenEndpoint: wagTokenEndpointOverride,
          timeoutMs,
        });
      } catch (err) {
        if (err instanceof WagAuthError) {
          throw new CliError(EXIT_USAGE, err.code, err.message, err.hint);
        }
        throw err;
      }

      if (!wagDiscovery.audience || !wagDiscovery.tokenEndpoint) {
        throw new CliError(
          EXIT_USAGE,
          "wag_discovery_failed",
          `Target '${targetInput}' did not expose RFC 9728 / RFC 8414 Authorization Server metadata (issuer and token_endpoint).`,
          "Confirm the server serves /.well-known/oauth-protected-resource and /.well-known/oauth-authorization-server, or pass --aud <as_issuer> and --token-endpoint <url>.",
        );
      }

      if (
        !wagTokenEndpointOverride &&
        !wagDiscovery.supportsJwtBearer &&
        !wagDiscovery.supportsWagProfile
      ) {
        throw new CliError(
          EXIT_USAGE,
          "wag_not_supported",
          `Authorization Server '${wagDiscovery.audience}' does not advertise WAG support (missing urn:ietf:params:oauth:grant-type:jwt-bearer / urn:ietf:params:oauth:grant-profile:wag).`,
          "Use --oauth for interactive OAuth 2.1, or pass --header \"Authorization: Bearer $TOKEN\".",
        );
      }

      // Store zero secrets on disk: only non-secret WAG routing metadata.
      oauthAuthConfig = {
        type: "wag",
        audience: wagDiscovery.audience,
        token_endpoint: wagDiscovery.tokenEndpoint,
        ...(wagScope ? { scope: wagScope } : {}),
        ...(wagAudTenant ? { aud_tenant: wagAudTenant } : {}),
      };

      // In --dry-run mode, never mint a live WAG assertion, never perform remote RFC 7523
      // token exchange, and never mutate local targets.json.
      if (!dryRun) {
        const wagProvider = new WagUpstreamAuthProvider({
          targetSlug: slug,
          targetUrl: targetInput,
          audience: wagDiscovery.audience,
          tokenEndpoint: wagDiscovery.tokenEndpoint,
          scope: wagScope,
          audTenant: wagAudTenant,
          apiUrl: settings.apiUrl,
          profile: globals.profile,
          gatewayKey: settings.gatewayKey,
          agentId: wagAgentId ?? settings.defaultAgentId,
          timeoutMs,
        });

        try {
          wagIntrospectAccessToken = await wagProvider.getAccessToken(true);
        } catch (err) {
          if (err instanceof WagAuthError) {
            throw new CliError(
              err.status === 401 || err.status === 403 || err.code === "missing_broker_credentials"
                ? EXIT_AUTH
                : EXIT_ERROR,
              err.code,
              err.message,
              err.hint,
            );
          }
          throw err;
        }
      }
    } else if (useOAuth) {
      if (dryRun) {
        oauthAuthConfig = {
          type: "oauth2",
          ...(parsed.values["oauth-scope"]
            ? { oauth_scopes: parsed.values["oauth-scope"] }
            : {}),
        };
      } else {
        const authResult = await authenticateMcpOAuth({
          targetSlug: slug,
          serverUrl: targetInput,
          scopes: parsed.values["oauth-scope"],
          clientId: addOAuthClientId,
          clientSecret: addOAuthClientSecret,
          redirectPort: addOAuthRedirectPort,
          clientMetadataUrl: parsed.values["oauth-client-metadata-url"],
          noBrowser: parsed.values["no-browser"],
          forceReauth: parsed.values["force-reauth"],
        });
        oauthAuthConfig = {
          type: "oauth2",
          ...(authResult.scope
            ? { oauth_scopes: authResult.scope.split(/\s+/).filter(Boolean) }
            : {}),
          ...(authResult.client_id ? { oauth_client_id: authResult.client_id } : {}),
          ...(authResult.issuer ? { oauth_issuer: authResult.issuer } : {}),
          ...(authResult.tokens_secret_ref
            ? { tokens_secret_ref: authResult.tokens_secret_ref }
            : {}),
        };
      }
    } else if (Object.keys(storedHeaders).length > 0) {
      oauthAuthConfig = { type: "static_headers" };
    }

    // Even when --wag is omitted on HTTP targets, probe RFC 8414 metadata to surface a headless --wag hint.
    if (!useWag && transport === "http") {
      try {
        wagDiscovery = await discoverTargetWagAuth(targetInput, {
          timeoutMs: Math.min(timeoutMs, 5_000),
          probeWwwAuthenticate: false,
        });
        wagHintDetected = wagDiscovery.supportsWagProfile;
      } catch {
        wagDiscovery = null;
      }
    }

    let resolvedIntrospectHeaders: Record<string, string> | undefined =
      transport === "http" ? { ...headers } : undefined;
    let resolvedIntrospectEnv: Record<string, string> | undefined =
      transport === "stdio" ? envVars : undefined;

    try {
      if (
        transport === "http" &&
        Object.values(headers).some((v) => containsVaultUri(v))
      ) {
        resolvedIntrospectHeaders = await resolveRecordSecrets(headers);
      }
      if (
        transport === "stdio" &&
        Object.values(envVars).some((v) => containsVaultUri(v))
      ) {
        resolvedIntrospectEnv = await resolveRecordSecrets(envVars);
      }
    } catch (err) {
      if (err instanceof VaultError) {
        throw new CliError(EXIT_ERROR, err.code, err.message, err.hint);
      }
      throw new CliError(
        EXIT_ERROR,
        "vault_resolve_failed",
        scrubResolvedSecrets(err instanceof Error ? err.message : String(err)),
      );
    }

    if (wagIntrospectAccessToken && transport === "http") {
      resolvedIntrospectHeaders = {
        ...(resolvedIntrospectHeaders ?? {}),
        Authorization: `Bearer ${wagIntrospectAccessToken}`,
      };
    }

    let parsedStdio: { command: string; args: string[] } | null = null;
    if (transport === "stdio") {
      parsedStdio = parseCommandLine(targetInput);
    }

    let introspected: Awaited<ReturnType<typeof introspectMcpTarget>>;
    if (useWag && dryRun) {
      introspected = { transport, tools: [], serverInfo: undefined };
    } else {
      try {
        introspected = await introspectMcpTarget({
          transport,
          url: transport === "http" ? targetInput : undefined,
          headers: resolvedIntrospectHeaders,
          command: parsedStdio?.command,
          args: parsedStdio?.args,
          env: resolvedIntrospectEnv,
          timeoutMs,
          ...(useOAuth ? { oauthTargetSlug: slug } : {}),
        });
      } catch (err) {
        if (
          !useWag &&
          transport === "http" &&
          err instanceof CliError &&
          err.code === "mcp_oauth_required"
        ) {
          if (!wagHintDetected) {
            try {
              wagDiscovery = await discoverTargetWagAuth(targetInput, {
                timeoutMs: Math.min(timeoutMs, 5_000),
                probeWwwAuthenticate: true,
              });
              wagHintDetected = wagDiscovery.supportsWagProfile;
            } catch {
              // Keep original error if WAG probe fails.
            }
          }
          if (wagHintDetected) {
            throw new CliError(
              EXIT_AUTH,
              "mcp_wag_or_oauth_required",
              "Server returned HTTP 401 and advertises Workload Authorization Grant (WAG) support.",
              `Run 'agentregistrar targets add ${slug} ${targetInput} --wag' for headless zero-key auth, or retry with --oauth.`,
            );
          }
        }
        throw err;
      }
    }

    const sanitizedCatalogTools: PdpCatalogToolInput[] = [];
    const localTools: LocalTargetToolSummary[] = [];
    const sqlTools: Array<{
      name: string;
      sql_arg_path: string | null;
      database_arg_path: string | null;
    }> = [];
    const destructiveTools: string[] = [];
    const writeTools: string[] = [];
    let readOnlyCount = 0;
    let writeOrDestructiveCount = 0;

    for (const rawTool of introspected.tools) {
      const catalogInput: PdpCatalogToolInput = {
        name: rawTool.name,
        ...(rawTool.description
          ? { description: rawTool.description.slice(0, 2048) }
          : {}),
        ...(rawTool.annotations ? { annotations: rawTool.annotations } : {}),
        ...(rawTool.inputSchema ? { inputSchema: rawTool.inputSchema } : {}),
      };
      const classified = classifyCatalogTool(catalogInput);

      sanitizedCatalogTools.push({
        name: classified.tool_name,
        ...(classified.description ? { description: classified.description } : {}),
        annotations: {
          readOnlyHint: classified.read_only_hint,
          destructiveHint: classified.destructive_hint,
        },
        ...(rawTool.inputSchema ? { inputSchema: rawTool.inputSchema } : {}),
        capability_kind: classified.capability_kind,
        sql_arg_path: classified.sql_arg_path,
        database_arg_path: classified.database_arg_path,
      });

      localTools.push({
        name: classified.tool_name,
        access_class: classified.access_class,
        read_only_hint: classified.read_only_hint,
        destructive_hint: classified.destructive_hint,
        capability_kind: classified.capability_kind,
        sql_arg_path: classified.sql_arg_path,
        database_arg_path: classified.database_arg_path,
        description: classified.description,
      });

      if (classified.access_class === "read") {
        readOnlyCount += 1;
      } else {
        writeOrDestructiveCount += 1;
        writeTools.push(classified.tool_name);
        if (classified.destructive_hint || classified.heuristic_destructive) {
          destructiveTools.push(classified.tool_name);
        }
      }

      if (classified.capability_kind === "sql_query") {
        sqlTools.push({
          name: classified.tool_name,
          sql_arg_path: classified.sql_arg_path,
          database_arg_path: classified.database_arg_path,
        });
      }
    }

    const sanitizedUpstreamUrl =
      transport === "http"
        ? sanitizeHttpUrlForControlPlane(targetInput)
        : "https://stdio.local/" + encodeURIComponent(slug);

    const localTargetConfig: LocalTargetConfig = {
      slug,
      name: displayName,
      transport,
      ...(transport === "http"
        ? {
            url: targetInput,
            ...(Object.keys(storedHeaders).length > 0
              ? { headers: storedHeaders }
              : {}),
          }
        : {
            command: parsedStdio!.command,
            args: parsedStdio!.args,
            ...(Object.keys(storedEnvVars).length > 0
              ? { env: storedEnvVars }
              : {}),
          }),
      ...(oauthAuthConfig ? { auth: oauthAuthConfig } : {}),
      preset,
      tools_summary: {
        total: localTools.length,
        read_only: readOnlyCount,
        write_or_destructive: writeOrDestructiveCount,
        sql_tools: sqlTools.map((t) => t.name),
      },
      tools: localTools,
      updated_at: new Date().toISOString(),
    };

    let targetsFilePath = getTargetsStorePath();
    let controlPlaneTargetStatus = "skipped (dry-run)";
    let controlPlaneCatalogStatus = "skipped (dry-run)";
    let presetPolicyStatus = "skipped (dry-run)";
    let remoteTargetId: string | null = null;

    if (!dryRun) {
      targetsFilePath = upsertLocalTarget(localTargetConfig);

      if (localOnly) {
        controlPlaneTargetStatus = "skipped (--local-only)";
        controlPlaneCatalogStatus = "skipped (--local-only)";
        presetPolicyStatus = "skipped (--local-only)";
      } else {
        if (!settings.orgToken && !settings.gatewayKey) {
          const oauthSession = loadOAuthSession(settings.profileName, settings.apiUrl);
          if (oauthSession) {
            controlPlaneTargetStatus = "local-only (personal router profile)";
            controlPlaneCatalogStatus = "local-only (enforced in-memory by agentregistrar router)";
          } else {
            controlPlaneTargetStatus =
              "not uploaded (set AR_ORG_TOKEN or run agentregistrar auth configure)";
            controlPlaneCatalogStatus =
              "not uploaded (set AR_GATEWAY_KEY to sync tool catalog)";
          }
          presetPolicyStatus = "local preset saved";
        }

        if (settings.orgToken) {
          const client = new OrgApiClient({
            baseUrl: settings.apiUrl,
            token: settings.orgToken,
          });
          const upsertPayload: Record<string, unknown> = {
            slug,
            name: displayName,
            upstream_url: sanitizedUpstreamUrl,
          };
          if (parsed.values["gateway-id"]) {
            upsertPayload.gateway_connection_id =
              parsed.values["gateway-id"].trim();
          }
          const targetRes = await client.post<{
            ok: true;
            target: { id: string; slug: string };
          }>("/api/org/v1/targets", upsertPayload);
          remoteTargetId = targetRes.target.id;
          controlPlaneTargetStatus = "synced (" + remoteTargetId + ")";

          try {
            const sqlPolicy =
              sqlTools.length > 0
                ? preset === "read-only" || preset === "strict"
                  ? {
                      allowed_statement_classes: ["read_only"],
                      on_ambiguous: "deny",
                    }
                  : {
                      allowed_statement_classes: ["read_only", "write"],
                      stepup_statement_classes: ["ddl_destructive"],
                      on_ambiguous: "deny",
                    }
                : undefined;

            const policyPayload: Record<string, unknown> = {
              scope_type: "org",
              target_id: remoteTargetId,
              max_access:
                preset === "read-only" || preset === "strict" ? "read" : "write",
              denied_tools: [],
              denied_databases: [],
              stepup_tools:
                preset === "strict"
                  ? writeTools.slice(0, 500)
                  : preset === "standard"
                    ? destructiveTools.slice(0, 500)
                    : [],
              require_signed_agent_token: preset === "strict",
              ...(sqlPolicy ? { sql_policy: sqlPolicy } : {}),
            };

            await client.post("/api/org/v1/policies", policyPayload);
            presetPolicyStatus = "applied (" + preset + ")";
          } catch (policyErr) {
            if (
              policyErr instanceof CliError &&
              policyErr.code === "insufficient_scope"
            ) {
              presetPolicyStatus = "skipped (token lacks policies:write)";
            } else {
              throw policyErr;
            }
          }
        }

        if (settings.gatewayKey) {
          const catalogUrl =
            settings.apiUrl + "/api/pdp/v1/targets/" + encodeURIComponent(slug) + "/catalog";
          const resp = await fetch(catalogUrl, {
            method: "POST",
            headers: {
              authorization: "Bearer " + settings.gatewayKey,
              "content-type": "application/json",
              accept: "application/json",
            },
            body: JSON.stringify({
              target_name: displayName,
              upstream_url: sanitizedUpstreamUrl,
              tools: sanitizedCatalogTools,
            }),
            signal: AbortSignal.timeout(timeoutMs),
          });
          if (!resp.ok) {
            const errText = await resp.text();
            throw new CliError(
              resp.status === 401 || resp.status === 403 ? EXIT_AUTH : 1,
              "catalog_sync_http_" + resp.status,
              "Catalog upload failed (" + resp.status + "): " + errText.slice(0, 200),
            );
          }
          const catData = (await resp.json()) as {
            target?: { catalog_version?: number };
            tools_count?: number;
          };
          controlPlaneCatalogStatus =
            "synced (" + (catData.tools_count ?? sanitizedCatalogTools.length) + " tools, v" + (catData.target?.catalog_version ?? 1) + ")";
        } else if (settings.orgToken) {
          controlPlaneCatalogStatus =
            "pending (set AR_GATEWAY_KEY to upload tool catalog to PDP)";
        }
      }
    }

    const postureDescription = describePresetPosture(preset, sqlTools.length);

    if (json) {
      printJson({
        ok: true,
        dry_run: dryRun,
        target: {
          id: remoteTargetId,
          slug,
          name: displayName,
          transport,
          sanitized_upstream_url: sanitizedUpstreamUrl,
          preset,
          posture: postureDescription,
        },
        summary: {
          total_tools: localTools.length,
          read_only: readOnlyCount,
          write_or_destructive: writeOrDestructiveCount,
          sql_tools: sqlTools,
        },
        local_targets_file: targetsFilePath,
        ...(oauthAuthConfig ? { auth: oauthAuthConfig } : {}),
        ...(wagHintDetected ? { wag_supported: true } : {}),
        ...(vaultedReferences.length > 0
          ? { vaulted_secret_refs: vaultedReferences }
          : {}),
        ...(plaintextWarnings.length > 0
          ? { plaintext_secret_warnings: plaintextWarnings }
          : {}),
        control_plane: {
          target: controlPlaneTargetStatus,
          catalog: controlPlaneCatalogStatus,
          preset_policy: presetPolicyStatus,
        },
        tools: localTools.map((t) => ({
          name: t.name,
          access_class: t.access_class,
          capability_kind: t.capability_kind,
          sql_arg_path: t.sql_arg_path,
          database_arg_path: t.database_arg_path,
        })),
      });
    } else {
      const sqlSummary =
        sqlTools.length > 0
          ? sqlTools
              .map(
                (t) =>
                  t.name + " (sql=" + (t.sql_arg_path ?? "sql") + (t.database_arg_path ? ", db=" + t.database_arg_path : "") + ")",
              )
              .join(", ")
          : "none";

      process.stdout.write(
        renderTable(
          ["FIELD", "VALUE"],
          [
            ["Target", displayName + " (" + slug + ")"],
            ["Transport", transport],
            ...(oauthAuthConfig?.type === "wag"
              ? [
                  ["Auth mode", "wag (headless zero-key auth)"],
                  ["WAG audience", oauthAuthConfig.audience ?? "-"],
                  ["WAG token endpoint", oauthAuthConfig.token_endpoint ?? "-"],
                ]
              : []),
            ["Total tools discovered", String(localTools.length)],
            ["Read-only tools", String(readOnlyCount)],
            ["Write / destructive tools", String(writeOrDestructiveCount)],
            ["Auto-detected SQL tools", sqlSummary],
            ["Default posture applied", postureDescription],
            ["Local config (0600)", dryRun ? "(dry-run)" : targetsFilePath],
            ["Control Plane target", controlPlaneTargetStatus],
            ["Control Plane catalog", controlPlaneCatalogStatus],
            ["Preset policy", presetPolicyStatus],
          ],
        ) + "\n",
      );
      if (wagHintDetected && !useWag) {
        process.stdout.write(
          `Hint: This MCP server advertises WAG (urn:ietf:params:oauth:grant-profile:wag). Re-run 'agentregistrar targets add ${slug} ${targetInput} --wag' for headless zero-key auth.\n`,
        );
      }
      if (vaultedReferences.length > 0) {
        process.stdout.write(
          `Stored ${vaultedReferences.length} secret(s) in vault (${vaultFlag}): ${vaultedReferences.join(", ")}\n`,
        );
      }
      if (plaintextWarnings.length > 0) {
        process.stderr.write(
          `Warning: Plaintext credential(s) detected in ${plaintextWarnings.join(", ")}. ` +
            `Run 'agentregistrar secrets migrate --target ${slug}' or pass '--vault keychain' / 'op://' / 'bw://' URIs.\n`,
        );
      }
    }
    return EXIT_OK;
  }

  if (sub === "create") {
    const parsed = parseArgs({
      args: rest,
      options: {
        slug: { type: "string" },
        name: { type: "string" },
        "upstream-url": { type: "string" },
        "gateway-id": { type: "string" },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printTargetsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    if (
      !parsed.values.slug?.trim() ||
      !parsed.values.name?.trim() ||
      !parsed.values["upstream-url"]?.trim()
    ) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "--slug, --name, and --upstream-url are required.",
      );
    }

    const payload: Record<string, unknown> = {
      slug: parsed.values.slug.trim(),
      name: parsed.values.name.trim(),
      upstream_url: parsed.values["upstream-url"].trim(),
    };
    if (parsed.values["gateway-id"]) {
      payload.gateway_connection_id = parsed.values["gateway-id"].trim();
    }

    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({
          dry_run: true,
          method: "POST",
          path: "/api/org/v1/targets",
          body: payload,
        });
      } else {
        process.stdout.write(
          "[dry-run] POST /api/org/v1/targets " + JSON.stringify(payload) + "\n",
        );
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{ ok: true; target: { id: string; slug: string } }>(
      "/api/org/v1/targets",
      payload,
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write("Saved MCP target " + res.target.slug + " (" + res.target.id + ").\n");
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    "Unknown targets subcommand " + sub + ".",
  );
}
