import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import {
  DEFAULT_API_URL,
  DEFAULT_PROFILE_NAME,
  getConfigPath,
  loadCliConfig,
  resolveCliSettings,
  saveCliConfig,
} from "../config.js";
import { CliError, EXIT_AUTH, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  deleteOAuthSession,
  getCredentialsStorePath,
  loadCredentialsStore,
  loadOAuthSession,
  saveCliToken,
} from "../local-store.js";
import { maskToken, printJson, renderTable } from "../output.js";

function printAuthHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar auth <subcommand> [options]

Subcommands:
  configure           Save API URL, org token (ar_org_...), or gateway key to a profile
  token               Mint or store a scoped headless CLI token (ar_cli_*) for attest or wag
  status              Show active profile, masked credentials, and optional live check
  profile list        List configured profiles
  profile use <name>  Switch active profile
  profile delete <name> Delete a profile
  logout              Clear credentials from the active profile

Options (configure):
  --profile <name>      Profile name (default: active profile or 'default')
  --api-url <url>       Agent Registrar base URL (default: ${DEFAULT_API_URL})
  --token <ar_org_...>  Org API key (prefer --token-stdin or AR_ORG_TOKEN in CI)
  --token-stdin         Read org API key from stdin
  --gateway-key <key>   Optional gateway key (ar_gw_...)
  --org <slug|id>       Optional default organization label
  --json                Machine-readable JSON output
`);
}

export async function runAuthCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printAuthHelp();
    return EXIT_OK;
  }

  const rest = argv.slice(1);

  if (sub === "configure") {
    const parsed = parseArgs({
      args: rest,
      options: {
        profile: { type: "string" },
        "api-url": { type: "string" },
        token: { type: "string" },
        "token-stdin": { type: "boolean", default: false },
        "gateway-key": { type: "string" },
        org: { type: "string" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });

    if (parsed.values.help) {
      printAuthHelp();
      return EXIT_OK;
    }

    const json = globals.json || parsed.values.json;
    const config = loadCliConfig();
    const profileName =
      parsed.values.profile?.trim() ||
      globals.profile?.trim() ||
      config.active_profile ||
      DEFAULT_PROFILE_NAME;

    let token = parsed.values.token?.trim();
    if (parsed.values["token-stdin"]) {
      token = readFileSync(0, "utf8").trim();
    }

    const existing = config.profiles[profileName] ?? {};
    const nextProfile = {
      ...existing,
      ...(parsed.values["api-url"] || globals.apiUrl
        ? {
            api_url: (parsed.values["api-url"] ?? globals.apiUrl)!
              .trim()
              .replace(/\/+$/, ""),
          }
        : {}),
      ...(token ? { org_token: token } : {}),
      ...(parsed.values["gateway-key"]
        ? { gateway_key: parsed.values["gateway-key"].trim() }
        : {}),
      ...(parsed.values.org ? { org: parsed.values.org.trim() } : {}),
    };

    if (
      !nextProfile.api_url &&
      !nextProfile.org_token &&
      !nextProfile.gateway_key &&
      !nextProfile.org
    ) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "Provide at least one of --token, --token-stdin, --gateway-key, --api-url, or --org.",
      );
    }

    config.active_profile = profileName;
    config.profiles[profileName] = nextProfile;
    const savedPath = saveCliConfig(config);

    if (json) {
      printJson({
        ok: true,
        profile: profileName,
        config_path: savedPath,
        api_url: nextProfile.api_url ?? DEFAULT_API_URL,
        org_token_prefix: maskToken(nextProfile.org_token),
        gateway_key_prefix: maskToken(nextProfile.gateway_key),
        org: nextProfile.org ?? null,
      });
    } else {
      process.stdout.write(
        `Saved profile '${profileName}' to ${savedPath} (mode 0600).\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "status") {
    const parsed = parseArgs({
      args: rest,
      options: {
        verify: { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printAuthHelp();
      return EXIT_OK;
    }

    const json = globals.json || parsed.values.json;
    const settings = resolveCliSettings({
      profile: globals.profile,
      apiUrl: globals.apiUrl,
      orgToken: globals.token,
    });

    let whoami: unknown = null;
    if (parsed.values.verify && settings.orgToken) {
      const client = new OrgApiClient({
        baseUrl: settings.apiUrl,
        token: settings.orgToken,
      });
      whoami = await client.get("/api/org/v1/whoami");
    }

    const oauthSession = loadOAuthSession(settings.profileName, settings.apiUrl);
    const oauthStatus = oauthSession
      ? `authenticated (${maskToken(oauthSession.access_token)})`
      : "unconfigured";

    const statusPayload = {
      config_path: getConfigPath(),
      profile: settings.profileName,
      api_url: settings.apiUrl,
      default_agent_id: settings.defaultAgentId ?? null,
      oauth_session: oauthStatus,
      org_token: maskToken(settings.orgToken),
      gateway_key: maskToken(settings.gatewayKey),
      org: settings.org ?? null,
      ...(whoami ? { verified: true, whoami } : {}),
    };

    if (json) {
      printJson(statusPayload);
    } else {
      process.stdout.write(
        [
          `Profile:       ${statusPayload.profile}`,
          `Config:        ${statusPayload.config_path}`,
          `API URL:       ${statusPayload.api_url}`,
          `Default Agent: ${statusPayload.default_agent_id ?? "(not set)"}`,
          `OAuth Session: ${statusPayload.oauth_session}`,
          `Org Token:     ${statusPayload.org_token}`,
          `Gateway Key:   ${statusPayload.gateway_key}`,
          `Org Label:     ${statusPayload.org ?? "(not set)"}`,
          ...(whoami ? ["Live check:    OK"] : []),
        ].join("\n") + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "token") {
    if (rest[0] === "list") {
      const store = loadCredentialsStore();
      const entries = Object.values(store.cli_tokens).map((e) => ({
        agent_id: e.agent_id,
        scope: e.scope,
        api_url: e.api_url,
        token: maskToken(e.token),
        expires_at: e.expires_at ?? null,
        created_at: e.created_at,
      }));
      if (globals.json || rest.includes("--json")) {
        printJson({ credentials_path: getCredentialsStorePath(), tokens: entries });
      } else if (entries.length === 0) {
        process.stdout.write("No CLI tokens stored.\n");
      } else {
        process.stdout.write(
          renderTable(
            ["AGENT_ID", "SCOPE", "TOKEN", "EXPIRES_AT", "API_URL"],
            entries.map((e) => [e.agent_id, e.scope, e.token, e.expires_at ?? "-", e.api_url]),
          ) + "\n",
        );
      }
      return EXIT_OK;
    }
    const parsed = parseArgs({
      args: rest,
      options: {
        scope: { type: "string", default: "attest" },
        agent: { type: "string" },
        ttl: { type: "string" },
        token: { type: "string" },
        "token-stdin": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      process.stdout.write(
        "Usage: agentregistrar auth token --scope <attest|wag> --agent <id> [--ttl <sec>] [--token <ar_cli_...>] [--token-stdin] [--json]\n",
      );
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const agentId = parsed.values.agent?.trim() || process.env.AR_AGENT_ID?.trim();
    if (!agentId) {
      throw new CliError(EXIT_USAGE, "missing_agent_id", "--agent <id> is required.");
    }
    const scope = parsed.values.scope.trim() || "attest";
    if (scope !== "attest" && scope !== "wag") {
      throw new CliError(
        EXIT_USAGE,
        "invalid_scope",
        `Invalid --scope '${scope}'. Expected 'attest' or 'wag'.`,
      );
    }
    const settings = resolveCliSettings({
      profile: globals.profile,
      apiUrl: globals.apiUrl,
      orgToken: globals.token,
    });
    let mintedToken = parsed.values.token?.trim();
    if (parsed.values["token-stdin"]) {
      mintedToken = readFileSync(0, "utf8").trim();
    }
    let expiresAt: string | null = null;
    if (!mintedToken) {
      const client = OrgApiClient.fromGlobals(globals);
      const ttlSeconds = parsed.values.ttl ? Number(parsed.values.ttl) : undefined;
      const payload = {
        agent_id: agentId,
        scope,
        ...(ttlSeconds && Number.isFinite(ttlSeconds) ? { ttl_seconds: ttlSeconds } : {}),
      };
      let mintRes: { token?: string; cli_token?: string; expires_at?: string | null };
      try {
        mintRes = await client.post(
          "/api/org/v1/agents/" + encodeURIComponent(agentId) + "/cli-tokens",
          payload,
        );
      } catch (err) {
        if (err instanceof CliError && err.exitCode === 4) {
          mintRes = await client.post("/api/org/v1/cli-tokens", payload);
        } else {
          throw err;
        }
      }
      mintedToken = (mintRes.token ?? mintRes.cli_token ?? "").trim();
      expiresAt = mintRes.expires_at ?? null;
      if (!mintedToken) {
        throw new CliError(EXIT_AUTH, "missing_minted_token", "Server response did not include a CLI token.");
      }
    }
    const savedPath = saveCliToken({
      token: mintedToken,
      scope,
      agent_id: agentId,
      api_url: settings.apiUrl,
      expires_at: expiresAt,
      created_at: new Date().toISOString(),
    });
    if (json) {
      printJson({
        ok: true,
        agent_id: agentId,
        scope,
        token_prefix: maskToken(mintedToken),
        expires_at: expiresAt,
        credentials_path: savedPath,
      });
    } else {
      process.stdout.write(
        "Saved scoped token (" + maskToken(mintedToken) + ", scope=" + scope + ", agent=" + agentId + ") to " + savedPath + " (mode 0600).\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "logout") {
    const config = loadCliConfig();
    const profileName = globals.profile?.trim() || config.active_profile;
    if (config.profiles[profileName]) {
      delete config.profiles[profileName].org_token;
      delete config.profiles[profileName].gateway_key;
      saveCliConfig(config);
    }
    deleteOAuthSession(profileName);
    if (globals.json) {
      printJson({ ok: true, profile: profileName, logged_out: true });
    } else {
      process.stdout.write(`Cleared credentials for profile '${profileName}'.\n`);
    }
    return EXIT_OK;
  }

  if (sub === "profile") {
    const action = rest[0];
    const target = rest[1]?.trim();
    const config = loadCliConfig();

    if (!action || action === "list") {
      const entries = Object.entries(config.profiles).map(([name, prof]) => ({
        name,
        active: name === config.active_profile,
        api_url: prof.api_url ?? DEFAULT_API_URL,
        org_token: maskToken(prof.org_token),
        gateway_key: maskToken(prof.gateway_key),
      }));
      if (globals.json) {
        printJson({ active_profile: config.active_profile, profiles: entries });
      } else if (entries.length === 0) {
        process.stdout.write("No profiles configured.\n");
      } else {
        process.stdout.write(
          `${renderTable(
            ["ACTIVE", "PROFILE", "API_URL", "ORG_TOKEN", "GATEWAY_KEY"],
            entries.map((e) => [
              e.active ? "*" : "",
              e.name,
              e.api_url,
              e.org_token,
              e.gateway_key,
            ]),
          )}\n`,
        );
      }
      return EXIT_OK;
    }

    if (action === "use") {
      if (!target) {
        throw new CliError(EXIT_USAGE, "missing_profile", "Profile name is required.");
      }
      if (!config.profiles[target]) {
        throw new CliError(
          EXIT_USAGE,
          "profile_not_found",
          `Profile '${target}' does not exist.`,
        );
      }
      config.active_profile = target;
      saveCliConfig(config);
      if (globals.json) {
        printJson({ ok: true, active_profile: target });
      } else {
        process.stdout.write(`Switched active profile to '${target}'.\n`);
      }
      return EXIT_OK;
    }

    if (action === "delete") {
      if (!target) {
        throw new CliError(EXIT_USAGE, "missing_profile", "Profile name is required.");
      }
      delete config.profiles[target];
      if (config.active_profile === target) {
        config.active_profile =
          Object.keys(config.profiles)[0] ?? DEFAULT_PROFILE_NAME;
      }
      saveCliConfig(config);
      if (globals.json) {
        printJson({ ok: true, deleted: target, active_profile: config.active_profile });
      } else {
        process.stdout.write(`Deleted profile '${target}'.\n`);
      }
      return EXIT_OK;
    }

    throw new CliError(
      EXIT_USAGE,
      "unknown_subcommand",
      `Unknown profile action '${action}'.`,
    );
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown auth subcommand '${sub}'.`,
    "Run 'agentregistrar auth --help' for usage.",
  );
}
