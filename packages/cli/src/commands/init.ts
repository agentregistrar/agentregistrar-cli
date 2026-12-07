import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import {
  DEFAULT_API_URL,
  DEFAULT_PROFILE_NAME,
  loadCliConfig,
  resolveCliSettings,
  saveCliConfig,
} from "../config.js";
import { CliError, EXIT_AUTH, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { saveCliToken, saveOAuthSession } from "../local-store.js";
import { maskToken, printJson } from "../output.js";

function printInitHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar init [options]",
    "",
    "Description:",
    "  Sign in with GitHub or Google (OAuth 2.1 DCR + PKCE) to provision your agent,",
    "  guarded inbox, and local router profile, or bootstrap non-interactively with",
    "  --org-token / --gateway-key.",
    "",
    "Options:",
    "  --no-browser             Do not automatically open the browser",
    "  --org-token <ar_org_..>  Non-interactive org API key bootstrap",
    "  --gateway-key <ar_gw_..> Non-interactive gateway sync key bootstrap",
    "  --org <slug>             Optional organization label",
    "  --agent <agt_...>        Default agent ID for router, sync, and attest",
    "  --timeout <seconds>      Interactive login timeout in seconds (default: 180)",
    "  --json                   Machine-readable JSON output",
    "  -h, --help               Show help",
  ].join("\n") + "\n");
}

function renderCallbackHtml(params: { ok: boolean; title: string; message: string }): string {
  const dotColor = params.ok ? "#3ee082" : "#e56464";
  return [
    "<!doctype html>",
    "<html lang=\"en\">",
    "<head>",
    "<meta charset=\"utf-8\">",
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
    `<title>${params.title}</title>`,
    "<style>",
    "html,body{margin:0;padding:0;height:100%;background:#050607;color:#f4f6f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;}",
    "body{display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box;}",
    ".card{max-width:480px;width:100%;background:#090a0c;border:1px solid #1e242c;border-radius:2px;padding:28px 24px;}",
    ".row{display:flex;align-items:center;gap:12px;margin-bottom:10px;}",
    `.dot{width:10px;height:10px;background:${dotColor};flex:0 0 10px;}`,
    "h1{margin:0;font-size:16px;font-weight:600;letter-spacing:-0.01em;}",
    "p{margin:0;color:#b8c1cc;font-size:14px;line-height:1.5;}",
    "</style>",
    "</head>",
    "<body>",
    "<main class=\"card\">",
    "<div class=\"row\">",
    "<span class=\"dot\" aria-hidden=\"true\"></span>",
    `<h1>${params.title}</h1>`,
    "</div>",
    `<p>${params.message}</p>`,
    "</main>",
    "</body>",
    "</html>",
  ].join("");
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function shouldSkipBrowserLaunch(noBrowserFlag: boolean): boolean {
  if (noBrowserFlag) return true;
  if (process.env.CI === "true" || process.env.CI === "1") return true;
  if (process.platform === "linux") {
    const hasDisplay = Boolean(process.env.DISPLAY?.trim() || process.env.WAYLAND_DISPLAY?.trim());
    const isWsl = Boolean(process.env.WSL_DISTRO_NAME?.trim() || process.env.WSL_INTEROP?.trim());
    if (!hasDisplay && !isWsl) {
      return true;
    }
  }
  return false;
}

function tryOpenBrowser(url: string): void {
  try {
    let cmd: string;
    let args: string[];
    if (process.platform === "darwin") {
      cmd = "open";
      args = [url];
    } else if (process.platform === "win32") {
      cmd = "cmd";
      args = ["/c", "start", "", url];
    } else {
      cmd = "xdg-open";
      args = [url];
    }
    const child = spawn(cmd, args, {
      stdio: "ignore",
      detached: true,
    });
    child.on("error", () => {
      // Headless or missing browser opener: user already has URL printed.
    });
    child.unref();
  } catch {
    // Ignore spawn errors cleanly on headless VMs.
  }
}

interface SessionBootstrap {
  human: {
    id: string | null;
    email: string | null;
    plan: string;
    email_verified: boolean;
    master_tos_signed: boolean;
  };
  agent: {
    id: string | null;
    name: string | null;
    email_address: string | null;
  } | null;
}

function parseMcpToolCallBody(rawText: string, contentType: string): unknown {
  if (contentType.includes("text/event-stream") || rawText.startsWith("event:") || rawText.startsWith("data:")) {
    const lines = rawText.split(/\r?\n/);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      const line = lines[i]!.trim();
      if (line.startsWith("data:")) {
        const jsonPart = line.slice("data:".length).trim();
        if (jsonPart && jsonPart !== "[DONE]") {
          try {
            return JSON.parse(jsonPart);
          } catch {
            // Try earlier data frame.
          }
        }
      }
    }
    return null;
  }
  try {
    return JSON.parse(rawText);
  } catch {
    return null;
  }
}

async function fetchSessionBootstrap(apiUrl: string, accessToken: string): Promise<SessionBootstrap> {
  const sessionResp = await fetch(apiUrl + "/api/cli/v1/session", {
    method: "GET",
    headers: {
      authorization: "Bearer " + accessToken,
      accept: "application/json",
    },
    signal: AbortSignal.timeout(15_000),
  });

  if (sessionResp.ok) {
    const data = (await sessionResp.json()) as {
      human?: {
        id?: string;
        email?: string;
        plan?: string;
        plan_key?: string;
        email_verified?: boolean;
        email_verified_at?: string | null;
        master_tos_signed?: boolean;
      };
      agent?: {
        id?: string;
        name?: string;
        email_address?: string;
        email?: string;
      } | null;
    };
    const human = data.human ?? {};
    const agent = data.agent ?? null;
    const rawPlan = human.plan_key ?? human.plan;
    return {
      human: {
        id: typeof human.id === "string" ? human.id : null,
        email: typeof human.email === "string" ? human.email : null,
        plan: typeof rawPlan === "string" && rawPlan.trim() ? rawPlan.trim() : "free",
        email_verified:
          typeof human.email_verified === "boolean"
            ? human.email_verified
            : Boolean(human.email_verified_at),
        master_tos_signed:
          typeof human.master_tos_signed === "boolean" ? human.master_tos_signed : false,
      },
      agent: agent
        ? {
            id: typeof agent.id === "string" ? agent.id : null,
            name: typeof agent.name === "string" ? agent.name : null,
            email_address:
              typeof agent.email_address === "string"
                ? agent.email_address
                : typeof agent.email === "string"
                  ? agent.email
                  : null,
          }
        : null,
    };
  }

  if (sessionResp.status !== 404) {
    const errText = await sessionResp.text().catch(() => "");
    throw new CliError(
      sessionResp.status === 401 || sessionResp.status === 403 ? EXIT_AUTH : EXIT_ERROR,
      "session_bootstrap_failed",
      `Failed to fetch CLI session bootstrap (HTTP ${sessionResp.status})${errText ? ": " + errText.slice(0, 160) : ""}`,
    );
  }

  // Fallback for older servers without /api/cli/v1/session: call MCP identity_whoami.
  const mcpResp = await fetch(apiUrl + "/mcp", {
    method: "POST",
    headers: {
      authorization: "Bearer " + accessToken,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "identity_whoami",
        arguments: {},
      },
    }),
    signal: AbortSignal.timeout(15_000),
  });

  if (!mcpResp.ok) {
    const errText = await mcpResp.text().catch(() => "");
    throw new CliError(
      mcpResp.status === 401 || mcpResp.status === 403 ? EXIT_AUTH : EXIT_ERROR,
      "session_bootstrap_failed",
      `Failed to resolve session via /mcp identity_whoami (HTTP ${mcpResp.status})${errText ? ": " + errText.slice(0, 160) : ""}`,
    );
  }

  const rawText = await mcpResp.text();
  const contentType = (mcpResp.headers.get("content-type") ?? "").toLowerCase();
  const rpcPayload = parseMcpToolCallBody(rawText, contentType) as {
    result?: {
      structuredContent?: unknown;
      content?: Array<{ type?: string; text?: string }>;
    };
  } | null;

  let whoamiObj: Record<string, unknown> | null = null;
  if (rpcPayload?.result?.structuredContent && typeof rpcPayload.result.structuredContent === "object") {
    whoamiObj = rpcPayload.result.structuredContent as Record<string, unknown>;
  } else if (Array.isArray(rpcPayload?.result?.content)) {
    const textPart = rpcPayload.result.content.find(
      (item) => item?.type === "text" && typeof item.text === "string",
    );
    if (textPart?.text) {
      try {
        whoamiObj = JSON.parse(textPart.text) as Record<string, unknown>;
      } catch {
        whoamiObj = null;
      }
    }
  }

  const humanObj =
    whoamiObj?.human && typeof whoamiObj.human === "object"
      ? (whoamiObj.human as Record<string, unknown>)
      : {};
  const agentObj =
    whoamiObj?.agent && typeof whoamiObj.agent === "object"
      ? (whoamiObj.agent as Record<string, unknown>)
      : null;

  return {
    human: {
      id: typeof humanObj.id === "string" ? humanObj.id : null,
      email: typeof humanObj.email === "string" ? humanObj.email : null,
      plan: typeof humanObj.plan === "string" && humanObj.plan.trim() ? humanObj.plan.trim() : "free",
      email_verified: Boolean(humanObj.verified ?? humanObj.email_verified),
      master_tos_signed: Boolean(humanObj.master_tos_signed),
    },
    agent: agentObj
      ? {
          id: typeof agentObj.id === "string" ? agentObj.id : null,
          name: typeof agentObj.name === "string" ? agentObj.name : null,
          email_address:
            typeof agentObj.email_address === "string"
              ? agentObj.email_address
              : typeof agentObj.email === "string"
                ? agentObj.email
                : null,
        }
      : null,
  };
}

function parsePastedCallbackLine(
  line: string,
  expectedState: string,
): { code?: string; error?: string; errorDescription?: string; stateMismatch?: boolean } | null {
  const trimmed = line.trim();
  if (!trimmed || !trimmed.includes("code=")) {
    if (!trimmed.includes("error=")) {
      return null;
    }
  }
  let searchParams: URLSearchParams | null = null;
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      searchParams = new URL(trimmed).searchParams;
    } else if (trimmed.startsWith("/")) {
      searchParams = new URL("http://127.0.0.1" + trimmed).searchParams;
    } else {
      const qIdx = trimmed.indexOf("?");
      searchParams = new URLSearchParams(qIdx >= 0 ? trimmed.slice(qIdx + 1) : trimmed);
    }
  } catch {
    return null;
  }

  const pastedState = searchParams.get("state")?.trim();
  if (pastedState && pastedState !== expectedState) {
    return { stateMismatch: true };
  }

  const code = searchParams.get("code")?.trim();
  const err = searchParams.get("error")?.trim();
  const errDesc = searchParams.get("error_description")?.trim();
  if (err) {
    return { error: err, errorDescription: errDesc };
  }
  if (code) {
    return { code };
  }
  return null;
}

export async function runInitCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      "no-browser": { type: "boolean", default: false },
      "org-token": { type: "string" },
      "gateway-key": { type: "string" },
      org: { type: "string" },
      agent: { type: "string" },
      timeout: { type: "string", default: "180" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsed.values.help) {
    printInitHelp();
    return EXIT_OK;
  }

  const json = globals.json || parsed.values.json;
  const config = loadCliConfig();
  const profileName =
    globals.profile?.trim() ||
    process.env.AR_PROFILE?.trim() ||
    config.active_profile ||
    DEFAULT_PROFILE_NAME;
  const settings = resolveCliSettings({
    profile: profileName,
    apiUrl: globals.apiUrl,
  });
  const apiUrl = settings.apiUrl || DEFAULT_API_URL;

  const orgToken = parsed.values["org-token"]?.trim();
  const gatewayKey = parsed.values["gateway-key"]?.trim();
  const orgFlag = parsed.values.org?.trim();
  const agentFlag = parsed.values.agent?.trim();

  // Mode 1: Non-interactive Org / Gateway Token Bootstrap
  if (orgToken || gatewayKey) {
    let whoami: {
      org?: { id: string; slug: string; name: string; policy_version?: number };
      api_key?: { id: string; name: string; prefix: string; scopes: string[] };
    } | null = null;
    let resolvedAgentId = agentFlag;
    let resolvedAgentEmail: string | undefined;

    if (orgToken) {
      const client = new OrgApiClient({ baseUrl: apiUrl, token: orgToken });
      whoami = await client.get<{
        org: { id: string; slug: string; name: string; policy_version?: number };
        api_key: { id: string; name: string; prefix: string; scopes: string[] };
      }>("/api/org/v1/whoami");

      if (!resolvedAgentId) {
        try {
          const agentsRes = await client.get<{
            agents: Array<{
              id: string;
              status: string;
              email_address?: string;
              custom_email_address?: string | null;
            }>;
          }>("/api/org/v1/agents");
          const firstActive = agentsRes.agents.find((a) => a.status === "active");
          if (firstActive) {
            resolvedAgentId = firstActive.id;
            resolvedAgentEmail = firstActive.custom_email_address ?? firstActive.email_address;
          }
        } catch (err) {
          // Non-fatal if token lacks agents:read scope.
          if (!(err instanceof CliError && err.exitCode === EXIT_AUTH)) {
            throw err;
          }
        }
      }
    }

    const existing = config.profiles[profileName] ?? {};
    const orgSlug = orgFlag || whoami?.org?.slug || existing.org;
    config.active_profile = profileName;
    config.profiles[profileName] = {
      ...existing,
      api_url: apiUrl,
      ...(orgToken ? { org_token: orgToken } : {}),
      ...(gatewayKey ? { gateway_key: gatewayKey } : {}),
      ...(orgSlug ? { org: orgSlug } : {}),
      ...(resolvedAgentId ? { default_agent_id: resolvedAgentId } : {}),
      ...(resolvedAgentEmail ? { agent_email: resolvedAgentEmail } : {}),
    };
    const configPath = saveCliConfig(config);

    if (json) {
      printJson({
        ok: true,
        mode: "token_bootstrap",
        profile: profileName,
        api_url: apiUrl,
        config_path: configPath,
        org: whoami?.org ?? (orgSlug ? { slug: orgSlug } : null),
        org_token_prefix: maskToken(orgToken),
        gateway_key_prefix: maskToken(gatewayKey),
        default_agent_id: resolvedAgentId ?? null,
      });
    } else {
      process.stdout.write(
        [
          `Initialized profile '${profileName}' (${configPath}, mode 0600).`,
          ...(whoami?.org ? [`Organization:  ${whoami.org.name} (${whoami.org.slug})`] : []),
          ...(orgToken ? [`Org Token:     ${maskToken(orgToken)}`] : []),
          ...(gatewayKey ? [`Gateway Key:   ${maskToken(gatewayKey)}`] : []),
          ...(resolvedAgentId ? [`Default Agent: ${resolvedAgentId}`] : []),
          "",
          "Next steps:",
          "  agentregistrar targets add <name> --stdio \"<command>\"",
          "  agentregistrar sync --client cursor",
          "  agentregistrar router --stdio",
        ].join("\n") + "\n",
      );
    }
    return EXIT_OK;
  }

  // Mode 2: Interactive OAuth 2.1 DCR + PKCE (S256)
  const parsedTimeout = Number(parsed.values.timeout);
  if (!Number.isFinite(parsedTimeout) || parsedTimeout <= 0) {
    throw new CliError(EXIT_USAGE, "invalid_timeout", "--timeout must be a positive number of seconds.");
  }
  const timeoutSeconds = Math.min(1800, Math.max(10, parsedTimeout));

  const state = randomBytes(16).toString("hex");
  const codeVerifier = randomBytes(32).toString("base64url");
  const codeChallenge = createHash("sha256").update(codeVerifier).digest("base64url");

  let resolveCode!: (code: string) => void;
  let rejectCode!: (err: Error) => void;
  const codePromise = new Promise<string>((res, rej) => {
    resolveCode = res;
    rejectCode = rej;
  });

  let settled = false;
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    if (reqUrl.pathname !== "/callback") {
      res.writeHead(reqUrl.pathname === "/favicon.ico" ? 204 : 404);
      res.end();
      return;
    }

    const reqState = reqUrl.searchParams.get("state")?.trim() ?? "";
    const reqCode = reqUrl.searchParams.get("code")?.trim() ?? "";
    const reqErr = reqUrl.searchParams.get("error")?.trim() ?? "";
    const reqErrDesc = reqUrl.searchParams.get("error_description")?.trim() ?? "";

    if (reqState !== state) {
      const html = renderCallbackHtml({
        ok: false,
        title: "Invalid OAuth state",
        message: "State mismatch. Please close this tab and retry agentregistrar init in your terminal.",
      });
      res.writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(html);
      return;
    }

    if (reqErr) {
      const msg = reqErrDesc || reqErr;
      const html = renderCallbackHtml({
        ok: false,
        title: "Sign-in cancelled or failed",
        message: escapeHtml(msg),
      });
      res.writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(html);
      if (!settled) {
        settled = true;
        rejectCode(new CliError(EXIT_AUTH, "oauth_" + reqErr, msg));
      }
      return;
    }

    if (!reqCode) {
      const html = renderCallbackHtml({
        ok: false,
        title: "Missing authorization code",
        message: "Callback did not include an authorization code.",
      });
      res.writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(html);
      return;
    }

    const html = renderCallbackHtml({
      ok: true,
      title: "Agent Registrar CLI connected",
      message: "Agent Registrar CLI connected. You can close this tab and return to your terminal.",
    });
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(html);
    if (!settled) {
      settled = true;
      resolveCode(reqCode);
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const addr = server.address();
  if (!addr || typeof addr === "string") {
    server.close();
    throw new CliError(EXIT_ERROR, "loopback_bind_failed", "Failed to bind local OAuth callback server.");
  }

  const redirectUri = `http://127.0.0.1:${addr.port}/callback`;

  let clientId: string;
  try {
    const regResp = await fetch(apiUrl + "/api/oauth/register", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({
        client_name: "Agent Registrar CLI",
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      }),
      signal: AbortSignal.timeout(15_000),
    });

    if (!regResp.ok) {
      const errText = await regResp.text().catch(() => "");
      throw new CliError(
        EXIT_ERROR,
        "oauth_dcr_failed",
        `Dynamic client registration failed (HTTP ${regResp.status})${errText ? ": " + errText.slice(0, 160) : ""}`,
      );
    }

    const regJson = (await regResp.json()) as { client_id?: unknown };
    if (typeof regJson.client_id !== "string" || !regJson.client_id.trim()) {
      throw new CliError(EXIT_ERROR, "oauth_dcr_failed", "OAuth registration response omitted client_id.");
    }
    clientId = regJson.client_id.trim();
  } catch (err) {
    server.close();
    server.closeAllConnections?.();
    throw err;
  }

  const authorizeUrl =
    `${apiUrl}/oauth/authorize?response_type=code` +
    `&client_id=${encodeURIComponent(clientId)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&code_challenge=${encodeURIComponent(codeChallenge)}` +
    `&code_challenge_method=S256` +
    `&state=${encodeURIComponent(state)}` +
    `&scope=${encodeURIComponent("mcp:tools tos:accept signup:free_tier")}`;

  const urlOut = json ? process.stderr : process.stdout;
  urlOut.write(`Open this URL in your browser to sign in:\n  ${authorizeUrl}\n`);
  if (!shouldSkipBrowserLaunch(parsed.values["no-browser"])) {
    tryOpenBrowser(authorizeUrl);
  }

  let rl: ReturnType<typeof createInterface> | null = null;
  let timer: NodeJS.Timeout | null = null;

  if (process.stdin.isTTY && !json) {
    process.stdout.write(
      "If signing in from another machine, paste the localhost callback URL here and press Enter:\n",
    );
    rl = createInterface({ input: process.stdin });
    rl.on("line", (line) => {
      if (settled) return;
      const parsedLine = parsePastedCallbackLine(line, state);
      if (!parsedLine) return;
      if (parsedLine.stateMismatch) {
        process.stderr.write("State mismatch on pasted URL. Please paste the callback URL from this session.\n");
        return;
      }
      if (parsedLine.error) {
        settled = true;
        rejectCode(
          new CliError(
            EXIT_AUTH,
            "oauth_" + parsedLine.error,
            parsedLine.errorDescription || parsedLine.error,
          ),
        );
        return;
      }
      if (parsedLine.code) {
        settled = true;
        resolveCode(parsedLine.code);
      }
    });
  }

  let authCode: string;
  try {
    timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        rejectCode(
          new CliError(
            EXIT_AUTH,
            "oauth_timeout",
            `Timed out waiting for OAuth callback after ${timeoutSeconds}s.`,
            "Re-run agentregistrar init or pass --timeout <seconds>.",
          ),
        );
      }
    }, timeoutSeconds * 1000);
    timer.unref();
    authCode = await codePromise;
  } finally {
    if (timer) clearTimeout(timer);
    if (rl) {
      rl.close();
      process.stdin.pause();
    }
    server.close();
    server.closeAllConnections?.();
  }

  // Exchange authorization code for tokens
  const tokenResp = await fetch(apiUrl + "/api/oauth/token", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: authCode,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: codeVerifier,
    }).toString(),
    signal: AbortSignal.timeout(15_000),
  });

  if (!tokenResp.ok) {
    const errText = await tokenResp.text().catch(() => "");
    throw new CliError(
      tokenResp.status === 401 || tokenResp.status === 403 ? EXIT_AUTH : EXIT_ERROR,
      "oauth_token_exchange_failed",
      `OAuth token exchange failed (HTTP ${tokenResp.status})${errText ? ": " + errText.slice(0, 160) : ""}`,
    );
  }

  const tokenJson = (await tokenResp.json()) as {
    access_token?: unknown;
    refresh_token?: unknown;
    expires_in?: unknown;
  };
  const accessToken =
    typeof tokenJson.access_token === "string" ? tokenJson.access_token.trim() : "";
  if (!accessToken) {
    throw new CliError(EXIT_AUTH, "missing_access_token", "OAuth token response omitted access_token.");
  }
  const refreshToken =
    typeof tokenJson.refresh_token === "string" && tokenJson.refresh_token.trim()
      ? tokenJson.refresh_token.trim()
      : null;
  const expiresInSec =
    typeof tokenJson.expires_in === "number" && Number.isFinite(tokenJson.expires_in)
      ? tokenJson.expires_in
      : null;
  const nowIso = new Date().toISOString();
  const expiresAt =
    expiresInSec !== null ? new Date(Date.now() + expiresInSec * 1000).toISOString() : null;

  // Bootstrap human + agent metadata
  const sessionInfo = await fetchSessionBootstrap(apiUrl, accessToken);
  const effectiveAgentId = agentFlag || sessionInfo.agent?.id || null;
  const effectiveAgentEmail = sessionInfo.agent?.email_address || null;

  const existingProfile = config.profiles[profileName] ?? {};
  config.active_profile = profileName;
  config.profiles[profileName] = {
    ...existingProfile,
    api_url: apiUrl,
    ...(orgFlag ? { org: orgFlag } : {}),
    ...(effectiveAgentId ? { default_agent_id: effectiveAgentId } : {}),
    ...(effectiveAgentEmail ? { agent_email: effectiveAgentEmail } : {}),
  };
  const configPath = saveCliConfig(config);

  const credentialsPath = saveOAuthSession({
    profile: profileName,
    api_url: apiUrl,
    client_id: clientId,
    access_token: accessToken,
    refresh_token: refreshToken,
    human_id: sessionInfo.human.id,
    agent_id: effectiveAgentId,
    expires_at: expiresAt,
    updated_at: nowIso,
  });

  if (effectiveAgentId) {
    saveCliToken({
      token: accessToken,
      scope: "attest",
      agent_id: effectiveAgentId,
      api_url: apiUrl,
      expires_at: expiresAt,
      created_at: nowIso,
    });
  }

  const progressiveNote =
    !sessionInfo.human.email_verified || !sessionInfo.human.master_tos_signed
      ? "Progressive onboarding active (email verification and delegation terms requested only on external actions)"
      : null;

  if (json) {
    printJson({
      ok: true,
      mode: "oauth_pkce",
      profile: profileName,
      api_url: apiUrl,
      config_path: configPath,
      credentials_path: credentialsPath,
      human: {
        id: sessionInfo.human.id,
        email: sessionInfo.human.email,
        plan: sessionInfo.human.plan,
        email_verified: sessionInfo.human.email_verified,
        master_tos_signed: sessionInfo.human.master_tos_signed,
      },
      agent: {
        id: effectiveAgentId,
        name: sessionInfo.agent?.name ?? null,
        email_address: effectiveAgentEmail,
      },
      token_prefix: maskToken(accessToken),
      expires_at: expiresAt,
      ...(progressiveNote ? { trust_tier_note: progressiveNote } : {}),
      next_steps: [
        "agentregistrar targets add <name> --stdio \"<command>\"",
        "agentregistrar sync --client cursor",
        "agentregistrar router --stdio",
      ],
    });
  } else {
    const lines = [
      "",
      `Signed in as ${sessionInfo.human.email ?? "(authenticated user)"} (plan: ${sessionInfo.human.plan})`,
      ...(effectiveAgentId ? [`Agent ID:      ${effectiveAgentId}`] : []),
      ...(sessionInfo.agent?.name ? [`Agent Name:    ${sessionInfo.agent.name}`] : []),
      ...(effectiveAgentEmail ? [`Guarded Inbox: ${effectiveAgentEmail}`] : []),
      `Profile:       ${profileName} (${configPath})`,
      `Credentials:   ${credentialsPath} (mode 0600)`,
      ...(progressiveNote ? [`Trust Tier:    ${progressiveNote}`] : []),
      "",
      "Next steps:",
      "  agentregistrar targets add <name> --stdio \"<command>\"",
      "  agentregistrar sync --client cursor",
      "  agentregistrar router --stdio",
    ];
    process.stdout.write(lines.join("\n") + "\n");
  }

  return EXIT_OK;
}
