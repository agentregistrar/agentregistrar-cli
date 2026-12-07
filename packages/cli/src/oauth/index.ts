import { spawn } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { auth, UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { OAuthClientInformationMixed } from "@modelcontextprotocol/sdk/shared/auth.js";
import { CliError, EXIT_AUTH, EXIT_ERROR } from "../exit-codes.js";
import {
  resolveVaultUri,
  storeKeychainSecret,
} from "../vault/index.js";
import {
  AgentRegistrarOAuthProvider,
  UpstreamReauthRequiredError,
  type CreateUpstreamOAuthProviderOptions,
  type OAuthTokenSecretBackend,
} from "./provider.js";
import {
  deleteUpstreamOAuthRecord,
  getUpstreamOAuthPath,
  hasUpstreamOAuthTokens,
  loadUpstreamOAuthRecord,
  saveUpstreamOAuthRecord,
  type StoredUpstreamOAuthRecord,
} from "./store.js";

export {
  AgentRegistrarOAuthProvider,
  UpstreamReauthRequiredError,
  deleteUpstreamOAuthRecord,
  getUpstreamOAuthPath,
  hasUpstreamOAuthTokens,
  loadUpstreamOAuthRecord,
  saveUpstreamOAuthRecord,
  type CreateUpstreamOAuthProviderOptions,
  type OAuthTokenSecretBackend,
  type StoredUpstreamOAuthRecord,
};

export interface AuthenticateMcpOAuthOptions {
  targetSlug: string;
  serverUrl: string;
  scopes?: string[];
  clientMetadataUrl?: string;
  noBrowser?: boolean;
  timeoutSeconds?: number;
  forceReauth?: boolean;
  tokenSecretBackend?: OAuthTokenSecretBackend;
  onAuthorizationUrl?: (url: string) => void;
}

export interface AuthenticateMcpOAuthResult {
  ok: true;
  target_slug: string;
  server_url: string;
  issuer: string | null;
  client_id: string | null;
  scope: string | null;
  has_refresh_token: boolean;
  tokens_secret_ref: string | null;
  storage_path: string;
}

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function extractCachedLoopbackPort(
  clientInfo: OAuthClientInformationMixed | undefined,
): number | null {
  if (!clientInfo || !("redirect_uris" in clientInfo) || !Array.isArray(clientInfo.redirect_uris)) {
    return null;
  }
  for (const rawUri of clientInfo.redirect_uris) {
    if (typeof rawUri !== "string") continue;
    try {
      const parsed = new URL(rawUri);
      if (
        parsed.protocol === "http:" &&
        parsed.hostname === "127.0.0.1" &&
        parsed.pathname === "/callback"
      ) {
        const port = Number(parsed.port);
        if (Number.isInteger(port) && port >= 1 && port <= 65535) {
          return port;
        }
      }
    } catch {
      // Ignore malformed redirect URIs.
    }
  }
  return null;
}

function doesClientInfoMatchRedirectUri(
  clientInfo: OAuthClientInformationMixed,
  redirectUrl: string,
): boolean {
  if (!("redirect_uris" in clientInfo) || !Array.isArray(clientInfo.redirect_uris)) {
    return false;
  }
  const normalizedTarget = new URL(redirectUrl).href;
  return clientInfo.redirect_uris.some((rawUri) => {
    if (typeof rawUri !== "string") return false;
    try {
      return new URL(rawUri).href === normalizedTarget;
    } catch {
      return rawUri === redirectUrl;
    }
  });
}

async function listenLoopbackCallbackServer(
  server: Server,
  preferredPort: number | null,
): Promise<number> {
  const tryListen = (port: number) =>
    new Promise<number>((resolve, reject) => {
      const onError = (err: Error) => {
        server.removeListener("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        server.removeListener("error", onError);
        const addr = server.address();
        if (!addr || typeof addr === "string") {
          reject(new Error("Failed to inspect bound loopback address."));
          return;
        }
        resolve(addr.port);
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(port, "127.0.0.1");
    });

  if (preferredPort !== null) {
    try {
      return await tryListen(preferredPort);
    } catch {
      // Preferred cached port is occupied or unavailable; fall back to an ephemeral port.
    }
  }
  return await tryListen(0);
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderCallbackPage(ok: boolean, title: string, message: string): string {
  const accent = ok ? "#3ee082" : "#e56464";
  return [
    "<!doctype html>",
    '<html lang="en"><head><meta charset="utf-8">',
    `<title>${escapeHtml(title)}</title>`,
    "<style>body{font-family:system-ui,sans-serif;background:#0b0d10;color:#e8edf2;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}",
    `.card{max-width:460px;padding:28px;border:1px solid #242a33;border-radius:10px;background:#11151b}`,
    `.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:${accent};margin-right:8px}</style>`,
    "</head><body><div class=\"card\">",
    `<h2><span class="dot"></span>${escapeHtml(title)}</h2>`,
    `<p>${escapeHtml(message)}</p>`,
    "</div></body></html>",
  ].join("");
}

function tryOpenSystemBrowser(url: string): void {
  if (
    process.env.CI === "true" ||
    process.env.SSH_CONNECTION ||
    process.env.SSH_TTY
  ) {
    return;
  }
  const cmd =
    process.platform === "darwin"
      ? "open"
      : process.platform === "win32"
        ? "cmd"
        : "xdg-open";
  const args = process.platform === "win32" ? ["/c", "start", "", url] : [url];
  try {
    const child = spawn(cmd, args, {
      stdio: "ignore",
      detached: true,
    });
    child.unref();
  } catch {
    // User can open the printed URL manually.
  }
}

const KEYCHAIN_OAUTH_SERVICE = "agentregistrar-oauth";

/**
 * Default vault-backed OAuth token backend using OS Keychain (`keychain://`)
 * via `packages/cli/src/vault`. Returns `null` on save if no OS keyring is
 * available so the provider cleanly falls back to `0600` file storage.
 */
export function createKeychainOAuthTokenBackend(): OAuthTokenSecretBackend {
  return {
    async loadTokens(secretRef: string) {
      const raw = await resolveVaultUri(secretRef);
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === "object" && "access_token" in parsed) {
        return parsed as import("@modelcontextprotocol/sdk/shared/auth.js").OAuthTokens;
      }
      return undefined;
    },
    async saveTokens(targetSlug: string, tokens) {
      try {
        return await storeKeychainSecret(
          KEYCHAIN_OAUTH_SERVICE,
          targetSlug,
          JSON.stringify(tokens),
        );
      } catch {
        return null;
      }
    },
  };
}

/**
 * Creates a reusable MCP SDK `OAuthClientProvider` backed by Agent Registrar's
 * local OAuth store (`~/.agentregistrar/oauth/<slug>.json`, mode `0600`) and
 * OS Keychain token backend (when available).
 */
export function createUpstreamOAuthProvider(
  options: CreateUpstreamOAuthProviderOptions,
): AgentRegistrarOAuthProvider {
  return new AgentRegistrarOAuthProvider({
    tokenSecretBackend: createKeychainOAuthTokenBackend(),
    ...options,
  });
}

/**
 * Runs an interactive OAuth 2.1 + RFC 9728 Protected Resource Metadata +
 * DCR/CIMD + PKCE (S256) flow against any hosted MCP server (Notion, Sentry,
 * Linear, Cloudflare, Atlassian, etc.) and stores tokens locally.
 */
export async function authenticateMcpOAuth(
  options: AuthenticateMcpOAuthOptions,
): Promise<AuthenticateMcpOAuthResult> {
  if (options.forceReauth) {
    deleteUpstreamOAuthRecord(options.targetSlug);
  }

  const expectedState = randomBytes(24).toString("base64url");
  const timeoutSeconds = Math.min(600, Math.max(15, options.timeoutSeconds ?? 180));

  let resolveCode!: (code: string) => void;
  let rejectCode!: (err: Error) => void;
  let settled = false;
  const codePromise = new Promise<string>((res, rej) => {
    resolveCode = res;
    rejectCode = rej;
  });

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    if (reqUrl.pathname !== "/callback") {
      res.writeHead(reqUrl.pathname === "/favicon.ico" ? 204 : 404);
      res.end();
      return;
    }

    const reqState = reqUrl.searchParams.get("state")?.trim() ?? "";
    const reqCode = reqUrl.searchParams.get("code")?.trim() ?? "";
    const reqIss = reqUrl.searchParams.get("iss")?.trim() ?? "";
    const reqErr = reqUrl.searchParams.get("error")?.trim() ?? "";
    const reqErrDesc = reqUrl.searchParams.get("error_description")?.trim() ?? "";

    if (!reqState || !constantTimeEquals(reqState, expectedState)) {
      res.writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(
        renderCallbackPage(
          false,
          "OAuth state mismatch",
          "Invalid OAuth state parameter. Close this tab and re-run the CLI command.",
        ),
      );
      return;
    }

    // RFC 9207 Authorization Server Issuer Identification validation.
    const discoveryState = loadUpstreamOAuthRecord(options.targetSlug)?.discovery_state;
    const asMetadata = discoveryState?.authorizationServerMetadata as
      | (Record<string, unknown> & { issuer?: string })
      | undefined;
    const expectedIssuer =
      typeof asMetadata?.issuer === "string" && asMetadata.issuer.trim()
        ? asMetadata.issuer.trim()
        : undefined;
    const issRequired = asMetadata?.authorization_response_iss_parameter_supported === true;

    if (issRequired && !reqIss) {
      res.writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(
        renderCallbackPage(
          false,
          "Missing OAuth issuer parameter",
          "Authorization server advertises RFC 9207 issuer identification, but the 'iss' callback parameter was missing.",
        ),
      );
      if (!settled) {
        settled = true;
        rejectCode(
          new CliError(
            EXIT_AUTH,
            "upstream_oauth_issuer_mismatch",
            `OAuth callback for '${options.targetSlug}' is missing required RFC 9207 'iss' parameter (expected '${expectedIssuer ?? "authorization server issuer"}').`,
          ),
        );
      }
      return;
    }

    if (expectedIssuer && reqIss && reqIss !== expectedIssuer) {
      res.writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(
        renderCallbackPage(
          false,
          "OAuth issuer mismatch",
          "The 'iss' parameter in the OAuth callback did not match the discovered Authorization Server issuer.",
        ),
      );
      if (!settled) {
        settled = true;
        rejectCode(
          new CliError(
            EXIT_AUTH,
            "upstream_oauth_issuer_mismatch",
            `OAuth callback RFC 9207 'iss' mismatch for '${options.targetSlug}': received '${reqIss}', expected '${expectedIssuer}'.`,
          ),
        );
      }
      return;
    }

    if (reqErr) {
      const msg = reqErrDesc || reqErr;
      res.writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(renderCallbackPage(false, "Authorization declined", msg));
      if (!settled) {
        settled = true;
        rejectCode(new CliError(EXIT_AUTH, "upstream_oauth_" + reqErr, msg));
      }
      return;
    }

    if (!reqCode) {
      res.writeHead(400, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(
        renderCallbackPage(
          false,
          "Missing authorization code",
          "The authorization server callback did not include a code.",
        ),
      );
      return;
    }

    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(
      renderCallbackPage(
        true,
        "MCP server authorized",
        `Connected '${options.targetSlug}' to Agent Registrar. You can close this tab and return to your terminal.`,
      ),
    );
    if (!settled) {
      settled = true;
      resolveCode(reqCode);
    }
  });

  const existingRecord = loadUpstreamOAuthRecord(options.targetSlug);
  const preferredPort = !options.clientMetadataUrl
    ? extractCachedLoopbackPort(existingRecord?.client_info)
    : null;

  let boundPort: number;
  try {
    boundPort = await listenLoopbackCallbackServer(server, preferredPort);
  } catch {
    server.close();
    throw new CliError(
      EXIT_ERROR,
      "oauth_loopback_failed",
      "Failed to bind local OAuth callback listener on 127.0.0.1.",
    );
  }

  const redirectUrl = `http://127.0.0.1:${boundPort}/callback`;

  // Never reuse a cached DCR client_info whose registered redirect_uris port does
  // not match the newly bound loopback callback URL (e.g. occupied port or port 0).
  if (
    !options.clientMetadataUrl &&
    existingRecord?.client_info &&
    !doesClientInfoMatchRedirectUri(existingRecord.client_info, redirectUrl)
  ) {
    const nextRecord: StoredUpstreamOAuthRecord = { ...existingRecord };
    delete nextRecord.client_info;
    saveUpstreamOAuthRecord(options.targetSlug, nextRecord);
  }
  const provider = createUpstreamOAuthProvider({
    targetSlug: options.targetSlug,
    serverUrl: options.serverUrl,
    interactive: true,
    redirectUrl,
    scopes: options.scopes,
    clientMetadataUrl: options.clientMetadataUrl,
    stateToken: expectedState,
    tokenSecretBackend: options.tokenSecretBackend,
    onAuthorizationUrl: (authUrl) => {
      const href = authUrl.toString();
      if (options.onAuthorizationUrl) {
        options.onAuthorizationUrl(href);
      } else {
        process.stderr.write(
          `\nAuthorize MCP target '${options.targetSlug}' in your browser:\n  ${href}\n`,
        );
      }
      if (!options.noBrowser) {
        tryOpenSystemBrowser(href);
      }
    },
  });

  let timer: NodeJS.Timeout | undefined;
  try {
    const scopeStr = options.scopes && options.scopes.length > 0 ? options.scopes.join(" ") : undefined;
    const transport = new StreamableHTTPClientTransport(new URL(options.serverUrl), {
      authProvider: provider,
    });

    let needsCodeExchange = false;
    try {
      const authResult = await auth(provider, {
        serverUrl: options.serverUrl,
        ...(scopeStr ? { scope: scopeStr } : {}),
      });
      if (authResult === "REDIRECT") {
        needsCodeExchange = true;
      }
    } catch (err) {
      if (err instanceof UnauthorizedError || provider.lastAuthorizationUrl) {
        needsCodeExchange = true;
      } else {
        throw err;
      }
    }

    if (needsCodeExchange) {
      timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          rejectCode(
            new CliError(
              EXIT_AUTH,
              "upstream_oauth_timeout",
              `Timed out waiting for OAuth callback for '${options.targetSlug}' after ${timeoutSeconds}s.`,
            ),
          );
        }
      }, timeoutSeconds * 1000);
      timer.unref();

      const authCode = await codePromise;
      await transport.finishAuth(authCode);
    }

    try {
      await transport.close();
    } catch {}

    const stored = loadUpstreamOAuthRecord(options.targetSlug);
    const savedTokens = await provider.tokens();

    return {
      ok: true,
      target_slug: options.targetSlug,
      server_url: options.serverUrl,
      issuer: stored?.issuer ?? stored?.discovery_state?.authorizationServerUrl ?? null,
      client_id: stored?.client_info?.client_id ?? null,
      scope: savedTokens?.scope ?? scopeStr ?? null,
      has_refresh_token: Boolean(savedTokens?.refresh_token),
      tokens_secret_ref: stored?.tokens_secret_ref ?? null,
      storage_path: getUpstreamOAuthPath(options.targetSlug),
    };
  } finally {
    if (timer) clearTimeout(timer);
    server.close();
    server.closeAllConnections?.();
  }
}
