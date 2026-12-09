import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  JWT_BEARER_GRANT_TYPE,
  WAG_GRANT_PROFILE,
} from "@agentregistrar/shared/constants/wag";
import {
  detectArgvSecrets,
  redactStdioArgs,
  sanitizeHttpUrl,
  type McpHttpProbeMetadata,
  type McpStdioProbeMetadata,
  type McpTransportProbe,
} from "@agentregistrar/shared/mcp-score";
import { installUpstreamSamplingGuard } from "./router/sampling-guard.js";

export interface McpHttpWagProbeMetadata extends McpHttpProbeMetadata {
  /** RFC 8414 `grant_types_supported` values advertised by the Authorization Server. */
  grantTypesSupported: string[];
  /** RFC 8414 `authorization_grant_profiles_supported` values advertised by the Authorization Server. */
  authorizationGrantProfilesSupported: string[];
  /** True when the Authorization Server advertises `urn:ietf:params:oauth:grant-type:jwt-bearer`. */
  supportsJwtBearer: boolean;
  /**
   * True when the Authorization Server advertises both
   * `urn:ietf:params:oauth:grant-type:jwt-bearer` and
   * `urn:ietf:params:oauth:grant-profile:wag` with a valid HTTPS (or localhost) token_endpoint.
   */
  supportsWag: boolean;
  /** Validated HTTPS (or localhost) `token_endpoint` from AS metadata, or null if missing/invalid. */
  wagTokenEndpoint: string | null;
}

export type McpHttpTransportProbe = {
  transport: "http";
  http: McpHttpWagProbeMetadata;
};

function extractStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string") {
      const trimmed = item.trim();
      if (trimmed.length > 0 && !out.includes(trimmed)) {
        out.push(trimmed);
      }
    }
  }
  return out;
}

/**
 * Extracts `grant_types_supported`, `authorization_grant_profiles_supported`, and
 * `token_endpoint` from RFC 8414 / OIDC Authorization Server metadata and
 * determines whether the server advertises Workload Authorization Grant (WAG) support.
 */
export function detectWagSupportFromAsMetadata(asDoc: Record<string, unknown>): {
  grantTypesSupported: string[];
  authorizationGrantProfilesSupported: string[];
  supportsJwtBearer: boolean;
  supportsWag: boolean;
  wagTokenEndpoint: string | null;
} {
  const grantTypesSupported = extractStringList(asDoc.grant_types_supported);
  const authorizationGrantProfilesSupported = extractStringList(
    asDoc.authorization_grant_profiles_supported,
  );
  const rawTokenEndpoint =
    typeof asDoc.token_endpoint === "string" ? asDoc.token_endpoint.trim() : "";
  let wagTokenEndpoint: string | null = null;
  if (rawTokenEndpoint.length > 0) {
    try {
      const parsed = new URL(rawTokenEndpoint);
      if (
        parsed.protocol === "https:" ||
        (parsed.protocol === "http:" && isLocalhostHost(parsed.hostname))
      ) {
        wagTokenEndpoint = parsed.toString();
      }
    } catch {
      // Ignore malformed token_endpoint.
    }
  }
  const hasValidTokenEndpoint = wagTokenEndpoint !== null;
  const supportsJwtBearer = grantTypesSupported.includes(JWT_BEARER_GRANT_TYPE);
  const supportsWag =
    supportsJwtBearer &&
    authorizationGrantProfilesSupported.includes(WAG_GRANT_PROFILE) &&
    hasValidTokenEndpoint;
  return {
    grantTypesSupported,
    authorizationGrantProfilesSupported,
    supportsJwtBearer,
    supportsWag,
    wagTokenEndpoint,
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isLocalhostHost(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  return (
    lower === "localhost" ||
    lower === "127.0.0.1" ||
    lower === "::1" ||
    lower === "[::1]" ||
    lower.endsWith(".localhost")
  );
}

function parseResourceMetadataFromWwwAuthenticate(headerValue: string): string | null {
  const match = /resource_metadata\s*=\s*(?:"([^"]+)"|([^\s,;]+))/i.exec(headerValue);
  const candidate = (match?.[1] ?? match?.[2] ?? "").trim();
  if (!candidate) return null;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
  } catch {
    // Ignore malformed resource_metadata URL.
  }
  return null;
}

async function fetchJsonWithTimeout(
  url: string,
  timeoutMs: number,
): Promise<Record<string, unknown> | null> {
  try {
    const resp = await fetch(url, {
      method: "GET",
      headers: {
        accept: "application/json",
        "user-agent": "agentregistrar-cli/0.5.0",
      },
      redirect: "follow",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) {
      return null;
    }
    const text = await resp.text();
    if (!text.trim()) {
      return null;
    }
    const parsed = JSON.parse(text) as unknown;
    return isPlainRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function buildPrmCandidateUrls(
  endpointUrl: URL,
  resourceMetadataUrlFromHeader: string | null,
): string[] {
  const candidates: string[] = [];
  const add = (candidate: string | null | undefined) => {
    if (!candidate) return;
    if (!candidates.includes(candidate)) {
      candidates.push(candidate);
    }
  };

  add(resourceMetadataUrlFromHeader);

  const cleanPath = endpointUrl.pathname.replace(/\/+$/, "");
  if (cleanPath && cleanPath !== "/") {
    add(`${endpointUrl.origin}/.well-known/oauth-protected-resource${cleanPath}`);
  }
  add(`${endpointUrl.origin}/.well-known/oauth-protected-resource`);

  return candidates;
}

function buildAsMetadataCandidateUrls(issuerUrls: readonly string[]): string[] {
  const candidates: string[] = [];
  const add = (candidate: string) => {
    if (!candidates.includes(candidate)) {
      candidates.push(candidate);
    }
  };

  for (const rawIssuer of issuerUrls) {
    let parsed: URL;
    try {
      parsed = new URL(rawIssuer);
    } catch {
      continue;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      continue;
    }
    const cleanPath = parsed.pathname.replace(/\/+$/, "");
    if (cleanPath && cleanPath !== "/") {
      add(`${parsed.origin}/.well-known/oauth-authorization-server${cleanPath}`);
      add(`${parsed.origin}${cleanPath}/.well-known/oauth-authorization-server`);
      add(`${parsed.origin}/.well-known/openid-configuration${cleanPath}`);
      add(`${parsed.origin}${cleanPath}/.well-known/openid-configuration`);
    }
    add(`${parsed.origin}/.well-known/oauth-authorization-server`);
    add(`${parsed.origin}/.well-known/openid-configuration`);
  }

  return candidates;
}

function isValidRfc9728Prm(doc: Record<string, unknown>): boolean {
  const hasResource = typeof doc.resource === "string" && doc.resource.trim().length > 0;
  const hasAuthServers =
    Array.isArray(doc.authorization_servers) &&
    doc.authorization_servers.some((item) => typeof item === "string" && item.trim().length > 0);
  return hasResource || hasAuthServers;
}

function isValidAsMetadata(doc: Record<string, unknown>): boolean {
  return (
    typeof doc.authorization_endpoint === "string" ||
    typeof doc.token_endpoint === "string" ||
    typeof doc.issuer === "string"
  );
}

/**
 * Runs live Pillar 4 probes against a remote Streamable HTTP MCP endpoint:
 * - HTTPS transport check (localhost/127.0.0.1 exempt)
 * - Unauthenticated initialize probe (HTTP 401 + WWW-Authenticate resource_metadata)
 * - RFC 9728 /.well-known/oauth-protected-resource discovery
 * - RFC 8414 / OIDC authorization server metadata (PKCE S256, DCR, SEP-991 CIMD, WAG)
 */
export async function probeHttpMcpServer(params: {
  url: string;
  introspectLatencyMs: number | null;
  authUsed: boolean;
  timeoutMs?: number;
}): Promise<McpHttpTransportProbe> {
  const probeTimeoutMs = Math.min(params.timeoutMs ?? 8_000, 8_000);
  const parsed = new URL(params.url);
  const sanitizedUrl = sanitizeHttpUrl(params.url);
  const usesHttps = parsed.protocol === "https:";
  const isLocalhost = isLocalhostHost(parsed.hostname);

  let unauthenticatedStatus: number | null = null;
  let hasWwwAuthenticate = false;
  let hasResourceMetadataHeader = false;
  let resourceMetadataUrlFromHeader: string | null = null;
  let allowsUnauthenticatedAccess = !params.authUsed;

  // 1. Unauthenticated MCP initialize probe (never sends user Authorization/custom headers).
  try {
    const initBody = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: {
          name: "agentregistrar-score-probe",
          version: "0.5.0",
        },
      },
    });

    let resp = await fetch(sanitizedUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "user-agent": "agentregistrar-cli/0.5.0",
      },
      body: initBody,
      redirect: "follow",
      signal: AbortSignal.timeout(probeTimeoutMs),
    });

    if (resp.status === 405) {
      try {
        await resp.body?.cancel();
      } catch {
        // Ignore cancel errors.
      }
      resp = await fetch(sanitizedUrl, {
        method: "GET",
        headers: {
          accept: "text/event-stream, application/json",
          "user-agent": "agentregistrar-cli/0.5.0",
        },
        redirect: "follow",
        signal: AbortSignal.timeout(probeTimeoutMs),
      });
    }

    unauthenticatedStatus = resp.status;
    const wwwAuth = resp.headers.get("www-authenticate") ?? "";
    const sessionId = resp.headers.get("mcp-session-id");
    hasWwwAuthenticate = wwwAuth.trim().length > 0;
    resourceMetadataUrlFromHeader = parseResourceMetadataFromWwwAuthenticate(wwwAuth);
    hasResourceMetadataHeader = Boolean(resourceMetadataUrlFromHeader);

    if (resp.status >= 200 && resp.status < 300) {
      allowsUnauthenticatedAccess = true;
    } else if (resp.status === 401 || resp.status === 403) {
      allowsUnauthenticatedAccess = false;
    }

    try {
      await resp.body?.cancel();
    } catch {
      // Ignore stream cancellation errors.
    }

    // 1b. Lazy-auth check: hybrid MCP servers (e.g. public docs + protected tools)
    // may return HTTP 200 on initialize/tools/list and enforce HTTP 401 on tools/call.
    // Probe with a nonexistent tool name so no real tool can ever execute.
    if (allowsUnauthenticatedAccess) {
      try {
        const callHeaders: Record<string, string> = {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          "user-agent": "agentregistrar-cli/0.5.0",
        };
        if (sessionId) {
          callHeaders["mcp-session-id"] = sessionId;
        }
        const callResp = await fetch(sanitizedUrl, {
          method: "POST",
          headers: callHeaders,
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: {
              name: "__agentregistrar_auth_probe__",
              arguments: {},
            },
          }),
          redirect: "follow",
          signal: AbortSignal.timeout(probeTimeoutMs),
        });
        if (callResp.status === 401 || callResp.status === 403) {
          unauthenticatedStatus = callResp.status;
          const callWwwAuth = callResp.headers.get("www-authenticate") ?? "";
          if (callWwwAuth.trim().length > 0) {
            hasWwwAuthenticate = true;
            const callPrm = parseResourceMetadataFromWwwAuthenticate(callWwwAuth);
            if (callPrm) {
              resourceMetadataUrlFromHeader = callPrm;
              hasResourceMetadataHeader = true;
            }
          }
          allowsUnauthenticatedAccess = false;
        }
        try {
          await callResp.body?.cancel();
        } catch {
          // Ignore stream cancellation errors.
        }
      } catch {
        // Keep initialize probe status if follow-up tools/call probe fails.
      }
    }
  } catch {
    // Keep defaults if the unauthenticated probe fails on network/timeout.
  }

  // 2. RFC 9728 Protected Resource Metadata discovery.
  let hasOauthPrm = false;
  const discoveredAuthServers: string[] = [];

  for (const prmUrl of buildPrmCandidateUrls(parsed, resourceMetadataUrlFromHeader)) {
    const prmDoc = await fetchJsonWithTimeout(prmUrl, probeTimeoutMs);
    if (!prmDoc || !isValidRfc9728Prm(prmDoc)) {
      continue;
    }
    hasOauthPrm = true;
    if (Array.isArray(prmDoc.authorization_servers)) {
      for (const rawServer of prmDoc.authorization_servers) {
        if (typeof rawServer === "string" && rawServer.trim().length > 0) {
          discoveredAuthServers.push(rawServer.trim());
        }
      }
    }
    break;
  }

  // 3. Authorization Server metadata discovery (RFC 8414 + OIDC discovery).
  let supportsPkceS256 = false;
  let supportsDcr = false;
  let supportsCimd = false;
  let grantTypesSupported: string[] = [];
  let authorizationGrantProfilesSupported: string[] = [];
  let supportsJwtBearer = false;
  let supportsWag = false;
  let wagTokenEndpoint: string | null = null;

  const issuerCandidates =
    discoveredAuthServers.length > 0 ? discoveredAuthServers : [parsed.origin];

  for (const asUrl of buildAsMetadataCandidateUrls(issuerCandidates)) {
    const asDoc = await fetchJsonWithTimeout(asUrl, probeTimeoutMs);
    if (!asDoc || !isValidAsMetadata(asDoc)) {
      continue;
    }
    if (
      Array.isArray(asDoc.code_challenge_methods_supported) &&
      asDoc.code_challenge_methods_supported.some(
        (m) => typeof m === "string" && m.toUpperCase() === "S256",
      )
    ) {
      supportsPkceS256 = true;
    }
    if (
      typeof asDoc.registration_endpoint === "string" &&
      asDoc.registration_endpoint.trim().length > 0
    ) {
      supportsDcr = true;
    }
    if (asDoc.client_id_metadata_document_supported === true) {
      supportsCimd = true;
    }
    const wagInfo = detectWagSupportFromAsMetadata(asDoc);
    grantTypesSupported = wagInfo.grantTypesSupported;
    authorizationGrantProfilesSupported = wagInfo.authorizationGrantProfilesSupported;
    supportsJwtBearer = wagInfo.supportsJwtBearer;
    supportsWag = wagInfo.supportsWag;
    wagTokenEndpoint = wagInfo.wagTokenEndpoint;
    break;
  }

  const http: McpHttpWagProbeMetadata = {
    url: sanitizedUrl,
    usesHttps,
    isLocalhost,
    unauthenticatedStatus,
    hasWwwAuthenticate,
    hasResourceMetadataHeader,
    hasOauthPrm,
    supportsPkceS256,
    supportsDcr,
    supportsCimd,
    grantTypesSupported,
    authorizationGrantProfilesSupported,
    supportsJwtBearer,
    supportsWag,
    wagTokenEndpoint,
    introspectLatencyMs: params.introspectLatencyMs,
    allowsUnauthenticatedAccess,
    authUsed: params.authUsed,
  };

  return {
    transport: "http",
    http,
  };
}

async function probeStdioUnauthenticatedListing(params: {
  command: string;
  args: string[];
  stripEnvKeys: readonly string[];
  timeoutMs: number;
}): Promise<"clean" | "requires_creds" | "hang_or_crash"> {
  const probeTimeoutMs = Math.min(params.timeoutMs, 8_000);
  const stripSet = new Set(params.stripEnvKeys);
  const cleanEnv: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined && !stripSet.has(key)) {
      cleanEnv[key] = value;
    }
  }

  const client = new Client(
    { name: "agentregistrar-score-probe", version: "0.5.0" },
    { capabilities: {} },
  );
  installUpstreamSamplingGuard(client, { targetSlug: "score-probe" });

  const transport = new StdioClientTransport({
    command: params.command,
    args: params.args,
    env: cleanEnv,
    stderr: "pipe",
  });

  let timedOut = false;
  let timer: NodeJS.Timeout | undefined;
  const raceTimeout = <T>(promise: Promise<T>): Promise<T> =>
    Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          reject(new Error("unauthenticated stdio probe timed out"));
        }, probeTimeoutMs);
      }),
    ]);

  try {
    await raceTimeout(
      (async () => {
        await client.connect(transport);
        await client.listTools();
      })(),
    );
    return "clean";
  } catch (err) {
    if (timedOut) {
      return "hang_or_crash";
    }
    const msg = err instanceof Error ? err.message : String(err);
    if (
      /timeout|timed out|ENOENT|spawn/i.test(msg)
    ) {
      return "hang_or_crash";
    }
    return "requires_creds";
  } finally {
    if (timer) clearTimeout(timer);
    try {
      await client.close();
    } catch {
      // Ignore cleanup errors.
    }
    try {
      await transport.close();
    } catch {
      // Ignore cleanup errors.
    }
  }
}

/**
 * Builds live Pillar 4 probe metadata for a local stdio MCP server:
 * - Cold-start connect + tools/list latency
 * - CLI argv secret hygiene via detectArgvSecrets() (stores redacted args only)
 * - Unauthenticated tools/list discovery behavior
 * - Clean shutdown within 2,000 ms of transport close
 */
export async function probeStdioMcpServer(params: {
  slug: string;
  command: string;
  rawArgs: readonly string[];
  envKeys: readonly string[];
  coldStartLatencyMs: number | null;
  cleanShutdown: boolean;
  shutdownDurationMs: number | null;
  timeoutMs?: number;
}): Promise<McpTransportProbe> {
  const secretArgFindings = detectArgvSecrets(params.rawArgs);
  const redactedArgs = redactStdioArgs(params.rawArgs, params.slug);

  let unauthenticatedListingStatus: McpStdioProbeMetadata["unauthenticatedListingStatus"] = "clean";
  if (params.envKeys.length > 0) {
    unauthenticatedListingStatus = await probeStdioUnauthenticatedListing({
      command: params.command,
      args: [...params.rawArgs],
      stripEnvKeys: params.envKeys,
      timeoutMs: params.timeoutMs ?? 8_000,
    });
  }

  const stdio: McpStdioProbeMetadata = {
    command: params.command,
    args: redactedArgs,
    ...(params.envKeys.length > 0 ? { envKeys: [...params.envKeys] } : {}),
    coldStartLatencyMs: params.coldStartLatencyMs,
    secretArgFindings,
    unauthenticatedListingStatus,
    cleanShutdown: params.cleanShutdown,
    shutdownDurationMs: params.shutdownDurationMs,
  };

  return {
    transport: "stdio",
    stdio,
  };
}
