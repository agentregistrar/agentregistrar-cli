import {
  JWT_BEARER_GRANT_TYPE,
  WAG_GRANT_PROFILE,
  WAG_TOKEN_TYPE,
} from "@agentregistrar/shared/constants/wag";
import { resolveCliSettings } from "../config.js";
import {
  findCliToken,
  getCredentialsStorePath,
  getValidOAuthAccessToken,
} from "../local-store.js";

const DEFAULT_TIMEOUT_MS = 15_000;
const PROACTIVE_RENEWAL_RATIO = 0.8;
const MIN_RENEWAL_WINDOW_MS = 5_000;

export class WagAuthError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly hint?: string;

  constructor(code: string, message: string, options?: { status?: number; hint?: string }) {
    super(message);
    this.name = "WagAuthError";
    this.code = code;
    this.status = options?.status;
    this.hint = options?.hint;
  }
}

export interface TargetWagDiscoveryResult {
  resource: string;
  audience: string | null;
  tokenEndpoint: string | null;
  prmUrl: string | null;
  asMetadataUrl: string | null;
  grantTypesSupported: string[];
  authorizationGrantProfilesSupported: string[];
  scopesSupported: string[];
  supportsJwtBearer: boolean;
  supportsWagProfile: boolean;
  supportsWag: boolean;
}

export interface BrokerWagMintResponse {
  assertion: string;
  token_type: string;
  iss: string;
  sub: string;
  aud: string;
  jti: string;
  expires_in: number;
  exp: number;
}

export interface WagTokenExchangeResult {
  access_token: string;
  token_type: string;
  expires_in: number;
  scope?: string;
}

export interface BrokerWagAuthOptions {
  apiUrl?: string;
  profile?: string;
  token?: string;
  gatewayKey?: string;
  agentId?: string;
}

export interface WagUpstreamAuthProviderOptions {
  targetSlug: string;
  targetUrl: string;
  audience?: string;
  tokenEndpoint?: string;
  scope?: string;
  audTenant?: string;
  apiUrl?: string;
  profile?: string;
  brokerToken?: string;
  gatewayKey?: string;
  agentId?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((entry): entry is string => typeof entry === "string")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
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

async function fetchJsonMetadata(
  url: string,
  timeoutMs: number,
  fetchImpl: typeof fetch,
): Promise<Record<string, unknown> | null> {
  try {
    const resp = await fetchImpl(url, {
      method: "GET",
      headers: {
        accept: "application/json",
        "user-agent": "agentregistrar-cli/0.4.1",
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

function buildAsMetadataCandidateUrls(issuerUrls: readonly string[]): Array<{
  issuer: string;
  url: string;
}> {
  const candidates: Array<{ issuer: string; url: string }> = [];
  const seen = new Set<string>();
  const add = (issuer: string, url: string) => {
    if (!seen.has(url)) {
      seen.add(url);
      candidates.push({ issuer, url });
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
    const normalizedIssuer = rawIssuer.replace(/\/+$/, "");
    const cleanPath = parsed.pathname.replace(/\/+$/, "");
    if (cleanPath && cleanPath !== "/") {
      add(normalizedIssuer, `${parsed.origin}/.well-known/oauth-authorization-server${cleanPath}`);
      add(normalizedIssuer, `${parsed.origin}/.well-known/openid-configuration${cleanPath}`);
      add(normalizedIssuer, `${parsed.origin}${cleanPath}/.well-known/openid-configuration`);
      add(normalizedIssuer, `${parsed.origin}${cleanPath}/.well-known/oauth-authorization-server`);
    }
    add(normalizedIssuer, `${parsed.origin}/.well-known/oauth-authorization-server`);
    add(normalizedIssuer, `${parsed.origin}/.well-known/openid-configuration`);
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
    typeof doc.token_endpoint === "string" ||
    typeof doc.authorization_endpoint === "string" ||
    typeof doc.issuer === "string"
  );
}

async function probeWwwAuthenticateResourceMetadata(
  resourceUrl: string,
  timeoutMs: number,
  fetchImpl: typeof fetch,
): Promise<string | null> {
  try {
    const resp = await fetchImpl(resourceUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "user-agent": "agentregistrar-cli/0.4.1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: {
            name: "agentregistrar-wag-probe",
            version: "0.4.1",
          },
        },
      }),
      redirect: "follow",
      signal: AbortSignal.timeout(Math.min(timeoutMs, 6_000)),
    });
    const wwwAuth = resp.headers.get("www-authenticate");
    try {
      await resp.body?.cancel();
    } catch {
      // Ignore cancel errors.
    }
    if (wwwAuth) {
      return parseResourceMetadataFromWwwAuthenticate(wwwAuth);
    }
  } catch {
    // Ignore probe network errors; well-known fallback still runs.
  }
  return null;
}

/**
 * Discovers a remote MCP target's Authorization Server metadata via
 * RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
 * and RFC 8414 / OIDC Authorization Server Metadata.
 */
export async function discoverTargetWagAuth(
  resourceUrl: string,
  options: {
    audience?: string;
    tokenEndpoint?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    probeWwwAuthenticate?: boolean;
  } = {},
): Promise<TargetWagDiscoveryResult> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(resourceUrl);
  } catch {
    throw new WagAuthError(
      "invalid_resource_url",
      `Invalid MCP resource URL: ${resourceUrl}`,
    );
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new WagAuthError(
      "invalid_resource_url",
      "MCP resource URL must use http:// or https://.",
    );
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = Math.min(options.timeoutMs ?? 8_000, 15_000);
  const explicitAudience = options.audience?.trim().replace(/\/+$/, "") || undefined;
  const explicitTokenEndpoint = options.tokenEndpoint?.trim() || undefined;

  let prmUrl: string | null = null;
  let prmDoc: Record<string, unknown> | null = null;
  let prmResource: string | null = null;
  let prmAuthServers: string[] = [];

  // 1. Try well-known RFC 9728 Protected Resource Metadata first.
  const initialPrmCandidates = buildPrmCandidateUrls(parsedUrl, null);
  for (const candidate of initialPrmCandidates) {
    const doc = await fetchJsonMetadata(candidate, timeoutMs, fetchImpl);
    if (doc && isValidRfc9728Prm(doc)) {
      prmUrl = candidate;
      prmDoc = doc;
      break;
    }
  }

  // 2. If well-known PRM was absent and probing is allowed, inspect 401 WWW-Authenticate.
  if (!prmDoc && options.probeWwwAuthenticate !== false) {
    const headerMetadataUrl = await probeWwwAuthenticateResourceMetadata(
      resourceUrl,
      timeoutMs,
      fetchImpl,
    );
    if (headerMetadataUrl && !initialPrmCandidates.includes(headerMetadataUrl)) {
      const doc = await fetchJsonMetadata(headerMetadataUrl, timeoutMs, fetchImpl);
      if (doc && isValidRfc9728Prm(doc)) {
        prmUrl = headerMetadataUrl;
        prmDoc = doc;
      }
    }
  }

  if (prmDoc) {
    if (typeof prmDoc.resource === "string" && prmDoc.resource.trim().length > 0) {
      prmResource = prmDoc.resource.trim();
    }
    prmAuthServers = parseStringArray(prmDoc.authorization_servers);
  }

  // 3. Discover RFC 8414 / OIDC Authorization Server metadata.
  const issuerCandidates: string[] = [];
  const pushIssuer = (candidate: string | undefined) => {
    if (!candidate) return;
    const cleaned = candidate.trim().replace(/\/+$/, "");
    if (cleaned && !issuerCandidates.includes(cleaned)) {
      issuerCandidates.push(cleaned);
    }
  };
  pushIssuer(explicitAudience);
  for (const srv of prmAuthServers) {
    pushIssuer(srv);
  }
  pushIssuer(parsedUrl.origin);

  let asMetadataUrl: string | null = null;
  let asDoc: Record<string, unknown> | null = null;
  let matchedIssuerCandidate: string | null = null;

  for (const candidate of buildAsMetadataCandidateUrls(issuerCandidates)) {
    const doc = await fetchJsonMetadata(candidate.url, timeoutMs, fetchImpl);
    if (doc && isValidAsMetadata(doc)) {
      asMetadataUrl = candidate.url;
      asDoc = doc;
      matchedIssuerCandidate = candidate.issuer;
      break;
    }
  }

  const grantTypesSupported = asDoc ? parseStringArray(asDoc.grant_types_supported) : [];
  const authorizationGrantProfilesSupported = asDoc
    ? parseStringArray(asDoc.authorization_grant_profiles_supported)
    : [];
  const scopesSupported = asDoc ? parseStringArray(asDoc.scopes_supported) : [];

  const discoveredIssuer =
    asDoc && typeof asDoc.issuer === "string" && asDoc.issuer.trim().length > 0
      ? asDoc.issuer.trim().replace(/\/+$/, "")
      : matchedIssuerCandidate ?? prmAuthServers[0]?.replace(/\/+$/, "") ?? null;

  const discoveredTokenEndpoint =
    asDoc && typeof asDoc.token_endpoint === "string" && asDoc.token_endpoint.trim().length > 0
      ? asDoc.token_endpoint.trim()
      : null;

  const supportsJwtBearer = grantTypesSupported.includes(JWT_BEARER_GRANT_TYPE);
  const supportsWagProfile = authorizationGrantProfilesSupported.includes(WAG_GRANT_PROFILE);

  return {
    resource: prmResource ?? resourceUrl,
    audience: explicitAudience ?? discoveredIssuer,
    tokenEndpoint: explicitTokenEndpoint ?? discoveredTokenEndpoint,
    prmUrl,
    asMetadataUrl,
    grantTypesSupported,
    authorizationGrantProfilesSupported,
    scopesSupported,
    supportsJwtBearer,
    supportsWagProfile,
    supportsWag: supportsJwtBearer && supportsWagProfile,
  };
}

interface ResolvedBrokerWagCredentials {
  apiUrl: string;
  bearerToken: string;
  agentId?: string;
  profileName: string;
  usedOAuthSession: boolean;
}

async function resolveBrokerWagCredentials(
  options: BrokerWagAuthOptions,
): Promise<ResolvedBrokerWagCredentials> {
  const settings = resolveCliSettings({
    profile: options.profile,
    apiUrl: options.apiUrl,
    gatewayKey: options.gatewayKey,
    defaultAgentId: options.agentId,
  });

  // Security invariant (P1): never let a cached CLI token's `api_url` from a
  // different profile/environment override the active profile or `--api-url` / `AR_API_URL`.
  const effectiveApiUrl = (
    options.apiUrl?.trim() ||
    settings.apiUrl
  ).replace(/\/+$/, "");

  const agentId = options.agentId?.trim() || settings.defaultAgentId;
  const stored = findCliToken({
    agentId,
    scope: "wag",
    apiUrl: effectiveApiUrl,
  });

  const explicitToken = options.token?.trim() || process.env.AR_CLI_TOKEN?.trim();
  if (explicitToken) {
    return {
      apiUrl: effectiveApiUrl,
      bearerToken: explicitToken,
      agentId: agentId ?? stored?.agent_id,
      profileName: settings.profileName,
      usedOAuthSession: false,
    };
  }

  const nonMcaStored =
    stored?.token && !stored.token.startsWith("mca_") ? stored.token : undefined;
  if (nonMcaStored) {
    return {
      apiUrl: effectiveApiUrl,
      bearerToken: nonMcaStored,
      agentId: agentId ?? stored?.agent_id,
      profileName: settings.profileName,
      usedOAuthSession: false,
    };
  }

  const oauthToken = await getValidOAuthAccessToken({
    profileName: settings.profileName,
    apiUrl: effectiveApiUrl,
  });
  if (oauthToken) {
    return {
      apiUrl: effectiveApiUrl,
      bearerToken: oauthToken,
      agentId: agentId ?? stored?.agent_id,
      profileName: settings.profileName,
      usedOAuthSession: true,
    };
  }

  if (settings.gatewayKey) {
    if (!agentId) {
      throw new WagAuthError(
        "missing_agent_id",
        "Gateway key authentication to /api/broker/wag requires --agent <agt_...> (or profile default_agent_id).",
        { hint: "Pass --agent <agt_...> or set AR_AGENT_ID." },
      );
    }
    return {
      apiUrl: effectiveApiUrl,
      bearerToken: settings.gatewayKey,
      agentId,
      profileName: settings.profileName,
      usedOAuthSession: false,
    };
  }

  if (stored?.token) {
    return {
      apiUrl: effectiveApiUrl,
      bearerToken: stored.token,
      agentId: agentId ?? stored.agent_id,
      profileName: settings.profileName,
      usedOAuthSession: false,
    };
  }

  throw new WagAuthError(
    "missing_broker_credentials",
    `No Agent Registrar OAuth session, wag-scoped CLI token, or gateway key found for ${effectiveApiUrl} in ${getCredentialsStorePath()}.`,
    {
      hint: "Run 'agentregistrar init', 'agentregistrar auth token --scope wag --agent <id>', or set AR_CLI_TOKEN / AR_GATEWAY_KEY.",
    },
  );
}

/**
 * Mints a 45-second `oauth-wag+jwt` assertion from Agent Registrar (`POST /api/broker/wag`).
 */
export async function mintBrokerWagAssertion(params: {
  audience: string;
  resource?: string;
  scope?: string;
  audTenant?: string;
  agentId?: string;
  apiUrl?: string;
  profile?: string;
  token?: string;
  gatewayKey?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<BrokerWagMintResponse> {
  const fetchImpl = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const creds = await resolveBrokerWagCredentials({
    apiUrl: params.apiUrl,
    profile: params.profile,
    token: params.token,
    gatewayKey: params.gatewayKey,
    agentId: params.agentId,
  });

  const payload: Record<string, unknown> = {
    audience: params.audience.trim().replace(/\/+$/, ""),
    ...(params.resource?.trim() ? { resource: params.resource.trim() } : {}),
    ...(params.scope?.trim() ? { scope: params.scope.trim() } : {}),
    ...(params.audTenant?.trim() ? { aud_tenant: params.audTenant.trim() } : {}),
    ...(creds.agentId ? { agent_id: creds.agentId } : {}),
  };

  const url = `${creds.apiUrl}/api/broker/wag`;
  const sendRequest = async (bearer: string): Promise<Response> => {
    try {
      return await fetchImpl(url, {
        method: "POST",
        headers: {
          authorization: `Bearer ${bearer}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      throw new WagAuthError(
        "network_error",
        `WAG mint request to ${url} failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  };

  let resp = await sendRequest(creds.bearerToken);
  if (resp.status === 401 && creds.usedOAuthSession) {
    const refreshed = await getValidOAuthAccessToken({
      profileName: creds.profileName,
      apiUrl: creds.apiUrl,
      forceRefresh: true,
    });
    if (refreshed) {
      resp = await sendRequest(refreshed);
    }
  }

  const text = await resp.text();
  let body: Record<string, unknown> | null = null;
  if (text.trim()) {
    try {
      const parsed = JSON.parse(text) as unknown;
      if (isPlainRecord(parsed)) body = parsed;
    } catch {
      body = null;
    }
  }

  if (!resp.ok) {
    const code = String(body?.code ?? body?.error ?? `http_${resp.status}`);
    const message = String(
      body?.error_description ??
        body?.message ??
        (resp.statusText || `HTTP ${resp.status} from /api/broker/wag`),
    );
    const hint =
      code === "agent_revoked"
        ? "This agent has been revoked. Reactivate it or choose an active agent with --agent <agt_...>."
        : resp.status === 401
          ? "Re-authenticate with 'agentregistrar init' or verify your AR_CLI_TOKEN / AR_GATEWAY_KEY."
          : undefined;
    throw new WagAuthError(code, message, { status: resp.status, hint });
  }

  const assertion =
    typeof body?.assertion === "string" && body.assertion.trim().length > 0
      ? body.assertion.trim()
      : null;
  if (!assertion) {
    throw new WagAuthError(
      "invalid_wag_response",
      "Broker response from /api/broker/wag omitted 'assertion'.",
    );
  }

  return {
    assertion,
    token_type:
      typeof body?.token_type === "string" && body.token_type.trim()
        ? body.token_type.trim()
        : WAG_TOKEN_TYPE,
    iss: typeof body?.iss === "string" ? body.iss : "",
    sub: typeof body?.sub === "string" ? body.sub : "",
    aud: typeof body?.aud === "string" ? body.aud : params.audience,
    jti: typeof body?.jti === "string" ? body.jti : "",
    expires_in:
      typeof body?.expires_in === "number" && Number.isFinite(body.expires_in)
        ? body.expires_in
        : 45,
    exp:
      typeof body?.exp === "number" && Number.isFinite(body.exp)
        ? body.exp
        : Math.floor(Date.now() / 1000) + 45,
  };
}

/**
 * Exchanges a signed WAG (`oauth-wag+jwt`) for a short-lived Bearer `access_token`
 * at a target Authorization Server using RFC 7523 (`jwt-bearer`) with no client secret.
 */
export async function exchangeWagForAccessToken(params: {
  tokenEndpoint: string;
  assertion: string;
  resource?: string;
  scope?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<WagTokenExchangeResult> {
  const fetchImpl = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const form = new URLSearchParams();
  form.set("grant_type", JWT_BEARER_GRANT_TYPE);
  form.set("assertion", params.assertion);
  if (params.resource?.trim()) {
    form.set("resource", params.resource.trim());
  }
  if (params.scope?.trim()) {
    form.set("scope", params.scope.trim());
  }

  let resp: Response;
  try {
    resp = await fetchImpl(params.tokenEndpoint, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: form.toString(),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new WagAuthError(
      "token_exchange_network_error",
      `WAG token exchange at ${params.tokenEndpoint} failed: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  const text = await resp.text();
  let body: Record<string, unknown> | null = null;
  if (text.trim()) {
    try {
      const parsed = JSON.parse(text) as unknown;
      if (isPlainRecord(parsed)) body = parsed;
    } catch {
      body = null;
    }
  }

  if (!resp.ok) {
    const code = String(body?.error ?? body?.code ?? `http_${resp.status}`);
    const message = String(
      body?.error_description ??
        body?.message ??
        (resp.statusText || `HTTP ${resp.status} from ${params.tokenEndpoint}`),
    );
    const errorUri = typeof body?.error_uri === "string" ? body.error_uri : undefined;
    throw new WagAuthError(code, message, {
      status: resp.status,
      hint: errorUri ? `See ${errorUri}` : undefined,
    });
  }

  const accessToken =
    typeof body?.access_token === "string" && body.access_token.trim().length > 0
      ? body.access_token.trim()
      : null;
  if (!accessToken) {
    throw new WagAuthError(
      "invalid_token_response",
      `Authorization server at ${params.tokenEndpoint} did not return an access_token.`,
    );
  }

  const expiresIn =
    typeof body?.expires_in === "number" &&
    Number.isFinite(body.expires_in) &&
    body.expires_in > 0
      ? Math.floor(body.expires_in)
      : 300;
  const tokenType =
    typeof body?.token_type === "string" && body.token_type.trim().length > 0
      ? body.token_type.trim()
      : "Bearer";
  const scope =
    typeof body?.scope === "string" && body.scope.trim().length > 0
      ? body.scope.trim()
      : undefined;

  return {
    access_token: accessToken,
    token_type: tokenType,
    expires_in: expiresIn,
    ...(scope ? { scope } : {}),
  };
}

interface CachedInMemoryAccessToken {
  accessToken: string;
  expiresAtMs: number;
  renewAtMs: number;
}

/**
 * Headless outbound Workload Authorization Grant (WAG) auth provider for
 * `UpstreamMcpPool` and `StreamableHTTPClientTransport`.
 *
 * Security invariants:
 * - Zero secrets stored on disk: exchanged `access_token` is cached strictly in memory.
 * - Proactively renews at 80% of `expires_in` via single-flight coalescing.
 * - On HTTP `401` from the upstream MCP server, invalidates memory cache, mints a
 *   fresh 45s WAG via `POST /api/broker/wag`, re-exchanges at `token_endpoint`, and
 *   retries once.
 */
export class WagUpstreamAuthProvider {
  readonly targetSlug: string;
  readonly targetUrl: string;
  private configuredAudience?: string;
  private configuredTokenEndpoint?: string;
  private resolvedResource: string;
  private readonly scope?: string;
  private readonly audTenant?: string;
  private readonly apiUrl?: string;
  private readonly profile?: string;
  private readonly brokerToken?: string;
  private readonly gatewayKey?: string;
  private readonly agentId?: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  private cached: CachedInMemoryAccessToken | null = null;
  private inflight: Promise<string> | null = null;
  private discoveryPromise: Promise<{ audience: string; tokenEndpoint: string; resource: string }> | null = null;

  constructor(options: WagUpstreamAuthProviderOptions) {
    this.targetSlug = options.targetSlug;
    this.targetUrl = options.targetUrl;
    this.configuredAudience = options.audience?.trim().replace(/\/+$/, "") || undefined;
    this.configuredTokenEndpoint = options.tokenEndpoint?.trim() || undefined;
    this.resolvedResource = options.targetUrl;
    this.scope = options.scope?.trim() || undefined;
    this.audTenant = options.audTenant?.trim() || undefined;
    this.apiUrl = options.apiUrl;
    this.profile = options.profile;
    this.brokerToken = options.brokerToken;
    this.gatewayKey = options.gatewayKey;
    this.agentId = options.agentId;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  invalidate(): void {
    this.cached = null;
  }

  private async ensureEndpoints(): Promise<{
    audience: string;
    tokenEndpoint: string;
    resource: string;
  }> {
    if (this.configuredAudience && this.configuredTokenEndpoint) {
      return {
        audience: this.configuredAudience,
        tokenEndpoint: this.configuredTokenEndpoint,
        resource: this.resolvedResource,
      };
    }

    if (!this.discoveryPromise) {
      this.discoveryPromise = (async () => {
        const discovered = await discoverTargetWagAuth(this.targetUrl, {
          audience: this.configuredAudience,
          tokenEndpoint: this.configuredTokenEndpoint,
          timeoutMs: this.timeoutMs,
          fetchImpl: this.fetchImpl,
        });
        if (!discovered.audience || !discovered.tokenEndpoint) {
          throw new WagAuthError(
            "wag_discovery_incomplete",
            `Could not discover WAG authorization server metadata (issuer + token_endpoint) for target '${this.targetSlug}' (${this.targetUrl}).`,
            {
              hint: "Verify the target serves RFC 9728 /.well-known/oauth-protected-resource and RFC 8414 metadata, or configure --aud explicitly.",
            },
          );
        }
        this.configuredAudience = discovered.audience;
        this.configuredTokenEndpoint = discovered.tokenEndpoint;
        this.resolvedResource = discovered.resource || this.targetUrl;
        return {
          audience: discovered.audience,
          tokenEndpoint: discovered.tokenEndpoint,
          resource: this.resolvedResource,
        };
      })().catch((err) => {
        this.discoveryPromise = null;
        throw err;
      });
    }

    return this.discoveryPromise;
  }

  async getAccessToken(forceRefresh = false): Promise<string> {
    const now = Date.now();
    if (!forceRefresh && this.cached && now < this.cached.renewAtMs) {
      return this.cached.accessToken;
    }

    if (forceRefresh) {
      this.cached = null;
    }

    if (!this.inflight) {
      this.inflight = this.fetchFreshAccessToken().finally(() => {
        this.inflight = null;
      });
    }
    return this.inflight;
  }

  private async fetchFreshAccessToken(): Promise<string> {
    const { audience, tokenEndpoint, resource } = await this.ensureEndpoints();
    const minted = await mintBrokerWagAssertion({
      audience,
      resource,
      scope: this.scope,
      audTenant: this.audTenant,
      agentId: this.agentId,
      apiUrl: this.apiUrl,
      profile: this.profile,
      token: this.brokerToken,
      gatewayKey: this.gatewayKey,
      timeoutMs: this.timeoutMs,
      fetchImpl: this.fetchImpl,
    });

    const exchanged = await exchangeWagForAccessToken({
      tokenEndpoint,
      assertion: minted.assertion,
      resource,
      scope: this.scope,
      timeoutMs: this.timeoutMs,
      fetchImpl: this.fetchImpl,
    });

    const nowMs = Date.now();
    const ttlMs = exchanged.expires_in * 1000;
    const renewOffsetMs = Math.max(
      MIN_RENEWAL_WINDOW_MS,
      Math.floor(ttlMs * PROACTIVE_RENEWAL_RATIO),
    );
    this.cached = {
      accessToken: exchanged.access_token,
      expiresAtMs: nowMs + ttlMs,
      renewAtMs: nowMs + Math.min(renewOffsetMs, ttlMs),
    };
    return exchanged.access_token;
  }

  /**
   * Returns a `fetch`-compatible function for `StreamableHTTPClientTransport`
   * that attaches `Authorization: Bearer <access_token>` and transparently
   * re-mints + re-exchanges once on HTTP `401`.
   */
  createFetch(baseFetch: typeof fetch = this.fetchImpl): typeof fetch {
    const provider = this;
    return async function wagAuthenticatedFetch(
      input: string | URL | Request,
      init?: RequestInit,
    ): Promise<Response> {
      const buildInitWithToken = (token: string): RequestInit => {
        const mergedHeaders = new Headers(
          input instanceof Request ? input.headers : undefined,
        );
        if (init?.headers) {
          const initHeaders = new Headers(init.headers);
          initHeaders.forEach((value, key) => {
            mergedHeaders.set(key, value);
          });
        }
        mergedHeaders.set("authorization", `Bearer ${token}`);
        return {
          ...init,
          headers: mergedHeaders,
        };
      };

      const token = await provider.getAccessToken(false);
      const firstResp = await baseFetch(input, buildInitWithToken(token));
      if (firstResp.status !== 401) {
        return firstResp;
      }

      // Discard body before retrying once with a freshly exchanged token.
      try {
        await firstResp.body?.cancel();
      } catch {
        // Ignore cancel errors.
      }

      provider.invalidate();
      const freshToken = await provider.getAccessToken(true);
      return baseFetch(input, buildInitWithToken(freshToken));
    } as typeof fetch;
  }
}
