import { createHash } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import {
  JwksCache,
  OAUTH_JWT_ACCESS_TOKEN_TYP,
  WAG_TYP,
  WagVerificationError,
  assertSafeUrl,
  decodeCompactJws,
  discoverWagIssuer,
  extractPublicJwks,
  isPrivateOrReservedIp,
  normalizeJwtTyp,
  verifyAccessToken,
  verifyJwsSignature,
  verifyWagToken,
  type PublicJwk,
  type WagProviderRegistration,
} from "@agentregistrar/wag";
import { z } from "zod";
import type { VerifiedModeDSignal } from "@agentregistrar/broker-core/pdp/evaluate";
import {
  isKnownSharedWagIssuer,
} from "@agentregistrar/shared/constants/wag";
import {
  PdpSlugSchema,
  PdpSnapshotPayloadSchema,
  PdpSnapshotPublicWagJwkSchema,
  type PdpSnapshotAgent,
  type PdpSnapshotPayload,
  type PdpSnapshotTrustedWorkloadIssuer,
} from "@agentregistrar/shared/schemas/pdp";

export type PdpSnapshotPublicWagJwk = z.infer<typeof PdpSnapshotPublicWagJwkSchema>;

export const PDP_SNAPSHOT_JWT_TYP = "ar-pdp-snapshot+jwt";
export const PDP_JWT_AUDIENCE = "agentregistrar:pdp";
export const PDP_STEPUP_TOKEN_TYP = "ar-stepup+jwt";
const CLOCK_SKEW_SECONDS = 30;
const EXTERNAL_JWKS_REFRESH_COOLDOWN_MS = 30_000;
const MAX_FUTURE_SNAPSHOT_SKEW_MS = 300_000;
const DISCOVERY_TIMEOUT_MS = 5_000;

const NonEmptyBoundedString = (max: number) => z.string().trim().min(1).max(max);

export const PdpStepupTokenClaimsSchema = z
  .object({
    iss: NonEmptyBoundedString(512),
    aud: z.union([
      z.literal(PDP_JWT_AUDIENCE),
      z.array(z.string()).refine((vals) => vals.includes(PDP_JWT_AUDIENCE)),
    ]),
    sub: NonEmptyBoundedString(256),
    agent_id: NonEmptyBoundedString(128),
    target_slug: PdpSlugSchema,
    tools: z.array(NonEmptyBoundedString(128)).min(1).max(500),
    args_hash: NonEmptyBoundedString(128).optional(),
    jti: NonEmptyBoundedString(128),
    iat: z.number().int().nonnegative(),
    exp: z.number().int().positive(),
  })
  .strict();

const ArGatewayAccessTokenExtraClaimsSchema = z
  .object({
    org_id: z.string().uuid(),
    team_id: z.string().uuid().nullable().optional(),
    maintainer_sub: z.string().min(1).optional(),
    external_iss: z.string().min(1).optional(),
    external_sub: z.string().min(1).optional(),
  })
  .passthrough();

export type PdpStepupTokenClaims = z.infer<typeof PdpStepupTokenClaimsSchema>;

export interface JwkRecord extends JsonWebKey {
  kid?: string;
  kty?: string;
  crv?: string;
  alg?: string;
  use?: string;
  d?: string;
}

export interface JwksDocument {
  keys: JwkRecord[];
}

export type RouterInboundAuthMode = "none" | "wag" | "ar-as";

export class InboundAuthError extends Error {
  readonly status: 401 | 403;
  readonly code: string;

  constructor(status: 401 | 403, code: string, message: string) {
    super(message);
    this.name = "InboundAuthError";
    this.status = status;
    this.code = code;
  }
}

export interface VerifiedInboundWagIdentity {
  tokenKind: "at_jwt" | "direct_wag";
  propagationMode: "mode_d_wag";
  agentId: string;
  agentStatus: "active";
  teamId: string | null;
  maintainerSub: string;
  maintainerHumanId: string | null;
  callerSub: string;
  callerScopes: string[];
  externalIss: string | null;
  externalSub: string | null;
  ephemeralAutoProvisioned: boolean;
  /** Canonical Mode D signal passed directly into shared `evaluatePolicy({ modeDToken })`. */
  modeDToken: VerifiedModeDSignal;
  syntheticAgent?: PdpSnapshotAgent;
}

function normalizeUrlNoTrailingSlash(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

function isLocalhostUrl(url: string): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host === "[::1]"
    );
  } catch {
    return false;
  }
}

function allowLocalhostForDev(): boolean {
  return process.env.WAG_ALLOW_LOCALHOST === "1";
}

/**
 * Validates that a remote JWKS/discovery URL is SSRF-safe using
 * `@agentregistrar/wag`'s `assertSafeUrl` + `isPrivateOrReservedIp` plus live
 * DNS resolution checks against private/loopback/link-local/metadata IPs.
 * Returns the normalized URL string, or `null` if blocked/invalid.
 */
export async function validateSsrfSafeJwksUri(
  rawUrl: string,
  allowLocalhost = allowLocalhostForDev(),
): Promise<string | null> {
  let parsed: URL;
  try {
    parsed = assertSafeUrl(rawUrl, {
      allowInsecureLocalhost: allowLocalhost,
    });
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:" && !allowLocalhost) {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const bareHost =
    host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const isLocalHost =
    bareHost === "localhost" || bareHost === "127.0.0.1" || bareHost === "::1";

  if (isLocalHost) {
    return allowLocalhost ? parsed.toString() : null;
  }

  if (isIP(bareHost) !== 0) {
    return isPrivateOrReservedIp(bareHost) ? null : parsed.toString();
  }

  try {
    const records = await dnsLookup(bareHost, { all: true, verbatim: true });
    if (records.length === 0) {
      return null;
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return null;
      }
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function createSsrfCheckedFetch(): typeof fetch {
  return async (input, init) => {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const safeUrl = await validateSsrfSafeJwksUri(rawUrl);
    if (!safeUrl) {
      throw new InboundAuthError(
        401,
        "ssrf_blocked",
        "Remote JWKS/discovery URI was blocked by SSRF protection.",
      );
    }
    return fetch(safeUrl, {
      ...init,
      redirect: "manual",
    });
  };
}

function extractValidatedWagJwks(
  rawKeys: readonly unknown[] | null | undefined,
): PdpSnapshotPublicWagJwk[] {
  if (!rawKeys || rawKeys.length === 0) {
    return [];
  }
  const publicKeys = extractPublicJwks(rawKeys as readonly JsonWebKey[]);
  const out: PdpSnapshotPublicWagJwk[] = [];
  for (const key of publicKeys) {
    const parsed = PdpSnapshotPublicWagJwkSchema.safeParse(key);
    if (parsed.success) {
      out.push(parsed.data);
    }
  }
  return out;
}

function deterministicEphemeralAgentId(issuerId: string, externalSub: string): string {
  const digest = createHash("sha256")
    .update(`${issuerId}\0${externalSub}`)
    .digest("hex")
    .slice(0, 20);
  return `agt_wag_${digest}`;
}

function parseScopeList(
  scopes?: readonly string[],
  scopeString?: string,
): string[] {
  const out = new Set<string>();
  if (Array.isArray(scopes)) {
    for (const s of scopes) {
      const trimmed = s.trim();
      if (trimmed) out.add(trimmed);
    }
  }
  if (typeof scopeString === "string") {
    for (const part of scopeString.split(/\s+/)) {
      const trimmed = part.trim();
      if (trimmed) out.add(trimmed);
    }
  }
  return [...out];
}

function resolveWagCallerScopes(params: {
  snapshot: PdpSnapshotPayload;
  tokenScopes: readonly string[];
  agent: PdpSnapshotAgent | null;
  allowedIssuerScopes?: readonly string[];
  ephemeralAutoProvisioned: boolean;
}): string[] {
  const { snapshot, tokenScopes, agent, allowedIssuerScopes, ephemeralAutoProvisioned } = params;

  let effectiveTokenScopes: string[];
  if (allowedIssuerScopes !== undefined) {
    // Direct WAG: strictly bounded by `issuer.allowed_scopes` (fail closed if empty).
    if (allowedIssuerScopes.length === 0) {
      throw new InboundAuthError(
        403,
        "invalid_scope",
        "Trusted workload issuer has no allowed_scopes configured.",
      );
    }
    if (tokenScopes.length > 0) {
      effectiveTokenScopes = tokenScopes.filter((s) => allowedIssuerScopes.includes(s));
      if (effectiveTokenScopes.length === 0) {
        throw new InboundAuthError(
          403,
          "invalid_scope",
          "WAG token scopes are not permitted by this trusted workload issuer.",
        );
      }
    } else {
      effectiveTokenScopes = [...allowedIssuerScopes];
    }
  } else {
    // RFC 9068 `at+jwt`: empty scopes fail closed — never fall open to wildcard target access.
    if (tokenScopes.length === 0) {
      throw new InboundAuthError(
        403,
        "invalid_scope",
        "Gateway access token carries no scopes.",
      );
    }
    effectiveTokenScopes = [...tokenScopes];
  }

  const targetSlugs = new Set(snapshot.targets.map((t) => t.slug));
  const isTargetScope = (scope: string): boolean => {
    const sep = scope.lastIndexOf(":");
    if (sep <= 0) return false;
    const suffix = scope.slice(sep + 1);
    if (suffix !== "read" && suffix !== "write") return false;
    return targetSlugs.has(scope.slice(0, sep));
  };

  const explicitTargetScopes = effectiveTokenScopes.filter(isTargetScope);
  if (explicitTargetScopes.length > 0) {
    return ephemeralAutoProvisioned
      ? explicitTargetScopes.filter((s) => s.endsWith(":read"))
      : explicitTargetScopes;
  }

  // Never treat empty scopes as wildcard `mcp:tools`.
  const grantsMcpTools =
    effectiveTokenScopes.includes("mcp:tools") ||
    effectiveTokenScopes.includes("*");
  if (!grantsMcpTools) {
    return effectiveTokenScopes;
  }

  if (ephemeralAutoProvisioned) {
    return snapshot.targets.map((t) => `${t.slug}:read`);
  }

  if (agent) {
    if (agent.scopes.length === 0) {
      return [];
    }
    const agentTargetScopes = agent.scopes.filter(isTargetScope);
    if (agentTargetScopes.length > 0) {
      return agentTargetScopes;
    }
    if (agent.scopes.includes("mcp:tools") || agent.scopes.includes("*")) {
      return snapshot.targets.flatMap((t) => [`${t.slug}:read`, `${t.slug}:write`]);
    }
    return agent.scopes;
  }

  return [];
}

function resolveTeamCallerSub(
  snapshot: PdpSnapshotPayload,
  agent: PdpSnapshotAgent,
  preferredMaintainerSub: string,
): string {
  if (agent.owner_type === "human") {
    return agent.owner_human_sub;
  }
  const team = snapshot.teams.find((t) => t.id === agent.team_id);
  if (
    agent.allowed_caller_subjects.includes(preferredMaintainerSub) ||
    agent.allowed_caller_subjects.includes("*") ||
    team?.member_subs.includes(preferredMaintainerSub)
  ) {
    return preferredMaintainerSub;
  }
  return (
    agent.allowed_caller_subjects[0] ??
    team?.member_subs[0] ??
    preferredMaintainerSub
  );
}

function resolveClaimMappedTeamId(
  snapshot: PdpSnapshotPayload,
  issuer: PdpSnapshotTrustedWorkloadIssuer,
  claims: Record<string, unknown>,
): string {
  const map = issuer.claim_team_map;
  if (!map || Object.keys(map).length === 0) {
    return issuer.default_team_id;
  }
  const validTeamIds = new Set(snapshot.teams.map((t) => t.id));
  const lookupTeam = (key: string): string | null => {
    if (!Object.hasOwn(map, key)) return null;
    const candidate = map[key];
    return typeof candidate === "string" && validTeamIds.has(candidate)
      ? candidate
      : null;
  };

  if (typeof claims.workspace === "string" && claims.workspace.trim().length > 0) {
    const ws = claims.workspace.trim();
    const byPrefixed = lookupTeam(`workspace:${ws}`);
    if (byPrefixed) return byPrefixed;
    const byRaw = lookupTeam(ws);
    if (byRaw) return byRaw;
  }
  if (Array.isArray(claims.roles)) {
    for (const role of claims.roles) {
      if (typeof role !== "string" || role.trim().length === 0) continue;
      const r = role.trim();
      const byPrefixed = lookupTeam(`role:${r}`);
      if (byPrefixed) return byPrefixed;
      const byRaw = lookupTeam(r);
      if (byRaw) return byRaw;
    }
  }
  return issuer.default_team_id;
}

function expandAllowedAudiences(audiences: readonly string[]): string[] {
  const out = new Set<string>();
  for (const raw of audiences) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const normalized = normalizeUrlNoTrailingSlash(trimmed);
    out.add(trimmed);
    out.add(normalized);
  }
  return [...out];
}

function mapWagErrorToInboundAuthError(error: unknown): InboundAuthError {
  if (error instanceof InboundAuthError) {
    return error;
  }
  if (error instanceof WagVerificationError) {
    if (error.code === "claims_invalid" && error.message.includes("org_id")) {
      return new InboundAuthError(401, "org_mismatch", error.message);
    }
    return new InboundAuthError(401, error.code, error.message);
  }
  return new InboundAuthError(
    401,
    "invalid_token",
    error instanceof Error ? error.message : "Token verification failed.",
  );
}

export class RouterJwksVerifier {
  private readonly expectedIssuer: string | null;
  private readonly jwksUrl: string | null;
  private readonly jwksFile: string | null;
  private readonly requestTimeoutMs: number;
  private keys: JwkRecord[] = [];
  private lastFetchMs = 0;
  private readonly externalIssuerJwksCache = new Map<
    string,
    { keys: PdpSnapshotPublicWagJwk[]; fetchedAtMs: number }
  >();
  private readonly externalIssuerRefreshAttemptMs = new Map<string, number>();

  constructor(params: {
    controlPlaneUrl?: string;
    jwksFile?: string;
    requestTimeoutMs?: number;
  }) {
    this.expectedIssuer = params.controlPlaneUrl
      ? params.controlPlaneUrl.replace(/\/+$/, "")
      : null;
    this.jwksUrl = params.controlPlaneUrl
      ? params.controlPlaneUrl.replace(/\/+$/, "") + "/.well-known/jwks.json"
      : null;
    this.jwksFile = params.jwksFile ?? null;
    this.requestTimeoutMs = params.requestTimeoutMs ?? 10_000;
  }

  setStaticJwks(doc: JwksDocument): void {
    this.keys = doc.keys.filter((k) => k && k.d === undefined);
    this.lastFetchMs = Date.now();
  }

  async ensureKeys(forceRefresh = false): Promise<JwkRecord[]> {
    if (this.jwksFile) {
      const raw = JSON.parse(readFileSync(this.jwksFile, "utf8")) as JwksDocument;
      if (!raw || !Array.isArray(raw.keys)) {
        throw new Error("jwks_file_invalid");
      }
      this.keys = raw.keys.filter((k) => k && k.d === undefined);
      return this.keys;
    }
    const now = Date.now();
    if (!forceRefresh && this.keys.length > 0 && now - this.lastFetchMs < 300_000) {
      return this.keys;
    }
    if (forceRefresh && now - this.lastFetchMs < 15_000 && this.keys.length > 0) {
      return this.keys;
    }
    if (!this.jwksUrl) {
      if (this.keys.length > 0) return this.keys;
      throw new Error("jwks_source_not_configured");
    }
    const resp = await fetch(this.jwksUrl, {
      method: "GET",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(this.requestTimeoutMs),
    });
    if (!resp.ok) {
      throw new Error("jwks_fetch_http_" + resp.status);
    }
    const body = (await resp.json()) as JwksDocument;
    if (!body || !Array.isArray(body.keys)) {
      throw new Error("jwks_payload_invalid");
    }
    this.keys = body.keys.filter((k) => k && k.d === undefined);
    this.lastFetchMs = now;
    return this.keys;
  }

  private selectPublicEs256Keys(keys: JwkRecord[], kid?: string): PublicJwk[] {
    const publicKeys = extractPublicJwks(keys).filter(
      (k) =>
        k.kty === "EC" &&
        k.crv === "P-256" &&
        (k.alg === undefined || k.alg === "ES256"),
    );
    if (kid) {
      return publicKeys.filter((k) => k.kid === kid);
    }
    return publicKeys;
  }

  async verifyEs256Jwt(
    jwt: string,
    expectedTyp: string,
    options: { expectedAud?: string; checkIssuer?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const decoded = decodeCompactJws(jwt.trim(), ["ES256"]);
    if (decoded.header.typ !== expectedTyp) {
      throw new Error("jwt_unexpected_typ:" + String(decoded.header.typ));
    }
    const kid = typeof decoded.header.kid === "string" ? decoded.header.kid : undefined;
    let keys = await this.ensureKeys(false);
    let candidates = this.selectPublicEs256Keys(keys, kid);
    if (candidates.length === 0) {
      keys = await this.ensureKeys(true);
      candidates = this.selectPublicEs256Keys(keys, kid);
    }
    if (candidates.length === 0) {
      throw new Error("jwt_no_matching_jwk");
    }
    let verified = false;
    for (const jwk of candidates) {
      try {
        if (await verifyJwsSignature(decoded, jwk)) {
          verified = true;
          break;
        }
      } catch {
        // Try next candidate key.
      }
    }
    if (!verified) {
      throw new Error("jwt_signature_invalid");
    }
    const payload = decoded.payload;
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === "number" && nowSec - CLOCK_SKEW_SECONDS >= payload.exp) {
      throw new Error("jwt_expired");
    }
    if (typeof payload.nbf === "number" && nowSec + CLOCK_SKEW_SECONDS < payload.nbf) {
      throw new Error("jwt_not_yet_valid");
    }
    if (options.expectedAud !== undefined) {
      const aud = payload.aud;
      const audMatch = Array.isArray(aud)
        ? aud.includes(options.expectedAud)
        : aud === options.expectedAud;
      if (!audMatch) {
        throw new Error("jwt_audience_mismatch");
      }
    }
    if (
      options.checkIssuer &&
      this.expectedIssuer !== null &&
      typeof payload.iss === "string" &&
      payload.iss.trim().length > 0
    ) {
      if (normalizeUrlNoTrailingSlash(payload.iss) !== this.expectedIssuer) {
        throw new Error("jwt_issuer_mismatch");
      }
    }
    return payload;
  }

  async verifySnapshotJwt(
    jwt: string,
    options: { maxStalenessSeconds?: number } = {},
  ): Promise<PdpSnapshotPayload> {
    const rawPayload = await this.verifyEs256Jwt(jwt, PDP_SNAPSHOT_JWT_TYP, {
      checkIssuer: true,
    });
    const parsed = PdpSnapshotPayloadSchema.parse(rawPayload);
    const nowMs = Date.now();
    const generatedAtMs = Date.parse(parsed.generated_at);
    if (
      !Number.isFinite(generatedAtMs) ||
      generatedAtMs - nowMs > MAX_FUTURE_SNAPSHOT_SKEW_MS
    ) {
      throw new Error("snapshot_generated_at_invalid");
    }
    if (typeof rawPayload.expires_at === "string") {
      const expiresAtMs = Date.parse(rawPayload.expires_at);
      if (!Number.isFinite(expiresAtMs) || nowMs >= expiresAtMs) {
        throw new Error("snapshot_expired");
      }
    }
    if (
      options.maxStalenessSeconds !== undefined &&
      rawPayload.exp === undefined &&
      rawPayload.expires_at === undefined
    ) {
      const maxAgeMs = Math.max(options.maxStalenessSeconds, 300) * 1000;
      if (nowMs - generatedAtMs > maxAgeMs) {
        throw new Error("snapshot_generated_at_stale");
      }
    }
    return parsed;
  }

  async verifyStepupTokenJwt(jwt: string): Promise<PdpStepupTokenClaims> {
    const payload = await this.verifyEs256Jwt(jwt, PDP_STEPUP_TOKEN_TYP, {
      expectedAud: PDP_JWT_AUDIENCE,
      checkIssuer: true,
    });
    return PdpStepupTokenClaimsSchema.parse(payload);
  }

  private async refreshExternalIssuerJwks(
    issuer: PdpSnapshotTrustedWorkloadIssuer,
  ): Promise<PdpSnapshotPublicWagJwk[] | null> {
    const now = Date.now();
    const lastAttempt = this.externalIssuerRefreshAttemptMs.get(issuer.id);
    if (lastAttempt !== undefined && now - lastAttempt < EXTERNAL_JWKS_REFRESH_COOLDOWN_MS) {
      return this.externalIssuerJwksCache.get(issuer.id)?.keys ?? null;
    }
    if (this.externalIssuerRefreshAttemptMs.size >= 500) {
      this.externalIssuerRefreshAttemptMs.clear();
    }
    this.externalIssuerRefreshAttemptMs.set(issuer.id, now);

    const allowLocalhost = allowLocalhostForDev();
    const checkedFetch = createSsrfCheckedFetch();
    try {
      const jwksUri =
        issuer.jwks_uri ??
        issuer.discovered_jwks_uri ??
        (
          await discoverWagIssuer(issuer.issuer_url, {
            fetch: checkedFetch,
            timeoutMs: DISCOVERY_TIMEOUT_MS,
            allowInsecureLocalhost: allowLocalhost,
          })
        ).jwksUri;
      const cache = new JwksCache({
        fetch: checkedFetch,
        timeoutMs: DISCOVERY_TIMEOUT_MS,
        allowInsecureLocalhost: allowLocalhost,
      });
      const rawKeys = await cache.getKeys(jwksUri, { forceRefresh: true });
      const fetched = extractValidatedWagJwks(rawKeys);
      if (fetched.length > 0) {
        if (this.externalIssuerJwksCache.size >= 200) {
          this.externalIssuerJwksCache.clear();
        }
        this.externalIssuerJwksCache.set(issuer.id, {
          keys: fetched,
          fetchedAtMs: now,
        });
        return fetched;
      }
    } catch {
      return null;
    }
    return null;
  }

  /**
   * Verifies an inbound HTTP `Authorization: Bearer <token>` for `arctl router --listen/--port`
   * when `--inbound-auth` is `"ar-as"` or `"wag"`, backed by `@agentregistrar/wag@0.2.0`.
   *
   * - Path 1: Agent Registrar RFC 9068 `at+jwt` tokens (in both `"ar-as"` and `"wag"` modes)
   *   verified offline against the Broker ES256 JWKS (`verifyAccessToken`).
   * - Path 2: Direct inbound WAG assertions (in `"wag"` mode) verified offline against
   *   `snapshot.trusted_workload_issuers` cached JWKS (`verifyWagToken`).
   * - Fails closed (`401` on invalid/untrusted token, `403` on revoked/suspended/unprovisioned agent).
   */
  async verifyInboundBearerToken(
    rawToken: string,
    options: {
      mode: Exclude<RouterInboundAuthMode, "none">;
      snapshot: PdpSnapshotPayload;
      brokerIssuer: string;
      expectedAudience?: string | readonly string[];
      fallbackDirectAudience?: string;
      allowLiveJwksRefresh?: boolean;
    },
  ): Promise<VerifiedInboundWagIdentity> {
    const token = rawToken.trim();
    if (!token) {
      throw new InboundAuthError(401, "missing_bearer_token", "Missing Bearer token.");
    }

    let decoded;
    try {
      decoded = decodeCompactJws(token);
    } catch (error) {
      throw mapWagErrorToInboundAuthError(error);
    }

    const { snapshot, mode } = options;
    const rawAudiences =
      options.expectedAudience === undefined
        ? []
        : Array.isArray(options.expectedAudience)
          ? [...options.expectedAudience]
          : [options.expectedAudience];
    const allowedAudiences = expandAllowedAudiences(rawAudiences);
    const effectiveAudiences = new Set<string>(allowedAudiences);
    if (effectiveAudiences.size === 0) {
      for (const gwRes of snapshot.gateway_resources ?? []) {
        effectiveAudiences.add(gwRes.resource_uri);
        effectiveAudiences.add(normalizeUrlNoTrailingSlash(gwRes.resource_uri));
      }
      if (options.fallbackDirectAudience) {
        effectiveAudiences.add(options.fallbackDirectAudience);
        effectiveAudiences.add(normalizeUrlNoTrailingSlash(options.fallbackDirectAudience));
      }
    }
    const audienceList = [...effectiveAudiences];
    const normalizedBrokerIssuer = normalizeUrlNoTrailingSlash(options.brokerIssuer);
    const allowInsecureLocalhost =
      allowLocalhostForDev() || isLocalhostUrl(normalizedBrokerIssuer);
    const normalizedTyp = normalizeJwtTyp(decoded.header.typ);
    const payloadIss =
      typeof decoded.payload.iss === "string" ? decoded.payload.iss.trim() : "";

    // Path 1: Agent Registrar RFC 9068 ES256 Gateway Access Token (`at+jwt`)
    // In `wag` mode, route `at+jwt` to Path 1 only when `iss === brokerIssuer`
    // (or in `ar-as` mode where `at+jwt` from brokerIssuer is strictly required).
    const isBrokerAtJwt =
      normalizedTyp === OAUTH_JWT_ACCESS_TOKEN_TYP &&
      (mode === "ar-as" || payloadIss === normalizedBrokerIssuer);

    if (isBrokerAtJwt) {
      if (audienceList.length === 0) {
        throw new InboundAuthError(
          401,
          "audience_not_configured",
          "Gateway access token verification requires --public-url (or a gateway_resources entry in snapshot) to enforce aud.",
        );
      }

      let brokerKeys: JwkRecord[];
      try {
        brokerKeys = await this.ensureKeys(false);
      } catch (err) {
        throw new InboundAuthError(
          401,
          "jwks_unavailable",
          err instanceof Error ? err.message : "Broker JWKS unavailable.",
        );
      }

      let parsedExtra: z.infer<typeof ArGatewayAccessTokenExtraClaimsSchema> | null =
        null;
      const runAccessVerify = async (keys: JwkRecord[]) =>
        verifyAccessToken(token, {
          expectedIssuer: normalizedBrokerIssuer,
          expectedAudience: audienceList,
          expectedTyp: OAUTH_JWT_ACCESS_TOKEN_TYP,
          allowedAlgorithms: ["ES256"],
          jwks: { keys },
          allowInsecureLocalhost,
          validateClaims: (claims) => {
            const parsed = ArGatewayAccessTokenExtraClaimsSchema.safeParse(claims);
            if (!parsed.success) {
              throw new WagVerificationError(
                "claims_invalid",
                parsed.error.issues[0]?.message ??
                  "Invalid gateway access token extension claims.",
              );
            }
            if (parsed.data.org_id !== snapshot.org.id) {
              throw new WagVerificationError(
                "claims_invalid",
                "Gateway access token org_id does not match router organization.",
              );
            }
            parsedExtra = parsed.data;
          },
        });

      let verified;
      try {
        try {
          verified = await runAccessVerify(brokerKeys);
        } catch (firstErr) {
          if (
            firstErr instanceof WagVerificationError &&
            firstErr.code === "jwks_no_matching_key"
          ) {
            const refreshed = await this.ensureKeys(true);
            verified = await runAccessVerify(refreshed);
          } else {
            throw firstErr;
          }
        }
      } catch (error) {
        throw mapWagErrorToInboundAuthError(error);
      }

      const extra = parsedExtra!;
      const agent = snapshot.agents.find((a) => a.id === verified.subject) ?? null;
      if (!agent) {
        throw new InboundAuthError(
          403,
          "agent_not_found",
          `Agent '${verified.subject}' is not present in the active policy snapshot.`,
        );
      }
      if (agent.org_id !== snapshot.org.id) {
        throw new InboundAuthError(
          403,
          "org_mismatch",
          "Agent does not belong to this router's organization.",
        );
      }
      if (agent.status === "suspended") {
        throw new InboundAuthError(403, "agent_suspended", "Agent is suspended.");
      }
      if (agent.status !== "active") {
        throw new InboundAuthError(403, "agent_revoked", "Agent has been revoked.");
      }

      const tokenScopes = verified.scopes;
      const maintainerSub =
        agent.owner_type === "human"
          ? agent.owner_human_sub
          : (agent.steward_sub ?? extra.maintainer_sub ?? "");
      const callerSub = resolveTeamCallerSub(snapshot, agent, maintainerSub);
      const callerScopes = resolveWagCallerScopes({
        snapshot,
        tokenScopes,
        agent,
        ephemeralAutoProvisioned: false,
      });

      const actSub =
        verified.claims.act && typeof verified.claims.act.sub === "string"
          ? verified.claims.act.sub
          : null;
      const actIss =
        verified.claims.act && typeof verified.claims.act.iss === "string"
          ? verified.claims.act.iss
          : null;
      const externalIss = extra.external_iss ?? actIss;
      const externalSub = extra.external_sub ?? actSub ?? agent.external_sub ?? null;

      const modeDToken: VerifiedModeDSignal = {
        present: true,
        valid: true,
        path: "gateway_access_token",
        agentId: agent.id,
        orgId: extra.org_id,
        maintainerSub: maintainerSub || null,
        scopes: tokenScopes,
        externalIss,
        externalSub,
        aud: verified.audience,
      };

      return {
        tokenKind: "at_jwt",
        propagationMode: "mode_d_wag",
        agentId: agent.id,
        agentStatus: "active",
        teamId: extra.team_id ?? agent.team_id ?? null,
        maintainerSub,
        maintainerHumanId:
          agent.owner_type === "human"
            ? agent.human_id
            : (agent.steward_human_id ?? null),
        callerSub,
        callerScopes,
        externalIss,
        externalSub,
        ephemeralAutoProvisioned: false,
        modeDToken,
      };
    }

    // Path 2: Direct Inbound WAG (only allowed in `--inbound-auth wag`)
    if (mode !== "wag") {
      throw new InboundAuthError(
        401,
        "invalid_token_type",
        `Expected '${OAUTH_JWT_ACCESS_TOKEN_TYP}' token in '--inbound-auth ar-as' mode.`,
      );
    }

    if (!payloadIss) {
      throw new InboundAuthError(401, "claims_invalid", "WAG token missing iss claim.");
    }

    // Exact RFC 7523 §3 / WAG §6.1 Simple String Comparison (no trailing-slash stripping).
    const trustedIssuers = snapshot.trusted_workload_issuers ?? [];
    const matchingIssuers = trustedIssuers.filter((issuer) => {
      if (issuer.issuer_url.trim() !== payloadIss) {
        return false;
      }
      if (
        isKnownSharedWagIssuer(issuer.issuer_url) &&
        !(issuer.tenant_claim_name && issuer.tenant_claim_value) &&
        !issuer.subject_prefix
      ) {
        return false;
      }
      if (issuer.tenant_claim_name || issuer.tenant_claim_value) {
        if (!issuer.tenant_claim_name || !issuer.tenant_claim_value) {
          return false;
        }
        if (!Object.hasOwn(decoded.payload, issuer.tenant_claim_name)) {
          return false;
        }
        const claimVal = decoded.payload[issuer.tenant_claim_name];
        if (typeof claimVal !== "string" || claimVal !== issuer.tenant_claim_value) {
          return false;
        }
      }
      if (issuer.subject_prefix) {
        const rawSub = decoded.payload.sub;
        if (typeof rawSub !== "string" || !rawSub.startsWith(issuer.subject_prefix)) {
          return false;
        }
      }
      if (issuer.expected_aud_tenant) {
        const rawAudTenant = decoded.payload.aud_tenant;
        if (typeof rawAudTenant !== "string" || rawAudTenant !== issuer.expected_aud_tenant) {
          return false;
        }
      }
      return true;
    });

    if (matchingIssuers.length === 0) {
      throw new InboundAuthError(
        401,
        "untrusted_issuer",
        `No trusted workload issuer in org policy matched '${payloadIss}' and tenant constraints.`,
      );
    }
    if (matchingIssuers.length > 1) {
      throw new InboundAuthError(
        401,
        "ambiguous_issuer",
        `Multiple trusted workload issuers matched '${payloadIss}'; fail-closed.`,
      );
    }

    const issuer = matchingIssuers[0]!;

    if (audienceList.length === 0) {
      throw new InboundAuthError(
        401,
        "audience_not_configured",
        "Direct WAG verification requires --public-url (or a gateway_resources entry in snapshot) to enforce aud.",
      );
    }

    const cachedLiveJwks = this.externalIssuerJwksCache.get(issuer.id)?.keys ?? null;
    const initialKeys = extractValidatedWagJwks(
      cachedLiveJwks && cachedLiveJwks.length > 0
        ? cachedLiveJwks
        : issuer.cached_jwks?.keys,
    );

    const buildProvider = (
      keys: readonly PdpSnapshotPublicWagJwk[],
    ): WagProviderRegistration => ({
      id: issuer.id,
      issuer: issuer.issuer_url,
      profile: issuer.profile,
      jwks: keys.length > 0 ? { keys } : null,
      ...(issuer.tenant_claim_name
        ? { tenantClaimName: issuer.tenant_claim_name }
        : {}),
      ...(issuer.tenant_claim_value
        ? { tenantClaimValue: issuer.tenant_claim_value }
        : {}),
      ...(issuer.subject_prefix ? { subjectPrefix: issuer.subject_prefix } : {}),
      ...(issuer.expected_aud_tenant
        ? { expectedAudTenant: issuer.expected_aud_tenant }
        : {}),
    });

    let verified;
    try {
      const runWagVerify = async (keys: readonly PdpSnapshotPublicWagJwk[]) =>
        verifyWagToken(token, {
          providers: [buildProvider(keys)],
          expectedAudience: audienceList,
          allowInsecureLocalhost,
        });

      if (initialKeys.length > 0) {
        try {
          verified = await runWagVerify(initialKeys);
        } catch (firstErr) {
          if (
            options.allowLiveJwksRefresh === true &&
            firstErr instanceof WagVerificationError &&
            (firstErr.code === "jwks_no_matching_key" ||
              firstErr.code === "jwks_unavailable")
          ) {
            const refreshed = await this.refreshExternalIssuerJwks(issuer);
            if (!refreshed || refreshed.length === 0) {
              throw firstErr;
            }
            verified = await runWagVerify(refreshed);
          } else {
            throw firstErr;
          }
        }
      } else if (options.allowLiveJwksRefresh === true) {
        const refreshed = await this.refreshExternalIssuerJwks(issuer);
        if (!refreshed || refreshed.length === 0) {
          throw new InboundAuthError(
            401,
            "jwks_unavailable",
            "No cached or refreshed JWKS available for trusted workload issuer.",
          );
        }
        verified = await runWagVerify(refreshed);
      } else {
        throw new InboundAuthError(
          401,
          "jwks_unavailable",
          "No cached JWKS keys available for trusted workload issuer.",
        );
      }
    } catch (error) {
      throw mapWagErrorToInboundAuthError(error);
    }

    const wagClaims = verified.claims;
    const existingAgent =
      snapshot.agents.find(
        (a) =>
          a.external_issuer_id === issuer.id &&
          a.external_sub === verified.subject,
      ) ?? null;

    const tokenScopes = parseScopeList(undefined, wagClaims.scope);
    const effectiveDirectScopes = (() => {
      const allowed = issuer.allowed_scopes.map((s) => s.trim()).filter(Boolean);
      if (allowed.length === 0) {
        throw new InboundAuthError(
          403,
          "invalid_scope",
          "Trusted workload issuer has no allowed_scopes configured.",
        );
      }
      if (wagClaims.scope === undefined) {
        return allowed;
      }
      const allowedSet = new Set(allowed);
      const intersected = tokenScopes.filter((s) => allowedSet.has(s));
      if (intersected.length === 0) {
        throw new InboundAuthError(
          403,
          "invalid_scope",
          "WAG token scopes are not permitted by this trusted workload issuer.",
        );
      }
      return intersected;
    })();

    const claimMaintainer =
      typeof wagClaims.maintainer === "string" && wagClaims.maintainer.trim().length > 0
        ? wagClaims.maintainer.trim()
        : null;

    if (existingAgent) {
      if (existingAgent.org_id !== snapshot.org.id) {
        throw new InboundAuthError(
          403,
          "org_mismatch",
          "Mapped federated agent does not belong to this router's organization.",
        );
      }
      if (existingAgent.status === "suspended") {
        throw new InboundAuthError(403, "agent_suspended", "Agent is suspended.");
      }
      if (existingAgent.status !== "active") {
        throw new InboundAuthError(403, "agent_revoked", "Agent has been revoked.");
      }

      const maintainerSub =
        existingAgent.owner_type === "human"
          ? existingAgent.owner_human_sub
          : (existingAgent.steward_sub ??
              issuer.default_steward_sub ??
              claimMaintainer ??
              "");
      if (!maintainerSub.trim()) {
        throw new InboundAuthError(
          403,
          "missing_accountable_steward",
          "Federated agent has no active accountable maintainer.",
        );
      }
      const callerSub = resolveTeamCallerSub(snapshot, existingAgent, maintainerSub);
      const callerScopes = resolveWagCallerScopes({
        snapshot,
        tokenScopes,
        agent: existingAgent,
        allowedIssuerScopes: issuer.allowed_scopes,
        ephemeralAutoProvisioned: false,
      });

      const modeDToken: VerifiedModeDSignal = {
        present: true,
        valid: true,
        path: "direct_wag",
        agentId: existingAgent.id,
        orgId: snapshot.org.id,
        trustedIssuerId: issuer.id,
        maintainerSub,
        maintainerHumanId:
          existingAgent.owner_type === "human"
            ? existingAgent.human_id
            : (existingAgent.steward_human_id ?? issuer.default_steward_human_id),
        teamId: existingAgent.team_id ?? issuer.default_team_id,
        autoProvisionAgents: issuer.auto_provision_agents,
        scopes: effectiveDirectScopes,
        externalIss: verified.issuer,
        externalSub: verified.subject,
        aud: verified.audience,
      };

      return {
        tokenKind: "direct_wag",
        propagationMode: "mode_d_wag",
        agentId: existingAgent.id,
        agentStatus: "active",
        teamId: existingAgent.team_id ?? null,
        maintainerSub,
        maintainerHumanId:
          existingAgent.owner_type === "human"
            ? existingAgent.human_id
            : (existingAgent.steward_human_id ?? null),
        callerSub,
        callerScopes,
        externalIss: verified.issuer,
        externalSub: verified.subject,
        ephemeralAutoProvisioned: false,
        modeDToken,
      };
    }

    if (!issuer.auto_provision_agents) {
      throw new InboundAuthError(
        403,
        "agent_not_found",
        `External subject '${verified.subject}' is not provisioned and auto_provision_agents is disabled.`,
      );
    }

    const mappedTeamId = resolveClaimMappedTeamId(
      snapshot,
      issuer,
      wagClaims as Record<string, unknown>,
    );
    const team = snapshot.teams.find((t) => t.id === mappedTeamId) ?? null;
    if (!team) {
      throw new InboundAuthError(
        403,
        "missing_default_team",
        "Trusted workload issuer default team was not found in policy snapshot.",
      );
    }
    // Security invariant (P1): fail closed if accountable maintainer is suspended/removed.
    const maintainerSub = issuer.default_steward_sub?.trim() || "";
    if (!maintainerSub) {
      throw new InboundAuthError(
        403,
        "missing_accountable_steward",
        "Trusted workload issuer has no active accountable maintainer (fail-closed).",
      );
    }
    const ephemeralAgentId = deterministicEphemeralAgentId(
      issuer.id,
      verified.subject,
    );
    const callerScopes = resolveWagCallerScopes({
      snapshot,
      tokenScopes,
      agent: null,
      allowedIssuerScopes: issuer.allowed_scopes,
      ephemeralAutoProvisioned: true,
    });

    const modeDToken: VerifiedModeDSignal = {
      present: true,
      valid: true,
      path: "direct_wag",
      agentId: null,
      orgId: snapshot.org.id,
      trustedIssuerId: issuer.id,
      maintainerSub,
      maintainerHumanId: issuer.default_steward_human_id,
      teamId: mappedTeamId,
      autoProvisionAgents: true,
      scopes: effectiveDirectScopes,
      externalIss: verified.issuer,
      externalSub: verified.subject,
      aud: verified.audience,
    };

    return {
      tokenKind: "direct_wag",
      propagationMode: "mode_d_wag",
      agentId: ephemeralAgentId,
      agentStatus: "active",
      teamId: mappedTeamId,
      maintainerSub,
      maintainerHumanId: issuer.default_steward_human_id,
      callerSub: maintainerSub,
      callerScopes,
      externalIss: verified.issuer,
      externalSub: verified.subject,
      ephemeralAutoProvisioned: true,
      modeDToken,
    };
  }
}

export { OAUTH_JWT_ACCESS_TOKEN_TYP, WAG_TYP };
