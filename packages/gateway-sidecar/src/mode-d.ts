/**
 * Offline Mode D (`mode_d_wag`) JWT verification for `@agentregistrar/gateway-sidecar`.
 *
 * Zero database or broker-secret dependencies: uses only `jose`, `zod`, and
 * public ES256 JWKS from the sidecar's broker JWKS cache (Path D1
 * `ar-gw-access+jwt`) or the verified signed policy snapshot's
 * `trusted_workload_issuers[].cached_jwks` (Path D2 direct WAG / Claude Tag).
 */
import {
  decodeProtectedHeader,
  importJWK,
  jwtVerify,
  type JSONWebKeySet,
  type JWK,
  type ProtectedHeaderParameters,
} from "jose";
import { z } from "zod";
import type { VerifiedModeDSignal } from "@agentregistrar/broker-core/pdp/evaluate";
import {
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  GW_ACCESS_TOKEN_TYP,
  PDP_ES256_ALG,
  PdpSnapshotPublicEs256JwkSchema,
  WAG_MAX_CLOCK_SKEW_SECONDS,
  WAG_MAX_TTL_SECONDS,
  WAG_TYP,
  isKnownSharedWagIssuer,
  type PdpSnapshotPayload,
  type PdpSnapshotPublicEs256Jwk,
  type PdpSnapshotTrustedWorkloadIssuer,
} from "./contracts.js";

const FORBIDDEN_HEADER_PARAMS = ["jwk", "jku", "x5u", "x5c"] as const;
const OPAQUE_AR_TOKEN_PREFIXES = [
  "ar_gw_",
  "ar_cli_",
  "ar_org_",
  "mca_",
  "mcr_",
] as const;
const DISCOVERY_MAX_BYTES = 256 * 1024;
const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });

const WagAudienceSchema = z.union([
  z.string().min(1),
  z.tuple([z.string().min(1)]),
]);

const GatewayAccessTokenClaimsSchema = z
  .object({
    iss: z.string().min(1),
    sub: z.string().min(1),
    aud: WagAudienceSchema,
    jti: z.string().min(1),
    iat: z.number().int(),
    exp: z.number().int(),
    nbf: z.number().int().optional(),
    org_id: z.string().uuid(),
    team_id: z.string().uuid().nullable().optional(),
    steward_sub: z.string().min(1),
    scopes: z.array(z.string().min(1)).optional(),
    scope: z.string().optional(),
    external_iss: z.string().min(1).optional(),
    external_sub: z.string().min(1).optional(),
  })
  .passthrough();

const WagClaimsSchema = z
  .object({
    iss: z.string().min(1),
    sub: z.string().min(1),
    aud: WagAudienceSchema,
    exp: z.number().int(),
    iat: z.number().int(),
    nbf: z.number().int().optional(),
    jti: z.string().min(1),
    scope: z.string().optional(),
    tenant: z.string().min(1).optional(),
    aud_tenant: z.string().min(1).optional(),
    workspace: z.string().min(1).optional(),
    agent_id: z.string().min(1).optional(),
    nickname: z.string().max(256).optional(),
    platform: z.string().min(1).optional(),
    roles: z.array(z.string().min(1)).optional(),
    ar_steward: z.string().min(1).optional(),
  })
  .passthrough();

const OidcDiscoverySchema = z
  .object({
    issuer: z.string().url(),
    jwks_uri: z.string().url(),
  })
  .passthrough();

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeUrlNoTrailingSlash(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

function stripBearerPrefix(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const match = /^Bearer\s+(.+)$/i.exec(trimmed);
  const token = (match?.[1] ?? trimmed).trim();
  return token.length > 0 ? token : null;
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  if (!segment || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    return null;
  }
  try {
    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    const pad = (4 - (normalized.length % 4)) % 4;
    const binary = atob(normalized + "=".repeat(pad));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const parsed: unknown = JSON.parse(utf8DecoderFatal.decode(bytes));
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function peekCompactJws(jwt: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
} | null {
  const parts = jwt.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return null;
  }
  const header = decodeBase64UrlJson(parts[0]);
  const payload = decodeBase64UrlJson(parts[1]);
  if (!header || !payload) {
    return null;
  }
  return { header, payload };
}

function extractPublicEs256Keys(rawKeys: readonly unknown[]): PdpSnapshotPublicEs256Jwk[] {
  const keys: PdpSnapshotPublicEs256Jwk[] = [];
  for (const entry of rawKeys) {
    if (!isRecord(entry) || entry.d !== undefined) {
      continue;
    }
    const parsed = PdpSnapshotPublicEs256JwkSchema.safeParse({
      kty: entry.kty,
      crv: entry.crv,
      x: entry.x,
      y: entry.y,
      ...(typeof entry.kid === "string" && entry.kid.length > 0
        ? { kid: entry.kid }
        : {}),
      ...(entry.alg === PDP_ES256_ALG ? { alg: PDP_ES256_ALG } : {}),
      ...(entry.use === "sig" ? { use: "sig" } : {}),
    });
    if (parsed.success) {
      keys.push(parsed.data);
    }
  }
  return keys;
}

function findMatchingKey(
  keys: readonly PdpSnapshotPublicEs256Jwk[],
  kid: string | null,
): PdpSnapshotPublicEs256Jwk | null {
  if (kid !== null) {
    return keys.find((entry) => entry.kid === kid) ?? null;
  }
  return keys.length === 1 ? keys[0]! : null;
}

function normalizeScopeList(
  scopes?: readonly string[],
  scopeString?: string,
): string[] {
  const out = new Set<string>();
  for (const entry of scopes ?? []) {
    const trimmed = entry.trim();
    if (trimmed) out.add(trimmed);
  }
  if (typeof scopeString === "string") {
    for (const part of scopeString.split(/\s+/)) {
      const trimmed = part.trim();
      if (trimmed) out.add(trimmed);
    }
  }
  return [...out];
}

function resolveDirectWagScopes(
  issuerAllowedScopes: readonly string[],
  claimScope: string | undefined,
): string[] {
  const allowed = issuerAllowedScopes
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (claimScope === undefined) {
    return allowed;
  }
  const allowedSet = new Set(allowed);
  return claimScope
    .split(/\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && allowedSet.has(s));
}

function resolveTeamId(
  snapshot: PdpSnapshotPayload,
  issuer: PdpSnapshotTrustedWorkloadIssuer,
  claims: Record<string, unknown>,
): string {
  const map = issuer.claim_team_map;
  if (map && Object.keys(map).length > 0) {
    const teamIds = new Set(snapshot.teams.map((t) => t.id));
    const lookupMappedTeam = (key: string): string | null => {
      if (!Object.hasOwn(map, key)) {
        return null;
      }
      const mapped = map[key];
      return mapped && teamIds.has(mapped) ? mapped : null;
    };

    const workspace =
      typeof claims.workspace === "string" ? claims.workspace.trim() : "";
    if (workspace) {
      const byPrefixed = lookupMappedTeam(`workspace:${workspace}`);
      if (byPrefixed) {
        return byPrefixed;
      }
      const byRaw = lookupMappedTeam(workspace);
      if (byRaw) {
        return byRaw;
      }
    }
    if (Array.isArray(claims.roles)) {
      for (const role of claims.roles) {
        if (typeof role === "string") {
          const trimmed = role.trim();
          if (!trimmed) continue;
          const byPrefixed = lookupMappedTeam(`role:${trimmed}`);
          if (byPrefixed) {
            return byPrefixed;
          }
          const byRaw = lookupMappedTeam(trimmed);
          if (byRaw) {
            return byRaw;
          }
        }
      }
    }
  }
  return issuer.default_team_id;
}

function shouldVerifyAsModeD(params: {
  token: string;
  peeked: { header: Record<string, unknown>; payload: Record<string, unknown> } | null;
  snapshot: PdpSnapshotPayload;
  hasOtherAgentSignal: boolean;
  hasHumanSub: boolean;
  explicitAuthorizationToken?: boolean;
}): boolean {
  for (const prefix of OPAQUE_AR_TOKEN_PREFIXES) {
    if (params.token.startsWith(prefix)) {
      return false;
    }
  }

  if (params.peeked) {
    const typ =
      typeof params.peeked.header.typ === "string"
        ? params.peeked.header.typ
        : null;
    if (typ === GW_ACCESS_TOKEN_TYP || typ === WAG_TYP) {
      return true;
    }
    const iss =
      typeof params.peeked.payload.iss === "string"
        ? normalizeUrlNoTrailingSlash(params.peeked.payload.iss)
        : "";
    if (iss) {
      const matchesIssuer = (params.snapshot.trusted_workload_issuers ?? []).some(
        (entry) => normalizeUrlNoTrailingSlash(entry.issuer_url) === iss,
      );
      if (matchesIssuer) {
        return true;
      }
    }
  }

  if (params.explicitAuthorizationToken) {
    return true;
  }

  return !params.hasOtherAgentSignal && !params.hasHumanSub;
}

function validateProtectedHeader(jwt: string): {
  ok: true;
  header: ProtectedHeaderParameters;
} | {
  ok: false;
  errorCode: string;
} {
  let header: ProtectedHeaderParameters;
  try {
    header = decodeProtectedHeader(jwt);
  } catch {
    return { ok: false, errorCode: "invalid_wag_token" };
  }
  const rawRecord = header as Record<string, unknown>;
  for (const forbidden of FORBIDDEN_HEADER_PARAMS) {
    if (rawRecord[forbidden] !== undefined) {
      return { ok: false, errorCode: "invalid_wag_token" };
    }
  }
  if (header.alg !== PDP_ES256_ALG) {
    return { ok: false, errorCode: "invalid_wag_token" };
  }
  return { ok: true, header };
}

function matchAudience(
  audClaim: string | [string],
  allowedAudiences: readonly string[],
): { ok: boolean; aud: string } {
  const actual = Array.isArray(audClaim) ? audClaim[0] : audClaim;
  const normalizedActual = normalizeUrlNoTrailingSlash(actual);
  const normalizedAllowed = allowedAudiences.map(normalizeUrlNoTrailingSlash);
  const ok =
    normalizedAllowed.includes(actual) ||
    normalizedAllowed.includes(normalizedActual);
  return { ok, aud: actual };
}

async function readBoundedJson(response: Response): Promise<unknown> {
  const contentLength = response.headers.get("content-length");
  if (
    contentLength !== null &&
    /^\d+$/.test(contentLength) &&
    Number(contentLength) > DISCOVERY_MAX_BYTES
  ) {
    throw new Error("jwks_response_too_large");
  }
  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > DISCOVERY_MAX_BYTES) {
    throw new Error("jwks_response_too_large");
  }
  return JSON.parse(utf8DecoderFatal.decode(new Uint8Array(buffer))) as unknown;
}

function assertValidHttpsJwksUri(rawUri: string): string {
  const trimmed = rawUri.trim();
  if (!trimmed || /\s/.test(trimmed)) {
    throw new Error("invalid_jwks_uri");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("invalid_jwks_uri");
  }
  if (
    parsed.protocol !== "https:" ||
    !parsed.hostname ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error("invalid_jwks_uri");
  }
  return trimmed;
}

async function fetchIssuerEs256JwksLive(
  issuer: PdpSnapshotTrustedWorkloadIssuer,
  timeoutMs: number,
): Promise<PdpSnapshotPublicEs256Jwk[]> {
  let jwksUri = issuer.jwks_uri ?? null;
  if (!jwksUri) {
    const normalizedIssuer = normalizeUrlNoTrailingSlash(issuer.issuer_url);
    const parsedIssuer = new URL(normalizedIssuer);
    const pathPart =
      parsedIssuer.pathname === "/"
        ? ""
        : parsedIssuer.pathname.replace(/\/+$/, "");
    const candidates = Array.from(
      new Set([
        `${normalizedIssuer}/.well-known/openid-configuration`,
        `${parsedIssuer.origin}/.well-known/oauth-authorization-server${pathPart}`,
        `${normalizedIssuer}/.well-known/oauth-authorization-server`,
      ]),
    );
    for (const url of candidates) {
      const res = await fetch(url, {
        method: "GET",
        headers: { accept: "application/json" },
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.status < 200 || res.status > 299) {
        continue;
      }
      const body = await readBoundedJson(res);
      const parsed = OidcDiscoverySchema.safeParse(body);
      if (!parsed.success) {
        continue;
      }
      if (parsed.data.issuer !== normalizedIssuer) {
        throw new Error("issuer_metadata_mismatch");
      }
      jwksUri = assertValidHttpsJwksUri(parsed.data.jwks_uri);
      break;
    }
  }

  if (!jwksUri) {
    throw new Error("jwks_unavailable");
  }
  const validatedJwksUri = assertValidHttpsJwksUri(jwksUri);

  const response = await fetch(validatedJwksUri, {
    method: "GET",
    headers: { accept: "application/json" },
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (response.status < 200 || response.status > 299) {
    throw new Error(`jwks_http_${response.status}`);
  }
  const body = await readBoundedJson(response);
  if (!isRecord(body) || !Array.isArray(body.keys)) {
    throw new Error("jwks_invalid");
  }
  const keys = extractPublicEs256Keys(body.keys);
  if (keys.length === 0) {
    throw new Error("jwks_invalid");
  }
  return keys;
}

export interface VerifySidecarModeDParams {
  rawToken: string | null | undefined;
  snapshot: PdpSnapshotPayload;
  hasOtherAgentSignal: boolean;
  hasHumanSub: boolean;
  explicitAuthorizationToken?: boolean;
  gatewayResourceUri?: string | null;
  brokerIssuer: string;
  getBrokerJwksForKid: (kid: string | undefined) => Promise<JSONWebKeySet>;
  allowLiveIssuerJwksRefresh: boolean;
  requestTimeoutMs: number;
  getCachedIssuerJwks: (issuerId: string) => PdpSnapshotPublicEs256Jwk[] | null;
  setCachedIssuerJwks: (issuerId: string, keys: PdpSnapshotPublicEs256Jwk[]) => void;
  canRefreshIssuerJwks: (issuerId: string) => boolean;
}

/**
 * Verifies an inbound Mode D token (`ar-gw-access+jwt` Path D1 or direct WAG /
 * Claude Tag Path D2) offline inside `@agentregistrar/gateway-sidecar`.
 */
export async function verifySidecarModeDToken(
  params: VerifySidecarModeDParams,
): Promise<VerifiedModeDSignal | null> {
  const token = stripBearerPrefix(params.rawToken);
  if (!token) {
    return null;
  }

  const peeked = peekCompactJws(token);
  if (
    !shouldVerifyAsModeD({
      token,
      peeked,
      snapshot: params.snapshot,
      hasOtherAgentSignal: params.hasOtherAgentSignal,
      hasHumanSub: params.hasHumanSub,
      explicitAuthorizationToken: params.explicitAuthorizationToken,
    })
  ) {
    return null;
  }

  if (!peeked) {
    return {
      present: true,
      valid: false,
      path: null,
      errorCode: "invalid_wag_token",
    };
  }

  const headerCheck = validateProtectedHeader(token);
  if (!headerCheck.ok) {
    return {
      present: true,
      valid: false,
      path: null,
      errorCode: headerCheck.errorCode,
    };
  }
  const header = headerCheck.header;
  const kid = typeof header.kid === "string" && header.kid.length > 0 ? header.kid : null;
  const typ = typeof header.typ === "string" ? header.typ : null;
  const nowSec = Math.floor(Date.now() / 1000);
  const configuredGatewayResourceUri = params.gatewayResourceUri?.trim() || null;

  // Path D1: Agent Registrar Gateway Access Token (`ar-gw-access+jwt`)
  if (typ === GW_ACCESS_TOKEN_TYP) {
    const peekedExtIss =
      typeof peeked.payload.external_iss === "string"
        ? peeked.payload.external_iss
        : null;
    const peekedExtSub =
      typeof peeked.payload.external_sub === "string"
        ? peeked.payload.external_sub
        : null;

    try {
      const brokerJwks = await params.getBrokerJwksForKid(kid ?? undefined);
      const brokerKeys = extractPublicEs256Keys(brokerJwks.keys as readonly JWK[]);
      const matchedKey = findMatchingKey(brokerKeys, kid);
      if (!matchedKey) {
        return {
          present: true,
          valid: false,
          path: "gateway_access_token",
          errorCode: "wag_jwks_unavailable",
          externalIss: peekedExtIss,
          externalSub: peekedExtSub,
        };
      }

      const key = await importJWK(matchedKey, PDP_ES256_ALG);
      const verified = await jwtVerify(token, key, {
        algorithms: [PDP_ES256_ALG],
        clockTolerance: 30,
        currentDate: new Date(nowSec * 1000),
      });
      const parsed = GatewayAccessTokenClaimsSchema.safeParse(verified.payload);
      if (!parsed.success) {
        return {
          present: true,
          valid: false,
          path: "gateway_access_token",
          errorCode: "invalid_wag_token",
          externalIss: peekedExtIss,
          externalSub: peekedExtSub,
        };
      }
      const claims = parsed.data;
      const expectedIssuer = normalizeUrlNoTrailingSlash(params.brokerIssuer);
      if (normalizeUrlNoTrailingSlash(claims.iss) !== expectedIssuer) {
        return {
          present: true,
          valid: false,
          path: "gateway_access_token",
          errorCode: "invalid_wag_token",
          externalIss: claims.external_iss ?? null,
          externalSub: claims.external_sub ?? null,
        };
      }
      if (claims.org_id !== params.snapshot.org.id) {
        return {
          present: true,
          valid: false,
          path: "gateway_access_token",
          errorCode: "wag_org_mismatch",
          externalIss: claims.external_iss ?? null,
          externalSub: claims.external_sub ?? null,
        };
      }

      const snapshotResources = (params.snapshot.gateway_resources ?? []).map(
        (r) => r.resource_uri,
      );
      const allowedAudiences = configuredGatewayResourceUri
        ? [configuredGatewayResourceUri]
        : snapshotResources;
      if (allowedAudiences.length === 0) {
        return {
          present: true,
          valid: false,
          path: "gateway_access_token",
          errorCode: "wag_audience_mismatch",
          externalIss: claims.external_iss ?? null,
          externalSub: claims.external_sub ?? null,
        };
      }
      const audCheck = matchAudience(claims.aud, allowedAudiences);
      const resolvedAud = audCheck.aud;
      if (!audCheck.ok) {
        return {
          present: true,
          valid: false,
          path: "gateway_access_token",
          errorCode: "wag_audience_mismatch",
          externalIss: claims.external_iss ?? null,
          externalSub: claims.external_sub ?? null,
        };
      }

      if (claims.exp + 30 <= nowSec) {
        return {
          present: true,
          valid: false,
          path: "gateway_access_token",
          errorCode: "wag_token_expired",
          externalIss: claims.external_iss ?? null,
          externalSub: claims.external_sub ?? null,
        };
      }
      if (claims.nbf !== undefined && claims.nbf - 30 > nowSec) {
        return {
          present: true,
          valid: false,
          path: "gateway_access_token",
          errorCode: "wag_token_not_yet_valid",
          externalIss: claims.external_iss ?? null,
          externalSub: claims.external_sub ?? null,
        };
      }

      return {
        present: true,
        valid: true,
        path: "gateway_access_token",
        agentId: claims.sub,
        orgId: claims.org_id,
        stewardSub: claims.steward_sub,
        scopes: normalizeScopeList(claims.scopes, claims.scope),
        externalIss: claims.external_iss ?? null,
        externalSub: claims.external_sub ?? null,
        aud: resolvedAud,
      };
    } catch (error) {
      const joseCode =
        isRecord(error) && typeof error.code === "string" ? error.code : "";
      const joseClaim =
        isRecord(error) && typeof error.claim === "string" ? error.claim : "";
      const errorCode =
        joseCode === "ERR_JWT_EXPIRED"
          ? "wag_token_expired"
          : joseCode === "ERR_JWT_CLAIM_VALIDATION_FAILED" && joseClaim === "nbf"
            ? "wag_token_not_yet_valid"
            : "invalid_wag_token";
      return {
        present: true,
        valid: false,
        path: "gateway_access_token",
        errorCode,
        externalIss: peekedExtIss,
        externalSub: peekedExtSub,
      };
    }
  }

  // Path D2: Direct Inbound WAG (e.g., Claude Tag "Connect a gateway" or standard WAG)
  const peekedIss =
    typeof peeked.payload.iss === "string" ? peeked.payload.iss.trim() : "";
  const peekedSub =
    typeof peeked.payload.sub === "string" ? peeked.payload.sub.trim() : "";
  const peekedAudTenant =
    typeof peeked.payload.aud_tenant === "string"
      ? peeked.payload.aud_tenant.trim()
      : "";

  const issuers = params.snapshot.trusted_workload_issuers ?? [];
  const normalizedPeekedIss = peekedIss
    ? normalizeUrlNoTrailingSlash(peekedIss)
    : "";
  const byIss = normalizedPeekedIss
    ? issuers.filter(
        (entry) =>
          normalizeUrlNoTrailingSlash(entry.issuer_url) === normalizedPeekedIss,
      )
    : [];

  if (byIss.length === 0) {
    return {
      present: true,
      valid: false,
      path: "direct_wag",
      errorCode: "untrusted_workload_issuer",
      externalIss: peekedIss || null,
      externalSub: peekedSub || null,
    };
  }

  const matchedIssuers = byIss.filter((entry) => {
    const claimName = entry.tenant_claim_name?.trim() || null;
    const claimVal = entry.tenant_claim_value?.trim() || null;
    const prefix = entry.subject_prefix?.trim() || null;
    if (
      isKnownSharedWagIssuer(entry.issuer_url) &&
      !(claimName && claimVal) &&
      !prefix
    ) {
      return false;
    }
    if (claimName !== null || claimVal !== null) {
      if (claimName === null || claimVal === null) {
        return false;
      }
      const actual = Object.hasOwn(peeked.payload, claimName)
        ? peeked.payload[claimName]
        : undefined;
      if (typeof actual !== "string" || actual !== claimVal) {
        return false;
      }
    }
    if (prefix !== null && !peekedSub.startsWith(prefix)) {
      return false;
    }
    const expectedAudTenant = entry.expected_aud_tenant?.trim() || null;
    if (expectedAudTenant !== null && peekedAudTenant !== expectedAudTenant) {
      return false;
    }
    return true;
  });

  if (matchedIssuers.length !== 1) {
    return {
      present: true,
      valid: false,
      path: "direct_wag",
      errorCode:
        matchedIssuers.length === 0
          ? "wag_tenant_mismatch"
          : "ambiguous_workload_issuer",
      externalIss: peekedIss || null,
      externalSub: peekedSub || null,
    };
  }

  const issuer = matchedIssuers[0]!;
  if (issuer.profile === "wag") {
    if (typ !== WAG_TYP) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "invalid_wag_token",
        trustedIssuerId: issuer.id,
        externalIss: peekedIss || null,
        externalSub: peekedSub || null,
      };
    }
  } else if (!CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS.includes(typ)) {
    return {
      present: true,
      valid: false,
      path: "direct_wag",
      errorCode: "invalid_wag_token",
      trustedIssuerId: issuer.id,
      externalIss: peekedIss || null,
      externalSub: peekedSub || null,
    };
  }

  const overlayKeys = params.getCachedIssuerJwks(issuer.id);
  const initialKeys =
    overlayKeys && overlayKeys.length > 0
      ? overlayKeys
      : (issuer.cached_jwks?.keys ?? []);
  let matchedKey = findMatchingKey(initialKeys, kid);

  if (
    !matchedKey &&
    params.allowLiveIssuerJwksRefresh &&
    params.canRefreshIssuerJwks(issuer.id)
  ) {
    try {
      const refreshed = await fetchIssuerEs256JwksLive(
        issuer,
        params.requestTimeoutMs,
      );
      params.setCachedIssuerJwks(issuer.id, refreshed);
      matchedKey = findMatchingKey(refreshed, kid);
    } catch {
      matchedKey = null;
    }
  }

  if (!matchedKey) {
    return {
      present: true,
      valid: false,
      path: "direct_wag",
      errorCode: "wag_jwks_unavailable",
      trustedIssuerId: issuer.id,
      externalIss: peekedIss || null,
      externalSub: peekedSub || null,
    };
  }

  try {
    const key = await importJWK(matchedKey, PDP_ES256_ALG);
    const verified = await jwtVerify(token, key, {
      algorithms: [PDP_ES256_ALG],
      clockTolerance: WAG_MAX_CLOCK_SKEW_SECONDS,
      currentDate: new Date(nowSec * 1000),
    });

    const parsed = WagClaimsSchema.safeParse(verified.payload);
    if (!parsed.success) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "invalid_wag_token",
        trustedIssuerId: issuer.id,
        externalIss: peekedIss || null,
        externalSub: peekedSub || null,
      };
    }
    const claims = parsed.data;
    const expectedIss = normalizeUrlNoTrailingSlash(issuer.issuer_url);
    if (normalizeUrlNoTrailingSlash(claims.iss) !== expectedIss) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "invalid_wag_token",
        trustedIssuerId: issuer.id,
        externalIss: claims.iss,
        externalSub: claims.sub,
      };
    }

    const snapshotResources = (params.snapshot.gateway_resources ?? []).map(
      (r) => r.resource_uri,
    );
    const expectedAudiences = configuredGatewayResourceUri
      ? [configuredGatewayResourceUri]
      : snapshotResources.length > 0
        ? snapshotResources
        : [normalizeUrlNoTrailingSlash(params.brokerIssuer)];
    const audCheck = matchAudience(claims.aud, expectedAudiences);
    if (!audCheck.ok) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "wag_audience_mismatch",
        trustedIssuerId: issuer.id,
        externalIss: claims.iss,
        externalSub: claims.sub,
      };
    }

    if (
      claims.exp <= claims.iat ||
      claims.exp - claims.iat > WAG_MAX_TTL_SECONDS
    ) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "invalid_wag_token",
        trustedIssuerId: issuer.id,
        externalIss: claims.iss,
        externalSub: claims.sub,
      };
    }
    if (claims.iat > nowSec + WAG_MAX_CLOCK_SKEW_SECONDS) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "wag_token_not_yet_valid",
        trustedIssuerId: issuer.id,
        externalIss: claims.iss,
        externalSub: claims.sub,
      };
    }
    if (claims.exp + WAG_MAX_CLOCK_SKEW_SECONDS <= nowSec) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "wag_token_expired",
        trustedIssuerId: issuer.id,
        externalIss: claims.iss,
        externalSub: claims.sub,
      };
    }
    if (
      claims.nbf !== undefined &&
      claims.nbf - WAG_MAX_CLOCK_SKEW_SECONDS > nowSec
    ) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "wag_token_not_yet_valid",
        trustedIssuerId: issuer.id,
        externalIss: claims.iss,
        externalSub: claims.sub,
      };
    }

    // Re-enforce tenant claim, subject prefix, and aud_tenant against verified claims.
    const claimName = issuer.tenant_claim_name?.trim() || null;
    const claimVal = issuer.tenant_claim_value?.trim() || null;
    if (claimName !== null || claimVal !== null) {
      const actual =
        claimName && Object.hasOwn(claims, claimName)
          ? (claims as Record<string, unknown>)[claimName]
          : undefined;
      if (claimName === null || claimVal === null || typeof actual !== "string" || actual !== claimVal) {
        return {
          present: true,
          valid: false,
          path: "direct_wag",
          errorCode: "wag_tenant_mismatch",
          trustedIssuerId: issuer.id,
          externalIss: claims.iss,
          externalSub: claims.sub,
        };
      }
    }
    if (issuer.subject_prefix?.trim() && !claims.sub.startsWith(issuer.subject_prefix.trim())) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "wag_tenant_mismatch",
        trustedIssuerId: issuer.id,
        externalIss: claims.iss,
        externalSub: claims.sub,
      };
    }
    if (
      issuer.expected_aud_tenant?.trim() &&
      claims.aud_tenant !== issuer.expected_aud_tenant.trim()
    ) {
      return {
        present: true,
        valid: false,
        path: "direct_wag",
        errorCode: "wag_tenant_mismatch",
        trustedIssuerId: issuer.id,
        externalIss: claims.iss,
        externalSub: claims.sub,
      };
    }

    const matchedAgent =
      params.snapshot.agents.find(
        (entry) =>
          entry.external_issuer_id === issuer.id &&
          entry.external_sub === claims.sub,
      ) ?? null;

    return {
      present: true,
      valid: true,
      path: "direct_wag",
      agentId: matchedAgent?.id ?? null,
      orgId: params.snapshot.org.id,
      trustedIssuerId: issuer.id,
      stewardSub: matchedAgent?.steward_sub ?? issuer.default_steward_sub ?? null,
      stewardHumanId:
        matchedAgent?.steward_human_id ?? issuer.default_steward_human_id,
      teamId:
        matchedAgent?.team_id ??
        resolveTeamId(params.snapshot, issuer, claims as Record<string, unknown>),
      autoProvisionAgents: issuer.auto_provision_agents,
      scopes: resolveDirectWagScopes(issuer.allowed_scopes, claims.scope),
      externalIss: claims.iss,
      externalSub: claims.sub,
      aud: audCheck.aud,
    };
  } catch (error) {
    const joseCode =
      isRecord(error) && typeof error.code === "string" ? error.code : "";
    const joseClaim =
      isRecord(error) && typeof error.claim === "string" ? error.claim : "";
    const errorCode =
      joseCode === "ERR_JWT_EXPIRED"
        ? "wag_token_expired"
        : joseCode === "ERR_JWT_CLAIM_VALIDATION_FAILED" && joseClaim === "nbf"
          ? "wag_token_not_yet_valid"
          : "invalid_wag_token";
    return {
      present: true,
      valid: false,
      path: "direct_wag",
      errorCode,
      trustedIssuerId: issuer.id,
      externalIss: peekedIss || null,
      externalSub: peekedSub || null,
    };
  }
}
