/**
 * Offline Mode D (`mode_d_wag`) JWT verification for `@agentregistrar/gateway-sidecar`,
 * backed directly by `@agentregistrar/wag@0.2.0`.
 *
 * Zero database or broker-secret dependencies: verifies Path D1 RFC 9068
 * `at+jwt` tokens offline against the Broker ES256 JWKS cache (`verifyAccessToken`)
 * and Path D2 direct inbound WAG / Claude Tag assertions offline against
 * `snapshot.trusted_workload_issuers[].cached_jwks` (`verifyWagToken`), with
 * optional SSRF-hardened live JWKS refresh on unknown `kid`.
 */
import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";
import {
  JwksCache,
  OAUTH_JWT_ACCESS_TOKEN_TYP,
  WAG_TYP,
  WagVerificationError,
  assertSafeUrl,
  discoverWagIssuer,
  extractPublicJwks,
  isPrivateOrReservedIp,
  normalizeJwtTyp,
  verifyAccessToken,
  verifyWagToken,
  type WagProviderRegistration,
} from "@agentregistrar/wag";
import type { JSONWebKeySet } from "jose";
import { z } from "zod";
import type { VerifiedModeDSignal } from "@agentregistrar/broker-core/pdp/evaluate";
import {
  PDP_ES256_ALG,
  PdpSnapshotPublicWagJwkSchema,
  isKnownSharedWagIssuer,
  type PdpSnapshotGatewayResource,
  type PdpSnapshotPayload,
  type PdpSnapshotPublicWagJwk,
  type PdpSnapshotTrustedWorkloadIssuer,
} from "./contracts.js";

const OPAQUE_AR_TOKEN_PREFIXES = [
  "ar_gw_",
  "ar_cli_",
  "ar_org_",
  "mca_",
  "mcr_",
] as const;
const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });

const ArGatewayAccessTokenExtraClaimsSchema = z
  .object({
    org_id: z.string().uuid(),
    team_id: z.string().uuid().nullable().optional(),
    maintainer_sub: z.string().min(1).optional(),
    external_iss: z.string().min(1).optional(),
    external_sub: z.string().min(1).optional(),
  })
  .passthrough();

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

function resolveAuthoritativeGatewayResourceUri(params: {
  configuredUri?: string | null;
  requestedUri?: string | null;
  snapshotResources?: readonly PdpSnapshotGatewayResource[] | undefined;
}): { ok: true; resourceUri: string | null } | { ok: false; errorCode: "wag_audience_mismatch" } {
  const configured = params.configuredUri?.trim() || null;
  const requested = params.requestedUri?.trim() || null;
  if (configured) {
    if (
      requested &&
      normalizeUrlNoTrailingSlash(requested) !==
        normalizeUrlNoTrailingSlash(configured)
    ) {
      return { ok: false, errorCode: "wag_audience_mismatch" };
    }
    return { ok: true, resourceUri: configured };
  }
  if (requested) {
    const normalizedRequested = normalizeUrlNoTrailingSlash(requested);
    const matched = (params.snapshotResources ?? []).find(
      (entry) =>
        normalizeUrlNoTrailingSlash(entry.resource_uri) === normalizedRequested,
    );
    if (!matched) {
      return { ok: false, errorCode: "wag_audience_mismatch" };
    }
    return { ok: true, resourceUri: matched.resource_uri };
  }
  return { ok: true, resourceUri: null };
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
    const raw = Buffer.from(normalized + "=".repeat(pad), "base64");
    const parsed: unknown = JSON.parse(utf8DecoderFatal.decode(raw));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function peekCompactJwsUnverified(jwt: string): {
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

/**
 * Validates that a remote discovery/JWKS URL is SSRF-safe using
 * `@agentregistrar/wag`'s `assertSafeUrl` + `isPrivateOrReservedIp` plus live
 * DNS resolution checks against private/loopback/link-local/metadata IPs.
 */
export async function assertSsrfSafeHttpsUrl(
  rawUrl: string,
  allowLocalhost: boolean,
): Promise<string> {
  const parsed = assertSafeUrl(rawUrl, {
    allowInsecureLocalhost: allowLocalhost,
  });

  if (parsed.protocol !== "https:" && !allowLocalhost) {
    throw new Error("wag_ssrf_https_required");
  }

  const host = parsed.hostname.toLowerCase();
  const bareHost =
    host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const isLocalHost =
    bareHost === "localhost" || bareHost === "127.0.0.1" || bareHost === "::1";

  if (isLocalHost) {
    if (!allowLocalhost) {
      throw new Error("wag_ssrf_localhost_blocked");
    }
    return parsed.toString();
  }

  if (isIP(bareHost) !== 0) {
    if (isPrivateOrReservedIp(bareHost)) {
      throw new Error("wag_ssrf_private_ip_blocked");
    }
    return parsed.toString();
  }

  // Resolve DNS and fail closed if any A/AAAA record points to a private/reserved IP.
  const records = await dnsLookup(bareHost, { all: true, verbatim: true });
  if (records.length === 0) {
    throw new Error("wag_ssrf_dns_empty");
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error("wag_ssrf_dns_private_ip_blocked");
    }
  }
  return parsed.toString();
}

function createSsrfCheckedFetch(allowLocalhost: boolean): typeof fetch {
  return async (input, init) => {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const safeUrl = await assertSsrfSafeHttpsUrl(rawUrl, allowLocalhost);
    return fetch(safeUrl, {
      ...init,
      redirect: "manual",
    });
  };
}

function extractValidatedWagJwks(
  rawKeys: readonly unknown[],
): PdpSnapshotPublicWagJwk[] {
  const publicKeys = extractPublicJwks(rawKeys as readonly JsonWebKey[]);
  const validated: PdpSnapshotPublicWagJwk[] = [];
  for (const key of publicKeys) {
    const parsed = PdpSnapshotPublicWagJwkSchema.safeParse(key);
    if (parsed.success) {
      validated.push(parsed.data);
    }
  }
  return validated;
}

function matchTrustedIssuer(
  issuers: readonly PdpSnapshotTrustedWorkloadIssuer[] | undefined,
  payload: Record<string, unknown>,
):
  | { ok: true; issuer: PdpSnapshotTrustedWorkloadIssuer }
  | {
      ok: false;
      reasonCode:
        | "untrusted_workload_issuer"
        | "wag_tenant_mismatch"
        | "ambiguous_workload_issuer";
    } {
  const list = issuers ?? [];
  const rawIss = typeof payload.iss === "string" ? payload.iss.trim() : "";
  if (!rawIss || list.length === 0) {
    return { ok: false, reasonCode: "untrusted_workload_issuer" };
  }

  // Exact RFC 7523 §3 / WAG §6.1 Simple String Comparison (no trailing-slash stripping).
  const byIss = list.filter((entry) => entry.issuer_url.trim() === rawIss);
  if (byIss.length === 0) {
    return { ok: false, reasonCode: "untrusted_workload_issuer" };
  }

  const rawSub = typeof payload.sub === "string" ? payload.sub : "";
  const rawAudTenant =
    typeof payload.aud_tenant === "string" ? payload.aud_tenant : "";

  const matched = byIss.filter((entry) => {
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
      const actual = Object.hasOwn(payload, claimName)
        ? payload[claimName]
        : undefined;
      if (typeof actual !== "string" || actual !== claimVal) {
        return false;
      }
    }

    if (prefix !== null && !rawSub.startsWith(prefix)) {
      return false;
    }

    const expectedAudTenant = entry.expected_aud_tenant?.trim() || null;
    if (expectedAudTenant !== null && rawAudTenant !== expectedAudTenant) {
      return false;
    }

    return true;
  });

  if (matched.length === 0) {
    return { ok: false, reasonCode: "wag_tenant_mismatch" };
  }
  if (matched.length > 1) {
    return { ok: false, reasonCode: "ambiguous_workload_issuer" };
  }
  return { ok: true, issuer: matched[0]! };
}

function shouldVerifyAsModeD(params: {
  peeked: { header: Record<string, unknown>; payload: Record<string, unknown> } | null;
  snapshot: PdpSnapshotPayload;
  brokerIssuer: string;
  hasOtherAgentSignal: boolean;
  hasHumanSub: boolean;
  explicitAuthorizationToken?: boolean;
}): boolean {
  if (params.peeked) {
    const typ = normalizeJwtTyp(
      typeof params.peeked.header.typ === "string"
        ? params.peeked.header.typ
        : null,
    );
    const rawIss =
      typeof params.peeked.payload.iss === "string"
        ? params.peeked.payload.iss.trim()
        : "";
    const normalizedBrokerIssuer = params.brokerIssuer.trim().replace(/\/+$/, "");

    // Mode A/B coexistence rule: route `typ: "at+jwt"` to Path D1 ONLY when
    // `payload.iss === brokerIssuer` (or explicit Mode D / no human IdP signal).
    // Corporate human IdP `at+jwt` tokens on Mode A/B pass through untouched.
    if (typ === OAUTH_JWT_ACCESS_TOKEN_TYP) {
      if (normalizedBrokerIssuer && rawIss === normalizedBrokerIssuer) {
        return true;
      }
      if (
        params.explicitAuthorizationToken ||
        (!params.hasOtherAgentSignal && !params.hasHumanSub)
      ) {
        return true;
      }
      return false;
    }

    if (typ === WAG_TYP) {
      return true;
    }

    if (rawIss && (params.snapshot.trusted_workload_issuers ?? []).length > 0) {
      if (
        (params.snapshot.trusted_workload_issuers ?? []).some(
          (entry) => entry.issuer_url.trim() === rawIss,
        )
      ) {
        return true;
      }
    }
  }
  if (params.explicitAuthorizationToken) {
    return true;
  }
  return !params.hasOtherAgentSignal && !params.hasHumanSub;
}

function resolveModeDTeamId(
  snapshot: PdpSnapshotPayload,
  issuer: PdpSnapshotTrustedWorkloadIssuer,
  claims: Record<string, unknown>,
): string {
  const map = issuer.claim_team_map;
  if (map && Object.keys(map).length > 0) {
    const teamIds = new Set(snapshot.teams.map((t) => t.id));
    const lookupMappedTeam = (key: string): string | null => {
      if (!Object.hasOwn(map, key)) return null;
      const mapped = map[key];
      return mapped && teamIds.has(mapped) ? mapped : null;
    };

    const workspace =
      typeof claims.workspace === "string" ? claims.workspace.trim() : "";
    if (workspace) {
      const hit =
        lookupMappedTeam(`workspace:${workspace}`) ??
        lookupMappedTeam(workspace);
      if (hit) return hit;
    }
    if (Array.isArray(claims.roles)) {
      for (const role of claims.roles) {
        if (typeof role === "string") {
          const trimmed = role.trim();
          if (!trimmed) continue;
          const hit =
            lookupMappedTeam(`role:${trimmed}`) ?? lookupMappedTeam(trimmed);
          if (hit) return hit;
        }
      }
    }
  }
  return issuer.default_team_id;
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
  const requested = claimScope
    .split(/\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return requested.filter((s) => allowedSet.has(s));
}

function mapWagErrorToReasonCode(error: unknown): string {
  if (error instanceof WagVerificationError) {
    switch (error.code) {
      case "token_expired":
        return "wag_token_expired";
      case "token_not_yet_valid":
        return "wag_token_not_yet_valid";
      case "audience_mismatch":
        return "wag_audience_mismatch";
      case "issuer_mismatch":
        return "untrusted_workload_issuer";
      case "ambiguous_provider_registration":
        return "ambiguous_workload_issuer";
      case "tenant_claim_mismatch":
      case "subject_prefix_mismatch":
      case "aud_tenant_mismatch":
      case "shared_issuer_unscoped":
        return "wag_tenant_mismatch";
      case "jwks_unavailable":
      case "jwks_no_matching_key":
        return "wag_jwks_unavailable";
      case "claims_invalid":
        if (error.message.includes("org_id")) {
          return "wag_org_mismatch";
        }
        return "invalid_wag_token";
      default:
        return "invalid_wag_token";
    }
  }
  return "invalid_wag_token";
}

export interface VerifySidecarModeDTokenParams {
  rawToken: string | null | undefined;
  snapshot: PdpSnapshotPayload;
  hasOtherAgentSignal: boolean;
  hasHumanSub: boolean;
  explicitAuthorizationToken?: boolean;
  gatewayResourceUri?: string | null;
  requestedGatewayResourceUri?: string | null;
  brokerIssuer: string;
  getBrokerJwksForKid: (kid: string | undefined) => Promise<JSONWebKeySet>;
  allowLiveIssuerJwksRefresh: boolean;
  allowLocalhostJwks: boolean;
  requestTimeoutMs: number;
  getCachedIssuerJwks: (issuerId: string) => PdpSnapshotPublicWagJwk[] | null;
  setCachedIssuerJwks: (issuerId: string, keys: PdpSnapshotPublicWagJwk[]) => void;
  canRefreshIssuerJwks: (issuerId: string) => boolean;
}

/**
 * Verifies an inbound Mode D token (RFC 9068 `at+jwt` Path D1 or direct WAG /
 * Claude Tag Path D2) offline against the sidecar's verified JWKS caches using
 * `@agentregistrar/wag@0.2.0`. Never throws; returns `null` when not Mode D.
 */
export async function verifySidecarModeDToken(
  params: VerifySidecarModeDTokenParams,
): Promise<VerifiedModeDSignal | null> {
  const token = stripBearerPrefix(params.rawToken);
  if (!token) {
    return null;
  }

  for (const prefix of OPAQUE_AR_TOKEN_PREFIXES) {
    if (token.startsWith(prefix)) {
      return null;
    }
  }

  const peeked = peekCompactJwsUnverified(token);
  const normalizedBrokerIssuer = params.brokerIssuer.trim().replace(/\/+$/, "");

  if (
    !shouldVerifyAsModeD({
      peeked,
      snapshot: params.snapshot,
      brokerIssuer: normalizedBrokerIssuer,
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

  const typ = normalizeJwtTyp(
    typeof peeked.header.typ === "string" ? peeked.header.typ : null,
  );
  const resolvedResource = resolveAuthoritativeGatewayResourceUri({
    configuredUri: params.gatewayResourceUri,
    requestedUri: params.requestedGatewayResourceUri,
    snapshotResources: params.snapshot.gateway_resources,
  });
  if (!resolvedResource.ok) {
    return {
      present: true,
      valid: false,
      path:
        typ === OAUTH_JWT_ACCESS_TOKEN_TYP
          ? "gateway_access_token"
          : "direct_wag",
      errorCode: resolvedResource.errorCode,
      externalIss:
        typeof peeked.payload.external_iss === "string"
          ? peeked.payload.external_iss
          : typeof peeked.payload.iss === "string"
            ? peeked.payload.iss.trim()
            : null,
      externalSub:
        typeof peeked.payload.external_sub === "string"
          ? peeked.payload.external_sub
          : typeof peeked.payload.sub === "string"
            ? peeked.payload.sub.trim()
            : null,
    };
  }
  const normalizedGatewayUri = resolvedResource.resourceUri;
  const allowInsecureLocalhost =
    params.allowLocalhostJwks || isLocalhostUrl(normalizedBrokerIssuer);

  // Path D1: Agent Registrar RFC 9068 ES256 Gateway Access Token (`at+jwt`)
  if (typ === OAUTH_JWT_ACCESS_TOKEN_TYP) {
    const gatewayResourceUris = (params.snapshot.gateway_resources ?? []).map(
      (entry) => entry.resource_uri,
    );
    const expectedAudiences = normalizedGatewayUri
      ? [normalizedGatewayUri]
      : gatewayResourceUris;

    if (expectedAudiences.length === 0) {
      return {
        present: true,
        valid: false,
        path: "gateway_access_token",
        errorCode: "wag_audience_mismatch",
        externalIss:
          typeof peeked.payload.external_iss === "string"
            ? peeked.payload.external_iss
            : null,
        externalSub:
          typeof peeked.payload.external_sub === "string"
            ? peeked.payload.external_sub
            : null,
      };
    }

    const kid =
      typeof peeked.header.kid === "string" && peeked.header.kid.length > 0
        ? peeked.header.kid
        : undefined;

    let brokerJwks: JSONWebKeySet;
    try {
      brokerJwks = await params.getBrokerJwksForKid(kid);
    } catch {
      return {
        present: true,
        valid: false,
        path: "gateway_access_token",
        errorCode: "wag_jwks_unavailable",
      };
    }

    let parsedExtra: z.infer<typeof ArGatewayAccessTokenExtraClaimsSchema> | null =
      null;
    try {
      const verified = await verifyAccessToken(token, {
        expectedIssuer: normalizedBrokerIssuer,
        expectedAudience: expectedAudiences,
        expectedTyp: OAUTH_JWT_ACCESS_TOKEN_TYP,
        allowedAlgorithms: [PDP_ES256_ALG],
        jwks: brokerJwks as { keys: JsonWebKey[] },
        allowInsecureLocalhost,
        validateClaims: (claims) => {
          const parsed = ArGatewayAccessTokenExtraClaimsSchema.safeParse(claims);
          if (!parsed.success) {
            throw new WagVerificationError(
              "claims_invalid",
              parsed.error.issues[0]?.message ??
                "Invalid gateway access token extension claims",
            );
          }
          if (parsed.data.org_id !== params.snapshot.org.id) {
            throw new WagVerificationError(
              "claims_invalid",
              "Gateway access token org_id does not match expected organization",
            );
          }
          parsedExtra = parsed.data;
        },
      });

      const extra = parsedExtra!;
      const actSub =
        verified.claims.act && typeof verified.claims.act.sub === "string"
          ? verified.claims.act.sub
          : null;
      const actIss =
        verified.claims.act && typeof verified.claims.act.iss === "string"
          ? verified.claims.act.iss
          : null;

      return {
        present: true,
        valid: true,
        path: "gateway_access_token",
        agentId: verified.subject,
        orgId: extra.org_id,
        maintainerSub: extra.maintainer_sub ?? null,
        scopes: verified.scopes,
        externalIss: extra.external_iss ?? actIss,
        externalSub: extra.external_sub ?? actSub,
        aud: verified.audience,
      };
    } catch (error) {
      return {
        present: true,
        valid: false,
        path: "gateway_access_token",
        errorCode: mapWagErrorToReasonCode(error),
        externalIss:
          typeof peeked.payload.external_iss === "string"
            ? peeked.payload.external_iss
            : null,
        externalSub:
          typeof peeked.payload.external_sub === "string"
            ? peeked.payload.external_sub
            : null,
      };
    }
  }

  // Path D2: Direct inbound WAG / Claude Tag verified offline against snapshot cached_jwks
  const peekedIss =
    typeof peeked.payload.iss === "string" ? peeked.payload.iss.trim() : null;
  const peekedSub =
    typeof peeked.payload.sub === "string" ? peeked.payload.sub.trim() : null;

  const issuerMatch = matchTrustedIssuer(
    params.snapshot.trusted_workload_issuers,
    peeked.payload,
  );
  if (!issuerMatch.ok) {
    return {
      present: true,
      valid: false,
      path: "direct_wag",
      errorCode: issuerMatch.reasonCode,
      externalIss: peekedIss,
      externalSub: peekedSub,
    };
  }

  const issuer = issuerMatch.issuer;
  const snapshotResources = (params.snapshot.gateway_resources ?? []).map(
    (entry) => entry.resource_uri,
  );
  const expectedAudiences = normalizedGatewayUri
    ? [normalizedGatewayUri]
    : snapshotResources;
  if (expectedAudiences.length === 0) {
    return {
      present: true,
      valid: false,
      path: "direct_wag",
      errorCode: "wag_audience_mismatch",
      trustedIssuerId: issuer.id,
      externalIss: peekedIss,
      externalSub: peekedSub,
    };
  }

  const overlay = params.getCachedIssuerJwks(issuer.id);
  const initialKeys: readonly PdpSnapshotPublicWagJwk[] =
    overlay && overlay.length > 0 ? overlay : (issuer.cached_jwks?.keys ?? []);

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

  const refreshLiveIssuerKeys = async (): Promise<
    PdpSnapshotPublicWagJwk[] | null
  > => {
    if (!params.allowLiveIssuerJwksRefresh) {
      return null;
    }
    if (!params.canRefreshIssuerJwks(issuer.id)) {
      return null;
    }
    const checkedFetch = createSsrfCheckedFetch(params.allowLocalhostJwks);
    const jwksUri =
      issuer.jwks_uri ??
      issuer.discovered_jwks_uri ??
      (
        await discoverWagIssuer(issuer.issuer_url, {
          fetch: checkedFetch,
          timeoutMs: params.requestTimeoutMs,
          allowInsecureLocalhost: params.allowLocalhostJwks,
        })
      ).jwksUri;
    const cache = new JwksCache({
      fetch: checkedFetch,
      timeoutMs: params.requestTimeoutMs,
      allowInsecureLocalhost: params.allowLocalhostJwks,
    });
    const rawKeys = await cache.getKeys(jwksUri, { forceRefresh: true });
    const keys = extractValidatedWagJwks(rawKeys);
    if (keys.length === 0) {
      return null;
    }
    params.setCachedIssuerJwks(issuer.id, keys);
    return keys;
  };

  try {
    const verifyWithKeys = async (keys: readonly PdpSnapshotPublicWagJwk[]) =>
      verifyWagToken(token, {
        providers: [buildProvider(keys)],
        expectedAudience: expectedAudiences,
        allowInsecureLocalhost,
      });

    let verified;
    if (initialKeys.length > 0) {
      try {
        verified = await verifyWithKeys(initialKeys);
      } catch (firstError) {
        if (
          firstError instanceof WagVerificationError &&
          (firstError.code === "jwks_no_matching_key" ||
            firstError.code === "jwks_unavailable")
        ) {
          const refreshed = await refreshLiveIssuerKeys();
          if (!refreshed || refreshed.length === 0) {
            throw firstError;
          }
          verified = await verifyWithKeys(refreshed);
        } else {
          throw firstError;
        }
      }
    } else {
      const refreshed = await refreshLiveIssuerKeys();
      if (!refreshed || refreshed.length === 0) {
        throw new WagVerificationError(
          "jwks_unavailable",
          "No cached JWKS keys available for trusted workload issuer",
        );
      }
      verified = await verifyWithKeys(refreshed);
    }

    const matchedAgent =
      params.snapshot.agents.find(
        (entry) =>
          entry.external_issuer_id === issuer.id &&
          entry.external_sub === verified.subject,
      ) ?? null;

    const effectiveScopes = resolveDirectWagScopes(
      issuer.allowed_scopes,
      verified.claims.scope,
    );
    const resolvedTeamId =
      matchedAgent?.team_id ??
      resolveModeDTeamId(
        params.snapshot,
        issuer,
        verified.claims as Record<string, unknown>,
      );

    const claimMaintainer =
      typeof verified.claims.maintainer === "string" &&
      verified.claims.maintainer.trim().length > 0
        ? verified.claims.maintainer.trim()
        : null;

    return {
      present: true,
      valid: true,
      path: "direct_wag",
      agentId: matchedAgent?.id ?? null,
      orgId: params.snapshot.org.id,
      trustedIssuerId: issuer.id,
      maintainerSub:
        matchedAgent?.steward_sub ??
        issuer.default_steward_sub ??
        claimMaintainer ??
        null,
      maintainerHumanId:
        matchedAgent?.steward_human_id ?? issuer.default_steward_human_id,
      teamId: resolvedTeamId,
      autoProvisionAgents: issuer.auto_provision_agents,
      scopes: effectiveScopes,
      externalIss: verified.issuer,
      externalSub: verified.subject,
      aud: verified.audience,
    };
  } catch (error) {
    return {
      present: true,
      valid: false,
      path: "direct_wag",
      errorCode: mapWagErrorToReasonCode(error),
      trustedIssuerId: issuer.id,
      externalIss: peekedIss,
      externalSub: peekedSub,
    };
  }
}
