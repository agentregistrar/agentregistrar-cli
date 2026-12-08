/**
 * Browser-safe Workload Authorization Grant (WAG) protocol constants and pure
 * URL/issuer helpers (`draft-carleton-workload-authz-grant-02` & MCP `ext-auth`).
 *
 * Zero Node built-in imports, zero `process.env` reads, zero external runtime
 * dependencies — safe to re-export from `@agentregistrar/shared/client`.
 */

/** JWS `typ` header value for standard Workload Authorization Grants. */
export const WAG_TYP = "oauth-wag+jwt" as const;

/** OAuth token type URI for WAG (RFC 8693 `requested_token_type` / response). */
export const WAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag" as const;

/** OAuth token type URI for OAuth 2.0 access tokens (RFC 8693 `subject_token_type`). */
export const ACCESS_TOKEN_TYPE =
  "urn:ietf:params:oauth:token-type:access_token" as const;

/** Supported asymmetric JWS algorithms for inbound WAG verification (RFC 8725: never `none` or `HS*`). */
export const SUPPORTED_INBOUND_WAG_ALGS = [
  "ES256",
  "ES384",
  "RS256",
  "PS256",
  "EdDSA",
] as const;

export type SupportedInboundWagAlg = (typeof SUPPORTED_INBOUND_WAG_ALGS)[number];

/** Standard/non-tenant JWT claim names disallowed in `tenant_claim_name` to prevent cross-tenant DoS/squatting. */
export const DISALLOWED_TENANT_CLAIM_NAMES = [
  "iss",
  "aud",
  "sub",
  "exp",
  "iat",
  "nbf",
  "jti",
  "platform",
  "scope",
  "nickname",
  "azp",
  "client_id",
] as const;

/** Canonical shared issuer URL for Anthropic Claude Tag. */
export const ANTHROPIC_SHARED_WAG_ISSUER =
  "https://identity.anthropic.com/agents" as const;

/** Strict Anthropic Claude Tag org tenant claim value pattern. */
export const ANTHROPIC_TENANT_VALUE_PATTERN = /^org_[A-Za-z0-9_-]+$/;

/** Strict Anthropic Claude Tag WIMSE subject prefix pattern. */
export const ANTHROPIC_SUBJECT_PREFIX_PATTERN =
  /^wimse:\/\/identity\.anthropic\.com\/org\/org_[A-Za-z0-9_-]+\/agent\/$/;

/** Default monthly WAG exchange & trusted issuer limits per plan tier. */
export const WAG_PLAN_LIMITS = {
  free: {
    maxTrustedWorkloadIssuers: 1,
    maxMonthlyWagExchanges: 500,
  },
  pro: {
    maxTrustedWorkloadIssuers: 3,
    maxMonthlyWagExchanges: 10_000,
  },
  team: {
    maxTrustedWorkloadIssuers: 10,
    maxMonthlyWagExchanges: 100_000,
  },
  scale: {
    maxTrustedWorkloadIssuers: null,
    maxMonthlyWagExchanges: null,
  },
  enterprise: {
    maxTrustedWorkloadIssuers: null,
    maxMonthlyWagExchanges: null,
  },
} as const;

/** RFC 8414 `authorization_grant_profiles_supported` identifier for WAG. */
export const WAG_GRANT_PROFILE =
  "urn:ietf:params:oauth:grant-profile:wag" as const;

/** RFC 7523 JWT Bearer grant type URI. */
export const JWT_BEARER_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:jwt-bearer" as const;

/** RFC 8693 OAuth 2.0 Token Exchange grant type URI. */
export const TOKEN_EXCHANGE_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:token-exchange" as const;

/** JWS `typ` header value for Agent Registrar ES256 gateway access tokens. */
export const GW_ACCESS_TOKEN_TYP = "ar-gw-access+jwt" as const;

/** Default lifetime in seconds for outbound WAGs issued by Agent Registrar. */
export const WAG_DEFAULT_TTL_SECONDS = 45;

/** Default `nbf` backdating skew in seconds for outbound WAGs (`nbf = iat - 5`). */
export const WAG_DEFAULT_NBF_SKEW_SECONDS = 5;

/** Maximum allowed assertion lifetime (`exp - iat`) in seconds on verification. */
export const WAG_MAX_TTL_SECONDS = 900;

/** Maximum allowed clock skew in seconds for `nbf`/`exp`/`iat` on verification. */
export const WAG_MAX_CLOCK_SKEW_SECONDS = 60;

/** Default lifetime in seconds for ES256 gateway access tokens (`ar-gw-access+jwt`). */
export const GW_ACCESS_TOKEN_DEFAULT_TTL_SECONDS = 300;

/** Default accepted JWS `typ` header values for `profile = "claude_tag"`. */
export const CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS: readonly (string | null)[] = [
  WAG_TYP,
  "JWT",
  null,
] as const;

/**
 * Known multi-tenant shared Workload Identity Providers where `iss` alone does
 * NOT identify a single customer organization. Registrations targeting these
 * issuers MUST specify `tenant_claim_name` + `tenant_claim_value` and/or
 * `subject_prefix`.
 */
export const KNOWN_SHARED_WAG_ISSUERS = [
  "https://identity.anthropic.com/agents",
] as const;

export type KnownSharedWagIssuer = (typeof KNOWN_SHARED_WAG_ISSUERS)[number];

/**
 * Normalizes and validates an HTTPS WAG issuer URL:
 * - Requires `https:` scheme and non-empty hostname
 * - Rejects embedded credentials, query strings, fragments, and whitespace
 * - Strips trailing slashes
 */
export function normalizeWagIssuerUrl(issuerUrl: string): string {
  const trimmed = issuerUrl.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed)) {
    throw new Error("invalid_issuer_url: issuer URL must be a valid https:// URL");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("invalid_issuer_url: issuer URL must be a valid https:// URL");
  }
  if (parsed.protocol !== "https:" || !parsed.hostname) {
    throw new Error("invalid_issuer_url: issuer URL must use https://");
  }
  if (parsed.username || parsed.password) {
    throw new Error("invalid_issuer_url: issuer URL must not contain credentials");
  }
  if (parsed.search || parsed.hash) {
    throw new Error(
      "invalid_issuer_url: issuer URL must not contain query or fragment components",
    );
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}`;
}

/**
 * Returns `true` when `issuerUrl` is a known multi-tenant shared WAG issuer
 * (such as Anthropic Claude Tag's `https://identity.anthropic.com/agents`).
 */
export function isKnownSharedWagIssuer(issuerUrl: string): boolean {
  let normalized: string;
  try {
    normalized = normalizeWagIssuerUrl(issuerUrl);
  } catch {
    return false;
  }
  return (KNOWN_SHARED_WAG_ISSUERS as readonly string[]).includes(normalized);
}

/**
 * Formats an organization's dedicated Agent Registrar outbound WAG issuer URL:
 * `https://agentregistrar.dev/issuers/<orgId>`.
 */
export function formatOrgWagIssuerUrl(baseUrl: string, orgId: string): string {
  const normalizedBase = baseUrl.trim().replace(/\/+$/, "");
  return `${normalizedBase}/issuers/${orgId}`;
}

/**
 * Formats an agent's canonical immutable WIMSE subject identifier:
 * `wimse://<host>/issuers/<orgId>/agent/<agentId>`.
 */
export function formatAgentWagSubject(
  baseUrl: string,
  orgId: string,
  agentId: string,
): string {
  const host = new URL(baseUrl).host;
  return `wimse://${host}/issuers/${orgId}/agent/${agentId}`;
}

/**
 * Sanitizes an optional display-only WAG `nickname` claim (trims, strips ASCII
 * control characters, and caps at 64 characters). Never use in authz decisions.
 */
export function sanitizeWagNickname(
  nickname: string | null | undefined,
): string | null {
  if (typeof nickname !== "string") {
    return null;
  }
  const cleaned = nickname.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
  if (cleaned.length === 0) {
    return null;
  }
  return cleaned.slice(0, 64);
}
