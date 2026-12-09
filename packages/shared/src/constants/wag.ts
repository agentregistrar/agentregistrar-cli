/**
 * Browser-safe Workload Authorization Grant (WAG) protocol constants and pure
 * URL/issuer helpers (`draft-carleton-workload-authz-grant-02`, RFC 9068
 * `at+jwt`, & MCP `ext-auth`).
 *
 * Re-exports standard WAG 0.2.0 constants directly from `@agentregistrar/wag`
 * alongside thin Agent Registrar-specific plan limits and URL formatters.
 *
 * Zero Node built-in imports, zero `process.env` reads — safe to re-export
 * from `@agentregistrar/shared/client`.
 */
import {
  ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
  ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  FORBIDDEN_HEADER_PARAMS,
  JWT_BEARER_GRANT_TYPE,
  KNOWN_SHARED_WAG_ISSUERS,
  MAX_JTI_LENGTH,
  OAUTH_ACCESS_TOKEN_TYPE,
  OAUTH_JWT_ACCESS_TOKEN_TYP,
  SUPPORTED_WAG_ALGS,
  TOKEN_EXCHANGE_GRANT_TYPE,
  WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  WAG_DEFAULT_MAX_TTL_SECONDS,
  WAG_GRANT_PROFILE,
  WAG_GRANT_TYPE_JWT_BEARER,
  WAG_GRANT_TYPE_TOKEN_EXCHANGE,
  WAG_MAX_NICKNAME_LENGTH,
  WAG_TOKEN_TYPE,
  WAG_TYP,
  type SupportedWagAlg,
  type WagIssuerProfile,
} from "@agentregistrar/wag";

export {
  ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
  ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  FORBIDDEN_HEADER_PARAMS,
  JWT_BEARER_GRANT_TYPE,
  KNOWN_SHARED_WAG_ISSUERS,
  MAX_JTI_LENGTH,
  OAUTH_ACCESS_TOKEN_TYPE,
  OAUTH_JWT_ACCESS_TOKEN_TYP,
  SUPPORTED_WAG_ALGS,
  TOKEN_EXCHANGE_GRANT_TYPE,
  WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  WAG_DEFAULT_MAX_TTL_SECONDS,
  WAG_GRANT_PROFILE,
  WAG_GRANT_TYPE_JWT_BEARER,
  WAG_GRANT_TYPE_TOKEN_EXCHANGE,
  WAG_MAX_NICKNAME_LENGTH,
  WAG_TOKEN_TYPE,
  WAG_TYP,
  type SupportedWagAlg,
  type WagIssuerProfile,
};

/** Alias for {@link OAUTH_ACCESS_TOKEN_TYPE} (`urn:ietf:params:oauth:token-type:access_token`). */
export const ACCESS_TOKEN_TYPE = OAUTH_ACCESS_TOKEN_TYPE;

/** Supported asymmetric JWS algorithms for inbound WAG verification (RFC 8725: never `none` or `HS*`). */
export const SUPPORTED_INBOUND_WAG_ALGS = SUPPORTED_WAG_ALGS;

export type SupportedInboundWagAlg = SupportedWagAlg;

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

/** Default lifetime in seconds for outbound WAGs issued by Agent Registrar. */
export const WAG_DEFAULT_TTL_SECONDS = 45;

/** Default `nbf` backdating skew in seconds for outbound WAGs (`nbf = iat - 5`). */
export const WAG_DEFAULT_NBF_SKEW_SECONDS = 5;

/** Maximum allowed assertion lifetime (`exp - iat`) in seconds on verification. */
export const WAG_MAX_TTL_SECONDS = WAG_DEFAULT_MAX_TTL_SECONDS;

/** Maximum allowed clock skew in seconds for `nbf`/`exp`/`iat` on verification. */
export const WAG_MAX_CLOCK_SKEW_SECONDS = WAG_DEFAULT_CLOCK_SKEW_SECONDS;

/** Default lifetime in seconds for AS-issued RFC 9068 `at+jwt` gateway access tokens (5 min). */
export const ACCESS_TOKEN_DEFAULT_TTL_SECONDS = 300;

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
 * control characters, and caps at 64 Unicode code points). Never use in authz decisions.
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
  return Array.from(cleaned).slice(0, WAG_MAX_NICKNAME_LENGTH).join("");
}
