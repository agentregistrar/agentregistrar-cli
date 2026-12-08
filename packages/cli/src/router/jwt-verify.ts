import {
  constants as cryptoConstants,
  createHash,
  createPublicKey,
  verify,
  type JsonWebKey,
} from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { z } from "zod";
import type { VerifiedModeDSignal } from "@agentregistrar/broker-core/pdp/evaluate";
import {
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  GW_ACCESS_TOKEN_TYP,
  SUPPORTED_INBOUND_WAG_ALGS,
  WAG_MAX_CLOCK_SKEW_SECONDS,
  WAG_MAX_TTL_SECONDS,
  WAG_TYP,
  isKnownSharedWagIssuer,
  normalizeWagIssuerUrl,
  type SupportedInboundWagAlg,
} from "@agentregistrar/shared/constants/wag";
import {
  AgentOwnerTypeSchema,
  PdpSlugSchema,
  PdpSnapshotPayloadSchema,
  PdpSnapshotPublicWagJwkSchema,
  type PdpSnapshotAgent,
  type PdpSnapshotPayload,
  type PdpSnapshotPublicEs256Jwk,
  type PdpSnapshotTrustedWorkloadIssuer,
} from "@agentregistrar/shared/schemas/pdp";

export type PdpSnapshotPublicWagJwk = z.infer<typeof PdpSnapshotPublicWagJwkSchema>;

export const PDP_SNAPSHOT_JWT_TYP = "ar-pdp-snapshot+jwt";
export const PDP_JWT_AUDIENCE = "agentregistrar:pdp";
export const PDP_AGENT_TOKEN_TYP = "ar-agent+jwt";
export const PDP_STEPUP_TOKEN_TYP = "ar-stepup+jwt";
const CLOCK_SKEW_SECONDS = 30;
const EXTERNAL_JWKS_REFRESH_COOLDOWN_MS = 30_000;
const MAX_FUTURE_SNAPSHOT_SKEW_MS = 300_000;
const FORBIDDEN_HEADER_PARAMS = ["jwk", "jku", "x5u", "x5c"] as const;
const SUPPORTED_INBOUND_WAG_ALG_SET = new Set<string>(SUPPORTED_INBOUND_WAG_ALGS);
const DISCOVERY_TIMEOUT_MS = 5_000;
const DISCOVERY_MAX_BYTES = 256 * 1024;

const NonEmptyBoundedString = (max: number) => z.string().trim().min(1).max(max);

export const PdpAgentTokenClaimsSchema = z
  .object({
    iss: NonEmptyBoundedString(512),
    aud: z.union([
      z.literal(PDP_JWT_AUDIENCE),
      z.array(z.string()).refine((vals) => vals.includes(PDP_JWT_AUDIENCE)),
    ]),
    sub: NonEmptyBoundedString(128),
    org_id: z.string().uuid(),
    owner_type: AgentOwnerTypeSchema,
    steward_sub: NonEmptyBoundedString(256),
    jti: NonEmptyBoundedString(128),
    iat: z.number().int().nonnegative(),
    exp: z.number().int().positive(),
  })
  .strict();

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

const WagAudienceSchema = z.union([
  z.string().min(1),
  z.tuple([z.string().min(1)]),
]);

const WagClaimsSchema = z
  .object({
    iss: z.string().min(1),
    sub: z.string().min(1),
    aud: WagAudienceSchema,
    exp: z.number().int(),
    iat: z.number().int(),
    nbf: z.number().int().optional(),
    jti: z.string().min(1).max(512),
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

export type PdpAgentTokenClaims = z.infer<typeof PdpAgentTokenClaimsSchema>;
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
  tokenKind: "ar_gw_access" | "direct_wag";
  propagationMode: "mode_d_wag";
  agentId: string;
  agentStatus: "active";
  teamId: string | null;
  stewardSub: string;
  stewardHumanId: string | null;
  callerSub: string;
  callerScopes: string[];
  externalIss: string | null;
  externalSub: string | null;
  ephemeralAutoProvisioned: boolean;
  /** Canonical Mode D signal passed directly into shared `evaluatePolicy({ modeDToken })`. */
  modeDToken: VerifiedModeDSignal;
  syntheticAgent?: PdpSnapshotAgent;
}

function base64UrlDecode(segment: string): Buffer {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + "=".repeat(padLen), "base64");
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPublicEs256JwkRecord(value: unknown): value is PdpSnapshotPublicEs256Jwk {
  if (!isPlainRecord(value)) return false;
  if (value.d !== undefined) return false;
  if (value.kty !== "EC" || value.crv !== "P-256") return false;
  if (typeof value.x !== "string" || value.x.length === 0) return false;
  if (typeof value.y !== "string" || value.y.length === 0) return false;
  if (value.alg !== undefined && value.alg !== "ES256") return false;
  if (value.use !== undefined && value.use !== "sig") return false;
  if (
    value.kid !== undefined &&
    (typeof value.kid !== "string" || value.kid.length === 0 || value.kid.length > 256)
  ) {
    return false;
  }
  return true;
}

function extractPublicEs256Keys(rawKeys: readonly unknown[] | null | undefined): PdpSnapshotPublicEs256Jwk[] {
  if (!Array.isArray(rawKeys)) return [];
  const out: PdpSnapshotPublicEs256Jwk[] = [];
  for (const entry of rawKeys) {
    if (isPlainRecord(entry) && entry.d !== undefined) {
      throw new InboundAuthError(401, "jwks_invalid", "JWKS must not contain private key parameter d.");
    }
    if (isPublicEs256JwkRecord(entry)) {
      out.push({
        kty: "EC",
        crv: "P-256",
        x: entry.x,
        y: entry.y,
        ...(entry.kid !== undefined ? { kid: entry.kid } : {}),
        ...(entry.alg !== undefined ? { alg: "ES256" } : {}),
        ...(entry.use !== undefined ? { use: "sig" } : {}),
      });
    }
  }
  return out;
}

function normalizeJwtTyp(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  return trimmed.startsWith("application/")
    ? trimmed.slice("application/".length)
    : trimmed;
}

function extractPublicWagKeys(rawKeys: readonly unknown[] | null | undefined): PdpSnapshotPublicWagJwk[] {
  if (!Array.isArray(rawKeys)) return [];
  const out: PdpSnapshotPublicWagJwk[] = [];
  for (const entry of rawKeys) {
    if (!isPlainRecord(entry)) continue;
    if (
      entry.d !== undefined ||
      entry.p !== undefined ||
      entry.q !== undefined ||
      entry.dp !== undefined ||
      entry.dq !== undefined ||
      entry.qi !== undefined
    ) {
      throw new InboundAuthError(401, "jwks_invalid", "JWKS must not contain private key material.");
    }
    if (entry.use !== undefined && entry.use !== "sig") continue;
    const base: Record<string, unknown> = {
      ...(typeof entry.kid === "string" && entry.kid.length > 0 && entry.kid.length <= 256
        ? { kid: entry.kid }
        : {}),
      ...(entry.use === "sig" ? { use: "sig" } : {}),
    };
    let candidate: Record<string, unknown> | null = null;
    if (entry.kty === "EC" && (entry.crv === "P-256" || entry.crv === "P-384")) {
      const expectedAlg = entry.crv === "P-256" ? "ES256" : "ES384";
      if (entry.alg !== undefined && entry.alg !== expectedAlg) continue;
      candidate = {
        ...base,
        kty: "EC",
        crv: entry.crv,
        x: entry.x,
        y: entry.y,
        ...(entry.alg === expectedAlg ? { alg: expectedAlg } : {}),
      };
    } else if (entry.kty === "RSA") {
      if (entry.alg !== undefined && entry.alg !== "RS256" && entry.alg !== "PS256") continue;
      candidate = {
        ...base,
        kty: "RSA",
        n: entry.n,
        e: entry.e,
        ...(entry.alg === "RS256" || entry.alg === "PS256" ? { alg: entry.alg } : {}),
      };
    } else if (entry.kty === "OKP" && entry.crv === "Ed25519") {
      if (entry.alg !== undefined && entry.alg !== "EdDSA") continue;
      candidate = {
        ...base,
        kty: "OKP",
        crv: "Ed25519",
        x: entry.x,
        ...(entry.alg === "EdDSA" ? { alg: "EdDSA" } : {}),
      };
    }
    if (!candidate) continue;
    const parsed = PdpSnapshotPublicWagJwkSchema.safeParse(candidate);
    if (parsed.success) {
      out.push(parsed.data);
    }
  }
  return out;
}

function isJwkCompatibleWithAlg(
  jwk: PdpSnapshotPublicWagJwk,
  alg: SupportedInboundWagAlg,
): boolean {
  if (jwk.alg !== undefined && jwk.alg !== alg) {
    return false;
  }
  switch (alg) {
    case "ES256":
      return jwk.kty === "EC" && jwk.crv === "P-256";
    case "ES384":
      return jwk.kty === "EC" && jwk.crv === "P-384";
    case "RS256":
    case "PS256":
      return jwk.kty === "RSA";
    case "EdDSA":
      return jwk.kty === "OKP" && jwk.crv === "Ed25519";
  }
}

function selectCompatibleWagKeys(
  keys: readonly PdpSnapshotPublicWagJwk[],
  kid: string | undefined,
  alg: SupportedInboundWagAlg,
): PdpSnapshotPublicWagJwk[] {
  const compatible = keys.filter((k) => isJwkCompatibleWithAlg(k, alg));
  if (kid) {
    return compatible.filter((k) => k.kid === kid);
  }
  return compatible.length === 1 ? [compatible[0]!] : [];
}

function decodeHardenedWagJwt(jwt: string): {
  headerB64: string;
  payloadB64: string;
  sigB64: string;
  header: { alg: SupportedInboundWagAlg; typ?: string; normalizedTyp: string | null; kid?: string };
  payload: Record<string, unknown>;
} {
  const parts = jwt.trim().split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new InboundAuthError(401, "jwt_malformed", "JWT must be a 3-segment compact JWS.");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let rawHeader: unknown;
  let rawPayload: unknown;
  try {
    rawHeader = JSON.parse(base64UrlDecode(headerB64).toString("utf8"));
    rawPayload = JSON.parse(base64UrlDecode(payloadB64).toString("utf8"));
  } catch {
    throw new InboundAuthError(401, "jwt_malformed", "Failed to decode JWT header or payload.");
  }
  if (!isPlainRecord(rawHeader) || !isPlainRecord(rawPayload)) {
    throw new InboundAuthError(401, "jwt_malformed", "JWT header and payload must be JSON objects.");
  }
  for (const forbidden of FORBIDDEN_HEADER_PARAMS) {
    if (rawHeader[forbidden] !== undefined) {
      throw new InboundAuthError(
        401,
        "jwt_header_forbidden",
        `Forbidden JWT header parameter "${forbidden}".`,
      );
    }
  }
  if (
    typeof rawHeader.alg !== "string" ||
    !SUPPORTED_INBOUND_WAG_ALG_SET.has(rawHeader.alg)
  ) {
    throw new InboundAuthError(
      401,
      "jwt_alg_rejected",
      `Unsupported JWT alg "${String(rawHeader.alg)}": permitted algorithms are ${SUPPORTED_INBOUND_WAG_ALGS.join(", ")}.`,
    );
  }
  const typ = typeof rawHeader.typ === "string" && rawHeader.typ.length > 0 ? rawHeader.typ : undefined;
  const kid = typeof rawHeader.kid === "string" && rawHeader.kid.length > 0 ? rawHeader.kid : undefined;

  return {
    headerB64,
    payloadB64,
    sigB64,
    header: {
      alg: rawHeader.alg as SupportedInboundWagAlg,
      ...(typ ? { typ } : {}),
      normalizedTyp: normalizeJwtTyp(typ),
      ...(kid ? { kid } : {}),
    },
    payload: rawPayload,
  };
}

function verifyWagSignatureAgainstKeys(
  headerB64: string,
  payloadB64: string,
  sigB64: string,
  keys: readonly PdpSnapshotPublicWagJwk[],
  kid: string | undefined,
  alg: SupportedInboundWagAlg,
): { matchedKeyFound: boolean; valid: boolean } {
  const candidates = selectCompatibleWagKeys(keys, kid, alg);
  if (candidates.length === 0) {
    return { matchedKeyFound: false, valid: false };
  }
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "utf8");
  const sigBuf = base64UrlDecode(sigB64);
  for (const jwk of candidates) {
    try {
      const pubKey = createPublicKey({ key: jwk as JsonWebKey, format: "jwk" });
      let ok = false;
      switch (alg) {
        case "ES256":
          ok = verify("sha256", signingInput, { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBuf);
          break;
        case "ES384":
          ok = verify("sha384", signingInput, { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBuf);
          break;
        case "RS256":
          ok = verify("sha256", signingInput, pubKey, sigBuf);
          break;
        case "PS256":
          ok = verify(
            "sha256",
            signingInput,
            {
              key: pubKey,
              padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
              saltLength: 32,
            },
            sigBuf,
          );
          break;
        case "EdDSA":
          ok = verify(null, signingInput, pubKey, sigBuf);
          break;
      }
      if (ok) {
        return { matchedKeyFound: true, valid: true };
      }
    } catch {
      // Try next candidate key.
    }
  }
  return { matchedKeyFound: true, valid: false };
}

async function readBoundedJson(response: Response): Promise<unknown> {
  const contentLength = response.headers.get("content-length");
  if (contentLength && /^\d+$/.test(contentLength) && Number(contentLength) > DISCOVERY_MAX_BYTES) {
    throw new Error("Response exceeds maximum size.");
  }
  const buf = await response.arrayBuffer();
  if (buf.byteLength > DISCOVERY_MAX_BYTES) {
    throw new Error("Response exceeds maximum size.");
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(buf)));
}

function isLoopbackIp(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "0:0:0:0:0:0:0:1") return true;
  if (lower.startsWith("::ffff:")) return isLoopbackIp(lower.slice("::ffff:".length));
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(lower);
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((segment) => Number(segment));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts as [number, number, number, number];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedIpv6(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().split("%")[0] ?? "";
  if (ip === "::" || ip === "::1" || ip === "0:0:0:0:0:0:0:0" || ip === "0:0:0:0:0:0:0:1") {
    return true;
  }
  if (ip.startsWith("::ffff:")) {
    const mapped = ip.slice("::ffff:".length);
    if (mapped.includes(".")) return isBlockedIpv4(mapped);
    const hexParts = mapped.split(":");
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0]!, 16);
      const lo = Number.parseInt(hexParts[1]!, 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        return isBlockedIpv4(
          `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`,
        );
      }
    }
    return true;
  }
  const firstWord = Number.parseInt(ip.split(":")[0] || "0", 16);
  if (!Number.isFinite(firstWord)) return true;
  if ((firstWord & 0xfe00) === 0xfc00) return true; // ULA
  if ((firstWord & 0xffc0) === 0xfe80) return true; // link-local
  if ((firstWord & 0xffc0) === 0xfec0) return true; // site-local
  if ((firstWord & 0xff00) === 0xff00) return true; // multicast
  if (ip.startsWith("2001:db8:") || ip.startsWith("2001:0db8:")) return true;
  if (ip.startsWith("64:ff9b:")) return true;
  return false;
}

function isBlockedIpAddress(ip: string, allowLocalhost: boolean): boolean {
  if (allowLocalhost && isLoopbackIp(ip)) return false;
  const version = isIP(ip);
  if (version === 4) return isBlockedIpv4(ip);
  if (version === 6) return isBlockedIpv6(ip);
  return true;
}

function isRouterLocalhostJwksAllowed(): boolean {
  const raw = (process.env.WAG_ALLOW_LOCALHOST ?? "").trim().toLowerCase();
  return raw === "1" || raw === "true";
}

/**
 * Validates that a remote discovery/JWKS URL is HTTPS and resolves exclusively
 * to public IP addresses (blocking loopback, RFC1918, link-local, metadata,
 * and private IPv6 ranges unless explicit dev opt-in `allowLocalhost`).
 */
export async function validateSsrfSafeJwksUri(
  raw: string | null | undefined,
  allowLocalhost = isRouterLocalhostJwksAllowed(),
): Promise<string | null> {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (!parsed.hostname || parsed.username || parsed.password) {
    return null;
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  const isLocalhostName = host === "localhost" || host === "127.0.0.1" || host === "::1";

  if (parsed.protocol !== "https:") {
    if (!(allowLocalhost && parsed.protocol === "http:" && isLocalhostName)) {
      return null;
    }
  }
  if (
    !allowLocalhost &&
    (host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal"))
  ) {
    return null;
  }

  if (isIP(host) !== 0) {
    return isBlockedIpAddress(host, allowLocalhost) ? null : parsed.toString();
  }

  try {
    const records = await dnsLookup(host, { all: true, verbatim: true });
    if (records.length === 0) return null;
    for (const rec of records) {
      if (isBlockedIpAddress(rec.address, allowLocalhost)) {
        return null;
      }
    }
  } catch {
    return null;
  }

  return parsed.toString();
}

async function discoverAndFetchExternalJwks(
  issuerUrl: string,
  explicitJwksUri?: string | null,
  discoveredJwksUri?: string | null,
  allowLocalhost = isRouterLocalhostJwksAllowed(),
): Promise<PdpSnapshotPublicWagJwk[] | null> {
  let normalizedIssuer: string;
  try {
    normalizedIssuer = normalizeWagIssuerUrl(issuerUrl);
  } catch {
    return null;
  }

  let jwksUri: string | null = null;
  const configuredUri = explicitJwksUri?.trim() || discoveredJwksUri?.trim() || null;
  if (configuredUri) {
    jwksUri = await validateSsrfSafeJwksUri(configuredUri, allowLocalhost);
    if (!jwksUri) {
      return null;
    }
  }

  if (!jwksUri) {
    const safeIssuer = await validateSsrfSafeJwksUri(normalizedIssuer, allowLocalhost);
    if (!safeIssuer) {
      return null;
    }
    const parsed = new URL(normalizedIssuer);
    const cleanPath = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
    const candidates = [
      `${normalizedIssuer}/.well-known/openid-configuration`,
      `${parsed.origin}/.well-known/oauth-authorization-server${cleanPath}`,
      `${normalizedIssuer}/.well-known/oauth-authorization-server`,
    ];
    for (const discoveryUrl of [...new Set(candidates)]) {
      try {
        const safeCandidate = await validateSsrfSafeJwksUri(discoveryUrl, allowLocalhost);
        if (!safeCandidate) continue;
        const resp = await fetch(safeCandidate, {
          method: "GET",
          headers: { accept: "application/json" },
          redirect: "manual",
          signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
        });
        if (!resp.ok) continue;
        const doc = await readBoundedJson(resp);
        if (!isPlainRecord(doc)) continue;
        if (
          typeof doc.issuer !== "string" ||
          normalizeUrlNoTrailingSlash(doc.issuer) !== normalizedIssuer
        ) {
          return null;
        }
        const validated =
          typeof doc.jwks_uri === "string"
            ? await validateSsrfSafeJwksUri(doc.jwks_uri, allowLocalhost)
            : null;
        if (validated) {
          jwksUri = validated;
          break;
        }
      } catch {
        // Try next discovery candidate.
      }
    }
  }

  if (!jwksUri) {
    return null;
  }

  try {
    const safeJwksUri = await validateSsrfSafeJwksUri(jwksUri, allowLocalhost);
    if (!safeJwksUri) return null;
    const resp = await fetch(safeJwksUri, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
    });
    if (!resp.ok) return null;
    const doc = await readBoundedJson(resp);
    if (!isPlainRecord(doc) || !Array.isArray(doc.keys)) return null;
    const keys = extractPublicWagKeys(doc.keys);
    return keys.length > 0 ? keys : null;
  } catch {
    return null;
  }
}

function deterministicEphemeralAgentId(issuerId: string, externalSub: string): string {
  const digest = createHash("sha256")
    .update(`${issuerId}\0${externalSub}`)
    .digest("hex")
    .slice(0, 24);
  return `agt_wag_${digest}`;
}

function parseScopeList(
  scopesArray?: readonly string[],
  rawScope?: string | null,
): string[] {
  const out = new Set<string>();
  if (scopesArray) {
    for (const s of scopesArray) {
      const trimmed = s.trim();
      if (trimmed) out.add(trimmed);
    }
  }
  if (rawScope) {
    for (const part of rawScope.split(/\s+/)) {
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
    // `ar-gw-access+jwt`: empty scopes fail closed — never fall open to wildcard target access.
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
  preferredStewardSub: string,
): string {
  if (agent.owner_type === "human") {
    return agent.owner_human_sub;
  }
  const team = snapshot.teams.find((t) => t.id === agent.team_id);
  if (
    agent.allowed_caller_subjects.includes(preferredStewardSub) ||
    agent.allowed_caller_subjects.includes("*") ||
    team?.member_subs.includes(preferredStewardSub)
  ) {
    return preferredStewardSub;
  }
  return (
    agent.allowed_caller_subjects[0] ??
    team?.member_subs[0] ??
    preferredStewardSub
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

function normalizeUrlNoTrailingSlash(url: string): string {
  return url.trim().replace(/\/+$/, "");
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

  private selectCandidateKeys(keys: JwkRecord[], kid?: string): JwkRecord[] {
    const ecKeys = keys.filter(
      (k) =>
        k.kty === "EC" &&
        k.crv === "P-256" &&
        k.d === undefined &&
        (k.alg === undefined || k.alg === "ES256") &&
        (k.use === undefined || k.use === "sig"),
    );
    if (kid) {
      return ecKeys.filter((k) => k.kid === kid);
    }
    return ecKeys;
  }

  async verifyEs256Jwt(
    jwt: string,
    expectedTyp: string,
    options: { expectedAud?: string; checkIssuer?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const parts = jwt.trim().split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      throw new Error("jwt_malformed");
    }
    const [headerB64, payloadB64, sigB64] = parts;
    let header: Record<string, unknown>;
    let payload: Record<string, unknown>;
    try {
      const rawH = JSON.parse(base64UrlDecode(headerB64).toString("utf8"));
      const rawP = JSON.parse(base64UrlDecode(payloadB64).toString("utf8"));
      if (!isPlainRecord(rawH) || !isPlainRecord(rawP)) {
        throw new Error("jwt_decode_failed");
      }
      header = rawH;
      payload = rawP;
    } catch {
      throw new Error("jwt_decode_failed");
    }
    for (const forbidden of FORBIDDEN_HEADER_PARAMS) {
      if (header[forbidden] !== undefined) {
        throw new Error("jwt_forbidden_header_param:" + forbidden);
      }
    }
    if (header.alg !== "ES256") {
      throw new Error("jwt_unexpected_alg:" + String(header.alg));
    }
    if (header.typ !== expectedTyp) {
      throw new Error("jwt_unexpected_typ:" + String(header.typ));
    }
    const kid = typeof header.kid === "string" ? header.kid : undefined;
    let keys = await this.ensureKeys(false);
    let candidates = this.selectCandidateKeys(keys, kid);
    if (candidates.length === 0) {
      keys = await this.ensureKeys(true);
      candidates = this.selectCandidateKeys(keys, kid);
    }
    if (candidates.length === 0) {
      throw new Error("jwt_no_matching_jwk");
    }
    const signingInput = Buffer.from(headerB64 + "." + payloadB64, "utf8");
    const sigBuf = base64UrlDecode(sigB64);
    let verified = false;
    for (const jwk of candidates) {
      try {
        const pubKey = createPublicKey({ key: jwk, format: "jwk" });
        if (verify("sha256", signingInput, { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBuf)) {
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

  async verifyAgentTokenJwt(jwt: string): Promise<PdpAgentTokenClaims> {
    const payload = await this.verifyEs256Jwt(jwt, PDP_AGENT_TOKEN_TYP, {
      expectedAud: PDP_JWT_AUDIENCE,
      checkIssuer: true,
    });
    return PdpAgentTokenClaimsSchema.parse(payload);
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

    const fetched = await discoverAndFetchExternalJwks(
      issuer.issuer_url,
      issuer.jwks_uri,
      issuer.discovered_jwks_uri,
    );
    if (fetched && fetched.length > 0) {
      if (this.externalIssuerJwksCache.size >= 200) {
        this.externalIssuerJwksCache.clear();
      }
      this.externalIssuerJwksCache.set(issuer.id, {
        keys: fetched,
        fetchedAtMs: now,
      });
      return fetched;
    }
    return null;
  }

  /**
   * Verifies an inbound HTTP `Authorization: Bearer <token>` for `arctl router --listen/--port`
   * when `--inbound-auth` is `"ar-as"` or `"wag"`.
   *
   * - Supports Agent Registrar `ar-gw-access+jwt` tokens (in both `"ar-as"` and `"wag"` modes)
   *   verified offline against the Broker ES256 JWKS.
   * - Supports direct inbound WAG assertions (in `"wag"` mode) verified offline against
   *   `snapshot.trusted_workload_issuers` cached JWKS.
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

    const decoded = decodeHardenedWagJwt(token);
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
    const nowSec = Math.floor(Date.now() / 1000);

    // Path 1: Agent Registrar Gateway Access Token (`ar-gw-access+jwt`, strictly ES256)
    if (decoded.header.normalizedTyp === GW_ACCESS_TOKEN_TYP) {
      if (decoded.header.alg !== "ES256") {
        throw new InboundAuthError(
          401,
          "jwt_alg_rejected",
          `Gateway access token requires ES256, got "${decoded.header.alg}".`,
        );
      }
      if (effectiveAudiences.size === 0) {
        throw new InboundAuthError(
          401,
          "audience_not_configured",
          "Gateway access token verification requires --public-url (or a gateway_resources entry in snapshot) to enforce aud.",
        );
      }

      let brokerKeys: PdpSnapshotPublicEs256Jwk[];
      try {
        brokerKeys = extractPublicEs256Keys(await this.ensureKeys(false));
      } catch (err) {
        throw new InboundAuthError(
          401,
          "jwks_unavailable",
          err instanceof Error ? err.message : "Broker JWKS unavailable.",
        );
      }

      let sigCheck = verifyWagSignatureAgainstKeys(
        decoded.headerB64,
        decoded.payloadB64,
        decoded.sigB64,
        brokerKeys,
        decoded.header.kid,
        "ES256",
      );
      // Only refresh Broker JWKS on `kid` miss (not on bad signature for a known key).
      if (!sigCheck.matchedKeyFound) {
        try {
          const refreshedKeys = extractPublicEs256Keys(await this.ensureKeys(true));
          sigCheck = verifyWagSignatureAgainstKeys(
            decoded.headerB64,
            decoded.payloadB64,
            decoded.sigB64,
            refreshedKeys,
            decoded.header.kid,
            "ES256",
          );
        } catch {
          sigCheck = { matchedKeyFound: false, valid: false };
        }
      }
      if (!sigCheck.valid) {
        throw new InboundAuthError(401, "signature_invalid", "Gateway access token signature verification failed.");
      }

      const parsedClaims = GatewayAccessTokenClaimsSchema.safeParse(decoded.payload);
      if (!parsedClaims.success) {
        throw new InboundAuthError(
          401,
          "claims_invalid",
          parsedClaims.error.issues[0]?.message ?? "Invalid gateway access token claims.",
        );
      }
      const claims = parsedClaims.data;

      const expectedIss = normalizeUrlNoTrailingSlash(options.brokerIssuer);
      if (normalizeUrlNoTrailingSlash(claims.iss) !== expectedIss) {
        throw new InboundAuthError(
          401,
          "issuer_mismatch",
          `Gateway access token issuer "${claims.iss}" does not match "${expectedIss}".`,
        );
      }
      const actualAud = Array.isArray(claims.aud) ? claims.aud[0] : claims.aud;
      if (
        !effectiveAudiences.has(actualAud) &&
        !effectiveAudiences.has(normalizeUrlNoTrailingSlash(actualAud))
      ) {
        throw new InboundAuthError(
          401,
          "audience_mismatch",
          `Gateway access token audience "${actualAud}" is not permitted.`,
        );
      }
      if (claims.org_id !== snapshot.org.id) {
        throw new InboundAuthError(
          401,
          "org_mismatch",
          "Gateway access token org_id does not match router organization.",
        );
      }
      if (claims.exp + CLOCK_SKEW_SECONDS <= nowSec) {
        throw new InboundAuthError(401, "token_expired", "Gateway access token has expired.");
      }
      if (claims.nbf !== undefined && claims.nbf - CLOCK_SKEW_SECONDS > nowSec) {
        throw new InboundAuthError(401, "token_not_yet_valid", "Gateway access token is not yet valid.");
      }

      const agent = snapshot.agents.find((a) => a.id === claims.sub) ?? null;
      if (!agent) {
        throw new InboundAuthError(
          403,
          "agent_not_found",
          `Agent '${claims.sub}' is not present in the active policy snapshot.`,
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

      const tokenScopes = parseScopeList(claims.scopes, claims.scope);
      const stewardSub =
        agent.owner_type === "human"
          ? agent.owner_human_sub
          : (agent.steward_sub ?? claims.steward_sub);
      const callerSub = resolveTeamCallerSub(snapshot, agent, stewardSub);
      const callerScopes = resolveWagCallerScopes({
        snapshot,
        tokenScopes,
        agent,
        ephemeralAutoProvisioned: false,
      });

      const modeDToken: VerifiedModeDSignal = {
        present: true,
        valid: true,
        path: "gateway_access_token",
        agentId: agent.id,
        orgId: claims.org_id,
        stewardSub,
        scopes: tokenScopes,
        externalIss: claims.external_iss ?? null,
        externalSub: claims.external_sub ?? agent.external_sub ?? null,
        aud: actualAud,
      };

      return {
        tokenKind: "ar_gw_access",
        propagationMode: "mode_d_wag",
        agentId: agent.id,
        agentStatus: "active",
        teamId: claims.team_id ?? agent.team_id ?? null,
        stewardSub,
        stewardHumanId:
          agent.owner_type === "human"
            ? agent.human_id
            : (agent.steward_human_id ?? null),
        callerSub,
        callerScopes,
        externalIss: claims.external_iss ?? null,
        externalSub: claims.external_sub ?? agent.external_sub ?? null,
        ephemeralAutoProvisioned: false,
        modeDToken,
      };
    }

    // Path 2: Direct Inbound WAG (only allowed in `--inbound-auth wag`)
    if (mode !== "wag") {
      throw new InboundAuthError(
        401,
        "invalid_token_type",
        `Expected '${GW_ACCESS_TOKEN_TYP}' token in '--inbound-auth ar-as' mode.`,
      );
    }

    const tokenIss =
      typeof decoded.payload.iss === "string"
        ? normalizeUrlNoTrailingSlash(decoded.payload.iss)
        : "";
    if (!tokenIss) {
      throw new InboundAuthError(401, "claims_invalid", "WAG token missing iss claim.");
    }

    const trustedIssuers = snapshot.trusted_workload_issuers ?? [];
    const matchingIssuers = trustedIssuers.filter((issuer) => {
      if (normalizeUrlNoTrailingSlash(issuer.issuer_url) !== tokenIss) {
        return false;
      }
      // Defense in depth: refuse unbound known multi-tenant shared issuers.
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
        `No trusted workload issuer in org policy matched '${tokenIss}' and tenant constraints.`,
      );
    }
    if (matchingIssuers.length > 1) {
      throw new InboundAuthError(
        401,
        "ambiguous_issuer",
        `Multiple trusted workload issuers matched '${tokenIss}'; fail-closed.`,
      );
    }

    const issuer = matchingIssuers[0]!;

    // Profile-aware `typ` enforcement (RFC 7515 §4.1.9 normalized)
    const normalizedClaudeTagTyps = CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS.map((t) =>
      t === null ? null : normalizeJwtTyp(t),
    );
    if (issuer.profile === "wag") {
      if (decoded.header.normalizedTyp !== WAG_TYP) {
        throw new InboundAuthError(
          401,
          "jwt_typ_invalid",
          `Expected JWT typ "${WAG_TYP}", got "${String(decoded.header.typ ?? null)}".`,
        );
      }
    } else {
      const actualTyp = decoded.header.normalizedTyp;
      if (!normalizedClaudeTagTyps.includes(actualTyp)) {
        throw new InboundAuthError(
          401,
          "jwt_typ_invalid",
          `JWT typ "${String(decoded.header.typ ?? null)}" is not accepted for profile "${issuer.profile}".`,
        );
      }
    }

    const directAudiences = effectiveAudiences;
    if (directAudiences.size === 0) {
      throw new InboundAuthError(
        401,
        "audience_not_configured",
        "Direct WAG verification requires --public-url (or a gateway_resources entry in snapshot) to enforce aud.",
      );
    }

    const cachedLiveJwks = this.externalIssuerJwksCache.get(issuer.id)?.keys ?? null;
    const initialKeys = extractPublicWagKeys(
      cachedLiveJwks && cachedLiveJwks.length > 0
        ? cachedLiveJwks
        : issuer.cached_jwks?.keys,
    );

    let sigCheck = verifyWagSignatureAgainstKeys(
      decoded.headerB64,
      decoded.payloadB64,
      decoded.sigB64,
      initialKeys,
      decoded.header.kid,
      decoded.header.alg,
    );
    // Security invariant (P0-6): trigger live JWKS refresh STRICTLY on `kid` miss
    // (NOT on invalid signature for a known key), and default `allowLiveJwksRefresh` to false.
    if (!sigCheck.matchedKeyFound && options.allowLiveJwksRefresh === true) {
      const refreshed = await this.refreshExternalIssuerJwks(issuer);
      if (refreshed && refreshed.length > 0) {
        sigCheck = verifyWagSignatureAgainstKeys(
          decoded.headerB64,
          decoded.payloadB64,
          decoded.sigB64,
          refreshed,
          decoded.header.kid,
          decoded.header.alg,
        );
      }
    }
    if (!sigCheck.valid) {
      throw new InboundAuthError(401, "signature_invalid", "Direct WAG signature verification failed.");
    }

    const parsedWag = WagClaimsSchema.safeParse(decoded.payload);
    if (!parsedWag.success) {
      throw new InboundAuthError(
        401,
        "claims_invalid",
        parsedWag.error.issues[0]?.message ?? "Invalid WAG claims.",
      );
    }
    const wagClaims = parsedWag.data;

    if (normalizeUrlNoTrailingSlash(wagClaims.iss) !== normalizeUrlNoTrailingSlash(issuer.issuer_url)) {
      throw new InboundAuthError(401, "issuer_mismatch", "WAG issuer mismatch.");
    }

    const actualAud = Array.isArray(wagClaims.aud) ? wagClaims.aud[0] : wagClaims.aud;
    if (
      !directAudiences.has(actualAud) &&
      !directAudiences.has(normalizeUrlNoTrailingSlash(actualAud))
    ) {
      throw new InboundAuthError(401, "audience_mismatch", `WAG audience "${actualAud}" is not permitted.`);
    }

    if (wagClaims.exp <= wagClaims.iat || wagClaims.exp - wagClaims.iat > WAG_MAX_TTL_SECONDS) {
      throw new InboundAuthError(401, "token_ttl_exceeded", "WAG assertion TTL is invalid or exceeds 900s.");
    }
    if (wagClaims.iat > nowSec + WAG_MAX_CLOCK_SKEW_SECONDS) {
      throw new InboundAuthError(401, "token_not_yet_valid", "WAG iat is too far in the future.");
    }
    if (wagClaims.exp + WAG_MAX_CLOCK_SKEW_SECONDS <= nowSec) {
      throw new InboundAuthError(401, "token_expired", "WAG assertion has expired.");
    }
    if (wagClaims.nbf !== undefined && wagClaims.nbf - WAG_MAX_CLOCK_SKEW_SECONDS > nowSec) {
      throw new InboundAuthError(401, "token_not_yet_valid", "WAG assertion is not yet valid (nbf).");
    }

    if (issuer.tenant_claim_name || issuer.tenant_claim_value) {
      if (!issuer.tenant_claim_name || !issuer.tenant_claim_value) {
        throw new InboundAuthError(401, "tenant_claim_mismatch", "Incomplete tenant claim configuration.");
      }
      const wagRecord = wagClaims as Record<string, unknown>;
      if (!Object.hasOwn(wagRecord, issuer.tenant_claim_name)) {
        throw new InboundAuthError(401, "tenant_claim_mismatch", "WAG tenant claim missing.");
      }
      const claimVal = wagRecord[issuer.tenant_claim_name];
      if (typeof claimVal !== "string" || claimVal !== issuer.tenant_claim_value) {
        throw new InboundAuthError(401, "tenant_claim_mismatch", "WAG tenant claim mismatch.");
      }
    }
    if (issuer.subject_prefix && !wagClaims.sub.startsWith(issuer.subject_prefix)) {
      throw new InboundAuthError(401, "subject_prefix_mismatch", "WAG subject prefix mismatch.");
    }
    if (issuer.expected_aud_tenant && wagClaims.aud_tenant !== issuer.expected_aud_tenant) {
      throw new InboundAuthError(401, "aud_tenant_mismatch", "WAG aud_tenant mismatch.");
    }

    const existingAgent =
      snapshot.agents.find(
        (a) =>
          a.external_issuer_id === issuer.id &&
          a.external_sub === wagClaims.sub,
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

      const stewardSub =
        existingAgent.owner_type === "human"
          ? existingAgent.owner_human_sub
          : (existingAgent.steward_sub ??
              issuer.default_steward_sub ??
              "");
      if (!stewardSub.trim()) {
        throw new InboundAuthError(
          403,
          "missing_accountable_steward",
          "Federated agent has no active accountable steward.",
        );
      }
      const callerSub = resolveTeamCallerSub(snapshot, existingAgent, stewardSub);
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
        stewardSub,
        stewardHumanId:
          existingAgent.owner_type === "human"
            ? existingAgent.human_id
            : (existingAgent.steward_human_id ?? issuer.default_steward_human_id),
        teamId: existingAgent.team_id ?? issuer.default_team_id,
        autoProvisionAgents: issuer.auto_provision_agents,
        scopes: effectiveDirectScopes,
        externalIss: wagClaims.iss,
        externalSub: wagClaims.sub,
        aud: actualAud,
      };

      return {
        tokenKind: "direct_wag",
        propagationMode: "mode_d_wag",
        agentId: existingAgent.id,
        agentStatus: "active",
        teamId: existingAgent.team_id ?? null,
        stewardSub,
        stewardHumanId:
          existingAgent.owner_type === "human"
            ? existingAgent.human_id
            : (existingAgent.steward_human_id ?? null),
        callerSub,
        callerScopes,
        externalIss: wagClaims.iss,
        externalSub: wagClaims.sub,
        ephemeralAutoProvisioned: false,
        modeDToken,
      };
    }

    if (!issuer.auto_provision_agents) {
      throw new InboundAuthError(
        403,
        "agent_not_found",
        `External subject '${wagClaims.sub}' is not provisioned and auto_provision_agents is disabled.`,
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
    // Security invariant (P1): fail closed if accountable steward is suspended/removed.
    const stewardSub = issuer.default_steward_sub?.trim() || "";
    if (!stewardSub) {
      throw new InboundAuthError(
        403,
        "missing_accountable_steward",
        "Trusted workload issuer has no active accountable steward (fail-closed).",
      );
    }
    const ephemeralAgentId = deterministicEphemeralAgentId(
      issuer.id,
      wagClaims.sub,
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
      stewardSub,
      stewardHumanId: issuer.default_steward_human_id,
      teamId: mappedTeamId,
      autoProvisionAgents: true,
      scopes: effectiveDirectScopes,
      externalIss: wagClaims.iss,
      externalSub: wagClaims.sub,
      aud: actualAud,
    };

    return {
      tokenKind: "direct_wag",
      propagationMode: "mode_d_wag",
      agentId: ephemeralAgentId,
      agentStatus: "active",
      teamId: mappedTeamId,
      stewardSub,
      stewardHumanId: issuer.default_steward_human_id,
      callerSub: stewardSub,
      callerScopes,
      externalIss: wagClaims.iss,
      externalSub: wagClaims.sub,
      ephemeralAutoProvisioned: true,
      modeDToken,
    };
  }
}
