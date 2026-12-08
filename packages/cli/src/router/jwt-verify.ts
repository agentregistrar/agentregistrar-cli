import { createHash, createPublicKey, verify, type JsonWebKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { z } from "zod";
import {
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  GW_ACCESS_TOKEN_TYP,
  WAG_MAX_CLOCK_SKEW_SECONDS,
  WAG_MAX_TTL_SECONDS,
  WAG_TYP,
  isKnownSharedWagIssuer,
  normalizeWagIssuerUrl,
} from "@agentregistrar/shared/constants/wag";
import {
  AgentOwnerTypeSchema,
  PdpSlugSchema,
  PdpSnapshotPayloadSchema,
  type PdpSnapshotAgent,
  type PdpSnapshotPayload,
  type PdpSnapshotPublicEs256Jwk,
  type PdpSnapshotTrustedWorkloadIssuer,
} from "@agentregistrar/shared/schemas/pdp";

export const PDP_SNAPSHOT_JWT_TYP = "ar-pdp-snapshot+jwt";
export const PDP_JWT_AUDIENCE = "agentregistrar:pdp";
export const PDP_AGENT_TOKEN_TYP = "ar-agent+jwt";
export const PDP_STEPUP_TOKEN_TYP = "ar-stepup+jwt";
const CLOCK_SKEW_SECONDS = 30;
const FORBIDDEN_HEADER_PARAMS = ["jwk", "jku", "x5u", "x5c"] as const;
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

function decodeHardenedEs256Jwt(jwt: string): {
  headerB64: string;
  payloadB64: string;
  sigB64: string;
  header: { alg: "ES256"; typ?: string; kid?: string };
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
  if (rawHeader.alg !== "ES256") {
    throw new InboundAuthError(
      401,
      "jwt_alg_rejected",
      `Unsupported JWT alg "${String(rawHeader.alg)}": only ES256 is permitted.`,
    );
  }
  const typ = typeof rawHeader.typ === "string" && rawHeader.typ.length > 0 ? rawHeader.typ : undefined;
  const kid = typeof rawHeader.kid === "string" && rawHeader.kid.length > 0 ? rawHeader.kid : undefined;

  return {
    headerB64,
    payloadB64,
    sigB64,
    header: { alg: "ES256", ...(typ ? { typ } : {}), ...(kid ? { kid } : {}) },
    payload: rawPayload,
  };
}

function verifyEs256SignatureAgainstKeys(
  headerB64: string,
  payloadB64: string,
  sigB64: string,
  keys: readonly PdpSnapshotPublicEs256Jwk[],
  kid: string | undefined,
): boolean {
  const candidates = kid
    ? keys.filter((k) => k.kid === kid)
    : keys.length === 1
      ? [keys[0]!]
      : [];
  if (candidates.length === 0) {
    return false;
  }
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "utf8");
  const sigBuf = base64UrlDecode(sigB64);
  for (const jwk of candidates) {
    try {
      const pubKey = createPublicKey({ key: jwk as JsonWebKey, format: "jwk" });
      if (verify("sha256", signingInput, { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBuf)) {
        return true;
      }
    } catch {
      // Try next candidate key.
    }
  }
  return false;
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

function validateHttpsJwksUri(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== "https:" ||
    !parsed.hostname ||
    parsed.username ||
    parsed.password
  ) {
    return null;
  }
  return parsed.toString();
}

async function discoverAndFetchExternalJwks(
  issuerUrl: string,
  explicitJwksUri?: string | null,
): Promise<PdpSnapshotPublicEs256Jwk[] | null> {
  let normalizedIssuer: string;
  try {
    normalizedIssuer = normalizeWagIssuerUrl(issuerUrl);
  } catch {
    return null;
  }

  let jwksUri: string | null = null;
  if (explicitJwksUri !== undefined && explicitJwksUri !== null && explicitJwksUri.trim().length > 0) {
    // Reject invalid/non-https/credential-bearing explicit jwks_uri fail-closed.
    jwksUri = validateHttpsJwksUri(explicitJwksUri);
    if (!jwksUri) {
      return null;
    }
  }

  if (!jwksUri) {
    const parsed = new URL(normalizedIssuer);
    const cleanPath = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
    const candidates = [
      `${normalizedIssuer}/.well-known/openid-configuration`,
      `${parsed.origin}/.well-known/oauth-authorization-server${cleanPath}`,
      `${normalizedIssuer}/.well-known/oauth-authorization-server`,
    ];
    for (const discoveryUrl of [...new Set(candidates)]) {
      try {
        const resp = await fetch(discoveryUrl, {
          method: "GET",
          headers: { accept: "application/json" },
          redirect: "manual",
          signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
        });
        if (!resp.ok) continue;
        const doc = await readBoundedJson(resp);
        if (!isPlainRecord(doc)) continue;
        if (doc.issuer !== normalizedIssuer) {
          return null;
        }
        const validated =
          typeof doc.jwks_uri === "string"
            ? validateHttpsJwksUri(doc.jwks_uri)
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
    const resp = await fetch(jwksUri, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
    });
    if (!resp.ok) return null;
    const doc = await readBoundedJson(resp);
    if (!isPlainRecord(doc) || !Array.isArray(doc.keys)) return null;
    const keys = extractPublicEs256Keys(doc.keys);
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
  private readonly jwksUrl: string | null;
  private readonly jwksFile: string | null;
  private readonly requestTimeoutMs: number;
  private keys: JwkRecord[] = [];
  private lastFetchMs = 0;
  private readonly externalIssuerJwksCache = new Map<
    string,
    { keys: PdpSnapshotPublicEs256Jwk[]; fetchedAtMs: number }
  >();

  constructor(params: {
    controlPlaneUrl?: string;
    jwksFile?: string;
    requestTimeoutMs?: number;
  }) {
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
      (k) => k.kty === "EC" && k.crv === "P-256" && k.d === undefined,
    );
    if (kid) {
      return ecKeys.filter((k) => k.kid === kid);
    }
    return ecKeys;
  }

  async verifyEs256Jwt(
    jwt: string,
    expectedTyp: string,
    options: { expectedAud?: string } = {},
  ): Promise<Record<string, unknown>> {
    const parts = jwt.trim().split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      throw new Error("jwt_malformed");
    }
    const [headerB64, payloadB64, sigB64] = parts;
    let header: { alg?: unknown; typ?: unknown; kid?: unknown };
    let payload: Record<string, unknown>;
    try {
      header = JSON.parse(base64UrlDecode(headerB64).toString("utf8"));
      payload = JSON.parse(base64UrlDecode(payloadB64).toString("utf8"));
    } catch {
      throw new Error("jwt_decode_failed");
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
    return payload;
  }

  async verifySnapshotJwt(jwt: string): Promise<PdpSnapshotPayload> {
    const payload = await this.verifyEs256Jwt(jwt, PDP_SNAPSHOT_JWT_TYP);
    return PdpSnapshotPayloadSchema.parse(payload);
  }

  async verifyAgentTokenJwt(jwt: string): Promise<PdpAgentTokenClaims> {
    const payload = await this.verifyEs256Jwt(jwt, PDP_AGENT_TOKEN_TYP, {
      expectedAud: PDP_JWT_AUDIENCE,
    });
    return PdpAgentTokenClaimsSchema.parse(payload);
  }

  async verifyStepupTokenJwt(jwt: string): Promise<PdpStepupTokenClaims> {
    const payload = await this.verifyEs256Jwt(jwt, PDP_STEPUP_TOKEN_TYP, {
      expectedAud: PDP_JWT_AUDIENCE,
    });
    return PdpStepupTokenClaimsSchema.parse(payload);
  }

  private async refreshExternalIssuerJwks(
    issuer: PdpSnapshotTrustedWorkloadIssuer,
  ): Promise<PdpSnapshotPublicEs256Jwk[] | null> {
    const now = Date.now();
    const cached = this.externalIssuerJwksCache.get(issuer.id);
    if (cached && now - cached.fetchedAtMs < 15_000) {
      return cached.keys;
    }
    const fetched = await discoverAndFetchExternalJwks(issuer.issuer_url, issuer.jwks_uri);
    if (fetched && fetched.length > 0) {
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

    const decoded = decodeHardenedEs256Jwt(token);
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

    // Path 1: Agent Registrar Gateway Access Token (`ar-gw-access+jwt`)
    if (decoded.header.typ === GW_ACCESS_TOKEN_TYP) {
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

      let sigValid = verifyEs256SignatureAgainstKeys(
        decoded.headerB64,
        decoded.payloadB64,
        decoded.sigB64,
        brokerKeys,
        decoded.header.kid,
      );
      if (!sigValid) {
        try {
          const refreshedKeys = extractPublicEs256Keys(await this.ensureKeys(true));
          sigValid = verifyEs256SignatureAgainstKeys(
            decoded.headerB64,
            decoded.payloadB64,
            decoded.sigB64,
            refreshedKeys,
            decoded.header.kid,
          );
        } catch {
          sigValid = false;
        }
      }
      if (!sigValid) {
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

    // Profile-aware `typ` enforcement
    if (issuer.profile === "wag") {
      if (decoded.header.typ !== WAG_TYP) {
        throw new InboundAuthError(
          401,
          "jwt_typ_invalid",
          `Expected JWT typ "${WAG_TYP}", got "${String(decoded.header.typ ?? null)}".`,
        );
      }
    } else {
      const actualTyp = decoded.header.typ ?? null;
      if (!(CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS as readonly (string | null)[]).includes(actualTyp)) {
        throw new InboundAuthError(
          401,
          "jwt_typ_invalid",
          `JWT typ "${String(actualTyp)}" is not accepted for profile "${issuer.profile}".`,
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
    const initialKeys = extractPublicEs256Keys(
      cachedLiveJwks && cachedLiveJwks.length > 0
        ? cachedLiveJwks
        : issuer.cached_jwks?.keys,
    );

    let sigValid = verifyEs256SignatureAgainstKeys(
      decoded.headerB64,
      decoded.payloadB64,
      decoded.sigB64,
      initialKeys,
      decoded.header.kid,
    );
    if (!sigValid && options.allowLiveJwksRefresh !== false) {
      const refreshed = await this.refreshExternalIssuerJwks(issuer);
      if (refreshed && refreshed.length > 0) {
        sigValid = verifyEs256SignatureAgainstKeys(
          decoded.headerB64,
          decoded.payloadB64,
          decoded.sigB64,
          refreshed,
          decoded.header.kid,
        );
      }
    }
    if (!sigValid) {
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
              existingAgent.owner_human_sub);
      const callerSub = resolveTeamCallerSub(snapshot, existingAgent, stewardSub);
      const callerScopes = resolveWagCallerScopes({
        snapshot,
        tokenScopes,
        agent: existingAgent,
        allowedIssuerScopes: issuer.allowed_scopes,
        ephemeralAutoProvisioned: false,
      });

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
    const stewardSub =
      issuer.default_steward_sub?.trim() ||
      team.member_subs[0] ||
      `steward:${issuer.default_steward_human_id}`;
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

    const syntheticAgent: PdpSnapshotAgent = {
      id: ephemeralAgentId,
      slug: "wag-federated",
      status: "active",
      owner_type: "team",
      human_id: issuer.default_steward_human_id,
      owner_human_sub: stewardSub,
      org_id: snapshot.org.id,
      team_id: mappedTeamId,
      steward_human_id: issuer.default_steward_human_id,
      steward_sub: stewardSub,
      allowed_caller_subjects: ["*"],
      scopes: callerScopes,
      external_issuer_id: issuer.id,
      external_sub: wagClaims.sub,
      external_platform: wagClaims.platform ?? issuer.profile,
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
      syntheticAgent,
    };
  }
}
