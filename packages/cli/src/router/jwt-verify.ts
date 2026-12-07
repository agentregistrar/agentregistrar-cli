import { createPublicKey, verify, type JsonWebKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { z } from "zod";
import {
  AgentOwnerTypeSchema,
  PdpSlugSchema,
  PdpSnapshotPayloadSchema,
  type PdpSnapshotPayload,
} from "@agentregistrar/shared/schemas/pdp";

export const PDP_SNAPSHOT_JWT_TYP = "ar-pdp-snapshot+jwt";
export const PDP_JWT_AUDIENCE = "agentregistrar:pdp";
export const PDP_AGENT_TOKEN_TYP = "ar-agent+jwt";
export const PDP_STEPUP_TOKEN_TYP = "ar-stepup+jwt";
const CLOCK_SKEW_SECONDS = 30;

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

function base64UrlDecode(segment: string): Buffer {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + "=".repeat(padLen), "base64");
}

export class RouterJwksVerifier {
  private readonly jwksUrl: string | null;
  private readonly jwksFile: string | null;
  private readonly requestTimeoutMs: number;
  private keys: JwkRecord[] = [];
  private lastFetchMs = 0;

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
}
