import {
  createLocalJWKSet,
  decodeProtectedHeader,
  jwtVerify,
  type JSONWebKeySet,
  type JWK,
  type ProtectedHeaderParameters,
} from "jose";
import { z } from "zod";
import type { SidecarConfig } from "./config.js";
import type { VerifiedModeDSignal } from "@agentregistrar/broker-core/pdp/evaluate";
import {
  PDP_AGENT_TOKEN_TYP,
  PDP_ES256_ALG,
  PDP_JWT_AUDIENCE,
  PDP_SNAPSHOT_JWT_TYP,
  PDP_STEPUP_TOKEN_TYP,
  PdpAgentTokenClaimsSchema,
  PdpSignedSnapshotEnvelopeSchema,
  PdpSnapshotPayloadSchema,
  PdpStepupTokenClaimsSchema,
  type PdpAgentTokenClaims,
  type PdpSnapshotPayload,
  type PdpSnapshotPublicWagJwk,
  type PdpStepupTokenClaims,
} from "./contracts.js";
import { verifySidecarModeDToken } from "./mode-d.js";

const JWKS_KEY_REFRESH_COOLDOWN_MS = 10_000;
const EXTERNAL_ISSUER_REFRESH_COOLDOWN_MS = 30_000;
const MAX_FUTURE_CLOCK_SKEW_MS = 300_000;
const FORBIDDEN_HEADER_PARAMS = ["jwk", "jku", "x5u", "x5c"] as const;

const JwksResponseSchema = z.object({
  keys: z.array(z.record(z.string(), z.unknown())),
});

/** Pre-verified `X-Agent-Token` signal passed into `evaluatePolicy`. */
export interface VerifiedAgentTokenSignal {
  present: boolean;
  valid: boolean;
  agentId?: string | null;
  orgId?: string | null;
  ownerType?: "human" | "team" | null;
  stewardSub?: string | null;
}

/** Pre-verified `X-Stepup-Token` signal passed into `evaluatePolicy`. */
export interface VerifiedStepupTokenSignal {
  present: boolean;
  valid: boolean;
  callerSub?: string | null;
  agentId?: string | null;
  targetSlug?: string | null;
  tools?: readonly string[];
  argsHash?: string | null;
}

interface CachedJwks {
  jwks: JSONWebKeySet;
  kids: Set<string>;
  fetchedAtMs: number;
}

interface CachedExternalIssuerJwks {
  keys: PdpSnapshotPublicWagJwk[];
  fetchedAtMs: number;
}

const EXTERNAL_ISSUER_JWKS_MAX_ENTRIES = 200;

function isPublicEs256Jwk(candidate: Record<string, unknown>): candidate is JWK {
  if (candidate.kty !== "EC" || candidate.crv !== "P-256") {
    return false;
  }
  if (candidate.d !== undefined) {
    return false;
  }
  if (
    candidate.alg !== undefined &&
    candidate.alg !== PDP_ES256_ALG
  ) {
    return false;
  }
  return typeof candidate.x === "string" && typeof candidate.y === "string";
}

function isSnapshotExpired(
  snapshot: PdpSnapshotPayload,
  nowMs = Date.now(),
): boolean {
  if (snapshot.exp !== undefined && nowMs >= snapshot.exp * 1000) {
    return true;
  }
  if (snapshot.expires_at !== undefined) {
    const expiresAtMs = Date.parse(snapshot.expires_at);
    if (!Number.isFinite(expiresAtMs) || nowMs >= expiresAtMs) {
      return true;
    }
  }
  return false;
}

/**
 * Fetches, caches, and verifies ES256 JWS tokens (`snapshot_jwt`,
 * `X-Agent-Token`, `X-Stepup-Token`) against the control-plane JWKS endpoint.
 */
export class JwksVerifier {
  private readonly config: SidecarConfig;
  private cached: CachedJwks | null = null;
  private inFlightFetch: Promise<CachedJwks> | null = null;
  private readonly externalIssuerJwks = new Map<string, CachedExternalIssuerJwks>();
  private readonly externalIssuerLastRefreshAttempt = new Map<string, number>();

  constructor(config: SidecarConfig) {
    this.config = config;
  }

  private async fetchJwks(): Promise<CachedJwks> {
    if (this.inFlightFetch) {
      return this.inFlightFetch;
    }

    this.inFlightFetch = (async () => {
      const response = await fetch(this.config.jwksUrl, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(this.config.requestTimeoutMs),
      });

      if (!response.ok) {
        throw new Error(`jwks_http_${response.status}`);
      }

      const rawJson: unknown = await response.json();
      const parsed = JwksResponseSchema.safeParse(rawJson);
      if (!parsed.success) {
        throw new Error("jwks_schema_invalid");
      }

      const publicKeys = parsed.data.keys.filter(isPublicEs256Jwk);
      if (publicKeys.length === 0) {
        throw new Error("jwks_no_es256_keys");
      }

      const kids = new Set<string>();
      for (const key of publicKeys) {
        if (typeof key.kid === "string" && key.kid.length > 0) {
          kids.add(key.kid);
        }
      }

      const next: CachedJwks = {
        jwks: { keys: publicKeys },
        kids,
        fetchedAtMs: Date.now(),
      };
      this.cached = next;
      return next;
    })();

    try {
      return await this.inFlightFetch;
    } finally {
      this.inFlightFetch = null;
    }
  }

  private async getJwksForKid(kid: string | undefined): Promise<JSONWebKeySet> {
    const nowMs = Date.now();
    const ttlMs = this.config.jwksCacheTtlSeconds * 1000;

    if (!this.cached || nowMs - this.cached.fetchedAtMs >= ttlMs) {
      const fresh = await this.fetchJwks();
      return fresh.jwks;
    }

    if (
      kid &&
      !this.cached.kids.has(kid) &&
      nowMs - this.cached.fetchedAtMs >= JWKS_KEY_REFRESH_COOLDOWN_MS
    ) {
      const refreshed = await this.fetchJwks();
      return refreshed.jwks;
    }

    return this.cached.jwks;
  }

  private async verifyEs256Jwt(
    jwt: string,
    expectedTyp: string,
    options: { checkAudienceAndIssuer: boolean },
  ): Promise<Record<string, unknown>> {
    let header: ProtectedHeaderParameters;
    try {
      header = decodeProtectedHeader(jwt);
    } catch {
      throw new Error("jwt_header_invalid");
    }

    if (header.alg !== PDP_ES256_ALG) {
      throw new Error(`jwt_unexpected_alg:${String(header.alg)}`);
    }
    if (header.typ !== expectedTyp) {
      throw new Error(`jwt_unexpected_typ:${String(header.typ)}`);
    }
    const rawHeader = header as Record<string, unknown>;
    for (const forbidden of FORBIDDEN_HEADER_PARAMS) {
      if (rawHeader[forbidden] !== undefined) {
        throw new Error(`jwt_forbidden_header_param:${forbidden}`);
      }
    }

    const jwks = await this.getJwksForKid(
      typeof header.kid === "string" ? header.kid : undefined,
    );
    const keySet = createLocalJWKSet(jwks);

    const verifyOptions: Parameters<typeof jwtVerify>[2] = {
      algorithms: [PDP_ES256_ALG],
      typ: expectedTyp,
      ...(options.checkAudienceAndIssuer
        ? {
            audience: PDP_JWT_AUDIENCE,
            requiredClaims: ["sub", "iss", "aud", "jti", "iat", "exp"],
            ...(this.config.tokenIssuer !== null
              ? { issuer: this.config.tokenIssuer }
              : {}),
          }
        : {}),
    };

    const verified = await jwtVerify(jwt, keySet, verifyOptions);
    return verified.payload as Record<string, unknown>;
  }

  /** Verifies an `ar-pdp-snapshot+jwt` ES256 signature and payload schema. */
  async verifySnapshotJwt(snapshotJwt: string): Promise<PdpSnapshotPayload> {
    const rawPayload = await this.verifyEs256Jwt(
      snapshotJwt,
      PDP_SNAPSHOT_JWT_TYP,
      { checkAudienceAndIssuer: false },
    );

    const payload = PdpSnapshotPayloadSchema.parse(rawPayload);
    const nowMs = Date.now();
    const generatedAtMs = Date.parse(payload.generated_at);

    if (
      this.config.tokenIssuer !== null &&
      typeof payload.iss === "string" &&
      payload.iss.trim().length > 0
    ) {
      const normalizedActual = payload.iss.trim().replace(/\/+$/, "");
      const normalizedExpected = this.config.tokenIssuer
        .trim()
        .replace(/\/+$/, "");
      if (normalizedActual !== normalizedExpected) {
        throw new Error("snapshot_issuer_mismatch");
      }
    }

    if (
      !Number.isFinite(generatedAtMs) ||
      generatedAtMs - nowMs > MAX_FUTURE_CLOCK_SKEW_MS
    ) {
      throw new Error("snapshot_generated_at_invalid");
    }
    if (isSnapshotExpired(payload, nowMs)) {
      throw new Error("snapshot_expired");
    }
    // Prevent replay of arbitrarily old signed snapshots when `exp`/`expires_at` is omitted.
    if (payload.exp === undefined && payload.expires_at === undefined) {
      const maxAgeMs =
        Math.max(
          this.config.maxStalenessSeconds,
          payload.max_staleness_seconds ?? 300,
          300,
        ) * 1000;
      if (nowMs - generatedAtMs > maxAgeMs) {
        throw new Error("snapshot_generated_at_stale");
      }
    }

    return payload;
  }

  /** Verifies an ES256 `X-Agent-Token` (`ar-agent+jwt`). */
  async verifyAgentToken(jwt: string): Promise<PdpAgentTokenClaims> {
    const payload = await this.verifyEs256Jwt(jwt, PDP_AGENT_TOKEN_TYP, {
      checkAudienceAndIssuer: true,
    });
    return PdpAgentTokenClaimsSchema.parse(payload);
  }

  /** Verifies an ES256 `X-Stepup-Token` (`ar-stepup+jwt`). */
  async verifyStepupToken(jwt: string): Promise<PdpStepupTokenClaims> {
    const payload = await this.verifyEs256Jwt(jwt, PDP_STEPUP_TOKEN_TYP, {
      checkAudienceAndIssuer: true,
    });
    return PdpStepupTokenClaimsSchema.parse(payload);
  }

  /** Non-throwing wrapper converting `X-Agent-Token` into a policy signal. */
  async verifyAgentTokenSignal(
    rawToken: string | null | undefined,
  ): Promise<VerifiedAgentTokenSignal | null> {
    const token = rawToken?.trim();
    if (!token) {
      return null;
    }
    try {
      const claims = await this.verifyAgentToken(token);
      return {
        present: true,
        valid: true,
        agentId: claims.sub,
        orgId: claims.org_id,
        ownerType: claims.owner_type,
        stewardSub: claims.steward_sub,
      };
    } catch {
      return {
        present: true,
        valid: false,
      };
    }
  }

  /** Non-throwing wrapper converting `X-Stepup-Token` into a policy signal. */
  async verifyStepupTokenSignal(
    rawToken: string | null | undefined,
  ): Promise<VerifiedStepupTokenSignal | null> {
    const token = rawToken?.trim();
    if (!token) {
      return null;
    }
    try {
      const claims = await this.verifyStepupToken(token);
      return {
        present: true,
        valid: true,
        callerSub: claims.sub,
        agentId: claims.agent_id,
        targetSlug: claims.target_slug,
        tools: claims.tools,
        argsHash: claims.args_hash ?? null,
      };
    } catch {
      return {
        present: true,
        valid: false,
      };
    }
  }

  /**
   * Non-throwing Mode D verifier for `ar-gw-access+jwt` (reusing the Broker
   * ES256 JWKS cache) and direct inbound WAG / Claude Tag assertions (verified
   * offline against `snapshot.trusted_workload_issuers[].cached_jwks`).
   */
  async verifyModeDTokenSignal(params: {
    rawToken: string | null | undefined;
    snapshot: PdpSnapshotPayload;
    hasOtherAgentSignal: boolean;
    hasHumanSub: boolean;
    explicitAuthorizationToken?: boolean;
    gatewayResourceUri?: string | null;
  }): Promise<VerifiedModeDSignal | null> {
    const brokerIssuer = this.config.tokenIssuer ?? this.config.controlPlaneUrl;
    const ttlMs = this.config.jwksCacheTtlSeconds * 1000;

    return verifySidecarModeDToken({
      rawToken: params.rawToken,
      snapshot: params.snapshot,
      hasOtherAgentSignal: params.hasOtherAgentSignal,
      hasHumanSub: params.hasHumanSub,
      explicitAuthorizationToken: params.explicitAuthorizationToken,
      gatewayResourceUri: this.config.gatewayResourceUri,
      requestedGatewayResourceUri: params.gatewayResourceUri?.trim() || null,
      brokerIssuer,
      getBrokerJwksForKid: (kid) => this.getJwksForKid(kid),
      allowLiveIssuerJwksRefresh: this.config.allowLiveWagJwksRefresh,
      allowLocalhostJwks: this.config.wagAllowLocalhost,
      requestTimeoutMs: this.config.requestTimeoutMs,
      getCachedIssuerJwks: (issuerId) => {
        const entry = this.externalIssuerJwks.get(issuerId);
        if (!entry) return null;
        if (Date.now() - entry.fetchedAtMs >= ttlMs) {
          this.externalIssuerJwks.delete(issuerId);
          return null;
        }
        return entry.keys;
      },
      setCachedIssuerJwks: (issuerId, keys) => {
        if (this.externalIssuerJwks.size >= EXTERNAL_ISSUER_JWKS_MAX_ENTRIES) {
          this.externalIssuerJwks.clear();
        }
        this.externalIssuerJwks.set(issuerId, {
          keys,
          fetchedAtMs: Date.now(),
        });
      },
      canRefreshIssuerJwks: (issuerId) => {
        const nowMs = Date.now();
        const lastAttempt =
          this.externalIssuerLastRefreshAttempt.get(issuerId) ?? 0;
        if (nowMs - lastAttempt < EXTERNAL_ISSUER_REFRESH_COOLDOWN_MS) {
          return false;
        }
        if (
          this.externalIssuerLastRefreshAttempt.size >=
          EXTERNAL_ISSUER_JWKS_MAX_ENTRIES
        ) {
          this.externalIssuerLastRefreshAttempt.clear();
        }
        this.externalIssuerLastRefreshAttempt.set(issuerId, nowMs);
        return true;
      },
    });
  }
}

export interface SnapshotSyncResult {
  ok: boolean;
  changed: boolean;
  policyVersion: number | null;
  error: string | null;
}

export interface SnapshotState {
  ready: boolean;
  stale: boolean;
  snapshot: PdpSnapshotPayload | null;
  etag: string | null;
  policyVersion: number | null;
  ageSeconds: number | null;
  lastError: string | null;
}

/**
 * Polls `GET /api/pdp/v1/sync/snapshot` with ETag caching, ES256 JWKS
 * verification, single-flight coalesced immediate re-sync, and fail-closed
 * startup/staleness guards.
 */
export class SnapshotSyncManager {
  private readonly config: SidecarConfig;
  private readonly jwksVerifier: JwksVerifier;

  private activeSnapshot: PdpSnapshotPayload | null = null;
  private activeEtag: string | null = null;
  private activePolicyVersion: number | null = null;
  private snapshotMaxStalenessSeconds: number | null = null;
  private lastSuccessfulSyncMs = 0;
  private lastSyncError: string | null = null;

  private inFlightSync: Promise<SnapshotSyncResult> | null = null;
  private resyncQueued = false;
  private pollTimer: NodeJS.Timeout | null = null;
  private stopped = false;

  constructor(config: SidecarConfig, jwksVerifier: JwksVerifier) {
    this.config = config;
    this.jwksVerifier = jwksVerifier;
  }

  /** Starts background polling and triggers the initial blocking/non-blocking sync. */
  async start(): Promise<void> {
    this.stopped = false;
    await this.syncOnce();
    this.pollTimer = setInterval(() => {
      if (!this.stopped) {
        void this.triggerImmediateSync();
      }
    }, this.config.syncIntervalSeconds * 1000);
    this.pollTimer.unref();
  }

  /** Stops background snapshot polling. */
  stop(): void {
    this.stopped = true;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  /**
   * Triggers a single-flight coalesced snapshot sync. Concurrent bursts collapse
   * into at most one active request plus one trailing refresh.
   */
  triggerImmediateSync(): Promise<SnapshotSyncResult> {
    if (this.inFlightSync) {
      this.resyncQueued = true;
      return this.inFlightSync;
    }

    const run = async (): Promise<SnapshotSyncResult> => {
      let lastResult = await this.executeSyncRequest();
      while (this.resyncQueued && !this.stopped) {
        this.resyncQueued = false;
        lastResult = await this.executeSyncRequest();
      }
      return lastResult;
    };

    this.inFlightSync = run().finally(() => {
      this.inFlightSync = null;
    });
    return this.inFlightSync;
  }

  /** Runs one snapshot sync cycle (coalesced if one is already running). */
  syncOnce(): Promise<SnapshotSyncResult> {
    return this.triggerImmediateSync();
  }

  private async executeSyncRequest(): Promise<SnapshotSyncResult> {
    const url = `${this.config.controlPlaneUrl}/api/pdp/v1/sync/snapshot`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.config.gatewaySyncToken}`,
      Accept: "application/json",
    };

    if (this.activeSnapshot !== null && this.activeEtag !== null) {
      headers["If-None-Match"] = this.activeEtag;
    }

    try {
      const response = await fetch(url, {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(this.config.requestTimeoutMs),
      });

      if (response.status === 304) {
        if (!this.activeSnapshot) {
          this.lastSyncError = "received_304_without_snapshot";
          return {
            ok: false,
            changed: false,
            policyVersion: null,
            error: this.lastSyncError,
          };
        }
        if (isSnapshotExpired(this.activeSnapshot)) {
          this.lastSyncError = "cached_snapshot_expired";
          return {
            ok: false,
            changed: false,
            policyVersion: this.activePolicyVersion,
            error: this.lastSyncError,
          };
        }

        this.lastSuccessfulSyncMs = Date.now();
        this.lastSyncError = null;
        return {
          ok: true,
          changed: false,
          policyVersion: this.activePolicyVersion,
          error: null,
        };
      }

      if (!response.ok) {
        this.lastSyncError = `sync_http_${response.status}`;
        return {
          ok: false,
          changed: false,
          policyVersion: this.activePolicyVersion,
          error: this.lastSyncError,
        };
      }

      const rawEnvelope: unknown = await response.json();
      const parsedEnvelope = PdpSignedSnapshotEnvelopeSchema.safeParse(rawEnvelope);
      if (!parsedEnvelope.success) {
        this.lastSyncError = "snapshot_envelope_invalid";
        return {
          ok: false,
          changed: false,
          policyVersion: this.activePolicyVersion,
          error: this.lastSyncError,
        };
      }

      const envelope = parsedEnvelope.data;
      const verifiedPayload = await this.jwksVerifier.verifySnapshotJwt(
        envelope.snapshot_jwt,
      );

      if (verifiedPayload.org.policy_version !== envelope.policy_version) {
        this.lastSyncError = "snapshot_policy_version_mismatch";
        return {
          ok: false,
          changed: false,
          policyVersion: this.activePolicyVersion,
          error: this.lastSyncError,
        };
      }

      if (
        this.activeSnapshot &&
        verifiedPayload.org.id !== this.activeSnapshot.org.id
      ) {
        this.lastSyncError = "snapshot_org_mismatch";
        return {
          ok: false,
          changed: false,
          policyVersion: this.activePolicyVersion,
          error: this.lastSyncError,
        };
      }

      if (
        this.activePolicyVersion !== null &&
        verifiedPayload.org.policy_version < this.activePolicyVersion
      ) {
        this.lastSyncError = "snapshot_policy_version_rollback";
        return {
          ok: false,
          changed: false,
          policyVersion: this.activePolicyVersion,
          error: this.lastSyncError,
        };
      }

      const responseEtag = response.headers.get("etag")?.trim() || envelope.etag;

      // Atomic swap only after signature, expiry, and schema verification succeed.
      this.activeSnapshot = verifiedPayload;
      this.activeEtag = responseEtag;
      this.activePolicyVersion = verifiedPayload.org.policy_version;
      this.snapshotMaxStalenessSeconds =
        verifiedPayload.max_staleness_seconds ?? null;
      this.lastSuccessfulSyncMs = Date.now();
      this.lastSyncError = null;

      return {
        ok: true,
        changed: true,
        policyVersion: this.activePolicyVersion,
        error: null,
      };
    } catch (error) {
      const code =
        error instanceof Error && error.message
          ? error.message.slice(0, 120)
          : "snapshot_sync_failed";
      this.lastSyncError = code;
      console.error(
        JSON.stringify({
          scope: "sidecar.snapshot_sync",
          event: "snapshot_sync_failed",
          error: code,
        }),
      );
      return {
        ok: false,
        changed: false,
        policyVersion: this.activePolicyVersion,
        error: code,
      };
    }
  }

  private getEffectiveMaxStalenessSeconds(): number {
    if (this.snapshotMaxStalenessSeconds !== null) {
      return Math.min(
        this.config.maxStalenessSeconds,
        this.snapshotMaxStalenessSeconds,
      );
    }
    return this.config.maxStalenessSeconds;
  }

  /**
   * Returns current snapshot readiness. Always returns `snapshot: null` and
   * `ready: false` before first valid sync OR when staleness/expiry triggers.
   */
  getSnapshotState(nowMs = Date.now()): SnapshotState {
    if (!this.activeSnapshot) {
      return {
        ready: false,
        stale: false,
        snapshot: null,
        etag: null,
        policyVersion: null,
        ageSeconds: null,
        lastError: this.lastSyncError,
      };
    }

    const ageMs = Math.max(0, nowMs - this.lastSuccessfulSyncMs);
    const ageSeconds = Math.floor(ageMs / 1000);
    const limitMs = this.getEffectiveMaxStalenessSeconds() * 1000;
    const stale =
      ageMs > limitMs || isSnapshotExpired(this.activeSnapshot, nowMs);

    if (stale) {
      return {
        ready: false,
        stale: true,
        snapshot: null,
        etag: this.activeEtag,
        policyVersion: this.activePolicyVersion,
        ageSeconds,
        lastError: this.lastSyncError ?? "snapshot_stale",
      };
    }

    return {
      ready: true,
      stale: false,
      snapshot: this.activeSnapshot,
      etag: this.activeEtag,
      policyVersion: this.activePolicyVersion,
      ageSeconds,
      lastError: this.lastSyncError,
    };
  }
}
