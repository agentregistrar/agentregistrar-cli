import crypto from "node:crypto";
import { z } from "zod";

const BooleanEnvSchema = z
  .string()
  .trim()
  .transform((value, ctx) => {
    const lower = value.toLowerCase();
    if (lower === "true" || lower === "1" || lower === "yes") {
      return true;
    }
    if (lower === "false" || lower === "0" || lower === "no") {
      return false;
    }
    ctx.addIssue({
      code: "custom",
      message: `Invalid boolean value: ${value}`,
    });
    return z.NEVER;
  });

const HttpUrlSchema = z
  .string()
  .trim()
  .min(1)
  .refine(
    (value) => {
      try {
        const parsed = new URL(value);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
      } catch {
        return false;
      }
    },
    { message: "Must be an absolute http:// or https:// URL" },
  )
  .transform((value) => value.replace(/\/+$/, ""));

const IntInRange = (min: number, max: number, fallback: number) =>
  z.preprocess(
    (raw) => (raw === undefined || raw === "" ? fallback : raw),
    z.coerce.number().int().min(min).max(max),
  );

/** Validated runtime configuration for `@agentregistrar/gateway-sidecar`. */
export interface SidecarConfig {
  controlPlaneUrl: string;
  jwksUrl: string;
  tokenIssuer: string | null;
  gatewaySyncToken: string;
  gatewaySharedKey: string | null;
  httpHost: string;
  httpPort: number;
  grpcEnabled: boolean;
  grpcHost: string;
  grpcPort: number;
  syncIntervalSeconds: number;
  maxStalenessSeconds: number;
  jwksCacheTtlSeconds: number;
  requestTimeoutMs: number;
  invalidateHmacSecret: string | null;
  invalidateMaxSkewSeconds: number;
  auditEnabled: boolean;
  auditFlushIntervalMs: number;
  auditBatchSize: number;
  auditQueueMaxSize: number;
  sidecarInstanceId: string;
  defaultMcpTarget: string;
  /** Authoritative RFC 8707 gateway resource URI for Mode D `aud` verification. */
  gatewayResourceUri: string | null;
  /** Allow bounded SSRF-safe live JWKS refresh on unknown `kid` for external WAG issuers (default false). */
  allowLiveWagJwksRefresh: boolean;
  /** Dev-only opt-in to allow loopback/localhost URLs during live WAG JWKS fetches (default false). */
  wagAllowLocalhost: boolean;
}

const RawEnvSchema = z.object({
  CONTROL_PLANE_URL: HttpUrlSchema,
  JWKS_URL: HttpUrlSchema.optional(),
  TOKEN_ISSUER: z.string().trim().optional(),
  GATEWAY_SYNC_TOKEN: z.string().trim().min(1),
  GATEWAY_SHARED_KEY: z.string().trim().optional(),
  SIDECAR_SHARED_KEY: z.string().trim().optional(),
  HTTP_HOST: z.string().trim().min(1).default("0.0.0.0"),
  HTTP_PORT: IntInRange(1, 65535, 4100),
  PORT: IntInRange(1, 65535, 4100),
  GRPC_ENABLED: z.preprocess(
    (raw) => (raw === undefined || raw === "" ? "true" : raw),
    BooleanEnvSchema,
  ),
  GRPC_HOST: z.string().trim().min(1).default("0.0.0.0"),
  GRPC_PORT: IntInRange(1, 65535, 4101),
  SYNC_INTERVAL_SECONDS: IntInRange(1, 3600, 10),
  MAX_STALENESS_SECONDS: IntInRange(5, 86400, 60),
  JWKS_CACHE_TTL_SECONDS: IntInRange(10, 86400, 300),
  REQUEST_TIMEOUT_MS: IntInRange(500, 60000, 5000),
  SIDECAR_INVALIDATE_HMAC_SECRET: z.string().trim().optional(),
  INVALIDATE_MAX_SKEW_SECONDS: IntInRange(10, 3600, 300),
  AUDIT_ENABLED: z.preprocess(
    (raw) => (raw === undefined || raw === "" ? "true" : raw),
    BooleanEnvSchema,
  ),
  AUDIT_FLUSH_INTERVAL_MS: IntInRange(250, 60000, 5000),
  AUDIT_BATCH_SIZE: IntInRange(1, 500, 100),
  AUDIT_QUEUE_MAX_SIZE: IntInRange(100, 50000, 2000),
  SIDECAR_INSTANCE_ID: z.string().trim().optional(),
  DEFAULT_MCP_TARGET: z.string().trim().optional(),
  GATEWAY_RESOURCE_URI: z.preprocess(
    (raw) => (raw === undefined || raw === "" ? undefined : raw),
    HttpUrlSchema.optional(),
  ),
  ALLOW_LIVE_WAG_JWKS_REFRESH: z.preprocess(
    (raw) => (raw === undefined || raw === "" ? "false" : raw),
    BooleanEnvSchema,
  ),
  WAG_ALLOW_LOCALHOST: z.preprocess(
    (raw) => (raw === undefined || raw === "" ? "false" : raw),
    BooleanEnvSchema,
  ),
});

/**
 * Parses and validates sidecar configuration from environment variables.
 * Throws a descriptive error if required settings are missing or malformed.
 */
export function loadConfig(
  env: NodeJS.ProcessEnv = process.env,
): SidecarConfig {
  const normalizedEnv = {
    ...env,
    HTTP_PORT: env.HTTP_PORT || env.PORT,
  };

  const parsed = RawEnvSchema.parse(normalizedEnv);
  const controlPlaneUrl = parsed.CONTROL_PLANE_URL;

  const rawIssuer = parsed.TOKEN_ISSUER;
  let tokenIssuer: string | null;
  if (!rawIssuer) {
    tokenIssuer = controlPlaneUrl;
  } else if (rawIssuer === "*" || rawIssuer.toLowerCase() === "none") {
    tokenIssuer = null;
  } else {
    tokenIssuer = rawIssuer.replace(/\/+$/, "");
  }

  return {
    controlPlaneUrl,
    jwksUrl: parsed.JWKS_URL ?? `${controlPlaneUrl}/.well-known/jwks.json`,
    tokenIssuer,
    gatewaySyncToken: parsed.GATEWAY_SYNC_TOKEN,
    gatewaySharedKey:
      parsed.GATEWAY_SHARED_KEY?.trim() ||
      parsed.SIDECAR_SHARED_KEY?.trim() ||
      null,
    httpHost: parsed.HTTP_HOST,
    httpPort: parsed.HTTP_PORT,
    grpcEnabled: parsed.GRPC_ENABLED,
    grpcHost: parsed.GRPC_HOST,
    grpcPort: parsed.GRPC_PORT,
    syncIntervalSeconds: parsed.SYNC_INTERVAL_SECONDS,
    maxStalenessSeconds: parsed.MAX_STALENESS_SECONDS,
    jwksCacheTtlSeconds: parsed.JWKS_CACHE_TTL_SECONDS,
    requestTimeoutMs: parsed.REQUEST_TIMEOUT_MS,
    invalidateHmacSecret:
      parsed.SIDECAR_INVALIDATE_HMAC_SECRET?.trim() || null,
    invalidateMaxSkewSeconds: parsed.INVALIDATE_MAX_SKEW_SECONDS,
    auditEnabled: parsed.AUDIT_ENABLED,
    auditFlushIntervalMs: parsed.AUDIT_FLUSH_INTERVAL_MS,
    auditBatchSize: parsed.AUDIT_BATCH_SIZE,
    auditQueueMaxSize: parsed.AUDIT_QUEUE_MAX_SIZE,
    sidecarInstanceId:
      parsed.SIDECAR_INSTANCE_ID?.trim() ||
      `sidecar_${crypto.randomUUID().slice(0, 8)}`,
    defaultMcpTarget: parsed.DEFAULT_MCP_TARGET?.trim() || "",
    gatewayResourceUri: parsed.GATEWAY_RESOURCE_URI ?? null,
    allowLiveWagJwksRefresh: parsed.ALLOW_LIVE_WAG_JWKS_REFRESH,
    wagAllowLocalhost: parsed.WAG_ALLOW_LOCALHOST,
  };
}

/**
 * Constant-time string comparison using fixed-length SHA-256 digests so
 * differing string lengths never leak timing information or throw.
 */
export function timingSafeEqualStrings(a: string, b: string): boolean {
  const digestA = crypto.createHash("sha256").update(a, "utf8").digest();
  const digestB = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(digestA, digestB);
}
