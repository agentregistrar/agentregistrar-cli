import crypto from "node:crypto";
import type { Context } from "hono";
import { timingSafeEqualStrings, type SidecarConfig } from "./config.js";
import type { SnapshotSyncManager } from "./snapshot-sync.js";

const HEX_SHA256_PATTERN = /^[0-9a-f]{64}$/i;

export interface VerifyInvalidateSignatureParams {
  secret: string;
  signatureHeader: string | undefined;
  timestampHeader: string | undefined;
  rawBody: string;
  maxSkewSeconds: number;
  nowMs?: number;
}

export type VerifyInvalidateSignatureResult =
  | { ok: true; timestampSeconds: number }
  | { ok: false; code: string; message: string };

function parseSignatureAndTimestamp(
  signatureHeader: string | undefined,
  timestampHeader: string | undefined,
): { timestampRaw: string; digestHex: string } | null {
  const sig = signatureHeader?.trim() ?? "";
  if (!sig) {
    return null;
  }

  let embeddedTs = "";
  let digestHex = "";

  if (sig.includes(",")) {
    for (const part of sig.split(",")) {
      const [rawKey, ...rest] = part.trim().split("=");
      const val = rest.join("=").trim();
      if (rawKey === "t" && val) {
        embeddedTs = val;
      } else if (rawKey === "v1" && val) {
        digestHex = val;
      }
    }
  } else if (sig.startsWith("v1=")) {
    digestHex = sig.slice(3).trim();
  }

  const timestampRaw = (timestampHeader?.trim() || embeddedTs).trim();
  if (!timestampRaw || !digestHex) {
    return null;
  }
  return { timestampRaw, digestHex };
}

/**
 * Verifies `X-AgentRegistrar-Signature` (`v1=<hex>` or `t=<ts>,v1=<hex>`)
 * HMAC-SHA256 over `${timestamp}.${rawBody}` with constant-time comparison
 * and bounded replay skew.
 */
export function verifyInvalidateSignature(
  params: VerifyInvalidateSignatureParams,
): VerifyInvalidateSignatureResult {
  const parsed = parseSignatureAndTimestamp(
    params.signatureHeader,
    params.timestampHeader,
  );
  if (!parsed) {
    return {
      ok: false,
      code: "invalid_signature_header",
      message: "Missing or malformed X-AgentRegistrar-Signature / timestamp.",
    };
  }

  if (!HEX_SHA256_PATTERN.test(parsed.digestHex)) {
    return {
      ok: false,
      code: "invalid_signature_format",
      message: "HMAC-SHA256 signature must be a 64-character hex digest.",
    };
  }

  if (!/^\d{10,13}$/.test(parsed.timestampRaw)) {
    return {
      ok: false,
      code: "invalid_timestamp",
      message: "Invalid invalidation timestamp.",
    };
  }

  const rawNum = Number(parsed.timestampRaw);
  const timestampSeconds =
    parsed.timestampRaw.length >= 13 ? Math.floor(rawNum / 1000) : rawNum;
  const nowSeconds = Math.floor((params.nowMs ?? Date.now()) / 1000);

  if (
    !Number.isFinite(timestampSeconds) ||
    Math.abs(nowSeconds - timestampSeconds) > params.maxSkewSeconds
  ) {
    return {
      ok: false,
      code: "signature_timestamp_expired",
      message: "Invalidation timestamp is outside the allowed skew window.",
    };
  }

  const expectedHex = crypto
    .createHmac("sha256", params.secret)
    .update(`${parsed.timestampRaw}.${params.rawBody}`, "utf8")
    .digest("hex");

  if (
    !timingSafeEqualStrings(
      parsed.digestHex.toLowerCase(),
      expectedHex.toLowerCase(),
    )
  ) {
    return {
      ok: false,
      code: "invalid_signature",
      message: "Invalid HMAC signature.",
    };
  }

  return { ok: true, timestampSeconds };
}

/**
 * Creates the `POST /_sidecar/invalidate` Hono route handler.
 * When `SIDECAR_INVALIDATE_HMAC_SECRET` is configured and the signature passes,
 * triggers an immediate non-blocking, single-flight coalesced snapshot re-sync.
 */
export function createInvalidateHandler(
  config: SidecarConfig,
  snapshotSync: SnapshotSyncManager,
) {
  return async (c: Context): Promise<Response> => {
    if (!config.invalidateHmacSecret) {
      return Response.json(
        {
          error: "invalidate_disabled",
          code: "invalidate_disabled",
          message: "Push invalidation webhook is not configured.",
        },
        { status: 404, headers: { "Cache-Control": "no-store" } },
      );
    }

    const rawBody = await c.req.text();
    const verification = verifyInvalidateSignature({
      secret: config.invalidateHmacSecret,
      signatureHeader: c.req.header("x-agentregistrar-signature"),
      timestampHeader: c.req.header("x-agentregistrar-timestamp"),
      rawBody,
      maxSkewSeconds: config.invalidateMaxSkewSeconds,
    });

    if (!verification.ok) {
      return Response.json(
        {
          error: verification.code,
          code: verification.code,
          message: verification.message,
        },
        { status: 401, headers: { "Cache-Control": "no-store" } },
      );
    }

    // Non-blocking, single-flight coalesced snapshot re-sync.
    void snapshotSync.triggerImmediateSync();

    return Response.json(
      {
        ok: true,
        accepted: true,
        sync_triggered: true,
      },
      { status: 202, headers: { "Cache-Control": "no-store" } },
    );
  };
}
