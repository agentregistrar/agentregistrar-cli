import { serve, type ServerType } from "@hono/node-server";
import { Hono, type Context } from "hono";
import type { AuditShipper } from "./audit-shipper.js";
import { timingSafeEqualStrings, type SidecarConfig } from "./config.js";
import {
  LegacyEvaluateRequestSchema,
  SidecarEvaluateRequestSchema,
  type PdpEvaluateRequest,
} from "./contracts.js";
import {
  buildExtAuthzHeaders,
  computeToolArgsHash,
  evaluateExtAuthzSignals,
  evaluatePolicy,
  toEvaluateResponse,
  toExtAuthzMetadata,
} from "@agentregistrar/broker-core/pdp/evaluate";
import { createInvalidateHandler } from "./invalidate.js";
import type { JwksVerifier, SnapshotSyncManager } from "./snapshot-sync.js";

const NO_STORE_HEADERS = {
  "Cache-Control": "no-store",
} as const;

function jsonNoStore(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return Response.json(data, {
    status,
    headers: { ...NO_STORE_HEADERS, ...extraHeaders },
  });
}

function errorResponse(
  status: number,
  code: string,
  message: string,
): Response {
  return jsonNoStore({ error: code, code, message }, status);
}

function extractGatewayCredential(c: Context, allowBearer: boolean): string {
  const headerKey = c.req.header("x-ar-gateway-key")?.trim();
  if (headerKey) {
    return headerKey;
  }
  if (!allowBearer) {
    return "";
  }
  const authorization = c.req.header("authorization")?.trim() ?? "";
  const match = /^Bearer\s+(.+)$/i.exec(authorization);
  return match?.[1]?.trim() ?? "";
}

function authorizeGatewayRequest(
  c: Context,
  config: SidecarConfig,
  allowBearer: boolean,
): Response | null {
  if (!config.gatewaySharedKey) {
    return null;
  }
  const presented = extractGatewayCredential(c, allowBearer);
  if (!presented || !timingSafeEqualStrings(presented, config.gatewaySharedKey)) {
    return errorResponse(
      401,
      "unauthorized_gateway",
      "Missing or invalid gateway key.",
    );
  }
  return null;
}

function normalizeEvaluateBody(
  rawBody: unknown,
): { ok: true; data: PdpEvaluateRequest } | { ok: false; message: string } {
  const canonical = SidecarEvaluateRequestSchema.safeParse(rawBody);
  if (canonical.success) {
    return { ok: true, data: canonical.data };
  }

  const legacy = LegacyEvaluateRequestSchema.safeParse(rawBody);
  if (legacy.success) {
    const rawScopes = legacy.data.human.scopes;
    const callerScopes = Array.isArray(rawScopes)
      ? rawScopes
      : rawScopes.split(/[\s,]+/).filter(Boolean);
    return {
      ok: true,
      data: {
        caller_sub: legacy.data.human.sub,
        caller_scopes: callerScopes,
        target_slug: legacy.data.target,
        requested_tool: legacy.data.requested_tool,
        header_agent_id: legacy.data.agent_id,
        agent_token: legacy.data.agent_token,
        stepup_token: legacy.data.stepup_token,
        ...(legacy.data.requested_tool_arguments !== undefined
          ? { requested_tool_arguments: legacy.data.requested_tool_arguments }
          : {}),
      },
    };
  }

  return {
    ok: false,
    message:
      canonical.error.issues[0]?.message ?? "Invalid decision evaluate payload.",
  };
}

export interface HttpServerDeps {
  config: SidecarConfig;
  jwksVerifier: JwksVerifier;
  snapshotSync: SnapshotSyncManager;
  auditShipper: AuditShipper;
}

/** Builds the Hono HTTP application for local extAuthz, evaluate, invalidate, and healthz. */
export function createSidecarHttpApp(deps: HttpServerDeps): Hono {
  const { config, jwksVerifier, snapshotSync, auditShipper } = deps;
  const app = new Hono();

  app.get("/healthz", () => {
    const state = snapshotSync.getSnapshotState();
    const auditStats = auditShipper.getStats();

    if (!state.ready || !state.snapshot) {
      return jsonNoStore(
        {
          ok: false,
          ready: false,
          stale: state.stale,
          reason: state.stale ? "snapshot_stale" : "awaiting_initial_snapshot",
          age_seconds: state.ageSeconds,
          last_error: state.lastError,
        },
        503,
      );
    }

    return jsonNoStore({
      ok: true,
      ready: true,
      stale: false,
      org_id: state.snapshot.org.id,
      policy_version: state.policyVersion,
      snapshot_etag: state.etag,
      age_seconds: state.ageSeconds,
      agents_count: state.snapshot.agents.length,
      targets_count: state.snapshot.targets.length,
      audit_queued: auditStats.queued,
    });
  });

  // Never reads request bodies (`c.req.text()`, `c.req.json()`, etc.) to uphold Path A.
  const handleExtAuthzCheck = async (c: Context): Promise<Response> => {
    const authError = authorizeGatewayRequest(c, config, false);
    if (authError) {
      return authError;
    }

    const state = snapshotSync.getSnapshotState();
    if (!state.ready || !state.snapshot) {
      return errorResponse(
        503,
        state.stale ? "snapshot_stale" : "sidecar_not_ready",
        state.stale
          ? "Policy snapshot exceeded max_staleness_seconds; failing closed."
          : "Sidecar has not verified an initial policy snapshot; failing closed.",
      );
    }

    const callerSub = (c.req.header("x-ar-human-sub") ?? "").trim();
    const scopesRaw = c.req.header("x-ar-human-scopes") ?? "";
    const callerScopes = scopesRaw.split(/[\s,]+/).filter(Boolean);
    const originalPath =
      c.req.header("x-ar-original-path") ??
      c.req.header("x-ar-request-path") ??
      null;

    const modeBCandidates = Array.from(
      new Set(
        [
          c.req.header("x-ar-act-sub")?.trim() ?? "",
          c.req.header("x-ar-agent-claim")?.trim() ?? "",
          c.req.header("x-ar-jwt-actor")?.trim() ?? "",
        ].filter(Boolean),
      ),
    );

    const targetSlug =
      c.req.header("x-ar-target-slug")?.trim() ||
      c.req.header("x-ar-mcp-target")?.trim() ||
      config.defaultMcpTarget;

    const explicitModeDToken =
      c.req.header("x-ar-authorization-token")?.trim() ||
      c.req.header("x-ar-wag-token")?.trim() ||
      null;
    const rawAuthorizationToken =
      explicitModeDToken ?? c.req.header("authorization") ?? null;
    const gatewayResourceUri =
      c.req.header("x-ar-gateway-resource-uri")?.trim() || null;
    const argsHash = c.req.header("x-ar-args-hash")?.trim() || null;

    const { result, targetSlug: resolvedTarget, requestedTool } =
      await evaluateExtAuthzSignals({
        snapshot: state.snapshot,
        jwksVerifier,
        signals: {
          callerSub,
          callerScopes,
          originalPath,
          modeBCandidates,
          headerAgentId: c.req.header("x-agent-id")?.trim() || null,
          rawAgentToken: c.req.header("x-agent-token") ?? null,
          rawStepupToken: c.req.header("x-stepup-token") ?? null,
          rawAuthorizationToken,
          explicitAuthorizationToken: Boolean(explicitModeDToken),
          gatewayResourceUri,
          argsHash,
          requestedTool: c.req.header("x-ar-requested-tool")?.trim() || null,
          targetSlug,
        },
      });

    auditShipper.enqueueDecision({
      result,
      targetSlug: resolvedTarget,
      requestedTool,
    });

    return jsonNoStore(
      toExtAuthzMetadata(result),
      result.status_code,
      buildExtAuthzHeaders(result),
    );
  };

  app.all("/v1/ext-authz/check", handleExtAuthzCheck);
  app.all("/api/pdp/v1/ext-authz/check", handleExtAuthzCheck);

  const handleEvaluate = async (c: Context): Promise<Response> => {
    const authError = authorizeGatewayRequest(c, config, true);
    if (authError) {
      return authError;
    }

    const state = snapshotSync.getSnapshotState();
    if (!state.ready || !state.snapshot) {
      return errorResponse(
        503,
        state.stale ? "snapshot_stale" : "sidecar_not_ready",
        state.stale
          ? "Policy snapshot exceeded max_staleness_seconds; failing closed."
          : "Sidecar has not verified an initial policy snapshot; failing closed.",
      );
    }

    const contentType = (c.req.header("content-type") ?? "").toLowerCase();
    if (contentType && !contentType.includes("application/json")) {
      return errorResponse(
        400,
        "invalid_content_type",
        "Content-Type must be application/json.",
      );
    }

    let rawJson: unknown;
    try {
      rawJson = await c.req.json();
    } catch {
      return errorResponse(400, "invalid_json", "Request body must be valid JSON.");
    }

    const normalized = normalizeEvaluateBody(rawJson);
    if (!normalized.ok) {
      return errorResponse(400, "invalid_request", normalized.message);
    }

    const input = normalized.data;
    const hasOtherAgentSignal = Boolean(
      input.mode_a_agent_id ||
        input.mode_b_agent_id ||
        input.header_agent_id ||
        input.agent_token,
    );
    const [agentToken, stepupToken, modeDToken] = await Promise.all([
      jwksVerifier.verifyAgentTokenSignal(input.agent_token),
      jwksVerifier.verifyStepupTokenSignal(input.stepup_token),
      input.authorization_token
        ? jwksVerifier.verifyModeDTokenSignal({
            rawToken: input.authorization_token,
            snapshot: state.snapshot,
            hasOtherAgentSignal,
            hasHumanSub: Boolean(input.caller_sub),
            explicitAuthorizationToken: true,
            gatewayResourceUri: input.gateway_resource_uri ?? null,
          })
        : Promise.resolve(null),
    ]);

    const computedArgsHash =
      input.args_hash ??
      (input.requested_tool_arguments
        ? await computeToolArgsHash(input.requested_tool_arguments)
        : null);

    const result = evaluatePolicy({
      snapshot: state.snapshot,
      callerSub: input.caller_sub,
      callerScopes: input.caller_scopes,
      targetSlug: input.target_slug,
      requestedTool: input.requested_tool ?? null,
      requestedToolArguments: input.requested_tool_arguments ?? null,
      argsHash: computedArgsHash,
      modeAAgentId: input.mode_a_agent_id ?? null,
      modeBAgentId: input.mode_b_agent_id ?? null,
      headerAgentId: input.header_agent_id ?? null,
      agentToken,
      modeDToken,
      stepupToken,
    });

    auditShipper.enqueueDecision({
      result,
      targetSlug: input.target_slug,
      requestedTool: input.requested_tool ?? null,
    });

    return jsonNoStore(
      toEvaluateResponse(result),
      200,
      buildExtAuthzHeaders(result),
    );
  };

  app.post("/v1/decisions/evaluate", handleEvaluate);
  app.post("/api/pdp/v1/decisions/evaluate", handleEvaluate);

  app.post("/_sidecar/invalidate", createInvalidateHandler(config, snapshotSync));

  return app;
}

export interface RunningHttpServer {
  server: ServerType;
  close: () => Promise<void>;
}

/** Starts the sidecar HTTP server on the configured host and port. */
export async function startHttpServer(
  deps: HttpServerDeps,
): Promise<RunningHttpServer> {
  const app = createSidecarHttpApp(deps);
  const { httpHost, httpPort } = deps.config;

  return await new Promise<RunningHttpServer>((resolve, reject) => {
    const server = serve(
      {
        fetch: app.fetch,
        hostname: httpHost,
        port: httpPort,
      },
      (info) => {
        console.log(
          JSON.stringify({
            scope: "sidecar.http",
            event: "http_listening",
            host: httpHost,
            port: info.port,
          }),
        );
        resolve({
          server,
          close: () =>
            new Promise<void>((res, rej) => {
              server.close((err) => (err ? rej(err) : res()));
            }),
        });
      },
    );

    server.on("error", (err) => {
      reject(err);
    });
  });
}
