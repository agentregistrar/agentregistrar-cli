import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import { parseArgs } from "node:util";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import type { GlobalCliOptions } from "../client.js";
import { resolveCliSettings } from "../config.js";
import { CliError, EXIT_AUTH, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  discoverLocalPolicyFile,
  loadLocalPolicyFile,
  synthesizeLocalSnapshot,
  type ResolvedLocalPolicy,
} from "../local-policy.js";
import {
  getValidOAuthAccessToken,
  loadOAuthSession,
  loadTargetsStore,
  type LocalTargetConfig,
} from "../local-store.js";
import { parseCsvList } from "../output.js";
import type { PolicyMode } from "../policy-packs/index.js";
import { RouterAuditBatcher } from "../router/audit-batcher.js";
import { SlidingWindowCircuitBreaker } from "../router/circuit-breaker.js";
import {
  InboundAuthError,
  RouterJwksVerifier,
  type RouterInboundAuthMode,
  type VerifiedInboundWagIdentity,
} from "../router/jwt-verify.js";
import {
  VirtualMcpRouterEngine,
  type LocalApproveMode,
} from "../router/router-core.js";
import { RouterSnapshotManager } from "../router/snapshot-client.js";
import { UpstreamMcpPool } from "../router/upstream-pool.js";

interface RequestTokenContext {
  agentToken: string | null;
  stepupToken: string | null;
  inboundIdentity: VerifiedInboundWagIdentity | null;
}

const httpRequestContext = new AsyncLocalStorage<RequestTokenContext>();

function printRouterHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar router [--agent <id>] [--stdio | --port 4310 | --listen 127.0.0.1:4310] [options]",
    "",
    "Options:",
    "  --local                    Zero-account local mode using .agentregistrar.yaml + local targets",
    "  --policy <path>            Path to .agentregistrar.yaml (auto-discovered in cwd if present)",
    "  --mode <enforce|monitor>   Override enforcement mode (monitor = Shadow Mode, log only)",
    "  --agent <id>               Agent ID (agt_...) enforced by the router (default: profile default)",
    "  --stdio                    Run as local stdio MCP server (default if --port omitted)",
    "  --port <port>              Run as Streamable HTTP MCP server on 127.0.0.1:<port>",
    "  --listen <host:port>       Bind address and port for HTTP mode (e.g. 0.0.0.0:4310)",
    "  --inbound-auth <mode>      Inbound HTTP MCP auth: none | wag | ar-as (default: none)",
    "  --public-url <url>         Public HTTPS/HTTP resource URL for RFC 9728 metadata and aud checks",
    "  --allow-live-jwks-refresh  Allow SSRF-protected live JWKS refresh on kid miss (default: off)",
    "  --allow-unsigned-snapshot  Allow raw unsigned JSON with --offline-snapshot (default: off)",
    "  --targets <csv>            Comma-separated subset of target slugs from targets.json",
    "  --target <slug>            Single target slug (unprefixed tool names)",
    "  --caller <sub_or_email>    Caller subject override (default: AR_CALLER_SUB or agent owner)",
    "  --scopes <csv>             Caller scopes override (default: agent scopes)",
    "  --stepup-wait <seconds>    Max seconds to wait for step-up approval (default: 25)",
    "  --local-approve <mode>     Local step-up mode: auto | elicitation | os | off (default: auto)",
    "  --offline-snapshot <path>  Path to local snapshot JSON or signed JWT for offline use",
    "  --jwks-file <path>         Optional local JWKS JSON file for offline signature checks",
    "  --refresh-seconds <n>      Snapshot refresh interval in seconds (default: 30)",
    "  --invalidate-port <port>   Optional localhost port for /_router/invalidate in stdio mode",
    "  -h, --help                 Show this help",
  ].join("\n") + "\n");
}

function parseListenAddress(portOpt?: string, listenOpt?: string): { host: string; port: number } | null {
  if (listenOpt?.trim()) {
    const raw = listenOpt.trim();
    const lastColon = raw.lastIndexOf(":");
    if (lastColon <= 0) {
      const p = Number(raw);
      if (!Number.isInteger(p) || p <= 0 || p > 65535) {
        throw new CliError(EXIT_USAGE, "invalid_listen", "Invalid --listen value: " + raw);
      }
      return { host: "127.0.0.1", port: p };
    }
    const host = raw.slice(0, lastColon);
    const port = Number(raw.slice(lastColon + 1));
    if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
      throw new CliError(EXIT_USAGE, "invalid_listen", "Invalid --listen address: " + raw);
    }
    return { host, port };
  }
  if (portOpt?.trim()) {
    const port = Number(portOpt.trim());
    if (!Number.isInteger(port) || port <= 0 || port > 65535) {
      throw new CliError(EXIT_USAGE, "invalid_port", "Invalid --port value: " + portOpt);
    }
    return { host: "127.0.0.1", port };
  }
  return null;
}

function timingSafeEqualStrings(a: string, b: string): boolean {
  const digestA = createHash("sha256").update(a, "utf8").digest();
  const digestB = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(digestA, digestB);
}

function isLoopbackAddress(remoteAddress: string | undefined): boolean {
  if (!remoteAddress) return false;
  const normalized = remoteAddress.trim().toLowerCase();
  return (
    normalized === "127.0.0.1" ||
    normalized === "::1" ||
    normalized === "::ffff:127.0.0.1"
  );
}

function isLoopbackBindHost(host: string): boolean {
  const lower = host.trim().toLowerCase();
  return lower === "127.0.0.1" || lower === "::1" || lower === "localhost";
}

function authorizeAdminEndpoint(
  req: IncomingMessage,
  opts: {
    bindHost: string;
    adminKeys: readonly string[];
  },
): { allowed: true } | { allowed: false; status: 401 | 403; error: string; message: string } {
  const headerKey =
    typeof req.headers["x-ar-gateway-key"] === "string"
      ? req.headers["x-ar-gateway-key"].trim()
      : typeof req.headers["x-ar-router-key"] === "string"
        ? req.headers["x-ar-router-key"].trim()
        : "";
  const bearerKey = extractBearerToken(req.headers.authorization) ?? "";
  const presented = headerKey || bearerKey;

  if (presented && opts.adminKeys.length > 0) {
    for (const validKey of opts.adminKeys) {
      if (validKey && timingSafeEqualStrings(presented, validKey)) {
        return { allowed: true };
      }
    }
    return {
      allowed: false,
      status: 401,
      error: "unauthorized",
      message: "Invalid router admin/gateway credential.",
    };
  }

  if (isLoopbackBindHost(opts.bindHost) && isLoopbackAddress(req.socket.remoteAddress)) {
    return { allowed: true };
  }

  return {
    allowed: false,
    status: opts.adminKeys.length > 0 ? 401 : 403,
    error: opts.adminKeys.length > 0 ? "unauthorized" : "forbidden",
    message:
      opts.adminKeys.length > 0
        ? "Router admin endpoint requires X-Ar-Gateway-Key / Authorization: Bearer credential."
        : "Router admin endpoint is restricted to loopback listeners unless AR_ROUTER_ADMIN_KEY or AR_GATEWAY_KEY is configured.",
  };
}

function createMcpServerForContext(
  engine: VirtualMcpRouterEngine,
  ctx: {
    agentId?: string;
    targetSlug?: string;
    prefixTools?: boolean;
    isHttpMode?: boolean;
  },
): Server {
  const server = new Server(
    { name: "agentregistrar-router", version: "0.4.1" },
    { capabilities: { tools: {}, resources: {}, prompts: {} } },
  );

  // Security invariant (P2): in HTTP mode, read per-request headers (`X-Agent-Token`,
  // `X-Stepup-Token`, verified `inboundIdentity`) strictly from AsyncLocalStorage —
  // never capture them on the MCP session context across subsequent requests.
  const getEffectiveTokens = () => {
    const reqCtx = httpRequestContext.getStore();
    return {
      agentToken: reqCtx?.agentToken ?? null,
      stepupToken: reqCtx?.stepupToken ?? null,
      inboundIdentity: reqCtx?.inboundIdentity ?? null,
    };
  };

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const { agentToken, inboundIdentity } = getEffectiveTokens();
    const { tools, stats } = await engine.listTools({
      agentId: inboundIdentity?.agentId ?? ctx.agentId,
      targetSlug: ctx.targetSlug,
      prefixTools: ctx.prefixTools,
      agentToken,
      inboundIdentity,
    });
    process.stderr.write(
      "[agentregistrar router] tools/list filtered: " +
        stats.allowed_tools +
        "/" +
        stats.total_tools +
        " tools exposed (" +
        stats.savings_percent +
        "% token savings" +
        (stats.failed_targets.length > 0
          ? ", unhealthy=" + stats.failed_targets.join(",")
          : "") +
        ")\n",
    );
    return { tools };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { agentToken, stepupToken, inboundIdentity } = getEffectiveTokens();
    const args =
      request.params.arguments && typeof request.params.arguments === "object"
        ? (request.params.arguments as Record<string, unknown>)
        : {};
    const result = await engine.callTool({
      exposedName: request.params.name,
      args,
      agentId: inboundIdentity?.agentId ?? ctx.agentId,
      targetSlug: ctx.targetSlug,
      agentToken,
      stepupToken,
      inboundIdentity,
      clientCapabilities: server.getClientCapabilities(),
      elicitInput: (elicitParams) => server.elicitInput(elicitParams),
    });
    return result as any;
  });

  server.setRequestHandler(ListResourcesRequestSchema, async (request) => {
    const { agentToken, inboundIdentity } = getEffectiveTokens();
    const res = await engine.listResources({
      targetSlug: ctx.targetSlug,
      cursor: request.params?.cursor,
      agentId: inboundIdentity?.agentId ?? ctx.agentId,
      agentToken,
      inboundIdentity,
    });
    return res as any;
  });

  server.setRequestHandler(ListResourceTemplatesRequestSchema, async (request) => {
    const { agentToken, inboundIdentity } = getEffectiveTokens();
    const res = await engine.listResourceTemplates({
      targetSlug: ctx.targetSlug,
      cursor: request.params?.cursor,
      agentId: inboundIdentity?.agentId ?? ctx.agentId,
      agentToken,
      inboundIdentity,
    });
    return res as any;
  });

  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const { agentToken, inboundIdentity } = getEffectiveTokens();
    const res = await engine.readResource({
      uri: request.params.uri,
      targetSlug: ctx.targetSlug,
      agentId: inboundIdentity?.agentId ?? ctx.agentId,
      agentToken,
      inboundIdentity,
    });
    return res as any;
  });

  server.setRequestHandler(ListPromptsRequestSchema, async (request) => {
    const { agentToken, inboundIdentity } = getEffectiveTokens();
    const res = await engine.listPrompts({
      targetSlug: ctx.targetSlug,
      prefixPrompts: ctx.prefixTools,
      cursor: request.params?.cursor,
      agentId: inboundIdentity?.agentId ?? ctx.agentId,
      agentToken,
      inboundIdentity,
    });
    return res as any;
  });

  server.setRequestHandler(GetPromptRequestSchema, async (request) => {
    const { agentToken, inboundIdentity } = getEffectiveTokens();
    const res = await engine.getPrompt({
      name: request.params.name,
      arguments: request.params.arguments,
      targetSlug: ctx.targetSlug,
      agentId: inboundIdentity?.agentId ?? ctx.agentId,
      agentToken,
      inboundIdentity,
    });
    return res as any;
  });

  return server;
}

function parseMcpRoute(pathname: string): { agentId?: string; targetSlug?: string; prefixTools?: boolean } | null {
  const clean = pathname.replace(/\/+$/, "") || "/";
  if (clean === "/mcp" || clean === "/all") {
    return {};
  }
  const matchAll = /^\/a\/([A-Za-z0-9_-]{1,128})\/all$/.exec(clean);
  if (matchAll?.[1]) {
    return { agentId: matchAll[1], prefixTools: true };
  }
  const matchSingle = /^\/a\/([A-Za-z0-9_-]{1,128})\/([a-z0-9][a-z0-9_-]{0,63})$/.exec(clean);
  if (matchSingle?.[1] && matchSingle?.[2]) {
    return { agentId: matchSingle[1], targetSlug: matchSingle[2], prefixTools: false };
  }
  return null;
}

async function readJsonRequestBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const text = Buffer.concat(chunks).toString("utf8").trim();
  if (!text) return undefined;
  return JSON.parse(text);
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const json = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    ...extraHeaders,
  });
  res.end(json);
}

function extractBearerToken(headerValue: string | string[] | undefined): string | null {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (typeof raw !== "string") return null;
  const match = /^Bearer\s+(\S+)$/i.exec(raw.trim());
  return match?.[1] ?? null;
}

function parseInboundAuthMode(raw: string | undefined): RouterInboundAuthMode {
  const value = (raw ?? "none").trim().toLowerCase();
  if (value === "none" || value === "wag" || value === "ar-as") {
    return value;
  }
  throw new CliError(
    EXIT_USAGE,
    "invalid_inbound_auth",
    `Invalid --inbound-auth '${String(raw)}'. Expected 'none', 'wag', or 'ar-as'.`,
  );
}

function parsePublicUrl(raw: string | undefined): string | undefined {
  if (!raw?.trim()) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new CliError(
      EXIT_USAGE,
      "invalid_public_url",
      `Invalid --public-url '${raw}'. Expected an http:// or https:// URL.`,
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new CliError(
      EXIT_USAGE,
      "invalid_public_url",
      "--public-url must use https:// or http://.",
    );
  }
  return parsed.toString().replace(/\/+$/, "");
}

export async function runRouterCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      local: { type: "boolean", default: false },
      policy: { type: "string" },
      mode: { type: "string" },
      agent: { type: "string" },
      stdio: { type: "boolean", default: false },
      port: { type: "string" },
      listen: { type: "string" },
      "inbound-auth": { type: "string", default: "none" },
      "public-url": { type: "string" },
      "allow-live-jwks-refresh": { type: "boolean", default: false },
      "allow-unsigned-snapshot": { type: "boolean", default: false },
      targets: { type: "string" },
      target: { type: "string" },
      caller: { type: "string" },
      scopes: { type: "string" },
      "stepup-wait": { type: "string", default: "25" },
      "local-approve": { type: "string", default: "auto" },
      "offline-snapshot": { type: "string" },
      "jwks-file": { type: "string" },
      "refresh-seconds": { type: "string", default: "30" },
      "invalidate-port": { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsed.values.help) {
    printRouterHelp();
    return EXIT_OK;
  }

  let modeOverride: PolicyMode | undefined;
  if (parsed.values.mode?.trim()) {
    const m = parsed.values.mode.trim().toLowerCase();
    if (m !== "enforce" && m !== "monitor") {
      throw new CliError(EXIT_USAGE, "invalid_mode", "--mode must be 'enforce' or 'monitor'.");
    }
    modeOverride = m;
  }

  const rawLocalApprove = parsed.values["local-approve"].trim().toLowerCase();
  if (
    rawLocalApprove !== "auto" &&
    rawLocalApprove !== "elicitation" &&
    rawLocalApprove !== "os" &&
    rawLocalApprove !== "off"
  ) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_local_approve",
      "--local-approve must be 'auto', 'elicitation', 'os', or 'off'.",
    );
  }
  const localApproveMode: LocalApproveMode = rawLocalApprove;

  const settings = resolveCliSettings({
    profile: globals.profile,
    apiUrl: globals.apiUrl,
  });

  const store = loadTargetsStore();
  const explicitPolicyPath = parsed.values.policy?.trim()
    ? path.resolve(parsed.values.policy.trim())
    : null;
  const discoveredPolicyPath = explicitPolicyPath ?? discoverLocalPolicyFile(process.cwd());
  let localPolicy: ResolvedLocalPolicy | null = null;
  if (discoveredPolicyPath) {
    localPolicy = await loadLocalPolicyFile(discoveredPolicyPath, {
      existingLocalTargets: store.targets,
    });
  }

  const listenAddr = parseListenAddress(parsed.values.port, parsed.values.listen);
  const inboundAuthMode = parseInboundAuthMode(parsed.values["inbound-auth"]);
  const publicUrl = parsePublicUrl(parsed.values["public-url"]);

  if (parsed.values.stdio && listenAddr) {
    throw new CliError(
      EXIT_USAGE,
      "conflicting_transport",
      "Specify either --stdio or --port/--listen, not both.",
    );
  }

  if (inboundAuthMode !== "none" && !listenAddr) {
    throw new CliError(
      EXIT_USAGE,
      "inbound_auth_requires_http",
      `--inbound-auth ${inboundAuthMode} requires HTTP mode (--port or --listen).`,
    );
  }

  const offlineSnapshot = parsed.values["offline-snapshot"]?.trim();
  const oauthSession =
    !parsed.values.local && !offlineSnapshot && !settings.gatewayKey
      ? loadOAuthSession(settings.profileName, settings.apiUrl)
      : null;

  const isLocalZeroAccount =
    parsed.values.local ||
    (!offlineSnapshot && !settings.gatewayKey && !oauthSession && localPolicy !== null);

  if (inboundAuthMode !== "none" && isLocalZeroAccount && !offlineSnapshot) {
    throw new CliError(
      EXIT_AUTH,
      "inbound_auth_requires_control_plane",
      `--inbound-auth ${inboundAuthMode} requires AR_GATEWAY_KEY (or --offline-snapshot) to sync trusted workload issuers and org policy.`,
      "Set AR_GATEWAY_KEY=ar_gw_... (or run 'agentregistrar auth configure --gateway-key ar_gw_...') and retry.",
    );
  }

  if (!isLocalZeroAccount && !offlineSnapshot && !settings.gatewayKey && !oauthSession) {
    throw new CliError(
      EXIT_AUTH,
      "missing_credentials",
      "Gateway key, OAuth session, --offline-snapshot, or --local (.agentregistrar.yaml) is required.",
      "Run 'agentregistrar wrap' (zero-account local mode), 'agentregistrar init' (cloud mode), or 'agentregistrar auth configure --gateway-key ar_gw_...'.",
    );
  }

  const explicitAgentId =
    parsed.values.agent?.trim() ||
    settings.defaultAgentId ||
    localPolicy?.agentId ||
    undefined;
  const agentId =
    explicitAgentId ||
    (isLocalZeroAccount
      ? "agt_local"
      : inboundAuthMode !== "none"
        ? "agt_inbound_wag"
        : undefined);

  if (!agentId) {
    throw new CliError(
      EXIT_USAGE,
      "missing_agent_id",
      "--agent <agt_...> is required for agentregistrar router.",
      "Run 'agentregistrar init', pass '--agent <agt_...>', or use '--local'.",
    );
  }

  // Merge targets from ~/.agentregistrar/targets.json and .agentregistrar.yaml `targets:`
  const mergedTargetsMap: Record<string, LocalTargetConfig> = { ...store.targets };
  if (localPolicy) {
    for (const pt of localPolicy.targets) {
      mergedTargetsMap[pt.slug] = {
        ...mergedTargetsMap[pt.slug],
        ...pt,
      };
    }
  }

  let selectedTargets: LocalTargetConfig[] = Object.values(mergedTargetsMap);
  const singleTarget = parsed.values.target?.trim();
  const targetCsv = parsed.values.targets ? parseCsvList(parsed.values.targets) : null;
  if (singleTarget) {
    const found = mergedTargetsMap[singleTarget];
    if (!found) {
      throw new CliError(
        EXIT_USAGE,
        "target_not_found",
        "Local target not found in targets.json or .agentregistrar.yaml: " + singleTarget,
        "Run 'agentregistrar targets add " + singleTarget + " <url-or-cmd> --local-only' first.",
      );
    }
    selectedTargets = [found];
  } else if (targetCsv && targetCsv.length > 0) {
    selectedTargets = [];
    for (const slug of targetCsv) {
      const found = mergedTargetsMap[slug];
      if (!found) {
        throw new CliError(
          EXIT_USAGE,
          "target_not_found",
          "Local target not found: " + slug,
        );
      }
      selectedTargets.push(found);
    }
  } else if (isLocalZeroAccount && localPolicy && localPolicy.targets.length > 0) {
    // When running from a repo's .agentregistrar.yaml with explicit targets, default to those targets.
    const policySlugs = new Set(localPolicy.targets.map((t) => t.slug));
    selectedTargets = selectedTargets.filter((t) => policySlugs.has(t.slug));
  }

  const effectiveMode = modeOverride ?? localPolicy?.mode;
  const stepupWaitSeconds = Math.max(0, Math.min(120, Number(parsed.values["stepup-wait"]) || 25));
  const refreshSeconds = Math.max(0, Number(parsed.values["refresh-seconds"]) || 30);
  const callerSub = parsed.values.caller?.trim() || process.env.AR_CALLER_SUB?.trim() || undefined;
  const callerScopes = parsed.values.scopes ? parseCsvList(parsed.values.scopes) : undefined;

  const jwksVerifier = new RouterJwksVerifier({
    controlPlaneUrl: isLocalZeroAccount || offlineSnapshot ? undefined : settings.apiUrl,
    jwksFile: parsed.values["jwks-file"]?.trim(),
  });
  const circuitBreaker = new SlidingWindowCircuitBreaker();
  const usePersonalOAuth = Boolean(
    !isLocalZeroAccount && !offlineSnapshot && !settings.gatewayKey && oauthSession,
  );

  const staticLocalSnapshot = isLocalZeroAccount
    ? synthesizeLocalSnapshot({
        policy: localPolicy,
        targets: selectedTargets,
        agentId,
        modeOverride: effectiveMode,
      })
    : undefined;

  const allowLiveJwksRefresh =
    parsed.values["allow-live-jwks-refresh"] ||
    ["1", "true", "yes"].includes(
      (process.env.ALLOW_LIVE_WAG_JWKS_REFRESH ?? "").trim().toLowerCase(),
    );
  const allowUnsignedSnapshot = parsed.values["allow-unsigned-snapshot"];

  const snapshotManager = new RouterSnapshotManager({
    controlPlaneUrl: isLocalZeroAccount ? undefined : settings.apiUrl,
    gatewayKey: isLocalZeroAccount ? undefined : settings.gatewayKey,
    offlineSnapshotPath: isLocalZeroAccount ? undefined : offlineSnapshot,
    allowUnsignedSnapshot,
    staticSnapshot: staticLocalSnapshot,
    localPolicyOverlay: !isLocalZeroAccount ? localPolicy : null,
    modeOverride: effectiveMode,
    jwksVerifier,
    refreshIntervalMs: refreshSeconds * 1000,
    onPolicyVersionChange: () => {
      circuitBreaker.reset();
    },
    ...(usePersonalOAuth
      ? {
          getBearerToken: () =>
            getValidOAuthAccessToken({
              profileName: settings.profileName,
              apiUrl: settings.apiUrl,
            }),
          onUnauthorizedRefresh: () =>
            getValidOAuthAccessToken({
              profileName: settings.profileName,
              apiUrl: settings.apiUrl,
              forceRefresh: true,
            }),
          localTargetsProvider: () => selectedTargets,
        }
      : {}),
  });
  const auditBatcher = new RouterAuditBatcher({
    controlPlaneUrl:
      isLocalZeroAccount || offlineSnapshot || usePersonalOAuth ? undefined : settings.apiUrl,
    gatewayKey:
      isLocalZeroAccount || offlineSnapshot || usePersonalOAuth ? undefined : settings.gatewayKey,
  });
  const upstreamPool = new UpstreamMcpPool(selectedTargets, {
    wagAuth: {
      apiUrl: settings.apiUrl,
      profile: globals.profile,
      gatewayKey: settings.gatewayKey,
      // Never pass synthetic `agt_inbound_wag` as a static outbound WAG identity (P0-9).
      agentId: explicitAgentId,
    },
    onSamplingBlocked: () => {
      circuitBreaker.recordOutcome(agentId, {
        isWrite: true,
        decision: "deny",
        maxConsecutiveDenies: 10,
      });
    },
  });

  await snapshotManager.start();
  const snapState = snapshotManager.getStatus();
  if (!snapState.ready) {
    await upstreamPool.closeAll();
    throw new CliError(
      EXIT_ERROR,
      "snapshot_init_failed",
      "Failed to load verified PDP policy snapshot: " + (snapState.last_error ?? "unknown"),
    );
  }
  auditBatcher.start();

  const engine = new VirtualMcpRouterEngine({
    defaultAgentId: agentId,
    callerSub,
    callerScopes,
    stepupWaitSeconds,
    modeOverride: effectiveMode,
    localApproveMode,
    controlPlaneUrl: isLocalZeroAccount || offlineSnapshot ? undefined : settings.apiUrl,
    gatewayKey: isLocalZeroAccount || offlineSnapshot ? undefined : settings.gatewayKey,
    snapshotManager,
    jwksVerifier,
    circuitBreaker,
    auditBatcher,
    upstream: upstreamPool,
  });

  let cleanupPromise: Promise<void> | null = null;
  const cleanup = () => {
    if (!cleanupPromise) {
      cleanupPromise = (async () => {
        snapshotManager.stop();
        await auditBatcher.stop();
        await upstreamPool.closeAll();
      })();
    }
    return cleanupPromise;
  };

  if (listenAddr) {
    const brokerBaseUrl = settings.apiUrl.replace(/\/+$/, "");
    const listenerDisplayHost =
      listenAddr.host === "0.0.0.0" || listenAddr.host === "::"
        ? "127.0.0.1"
        : listenAddr.host;
    const listenerOrigin = `http://${listenerDisplayHost}:${listenAddr.port}`;
    const effectiveResourceUrl = publicUrl ?? `${listenerOrigin}/mcp`;
    const resourceMetadataOrigin = publicUrl
      ? new URL(publicUrl).origin
      : listenerOrigin;
    const resourceMetadataUrl = `${resourceMetadataOrigin}/.well-known/oauth-protected-resource`;
    const serveProtectedResourceMetadata =
      Boolean(publicUrl) || inboundAuthMode !== "none";

    const routerAdminKeys = [
      process.env.AR_ROUTER_ADMIN_KEY?.trim() ?? "",
      process.env.SIDECAR_INVALIDATE_HMAC_SECRET?.trim() ?? "",
      settings.gatewayKey?.trim() ?? "",
    ].filter(Boolean);

    const sessions = new Map<
      string,
      {
        server: Server;
        transport: StreamableHTTPServerTransport;
        boundAgentId?: string;
      }
    >();
    const httpServer = createServer(async (req, res) => {
      const url = new URL(req.url ?? "/", "http://" + (req.headers.host ?? "127.0.0.1"));
      if (
        serveProtectedResourceMetadata &&
        (url.pathname === "/.well-known/oauth-protected-resource" ||
          url.pathname.startsWith("/.well-known/oauth-protected-resource/"))
      ) {
        if (req.method === "OPTIONS") {
          res.writeHead(204, {
            "access-control-allow-origin": "*",
            "access-control-allow-methods": "GET, OPTIONS",
            "access-control-allow-headers": "authorization, content-type",
          });
          res.end();
          return;
        }
        if (req.method === "GET") {
          sendJson(
            res,
            200,
            {
              resource: effectiveResourceUrl,
              authorization_servers: [brokerBaseUrl],
              bearer_methods_supported: ["header"],
            },
            {
              "cache-control": "public, max-age=300",
              "access-control-allow-origin": "*",
            },
          );
          return;
        }
      }
      if (req.method === "GET" && url.pathname === "/healthz") {
        const st = snapshotManager.getStatus();
        sendJson(res, st.ready ? 200 : 503, st);
        return;
      }
      if (req.method === "GET" && url.pathname === "/_router/status") {
        const authCheck = authorizeAdminEndpoint(req, {
          bindHost: listenAddr.host,
          adminKeys: routerAdminKeys,
        });
        if (!authCheck.allowed) {
          sendJson(res, authCheck.status, {
            error: authCheck.error,
            message: authCheck.message,
          });
          return;
        }
        sendJson(res, 200, {
          snapshot: snapshotManager.getStatus(),
          local_mode: isLocalZeroAccount,
          policy_file: localPolicy?.filePath ?? null,
          mode: effectiveMode ?? "enforce",
          inbound_auth: inboundAuthMode,
          public_url: publicUrl ?? null,
          agent_id: agentId,
          targets: upstreamPool.getTargetSlugs(),
          audit_queue_size: auditBatcher.getQueueSize(),
        });
        return;
      }
      if (req.method === "POST" && url.pathname === "/_router/invalidate") {
        const authCheck = authorizeAdminEndpoint(req, {
          bindHost: listenAddr.host,
          adminKeys: routerAdminKeys,
        });
        if (!authCheck.allowed) {
          sendJson(res, authCheck.status, {
            error: authCheck.error,
            message: authCheck.message,
          });
          return;
        }
        const inv = await snapshotManager.invalidate();
        circuitBreaker.reset();
        sendJson(res, inv.ok ? 200 : 503, { invalidated: true, ...inv });
        return;
      }

      const route = parseMcpRoute(url.pathname);
      if (!route) {
        sendJson(res, 404, { error: "not_found" });
        return;
      }

      // Extract and immediately strip inbound Authorization header so it is never forwarded upstream.
      const inboundBearerToken = extractBearerToken(req.headers.authorization);
      if ("authorization" in req.headers) {
        delete req.headers.authorization;
      }

      let inboundIdentity: VerifiedInboundWagIdentity | null = null;
      if (inboundAuthMode !== "none") {
        if (!inboundBearerToken) {
          sendJson(
            res,
            401,
            {
              error: "unauthorized",
              error_description: "Bearer token required.",
            },
            {
              "www-authenticate": `Bearer resource_metadata="${resourceMetadataUrl}"`,
            },
          );
          return;
        }
        const activeSnapshot = snapshotManager.getSnapshot();
        if (!activeSnapshot) {
          sendJson(res, 503, {
            error: "pdp_snapshot_unavailable",
            error_description: "Policy snapshot is missing or expired (fail-closed).",
          });
          return;
        }
        try {
          inboundIdentity = await jwksVerifier.verifyInboundBearerToken(
            inboundBearerToken,
            {
              mode: inboundAuthMode,
              snapshot: activeSnapshot,
              brokerIssuer: brokerBaseUrl,
              expectedAudience: publicUrl,
              fallbackDirectAudience: effectiveResourceUrl,
              allowLiveJwksRefresh,
            },
          );
        } catch (err) {
          if (err instanceof InboundAuthError) {
            sendJson(
              res,
              err.status,
              {
                error: err.code,
                error_description: err.message,
              },
              err.status === 401
                ? {
                    "www-authenticate": `Bearer error="invalid_token", resource_metadata="${resourceMetadataUrl}"`,
                  }
                : {},
            );
            return;
          }
          sendJson(
            res,
            401,
            {
              error: "invalid_token",
              error_description:
                err instanceof Error ? err.message : "Inbound token verification failed.",
            },
            {
              "www-authenticate": `Bearer error="invalid_token", resource_metadata="${resourceMetadataUrl}"`,
            },
          );
          return;
        }

        if (route.agentId && route.agentId !== inboundIdentity.agentId) {
          sendJson(res, 403, {
            error: "agent_identity_mismatch",
            error_description:
              "Path agent_id does not match the verified Bearer token identity.",
          });
          return;
        }
      }

      const agentToken =
        typeof req.headers["x-agent-token"] === "string" ? req.headers["x-agent-token"] : null;
      const stepupToken =
        typeof req.headers["x-stepup-token"] === "string" ? req.headers["x-stepup-token"] : null;
      const sessionId =
        typeof req.headers["mcp-session-id"] === "string" ? req.headers["mcp-session-id"] : undefined;

      try {
        if (sessionId && sessions.has(sessionId)) {
          const existing = sessions.get(sessionId)!;
          if (
            existing.boundAgentId &&
            inboundIdentity &&
            existing.boundAgentId !== inboundIdentity.agentId
          ) {
            sendJson(res, 403, {
              error: "session_agent_mismatch",
              error_description: "MCP session belongs to a different verified agent.",
            });
            return;
          }
          const body = req.method === "POST" ? await readJsonRequestBody(req) : undefined;
          await httpRequestContext.run(
            { agentToken, stepupToken, inboundIdentity },
            () => existing.transport.handleRequest(req, res, body),
          );
          return;
        }

        if (req.method === "POST") {
          const body = (await readJsonRequestBody(req)) as { method?: unknown } | undefined;
          const isInit = body && typeof body === "object" && body.method === "initialize";
          const boundAgentId = inboundIdentity?.agentId;
          const transport = new StreamableHTTPServerTransport({
            sessionIdGenerator: isInit ? () => randomUUID() : undefined,
            onsessioninitialized: (sid) => {
              sessions.set(sid, { server, transport, boundAgentId });
            },
          });
          const server = createMcpServerForContext(engine, {
            agentId: inboundIdentity?.agentId ?? route.agentId ?? agentId,
            targetSlug: route.targetSlug ?? singleTarget,
            prefixTools: route.prefixTools,
            isHttpMode: true,
          });
          transport.onclose = () => {
            if (transport.sessionId) sessions.delete(transport.sessionId);
          };
          await server.connect(transport);
          await httpRequestContext.run(
            { agentToken, stepupToken, inboundIdentity },
            () => transport.handleRequest(req, res, body),
          );
          if (!isInit) {
            await server.close();
          }
          return;
        }

        sendJson(res, 400, { error: "invalid_mcp_session" });
      } catch (err) {
        if (!res.headersSent) {
          sendJson(res, 500, {
            error: "router_http_error",
            message: err instanceof Error ? err.message : String(err),
          });
        }
      }
    });

    await new Promise<void>((resolve, reject) => {
      httpServer.once("error", reject);
      httpServer.listen(listenAddr.port, listenAddr.host, () => {
        process.stderr.write(
          "[agentregistrar router] HTTP listening on http://" +
            listenAddr.host +
            ":" +
            listenAddr.port +
            " (agent=" +
            agentId +
            ", mode=" +
            (effectiveMode ?? "enforce") +
            (inboundAuthMode !== "none" ? ", inbound_auth=" + inboundAuthMode : "") +
            (publicUrl ? ", public_url=" + publicUrl : "") +
            (isLocalZeroAccount ? ", local" : "") +
            ", targets=" +
            upstreamPool.getTargetSlugs().join(",") +
            ")\n",
        );
        resolve();
      });
    });

    await new Promise<void>((resolve) => {
      let shuttingDown = false;
      const shutdown = async () => {
        if (shuttingDown) return;
        shuttingDown = true;
        for (const s of sessions.values()) {
          try {
            await s.server.close();
          } catch {}
        }
        // Immediately close idle keep-alive sockets so final audit flush never hangs 5s.
        httpServer.closeIdleConnections?.();
        await Promise.allSettled([
          cleanup(),
          new Promise<void>((resClose) => {
            const forceTimer = setTimeout(() => {
              httpServer.closeAllConnections?.();
              resClose();
            }, 1500);
            forceTimer.unref();
            httpServer.close(() => {
              clearTimeout(forceTimer);
              resClose();
            });
          }),
        ]);
        resolve();
      };
      process.once("SIGINT", () => void shutdown());
      process.once("SIGTERM", () => void shutdown());
    });
    return EXIT_OK;
  }

  let invalidateServer: ReturnType<typeof createServer> | null = null;
  if (parsed.values["invalidate-port"]) {
    const invPort = Number(parsed.values["invalidate-port"]);
    if (!Number.isInteger(invPort) || invPort <= 0 || invPort > 65535) {
      await cleanup();
      throw new CliError(EXIT_USAGE, "invalid_port", "Invalid --invalidate-port.");
    }
    invalidateServer = createServer(async (req, res) => {
      if (req.method === "POST" && req.url === "/_router/invalidate") {
        const inv = await snapshotManager.invalidate();
        circuitBreaker.reset();
        sendJson(res, inv.ok ? 200 : 503, { invalidated: true, ...inv });
        return;
      }
      if (req.method === "GET" && req.url === "/healthz") {
        const st = snapshotManager.getStatus();
        sendJson(res, st.ready ? 200 : 503, st);
        return;
      }
      sendJson(res, 404, { error: "not_found" });
    });
    invalidateServer.listen(invPort, "127.0.0.1");
  }

  const stdioServer = createMcpServerForContext(engine, {
    agentId,
    targetSlug: singleTarget,
    prefixTools: singleTarget ? false : undefined,
  });
  const stdioTransport = new StdioServerTransport();
  await stdioServer.connect(stdioTransport);
  process.stderr.write(
    "[agentregistrar router] stdio ready (agent=" +
      agentId +
      ", mode=" +
      (effectiveMode ?? "enforce") +
      (isLocalZeroAccount ? ", local" : "") +
      ", targets=" +
      upstreamPool.getTargetSlugs().join(",") +
      ")\n",
  );

  await new Promise<void>((resolve) => {
    let shuttingDown = false;
    const shutdown = async () => {
      if (shuttingDown) return;
      shuttingDown = true;
      try {
        await stdioServer.close();
      } catch {}
      if (invalidateServer) {
        invalidateServer.closeIdleConnections?.();
        invalidateServer.close();
      }
      await cleanup();
      resolve();
    };
    stdioTransport.onclose = () => void shutdown();
    process.once("SIGINT", () => void shutdown());
    process.once("SIGTERM", () => void shutdown());
  });

  return EXIT_OK;
}
