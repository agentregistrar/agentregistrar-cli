import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { McpToolDefinitionLike } from "@agentregistrar/broker-core/pdp/tool-classifier";
import type { LocalTargetConfig } from "../local-store.js";
import { hardenToolAnnotations } from "../mcp-introspect.js";
import {
  createUpstreamOAuthProvider,
  hasUpstreamOAuthTokens,
  UpstreamReauthRequiredError,
  WagAuthError,
  WagUpstreamAuthProvider,
} from "../oauth/index.js";
import {
  resolveRecordSecrets,
  resolveSecretString,
  scrubResolvedSecrets,
} from "../vault/index.js";
import {
  installUpstreamSamplingGuard,
  type SamplingBlockedEvent,
  type SamplingGuardPolicy,
} from "./sampling-guard.js";

const TOOLS_CACHE_TTL_MS = 60_000;

interface ConnectedUpstream {
  client: Client;
  close: () => Promise<void>;
  toolsCache?: McpToolDefinitionLike[];
  toolsCacheExpiresAt?: number;
}

export interface UpstreamMcpPoolWagAuthOptions {
  apiUrl?: string;
  profile?: string;
  gatewayKey?: string;
  agentId?: string;
  brokerToken?: string;
}

export interface UpstreamMcpPoolOptions {
  samplingPolicies?: ReadonlyMap<string, SamplingGuardPolicy>;
  onSamplingBlocked?: (event: SamplingBlockedEvent) => void;
  wagAuth?: UpstreamMcpPoolWagAuthOptions;
}

function isReconnectableError(error: unknown): boolean {
  if (error instanceof UpstreamReauthRequiredError) return false;
  if (error instanceof WagAuthError) return false;
  const msg = (error instanceof Error ? error.message : String(error)).toLowerCase();
  return (
    msg.includes("closed") ||
    msg.includes("not connected") ||
    msg.includes("eof") ||
    msg.includes("epipe") ||
    msg.includes("econnreset") ||
    msg.includes("econnrefused") ||
    msg.includes("socket hang up") ||
    msg.includes("session") ||
    msg.includes("transport") ||
    msg.includes("broken pipe")
  );
}

export class UpstreamMcpPool {
  private readonly configs = new Map<string, LocalTargetConfig>();
  private readonly connections = new Map<string, ConnectedUpstream>();
  private readonly connecting = new Map<string, Promise<ConnectedUpstream>>();
  private readonly wagProviders = new Map<string, WagUpstreamAuthProvider>();
  private readonly samplingPolicies: ReadonlyMap<string, SamplingGuardPolicy>;
  private readonly onSamplingBlocked?: (event: SamplingBlockedEvent) => void;
  private readonly wagAuth?: UpstreamMcpPoolWagAuthOptions;

  constructor(
    targets: readonly LocalTargetConfig[],
    options: UpstreamMcpPoolOptions = {},
  ) {
    for (const target of targets) {
      this.configs.set(target.slug, target);
    }
    this.samplingPolicies = options.samplingPolicies ?? new Map();
    this.onSamplingBlocked = options.onSamplingBlocked;
    this.wagAuth = options.wagAuth;
  }

  private resolveOutboundWagAgentId(callerAgentId?: string): string {
    const candidate = callerAgentId?.trim() || this.wagAuth?.agentId?.trim() || "";
    if (!candidate || candidate === "agt_inbound_wag") {
      throw new WagAuthError(
        "outbound_wag_agent_unmapped",
        "Cannot mint outbound WAG token without a persisted Agent Registrar agent ID. " +
          "When combining --inbound-auth with outbound --wag targets, the inbound caller must resolve to a registered agent (or pass --agent <agt_...>).",
      );
    }
    const isExplicitStaticAgent =
      Boolean(this.wagAuth?.agentId) && this.wagAuth?.agentId?.trim() === candidate;
    if (!isExplicitStaticAgent && /^agt_wag_[0-9a-f]{16,24}$/.test(candidate)) {
      throw new WagAuthError(
        "outbound_wag_agent_unmapped",
        `Inbound federated agent '${candidate}' is an unsynced ephemeral identity and cannot mint outbound WAG tokens until provisioned in Agent Registrar.`,
      );
    }
    return candidate;
  }

  private getConnectionKey(slug: string, callerAgentId?: string): string {
    const cfg = this.configs.get(slug);
    if (cfg?.auth?.type === "wag") {
      const effectiveAgentId = this.resolveOutboundWagAgentId(callerAgentId);
      return `${slug}::${effectiveAgentId}`;
    }
    return slug;
  }

  private getOrCreateWagProvider(
    slug: string,
    cfg: LocalTargetConfig,
    effectiveAgentId: string,
  ): WagUpstreamAuthProvider {
    const cacheKey = `${slug}::${effectiveAgentId}`;
    const existing = this.wagProviders.get(cacheKey);
    if (existing) {
      return existing;
    }
    if (!cfg.url) {
      throw new Error("Target " + slug + " missing url");
    }
    const provider = new WagUpstreamAuthProvider({
      targetSlug: slug,
      targetUrl: cfg.url,
      audience: cfg.auth?.audience,
      tokenEndpoint: cfg.auth?.token_endpoint,
      scope: cfg.auth?.scope,
      audTenant: cfg.auth?.aud_tenant,
      apiUrl: this.wagAuth?.apiUrl,
      profile: this.wagAuth?.profile,
      gatewayKey: this.wagAuth?.gatewayKey,
      agentId: effectiveAgentId,
      brokerToken: this.wagAuth?.brokerToken,
    });
    this.wagProviders.set(cacheKey, provider);
    return provider;
  }

  getTargetSlugs(): string[] {
    return Array.from(this.configs.keys());
  }

  getTargetConfig(slug: string): LocalTargetConfig | undefined {
    return this.configs.get(slug);
  }

  private evictConnection(connKey: string, entry?: ConnectedUpstream): void {
    const current = this.connections.get(connKey);
    if (!current) return;
    if (entry && current !== entry) return;
    this.connections.delete(connKey);
    void current.close().catch(() => undefined);
  }

  private isToolSafeToAutoRetry(connKey: string, toolName: string): boolean {
    const conn = this.connections.get(connKey);
    const cachedTool = conn?.toolsCache?.find((t) => t.name === toolName);
    if (!cachedTool?.annotations) return false;
    return (
      cachedTool.annotations.idempotentHint === true ||
      (cachedTool.annotations.readOnlyHint === true &&
        cachedTool.annotations.destructiveHint !== true)
    );
  }

  private async ensureConnected(slug: string, callerAgentId?: string): Promise<ConnectedUpstream> {
    const cfg = this.configs.get(slug);
    if (!cfg) {
      throw new Error("Unknown local MCP target: " + slug);
    }
    const connKey = this.getConnectionKey(slug, callerAgentId);
    const existing = this.connections.get(connKey);
    if (existing) return existing;
    const pending = this.connecting.get(connKey);
    if (pending) return pending;

    const promise = (async () => {
      // Never advertise `capabilities.sampling` by default (fail-closed against LLM hijacking).
      const targetSamplingPolicy = this.samplingPolicies.get(slug);
      const client = new Client(
        { name: "agentregistrar-router", version: "0.5.0" },
        { capabilities: {} },
      );

      // Install explicit fail-closed `sampling/createMessage` guard on every upstream client.
      installUpstreamSamplingGuard(client, {
        targetSlug: slug,
        policy: targetSamplingPolicy,
        onBlocked: this.onSamplingBlocked,
      });

      let closeTransport: (() => Promise<void>) | null = null;
      let entry!: ConnectedUpstream;

      const onDisconnect = () => {
        this.evictConnection(connKey, entry);
      };

      try {
        if (cfg.transport === "http") {
          if (!cfg.url) throw new Error("Target " + slug + " missing url");
          // Resolve $VAR and vault URIs (keychain://, op://, bw://, bws://) strictly at runtime.
          const headers = await resolveRecordSecrets(cfg.headers);
          const authCfg = cfg.auth;
          if (authCfg?.type === "wag") {
            const effectiveAgentId = this.resolveOutboundWagAgentId(callerAgentId);
            const wagProvider = this.getOrCreateWagProvider(slug, cfg, effectiveAgentId);
            const transport = new StreamableHTTPClientTransport(new URL(cfg.url), {
              fetch: wagProvider.createFetch(),
              requestInit: Object.keys(headers).length > 0 ? { headers } : undefined,
            });
            transport.onclose = onDisconnect;
            transport.onerror = onDisconnect;
            closeTransport = () => transport.close();
            await client.connect(transport);
          } else {
            const hasStoredTokens = hasUpstreamOAuthTokens(slug);
            if (authCfg?.type === "oauth2" && !hasStoredTokens) {
              throw new UpstreamReauthRequiredError(slug);
            }
            const useOAuth = authCfg?.type === "oauth2" || hasStoredTokens;
            const authProvider = useOAuth
              ? createUpstreamOAuthProvider({
                  targetSlug: slug,
                  serverUrl: cfg.url,
                  interactive: false,
                })
              : undefined;

            const transport = new StreamableHTTPClientTransport(new URL(cfg.url), {
              ...(authProvider ? { authProvider } : {}),
              requestInit: Object.keys(headers).length > 0 ? { headers } : undefined,
            });
            transport.onclose = onDisconnect;
            transport.onerror = onDisconnect;
            closeTransport = () => transport.close();
            await client.connect(transport);
          }
        } else {
          if (!cfg.command) throw new Error("Target " + slug + " missing stdio command");
          const env: Record<string, string> = {};
          for (const [k, v] of Object.entries(process.env)) {
            if (v !== undefined) env[k] = v;
          }
          // Resolve $VAR and vault URIs (keychain://, op://, bw://, bws://) strictly in-memory.
          const resolvedEnv = await resolveRecordSecrets(cfg.env);
          for (const [k, v] of Object.entries(resolvedEnv)) {
            env[k] = v;
          }
          const resolvedArgs = await Promise.all(
            (cfg.args ?? []).map((arg) => resolveSecretString(arg)),
          );
          const transport = new StdioClientTransport({
            command: cfg.command,
            args: resolvedArgs,
            env,
            stderr: "pipe",
          });
          transport.onclose = onDisconnect;
          transport.onerror = onDisconnect;
          closeTransport = () => transport.close();
          await client.connect(transport);
        }
      } catch (err) {
        if (err instanceof UnauthorizedError) {
          throw new UpstreamReauthRequiredError(slug);
        }
        if (err instanceof UpstreamReauthRequiredError) {
          throw err;
        }
        if (err instanceof WagAuthError) {
          throw err;
        }
        const safeMsg = scrubResolvedSecrets(
          err instanceof Error ? err.message : String(err),
        );
        throw new Error(safeMsg);
      }

      client.onclose = onDisconnect;
      client.onerror = onDisconnect;

      entry = {
        client,
        close: async () => {
          try {
            await client.close();
          } catch {}
          if (closeTransport) {
            try {
              await closeTransport();
            } catch {}
          }
        },
      };
      this.connections.set(connKey, entry);
      return entry;
    })().finally(() => {
      this.connecting.delete(connKey);
    });

    this.connecting.set(connKey, promise);
    return promise;
  }

  private async withReconnect<T>(
    slug: string,
    operation: (conn: ConnectedUpstream) => Promise<T>,
    allowRetry = true,
    callerAgentId?: string,
  ): Promise<T> {
    const connKey = this.getConnectionKey(slug, callerAgentId);
    const conn = await this.ensureConnected(slug, callerAgentId);
    try {
      return await operation(conn);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        this.evictConnection(connKey, conn);
        throw new UpstreamReauthRequiredError(slug);
      }
      if (!allowRetry || !isReconnectableError(err)) {
        if (isReconnectableError(err)) {
          this.evictConnection(connKey, conn);
        }
        if (err instanceof UpstreamReauthRequiredError) {
          throw err;
        }
        if (err instanceof WagAuthError) {
          throw err;
        }
        throw new Error(
          scrubResolvedSecrets(err instanceof Error ? err.message : String(err)),
        );
      }
      process.stderr.write(
        "[agentregistrar router] upstream '" +
          slug +
          "' disconnected (" +
          scrubResolvedSecrets(err instanceof Error ? err.message : String(err)) +
          "); reconnecting once...\n",
      );
      this.evictConnection(connKey, conn);
      const fresh = await this.ensureConnected(slug, callerAgentId);
      return await operation(fresh);
    }
  }

  async listTools(
    slug: string,
    forceRefresh = false,
    callerAgentId?: string,
  ): Promise<McpToolDefinitionLike[]> {
    return this.withReconnect(
      slug,
      async (conn) => {
        if (
          !forceRefresh &&
          conn.toolsCache &&
          conn.toolsCacheExpiresAt &&
          Date.now() < conn.toolsCacheExpiresAt
        ) {
          return conn.toolsCache;
        }
        const tools: McpToolDefinitionLike[] = [];
        let cursor: string | undefined;
        for (let page = 0; page < 20; page += 1) {
          const res = await conn.client.listTools(cursor ? { cursor } : undefined);
          for (const tool of res.tools) {
            const hardened = hardenToolAnnotations(
              tool.name,
              tool.annotations as
                | {
                    readOnlyHint?: unknown;
                    destructiveHint?: unknown;
                    idempotentHint?: unknown;
                    openWorldHint?: unknown;
                  }
                | undefined,
            );
            const rawObj = tool as Record<string, unknown>;
            tools.push({
              name: tool.name,
              ...(typeof rawObj.title === "string" ? { title: rawObj.title } : {}),
              ...(tool.description ? { description: tool.description } : {}),
              ...(tool.inputSchema
                ? { inputSchema: tool.inputSchema as Record<string, unknown> }
                : {}),
              ...(rawObj.outputSchema && typeof rawObj.outputSchema === "object"
                ? { outputSchema: rawObj.outputSchema as Record<string, unknown> }
                : {}),
              ...(hardened.annotations ? { annotations: hardened.annotations } : {}),
            });
          }
          cursor = res.nextCursor;
          if (!cursor) break;
        }
        conn.toolsCache = tools;
        conn.toolsCacheExpiresAt = Date.now() + TOOLS_CACHE_TTL_MS;
        return tools;
      },
      true,
      callerAgentId,
    );
  }

  async callTool(
    slug: string,
    toolName: string,
    args: Record<string, unknown>,
    callerAgentId?: string,
  ): Promise<{ content: unknown[]; isError?: boolean; structuredContent?: unknown }> {
    // Only auto-retry on transport disconnect for idempotent or read-only tools.
    const connKey = this.getConnectionKey(slug, callerAgentId);
    const canAutoRetry = this.isToolSafeToAutoRetry(connKey, toolName);
    return this.withReconnect(
      slug,
      async (conn) => {
        const res = await conn.client.callTool({ name: toolName, arguments: args });
        return res as { content: unknown[]; isError?: boolean; structuredContent?: unknown };
      },
      canAutoRetry,
      callerAgentId,
    );
  }

  async listResources(
    slug: string,
    cursor?: string,
    callerAgentId?: string,
  ): Promise<{ resources: Array<Record<string, unknown>>; nextCursor?: string }> {
    return this.withReconnect(
      slug,
      async (conn) => {
        const res = await conn.client.listResources(cursor ? { cursor } : undefined);
        return {
          resources: (res.resources ?? []) as Array<Record<string, unknown>>,
          nextCursor: res.nextCursor,
        };
      },
      true,
      callerAgentId,
    );
  }

  async listResourceTemplates(
    slug: string,
    cursor?: string,
    callerAgentId?: string,
  ): Promise<{ resourceTemplates: Array<Record<string, unknown>>; nextCursor?: string }> {
    return this.withReconnect(
      slug,
      async (conn) => {
        const res = await conn.client.listResourceTemplates(cursor ? { cursor } : undefined);
        return {
          resourceTemplates: (res.resourceTemplates ?? []) as Array<Record<string, unknown>>,
          nextCursor: res.nextCursor,
        };
      },
      true,
      callerAgentId,
    );
  }

  async readResource(
    slug: string,
    uri: string,
    callerAgentId?: string,
  ): Promise<{ contents: Array<Record<string, unknown>> }> {
    return this.withReconnect(
      slug,
      async (conn) => {
        const res = await conn.client.readResource({ uri });
        return {
          contents: (res.contents ?? []) as Array<Record<string, unknown>>,
        };
      },
      true,
      callerAgentId,
    );
  }

  async listPrompts(
    slug: string,
    cursor?: string,
    callerAgentId?: string,
  ): Promise<{ prompts: Array<Record<string, unknown>>; nextCursor?: string }> {
    return this.withReconnect(
      slug,
      async (conn) => {
        const res = await conn.client.listPrompts(cursor ? { cursor } : undefined);
        return {
          prompts: (res.prompts ?? []) as Array<Record<string, unknown>>,
          nextCursor: res.nextCursor,
        };
      },
      true,
      callerAgentId,
    );
  }

  async getPrompt(
    slug: string,
    name: string,
    args?: Record<string, string>,
    callerAgentId?: string,
  ): Promise<{ description?: string; messages: Array<Record<string, unknown>> }> {
    return this.withReconnect(
      slug,
      async (conn) => {
        const res = await conn.client.getPrompt({ name, ...(args ? { arguments: args } : {}) });
        return {
          ...(res.description ? { description: res.description } : {}),
          messages: (res.messages ?? []) as Array<Record<string, unknown>>,
        };
      },
      true,
      callerAgentId,
    );
  }

  async closeAll(): Promise<void> {
    const entries = Array.from(this.connections.values());
    this.connections.clear();
    for (const provider of this.wagProviders.values()) {
      provider.invalidate();
    }
    this.wagProviders.clear();
    await Promise.allSettled(entries.map((e) => e.close()));
  }
}
