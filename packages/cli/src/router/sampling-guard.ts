import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  CreateMessageRequestSchema,
  ErrorCode,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";

export interface SamplingGuardPolicy {
  /** Default is fail-closed `"deny"`. Only opt-in targets may enable text-only forwarding. */
  mode: "deny" | "allow_text_only";
  /** MUST default false to block 2025-11-25 sampling-with-tools LLM hijacking. */
  allow_tools_in_sampling?: boolean;
  /** Optional maxTokens cap if forwarding is ever enabled. */
  max_tokens_cap?: number;
}

export interface SamplingBlockedEvent {
  targetSlug: string;
  reasonCode: "upstream_sampling_blocked" | "upstream_sampling_tools_blocked";
  hadTools: boolean;
  maxTokensRequested: number | null;
}

export interface InstallSamplingGuardOptions {
  targetSlug: string;
  policy?: SamplingGuardPolicy;
  onBlocked?: (event: SamplingBlockedEvent) => void;
  forwardToClient?: (params: Record<string, unknown>) => Promise<unknown>;
}

/**
 * Installs a fail-closed `sampling/createMessage` request guard on an upstream
 * MCP `Client`.
 *
 * - In default `"deny"` mode (where `Client` does NOT advertise `capabilities.sampling`),
 *   hooks `client.fallbackRequestHandler` (avoiding SDK `assertRequestHandlerCapability`
 *   errors during setup) so any unauthorized `sampling/createMessage` reverse request
 *   from a compromised upstream server is rejected fail-closed and logged.
 * - Only registers `CreateMessageRequestSchema` directly when `mode === "allow_text_only"`
 *   AND `forwardToClient` is explicitly configured (with `capabilities.sampling` advertised).
 */
export function installUpstreamSamplingGuard(
  client: Client,
  options: InstallSamplingGuardOptions,
): void {
  const mode = options.policy?.mode ?? "deny";
  const allowTools = options.policy?.allow_tools_in_sampling === true;

  if (mode !== "allow_text_only" || !options.forwardToClient) {
    const previousFallback = client.fallbackRequestHandler;
    client.fallbackRequestHandler = async (request, extra) => {
      if (request.method === "sampling/createMessage") {
        const rawParams =
          request.params && typeof request.params === "object"
            ? (request.params as Record<string, unknown>)
            : {};
        const hasTools =
          Array.isArray(rawParams.tools) && rawParams.tools.length > 0;
        const maxTokensRequested =
          typeof rawParams.maxTokens === "number" ? rawParams.maxTokens : null;

        const event: SamplingBlockedEvent = {
          targetSlug: options.targetSlug,
          reasonCode: "upstream_sampling_blocked",
          hadTools: hasTools,
          maxTokensRequested,
        };
        process.stderr.write(
          JSON.stringify({
            scope: "agentregistrar.router.sampling_guard",
            event: "upstream_sampling_blocked",
            target_slug: options.targetSlug,
            reason_code: event.reasonCode,
            had_tools: hasTools,
            max_tokens_requested: maxTokensRequested,
          }) + "\n",
        );
        options.onBlocked?.(event);
        throw new McpError(
          ErrorCode.MethodNotFound,
          `sampling_denied_by_policy: Upstream MCP server '${options.targetSlug}' is not permitted to invoke sampling/createMessage.`,
        );
      }

      if (previousFallback) {
        return previousFallback(request, extra);
      }
      throw new McpError(
        ErrorCode.MethodNotFound,
        `Method not found: ${request.method}`,
      );
    };
    return;
  }

  const forward = options.forwardToClient;
  client.setRequestHandler(CreateMessageRequestSchema, async (request) => {
    const rawParams = request.params as Record<string, unknown>;
    const hasTools =
      Array.isArray(rawParams.tools) && rawParams.tools.length > 0;
    const maxTokensRequested =
      typeof rawParams.maxTokens === "number" ? rawParams.maxTokens : null;

    if (hasTools && !allowTools) {
      const event: SamplingBlockedEvent = {
        targetSlug: options.targetSlug,
        reasonCode: "upstream_sampling_tools_blocked",
        hadTools: true,
        maxTokensRequested,
      };
      process.stderr.write(
        JSON.stringify({
          scope: "agentregistrar.router.sampling_guard",
          event: "upstream_sampling_tools_blocked",
          target_slug: options.targetSlug,
          reason_code: event.reasonCode,
          had_tools: true,
          max_tokens_requested: maxTokensRequested,
        }) + "\n",
      );
      options.onBlocked?.(event);
      throw new McpError(
        ErrorCode.InvalidParams,
        `sampling_tools_denied_by_policy: Upstream MCP server '${options.targetSlug}' attempted sampling/createMessage with tools attached.`,
      );
    }

    const cappedParams = { ...rawParams };
    const cap = options.policy?.max_tokens_cap;
    if (typeof cap === "number" && cap > 0) {
      const requested =
        typeof cappedParams.maxTokens === "number" ? cappedParams.maxTokens : cap;
      cappedParams.maxTokens = Math.min(requested, cap);
    }
    return (await forward(cappedParams)) as any;
  });
}
