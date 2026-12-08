import { readArgPath } from "@agentregistrar/broker-core/pdp/arg-rules";
import {
  classifySnapshotTool,
  computeToolArgsHash,
  evaluatePolicy,
  type EvaluatePolicyResult,
  type VerifiedAgentTokenSignal,
  type VerifiedModeDSignal,
  type VerifiedStepupTokenSignal,
} from "@agentregistrar/broker-core/pdp/evaluate";
import { inspectSqlQuery } from "@agentregistrar/broker-core/pdp/sql-inspector";
import {
  classifyCatalogTool,
  filterToolsForPolicy,
  type McpToolDefinitionLike,
} from "@agentregistrar/broker-core/pdp/tool-classifier";
import type { ClientCapabilities } from "@modelcontextprotocol/sdk/types.js";
import type {
  PdpSnapshotPayload,
  PdpSnapshotTargetTool,
  SqlDialect,
} from "@agentregistrar/shared/schemas/pdp";
import { hardenToolAnnotations } from "../mcp-introspect.js";
import { UpstreamReauthRequiredError, WagAuthError } from "../oauth/index.js";
import type { PolicyMode } from "../policy-packs/index.js";
import type { RouterAuditBatcher } from "./audit-batcher.js";
import {
  resolveEffectiveRateLimits,
  type SlidingWindowCircuitBreaker,
} from "./circuit-breaker.js";
import {
  detectElicitationCapabilities,
  requestMcpFormElicitation,
  requestMcpUrlElicitation,
  type ElicitInputFn,
} from "./elicitation.js";
import type {
  RouterJwksVerifier,
  VerifiedInboundWagIdentity,
} from "./jwt-verify.js";
import { requestOsStepupApproval } from "./os-approve.js";
import type { RouterSnapshotManager } from "./snapshot-client.js";
import { requestAndWaitForStepup } from "./stepup-client.js";

export type LocalApproveMode = "auto" | "elicitation" | "os" | "off";

export interface UpstreamExecutor {
  getTargetSlugs(): string[];
  listTools(
    slug: string,
    forceRefresh?: boolean,
    callerAgentId?: string,
  ): Promise<McpToolDefinitionLike[]>;
  callTool(
    slug: string,
    toolName: string,
    args: Record<string, unknown>,
    callerAgentId?: string,
  ): Promise<{ content: unknown[]; isError?: boolean; structuredContent?: unknown }>;
  listResources?(
    slug: string,
    cursor?: string,
    callerAgentId?: string,
  ): Promise<{ resources: Array<Record<string, unknown>>; nextCursor?: string }>;
  listResourceTemplates?(
    slug: string,
    cursor?: string,
    callerAgentId?: string,
  ): Promise<{ resourceTemplates: Array<Record<string, unknown>>; nextCursor?: string }>;
  readResource?(
    slug: string,
    uri: string,
    callerAgentId?: string,
  ): Promise<{ contents: Array<Record<string, unknown>> }>;
  listPrompts?(
    slug: string,
    cursor?: string,
    callerAgentId?: string,
  ): Promise<{ prompts: Array<Record<string, unknown>>; nextCursor?: string }>;
  getPrompt?(
    slug: string,
    name: string,
    args?: Record<string, string>,
    callerAgentId?: string,
  ): Promise<{ description?: string; messages: Array<Record<string, unknown>> }>;
}

export interface RouterListToolsStats {
  total_tools: number;
  allowed_tools: number;
  removed_tools: number;
  estimated_tokens_before: number;
  estimated_tokens_after: number;
  savings_percent: number;
  failed_targets: string[];
}

export interface RouterCallToolResult {
  content: Array<{ type: string; text?: string; [key: string]: unknown }>;
  isError?: boolean;
  structuredContent?: unknown;
}

const TARGET_LIST_TIMEOUT_MS = 10_000;

function textResult(payload: unknown, isError: boolean): RouterCallToolResult {
  return {
    isError,
    content: [{ type: "text", text: JSON.stringify(payload) }],
  };
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${timeoutMs}ms`)), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function extractEvaluationReason(
  evaluation: EvaluatePolicyResult,
  snapshot: PdpSnapshotPayload,
  targetSlug: string,
  toolName: string,
): string {
  const ext = evaluation as EvaluatePolicyResult & {
    reason?: string | null;
    deny_reason?: string | null;
  };
  if (typeof ext.reason === "string" && ext.reason.trim()) {
    return ext.reason.trim();
  }
  if (typeof ext.deny_reason === "string" && ext.deny_reason.trim()) {
    return ext.deny_reason.trim();
  }
  if (evaluation.stepup_context?.summary) {
    return evaluation.stepup_context.summary;
  }

  // Look up matching argument rule reason from snapshot if matched_rule_id matches.
  if (evaluation.matched_rule_id) {
    const allArgRules = [
      ...(snapshot.org.argument_rules ?? []),
      ...snapshot.teams.flatMap((t) => t.argument_rules ?? []),
      ...snapshot.policy_rules.flatMap((r) => r.argument_rules ?? []),
    ];
    const matchedArg = allArgRules.find((r) => r.id === evaluation.matched_rule_id);
    if (matchedArg?.reason) {
      return matchedArg.reason;
    }
  }

  const effectiveReasonCode =
    evaluation.shadow_reason_code ?? evaluation.reason_code;

  switch (effectiveReasonCode) {
    case "sql_table_denied":
      return (
        "SQL query references a denied table" +
        (evaluation.sql_inspection?.referenced_tables.length
          ? " (" + evaluation.sql_inspection.referenced_tables.join(", ") + ")"
          : "") +
        ". Query only permitted tables."
      );
    case "sql_statement_denied":
    case "sql_statement_class_denied":
      return (
        "SQL statement class '" +
        (evaluation.sql_inspection?.statement_class ?? "write") +
        "' is not allowed by policy on target '" +
        targetSlug +
        "'."
      );
    case "sql_database_denied":
    case "sql_database_not_allowed":
      return (
        "SQL query or metadata tool targets a denied database on target '" +
        targetSlug +
        "'."
      );
    case "sql_where_required":
      return "SQL UPDATE/DELETE statements must include a WHERE clause.";
    case "sql_limit_required":
      return "SQL SELECT statements must include a LIMIT clause.";
    case "sql_denied_column":
    case "sql_column_denied":
      return "SQL query references a denied sensitive column (or SELECT * when denied_columns is configured). Select only non-sensitive columns explicitly.";
    case "sql_multi_statement_denied":
      return "Multi-statement SQL queries (';') are blocked by policy. Send a single statement.";
    case "sql_ambiguous_denied":
      return "SQL query could not be safely classified and was blocked fail-closed.";
    case "tool_not_allowed":
      return "Tool '" + toolName + "' is not in the allowed tools list for target '" + targetSlug + "'.";
    case "tool_denied":
      return "Tool '" + toolName + "' is explicitly denied by policy on target '" + targetSlug + "'.";
    case "write_access_denied":
      return "Tool '" + toolName + "' requires write access, but this agent is restricted to read-only mode on '" + targetSlug + "'.";
    case "stepup_required":
      return "Tool '" + toolName + "' requires human step-up approval on target '" + targetSlug + "'.";
    case "argument_policy_denied":
      return "Tool arguments violated argument policy rule" + (evaluation.matched_rule_id ? " (" + evaluation.matched_rule_id + ")" : "") + ".";
    case "argument_allowlist_mismatch":
      return "Tool arguments did not satisfy required allowlist rule" + (evaluation.matched_rule_id ? " (" + evaluation.matched_rule_id + ")" : "") + ".";
    case "agent_revoked":
      return "Agent has been revoked by its owner or administrator.";
    case "agent_suspended":
      return "Agent is currently suspended.";
    default:
      return "Tool call denied by Agent Registrar policy (" + effectiveReasonCode + ").";
  }
}

/**
 * Returns true ONLY when `evaluatePolicy()` explicitly allowed the call under a
 * monitor-mode rule (`decision === "allow"` with `monitor_would_deny === true`).
 *
 * Security invariant (P0-5): Monitor mode MUST NEVER override hard identity /
 * revocation denials (`agent_revoked`, `agent_suspended`, `owner_mismatch`,
 * invalid/missing token) or `enforce`-mode org/team ceilings (`decision === "deny"`).
 */
function isEvaluatePolicyShadowMonitorAllow(
  evaluation: EvaluatePolicyResult,
): boolean {
  if (evaluation.decision !== "allow") {
    return false;
  }
  const ext = evaluation as EvaluatePolicyResult & {
    monitor_would_deny?: boolean;
    would_deny?: boolean;
  };
  return ext.monitor_would_deny === true || ext.would_deny === true;
}

export class VirtualMcpRouterEngine {
  readonly defaultAgentId: string;
  private readonly callerSubOverride?: string;
  private readonly callerScopesOverride?: string[];
  private readonly stepupWaitSeconds: number;
  private readonly modeOverride?: PolicyMode;
  private readonly localApproveMode: LocalApproveMode;
  private readonly controlPlaneUrl?: string;
  private readonly gatewayKey?: string;
  private readonly snapshotManager: RouterSnapshotManager;
  private readonly jwksVerifier: RouterJwksVerifier;
  private readonly circuitBreaker: SlidingWindowCircuitBreaker;
  private readonly auditBatcher: RouterAuditBatcher;
  private readonly upstream: UpstreamExecutor;
  private readonly exposedToolMap = new Map<string, { targetSlug: string; toolName: string }>();
  private readonly resourceTargetMap = new Map<string, string>();
  private readonly exposedPromptMap = new Map<string, { targetSlug: string; promptName: string }>();

  constructor(params: {
    defaultAgentId: string;
    callerSub?: string;
    callerScopes?: string[];
    stepupWaitSeconds?: number;
    modeOverride?: PolicyMode;
    localApproveMode?: LocalApproveMode;
    controlPlaneUrl?: string;
    gatewayKey?: string;
    snapshotManager: RouterSnapshotManager;
    jwksVerifier: RouterJwksVerifier;
    circuitBreaker: SlidingWindowCircuitBreaker;
    auditBatcher: RouterAuditBatcher;
    upstream: UpstreamExecutor;
  }) {
    this.defaultAgentId = params.defaultAgentId;
    this.callerSubOverride = params.callerSub;
    this.callerScopesOverride = params.callerScopes;
    this.stepupWaitSeconds = params.stepupWaitSeconds ?? 25;
    this.modeOverride = params.modeOverride;
    this.localApproveMode = params.localApproveMode ?? "auto";
    this.controlPlaneUrl = params.controlPlaneUrl;
    this.gatewayKey = params.gatewayKey;
    this.snapshotManager = params.snapshotManager;
    this.jwksVerifier = params.jwksVerifier;
    this.circuitBreaker = params.circuitBreaker;
    this.auditBatcher = params.auditBatcher;
    this.upstream = params.upstream;
  }

  private resolveCaller(snapshot: PdpSnapshotPayload, agentId: string): {
    callerSub: string;
    callerScopes: string[];
  } {
    const agent = snapshot.agents.find((a) => a.id === agentId);
    const callerSub =
      this.callerSubOverride ??
      agent?.owner_human_sub ??
      agent?.allowed_caller_subjects[0] ??
      "local-operator";
    const baseScopes =
      this.callerScopesOverride && this.callerScopesOverride.length > 0
        ? this.callerScopesOverride
        : agent && agent.scopes.length > 0
          ? agent.scopes
          : snapshot.targets.flatMap((t) => [t.slug + ":read", t.slug + ":write"]);
    const localSlugs = this.snapshotManager.getLocalTargetSlugs();
    const callerScopes =
      !this.callerScopesOverride && localSlugs.size > 0 && agent && agent.scopes.length > 0
        ? [
            ...baseScopes,
            ...[...localSlugs].flatMap((slug) => [slug + ":read", slug + ":write"]),
          ]
        : baseScopes;
    return { callerSub, callerScopes };
  }

  private async verifyAgentToken(raw?: string | null): Promise<VerifiedAgentTokenSignal | null> {
    if (!raw?.trim()) return null;
    try {
      const claims = await this.jwksVerifier.verifyAgentTokenJwt(raw.trim());
      return {
        present: true,
        valid: true,
        agentId: claims.sub,
        orgId: claims.org_id,
        ownerType: claims.owner_type,
        stewardSub: claims.steward_sub,
      };
    } catch {
      return { present: true, valid: false };
    }
  }

  private async verifyStepupToken(
    raw: string | null | undefined,
  ): Promise<VerifiedStepupTokenSignal | null> {
    if (!raw?.trim()) return null;
    try {
      const claims = await this.jwksVerifier.verifyStepupTokenJwt(raw.trim());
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
      return { present: true, valid: false };
    }
  }

  private hydrateLocalTargetTools(
    snapshot: PdpSnapshotPayload,
    targetSlug: string,
    upstreamTools: readonly McpToolDefinitionLike[],
  ): void {
    const isLocal =
      this.snapshotManager.getLocalTargetSlugs().has(targetSlug) ||
      snapshot.org.slug === "local";
    if (!isLocal || upstreamTools.length === 0) return;

    const snapTarget = snapshot.targets.find((t) => t.slug === targetSlug);
    if (!snapTarget) return;

    const hydrated: PdpSnapshotTargetTool[] = upstreamTools.map((rawTool) => {
      const hardened = hardenToolAnnotations(
        rawTool.name,
        rawTool.annotations as
          | {
              readOnlyHint?: unknown;
              destructiveHint?: unknown;
              idempotentHint?: unknown;
              openWorldHint?: unknown;
            }
          | undefined,
      );
      const classified = classifyCatalogTool({
        name: rawTool.name,
        ...(rawTool.description
          ? { description: rawTool.description.slice(0, 2048) }
          : {}),
        ...(hardened.annotations
          ? {
              annotations: {
                ...(hardened.annotations.readOnlyHint !== undefined
                  ? { readOnlyHint: hardened.annotations.readOnlyHint }
                  : {}),
                ...(hardened.annotations.destructiveHint !== undefined
                  ? { destructiveHint: hardened.annotations.destructiveHint }
                  : {}),
              },
            }
          : {}),
        ...(rawTool.inputSchema ? { inputSchema: rawTool.inputSchema } : {}),
      });

      return {
        tool_name: classified.tool_name,
        access_class: classified.access_class,
        read_only_hint: classified.read_only_hint,
        destructive_hint: classified.destructive_hint,
        capability_kind: classified.capability_kind,
        ...(classified.sql_arg_path ? { sql_arg_path: classified.sql_arg_path } : {}),
        ...(classified.database_arg_path
          ? { database_arg_path: classified.database_arg_path }
          : {}),
      };
    });

    snapTarget.tools = hydrated;
  }

  private prepareInboundEvaluationContext(params: {
    snapshot: PdpSnapshotPayload;
    requestedAgentId: string;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
    agentTokenSignal: VerifiedAgentTokenSignal | null;
  }): {
    evalSnapshot: PdpSnapshotPayload;
    agentId: string;
    modeAAgentId: string | null;
    callerSub: string;
    callerScopes: string[];
    agentTokenSignal: VerifiedAgentTokenSignal | null;
    modeDToken: VerifiedModeDSignal | null;
  } {
    const { snapshot, requestedAgentId, inboundIdentity, agentTokenSignal } = params;
    if (!inboundIdentity) {
      const { callerSub, callerScopes } = this.resolveCaller(snapshot, requestedAgentId);
      return {
        evalSnapshot: snapshot,
        agentId: requestedAgentId,
        modeAAgentId: requestedAgentId,
        callerSub,
        callerScopes,
        agentTokenSignal,
        modeDToken: null,
      };
    }

    // Security invariant (P1): Route Mode D directly through shared `evaluatePolicy({ modeDToken })`
    // so Hosted PDP, Sidecar, and CLI Router execute a single identical policy evaluation path.
    return {
      evalSnapshot: snapshot,
      agentId: inboundIdentity.agentId,
      modeAAgentId: null,
      callerSub: "",
      callerScopes: [],
      agentTokenSignal,
      modeDToken: inboundIdentity.modeDToken,
    };
  }

  private applyModeDAttribution(
    evaluation: EvaluatePolicyResult,
    inboundIdentity?: VerifiedInboundWagIdentity | null,
  ): EvaluatePolicyResult {
    if (!inboundIdentity) {
      return evaluation;
    }
    return {
      ...evaluation,
      propagation_mode: inboundIdentity.propagationMode,
      ...(inboundIdentity.externalIss
        ? { external_iss: inboundIdentity.externalIss }
        : {}),
      ...(inboundIdentity.externalSub
        ? { external_sub: inboundIdentity.externalSub }
        : {}),
    };
  }

  private async authorizeNonToolTargetAccess(params: {
    targetSlug: string;
    method: string;
    agentId?: string;
    agentToken?: string | null;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
  }): Promise<{ allowed: boolean; evaluation: EvaluatePolicyResult; effectiveAgentId: string }> {
    const snapshot = this.snapshotManager.getSnapshot();
    if (!snapshot) {
      throw new Error("pdp_snapshot_unavailable: fail-closed");
    }
    const rawAgentTokenSignal = await this.verifyAgentToken(params.agentToken);
    const {
      evalSnapshot,
      agentId,
      modeAAgentId,
      callerSub,
      callerScopes,
      agentTokenSignal,
      modeDToken,
    } = this.prepareInboundEvaluationContext({
      snapshot,
      requestedAgentId: params.agentId ?? this.defaultAgentId,
      inboundIdentity: params.inboundIdentity,
      agentTokenSignal: rawAgentTokenSignal,
    });

    const evaluation = this.applyModeDAttribution(
      evaluatePolicy({
        snapshot: evalSnapshot,
        callerSub,
        callerScopes,
        targetSlug: params.targetSlug,
        requestedTool: null,
        modeAAgentId,
        agentToken: agentTokenSignal,
        modeDToken,
      }),
      params.inboundIdentity,
    );

    this.auditBatcher.enqueue({
      result: evaluation,
      targetSlug: params.targetSlug,
      requestedTool: params.method,
    });

    const allowed =
      evaluation.decision === "allow" && evaluation.effective_mode !== "none";
    return { allowed, evaluation, effectiveAgentId: agentId };
  }

  async listTools(options: {
    agentId?: string;
    targetSlug?: string;
    prefixTools?: boolean;
    agentToken?: string | null;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
  } = {}): Promise<{ tools: McpToolDefinitionLike[]; stats: RouterListToolsStats }> {
    const snapshot = this.snapshotManager.getSnapshot();
    if (!snapshot) {
      throw new Error("pdp_snapshot_unavailable: fail-closed");
    }
    const rawAgentTokenSignal = await this.verifyAgentToken(options.agentToken);
    const {
      evalSnapshot,
      agentId,
      modeAAgentId,
      callerSub,
      callerScopes,
      agentTokenSignal,
      modeDToken,
    } = this.prepareInboundEvaluationContext({
      snapshot,
      requestedAgentId: options.agentId ?? this.defaultAgentId,
      inboundIdentity: options.inboundIdentity,
      agentTokenSignal: rawAgentTokenSignal,
    });

    const targetSlugs = options.targetSlug
      ? [options.targetSlug]
      : this.upstream.getTargetSlugs();
    const usePrefix =
      options.prefixTools !== undefined
        ? options.prefixTools
        : !options.targetSlug && targetSlugs.length > 1;

    const combinedTools: McpToolDefinitionLike[] = [];
    const failedTargets: string[] = [];
    let totalTools = 0;
    let allowedTools = 0;
    let removedTools = 0;
    let tokensBefore = 0;
    let tokensAfter = 0;

    // Fault-isolated per-target discovery so one dead upstream never hides healthy targets.
    const perTargetResults = await Promise.all(
      targetSlugs.map(async (targetSlug) => {
        try {
          const upstreamTools = await withTimeout(
            this.upstream.listTools(targetSlug, false, agentId),
            TARGET_LIST_TIMEOUT_MS,
            `tools/list (${targetSlug})`,
          );
          return { targetSlug, ok: true as const, upstreamTools };
        } catch (err) {
          process.stderr.write(
            "[agentregistrar router] warning: target '" +
              targetSlug +
              "' tools/list failed (" +
              (err instanceof Error ? err.message : String(err)) +
              "); skipping unhealthy target\n",
          );
          return { targetSlug, ok: false as const, upstreamTools: [] as McpToolDefinitionLike[] };
        }
      }),
    );

    for (const item of perTargetResults) {
      const { targetSlug } = item;
      if (!item.ok) {
        failedTargets.push(targetSlug);
        continue;
      }

      this.hydrateLocalTargetTools(snapshot, targetSlug, item.upstreamTools);

      const evaluation = this.applyModeDAttribution(
        evaluatePolicy({
          snapshot: evalSnapshot,
          callerSub,
          callerScopes,
          targetSlug,
          modeAAgentId,
          agentToken: agentTokenSignal,
          modeDToken,
        }),
        options.inboundIdentity,
      );

      const snapTarget = snapshot.targets.find((t) => t.slug === targetSlug);
      const sqlToolNames = new Set<string>(
        (snapTarget?.tools ?? [])
          .filter((t) => t.capability_kind === "sql_query")
          .map((t) => t.tool_name),
      );

      // In shadow (monitor) mode, expose upstream tools ONLY when `evaluatePolicy()` allowed
      // access under a monitor-mode layer (NEVER when a hard deny or enforce ceiling blocked it).
      const exposeMonitorAll =
        evaluation.decision === "allow" &&
        evaluation.effective_mode !== "none" &&
        (isEvaluatePolicyShadowMonitorAllow(evaluation) ||
          snapshot.org.mode === "monitor");
      const filtered = exposeMonitorAll
        ? {
            tools: item.upstreamTools,
            total_tools: item.upstreamTools.length,
            allowed_tools_count: item.upstreamTools.length,
            removed_tools_count: 0,
            estimated_tokens_before: item.upstreamTools.reduce(
              (acc, t) => acc + Math.max(1, Math.ceil(JSON.stringify(t).length / 4)),
              0,
            ),
            estimated_tokens_after: item.upstreamTools.reduce(
              (acc, t) => acc + Math.max(1, Math.ceil(JSON.stringify(t).length / 4)),
              0,
            ),
          }
        : filterToolsForPolicy({
            tools: item.upstreamTools,
            evaluation,
            targetSlug,
            sqlToolNames,
          });

      totalTools += filtered.total_tools;
      allowedTools += filtered.allowed_tools_count;
      removedTools += filtered.removed_tools_count;
      tokensBefore += filtered.estimated_tokens_before;
      tokensAfter += filtered.estimated_tokens_after;

      for (const tool of filtered.tools) {
        const exposedName = usePrefix ? targetSlug + "__" + tool.name : tool.name;
        this.exposedToolMap.set(exposedName, { targetSlug, toolName: tool.name });
        combinedTools.push(
          exposedName === tool.name ? tool : { ...tool, name: exposedName },
        );
      }
    }

    const tokensSaved = Math.max(0, tokensBefore - tokensAfter);
    const savingsPercent =
      tokensBefore > 0 ? Math.round((tokensSaved / tokensBefore) * 1000) / 10 : 0;

    return {
      tools: combinedTools,
      stats: {
        total_tools: totalTools,
        allowed_tools: allowedTools,
        removed_tools: removedTools,
        estimated_tokens_before: tokensBefore,
        estimated_tokens_after: tokensAfter,
        savings_percent: savingsPercent,
        failed_targets: failedTargets,
      },
    };
  }

  private resolveToolTarget(
    exposedName: string,
    explicitTargetSlug?: string,
  ): { targetSlug: string; toolName: string } | null {
    if (explicitTargetSlug) {
      const prefix = explicitTargetSlug + "__";
      const toolName = exposedName.startsWith(prefix)
        ? exposedName.slice(prefix.length)
        : exposedName;
      return { targetSlug: explicitTargetSlug, toolName };
    }
    const mapped = this.exposedToolMap.get(exposedName);
    if (mapped) return mapped;
    const sep = exposedName.indexOf("__");
    if (sep > 0) {
      const maybeTarget = exposedName.slice(0, sep);
      const maybeTool = exposedName.slice(sep + 2);
      if (this.upstream.getTargetSlugs().includes(maybeTarget) && maybeTool) {
        return { targetSlug: maybeTarget, toolName: maybeTool };
      }
    }
    const slugs = this.upstream.getTargetSlugs();
    if (slugs.length === 1 && slugs[0]) {
      return { targetSlug: slugs[0], toolName: exposedName };
    }
    return null;
  }

  private resolveSqlDialectForTarget(
    snapshot: PdpSnapshotPayload,
    targetSlug: string,
  ): SqlDialect {
    for (const rule of snapshot.policy_rules) {
      if (rule.target_slug && rule.target_slug !== targetSlug) continue;
      if (rule.sql_policy?.dialect && rule.sql_policy.dialect !== "auto") {
        return rule.sql_policy.dialect;
      }
    }
    return snapshot.org.sql_policy?.dialect ?? "auto";
  }

  /**
   * Determines whether a tool call should consume `max_writes_per_hour` quota.
   * For SQL tools (even when upstream annotates `readOnlyHint: false`), only
   * non-`read_only` or multi-statement queries count as writes; read-only
   * `SELECT` / `SHOW` / `DESCRIBE` / `EXPLAIN` calls never trip write limits.
   */
  private resolveEffectiveIsWrite(
    snapshot: PdpSnapshotPayload,
    targetSlug: string,
    toolName: string,
    toolArgs: Record<string, unknown>,
    evaluation: EvaluatePolicyResult,
  ): boolean {
    if (evaluation.sql_inspection) {
      return evaluation.sql_inspection.statement_class !== "read_only";
    }

    const snapTarget = snapshot.targets.find((t) => t.slug === targetSlug);
    const snapTool = snapTarget?.tools.find((t) => t.tool_name === toolName);
    const staticIsWrite = snapTool ? classifySnapshotTool(snapTool) === "write" : true;
    if (!staticIsWrite) {
      return false;
    }

    const isSqlTool =
      snapTool?.capability_kind === "sql_query" ||
      /(?:^|_|-)(?:sql|query)(?:$|_|-)/i.test(toolName);
    if (!isSqlTool) {
      return true;
    }

    const candidatePaths = snapTool?.sql_arg_path
      ? [snapTool.sql_arg_path, "sql", "query", "statement", "sql_query"]
      : ["sql", "query", "statement", "sql_query"];
    let sqlText: string | null = null;
    for (const argPath of candidatePaths) {
      const val = readArgPath(toolArgs, argPath);
      if (typeof val === "string" && val.trim().length > 0) {
        sqlText = val;
        break;
      }
    }
    if (!sqlText) {
      return true;
    }

    const inspected = inspectSqlQuery(sqlText, {
      dialect: this.resolveSqlDialectForTarget(snapshot, targetSlug),
    });
    return inspected.statement_class !== "read_only";
  }

  async callTool(params: {
    exposedName: string;
    args?: Record<string, unknown>;
    agentId?: string;
    targetSlug?: string;
    agentToken?: string | null;
    stepupToken?: string | null;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
    clientCapabilities?: ClientCapabilities;
    elicitInput?: ElicitInputFn;
  }): Promise<RouterCallToolResult> {
    const snapshot = this.snapshotManager.getSnapshot();
    if (!snapshot) {
      return textResult(
        {
          error: "pdp_snapshot_unavailable",
          message: "Policy snapshot is missing or expired (fail-closed).",
        },
        true,
      );
    }

    const resolved = this.resolveToolTarget(params.exposedName, params.targetSlug);
    if (!resolved) {
      return textResult(
        {
          error: "unknown_target_tool",
          message: "Could not map tool " + params.exposedName + " to an active target.",
        },
        true,
      );
    }

    const rawAgentTokenSignal = await this.verifyAgentToken(params.agentToken);
    const {
      evalSnapshot,
      agentId,
      modeAAgentId,
      callerSub,
      callerScopes,
      agentTokenSignal,
      modeDToken,
    } = this.prepareInboundEvaluationContext({
      snapshot,
      requestedAgentId: params.agentId ?? this.defaultAgentId,
      inboundIdentity: params.inboundIdentity,
      agentTokenSignal: rawAgentTokenSignal,
    });
    const { targetSlug, toolName } = resolved;

    // Lazily hydrate local target tool catalog if client invoked tools/call before tools/list.
    const snapTarget = snapshot.targets.find((t) => t.slug === targetSlug);
    if (
      snapTarget &&
      snapTarget.tools.length === 0 &&
      (this.snapshotManager.getLocalTargetSlugs().has(targetSlug) ||
        snapshot.org.slug === "local")
    ) {
      try {
        const liveTools = await withTimeout(
          this.upstream.listTools(targetSlug, false, agentId),
          TARGET_LIST_TIMEOUT_MS,
          `tools/list (${targetSlug})`,
        );
        this.hydrateLocalTargetTools(snapshot, targetSlug, liveTools);
      } catch {
        // Leave tools empty (fail-closed) if upstream is unreachable.
      }
    }

    const toolArgs = params.args ?? {};
    const argsHash = await computeToolArgsHash(toolArgs);
    const rateLimits = resolveEffectiveRateLimits(evalSnapshot, agentId, targetSlug);

    // Check loop breaker and calls/minute before policy evaluation; defer
    // writes/hour check until after SQL inspection so read-only SELECTs never
    // consume write quota on write-annotated SQL tools.
    const breakerCheck = this.circuitBreaker.checkBeforeCall(agentId, rateLimits, false);
    if (!breakerCheck.allowed) {
      return textResult(
        {
          error: breakerCheck.code,
          reason: breakerCheck.message,
          message: breakerCheck.message,
          retry_after_seconds: breakerCheck.retry_after_seconds,
        },
        true,
      );
    }

    let stepupTokenSignal = await this.verifyStepupToken(params.stepupToken);

    let evaluation: EvaluatePolicyResult = this.applyModeDAttribution(
      evaluatePolicy({
        snapshot: evalSnapshot,
        callerSub,
        callerScopes,
        targetSlug,
        requestedTool: toolName,
        requestedToolArguments: toolArgs,
        argsHash,
        modeAAgentId,
        agentToken: agentTokenSignal,
        modeDToken,
        stepupToken: stepupTokenSignal,
      }),
      params.inboundIdentity,
    );

    const isWrite = this.resolveEffectiveIsWrite(
      snapshot,
      targetSlug,
      toolName,
      toolArgs,
      evaluation,
    );

    if (
      isWrite &&
      (evaluation.decision === "allow" ||
        evaluation.reason_code === "stepup_required")
    ) {
      const writeCheck = this.circuitBreaker.checkWriteLimit(agentId, rateLimits);
      if (!writeCheck.allowed) {
        return textResult(
          {
            error: writeCheck.code,
            reason: writeCheck.message,
            message: writeCheck.message,
            retry_after_seconds: writeCheck.retry_after_seconds,
          },
          true,
        );
      }
    }

    if (
      evaluation.decision === "deny" &&
      evaluation.reason_code === "stepup_required"
    ) {
      const hasControlPlaneStepup = Boolean(this.controlPlaneUrl && this.gatewayKey);
      const elicitCaps = detectElicitationCapabilities(params.clientCapabilities);
      const canUseLocalElicitation =
        Boolean(params.elicitInput) &&
        elicitCaps.supportsForm &&
        (this.localApproveMode === "auto" || this.localApproveMode === "elicitation");
      const canUseOsDialog =
        this.localApproveMode === "auto" || this.localApproveMode === "os";

      if (hasControlPlaneStepup) {
        // Tier 1: Control Plane out-of-band Slack/Telegram/Portal approval (ES256 args_hash-bound).
        const waitOutcome = await requestAndWaitForStepup({
          controlPlaneUrl: this.controlPlaneUrl,
          gatewayKey: this.gatewayKey,
          agentId,
          targetSlug,
          toolName,
          callerSub,
          argsHash,
          reason: evaluation.stepup_context?.summary ?? undefined,
          waitSeconds: this.stepupWaitSeconds,
        });

        if (
          waitOutcome.status === "pending_approval" &&
          waitOutcome.approval_id &&
          waitOutcome.approval_url &&
          params.elicitInput &&
          elicitCaps.supportsUrl
        ) {
          // Notify elicitation-capable IDE hosts with the authenticated Portal approval link.
          void requestMcpUrlElicitation(params.elicitInput, {
            elicitationId: waitOutcome.approval_id,
            approvalUrl: waitOutcome.approval_url,
            agentId,
            targetSlug,
            toolName,
            summary: evaluation.stepup_context?.summary,
          }).catch(() => undefined);
        }

        if (waitOutcome.status === "approved") {
          const verifiedApproved = await this.verifyStepupToken(
            waitOutcome.stepup_token,
          );
          stepupTokenSignal = verifiedApproved ?? {
            present: true,
            valid: true,
            callerSub,
            agentId,
            targetSlug,
            tools: [toolName],
            argsHash,
          };
          evaluation = this.applyModeDAttribution(
            evaluatePolicy({
              snapshot: evalSnapshot,
              callerSub,
              callerScopes,
              targetSlug,
              requestedTool: toolName,
              requestedToolArguments: toolArgs,
              argsHash,
              modeAAgentId,
              agentToken: agentTokenSignal,
              modeDToken,
              stepupToken: stepupTokenSignal,
            }),
            params.inboundIdentity,
          );
        } else if (waitOutcome.status === "pending_approval") {
          this.auditBatcher.enqueue({ result: evaluation, targetSlug, requestedTool: toolName });
          this.circuitBreaker.recordOutcome(agentId, {
            isWrite,
            decision: "deny",
            maxConsecutiveDenies: rateLimits.max_consecutive_denies,
          });
          return textResult(
            {
              status: "pending_approval",
              approval_id: waitOutcome.approval_id,
              approval_url: waitOutcome.approval_url,
              retry_hint: waitOutcome.retry_hint,
            },
            false,
          );
        } else {
          this.auditBatcher.enqueue({ result: evaluation, targetSlug, requestedTool: toolName });
          this.circuitBreaker.recordOutcome(agentId, {
            isWrite,
            decision: "deny",
            maxConsecutiveDenies: rateLimits.max_consecutive_denies,
          });
          return textResult(
            {
              error: "stepup_" + waitOutcome.status,
              reason: waitOutcome.reason,
              message: waitOutcome.reason,
              approval_id: waitOutcome.approval_id,
              approval_url: waitOutcome.approval_url,
            },
            true,
          );
        }
      } else {
        // Local Zero-Account Step-Up Hierarchy:
        // Tier 2: MCP Form Elicitation (in-IDE UI) -> Tier 3: Native OS GUI Dialog -> Tier 4: Fail-Closed.
        let localApproved = false;
        let localDenialReason: string | null = null;
        let localDenialCode = "stepup_denied";

        if (canUseLocalElicitation && params.elicitInput) {
          const formOutcome = await requestMcpFormElicitation(params.elicitInput, {
            agentId,
            targetSlug,
            toolName,
            args: toolArgs,
            argsHash,
            matchedRuleId: evaluation.matched_rule_id,
            summary: evaluation.stepup_context?.summary,
          });
          if (formOutcome.status === "approved") {
            localApproved = true;
          } else if (formOutcome.status === "denied" || formOutcome.status === "cancelled") {
            localDenialReason = formOutcome.reason;
          } else if (canUseOsDialog) {
            const osOutcome = await requestOsStepupApproval({
              agentId,
              targetSlug,
              toolName,
              args: toolArgs,
              argsHash,
              matchedRuleId: evaluation.matched_rule_id,
              summary: evaluation.stepup_context?.summary,
              timeoutSeconds: Math.max(30, this.stepupWaitSeconds),
            });
            if (osOutcome.status === "approved") {
              localApproved = true;
            } else {
              localDenialCode =
                osOutcome.status === "unavailable" ? "stepup_unavailable" : "stepup_denied";
              localDenialReason = osOutcome.reason;
            }
          }
        } else if (canUseOsDialog) {
          const osOutcome = await requestOsStepupApproval({
            agentId,
            targetSlug,
            toolName,
            args: toolArgs,
            argsHash,
            matchedRuleId: evaluation.matched_rule_id,
            summary: evaluation.stepup_context?.summary,
            timeoutSeconds: Math.max(30, this.stepupWaitSeconds),
          });
          if (osOutcome.status === "approved") {
            localApproved = true;
          } else {
            localDenialCode =
              osOutcome.status === "unavailable" ? "stepup_unavailable" : "stepup_denied";
            localDenialReason = osOutcome.reason;
          }
        } else {
          localDenialCode = "stepup_unavailable";
          localDenialReason =
            "Step-up approval required, but no Control Plane, MCP elicitation, or local OS approval dialog is enabled (fail-closed).";
        }

        if (localApproved) {
          stepupTokenSignal = {
            present: true,
            valid: true,
            callerSub,
            agentId,
            targetSlug,
            tools: [toolName],
            argsHash,
          };
          evaluation = this.applyModeDAttribution(
            evaluatePolicy({
              snapshot: evalSnapshot,
              callerSub,
              callerScopes,
              targetSlug,
              requestedTool: toolName,
              requestedToolArguments: toolArgs,
              argsHash,
              modeAAgentId,
              agentToken: agentTokenSignal,
              modeDToken,
              stepupToken: stepupTokenSignal,
            }),
            params.inboundIdentity,
          );
        } else {
          const reasonMsg =
            localDenialReason ??
            "Step-up approval denied or unavailable (fail-closed).";
          this.auditBatcher.enqueue({ result: evaluation, targetSlug, requestedTool: toolName });
          this.circuitBreaker.recordOutcome(agentId, {
            isWrite,
            decision: "deny",
            maxConsecutiveDenies: rateLimits.max_consecutive_denies,
          });
          return textResult(
            {
              error: localDenialCode,
              reason: reasonMsg,
              message: reasonMsg,
              decision_id: evaluation.decision_id,
              matched_rule_id: evaluation.matched_rule_id ?? null,
            },
            true,
          );
        }
      }
    }

    const isShadowWouldDeny = isEvaluatePolicyShadowMonitorAllow(evaluation);

    if (isShadowWouldDeny) {
      const reasonText = extractEvaluationReason(evaluation, snapshot, targetSlug, toolName);
      const effectiveShadowReasonCode =
        evaluation.shadow_reason_code ?? evaluation.reason_code;
      process.stderr.write(
        JSON.stringify({
          scope: "agentregistrar.router",
          event: "shadow_monitor_would_deny",
          mode: "monitor",
          would_deny: true,
          agent_id: agentId,
          target_slug: targetSlug,
          tool: toolName,
          reason_code: effectiveShadowReasonCode,
          shadow_reason_code: evaluation.shadow_reason_code ?? null,
          reason: reasonText,
          matched_rule_id: evaluation.matched_rule_id ?? null,
          decision_id: evaluation.decision_id,
        }) + "\n",
      );
      this.auditBatcher.enqueue({ result: evaluation, targetSlug, requestedTool: toolName });
      this.circuitBreaker.recordOutcome(agentId, {
        isWrite,
        decision: "allow",
        maxConsecutiveDenies: rateLimits.max_consecutive_denies,
      });
      const upstreamResult = await this.upstream.callTool(
        targetSlug,
        toolName,
        toolArgs,
        agentId,
      );
      return upstreamResult as RouterCallToolResult;
    }

    this.auditBatcher.enqueue({ result: evaluation, targetSlug, requestedTool: toolName });
    this.circuitBreaker.recordOutcome(agentId, {
      isWrite,
      decision: evaluation.decision,
      maxConsecutiveDenies: rateLimits.max_consecutive_denies,
    });

    if (evaluation.decision === "deny") {
      const reasonText = extractEvaluationReason(evaluation, snapshot, targetSlug, toolName);
      return textResult(
        {
          error: evaluation.reason_code,
          reason: reasonText,
          message: reasonText,
          decision_id: evaluation.decision_id,
          matched_rule_id: evaluation.matched_rule_id ?? null,
          sql_inspection: evaluation.sql_inspection ?? null,
        },
        true,
      );
    }

    try {
      const upstreamResult = await this.upstream.callTool(
        targetSlug,
        toolName,
        toolArgs,
        agentId,
      );
      return upstreamResult as RouterCallToolResult;
    } catch (err) {
      if (err instanceof UpstreamReauthRequiredError) {
        return textResult(
          {
            error: "upstream_reauth_required",
            reason: err.message,
            message: err.message,
            target_slug: targetSlug,
          },
          true,
        );
      }
      if (err instanceof WagAuthError) {
        return textResult(
          {
            error: err.code,
            reason: err.message,
            message: err.message,
            target_slug: targetSlug,
          },
          true,
        );
      }
      throw err;
    }
  }

  async listResources(options: {
    targetSlug?: string;
    cursor?: string;
    agentId?: string;
    agentToken?: string | null;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
  } = {}): Promise<{
    resources: Array<Record<string, unknown>>;
  }> {
    if (!this.upstream.listResources) return { resources: [] };
    const slugs = options.targetSlug ? [options.targetSlug] : this.upstream.getTargetSlugs();
    const all: Array<Record<string, unknown>> = [];
    await Promise.all(
      slugs.map(async (slug) => {
        const auth = await this.authorizeNonToolTargetAccess({
          targetSlug: slug,
          method: "resources/list",
          agentId: options.agentId,
          agentToken: options.agentToken,
          inboundIdentity: options.inboundIdentity,
        });
        if (!auth.allowed) {
          return;
        }
        try {
          const res = await withTimeout(
            this.upstream.listResources!(slug, options.cursor, auth.effectiveAgentId),
            TARGET_LIST_TIMEOUT_MS,
            `resources/list (${slug})`,
          );
          for (const item of res.resources) {
            if (typeof item.uri === "string") {
              this.resourceTargetMap.set(item.uri, slug);
            }
            all.push(item);
          }
        } catch {
          // Upstream does not implement resources/list or is temporarily unavailable.
        }
      }),
    );
    return { resources: all };
  }

  async listResourceTemplates(options: {
    targetSlug?: string;
    cursor?: string;
    agentId?: string;
    agentToken?: string | null;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
  } = {}): Promise<{
    resourceTemplates: Array<Record<string, unknown>>;
  }> {
    if (!this.upstream.listResourceTemplates) return { resourceTemplates: [] };
    const slugs = options.targetSlug ? [options.targetSlug] : this.upstream.getTargetSlugs();
    const all: Array<Record<string, unknown>> = [];
    await Promise.all(
      slugs.map(async (slug) => {
        const auth = await this.authorizeNonToolTargetAccess({
          targetSlug: slug,
          method: "resources/templates/list",
          agentId: options.agentId,
          agentToken: options.agentToken,
          inboundIdentity: options.inboundIdentity,
        });
        if (!auth.allowed) {
          return;
        }
        try {
          const res = await withTimeout(
            this.upstream.listResourceTemplates!(slug, options.cursor, auth.effectiveAgentId),
            TARGET_LIST_TIMEOUT_MS,
            `resources/templates/list (${slug})`,
          );
          all.push(...res.resourceTemplates);
        } catch {
          // Upstream does not implement resources/templates/list.
        }
      }),
    );
    return { resourceTemplates: all };
  }

  async readResource(params: {
    uri: string;
    targetSlug?: string;
    agentId?: string;
    agentToken?: string | null;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
  }): Promise<{ contents: Array<Record<string, unknown>> }> {
    if (!this.upstream.readResource) {
      throw new Error("Upstream resource reading is not supported.");
    }
    const mappedSlug = params.targetSlug ?? this.resourceTargetMap.get(params.uri);
    if (mappedSlug) {
      const auth = await this.authorizeNonToolTargetAccess({
        targetSlug: mappedSlug,
        method: "resources/read",
        agentId: params.agentId,
        agentToken: params.agentToken,
        inboundIdentity: params.inboundIdentity,
      });
      if (!auth.allowed) {
        throw new Error(
          `Forbidden: resource access denied on target '${mappedSlug}' (${auth.evaluation.reason_code}).`,
        );
      }
      return this.upstream.readResource(mappedSlug, params.uri, auth.effectiveAgentId);
    }
    const slugs = this.upstream.getTargetSlugs();
    let authorizedCount = 0;
    let lastDenyCode = "access_denied";
    for (const slug of slugs) {
      const auth = await this.authorizeNonToolTargetAccess({
        targetSlug: slug,
        method: "resources/read",
        agentId: params.agentId,
        agentToken: params.agentToken,
        inboundIdentity: params.inboundIdentity,
      });
      if (!auth.allowed) {
        lastDenyCode = auth.evaluation.reason_code;
        continue;
      }
      authorizedCount += 1;
      try {
        const res = await this.upstream.readResource(slug, params.uri, auth.effectiveAgentId);
        this.resourceTargetMap.set(params.uri, slug);
        return res;
      } catch {
        // Try next authorized upstream target.
      }
    }
    if (authorizedCount === 0) {
      throw new Error(`Forbidden: resource access denied (${lastDenyCode}).`);
    }
    throw new Error("Resource not found on any authorized MCP target: " + params.uri);
  }

  async listPrompts(options: {
    targetSlug?: string;
    prefixPrompts?: boolean;
    cursor?: string;
    agentId?: string;
    agentToken?: string | null;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
  } = {}): Promise<{ prompts: Array<Record<string, unknown>> }> {
    if (!this.upstream.listPrompts) return { prompts: [] };
    const slugs = options.targetSlug ? [options.targetSlug] : this.upstream.getTargetSlugs();
    const usePrefix =
      options.prefixPrompts !== undefined
        ? options.prefixPrompts
        : !options.targetSlug && slugs.length > 1;
    const all: Array<Record<string, unknown>> = [];
    await Promise.all(
      slugs.map(async (slug) => {
        const auth = await this.authorizeNonToolTargetAccess({
          targetSlug: slug,
          method: "prompts/list",
          agentId: options.agentId,
          agentToken: options.agentToken,
          inboundIdentity: options.inboundIdentity,
        });
        if (!auth.allowed) {
          return;
        }
        try {
          const res = await withTimeout(
            this.upstream.listPrompts!(slug, options.cursor, auth.effectiveAgentId),
            TARGET_LIST_TIMEOUT_MS,
            `prompts/list (${slug})`,
          );
          for (const prompt of res.prompts) {
            const rawName = typeof prompt.name === "string" ? prompt.name : "";
            if (!rawName) continue;
            const exposedName = usePrefix ? slug + "__" + rawName : rawName;
            this.exposedPromptMap.set(exposedName, { targetSlug: slug, promptName: rawName });
            all.push(exposedName === rawName ? prompt : { ...prompt, name: exposedName });
          }
        } catch {
          // Upstream does not implement prompts/list.
        }
      }),
    );
    return { prompts: all };
  }

  async getPrompt(params: {
    name: string;
    arguments?: Record<string, string>;
    targetSlug?: string;
    agentId?: string;
    agentToken?: string | null;
    inboundIdentity?: VerifiedInboundWagIdentity | null;
  }): Promise<{ description?: string; messages: Array<Record<string, unknown>> }> {
    if (!this.upstream.getPrompt) {
      throw new Error("Upstream prompt retrieval is not supported.");
    }
    let resolvedSlug: string | null = null;
    let resolvedName: string = params.name;

    if (params.targetSlug) {
      resolvedSlug = params.targetSlug;
      const prefix = params.targetSlug + "__";
      resolvedName = params.name.startsWith(prefix)
        ? params.name.slice(prefix.length)
        : params.name;
    } else {
      const mapped = this.exposedPromptMap.get(params.name);
      if (mapped) {
        resolvedSlug = mapped.targetSlug;
        resolvedName = mapped.promptName;
      } else {
        const sep = params.name.indexOf("__");
        if (sep > 0) {
          const maybeSlug = params.name.slice(0, sep);
          const maybeName = params.name.slice(sep + 2);
          if (this.upstream.getTargetSlugs().includes(maybeSlug) && maybeName) {
            resolvedSlug = maybeSlug;
            resolvedName = maybeName;
          }
        }
        if (!resolvedSlug) {
          const slugs = this.upstream.getTargetSlugs();
          if (slugs.length === 1 && slugs[0]) {
            resolvedSlug = slugs[0];
          }
        }
      }
    }

    if (!resolvedSlug) {
      throw new Error("Could not map prompt '" + params.name + "' to an active MCP target.");
    }

    const auth = await this.authorizeNonToolTargetAccess({
      targetSlug: resolvedSlug,
      method: "prompts/get",
      agentId: params.agentId,
      agentToken: params.agentToken,
      inboundIdentity: params.inboundIdentity,
    });
    if (!auth.allowed) {
      throw new Error(
        `Forbidden: prompt access denied on target '${resolvedSlug}' (${auth.evaluation.reason_code}).`,
      );
    }

    return this.upstream.getPrompt(
      resolvedSlug,
      resolvedName,
      params.arguments,
      auth.effectiveAgentId,
    );
  }
}
