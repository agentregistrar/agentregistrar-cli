import { appendFileSync, chmodSync, mkdirSync } from "node:fs";
import path from "node:path";
import { evaluatePolicy } from "@agentregistrar/broker-core/pdp/evaluate";
import { inspectSqlQuery } from "@agentregistrar/broker-core/pdp/sql-inspector";
import type {
  PdpSnapshotPayload,
  PdpSnapshotPolicyRule,
  PdpSnapshotTarget,
  PdpSqlInspectionResult,
} from "@agentregistrar/shared";
import {
  deterministicPolicyUuid,
  discoverLocalPolicyFile,
  loadLocalPolicyFile,
  synthesizeLocalSnapshot,
  type ResolvedLocalPolicy,
} from "../local-policy.js";
import { getAgentRegistrarHomeDir } from "../local-store.js";
import type { PolicyMode } from "../policy-packs/index.js";
import { extractVirtualToolCalls } from "./command-extractors.js";
import { parseShellCommand } from "./shell-parser.js";
import type {
  HookClientKind,
  HookSegmentEvaluation,
  HookVerdict,
  VirtualToolCall,
} from "./types.js";

export interface EvaluateShellHookOptions {
  command: string;
  cwd?: string;
  policyPath?: string;
  modeOverride?: PolicyMode;
  client?: HookClientKind;
  writeShadowAuditLog?: boolean;
}

function getHookAuditLogPath(): string {
  return path.join(getAgentRegistrarHomeDir(), "hook-audit.jsonl");
}

function appendShadowAuditEntry(entry: Record<string, unknown>): void {
  try {
    const filePath = getHookAuditLogPath();
    const dir = path.dirname(filePath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    appendFileSync(filePath, JSON.stringify(entry) + "\n", {
      encoding: "utf8",
      mode: 0o600,
    });
    try {
      chmodSync(filePath, 0o600);
    } catch {
      // Ignore on filesystems without POSIX chmod.
    }
  } catch {
    // Never fail-block a Shadow Mode allow because of an audit log write error.
  }
}

function buildSyntheticTargetsForCalls(
  calls: readonly VirtualToolCall[],
  existingTargets: readonly PdpSnapshotTarget[],
): PdpSnapshotTarget[] {
  const bySlug = new Map<string, PdpSnapshotTarget>();
  for (const target of existingTargets) {
    bySlug.set(target.slug, {
      ...target,
      tools: [...target.tools],
    });
  }

  for (const call of calls) {
    let target = bySlug.get(call.targetSlug);
    if (!target) {
      target = {
        id: deterministicPolicyUuid(`hook-target:${call.targetSlug}`),
        slug: call.targetSlug,
        name: call.targetSlug,
        catalog_version: 1,
        tools: [],
      };
      bySlug.set(call.targetSlug, target);
    }

    if (!target.tools.some((t) => t.tool_name === call.toolName)) {
      target.tools.push({
        tool_name: call.toolName,
        access_class: call.accessClass,
        read_only_hint: call.readOnlyHint,
        destructive_hint: call.destructiveHint,
        capability_kind: call.capabilityKind,
        ...(call.sqlArgPath ? { sql_arg_path: call.sqlArgPath } : {}),
        ...(call.databaseArgPath ? { database_arg_path: call.databaseArgPath } : {}),
      });
    }
  }

  return Array.from(bySlug.values());
}

function hasExplicitPolicyForTarget(
  policy: ResolvedLocalPolicy | null,
  targetSlug: string,
): boolean {
  if (!policy) return false;
  if (targetSlug in policy.raw.targets) return true;
  return policy.expandedRules.some(
    (r) => r.target_slug === targetSlug || r.target_slug === undefined || r.target_slug === null,
  );
}

function buildBaselineRulesForVirtualTargets(
  calls: readonly VirtualToolCall[],
  targets: readonly PdpSnapshotTarget[],
  policy: ResolvedLocalPolicy | null,
  effectiveMode: PolicyMode,
): PdpSnapshotPolicyRule[] {
  const targetIdBySlug = new Map(targets.map((t) => [t.slug, t.id]));
  const rules: PdpSnapshotPolicyRule[] = [];
  const addedSlugs = new Set<string>();

  for (const call of calls) {
    if (addedSlugs.has(call.targetSlug)) continue;
    if (hasExplicitPolicyForTarget(policy, call.targetSlug)) continue;
    addedSlugs.add(call.targetSlug);

    const targetId = targetIdBySlug.get(call.targetSlug) ?? null;
    const isSqlTarget = call.capabilityKind === "sql_query";

    const rule: Record<string, unknown> = {
      id: deterministicPolicyUuid(`hook-baseline:${call.targetSlug}`),
      scope_type: "org",
      team_id: null,
      agent_id: null,
      target_id: targetId,
      target_slug: call.targetSlug,
      max_access: "write",
      allowed_tools: null,
      denied_tools: [],
      denied_databases: [],
      stepup_tools: [],
      require_signed_agent_token: false,
      priority: 100,
      mode: effectiveMode,
      ...(isSqlTarget
        ? {
            sql_policy: {
              dialect: call.sqlDialect ?? "auto",
              allowed_statement_classes: ["read_only", "write"],
              stepup_statement_classes: [],
              denied_tables: [],
              denied_columns: [],
              require_where_on_write: true,
              on_ambiguous: "deny",
            },
          }
        : {}),
    };
    rules.push(rule as unknown as PdpSnapshotPolicyRule);
  }

  return rules;
}

function buildAugmentedSnapshot(
  calls: readonly VirtualToolCall[],
  policy: ResolvedLocalPolicy | null,
  effectiveMode: PolicyMode,
): { snapshot: PdpSnapshotPayload; agentId: string; scopes: string[] } {
  const base = synthesizeLocalSnapshot({
    policy,
    targets: policy?.targets ?? [],
    modeOverride: effectiveMode,
  });

  const mergedTargets = buildSyntheticTargetsForCalls(calls, base.targets);
  const baselineRules = buildBaselineRulesForVirtualTargets(
    calls,
    mergedTargets,
    policy,
    effectiveMode,
  );

  const scopes = Array.from(
    new Set([
      ...(base.agents[0]?.scopes ?? []),
      ...mergedTargets.flatMap((t) => [`${t.slug}:read`, `${t.slug}:write`]),
    ]),
  );

  // Allow write ceiling for targets without explicit org_ceiling override so
  // per-target SQL and baseline rules make the exact decision cleanly.
  const hasExplicitCeiling = Boolean(policy?.raw.org_ceiling?.default_max_access);
  const defaultMaxAccess = hasExplicitCeiling
    ? base.org.default_max_access
    : "write";

  const snapshot: PdpSnapshotPayload = {
    ...base,
    org: {
      ...base.org,
      default_max_access: defaultMaxAccess,
    },
    agents: base.agents.map((a) => ({ ...a, scopes })),
    targets: mergedTargets,
    policy_rules: [...base.policy_rules, ...baselineRules],
  };

  const agentId = base.agents[0]?.id ?? "agt_local";
  return { snapshot, agentId, scopes };
}

function evaluateSingleVirtualCall(params: {
  call: VirtualToolCall;
  snapshot: PdpSnapshotPayload;
  agentId: string;
  scopes: string[];
  policy: ResolvedLocalPolicy | null;
  effectiveMode: PolicyMode;
}): HookSegmentEvaluation {
  const { call, snapshot, agentId, scopes, policy, effectiveMode } = params;

  // Always inspect inline SQL with `@agentregistrar/broker-core/pdp`'s SQL inspector
  // when SQL is present so we have structured inspection metadata even on baseline hits.
  let directSqlInspection: PdpSqlInspectionResult | null = null;
  if (call.capabilityKind === "sql_query" && call.sqlArgPath) {
    const rawSql = call.args[call.sqlArgPath];
    if (typeof rawSql === "string" && rawSql.trim().length > 0) {
      const db =
        call.databaseArgPath && typeof call.args[call.databaseArgPath] === "string"
          ? (call.args[call.databaseArgPath] as string)
          : null;
      const inspected = inspectSqlQuery(rawSql, {
        defaultDatabase: db,
        dialect: call.sqlDialect ?? "auto",
      });
      directSqlInspection = {
        statement_class: inspected.statement_class,
        referenced_databases: inspected.referenced_databases,
        referenced_tables: inspected.referenced_tables,
        referenced_columns: inspected.referenced_columns,
        has_wildcard_select: inspected.has_wildcard_select,
        has_where_clause: inspected.has_where_clause,
        has_limit_clause: inspected.has_limit_clause,
        dialect: inspected.dialect,
      };
    }
  }

  // First check baseline fail-closed guardrails (e.g. `git push --force`, `gh repo delete`,
  // `psql \!`, `curl | sh`, `terraform destroy`).
  if (call.baselineAction !== "allow") {
    const reasonCode =
      call.baselineReasonCode ?? `${call.targetSlug}_destructive_blocked`;
    if (effectiveMode === "monitor") {
      return {
        target_slug: call.targetSlug,
        tool_name: call.toolName,
        binary: call.binary,
        decision: "allow",
        reason_code: "monitor_would_deny",
        summary: call.summary,
        matched_rule_id: `hook-baseline:${call.targetSlug}`,
        monitor_would_deny: true,
        shadow_reason_code: reasonCode,
        sql_inspection: directSqlInspection,
      };
    }
    return {
      target_slug: call.targetSlug,
      tool_name: call.toolName,
      binary: call.binary,
      decision: call.baselineAction,
      reason_code: reasonCode,
      summary: call.summary,
      matched_rule_id: `hook-baseline:${call.targetSlug}`,
      monitor_would_deny: false,
      shadow_reason_code: null,
      sql_inspection: directSqlInspection,
    };
  }

  // Run full PDP policy evaluation (`evaluatePolicy` runs `inspectSqlQuery`,
  // `sql_policy`, `argument_rules`, `denied_tools`, `denied_databases`, and Shadow Mode).
  const pdpResult = evaluatePolicy({
    snapshot,
    callerSub: "local-operator",
    callerScopes: scopes,
    targetSlug: call.targetSlug,
    requestedTool: call.toolName,
    requestedToolArguments: call.args,
    headerAgentId: agentId,
  });

  const sqlInspection = pdpResult.sql_inspection ?? directSqlInspection;

  // Map PDP decision into hook segment evaluation.
  if (pdpResult.decision === "allow") {
    return {
      target_slug: call.targetSlug,
      tool_name: call.toolName,
      binary: call.binary,
      decision: "allow",
      reason_code: pdpResult.reason_code,
      summary: pdpResult.monitor_would_deny
        ? `${call.summary} (Shadow Mode: would have blocked due to ${pdpResult.shadow_reason_code ?? pdpResult.reason_code})`
        : call.summary,
      matched_rule_id: pdpResult.matched_rule_id ?? null,
      monitor_would_deny: Boolean(pdpResult.monitor_would_deny),
      shadow_reason_code: pdpResult.shadow_reason_code ?? null,
      sql_inspection: sqlInspection,
    };
  }

  const isStepup =
    pdpResult.reason_code === "stepup_required" ||
    pdpResult.reason_code === "sql_stepup_required" ||
    Boolean(pdpResult.stepup_context);

  const rawDecision: "deny" | "stepup" = isStepup ? "stepup" : "deny";

  // Honor explicit `--mode monitor` or top-level `.agentregistrar.yaml` `mode: monitor`
  // even for baseline / ceiling denials.
  if (effectiveMode === "monitor") {
    return {
      target_slug: call.targetSlug,
      tool_name: call.toolName,
      binary: call.binary,
      decision: "allow",
      reason_code: "monitor_would_deny",
      summary: `${call.summary} (Shadow Mode: would have blocked due to ${pdpResult.reason_code})`,
      matched_rule_id: pdpResult.matched_rule_id ?? null,
      monitor_would_deny: true,
      shadow_reason_code: pdpResult.reason_code,
      sql_inspection: sqlInspection,
    };
  }

  const detail = buildBlockMessage(call, pdpResult.reason_code, sqlInspection, Boolean(policy));
  return {
    target_slug: call.targetSlug,
    tool_name: call.toolName,
    binary: call.binary,
    decision: rawDecision,
    reason_code: pdpResult.reason_code,
    summary: detail,
    matched_rule_id: pdpResult.matched_rule_id ?? null,
    monitor_would_deny: false,
    shadow_reason_code: null,
    sql_inspection: sqlInspection,
  };
}

function buildBlockMessage(
  call: VirtualToolCall,
  reasonCode: string,
  sql: PdpSqlInspectionResult | null,
  hasPolicy: boolean,
): string {
  if (sql) {
    const parts: string[] = [`${call.binary} SQL blocked (${sql.statement_class})`];
    if (sql.referenced_tables.length > 0) {
      parts.push(`tables=[${sql.referenced_tables.join(", ")}]`);
    }
    if (reasonCode === "sql_where_required") {
      parts.push("missing WHERE clause on write");
    }
    if (reasonCode === "sql_limit_required") {
      parts.push("missing LIMIT clause on SELECT");
    }
    if (reasonCode === "sql_denied_column") {
      parts.push("denied sensitive column referenced");
    }
    return parts.join("; ");
  }
  return (
    call.summary +
    (hasPolicy
      ? ` (blocked by policy rule: ${reasonCode})`
      : ` (blocked by default guardrail: ${reasonCode})`)
  );
}

/**
 * Evaluates a shell command string through the pure-TS shell parser, high-risk
 * CLI extractor, SQL inspector, and Agent Registrar PDP engine.
 *
 * Fast-path: commands without guarded binaries return `allow` in <2 ms without
 * loading YAML or building a PDP snapshot.
 */
export async function evaluateShellHookCommand(
  options: EvaluateShellHookOptions,
): Promise<HookVerdict> {
  const startNs = process.hrtime.bigint();
  const elapsedMs = (): number =>
    Number(process.hrtime.bigint() - startNs) / 1_000_000;

  const parsed = parseShellCommand(options.command);
  const virtualCalls = extractVirtualToolCalls(parsed);

  if (virtualCalls.length === 0) {
    return {
      decision: "allow",
      effective_mode: options.modeOverride ?? "enforce",
      reason_code: "fast_path_unguarded_command",
      message: "No guarded high-risk CLI commands detected.",
      policy_file: null,
      monitor_would_deny: false,
      shadow_reason_code: null,
      matched_rule_id: null,
      fast_path: true,
      duration_ms: Number(elapsedMs().toFixed(2)),
      evaluations: [],
    };
  }

  // Load `.agentregistrar.yaml` only when guarded commands are present.
  const policyFilePath =
    options.policyPath ?? discoverLocalPolicyFile(options.cwd ?? process.cwd());
  let policy: ResolvedLocalPolicy | null = null;
  if (policyFilePath) {
    policy = await loadLocalPolicyFile(policyFilePath);
  }

  const effectiveMode: PolicyMode =
    options.modeOverride ?? policy?.mode ?? "enforce";

  const { snapshot, agentId, scopes } = buildAugmentedSnapshot(
    virtualCalls,
    policy,
    effectiveMode,
  );

  const evaluations: HookSegmentEvaluation[] = [];
  for (const call of virtualCalls) {
    evaluations.push(
      evaluateSingleVirtualCall({
        call,
        snapshot,
        agentId,
        scopes,
        policy,
        effectiveMode,
      }),
    );
  }

  // Strict monotonic aggregation across pipeline segments: deny > stepup > allow.
  const firstDeny = evaluations.find((e) => e.decision === "deny");
  const firstStepup = evaluations.find((e) => e.decision === "stepup");
  const firstShadow = evaluations.find((e) => e.monitor_would_deny);

  const winning = firstDeny ?? firstStepup ?? firstShadow ?? evaluations[0]!;
  const finalDecision: "allow" | "deny" | "stepup" = firstDeny
    ? "deny"
    : firstStepup
      ? "stepup"
      : "allow";

  const verdict: HookVerdict = {
    decision: finalDecision,
    effective_mode: effectiveMode,
    reason_code: winning.reason_code,
    message: winning.summary,
    policy_file: policy?.filePath ?? null,
    monitor_would_deny: Boolean(firstShadow && finalDecision === "allow"),
    shadow_reason_code: firstShadow?.shadow_reason_code ?? null,
    matched_rule_id: winning.matched_rule_id,
    fast_path: false,
    duration_ms: Number(elapsedMs().toFixed(2)),
    evaluations,
  };

  if (
    verdict.monitor_would_deny &&
    options.writeShadowAuditLog !== false
  ) {
    appendShadowAuditEntry({
      timestamp: new Date().toISOString(),
      client: options.client ?? "claude-code",
      virtual_target: firstShadow!.target_slug,
      virtual_tool: firstShadow!.tool_name,
      binary: firstShadow!.binary,
      decision: "allow",
      monitor_would_deny: true,
      reason_code: "monitor_would_deny",
      shadow_reason_code: firstShadow!.shadow_reason_code,
      matched_rule_id: firstShadow!.matched_rule_id,
      policy_file: verdict.policy_file,
      sql_inspection: firstShadow!.sql_inspection,
    });
  }

  return verdict;
}
