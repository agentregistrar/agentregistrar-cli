import type {
  PdpAccessMode,
  PdpSqlInspectionResult,
  SqlDialect,
  ToolCapabilityKind,
} from "@agentregistrar/shared";
import type { PolicyMode } from "../policy-packs/index.js";

export type HookClientKind = "claude-code" | "cursor" | "codex";
export type HookClientOption = HookClientKind | "auto";
export type HookInstallClientOption = HookClientKind | "all";

export interface NormalizedHookInput {
  client: HookClientKind;
  eventName: string;
  toolName: string;
  command: string | null;
  cwd: string;
  isShellTool: boolean;
}

export interface VirtualToolCall {
  /** Virtual MCP target slug (e.g. "postgres", "clickhouse", "mysql", "sqlite", "github", "git", "aws", "kubectl", "terraform", "railway", "shell"). */
  targetSlug: string;
  /** Virtual MCP tool name (e.g. "query", "run_query", "git_push", "gh_repo_delete"). */
  toolName: string;
  /** Access classification for PDP evaluation. */
  accessClass: PdpAccessMode;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  capabilityKind: ToolCapabilityKind;
  sqlArgPath: string | null;
  databaseArgPath: string | null;
  sqlDialect?: SqlDialect;
  /** Structured arguments extracted from the CLI invocation. */
  args: Record<string, unknown>;
  /** Original CLI binary name. */
  binary: string;
  /** Baseline security action when no explicit `.agentregistrar.yaml` rule overrides it. */
  baselineAction: "allow" | "deny" | "stepup";
  /** Reason code if blocked by baseline guardrails. */
  baselineReasonCode?: string;
  /** Human-readable explanation of why this call is high-risk. */
  summary: string;
}

export interface HookSegmentEvaluation {
  target_slug: string;
  tool_name: string;
  binary: string;
  decision: "allow" | "deny" | "stepup";
  reason_code: string;
  summary: string;
  matched_rule_id: string | null;
  monitor_would_deny: boolean;
  shadow_reason_code: string | null;
  sql_inspection: PdpSqlInspectionResult | null;
}

export interface HookVerdict {
  decision: "allow" | "deny" | "stepup";
  effective_mode: PolicyMode;
  reason_code: string;
  message: string;
  policy_file: string | null;
  monitor_would_deny: boolean;
  shadow_reason_code: string | null;
  matched_rule_id: string | null;
  fast_path: boolean;
  duration_ms: number;
  evaluations: HookSegmentEvaluation[];
}

export interface FormattedHookResponse {
  exitCode: number;
  stdout: string;
  stderr: string;
}
