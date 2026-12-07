import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import YAML from "yaml";
import { z } from "zod";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  parseCsvList,
  printJson,
  renderTable,
  requireConfirmation,
} from "../output.js";
import {
  FlexibleArgumentRuleSchema,
  FlexibleRateLimitsSchema,
  FlexibleSqlPolicySchema,
  PolicyModeSchema,
  type FlexibleArgumentRule,
  type FlexibleRateLimits,
  type FlexibleSqlPolicy,
  type PolicyMode,
} from "../policy-packs/index.js";

const DeclarativeRuleSchema = z.object({
  id: z.string().uuid().optional(),
  scope_type: z.enum(["org", "team", "agent"]),
  team_id: z.string().uuid().nullable().optional(),
  agent_id: z.string().min(1).nullable().optional(),
  target_id: z.string().uuid().nullable().optional(),
  mode: PolicyModeSchema.default("enforce"),
  max_access: z.enum(["read", "write"]).default("read"),
  allowed_tools: z.array(z.string()).nullable().optional(),
  denied_tools: z.array(z.string()).default([]),
  denied_databases: z.array(z.string()).default([]),
  stepup_tools: z.array(z.string()).default([]),
  require_signed_agent_token: z.boolean().default(false),
  priority: z.number().int().min(0).max(10000).default(100),
  enabled: z.boolean().default(true),
  sql_policy: FlexibleSqlPolicySchema.nullable().optional(),
  argument_rules: z.array(FlexibleArgumentRuleSchema).nullable().optional(),
  rate_limits: FlexibleRateLimitsSchema.nullable().optional(),
});

const DeclarativePolicyFileSchema = z.object({
  version: z.literal(1).default(1),
  org_ceiling: z
    .object({
      default_max_access: z.enum(["read", "write"]).optional(),
      denied_tools: z.array(z.string()).optional(),
      denied_databases: z.array(z.string()).optional(),
      stepup_tools: z.array(z.string()).optional(),
      sql_policy: FlexibleSqlPolicySchema.nullable().optional(),
      argument_rules: z.array(FlexibleArgumentRuleSchema).nullable().optional(),
      rate_limits: FlexibleRateLimitsSchema.nullable().optional(),
    })
    .optional(),
  policy_rules: z.array(DeclarativeRuleSchema).default([]),
});

interface LivePolicyRule {
  id: string;
  scope_type: "org" | "team" | "agent";
  team_id: string | null;
  agent_id: string | null;
  target_id: string | null;
  mode?: PolicyMode;
  max_access: "read" | "write";
  allowed_tools: string[] | null;
  denied_tools: string[];
  denied_databases: string[];
  stepup_tools: string[];
  require_signed_agent_token: boolean;
  priority: number;
  enabled: boolean;
  sql_policy?: FlexibleSqlPolicy | null;
  argument_rules?: FlexibleArgumentRule[] | null;
  rate_limits?: FlexibleRateLimits | null;
}

interface LiveOrg {
  id: string;
  slug: string;
  default_max_access: "read" | "write";
  denied_tools: string[];
  denied_databases: string[];
  stepup_tools: string[];
  sql_policy?: FlexibleSqlPolicy | null;
  argument_rules?: FlexibleArgumentRule[] | null;
  rate_limits?: FlexibleRateLimits | null;
}

function printPoliciesHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar policies list
  agentregistrar policies set [options]
  agentregistrar policies delete <ruleId> [--dry-run] [--yes]
  agentregistrar policies explain --agent <id> --target <slug> [--tool <name>] [options]
  agentregistrar policies export [--format yaml|json] [--out <file>]
  agentregistrar policies diff --file <path>
  agentregistrar policies apply --file <path> [--prune] [--dry-run] [--yes]

Options (set):
  --id <uuid>                     Existing rule ID to update
  --scope <org|team|agent>        Rule scope (required)
  --team-id <uuid>                Required when --scope team
  --agent-id <agt_...>            Required when --scope agent
  --target-id <uuid>              Optional MCP target UUID
  --mode <enforce|monitor>        Enforcement mode (default: enforce; monitor = shadow mode)
  --max-access <read|write>       Access limit (default: read)
  --allowed-tools <csv>           Optional tool allowlist
  --denied-tools <csv>            Denied tool names
  --denied-databases <csv>        Denied database IDs
  --stepup-tools <csv>            Step-up approval tool names
  --sql-policy <json>             Optional JSON sql_policy object (dialect, guards, tables, columns)
  --argument-rules <json>         Optional JSON array of argument_rules
  --rate-limits <json>            Optional JSON rate_limits object
  --require-signed-agent-token    Require X-Agent-Token
  --priority <n>                  Rule priority (0-10000, default: 100)
  --enabled <true|false>          Enable/disable rule (default: true)
  --dry-run                       Preview without mutating

Options (explain):
  --agent <agt_...>               Agent ID (required)
  --target <slug>                 MCP target slug (required)
  --tool <name>                   Optional tool name
  --sql <query>                   Optional SQL query argument (shorthand for --args '{"sql":"..."}')
  --args <json>                   Optional JSON object of tool arguments to evaluate
  --caller-sub <sub>              Optional simulated caller_sub
  --caller-scopes <csv>           Optional simulated caller scopes
  --signed-token                  Simulate valid X-Agent-Token
  --stepup-approved               Simulate valid X-Stepup-Token
`);
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        out[key] = canonicalizeValue(v);
      }
    }
    return out;
  }
  return value;
}

function normalizeSqlPolicy(
  policy: FlexibleSqlPolicy | null | undefined,
): Record<string, unknown> | null {
  if (!policy) return null;
  return canonicalizeValue({
    ...(policy.dialect ? { dialect: policy.dialect } : {}),
    ...(policy.allowed_statement_classes
      ? { allowed_statement_classes: [...policy.allowed_statement_classes].sort() }
      : {}),
    ...(policy.stepup_statement_classes
      ? { stepup_statement_classes: [...policy.stepup_statement_classes].sort() }
      : {}),
    ...(policy.allowed_databases !== undefined
      ? {
          allowed_databases: policy.allowed_databases
            ? [...policy.allowed_databases].sort()
            : null,
        }
      : {}),
    ...(policy.denied_databases
      ? { denied_databases: [...policy.denied_databases].sort() }
      : {}),
    ...(policy.allowed_tables !== undefined
      ? {
          allowed_tables: policy.allowed_tables
            ? [...policy.allowed_tables].sort()
            : null,
        }
      : {}),
    ...(policy.denied_tables ? { denied_tables: [...policy.denied_tables].sort() } : {}),
    ...(policy.stepup_tables ? { stepup_tables: [...policy.stepup_tables].sort() } : {}),
    ...(policy.require_where_on_write !== undefined
      ? { require_where_on_write: policy.require_where_on_write }
      : {}),
    ...(policy.require_limit_on_select !== undefined
      ? { require_limit_on_select: policy.require_limit_on_select }
      : {}),
    ...(policy.denied_columns
      ? { denied_columns: [...policy.denied_columns].sort() }
      : {}),
    ...(policy.allow_multi_statement !== undefined
      ? { allow_multi_statement: policy.allow_multi_statement }
      : {}),
    ...(policy.on_ambiguous ? { on_ambiguous: policy.on_ambiguous } : {}),
  }) as Record<string, unknown>;
}

function stableRuleComparable(rule: {
  scope_type: "org" | "team" | "agent";
  team_id?: string | null;
  agent_id?: string | null;
  target_id?: string | null;
  mode?: PolicyMode;
  max_access: "read" | "write";
  allowed_tools?: string[] | null;
  denied_tools: string[];
  denied_databases: string[];
  stepup_tools: string[];
  require_signed_agent_token: boolean;
  priority: number;
  enabled: boolean;
  sql_policy?: FlexibleSqlPolicy | null;
  argument_rules?: FlexibleArgumentRule[] | null;
  rate_limits?: FlexibleRateLimits | null;
}) {
  return {
    scope_type: rule.scope_type,
    team_id: rule.team_id ?? null,
    agent_id: rule.agent_id ?? null,
    target_id: rule.target_id ?? null,
    mode: rule.mode ?? "enforce",
    max_access: rule.max_access,
    allowed_tools: rule.allowed_tools ? [...rule.allowed_tools].sort() : null,
    denied_tools: [...rule.denied_tools].sort(),
    denied_databases: [...rule.denied_databases].sort(),
    stepup_tools: [...rule.stepup_tools].sort(),
    require_signed_agent_token: rule.require_signed_agent_token,
    priority: rule.priority,
    enabled: rule.enabled,
    sql_policy: normalizeSqlPolicy(rule.sql_policy),
    argument_rules:
      rule.argument_rules && rule.argument_rules.length > 0
        ? canonicalizeValue(rule.argument_rules)
        : null,
    rate_limits: rule.rate_limits ? canonicalizeValue(rule.rate_limits) : null,
  };
}

function loadDeclarativeFile(filePath: string) {
  let raw: string;
  try {
    raw = readFileSync(filePath, "utf8");
  } catch (error) {
    throw new CliError(
      EXIT_USAGE,
      "file_read_error",
      `Could not read policy file '${filePath}': ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = filePath.endsWith(".json")
      ? JSON.parse(raw)
      : YAML.parse(raw);
  } catch (error) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_policy_file",
      `Failed to parse '${filePath}': ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  const validated = DeclarativePolicyFileSchema.safeParse(parsedRaw);
  if (!validated.success) {
    const issue = validated.error.issues[0];
    throw new CliError(
      EXIT_USAGE,
      "invalid_policy_file",
      `${issue?.path.join(".") || "root"}: ${issue?.message ?? "Invalid policy file."}`,
    );
  }
  return validated.data;
}

function parseJsonFlag<T>(raw: string | undefined, flagName: string, schema: z.ZodType<T>): T | undefined {
  if (!raw?.trim()) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_json",
      `Invalid JSON for ${flagName}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const validated = schema.safeParse(parsed);
  if (!validated.success) {
    const issue = validated.error.issues[0];
    throw new CliError(
      EXIT_USAGE,
      "invalid_arguments",
      `Invalid ${flagName} (${issue?.path.join(".") || "root"}): ${issue?.message ?? "schema error"}`,
    );
  }
  return validated.data;
}

function computePolicyDiff(params: {
  desired: z.infer<typeof DeclarativePolicyFileSchema>;
  liveOrg: LiveOrg;
  liveRules: LivePolicyRule[];
  prune: boolean;
}) {
  const ceilingPatch: Record<string, unknown> = {};
  if (params.desired.org_ceiling) {
    const c = params.desired.org_ceiling;
    if (
      c.default_max_access !== undefined &&
      c.default_max_access !== params.liveOrg.default_max_access
    ) {
      ceilingPatch.default_max_access = c.default_max_access;
    }
    if (
      c.denied_tools !== undefined &&
      JSON.stringify([...c.denied_tools].sort()) !==
        JSON.stringify([...params.liveOrg.denied_tools].sort())
    ) {
      ceilingPatch.denied_tools = c.denied_tools;
    }
    if (
      c.denied_databases !== undefined &&
      JSON.stringify([...c.denied_databases].sort()) !==
        JSON.stringify([...params.liveOrg.denied_databases].sort())
    ) {
      ceilingPatch.denied_databases = c.denied_databases;
    }
    if (
      c.stepup_tools !== undefined &&
      JSON.stringify([...c.stepup_tools].sort()) !==
        JSON.stringify([...params.liveOrg.stepup_tools].sort())
    ) {
      ceilingPatch.stepup_tools = c.stepup_tools;
    }
    if (
      c.sql_policy !== undefined &&
      JSON.stringify(normalizeSqlPolicy(c.sql_policy)) !==
        JSON.stringify(normalizeSqlPolicy(params.liveOrg.sql_policy))
    ) {
      ceilingPatch.sql_policy = c.sql_policy;
    }
    if (
      c.argument_rules !== undefined &&
      JSON.stringify(canonicalizeValue(c.argument_rules ?? [])) !==
        JSON.stringify(canonicalizeValue(params.liveOrg.argument_rules ?? []))
    ) {
      ceilingPatch.argument_rules = c.argument_rules;
    }
    if (
      c.rate_limits !== undefined &&
      JSON.stringify(canonicalizeValue(c.rate_limits ?? null)) !==
        JSON.stringify(canonicalizeValue(params.liveOrg.rate_limits ?? null))
    ) {
      ceilingPatch.rate_limits = c.rate_limits;
    }
  }

  const liveById = new Map(params.liveRules.map((r) => [r.id, r]));
  const matchedLiveIds = new Set<string>();
  const toCreate: Array<z.infer<typeof DeclarativeRuleSchema>> = [];
  const toUpdate: Array<z.infer<typeof DeclarativeRuleSchema>> = [];

  for (const desiredRule of params.desired.policy_rules) {
    if (desiredRule.id && liveById.has(desiredRule.id)) {
      matchedLiveIds.add(desiredRule.id);
      const liveRule = liveById.get(desiredRule.id)!;
      if (
        JSON.stringify(stableRuleComparable(desiredRule)) !==
        JSON.stringify(stableRuleComparable(liveRule))
      ) {
        toUpdate.push(desiredRule);
      }
    } else {
      toCreate.push(desiredRule);
    }
  }

  const toDelete = params.prune
    ? params.liveRules.filter((r) => !matchedLiveIds.has(r.id))
    : [];

  return {
    has_changes:
      Object.keys(ceilingPatch).length > 0 ||
      toCreate.length > 0 ||
      toUpdate.length > 0 ||
      toDelete.length > 0,
    ceiling_patch: Object.keys(ceilingPatch).length > 0 ? ceilingPatch : null,
    rules_to_create: toCreate,
    rules_to_update: toUpdate,
    rules_to_delete: toDelete.map((r) => r.id),
  };
}

export async function runPoliciesCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printPoliciesHelp();
    return EXIT_OK;
  }
  const rest = argv.slice(1);

  if (sub === "list") {
    const parsed = parseArgs({
      args: rest,
      options: {
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printPoliciesHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.get<{ policies: LivePolicyRule[] }>(
      "/api/org/v1/policies",
    );
    if (json) {
      printJson(res);
    } else if (res.policies.length === 0) {
      process.stdout.write("No policy rules found.\n");
    } else {
      process.stdout.write(
        `${renderTable(
          ["ID", "SCOPE", "MODE", "MAX_ACCESS", "GUARDS", "PRIORITY", "ENABLED", "TARGET_ID"],
          res.policies.map((p) => {
            const guards: string[] = [];
            if (p.sql_policy) {
              guards.push("sql" + (p.sql_policy.dialect ? `:${p.sql_policy.dialect}` : ""));
            }
            if (p.argument_rules && p.argument_rules.length > 0) {
              guards.push(`args(${p.argument_rules.length})`);
            }
            if (p.rate_limits) {
              guards.push("rate");
            }
            return [
              p.id,
              p.scope_type,
              p.mode ?? "enforce",
              p.max_access,
              guards.join(",") || "-",
              String(p.priority),
              String(p.enabled),
              p.target_id ?? "*",
            ];
          }),
        )}\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "set") {
    const parsed = parseArgs({
      args: rest,
      options: {
        id: { type: "string" },
        scope: { type: "string" },
        "team-id": { type: "string" },
        "agent-id": { type: "string" },
        "target-id": { type: "string" },
        mode: { type: "string", default: "enforce" },
        "max-access": { type: "string", default: "read" },
        "allowed-tools": { type: "string" },
        "denied-tools": { type: "string" },
        "denied-databases": { type: "string" },
        "stepup-tools": { type: "string" },
        "sql-policy": { type: "string" },
        "argument-rules": { type: "string" },
        "rate-limits": { type: "string" },
        "require-signed-agent-token": { type: "boolean", default: false },
        priority: { type: "string", default: "100" },
        enabled: { type: "string", default: "true" },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printPoliciesHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const scope = parsed.values.scope?.trim();
    if (scope !== "org" && scope !== "team" && scope !== "agent") {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "--scope must be 'org', 'team', or 'agent'.",
      );
    }
    const modeVal = parsed.values.mode.trim().toLowerCase();
    if (modeVal !== "enforce" && modeVal !== "monitor") {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "--mode must be 'enforce' or 'monitor'.",
      );
    }

    const sqlPolicy = parseJsonFlag(
      parsed.values["sql-policy"],
      "--sql-policy",
      FlexibleSqlPolicySchema,
    );
    const argumentRules = parseJsonFlag(
      parsed.values["argument-rules"],
      "--argument-rules",
      z.array(FlexibleArgumentRuleSchema),
    );
    const rateLimits = parseJsonFlag(
      parsed.values["rate-limits"],
      "--rate-limits",
      FlexibleRateLimitsSchema,
    );

    const payload: Record<string, unknown> = {
      ...(parsed.values.id ? { id: parsed.values.id.trim() } : {}),
      scope_type: scope,
      ...(parsed.values["team-id"]
        ? { team_id: parsed.values["team-id"].trim() }
        : {}),
      ...(parsed.values["agent-id"]
        ? { agent_id: parsed.values["agent-id"].trim() }
        : {}),
      ...(parsed.values["target-id"]
        ? { target_id: parsed.values["target-id"].trim() }
        : {}),
      mode: modeVal,
      max_access: parsed.values["max-access"],
      ...(parsed.values["allowed-tools"] !== undefined
        ? { allowed_tools: parseCsvList(parsed.values["allowed-tools"]) }
        : {}),
      denied_tools: parseCsvList(parsed.values["denied-tools"]) ?? [],
      denied_databases: parseCsvList(parsed.values["denied-databases"]) ?? [],
      stepup_tools: parseCsvList(parsed.values["stepup-tools"]) ?? [],
      require_signed_agent_token:
        parsed.values["require-signed-agent-token"],
      priority: Number(parsed.values.priority),
      enabled: parsed.values.enabled.trim().toLowerCase() !== "false",
      ...(sqlPolicy ? { sql_policy: sqlPolicy } : {}),
      ...(argumentRules ? { argument_rules: argumentRules } : {}),
      ...(rateLimits ? { rate_limits: rateLimits } : {}),
    };

    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({
          dry_run: true,
          method: "POST",
          path: "/api/org/v1/policies",
          body: payload,
        });
      } else {
        process.stdout.write(
          `[dry-run] POST /api/org/v1/policies ${JSON.stringify(payload)}\n`,
        );
      }
      return EXIT_OK;
    }

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{ ok: true; policy: LivePolicyRule }>(
      "/api/org/v1/policies",
      payload,
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(
        `Saved ${res.policy.scope_type} policy rule ${res.policy.id} (${res.policy.max_access}, mode=${res.policy.mode ?? modeVal}).\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "delete") {
    const parsed = parseArgs({
      args: rest,
      options: {
        "dry-run": { type: "boolean", default: false },
        yes: { type: "boolean", short: "y", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printPoliciesHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const ruleId = parsed.positionals[0]?.trim();
    if (!ruleId) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "Rule ID is required.");
    }
    const apiPath = `/api/org/v1/policies/${encodeURIComponent(ruleId)}`;
    if (parsed.values["dry-run"]) {
      if (json) {
        printJson({ dry_run: true, method: "DELETE", path: apiPath });
      } else {
        process.stdout.write(`[dry-run] DELETE ${apiPath}\n`);
      }
      return EXIT_OK;
    }
    await requireConfirmation({
      yes: parsed.values.yes,
      json,
      actionDescription: `delete policy rule ${ruleId}`,
    });
    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.delete<{ ok: true; deleted: true; rule_id: string }>(
      apiPath,
    );
    if (json) {
      printJson(res);
    } else {
      process.stdout.write(`Deleted policy rule ${res.rule_id}.\n`);
    }
    return EXIT_OK;
  }

  if (sub === "explain") {
    const parsed = parseArgs({
      args: rest,
      options: {
        agent: { type: "string" },
        target: { type: "string" },
        tool: { type: "string" },
        sql: { type: "string" },
        args: { type: "string" },
        "caller-sub": { type: "string" },
        "caller-scopes": { type: "string" },
        "signed-token": { type: "boolean", default: false },
        "stepup-approved": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printPoliciesHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    if (!parsed.values.agent?.trim() || !parsed.values.target?.trim()) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_arguments",
        "--agent and --target are required.",
      );
    }

    let toolArguments: Record<string, unknown> | undefined;
    if (parsed.values.args?.trim()) {
      let parsedArgsJson: unknown;
      try {
        parsedArgsJson = JSON.parse(parsed.values.args);
      } catch (err) {
        throw new CliError(
          EXIT_USAGE,
          "invalid_json",
          "Invalid --args JSON: " + (err instanceof Error ? err.message : String(err)),
        );
      }
      if (!parsedArgsJson || typeof parsedArgsJson !== "object" || Array.isArray(parsedArgsJson)) {
        throw new CliError(EXIT_USAGE, "invalid_arguments", "--args must be a JSON object.");
      }
      toolArguments = parsedArgsJson as Record<string, unknown>;
    }
    if (parsed.values.sql?.trim()) {
      toolArguments = {
        ...(toolArguments ?? {}),
        sql: parsed.values.sql,
      };
    }

    const payload: Record<string, unknown> = {
      agent_id: parsed.values.agent.trim(),
      target_slug: parsed.values.target.trim(),
      ...(parsed.values.tool?.trim()
        ? { requested_tool: parsed.values.tool.trim() }
        : {}),
      ...(toolArguments ? { requested_tool_arguments: toolArguments } : {}),
      ...(parsed.values["caller-sub"]?.trim()
        ? { caller_sub: parsed.values["caller-sub"].trim() }
        : {}),
      ...(parsed.values["caller-scopes"] !== undefined
        ? { caller_scopes: parseCsvList(parsed.values["caller-scopes"]) }
        : {}),
      has_signed_agent_token: parsed.values["signed-token"],
      has_stepup_approval: parsed.values["stepup-approved"],
    };

    const client = OrgApiClient.fromGlobals(globals);
    const res = await client.post<{
      evaluation: {
        decision: string;
        reason_code: string;
        effective_mode: string;
        allowed_tools: string[];
        matched_rule_id?: string | null;
        mode?: PolicyMode;
        monitor_would_deny?: boolean;
        would_deny?: boolean;
        sql_inspection?: {
          statement_class?: string;
          referenced_tables?: string[];
          referenced_columns?: string[];
        } | null;
      };
      layers: Record<string, string | null>;
      matched_rules: unknown[];
      summary: string;
    }>("/api/org/v1/policies/explain", payload);

    if (json) {
      printJson(res);
    } else {
      const shadowWouldDeny =
        res.evaluation.monitor_would_deny || res.evaluation.would_deny;
      process.stdout.write(
        [
          `Decision:       ${res.evaluation.decision.toUpperCase()}${shadowWouldDeny ? " (SHADOW: WOULD DENY)" : ""} (${res.evaluation.reason_code})`,
          `Summary:        ${res.summary}`,
          `Effective Mode: ${res.evaluation.effective_mode}`,
          ...(res.evaluation.matched_rule_id
            ? [`Matched Rule:   ${res.evaluation.matched_rule_id}`]
            : []),
          ...(res.evaluation.sql_inspection
            ? [
                `SQL Inspection: class=${res.evaluation.sql_inspection.statement_class ?? "?"} tables=${(res.evaluation.sql_inspection.referenced_tables ?? []).join(", ") || "(none)"}`,
              ]
            : []),
          `Layers:         caller=${res.layers.caller_access} org=${res.layers.org_ceiling} team=${res.layers.team_ceiling ?? "n/a"} agent=${res.layers.agent_ceiling}`,
          `Matched Rules:  ${res.matched_rules.length}`,
          `Allowed Tools:  ${res.evaluation.allowed_tools.join(", ") || "(none)"}`,
        ].join("\n") + "\n",
      );
    }
    return EXIT_OK;
  }

  if (sub === "export") {
    const parsed = parseArgs({
      args: rest,
      options: {
        format: { type: "string", default: "yaml" },
        out: { type: "string" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printPoliciesHelp();
      return EXIT_OK;
    }
    const client = OrgApiClient.fromGlobals(globals);
    const [orgRes, policiesRes] = await Promise.all([
      client.get<{ org: LiveOrg }>("/api/org/v1/org"),
      client.get<{ policies: LivePolicyRule[] }>("/api/org/v1/policies"),
    ]);

    const bundle = {
      version: 1 as const,
      org_ceiling: {
        default_max_access: orgRes.org.default_max_access,
        denied_tools: orgRes.org.denied_tools,
        denied_databases: orgRes.org.denied_databases,
        stepup_tools: orgRes.org.stepup_tools,
        ...(orgRes.org.sql_policy ? { sql_policy: orgRes.org.sql_policy } : {}),
        ...(orgRes.org.argument_rules && orgRes.org.argument_rules.length > 0
          ? { argument_rules: orgRes.org.argument_rules }
          : {}),
        ...(orgRes.org.rate_limits ? { rate_limits: orgRes.org.rate_limits } : {}),
      },
      policy_rules: policiesRes.policies.map((r) => ({
        id: r.id,
        scope_type: r.scope_type,
        team_id: r.team_id,
        agent_id: r.agent_id,
        target_id: r.target_id,
        mode: r.mode ?? "enforce",
        max_access: r.max_access,
        allowed_tools: r.allowed_tools,
        denied_tools: r.denied_tools,
        denied_databases: r.denied_databases,
        stepup_tools: r.stepup_tools,
        require_signed_agent_token: r.require_signed_agent_token,
        priority: r.priority,
        enabled: r.enabled,
        ...(r.sql_policy ? { sql_policy: r.sql_policy } : {}),
        ...(r.argument_rules && r.argument_rules.length > 0
          ? { argument_rules: r.argument_rules }
          : {}),
        ...(r.rate_limits ? { rate_limits: r.rate_limits } : {}),
      })),
    };

    const format = globals.json ? "json" : parsed.values.format.trim().toLowerCase();
    const content =
      format === "json"
        ? `${JSON.stringify(bundle, null, 2)}\n`
        : YAML.stringify(bundle);

    if (parsed.values.out?.trim()) {
      writeFileSync(parsed.values.out.trim(), content, "utf8");
      if (globals.json) {
        printJson({ ok: true, out: parsed.values.out.trim(), rules: bundle.policy_rules.length });
      } else {
        process.stdout.write(`Exported policies to ${parsed.values.out.trim()}.\n`);
      }
    } else {
      process.stdout.write(content);
    }
    return EXIT_OK;
  }

  if (sub === "diff" || sub === "apply") {
    const parsed = parseArgs({
      args: rest,
      options: {
        file: { type: "string" },
        prune: { type: "boolean", default: false },
        "dry-run": { type: "boolean", default: false },
        yes: { type: "boolean", short: "y", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printPoliciesHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const filePath = parsed.values.file?.trim();
    if (!filePath) {
      throw new CliError(EXIT_USAGE, "invalid_arguments", "--file is required.");
    }

    const desired = loadDeclarativeFile(filePath);
    const client = OrgApiClient.fromGlobals(globals);
    const [orgRes, policiesRes] = await Promise.all([
      client.get<{ org: LiveOrg }>("/api/org/v1/org"),
      client.get<{ policies: LivePolicyRule[] }>("/api/org/v1/policies"),
    ]);

    const diff = computePolicyDiff({
      desired,
      liveOrg: orgRes.org,
      liveRules: policiesRes.policies,
      prune: parsed.values.prune,
    });

    if (sub === "diff" || parsed.values["dry-run"]) {
      if (json) {
        printJson({
          ...(parsed.values["dry-run"] ? { dry_run: true } : {}),
          ...diff,
        });
      } else if (!diff.has_changes) {
        process.stdout.write("No policy changes detected.\n");
      } else {
        process.stdout.write(
          [
            diff.ceiling_patch
              ? `~ Org ceiling: ${JSON.stringify(diff.ceiling_patch)}`
              : null,
            ...diff.rules_to_create.map(
              (r) => `+ Create ${r.scope_type} rule (${r.max_access}, mode=${r.mode})`,
            ),
            ...diff.rules_to_update.map(
              (r) => `~ Update rule ${r.id} (${r.max_access}, mode=${r.mode})`,
            ),
            ...diff.rules_to_delete.map((id) => `- Delete rule ${id}`),
          ]
            .filter(Boolean)
            .join("\n") + "\n",
        );
      }
      return EXIT_OK;
    }

    if (!diff.has_changes) {
      if (json) {
        printJson({ ok: true, applied: 0, message: "No changes to apply." });
      } else {
        process.stdout.write("No policy changes to apply.\n");
      }
      return EXIT_OK;
    }

    if (diff.rules_to_delete.length > 0) {
      await requireConfirmation({
        yes: parsed.values.yes,
        json,
        actionDescription: `prune ${diff.rules_to_delete.length} policy rule(s)`,
      });
    }

    let applied = 0;
    if (diff.ceiling_patch) {
      await client.patch("/api/org/v1/org/ceiling", diff.ceiling_patch);
      applied += 1;
    }
    for (const rule of diff.rules_to_create) {
      await client.post("/api/org/v1/policies", rule);
      applied += 1;
    }
    for (const rule of diff.rules_to_update) {
      await client.post("/api/org/v1/policies", rule);
      applied += 1;
    }
    for (const ruleId of diff.rules_to_delete) {
      await client.delete(`/api/org/v1/policies/${encodeURIComponent(ruleId)}`);
      applied += 1;
    }

    if (json) {
      printJson({ ok: true, applied, diff });
    } else {
      process.stdout.write(`Applied ${applied} policy change(s).\n`);
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown policies subcommand '${sub}'.`,
  );
}
