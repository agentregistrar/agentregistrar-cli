import { z } from "zod";

export const PolicyModeSchema = z.enum(["enforce", "monitor"]);
export type PolicyMode = z.infer<typeof PolicyModeSchema>;

export const SqlDialectSchema = z.enum([
  "auto",
  "postgres",
  "clickhouse",
  "mysql",
  "sqlite",
]);
export type SqlDialect = z.infer<typeof SqlDialectSchema>;

export const FlexibleSqlPolicySchema = z.object({
  dialect: SqlDialectSchema.optional(),
  allowed_statement_classes: z
    .array(z.enum(["read_only", "write", "ddl_destructive"]))
    .min(1)
    .optional(),
  stepup_statement_classes: z
    .array(z.enum(["read_only", "write", "ddl_destructive"]))
    .optional(),
  allowed_databases: z.array(z.string().trim().min(1).max(128)).nullable().optional(),
  denied_databases: z.array(z.string().trim().min(1).max(128)).optional(),
  allowed_tables: z.array(z.string().trim().min(1).max(256)).nullable().optional(),
  denied_tables: z.array(z.string().trim().min(1).max(256)).optional(),
  stepup_tables: z.array(z.string().trim().min(1).max(256)).optional(),
  require_where_on_write: z.boolean().optional(),
  require_limit_on_select: z.boolean().optional(),
  denied_columns: z.array(z.string().trim().min(1).max(256)).optional(),
  allow_multi_statement: z.literal(false).optional(),
  on_ambiguous: z.enum(["deny", "stepup"]).optional(),
});

export type FlexibleSqlPolicy = z.infer<typeof FlexibleSqlPolicySchema>;

export const FlexibleArgConditionSchema = z.object({
  path: z.string().trim().min(1).max(128),
  op: z.enum([
    "eq",
    "neq",
    "in",
    "not_in",
    "glob",
    "not_glob",
    "prefix",
    "contains",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
  ]),
  value: z
    .union([
      z.string().max(256),
      z.number(),
      z.boolean(),
      z.array(z.union([z.string().max(256), z.number(), z.boolean()])).max(64),
    ])
    .optional(),
  case_insensitive: z.boolean().optional(),
});

export const FlexibleArgumentRuleSchema = z.object({
  id: z.string().trim().min(1).max(64),
  tool_pattern: z.string().trim().min(1).max(128),
  when: z.array(FlexibleArgConditionSchema).min(1).max(16),
  action: z.enum(["deny", "stepup", "allow_only"]),
  reason: z.string().trim().max(200).optional(),
});

export type FlexibleArgumentRule = z.infer<typeof FlexibleArgumentRuleSchema>;

export const FlexibleRateLimitsSchema = z.object({
  max_calls_per_minute: z.number().int().positive().max(100_000).optional(),
  max_writes_per_hour: z.number().int().positive().max(100_000).optional(),
  max_consecutive_denies: z.number().int().positive().max(10_000).optional(),
});

export type FlexibleRateLimits = z.infer<typeof FlexibleRateLimitsSchema>;

export const PolicyPackRuleSchema = z.object({
  id: z.string().trim().min(1).max(128).optional(),
  description: z.string().trim().max(300).optional(),
  target_slug: z.string().trim().min(1).max(64).nullable().optional(),
  mode: PolicyModeSchema.optional(),
  max_access: z.enum(["read", "write"]).default("read"),
  allowed_tools: z.array(z.string()).nullable().optional(),
  denied_tools: z.array(z.string()).default([]),
  denied_databases: z.array(z.string()).default([]),
  stepup_tools: z.array(z.string()).default([]),
  require_signed_agent_token: z.boolean().default(false),
  priority: z.number().int().min(0).max(10_000).default(100),
  sql_policy: FlexibleSqlPolicySchema.optional(),
  argument_rules: z.array(FlexibleArgumentRuleSchema).optional(),
  rate_limits: FlexibleRateLimitsSchema.optional(),
});

export type PolicyPackRule = z.infer<typeof PolicyPackRuleSchema>;

export const PolicyPackSchema = z.object({
  name: z.string().trim().min(2).max(64),
  version: z.string().trim().default("1.0.0"),
  description: z.string().trim().min(1).max(500),
  target_servers: z.array(z.string().trim().min(1)).default([]),
  estimated_token_savings_percent: z.number().min(0).max(100).optional(),
  rules: z.array(PolicyPackRuleSchema).min(1),
});

export type PolicyPack = z.infer<typeof PolicyPackSchema>;
