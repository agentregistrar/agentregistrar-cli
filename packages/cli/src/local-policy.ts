import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import YAML from "yaml";
import { z } from "zod";
import {
  PdpSnapshotPayloadSchema,
  type PdpSnapshotPayload,
  type PdpSnapshotPolicyRule,
  type PdpSnapshotTarget,
  type PdpSnapshotTargetTool,
} from "@agentregistrar/shared/schemas/pdp";
import { CliError, EXIT_USAGE } from "./exit-codes.js";
import type { LocalTargetConfig } from "./local-store.js";
import {
  FlexibleArgumentRuleSchema,
  FlexibleRateLimitsSchema,
  FlexibleSqlPolicySchema,
  PolicyModeSchema,
  PolicyPackRuleSchema,
  loadPolicyPack,
  type PolicyMode,
  type PolicyPackRule,
} from "./policy-packs/index.js";

const LOCAL_POLICY_FILENAMES = [".agentregistrar.yaml", ".agentregistrar.yml"] as const;

const MISPLACED_TARGET_POLICY_KEYS = new Set([
  "allowed_tools",
  "denied_tools",
  "denied_databases",
  "stepup_tools",
  "argument_rules",
  "sql_policy",
  "max_access",
  "rate_limits",
  "default_action",
  "allow_read_only",
  "require_signed_agent_token",
  "priority",
]);

export const LocalPolicyTargetAuthSchema = z
  .object({
    type: z.enum(["oauth2", "wag", "static_headers", "none"]),
    audience: z.string().trim().min(1).max(2048).optional(),
    token_endpoint: z.string().trim().min(1).max(2048).optional(),
    scope: z.string().trim().min(1).max(1024).optional(),
    aud_tenant: z.string().trim().min(1).max(256).optional(),
  })
  .strict();

export const LocalPolicyTargetEntrySchema = z
  .object({
    name: z.string().trim().min(1).max(128).optional(),
    transport: z.enum(["http", "stdio"]).optional(),
    url: z.string().trim().min(1).optional(),
    headers: z.record(z.string(), z.string()).optional(),
    auth: LocalPolicyTargetAuthSchema.optional(),
    command: z.string().trim().min(1).optional(),
    args: z.array(z.string()).optional(),
    env: z.record(z.string(), z.string()).optional(),
    pack: z.string().trim().min(1).optional(),
    packs: z.array(z.string().trim().min(1)).optional(),
    preset: z.enum(["read-only", "standard", "strict"]).optional(),
    mode: PolicyModeSchema.optional(),
  })
  .strict();

export const LocalPolicyCeilingSchema = z
  .object({
    default_max_access: z.enum(["read", "write"]).optional(),
    denied_tools: z.array(z.string()).optional(),
    denied_databases: z.array(z.string()).optional(),
    stepup_tools: z.array(z.string()).optional(),
    sql_policy: FlexibleSqlPolicySchema.optional(),
    argument_rules: z.array(FlexibleArgumentRuleSchema).optional(),
    rate_limits: FlexibleRateLimitsSchema.optional(),
  })
  .strict();

export const LocalPolicyFileSchema = z
  .object({
    version: z.literal(1).default(1),
    mode: PolicyModeSchema.default("enforce"),
    agent_id: z.string().trim().min(1).max(128).optional(),
    packs: z.array(z.string().trim().min(1)).default([]),
    org_ceiling: LocalPolicyCeilingSchema.optional(),
    targets: z.record(z.string(), LocalPolicyTargetEntrySchema).default({}),
    policy_rules: z.array(PolicyPackRuleSchema).default([]),
  })
  .strict();

export type LocalPolicyFile = z.infer<typeof LocalPolicyFileSchema>;

export interface ResolvedLocalPolicy {
  filePath: string;
  mode: PolicyMode;
  agentId: string;
  raw: LocalPolicyFile;
  targets: LocalTargetConfig[];
  expandedRules: PolicyPackRule[];
  loadedPacks: string[];
}

export function deterministicPolicyUuid(seed: string): string {
  const hash = createHash("sha256").update(seed).digest();
  hash[6] = (hash[6]! & 0x0f) | 0x40;
  hash[8] = (hash[8]! & 0x3f) | 0x80;
  const hex = hash.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * Walks upward from `startDir` (stopping at `.git` root or home directory)
 * to discover a repo-committed `.agentregistrar.yaml` or `.agentregistrar.yml`.
 */
export function discoverLocalPolicyFile(startDir = process.cwd()): string | null {
  let current = path.resolve(startDir);
  const home = path.resolve(os.homedir());

  for (let depth = 0; depth < 16; depth += 1) {
    for (const filename of LOCAL_POLICY_FILENAMES) {
      const candidate = path.join(current, filename);
      if (existsSync(candidate)) {
        return candidate;
      }
    }
    if (existsSync(path.join(current, ".git")) || current === home) {
      break;
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }

  return null;
}

export async function loadLocalPolicyFile(
  filePath: string,
  options: { existingLocalTargets?: Record<string, LocalTargetConfig> } = {},
): Promise<ResolvedLocalPolicy> {
  const absPath = path.resolve(filePath);
  let rawText: string;
  try {
    rawText = readFileSync(absPath, "utf8");
  } catch (err) {
    throw new CliError(
      EXIT_USAGE,
      "policy_file_read_error",
      "Could not read local policy file '" +
        absPath +
        "': " +
        (err instanceof Error ? err.message : String(err)),
    );
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = absPath.toLowerCase().endsWith(".json")
      ? JSON.parse(rawText)
      : YAML.parse(rawText);
  } catch (err) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_policy_file",
      "Failed to parse '" +
        absPath +
        "': " +
        (err instanceof Error ? err.message : String(err)),
    );
  }

  if (parsedRaw && typeof parsedRaw === "object" && !Array.isArray(parsedRaw)) {
    const rawTargets = (parsedRaw as Record<string, unknown>).targets;
    if (rawTargets && typeof rawTargets === "object" && !Array.isArray(rawTargets)) {
      for (const [slug, entry] of Object.entries(rawTargets as Record<string, unknown>)) {
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
        const misplaced = Object.keys(entry as Record<string, unknown>).filter((k) =>
          MISPLACED_TARGET_POLICY_KEYS.has(k),
        );
        if (misplaced.length > 0) {
          throw new CliError(
            EXIT_USAGE,
            "invalid_policy_file",
            `Invalid policy file '${absPath}': misplaced policy key(s) [${misplaced.join(", ")}] inside 'targets.${slug}'. ` +
              `Policy rules belong under top-level 'policy_rules:' (with 'target_slug: ${slug}'), not nested inside 'targets.${slug}:'.`,
            `Move [${misplaced.join(", ")}] into a top-level 'policy_rules:' entry with 'target_slug: ${slug}', or use 'pack: <name>' / 'preset: read-only|standard|strict' under 'targets.${slug}'.`,
          );
        }
      }
    }
  }

  const validated = LocalPolicyFileSchema.safeParse(parsedRaw ?? {});
  if (!validated.success) {
    const issue = validated.error.issues[0];
    throw new CliError(
      EXIT_USAGE,
      "invalid_policy_file",
      "Invalid policy file '" +
        absPath +
        "' (" +
        (issue?.path.join(".") || "root") +
        "): " +
        (issue?.message ?? "schema error"),
    );
  }

  const doc = validated.data;
  const baseDir = path.dirname(absPath);
  const existingMap = options.existingLocalTargets ?? {};
  const loadedPacks: string[] = [];
  const expandedRules: PolicyPackRule[] = [];
  const targets: LocalTargetConfig[] = [];

  for (const packRef of doc.packs) {
    const { pack } = await loadPolicyPack(packRef, { baseDir });
    loadedPacks.push(pack.name);
    for (const rule of pack.rules) {
      expandedRules.push({
        ...rule,
        mode: rule.mode ?? doc.mode,
      });
    }
  }

  for (const [slug, cfg] of Object.entries(doc.targets)) {
    const existing = existingMap[slug];
    const transport =
      cfg.transport ??
      (cfg.url && !cfg.command ? "http" : existing?.transport ?? "stdio");

    const targetConfig: LocalTargetConfig = {
      slug,
      name: cfg.name ?? existing?.name ?? slug,
      transport,
      ...(transport === "http"
        ? {
            url: cfg.url ?? existing?.url,
            headers: cfg.headers ?? existing?.headers,
          }
        : {
            command: cfg.command ?? existing?.command,
            args: cfg.args ?? existing?.args ?? [],
            env: cfg.env ?? existing?.env,
          }),
      ...(cfg.auth ?? existing?.auth ? { auth: cfg.auth ?? existing?.auth } : {}),
      preset: cfg.preset ?? existing?.preset ?? "standard",
      tools: existing?.tools,
      tools_summary: existing?.tools_summary,
      updated_at: existing?.updated_at ?? new Date().toISOString(),
    };
    targets.push(targetConfig);

    const targetPackRefs = [
      ...(cfg.pack ? [cfg.pack] : []),
      ...(cfg.packs ?? []),
    ];
    for (const packRef of targetPackRefs) {
      const { pack } = await loadPolicyPack(packRef, { baseDir });
      if (!loadedPacks.includes(pack.name)) {
        loadedPacks.push(pack.name);
      }
      for (const rule of pack.rules) {
        expandedRules.push({
          ...rule,
          id: rule.id ? `${slug}:${rule.id}` : undefined,
          target_slug: slug,
          mode: cfg.mode ?? rule.mode ?? doc.mode,
        });
      }
    }
  }

  for (const rule of doc.policy_rules) {
    expandedRules.push({
      ...rule,
      mode: rule.mode ?? doc.mode,
    });
  }

  return {
    filePath: absPath,
    mode: doc.mode,
    agentId: doc.agent_id ?? "agt_local",
    raw: doc,
    targets,
    expandedRules,
    loadedPacks,
  };
}

function toSnapshotRule(
  rule: PolicyPackRule,
  targetIdBySlug: ReadonlyMap<string, string>,
  index: number,
  overrideMode?: PolicyMode,
): PdpSnapshotPolicyRule {
  const targetSlug = rule.target_slug ?? null;
  const targetId = targetSlug ? (targetIdBySlug.get(targetSlug) ?? null) : null;
  const effectiveMode = overrideMode ?? rule.mode;
  const baseRule: Record<string, unknown> = {
    id: deterministicPolicyUuid(`local-rule:${index}:${rule.id ?? targetSlug ?? "all"}`),
    scope_type: "org",
    team_id: null,
    agent_id: null,
    target_id: targetId,
    target_slug: targetSlug,
    max_access: rule.max_access,
    allowed_tools: rule.allowed_tools ?? null,
    denied_tools: rule.denied_tools ?? [],
    denied_databases: rule.denied_databases ?? [],
    stepup_tools: rule.stepup_tools ?? [],
    require_signed_agent_token: rule.require_signed_agent_token ?? false,
    priority: rule.priority ?? 100,
    ...(rule.sql_policy ? { sql_policy: rule.sql_policy } : {}),
    ...(rule.argument_rules && rule.argument_rules.length > 0
      ? { argument_rules: rule.argument_rules }
      : {}),
    ...(rule.rate_limits ? { rate_limits: rule.rate_limits } : {}),
    ...(effectiveMode ? { mode: effectiveMode } : {}),
  };

  return baseRule as unknown as PdpSnapshotPolicyRule;
}

function sanitizeSnapshotForCurrentSchema(
  candidate: Record<string, unknown>,
): PdpSnapshotPayload {
  const strictAttempt = PdpSnapshotPayloadSchema.safeParse(candidate);
  if (strictAttempt.success) {
    return strictAttempt.data;
  }

  // Fallback for forward-compatible fields before shared schema includes mode/dialect/guards:
  // strip unknown optional keys while preserving runtime properties for local router inspection.
  const rules = Array.isArray(candidate.policy_rules)
    ? (candidate.policy_rules as Array<Record<string, unknown>>).map((r) => {
        const copy: Record<string, unknown> = { ...r };
        delete copy.mode;
        if (copy.sql_policy && typeof copy.sql_policy === "object") {
          const sp = { ...(copy.sql_policy as Record<string, unknown>) };
          delete sp.dialect;
          delete sp.require_where_on_write;
          delete sp.require_limit_on_select;
          delete sp.denied_columns;
          copy.sql_policy = sp;
        }
        return copy;
      })
    : [];

  const parsed = PdpSnapshotPayloadSchema.parse({
    ...candidate,
    policy_rules: rules,
  });
  return parsed;
}

/**
 * Synthesizes a valid in-memory `PdpSnapshotPayload` from a local
 * `.agentregistrar.yaml` and local targets so `agentregistrar router --local`
 * runs with zero account and zero network calls.
 */
export function synthesizeLocalSnapshot(params: {
  policy: ResolvedLocalPolicy | null;
  targets: readonly LocalTargetConfig[];
  agentId?: string;
  modeOverride?: PolicyMode;
}): PdpSnapshotPayload {
  const effectiveAgentId = params.agentId ?? params.policy?.agentId ?? "agt_local";
  const orgId = deterministicPolicyUuid("local-org");
  const humanId = deterministicPolicyUuid("local-human");
  const targetIdBySlug = new Map<string, string>();
  const snapTargets: PdpSnapshotTarget[] = [];

  for (const t of params.targets) {
    const tid = deterministicPolicyUuid(`local-target:${t.slug}`);
    targetIdBySlug.set(t.slug, tid);
    const tools: PdpSnapshotTargetTool[] = (t.tools ?? []).map((tool) => ({
      tool_name: tool.name,
      access_class: tool.access_class,
      read_only_hint: tool.read_only_hint,
      destructive_hint: tool.destructive_hint,
      capability_kind: tool.capability_kind,
      ...(tool.sql_arg_path ? { sql_arg_path: tool.sql_arg_path } : {}),
      ...(tool.database_arg_path ? { database_arg_path: tool.database_arg_path } : {}),
    }));
    snapTargets.push({
      id: tid,
      slug: t.slug,
      name: t.name,
      catalog_version: 1,
      tools,
    });
  }

  const ceiling = params.policy?.raw.org_ceiling;
  const rules: PdpSnapshotPolicyRule[] = [];

  if (params.policy && params.policy.expandedRules.length > 0) {
    params.policy.expandedRules.forEach((rule, idx) => {
      rules.push(toSnapshotRule(rule, targetIdBySlug, idx, params.modeOverride));
    });
  } else {
    // Generate default posture rules from target presets when no explicit rules exist.
    params.targets.forEach((t, idx) => {
      const preset = t.preset ?? "standard";
      const hasSql = (t.tools ?? []).some((tool) => tool.capability_kind === "sql_query");
      const writeTools = (t.tools ?? [])
        .filter((tool) => tool.access_class !== "read")
        .map((tool) => tool.name);
      const destructiveTools = (t.tools ?? [])
        .filter((tool) => tool.access_class !== "read" && tool.destructive_hint)
        .map((tool) => tool.name);

      rules.push(
        toSnapshotRule(
          {
            id: `preset-${t.slug}`,
            target_slug: t.slug,
            mode: params.modeOverride ?? "enforce",
            max_access: preset === "read-only" || preset === "strict" ? "read" : "write",
            allowed_tools: null,
            denied_tools: [],
            denied_databases: [],
            stepup_tools:
              preset === "strict"
                ? writeTools
                : preset === "standard"
                  ? destructiveTools
                  : [],
            require_signed_agent_token: false,
            priority: 100,
            ...(hasSql
              ? {
                  sql_policy:
                    preset === "read-only" || preset === "strict"
                      ? {
                          allowed_statement_classes: ["read_only"],
                          on_ambiguous: "deny",
                        }
                      : {
                          allowed_statement_classes: ["read_only", "write"],
                          stepup_statement_classes: ["ddl_destructive"],
                          on_ambiguous: "deny",
                        },
                }
              : {}),
          },
          targetIdBySlug,
          idx,
        ),
      );
    });
  }

  const scopes = params.targets.flatMap((t) => [t.slug + ":read", t.slug + ":write"]);
  const hasWriteRule = rules.some((r) => r.max_access === "write");
  const defaultMaxAccess =
    ceiling?.default_max_access ?? (hasWriteRule ? "write" : "read");

  const candidate: Record<string, unknown> = {
    schema_version: 1,
    generated_at: new Date().toISOString(),
    org: {
      id: orgId,
      slug: "local",
      name: "Local Workspace",
      policy_version: 1,
      default_max_access: defaultMaxAccess,
      denied_tools: ceiling?.denied_tools ?? [],
      denied_databases: ceiling?.denied_databases ?? [],
      stepup_tools: ceiling?.stepup_tools ?? [],
      ...(ceiling?.sql_policy ? { sql_policy: ceiling.sql_policy } : {}),
      ...(ceiling?.argument_rules ? { argument_rules: ceiling.argument_rules } : {}),
      ...(ceiling?.rate_limits ? { rate_limits: ceiling.rate_limits } : {}),
    },
    teams: [],
    agents: [
      {
        id: effectiveAgentId,
        slug: "local-agent",
        status: "active",
        owner_type: "human",
        human_id: humanId,
        owner_human_sub: "local-operator",
        org_id: orgId,
        team_id: null,
        steward_human_id: humanId,
        steward_sub: "local-operator",
        allowed_caller_subjects: ["local-operator"],
        scopes,
      },
    ],
    targets: snapTargets,
    policy_rules: rules,
  };

  return sanitizeSnapshotForCurrentSchema(candidate);
}

/**
 * Monotonically merges a repo-committed `.agentregistrar.yaml` into a verified
 * cloud PDP snapshot.
 *
 * Security invariant: NEVER relaxes `cloudSnapshot.org` ceilings or re-activates
 * revoked/suspended agents. Local rules can only narrow access further (because
 * `evaluatePolicy` applies strict intersection across all matching rules).
 */
export function mergeLocalPolicyIntoCloudSnapshot(
  cloudSnapshot: PdpSnapshotPayload,
  localPolicy: ResolvedLocalPolicy,
  modeOverride?: PolicyMode,
): PdpSnapshotPayload {
  const targetIdBySlug = new Map<string, string>(
    cloudSnapshot.targets.map((t) => [t.slug, t.id]),
  );

  const appendedRules = localPolicy.expandedRules.map((rule, idx) =>
    toSnapshotRule(rule, targetIdBySlug, idx + 1000, modeOverride),
  );

  const localCeiling = localPolicy.raw.org_ceiling;
  const mergedOrg = {
    ...cloudSnapshot.org,
    // Monotonic narrowing only: read beats write, denied lists union.
    default_max_access:
      cloudSnapshot.org.default_max_access === "read" ||
      localCeiling?.default_max_access === "read"
        ? ("read" as const)
        : ("write" as const),
    denied_tools: Array.from(
      new Set([
        ...cloudSnapshot.org.denied_tools,
        ...(localCeiling?.denied_tools ?? []),
      ]),
    ),
    denied_databases: Array.from(
      new Set([
        ...cloudSnapshot.org.denied_databases,
        ...(localCeiling?.denied_databases ?? []),
      ]),
    ),
    stepup_tools: Array.from(
      new Set([
        ...cloudSnapshot.org.stepup_tools,
        ...(localCeiling?.stepup_tools ?? []),
      ]),
    ),
  };

  return sanitizeSnapshotForCurrentSchema({
    ...cloudSnapshot,
    org: mergedOrg,
    policy_rules: [...cloudSnapshot.policy_rules, ...appendedRules],
  });
}
