/**
 * Pure-TS declarative MCP tool argument rule evaluator.
 * Uses typed comparisons and iterative glob matching (zero RegExp compilation).
 */
import type { PdpArgCondition, PdpArgumentRule } from "@agentregistrar/shared";
import { globMatch } from "./glob";

const BLOCKED_PATH_SEGMENTS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const COMPACT_UUID_RE = /^[0-9a-f]{32}$/i;
const DASHED_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Canonicalizes compact 32-hex UUIDs (such as Notion's undashed IDs like
 * `42fd872b594c81a9ae94003785699030`) and dashed UUIDs to standard lowercase
 * dashed format (`42fd872b-594c-81a9-ae94-003785699030`). Non-UUID strings are
 * returned unchanged.
 */
export function normalizeUuidIfApplicable(value: string): string {
  const trimmed = value.trim();
  if (COMPACT_UUID_RE.test(trimmed)) {
    const lower = trimmed.toLowerCase();
    return `${lower.slice(0, 8)}-${lower.slice(8, 12)}-${lower.slice(12, 16)}-${lower.slice(16, 20)}-${lower.slice(20)}`;
  }
  if (DASHED_UUID_RE.test(trimmed)) {
    return trimmed.toLowerCase();
  }
  return value;
}

function normalizeUuidGlobPattern(pattern: string): string {
  if (!pattern.includes("|")) {
    return normalizeUuidIfApplicable(pattern);
  }
  return pattern
    .split("|")
    .map((part) => normalizeUuidIfApplicable(part.trim()))
    .join("|");
}

/** Safely resolves a dot-separated path (e.g. `repo.name`) on `args`. */
export function readArgPath(
  args: Record<string, unknown> | null | undefined,
  dotPath: string,
): unknown {
  if (!args || typeof args !== "object") {
    return undefined;
  }
  const segments = dotPath.split(".");
  let current: unknown = args;

  for (const segment of segments) {
    if (!segment || BLOCKED_PATH_SEGMENTS.has(segment)) {
      return undefined;
    }
    if (current === null || current === undefined || typeof current !== "object") {
      return undefined;
    }
    if (Array.isArray(current)) {
      const idx = Number(segment);
      if (!Number.isInteger(idx) || idx < 0 || idx >= current.length) {
        return undefined;
      }
      current = current[idx];
      continue;
    }
    if (!Object.prototype.hasOwnProperty.call(current, segment)) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[segment];
  }

  return current;
}

function normalizeScalar(
  value: unknown,
  caseInsensitive: boolean,
): string | number | boolean | undefined {
  if (typeof value === "string") {
    const canonical = normalizeUuidIfApplicable(value);
    return caseInsensitive ? canonical.toLowerCase() : canonical;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }
  if (typeof value === "boolean") {
    return value;
  }
  return undefined;
}

function scalarsEqual(
  actual: unknown,
  expected: unknown,
  caseInsensitive: boolean,
): boolean {
  const a = normalizeScalar(actual, caseInsensitive);
  const e = normalizeScalar(expected, caseInsensitive);
  if (a === undefined || e === undefined) {
    return false;
  }
  return a === e;
}

/** Evaluates a single {@link PdpArgCondition} against tool arguments. */
export function evaluateArgCondition(
  condition: PdpArgCondition,
  args: Record<string, unknown> | null | undefined,
): boolean {
  const caseInsensitive = condition.case_insensitive ?? true;
  const actual = readArgPath(args, condition.path);

  if (condition.op === "exists") {
    const present = actual !== undefined && actual !== null;
    return condition.value === false ? !present : present;
  }

  if (actual === undefined || actual === null) {
    return false;
  }

  const expected = condition.value;

  switch (condition.op) {
    case "eq":
      return scalarsEqual(actual, expected, caseInsensitive);

    case "neq":
      if (normalizeScalar(actual, caseInsensitive) === undefined) {
        return false;
      }
      return !scalarsEqual(actual, expected, caseInsensitive);

    case "in": {
      if (!Array.isArray(expected)) {
        return false;
      }
      return expected.some((item) =>
        scalarsEqual(actual, item, caseInsensitive),
      );
    }

    case "not_in": {
      if (!Array.isArray(expected)) {
        return false;
      }
      if (normalizeScalar(actual, caseInsensitive) === undefined) {
        return false;
      }
      return !expected.some((item) =>
        scalarsEqual(actual, item, caseInsensitive),
      );
    }

    case "glob": {
      if (typeof actual !== "string") {
        return false;
      }
      const normalizedActual = normalizeUuidIfApplicable(actual);
      if (typeof expected === "string") {
        return globMatch(
          normalizeUuidGlobPattern(expected),
          normalizedActual,
          caseInsensitive,
        );
      }
      if (Array.isArray(expected)) {
        return expected.some(
          (item) =>
            typeof item === "string" &&
            globMatch(
              normalizeUuidGlobPattern(item),
              normalizedActual,
              caseInsensitive,
            ),
        );
      }
      return false;
    }

    case "not_glob": {
      if (typeof actual !== "string") {
        return false;
      }
      const normalizedActual = normalizeUuidIfApplicable(actual);
      if (typeof expected === "string") {
        return !globMatch(
          normalizeUuidGlobPattern(expected),
          normalizedActual,
          caseInsensitive,
        );
      }
      if (Array.isArray(expected)) {
        return expected.every(
          (item) =>
            typeof item !== "string" ||
            !globMatch(
              normalizeUuidGlobPattern(item),
              normalizedActual,
              caseInsensitive,
            ),
        );
      }
      return false;
    }

    case "prefix": {
      if (typeof actual !== "string" || typeof expected !== "string") {
        return false;
      }
      const a = caseInsensitive ? actual.toLowerCase() : actual;
      const e = caseInsensitive ? expected.toLowerCase() : expected;
      return a.startsWith(e);
    }

    case "contains": {
      if (typeof actual === "string" && typeof expected === "string") {
        const a = caseInsensitive ? actual.toLowerCase() : actual;
        const e = caseInsensitive ? expected.toLowerCase() : expected;
        return a.includes(e);
      }
      if (Array.isArray(actual)) {
        return actual.some((item) =>
          scalarsEqual(item, expected, caseInsensitive),
        );
      }
      return false;
    }

    case "gt":
    case "gte":
    case "lt":
    case "lte": {
      if (
        typeof actual !== "number" ||
        !Number.isFinite(actual) ||
        typeof expected !== "number" ||
        !Number.isFinite(expected)
      ) {
        return false;
      }
      if (condition.op === "gt") return actual > expected;
      if (condition.op === "gte") return actual >= expected;
      if (condition.op === "lt") return actual < expected;
      return actual <= expected;
    }
  }
}

export function ruleMatchesConditions(
  rule: PdpArgumentRule,
  args: Record<string, unknown> | null | undefined,
): boolean {
  return rule.when.every((cond) => evaluateArgCondition(cond, args));
}

export type ArgumentRulesOutcome =
  | { decision: "allow" }
  | {
      decision: "deny";
      reason_code: "argument_policy_denied" | "argument_allowlist_mismatch";
      matched_rule_id: string;
      reason: string | null;
    }
  | {
      decision: "stepup";
      matched_rule_id: string;
      summary: string;
    };

/**
 * Evaluates collected argument rules across all layers for `requestedTool`:
 * 1. Union of `deny` rules (any match denies immediately).
 * 2. Intersection of `allow_only` rules (every matching rule must pass; missing args fail closed).
 * 3. Union of `stepup` rules (any match triggers step-up approval).
 */
export function evaluateArgumentRules(params: {
  rules: readonly PdpArgumentRule[];
  requestedTool: string;
  args: Record<string, unknown> | null | undefined;
}): ArgumentRulesOutcome {
  const matching = params.rules.filter((rule) =>
    globMatch(rule.tool_pattern, params.requestedTool, false),
  );

  if (matching.length === 0) {
    return { decision: "allow" };
  }

  for (const rule of matching) {
    if (rule.action === "deny" && ruleMatchesConditions(rule, params.args)) {
      return {
        decision: "deny",
        reason_code: "argument_policy_denied",
        matched_rule_id: rule.id,
        reason: rule.reason ?? null,
      };
    }
  }

  for (const rule of matching) {
    if (
      rule.action === "allow_only" &&
      !ruleMatchesConditions(rule, params.args)
    ) {
      return {
        decision: "deny",
        reason_code: "argument_allowlist_mismatch",
        matched_rule_id: rule.id,
        reason: rule.reason ?? null,
      };
    }
  }

  for (const rule of matching) {
    if (rule.action === "stepup" && ruleMatchesConditions(rule, params.args)) {
      return {
        decision: "stepup",
        matched_rule_id: rule.id,
        summary:
          rule.reason?.trim() ||
          `Step-up approval required for tool '${params.requestedTool}' (rule ${rule.id})`,
      };
    }
  }

  return { decision: "allow" };
}
