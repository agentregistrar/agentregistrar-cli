import type { PdpRateLimits, PdpSnapshotPayload } from "@agentregistrar/shared/schemas/pdp";

export const DEFAULT_MAX_CALLS_PER_MINUTE = 60;
export const DEFAULT_MAX_WRITES_PER_HOUR = 20;
export const DEFAULT_MAX_CONSECUTIVE_DENIES = 10;

export interface ResolvedRateLimits {
  max_calls_per_minute: number;
  max_writes_per_hour: number;
  max_consecutive_denies: number;
}

export type CircuitBreakerCheck =
  | { allowed: true }
  | {
      allowed: false;
      code: "rate_limit_calls_per_minute" | "rate_limit_writes_per_hour" | "circuit_breaker_tripped";
      message: string;
      retry_after_seconds: number;
    };

interface AgentWindowState {
  callTimestampsMs: number[];
  writeTimestampsMs: number[];
  consecutiveDenies: number;
  trippedUntilMs: number;
}

function minDefined(
  a: number | undefined,
  b: number | undefined,
): number | undefined {
  if (typeof b !== "number" || b <= 0) return a;
  return a === undefined ? b : Math.min(a, b);
}

export function resolveEffectiveRateLimits(
  snapshot: PdpSnapshotPayload,
  agentId: string,
  targetSlug?: string,
): ResolvedRateLimits {
  let maxCallsPerMinute: number | undefined;
  let maxWritesPerHour: number | undefined;
  let maxConsecutiveDenies: number | undefined;
  const applyLayer = (layer: PdpRateLimits | undefined) => {
    if (!layer) return;
    maxCallsPerMinute = minDefined(maxCallsPerMinute, layer.max_calls_per_minute);
    maxWritesPerHour = minDefined(maxWritesPerHour, layer.max_writes_per_hour);
    maxConsecutiveDenies = minDefined(
      maxConsecutiveDenies,
      layer.max_consecutive_denies,
    );
  };
  applyLayer(snapshot.org.rate_limits);
  const agent = snapshot.agents.find((a) => a.id === agentId);
  if (agent?.team_id) {
    const team = snapshot.teams.find((t) => t.id === agent.team_id);
    applyLayer(team?.rate_limits);
  }
  for (const rule of snapshot.policy_rules) {
    const scopeMatches =
      rule.scope_type === "org" ||
      (rule.scope_type === "team" && agent?.team_id && rule.team_id === agent.team_id) ||
      (rule.scope_type === "agent" && rule.agent_id === agentId);
    if (!scopeMatches) continue;
    if (rule.target_slug && targetSlug && rule.target_slug !== targetSlug) continue;
    applyLayer(rule.rate_limits);
  }
  return {
    max_calls_per_minute: maxCallsPerMinute ?? DEFAULT_MAX_CALLS_PER_MINUTE,
    max_writes_per_hour: maxWritesPerHour ?? DEFAULT_MAX_WRITES_PER_HOUR,
    max_consecutive_denies: maxConsecutiveDenies ?? DEFAULT_MAX_CONSECUTIVE_DENIES,
  };
}

export class SlidingWindowCircuitBreaker {
  private readonly agents = new Map<string, AgentWindowState>();

  private getOrCreate(agentId: string): AgentWindowState {
    let state = this.agents.get(agentId);
    if (!state) {
      state = {
        callTimestampsMs: [],
        writeTimestampsMs: [],
        consecutiveDenies: 0,
        trippedUntilMs: 0,
      };
      this.agents.set(agentId, state);
    }
    return state;
  }

  reset(agentId?: string): void {
    if (agentId) {
      this.agents.delete(agentId);
      return;
    }
    this.agents.clear();
  }

  checkBeforeCall(
    agentId: string,
    limits: ResolvedRateLimits,
    isWrite: boolean,
    nowMs = Date.now(),
  ): CircuitBreakerCheck {
    const state = this.getOrCreate(agentId);
    state.callTimestampsMs = state.callTimestampsMs.filter((t) => nowMs - t < 60_000);
    state.writeTimestampsMs = state.writeTimestampsMs.filter((t) => nowMs - t < 3_600_000);

    if (state.trippedUntilMs > nowMs || state.consecutiveDenies >= limits.max_consecutive_denies) {
      const retrySec = Math.max(1, Math.ceil((Math.max(state.trippedUntilMs, nowMs + 60_000) - nowMs) / 1000));
      return {
        allowed: false,
        code: "circuit_breaker_tripped",
        message: "Agent loop circuit breaker tripped after " + state.consecutiveDenies + " consecutive policy denials.",
        retry_after_seconds: retrySec,
      };
    }

    if (state.callTimestampsMs.length >= limits.max_calls_per_minute) {
      const oldest = state.callTimestampsMs[0] ?? nowMs;
      return {
        allowed: false,
        code: "rate_limit_calls_per_minute",
        message: "Rate limit exceeded: max " + limits.max_calls_per_minute + " tool calls per minute.",
        retry_after_seconds: Math.max(1, Math.ceil((oldest + 60_000 - nowMs) / 1000)),
      };
    }

    if (isWrite) {
      return this.checkWriteLimit(agentId, limits, nowMs);
    }

    return { allowed: true };
  }

  checkWriteLimit(
    agentId: string,
    limits: ResolvedRateLimits,
    nowMs = Date.now(),
  ): CircuitBreakerCheck {
    const state = this.getOrCreate(agentId);
    state.writeTimestampsMs = state.writeTimestampsMs.filter((t) => nowMs - t < 3_600_000);
    if (state.writeTimestampsMs.length >= limits.max_writes_per_hour) {
      const oldest = state.writeTimestampsMs[0] ?? nowMs;
      return {
        allowed: false,
        code: "rate_limit_writes_per_hour",
        message: "Write rate limit exceeded: max " + limits.max_writes_per_hour + " write calls per hour.",
        retry_after_seconds: Math.max(1, Math.ceil((oldest + 3_600_000 - nowMs) / 1000)),
      };
    }
    return { allowed: true };
  }

  recordOutcome(
    agentId: string,
    params: { isWrite: boolean; decision: "allow" | "deny"; maxConsecutiveDenies: number },
    nowMs = Date.now(),
  ): void {
    const state = this.getOrCreate(agentId);
    state.callTimestampsMs.push(nowMs);
    if (params.isWrite && params.decision === "allow") {
      state.writeTimestampsMs.push(nowMs);
    }
    if (params.decision === "deny") {
      state.consecutiveDenies += 1;
      if (state.consecutiveDenies >= params.maxConsecutiveDenies) {
        state.trippedUntilMs = nowMs + 60_000;
      }
    } else {
      state.consecutiveDenies = 0;
      state.trippedUntilMs = 0;
    }
  }
}
