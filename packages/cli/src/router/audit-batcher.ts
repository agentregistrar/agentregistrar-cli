import type { EvaluatePolicyResult } from "@agentregistrar/broker-core/pdp/evaluate";
import type { PdpDecisionEventIngestItem } from "@agentregistrar/shared/schemas/pdp";

function sanitizeField(val: string | null | undefined, maxLen: number): string | null {
  if (!val) return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed.slice(0, maxLen) : null;
}

export class RouterAuditBatcher {
  private readonly controlPlaneUrl: string | null;
  private readonly gatewayKey: string | null;
  private readonly batchSize: number;
  private readonly flushIntervalMs: number;
  private readonly maxQueueSize: number;
  private readonly queue: PdpDecisionEventIngestItem[] = [];
  private timer: NodeJS.Timeout | null = null;
  private inflight: Promise<void> | null = null;

  constructor(params: {
    controlPlaneUrl?: string;
    gatewayKey?: string;
    batchSize?: number;
    flushIntervalMs?: number;
    maxQueueSize?: number;
  }) {
    this.controlPlaneUrl = params.controlPlaneUrl
      ? params.controlPlaneUrl.replace(/\/+$/, "")
      : null;
    this.gatewayKey = params.gatewayKey ?? null;
    this.batchSize = params.batchSize ?? 25;
    this.flushIntervalMs = params.flushIntervalMs ?? 5_000;
    this.maxQueueSize = params.maxQueueSize ?? 1_000;
  }

  start(): void {
    if (!this.controlPlaneUrl || !this.gatewayKey || this.timer) return;
    this.timer = setInterval(() => {
      void this.flush();
    }, this.flushIntervalMs);
    this.timer.unref();
  }

  async stop(): Promise<void> {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    await this.flush();
  }

  enqueue(params: {
    result: EvaluatePolicyResult;
    targetSlug: string;
    requestedTool: string | null;
  }): void {
    if (!this.controlPlaneUrl || !this.gatewayKey) return;
    const { result, targetSlug, requestedTool } = params;
    const item: PdpDecisionEventIngestItem = {
      decision_id: sanitizeField(result.decision_id, 128) ?? "dec_unknown",
      agent_id: sanitizeField(result.agent_id, 128),
      owner_type: result.owner_type,
      caller_sub: sanitizeField(result.human_sub, 256),
      steward_human_id: sanitizeField(result.steward_human_id, 128),
      target_slug: sanitizeField(targetSlug, 64) ?? "unknown",
      propagation_mode: result.propagation_mode,
      decision: result.decision,
      reason_code: sanitizeField(result.reason_code, 128) ?? "unknown",
      effective_mode: result.effective_mode === "none" ? null : result.effective_mode,
      requested_tool: sanitizeField(requestedTool, 128),
      allowed_tools_count: Math.min(10_000, Math.max(0, result.allowed_tools.length)),
      policy_version: result.policy_version && result.policy_version > 0 ? result.policy_version : null,
      ...(result.matched_rule_id
        ? { matched_rule_id: sanitizeField(result.matched_rule_id, 128) }
        : {}),
      ...(result.sql_inspection
        ? {
            sql_statement_class: result.sql_inspection.statement_class,
            referenced_tables: result.sql_inspection.referenced_tables
              .slice(0, 64)
              .map((t) => sanitizeField(t, 256))
              .filter((t): t is string => t !== null),
          }
        : {}),
      ...(result.would_deny !== undefined ? { would_deny: result.would_deny } : {}),
      ...(result.monitor_would_deny !== undefined
        ? { monitor_would_deny: result.monitor_would_deny }
        : {}),
      ...(result.shadow_reason_code
        ? { shadow_reason_code: sanitizeField(result.shadow_reason_code, 128) }
        : {}),
      evaluated_at: new Date().toISOString(),
    };
    if (this.queue.length >= this.maxQueueSize) {
      this.queue.shift();
    }
    this.queue.push(item);
    if (this.queue.length >= this.batchSize) {
      void this.flush();
    }
  }

  getQueueSize(): number {
    return this.queue.length;
  }

  flush(): Promise<void> {
    if (!this.controlPlaneUrl || !this.gatewayKey || this.queue.length === 0) {
      return Promise.resolve();
    }
    if (this.inflight) return this.inflight;
    this.inflight = this.drain().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private async drain(): Promise<void> {
    while (this.queue.length > 0 && this.controlPlaneUrl && this.gatewayKey) {
      const batch = this.queue.slice(0, Math.min(this.batchSize, 500));
      try {
        const resp = await fetch(this.controlPlaneUrl + "/api/pdp/v1/events/ingest", {
          method: "POST",
          headers: {
            authorization: "Bearer " + this.gatewayKey,
            "content-type": "application/json",
          },
          body: JSON.stringify({ events: batch }),
          signal: AbortSignal.timeout(10_000),
        });
        if (resp.ok || resp.status === 400 || resp.status === 422) {
          this.queue.splice(0, batch.length);
          continue;
        }
        break;
      } catch {
        break;
      }
    }
  }
}
