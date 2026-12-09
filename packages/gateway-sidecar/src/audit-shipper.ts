import type { SidecarConfig } from "./config.js";
import {
  containsSecretLikeToken,
  type PdpDecisionEventIngestItem,
} from "./contracts.js";
import type { EvaluatePolicyResult } from "@agentregistrar/broker-core/pdp/evaluate";

const MAX_INGEST_BATCH_LIMIT = 500;
const MAX_BACKOFF_MS = 30_000;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function sanitizeNullableField(
  value: string | null | undefined,
  maxLen: number,
): string | null {
  if (!value) {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  if (containsSecretLikeToken(trimmed)) {
    return "[redacted_credential]";
  }
  return trimmed.slice(0, maxLen);
}

function sanitizeRequiredField(
  value: string | null | undefined,
  maxLen: number,
  fallback: string,
): string {
  return sanitizeNullableField(value, maxLen) ?? fallback;
}

/**
 * Buffers sanitized decision audit records in a bounded in-memory ring queue
 * and ships batches asynchronously to `POST /api/pdp/v1/events/ingest`.
 *
 * Never buffers or transmits raw bearer tokens, `X-Stepup-Token`,
 * `X-Stepup-Token`, or MCP JSON-RPC arguments/responses.
 */
export class AuditShipper {
  private readonly config: SidecarConfig;
  private readonly queue: PdpDecisionEventIngestItem[] = [];
  private flushTimer: NodeJS.Timeout | null = null;
  private inFlightFlush: Promise<void> | null = null;
  private consecutiveFailures = 0;
  private nextRetryAtMs = 0;
  private droppedOverflowCount = 0;
  private stopped = false;

  constructor(config: SidecarConfig) {
    this.config = config;
  }

  /** Starts the periodic background batch shipper. */
  start(): void {
    if (!this.config.auditEnabled || this.flushTimer) {
      return;
    }
    this.stopped = false;
    this.flushTimer = setInterval(() => {
      if (!this.stopped) {
        void this.flush();
      }
    }, this.config.auditFlushIntervalMs);
    this.flushTimer.unref();
  }

  /** Stops the background timer and drains pending events before shutdown. */
  async stop(): Promise<void> {
    this.stopped = true;
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    if (!this.config.auditEnabled) {
      return;
    }
    // Wait for any active flush, then attempt one final best-effort drain.
    if (this.inFlightFlush) {
      await this.inFlightFlush;
    }
    this.nextRetryAtMs = 0;
    await this.flushAllPending();
  }

  /** Returns current queue depth and dropped-event telemetry. */
  getStats(): { queued: number; droppedOverflow: number } {
    return {
      queued: this.queue.length,
      droppedOverflow: this.droppedOverflowCount,
    };
  }

  /** Enqueues a sanitized decision record without blocking request evaluation. */
  enqueueDecision(params: {
    result: EvaluatePolicyResult;
    targetSlug: string;
    requestedTool: string | null;
  }): void {
    if (!this.config.auditEnabled) {
      return;
    }

    const { result, targetSlug, requestedTool } = params;
    const stewardHumanId =
      result.steward_human_id && UUID_PATTERN.test(result.steward_human_id)
        ? result.steward_human_id
        : null;
    const policyVersion =
      result.policy_version !== null && result.policy_version > 0
        ? result.policy_version
        : null;

    const item: PdpDecisionEventIngestItem = {
      decision_id: sanitizeRequiredField(
        result.decision_id,
        128,
        "dec_unknown",
      ),
      agent_id: sanitizeNullableField(result.agent_id, 128),
      owner_type: result.owner_type,
      caller_sub: sanitizeNullableField(result.human_sub, 256),
      steward_human_id: stewardHumanId,
      target_slug: sanitizeRequiredField(targetSlug, 64, "unknown"),
      propagation_mode: result.propagation_mode,
      decision: result.decision,
      reason_code: sanitizeRequiredField(result.reason_code, 128, "unknown"),
      effective_mode:
        result.effective_mode === "none" ? null : result.effective_mode,
      requested_tool: sanitizeNullableField(requestedTool, 128),
      allowed_tools_count: Math.min(
        10_000,
        Math.max(0, result.allowed_tools.length),
      ),
      policy_version: policyVersion,
      ...(result.matched_rule_id
        ? { matched_rule_id: sanitizeNullableField(result.matched_rule_id, 128) }
        : {}),
      ...(result.sql_inspection
        ? {
            sql_statement_class: result.sql_inspection.statement_class,
            referenced_tables: result.sql_inspection.referenced_tables
              .slice(0, 64)
              .map((t) => sanitizeNullableField(t, 256))
              .filter((t): t is string => t !== null),
          }
        : {}),
      ...(result.would_deny !== undefined ? { would_deny: result.would_deny } : {}),
      ...(result.monitor_would_deny !== undefined
        ? { monitor_would_deny: result.monitor_would_deny }
        : {}),
      ...(result.shadow_reason_code
        ? { shadow_reason_code: sanitizeNullableField(result.shadow_reason_code, 128) }
        : {}),
      evaluated_at: new Date().toISOString(),
    };

    if (this.queue.length >= this.config.auditQueueMaxSize) {
      this.queue.shift();
      this.droppedOverflowCount += 1;
    }
    this.queue.push(item);

    if (this.queue.length >= this.config.auditBatchSize) {
      void this.flush();
    }
  }

  /** Flushes up to one batch (single-flight) respecting backoff. */
  flush(): Promise<void> {
    if (!this.config.auditEnabled || this.queue.length === 0) {
      return Promise.resolve();
    }
    if (Date.now() < this.nextRetryAtMs) {
      return Promise.resolve();
    }
    if (this.inFlightFlush) {
      return this.inFlightFlush;
    }

    this.inFlightFlush = this.flushAllPending().finally(() => {
      this.inFlightFlush = null;
    });
    return this.inFlightFlush;
  }

  private async flushAllPending(): Promise<void> {
    const batchLimit = Math.min(
      this.config.auditBatchSize,
      MAX_INGEST_BATCH_LIMIT,
    );

    while (this.queue.length > 0 && Date.now() >= this.nextRetryAtMs) {
      const batch = this.queue.slice(0, batchLimit);
      const outcome = await this.sendBatch(batch);

      if (outcome === "sent") {
        this.queue.splice(0, batch.length);
        this.consecutiveFailures = 0;
        this.nextRetryAtMs = 0;
        continue;
      }

      if (outcome === "drop_bad_request") {
        this.queue.splice(0, batch.length);
        continue;
      }

      this.consecutiveFailures += 1;
      const delayMs = Math.min(
        MAX_BACKOFF_MS,
        1000 * Math.pow(2, Math.min(this.consecutiveFailures - 1, 5)),
      );
      this.nextRetryAtMs = Date.now() + delayMs;
      break;
    }
  }

  private async sendBatch(
    events: readonly PdpDecisionEventIngestItem[],
  ): Promise<"sent" | "retry" | "drop_bad_request"> {
    const url = `${this.config.controlPlaneUrl}/api/pdp/v1/events/ingest`;
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.config.gatewaySyncToken}`,
          "Content-Type": "application/json",
          "X-Sidecar-Instance": this.config.sidecarInstanceId,
        },
        body: JSON.stringify({ events }),
        signal: AbortSignal.timeout(this.config.requestTimeoutMs),
      });

      if (response.ok) {
        return "sent";
      }

      if (response.status === 400 || response.status === 422) {
        console.error(
          JSON.stringify({
            scope: "sidecar.audit_shipper",
            event: "audit_batch_rejected",
            status: response.status,
            count: events.length,
          }),
        );
        return "drop_bad_request";
      }

      console.error(
        JSON.stringify({
          scope: "sidecar.audit_shipper",
          event: "audit_batch_retry",
          status: response.status,
          count: events.length,
        }),
      );
      return "retry";
    } catch (error) {
      console.error(
        JSON.stringify({
          scope: "sidecar.audit_shipper",
          event: "audit_batch_network_error",
          error: error instanceof Error ? error.message : "network_error",
          count: events.length,
        }),
      );
      return "retry";
    }
  }
}
