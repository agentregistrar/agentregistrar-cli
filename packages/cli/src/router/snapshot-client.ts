import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  PdpSignedSnapshotEnvelopeSchema,
  PdpSnapshotPayloadSchema,
  type PdpSnapshotPayload,
  type PdpSnapshotPolicyRule,
  type PdpSnapshotTarget,
  type PdpSnapshotTargetTool,
} from "@agentregistrar/shared/schemas/pdp";
import {
  mergeLocalPolicyIntoCloudSnapshot,
  type ResolvedLocalPolicy,
} from "../local-policy.js";
import type { LocalTargetConfig } from "../local-store.js";
import type { PolicyMode } from "../policy-packs/index.js";
import type { RouterJwksVerifier } from "./jwt-verify.js";

function deterministicUuid(seed: string): string {
  const hash = createHash("sha256").update(seed).digest();
  hash[6] = (hash[6]! & 0x0f) | 0x40;
  hash[8] = (hash[8]! & 0x3f) | 0x80;
  const hex = hash.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export interface SnapshotSyncStatus {
  ready: boolean;
  offline: boolean;
  policy_version: number | null;
  etag: string | null;
  last_sync_at: string | null;
  last_error: string | null;
}

export class RouterSnapshotManager {
  private readonly controlPlaneUrl: string | null;
  private readonly gatewayKey: string | null;
  private readonly offlineSnapshotPath: string | null;
  private readonly allowUnsignedSnapshot: boolean;
  private readonly staticSnapshot: PdpSnapshotPayload | null;
  private readonly localPolicyOverlay: ResolvedLocalPolicy | null;
  private readonly modeOverride?: PolicyMode;
  private readonly jwksVerifier: RouterJwksVerifier;
  private readonly refreshIntervalMs: number;
  private readonly maxStalenessSeconds: number;
  private readonly requestTimeoutMs: number;
  private readonly onPolicyVersionChange?: (newVersion: number) => void;
  private readonly getBearerToken?: () => Promise<string | null>;
  private readonly onUnauthorizedRefresh?: () => Promise<string | null>;
  private readonly localTargetsProvider?: () => LocalTargetConfig[];

  private snapshot: PdpSnapshotPayload | null = null;
  private verifiedOrgId: string | null = null;
  private lastVerifiedPolicyVersion: number | null = null;
  private localTargetSlugs = new Set<string>();
  private etag: string | null = null;
  private lastSyncMs = 0;
  private lastError: string | null = null;
  private timer: NodeJS.Timeout | null = null;
  private inflight: Promise<void> | null = null;

  constructor(params: {
    controlPlaneUrl?: string;
    gatewayKey?: string;
    offlineSnapshotPath?: string;
    allowUnsignedSnapshot?: boolean;
    staticSnapshot?: PdpSnapshotPayload;
    localPolicyOverlay?: ResolvedLocalPolicy | null;
    modeOverride?: PolicyMode;
    jwksVerifier: RouterJwksVerifier;
    refreshIntervalMs?: number;
    maxStalenessSeconds?: number;
    requestTimeoutMs?: number;
    onPolicyVersionChange?: (newVersion: number) => void;
    getBearerToken?: () => Promise<string | null>;
    onUnauthorizedRefresh?: () => Promise<string | null>;
    localTargetsProvider?: () => LocalTargetConfig[];
  }) {
    this.controlPlaneUrl = params.controlPlaneUrl
      ? params.controlPlaneUrl.replace(/\/+$/, "")
      : null;
    this.gatewayKey = params.gatewayKey ?? null;
    this.offlineSnapshotPath = params.offlineSnapshotPath ?? null;
    this.allowUnsignedSnapshot = params.allowUnsignedSnapshot ?? false;
    this.staticSnapshot = params.staticSnapshot ?? null;
    this.localPolicyOverlay = params.localPolicyOverlay ?? null;
    this.modeOverride = params.modeOverride;
    this.jwksVerifier = params.jwksVerifier;
    this.refreshIntervalMs = params.refreshIntervalMs ?? 30_000;
    this.maxStalenessSeconds = params.maxStalenessSeconds ?? 300;
    this.requestTimeoutMs = params.requestTimeoutMs ?? 10_000;
    this.onPolicyVersionChange = params.onPolicyVersionChange;
    this.getBearerToken = params.getBearerToken;
    this.onUnauthorizedRefresh = params.onUnauthorizedRefresh;
    this.localTargetsProvider = params.localTargetsProvider;
  }

  async start(): Promise<void> {
    await this.syncOnce();
    if (!this.offlineSnapshotPath && !this.staticSnapshot && this.refreshIntervalMs > 0) {
      this.timer = setInterval(() => {
        void this.syncOnce();
      }, this.refreshIntervalMs);
      this.timer.unref();
    }
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async invalidate(): Promise<{ ok: boolean; policy_version: number | null; error: string | null }> {
    this.etag = null;
    await this.syncOnce();
    return {
      ok: this.snapshot !== null && this.lastError === null,
      policy_version: this.snapshot?.org.policy_version ?? null,
      error: this.lastError,
    };
  }

  async syncOnce(): Promise<void> {
    if (this.inflight) {
      return this.inflight;
    }
    this.inflight = this.doSync().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private mergeLocalTargets(verified: PdpSnapshotPayload): {
    payload: PdpSnapshotPayload;
    localSlugs: Set<string>;
  } {
    const localSlugs = new Set<string>();
    const localTargets = this.localTargetsProvider?.() ?? [];
    if (localTargets.length === 0) {
      return { payload: verified, localSlugs };
    }

    const existingSlugs = new Set(verified.targets.map((t) => t.slug));
    const appendedTargets: PdpSnapshotTarget[] = [];
    const appendedRules: PdpSnapshotPolicyRule[] = [];

    for (const localTarget of localTargets) {
      if (existingSlugs.has(localTarget.slug)) {
        continue;
      }

      const targetId = deterministicUuid(`target:${localTarget.slug}`);
      const tools: PdpSnapshotTargetTool[] = (localTarget.tools ?? []).map((t) => ({
        tool_name: t.name,
        access_class: t.access_class,
        read_only_hint: t.read_only_hint,
        destructive_hint: t.destructive_hint,
        capability_kind: t.capability_kind,
        ...(t.sql_arg_path ? { sql_arg_path: t.sql_arg_path } : {}),
        ...(t.database_arg_path ? { database_arg_path: t.database_arg_path } : {}),
      }));

      appendedTargets.push({
        id: targetId,
        slug: localTarget.slug,
        name: localTarget.name,
        catalog_version: 1,
        tools,
      });

      const writeToolNames = tools
        .filter((t) => t.access_class !== "read")
        .map((t) => t.tool_name)
        .slice(0, 500);
      const destructiveToolNames = tools
        .filter((t) => t.access_class !== "read" && t.destructive_hint)
        .map((t) => t.tool_name)
        .slice(0, 500);
      const hasSqlTools = tools.some((t) => t.capability_kind === "sql_query");
      const preset = localTarget.preset ?? "read-only";

      const sqlPolicy = hasSqlTools
        ? preset === "read-only" || preset === "strict"
          ? {
              allowed_statement_classes: ["read_only" as const],
              on_ambiguous: "deny" as const,
            }
          : {
              allowed_statement_classes: ["read_only" as const, "write" as const],
              stepup_statement_classes: ["ddl_destructive" as const],
              on_ambiguous: "deny" as const,
            }
        : undefined;

      appendedRules.push({
        id: deterministicUuid(`rule:${localTarget.slug}`),
        scope_type: "org",
        team_id: null,
        agent_id: null,
        target_id: targetId,
        target_slug: localTarget.slug,
        max_access: preset === "read-only" || preset === "strict" ? "read" : "write",
        allowed_tools: null,
        denied_tools: [],
        denied_databases: [],
        stepup_tools:
          preset === "strict"
            ? writeToolNames
            : preset === "standard"
              ? destructiveToolNames
              : [],
        require_signed_agent_token: false,
        priority: 100,
        ...(sqlPolicy ? { sql_policy: sqlPolicy } : {}),
      });

      existingSlugs.add(localTarget.slug);
      localSlugs.add(localTarget.slug);
    }

    if (appendedTargets.length === 0) {
      return { payload: verified, localSlugs };
    }

    // Never modify verified.org ceilings or verified.agents statuses.
    const merged = PdpSnapshotPayloadSchema.parse({
      ...verified,
      targets: [...verified.targets, ...appendedTargets],
      policy_rules: [...verified.policy_rules, ...appendedRules],
    });
    return { payload: merged, localSlugs };
  }

  private applySnapshot(next: PdpSnapshotPayload, nextEtag: string | null): void {
    const prevVersion = this.snapshot?.org.policy_version ?? null;
    const withLocalTargets = this.mergeLocalTargets(next);
    const finalPayload =
      this.localPolicyOverlay && !this.staticSnapshot
        ? mergeLocalPolicyIntoCloudSnapshot(
            withLocalTargets.payload,
            this.localPolicyOverlay,
            this.modeOverride,
          )
        : withLocalTargets.payload;
    this.snapshot = finalPayload;
    if (this.staticSnapshot) {
      this.localTargetSlugs = new Set(finalPayload.targets.map((t) => t.slug));
    } else {
      this.localTargetSlugs = withLocalTargets.localSlugs;
    }
    this.etag = nextEtag;
    this.lastSyncMs = Date.now();
    this.lastError = null;
    if (prevVersion !== null && finalPayload.org.policy_version !== prevVersion) {
      this.onPolicyVersionChange?.(finalPayload.org.policy_version);
    }
  }

  getLocalTargetSlugs(): ReadonlySet<string> {
    return this.localTargetSlugs;
  }

  private async doSync(): Promise<void> {
    if (this.staticSnapshot) {
      this.applySnapshot(this.staticSnapshot, null);
      return;
    }
    if (this.offlineSnapshotPath) {
      try {
        const rawText = readFileSync(this.offlineSnapshotPath, "utf8").trim();
        if (rawText.startsWith("eyJ")) {
          const verified = await this.jwksVerifier.verifySnapshotJwt(rawText);
          this.applySnapshot(verified, null);
          return;
        }
        const parsed = JSON.parse(rawText) as Record<string, unknown>;
        // Security invariant (P1): NEVER load trust-anchor JWKS from inside the
        // offline snapshot file itself (must be configured via --jwks-file or control plane).
        if (parsed && typeof parsed === "object" && typeof parsed.snapshot_jwt === "string") {
          const verified = await this.jwksVerifier.verifySnapshotJwt(parsed.snapshot_jwt);
          this.applySnapshot(verified, typeof parsed.etag === "string" ? parsed.etag : null);
          return;
        }
        if (!this.allowUnsignedSnapshot) {
          this.lastError = "unsigned_offline_snapshot_rejected";
          return;
        }
        const payload = PdpSnapshotPayloadSchema.parse(parsed);
        this.applySnapshot(payload, null);
      } catch (err) {
        this.lastError = err instanceof Error ? err.message : "offline_snapshot_invalid";
      }
      return;
    }

    const authToken = this.gatewayKey ?? (await this.getBearerToken?.()) ?? null;
    if (!this.controlPlaneUrl || !authToken) {
      this.lastError = "missing_gateway_credentials";
      return;
    }

    try {
      const fetchSnapshot = (token: string) => {
        const headers: Record<string, string> = {
          authorization: "Bearer " + token,
          accept: "application/json",
        };
        if (this.etag) {
          headers["if-none-match"] = this.etag;
        }
        return fetch(this.controlPlaneUrl + "/api/pdp/v1/sync/snapshot", {
          method: "GET",
          headers,
          signal: AbortSignal.timeout(this.requestTimeoutMs),
        });
      };

      let resp = await fetchSnapshot(authToken);
      if (resp.status === 401 && !this.gatewayKey && this.onUnauthorizedRefresh) {
        const refreshed = await this.onUnauthorizedRefresh();
        if (refreshed) {
          resp = await fetchSnapshot(refreshed);
        }
      }
      if (resp.status === 304) {
        if (!this.snapshot) {
          this.lastError = "received_304_without_snapshot";
          return;
        }
        this.lastSyncMs = Date.now();
        this.lastError = null;
        return;
      }
      if (!resp.ok) {
        this.lastError = "snapshot_http_" + resp.status;
        return;
      }
      const rawJson: unknown = await resp.json();
      const envelope = PdpSignedSnapshotEnvelopeSchema.parse(rawJson);
      const verified = await this.jwksVerifier.verifySnapshotJwt(
        envelope.snapshot_jwt,
        { maxStalenessSeconds: this.maxStalenessSeconds },
      );
      if (verified.org.policy_version !== envelope.policy_version) {
        this.lastError = "snapshot_policy_version_mismatch";
        return;
      }
      if (this.verifiedOrgId !== null && verified.org.id !== this.verifiedOrgId) {
        this.lastError = "snapshot_org_mismatch";
        return;
      }
      if (
        this.lastVerifiedPolicyVersion !== null &&
        verified.org.policy_version < this.lastVerifiedPolicyVersion
      ) {
        this.lastError = "snapshot_policy_version_rollback";
        return;
      }
      this.verifiedOrgId = verified.org.id;
      this.lastVerifiedPolicyVersion = verified.org.policy_version;
      const respEtag = resp.headers.get("etag")?.trim() || envelope.etag;
      this.applySnapshot(verified, respEtag);
    } catch (err) {
      this.lastError = err instanceof Error ? err.message.slice(0, 120) : "snapshot_sync_failed";
    }
  }

  getSnapshot(): PdpSnapshotPayload | null {
    if (!this.snapshot) return null;
    if (this.offlineSnapshotPath || this.staticSnapshot) {
      return this.snapshot;
    }
    const ageSec = (Date.now() - this.lastSyncMs) / 1000;
    if (ageSec > this.maxStalenessSeconds) {
      return null;
    }
    return this.snapshot;
  }

  getStatus(): SnapshotSyncStatus {
    const active = this.getSnapshot();
    return {
      ready: active !== null,
      offline: this.offlineSnapshotPath !== null || this.staticSnapshot !== null,
      policy_version: active?.org.policy_version ?? this.snapshot?.org.policy_version ?? null,
      etag: this.etag,
      last_sync_at: this.lastSyncMs > 0 ? new Date(this.lastSyncMs).toISOString() : null,
      last_error: this.lastError,
    };
  }
}
