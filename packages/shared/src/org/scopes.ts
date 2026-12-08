/**
 * Browser-safe Org Management API scope vocabulary and metadata.
 *
 * Re-exported by `@agentregistrar/shared/client` so `apps/portal` can render
 * risk-tiered scope pickers without importing Node built-ins.
 */

export const ORG_API_KEY_SCOPES = [
  "org:read",
  "audit:read",
  "agents:revoke",
  "agents:write",
  "policies:write",
  "gateways:write",
] as const;

export type OrgApiKeyScope = (typeof ORG_API_KEY_SCOPES)[number];

export type OrgApiKeyScopeRiskTier = "read" | "containment" | "write";

export interface OrgApiKeyScopeMetadata {
  value: OrgApiKeyScope;
  label: string;
  tier: OrgApiKeyScopeRiskTier;
  tierLabel: string;
  hint: string;
}

export const ORG_API_KEY_SCOPE_METADATA: readonly OrgApiKeyScopeMetadata[] = [
  {
    value: "org:read",
    label: "org:read",
    tier: "read",
    tierLabel: "Read-only",
    hint: "Read organization overview, ceilings, teams, members, domains, gateways, targets, policies, agents, and policy explanations.",
  },
  {
    value: "audit:read",
    label: "audit:read",
    tier: "read",
    tierLabel: "Read-only",
    hint: "Query gateway decision audit logs and organization admin audit events.",
  },
  {
    value: "agents:revoke",
    label: "agents:revoke",
    tier: "containment",
    tierLabel: "Containment",
    hint: "Fail-closed kill switch only: revoke org or team agents during incidents without creating or reactivating agents.",
  },
  {
    value: "agents:write",
    label: "agents:write",
    tier: "write",
    tierLabel: "Write",
    hint: "Create or reactivate org/team service agents, revoke agents, and configure custom-domain agent email settings.",
  },
  {
    value: "policies:write",
    label: "policies:write",
    tier: "write",
    tierLabel: "Write",
    hint: "Update organization access ceilings, create or update teams, and upsert or delete policy rules.",
  },
  {
    value: "gateways:write",
    label: "gateways:write",
    tier: "write",
    tierLabel: "Write",
    hint: "Create or revoke gateway connections and register or update MCP targets.",
  },
] as const;

const ORG_API_KEY_SCOPE_SET: ReadonlySet<string> = new Set(ORG_API_KEY_SCOPES);

/** True when `value` is a recognized Org API key scope. */
export function isOrgApiKeyScope(value: string): value is OrgApiKeyScope {
  return ORG_API_KEY_SCOPE_SET.has(value);
}

/** Deduplicates and orders scopes canonically, dropping unknown values. */
export function normalizeOrgApiKeyScopes(
  scopes: readonly string[],
): OrgApiKeyScope[] {
  const present = new Set(scopes.filter(isOrgApiKeyScope));
  return ORG_API_KEY_SCOPES.filter((scope) => present.has(scope));
}
