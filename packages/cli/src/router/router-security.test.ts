import assert from "node:assert/strict";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { describe, it } from "node:test";
import type { PdpSnapshotPayload } from "@agentregistrar/shared/schemas/pdp";
import {
  InboundAuthError,
  RouterJwksVerifier,
  validateSsrfSafeJwksUri,
} from "./jwt-verify.js";
import { VirtualMcpRouterEngine } from "./router-core.js";
import { SlidingWindowCircuitBreaker } from "./circuit-breaker.js";
import { RouterAuditBatcher } from "./audit-batcher.js";
import { RouterSnapshotManager } from "./snapshot-client.js";
import { UpstreamMcpPool } from "./upstream-pool.js";
import { WagAuthError } from "../oauth/index.js";

const ORG_ID = "11111111-1111-4111-8111-111111111111";
const TEAM_ID = "22222222-2222-4222-8222-222222222222";
const HUMAN_ID = "33333333-3333-4333-8333-333333333333";
const ISSUER_ID = "44444444-4444-4444-8444-444444444444";
const TARGET_NOTION_ID = "66666666-6666-4666-8666-666666666666";
const TARGET_GH_ID = "77777777-7777-4777-8777-777777777777";
const RULE_MONITOR_ID = "88888888-8888-4888-8888-888888888888";

const BROKER_ISSUER = "https://agentregistrar.dev";
const EXTERNAL_ISSUER = "https://idp.partner.example";
const GW_RESOURCE_URI = "https://gw.acme.example/mcp";

function base64UrlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

function makeSnapshot(overrides?: Partial<PdpSnapshotPayload>): PdpSnapshotPayload {
  return {
    schema_version: 1,
    generated_at: new Date().toISOString(),
    org: {
      id: ORG_ID,
      slug: "acme",
      name: "Acme Corp",
      policy_version: 5,
      mode: "enforce",
      default_max_access: "write",
      denied_tools: ["delete_workspace"],
      denied_databases: [],
      stepup_tools: [],
    },
    teams: [
      {
        id: TEAM_ID,
        slug: "general",
        name: "General",
        max_access: "write",
        denied_tools: [],
        member_subs: ["alice@acme.example"],
      },
    ],
    agents: [
      {
        id: "agt_active_01",
        slug: "active-bot",
        status: "active",
        owner_type: "team",
        human_id: HUMAN_ID,
        owner_human_sub: "alice@acme.example",
        org_id: ORG_ID,
        team_id: TEAM_ID,
        steward_human_id: HUMAN_ID,
        steward_sub: "alice@acme.example",
        allowed_caller_subjects: ["alice@acme.example"],
        scopes: ["notion:write"],
      },
      {
        id: "agt_revoked_01",
        slug: "revoked-bot",
        status: "revoked",
        owner_type: "team",
        human_id: HUMAN_ID,
        owner_human_sub: "alice@acme.example",
        org_id: ORG_ID,
        team_id: TEAM_ID,
        steward_human_id: HUMAN_ID,
        steward_sub: "alice@acme.example",
        allowed_caller_subjects: ["alice@acme.example"],
        scopes: ["notion:write"],
      },
    ],
    targets: [
      {
        id: TARGET_NOTION_ID,
        slug: "notion",
        name: "Notion",
        catalog_version: 1,
        tools: [
          {
            tool_name: "search_pages",
            access_class: "read",
            read_only_hint: true,
            destructive_hint: false,
          },
          {
            tool_name: "create_page",
            access_class: "write",
            read_only_hint: false,
            destructive_hint: false,
          },
          {
            tool_name: "delete_workspace",
            access_class: "write",
            read_only_hint: false,
            destructive_hint: true,
          },
        ],
      },
      {
        id: TARGET_GH_ID,
        slug: "github",
        name: "GitHub",
        catalog_version: 1,
        tools: [
          {
            tool_name: "list_issues",
            access_class: "read",
            read_only_hint: true,
            destructive_hint: false,
          },
        ],
      },
    ],
    policy_rules: [],
    trusted_workload_issuers: [],
    gateway_resources: [],
    ...overrides,
  };
}

describe("CLI Router Security Hardening", () => {
  it("never allows monitor mode to override revoked agents or enforce-mode org ceilings, and enforces PDP on resources/* and prompts/*", async () => {
    const snapshot = makeSnapshot({
      policy_rules: [
        {
          id: RULE_MONITOR_ID,
          scope_type: "org",
          team_id: null,
          agent_id: null,
          target_id: TARGET_NOTION_ID,
          target_slug: "notion",
          mode: "monitor",
          max_access: "read",
          allowed_tools: null,
          denied_tools: [],
          denied_databases: [],
          stepup_tools: [],
          require_signed_agent_token: false,
          priority: 100,
        },
      ],
    });

    let upstreamToolCalls = 0;
    const fakeUpstream = {
      getTargetSlugs: () => ["notion", "github"],
      listTools: async (slug: string) =>
        slug === "notion"
          ? [
              { name: "search_pages", annotations: { readOnlyHint: true, destructiveHint: false } },
              { name: "create_page", annotations: { readOnlyHint: false, destructiveHint: false } },
              { name: "delete_workspace", annotations: { readOnlyHint: false, destructiveHint: true } },
            ]
          : [{ name: "list_issues", annotations: { readOnlyHint: true, destructiveHint: false } }],
      callTool: async () => {
        upstreamToolCalls += 1;
        return { content: [{ type: "text", text: "ok" }] };
      },
      listResources: async (slug: string) => ({
        resources: [{ uri: `mcp://${slug}/doc`, name: `${slug}-doc` }],
      }),
      readResource: async (slug: string, uri: string) => ({
        contents: [{ uri, text: `secret-${slug}` }],
      }),
      listPrompts: async (slug: string) => ({
        prompts: [{ name: "summarize" }],
      }),
      getPrompt: async (slug: string, name: string) => ({
        messages: [{ role: "user", content: `${slug}:${name}` }],
      }),
    };

    const jwksVerifier = new RouterJwksVerifier({});
    const snapshotManager = new RouterSnapshotManager({
      staticSnapshot: snapshot,
      jwksVerifier,
    });
    await snapshotManager.start();

    const engine = new VirtualMcpRouterEngine({
      defaultAgentId: "agt_revoked_01",
      callerSub: "alice@acme.example",
      callerScopes: ["notion:write"],
      modeOverride: "monitor",
      snapshotManager,
      jwksVerifier,
      circuitBreaker: new SlidingWindowCircuitBreaker(),
      auditBatcher: new RouterAuditBatcher({}),
      upstream: fakeUpstream,
    });

    // 1. Revoked agent MUST be denied in monitor mode
    const revokedCall = await engine.callTool({
      exposedName: "notion__search_pages",
      agentId: "agt_revoked_01",
    });
    assert.equal(revokedCall.isError, true);
    assert.match(revokedCall.content[0]?.text ?? "", /agent_revoked/);
    assert.equal(upstreamToolCalls, 0);

    // 2. Revoked agent sees 0 tools
    const revokedTools = await engine.listTools({ agentId: "agt_revoked_01" });
    assert.equal(revokedTools.tools.length, 0);

    // 3. Enforce-mode org ceiling blocks delete_workspace even when monitor rule matches
    const orgDenied = await engine.callTool({
      exposedName: "notion__delete_workspace",
      agentId: "agt_active_01",
    });
    assert.equal(orgDenied.isError, true);
    assert.match(orgDenied.content[0]?.text ?? "", /tool_not_allowed/);
    assert.equal(upstreamToolCalls, 0);

    // 4. Monitor-mode rule shadow-allows create_page for active agent
    const shadowAllowed = await engine.callTool({
      exposedName: "notion__create_page",
      agentId: "agt_active_01",
    });
    assert.notEqual(shadowAllowed.isError, true);
    assert.equal(upstreamToolCalls, 1);

    // 5. resources/* and prompts/* enforce PDP per target (github unauthorized!)
    const resList = await engine.listResources({ agentId: "agt_active_01" });
    assert.deepEqual(
      resList.resources.map((r) => r.uri),
      ["mcp://notion/doc"],
    );
    await assert.rejects(
      () =>
        engine.readResource({
          uri: "mcp://github/doc",
          targetSlug: "github",
          agentId: "agt_active_01",
        }),
      /Forbidden: resource access denied/,
    );

    const promptList = await engine.listPrompts({ agentId: "agt_active_01" });
    assert.deepEqual(
      promptList.prompts.map((p) => p.name),
      ["notion__summarize"],
    );
    await assert.rejects(
      () =>
        engine.getPrompt({
          name: "github__summarize",
          agentId: "agt_active_01",
        }),
      /Forbidden: prompt access denied/,
    );
  });

  it("verifies EdDSA multi-alg direct WAG tokens, blocks suspended stewards, and blocks SSRF URLs", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubJwk = publicKey.export({ format: "jwk" }) as {
      kty: "OKP";
      crv: "Ed25519";
      x: string;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    const headerB64 = base64UrlJson({
      alg: "EdDSA",
      typ: "application/oauth-wag+jwt",
      kid: "ed-k1",
    });
    const payloadB64 = base64UrlJson({
      iss: EXTERNAL_ISSUER,
      sub: "ed-agent-1",
      aud: GW_RESOURCE_URI,
      iat: nowSec,
      exp: nowSec + 60,
      jti: "jti-ed-1",
      scope: "mcp:tools",
    });
    const sigB64 = cryptoSign(
      null,
      Buffer.from(`${headerB64}.${payloadB64}`, "utf8"),
      privateKey,
    ).toString("base64url");
    const edJwt = `${headerB64}.${payloadB64}.${sigB64}`;

    // 1. Suspended steward (default_steward_sub: null) MUST fail closed
    const suspendedSnap = makeSnapshot({
      trusted_workload_issuers: [
        {
          id: ISSUER_ID,
          label: "EdDSA Partner",
          profile: "wag",
          issuer_url: EXTERNAL_ISSUER,
          cached_jwks: {
            keys: [{ ...pubJwk, kid: "ed-k1", alg: "EdDSA", use: "sig" }],
          },
          default_team_id: TEAM_ID,
          default_steward_human_id: HUMAN_ID,
          default_steward_sub: null,
          allowed_scopes: ["mcp:tools"],
          auto_provision_agents: true,
        },
      ],
    });

    const verifier = new RouterJwksVerifier({});
    await assert.rejects(
      () =>
        verifier.verifyInboundBearerToken(edJwt, {
          mode: "wag",
          snapshot: suspendedSnap,
          brokerIssuer: BROKER_ISSUER,
          expectedAudience: GW_RESOURCE_URI,
        }),
      (err: unknown) =>
        err instanceof InboundAuthError &&
        err.status === 403 &&
        err.code === "missing_accountable_steward",
    );

    // 2. Active steward succeeds and returns canonical modeDToken
    const activeSnap = makeSnapshot({
      trusted_workload_issuers: [
        {
          id: ISSUER_ID,
          label: "EdDSA Partner",
          profile: "wag",
          issuer_url: EXTERNAL_ISSUER,
          cached_jwks: {
            keys: [{ ...pubJwk, kid: "ed-k1", alg: "EdDSA", use: "sig" }],
          },
          default_team_id: TEAM_ID,
          default_steward_human_id: HUMAN_ID,
          default_steward_sub: "alice@acme.example",
          allowed_scopes: ["mcp:tools"],
          auto_provision_agents: true,
        },
      ],
    });
    const identity = await verifier.verifyInboundBearerToken(edJwt, {
      mode: "wag",
      snapshot: activeSnap,
      brokerIssuer: BROKER_ISSUER,
      expectedAudience: GW_RESOURCE_URI,
    });
    assert.equal(identity.tokenKind, "direct_wag");
    assert.equal(identity.modeDToken.valid, true);
    assert.equal(identity.modeDToken.agentId, null);

    // 3. SSRF URLs blocked
    for (const bad of [
      "https://127.0.0.1/jwks.json",
      "https://169.254.169.254/latest/meta-data/",
      "https://10.0.0.1/jwks.json",
      "https://[::1]/jwks.json",
      "https://[fc00::1]/jwks.json",
      "https://metadata.google.internal/jwks.json",
    ]) {
      assert.equal(await validateSsrfSafeJwksUri(bad, false), null);
    }
  });

  it("fails clearly when synthetic agt_inbound_wag or ephemeral agt_wag_* attempts outbound WAG minting", async () => {
    const pool = new UpstreamMcpPool(
      [
        {
          slug: "datadog",
          name: "Datadog",
          transport: "http",
          url: "https://mcp.datadog.example/mcp",
          auth: {
            type: "wag",
            audience: "https://as.datadog.example",
            token_endpoint: "https://as.datadog.example/oauth/token",
          },
          preset: "read-only",
          updated_at: new Date().toISOString(),
        },
      ],
      { wagAuth: { agentId: undefined } },
    );

    await assert.rejects(
      () => pool.listTools("datadog", false, "agt_inbound_wag"),
      (err: unknown) =>
        err instanceof WagAuthError && err.code === "outbound_wag_agent_unmapped",
    );
    await assert.rejects(
      () => pool.listTools("datadog", false, "agt_wag_0123456789abcdef"),
      (err: unknown) =>
        err instanceof WagAuthError && err.code === "outbound_wag_agent_unmapped",
    );

    // Real provisioned agents whose ID happens to start with `agt_wag_` (non-ephemeral) must NOT be falsely rejected as unmapped
    const res = pool.listTools("datadog", false, "agt_wag_e2e_org_a");
    await assert.rejects(
      () => res,
      (err: unknown) =>
        !(err instanceof WagAuthError && err.code === "outbound_wag_agent_unmapped"),
    );
  });
});
