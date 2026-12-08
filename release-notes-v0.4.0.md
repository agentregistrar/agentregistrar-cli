# agentregistrar-cli v0.4.0 & gateway-sidecar v0.2.0

This release adds end-to-end Workload Authorization Grant (WAG) support (`draft-carleton-workload-authz-grant-02` and MCP `ext-auth`) to both `@agentregistrar/cli` (`0.4.0`) and `@agentregistrar/gateway-sidecar` (`0.2.0`).

## @agentregistrar/cli 0.4.0

- **`agentregistrar wag` CLI commands:**
  - `agentregistrar wag info` prints your organization's dedicated WAG issuer URL, OIDC discovery URL, RFC 8414 metadata URL, JWKS URL, and active signing key.
  - `agentregistrar wag mint --aud <as_issuer>` mints a 45-second ES256 `oauth-wag+jwt` assertion for scripts, CI runners, and custom agents.
  - `agentregistrar wag exchange --resource <mcp_url>` runs RFC 9728/8414 discovery, mints a WAG, and performs the RFC 7523 `jwt-bearer` exchange for a short-lived Bearer access token.
  - `agentregistrar wag issuers list|add|remove|test` manages trusted external workload issuers (`org_trusted_workload_issuers`) from the terminal.
- **Headless outbound WAG client (`targets add --wag` and `arctl router`):**
  - `agentregistrar targets add <slug> <url> --wag` configures headless zero-key authentication against WAG-enabled MCP servers with zero secrets stored in `targets.json`.
  - `arctl router` automatically exchanges WAGs in memory, refreshes tokens at 80% lifetime, and retries transparently on HTTP 401.
- **Inbound Mode D WAG guardrails (`arctl router --listen --inbound-auth <wag|ar-as>`):**
  - Serves RFC 9728 `/.well-known/oauth-protected-resource` when `--public-url` or `--inbound-auth` is set.
  - Verifies both Agent Registrar ES256 gateway access tokens (`ar-gw-access+jwt`) and direct inbound WAGs (including Claude Tag shared-issuer tenant binding) offline against signed policy snapshots, strips inbound `Authorization` headers before forwarding upstream, and enforces the full 4-layer PDP (`tools/list` filtering, SQL firewall, argument rules, circuit breakers, approvals, and instant kill switch).
- **WAG detection in `agentregistrar scan`:**
  - Extracts RFC 8414 `authorization_grant_profiles_supported` and highlights remote MCP servers that advertise `urn:ietf:params:oauth:grant-profile:wag`.

## @agentregistrar/gateway-sidecar 0.2.0

- **Mode D (`mode_d_wag`) offline verification on HTTP and Envoy v3 gRPC:**
  - Path D1 verifies Agent Registrar ES256 `ar-gw-access+jwt` tokens offline against Broker JWKS with strict `org_id`, `aud` (`GATEWAY_RESOURCE_URI` / `snapshot.gateway_resources`), and active agent checks.
  - Path D2 verifies direct inbound WAGs offline against `snapshot.trusted_workload_issuers[].cached_jwks` (with optional bounded `ALLOW_LIVE_WAG_JWKS_REFRESH=true`), enforcing shared-issuer tenant/prefix bindings, fail-closed read-safe ceilings for unseen auto-provisioned agents, and immediate `403 agent_revoked` kill-switch enforcement.
  - Emits `x-ar-external-iss` and `x-ar-external-sub` attribution headers and ships sanitized `mode_d_wag` decision events (zero raw JWTs or SQL text).
