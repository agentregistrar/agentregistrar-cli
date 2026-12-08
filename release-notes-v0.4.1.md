# agentregistrar-cli v0.4.1 & gateway-sidecar v0.2.1

This release hardens Workload Authorization Grant (WAG) verification across `@agentregistrar/cli` (`0.4.1`) and `@agentregistrar/gateway-sidecar` (`0.2.1`), adds **1-step Transitive Federation** (`Claude -> Agent Registrar -> Downstream MCP`), and introduces full WAG issuer & signing-key lifecycle management from the CLI.

## `@agentregistrar/cli` `0.4.1`

- **1-Step Transitive Federation & WAG Key Lifecycle (`agentregistrar wag`):**
  - `agentregistrar wag exchange --subject-token <wag> --audience <as_issuer> [--scope ...]` performs RFC 8693 `token-exchange` (`urn:ietf:params:oauth:token-type:wag`) for 1-step transitive federation without persisting static secrets.
  - `agentregistrar wag rotate-key` and `agentregistrar wag revoke-key <kid>` manage your organization's active ES256 WAG signing keys directly from the CLI.
  - `agentregistrar wag issuers add|update` supports `--issuer-url`, `--profile`, `--tenant-claim`, `--allow-outbound-wag`, `--allowed-outbound-audience`, and `--allowed-outbound-scope` for external workload issuers (Claude Managed Agents, Claude Tag, Okta, custom).
  - `agentregistrar auth token --scope wag --agent <id>` mints scoped headless tokens for CI runners and server agents.
- **Hardened Mode D Inbound Verification & Router Security (`arctl router`):**
  - Expanded offline Mode D verification to full multi-algorithm WebCrypto (`ES256`, `ES384`, `RS256`, `PS256`, `EdDSA`), normalized RFC 7515 `typ`, strict audience/org isolation, `jti` replay protection, and SSRF-hardened live JWKS refresh with per-issuer cooldowns.
  - Hardened upstream pool and gateway eject/sync flows for Mode D WAG targets and `/wag/<target>` routing.
  - Added dedicated router security test suite (`packages/cli/src/router/router-security.test.ts`).
- **MCP Score Rubric v2.0:**
  - Updated scorecard rubric and probe logic so headless WAG-only MCP servers receive full auth credit without penalizing absence of browser OAuth flows.

## `@agentregistrar/gateway-sidecar` `0.2.1`

- **Hardened Mode D Offline & Live-Refresh Verification (`mode-d.ts`, `snapshot-sync.ts`):**
  - Enforces authoritative `GATEWAY_RESOURCE_URI` canonical audience binding (cannot be overridden by inbound request headers) and `DEFAULT_MCP_TARGET` fallback.
  - Supports multi-algorithm asymmetric verification (`ES256`, `ES384`, `RS256`, `PS256`, `EdDSA`), `/wag/<target>` path parsing in Envoy v3 gRPC & HTTP servers, `x-ar-args-hash` step-up binding, and SSRF-protected `ALLOW_LIVE_WAG_JWKS_REFRESH` (plus dev-only `WAG_ALLOW_LOCALHOST`).
  - Added comprehensive Mode D unit test suite (`packages/gateway-sidecar/src/mode-d.test.ts`).
  - Updated build packaging and Docker image examples for `0.2.1`.
