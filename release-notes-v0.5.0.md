# agentregistrar-cli v0.5.0 & gateway-sidecar v0.3.0

This release upgrades `@agentregistrar/cli` (`0.5.0`) and `@agentregistrar/gateway-sidecar` (`0.3.0`) onto the vendor-neutral **`@agentregistrar/wag@0.2.0`** SDK, standardizes Agent Registrar gateway access tokens on **RFC 9068 `at+jwt`**, and removes legacy Mode C (`ar-agent+jwt` / `X-Agent-Token` / `X-Agent-Id`) custom tokens.

## Breaking Changes

- **RFC 9068 `at+jwt` replaces custom `ar-gw-access+jwt`:** Mode D Path D1 (`--inbound-auth ar-as|wag` and gateway sidecar) now verifies RFC 9068 `typ: "at+jwt"` gateway access tokens carrying `org_id`, `team_id`, `maintainer_sub` (renamed from `steward_sub`), `external_iss`, `external_sub`, and `act`. Corporate human IdP `at+jwt` tokens on Mode A/B pass through untouched whenever `iss !== brokerIssuer`.
- **Mode C (`ar-agent+jwt` / `X-Agent-Token` / `X-Agent-Id`) removed:** All `X-Agent-Token`, `X-Agent-Id`, and `ar-agent+jwt` handling has been removed across the CLI router, `gateway eject`, local policy schemas, and in-VPC sidecar (`ar-pdp-snapshot+jwt`, `ar-stepup+jwt` / `X-Stepup-Token`, and `ar-cli+jwt` remain intact).
- **CLI flag & policy schema renames:**
  - `agentregistrar policies set`: `--require-signed-agent-token` -> `--require-wag-auth` (policy field `require_wag_auth`, deny reason `wag_auth_required`).
  - `agentregistrar policies explain`: `--signed-token` -> `--wag-auth` (payload field `has_wag_auth`).
  - `.agentregistrar.yaml` and built-in Policy Packs: `require_signed_agent_token` -> `require_wag_auth`.
- **Direct WAG (`oauth-wag+jwt`) claims:** Reads `maintainer` (renamed from `ar_steward`) and drops `platform` / `agent_id` assumptions.

## `@agentregistrar/cli` `0.5.0`

- **Adopts `@agentregistrar/wag@^0.2.0`:** Replaces hand-rolled WAG verification, discovery, SSRF, JWKS, and RFC 7523 / RFC 8693 exchange helpers in `router/jwt-verify.ts`, `oauth/wag-provider.ts`, and `commands/wag.ts` with `@agentregistrar/wag` (`verifyAccessToken`, `verifyWagToken`, `exchangeWagGrant`, `exchangeTokenForWag`, `discoverWagIssuer`, `JwksCache`, `assertSafeUrl`).
- **WAG 0.2.0 security semantics:** Enforces exact `iss` string comparison (no trailing-slash normalization), rejects `crit` / forbidden JWS header parameters, and fails closed on shared multi-tenant issuers without tenant scoping.
- **`agentregistrar gateway eject`:** Targets `ghcr.io/agentregistrar/gateway-sidecar:0.3.0` and removes legacy `x-agent-id` / `x-agent-token` headers from generated `agentgateway` configs.

## `@agentregistrar/gateway-sidecar` `0.3.0`

- **Adopts `@agentregistrar/wag@^0.2.0`:** Rewrites `mode-d.ts` on `verifyAccessToken` / `verifyWagToken` / `discoverWagIssuer` / `JwksCache` / `assertSafeUrl` with exact `iss` matching, `crit` rejection, fail-closed shared issuers, and Mode A/B coexistence for `at+jwt`.
- **Removes Mode C across HTTP (`:4100`) and Envoy v3 gRPC (`:4101`):** Drops `x-agent-token`, `x-agent-id`, `agent_token`, `header_agent_id`, and `verifyAgentToken*` while keeping `ar-pdp-snapshot+jwt` and `X-Stepup-Token` (`ar-stepup+jwt`).
