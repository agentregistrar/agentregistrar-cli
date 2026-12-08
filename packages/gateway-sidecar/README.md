# `@agentregistrar/gateway-sidecar`

Optional, zero-DB, self-hostable in-VPC Policy Decision Point (PDP) sidecar for Agent Registrar Gateway Control Plane v1 & Mode D Workload Authorization Grant (WAG) verification (Apache-2.0).

## Capabilities

- **Signed Policy Snapshot Sync:** Polls `GET /api/pdp/v1/sync/snapshot` using `If-None-Match` (`304 Not Modified`), verifies the `ES256` `ar-pdp-snapshot+jwt` signature offline via `/.well-known/jwks.json` (with `kid` rotation refresh), enforces monotonic `policy_version` and org pinning, and fails closed on startup & `max_staleness_seconds` expiry.
- **Mode D Workload Authorization Grant (WAG) Verification:**
  - **Path D1 (`ar-gw-access+jwt`):** Offline `ES256` verification against Agent Registrar's Broker JWKS with strict `aud` (`GATEWAY_RESOURCE_URI` / `snapshot.gateway_resources`) and `org_id` binding.
  - **Path D2 (Direct WAG / Claude Tag):** Offline multi-alg (`ES256`, `ES384`, `RS256`, `PS256`, `EdDSA`) verification against `snapshot.trusted_workload_issuers[].cached_jwks` with optional SSRF-protected live JWKS refresh on unknown `kid` (`ALLOW_LIVE_WAG_JWKS_REFRESH=true`, 30s per-issuer cooldown).
  - Authoritative `GATEWAY_RESOURCE_URI` enforcement prevents untrusted `x-ar-gateway-resource-uri` / request payload overrides.
- **Push Invalidation Webhook:** Optional `POST /_sidecar/invalidate` verified via `X-AgentRegistrar-Signature` (`v1=<hex>` or `t=<ts>,v1=<hex>` HMAC-SHA256 over `${timestamp}.${rawBody}`) with single-flight coalesced re-sync.
- **Pure Local Evaluator:** Sub-millisecond in-memory evaluation matching the hosted PDP contract:
  - Fail-closed Mode A (`/a/<agent_id>/<target>`), Mode B (`act.sub` / `agent_id`), Mode C (`X-Agent-Id` / `ES256` `X-Agent-Token`), and Mode D (`/wag/<target>` + `oauth-wag+jwt` / `ar-gw-access+jwt`) conflict detection.
  - Human-owned (`owner_human_sub === caller_sub`) and team-owned (`steward_human_id` + `allowed_caller_subjects` / `team_members`) authorization.
  - 4-layer ceiling intersection (`caller_scopes ∩ org ∩ team ∩ agent`), SQL AST inspection, argument rules, and fail-closed tool classification (`read` iff `read_only_hint === true && destructive_hint !== true`).
  - `ES256` `X-Stepup-Token` verification with `x-ar-args-hash` binding.
- **HTTP & Envoy v3 gRPC Servers:**
  - HTTP (`:4100`): `ALL /v1/ext-authz/check`, `POST /v1/decisions/evaluate`, `POST /_sidecar/invalidate`, `GET /healthz`.
  - Envoy v3 gRPC (`:4101`): `envoy.service.auth.v3.Authorization/Check` with `google.protobuf.BoolValue` headers, `/wag/<target>` path parsing, `x-ar-args-hash`, and camelCase `google.protobuf.Struct` `dynamic_metadata` for `agentgateway`.
- **Sanitized Audit Batch Shipper:** Buffers sanitized decision metadata in a bounded queue and uploads asynchronously to `POST /api/pdp/v1/events/ingest`. Never stores or ships raw `Authorization` headers, `X-Agent-Token`, `X-Stepup-Token`, or MCP JSON-RPC arguments/responses.

## Environment Variables

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `CONTROL_PLANE_URL` | Yes | — | Base URL of Agent Registrar control plane (e.g. `https://agentregistrar.dev`). |
| `GATEWAY_SYNC_TOKEN` | Yes | — | Gateway connection token (`ar_gw_...`) for `/sync/snapshot` and `/events/ingest`. |
| `GATEWAY_RESOURCE_URI` | No | — | Authoritative RFC 8707 canonical gateway resource URI enforced against Mode D `aud` claims. Cannot be overridden by request headers. |
| `DEFAULT_MCP_TARGET` | No | `""` | Default target slug fallback when `x-ar-target-slug` / `/a/<agent>/<target>` / `/wag/<target>` is absent. |
| `ALLOW_LIVE_WAG_JWKS_REFRESH` | No | `false` | Enable SSRF-protected live JWKS refresh on unknown `kid` for Path D2 external WAG issuers (30s per-issuer cooldown). |
| `WAG_ALLOW_LOCALHOST` | No | `false` | Dev-only opt-in allowing `localhost`/`127.0.0.1`/`::1` during live WAG JWKS fetches. |
| `GATEWAY_SHARED_KEY` | No | — | Shared key checked against `x-ar-gateway-key` on local HTTP `extAuthz` / `evaluate` calls (leave unset for `agentgateway` gRPC extAuthz). |
| `JWKS_URL` | No | `${CONTROL_PLANE_URL}/.well-known/jwks.json` | Override JWKS endpoint URL. |
| `TOKEN_ISSUER` | No | `${CONTROL_PLANE_URL}` | Expected `iss` claim on `X-Agent-Token`, `X-Stepup-Token`, and `snapshot_jwt` (`*` disables issuer check). |
| `HTTP_PORT` / `PORT` | No | `4100` | HTTP server listen port. |
| `GRPC_ENABLED` | No | `true` | Enable Envoy v3 gRPC server (`true` / `false`). |
| `GRPC_PORT` | No | `4101` | Envoy v3 gRPC server listen port. |
| `SYNC_INTERVAL_SECONDS` | No | `10` | Snapshot polling interval in seconds. |
| `MAX_STALENESS_SECONDS` | No | `60` | Fail-closed snapshot staleness threshold in seconds. |
| `SIDECAR_INVALIDATE_HMAC_SECRET` | No | — | Enables `POST /_sidecar/invalidate` when set. |
| `INVALIDATE_MAX_SKEW_SECONDS` | No | `300` | Replay skew window for invalidation webhook timestamps. |
| `AUDIT_ENABLED` | No | `true` | Enable asynchronous batch shipping to `/api/pdp/v1/events/ingest`. |
| `AUDIT_FLUSH_INTERVAL_MS` | No | `5000` | Audit batch flush interval in milliseconds. |
| `AUDIT_BATCH_SIZE` | No | `100` | Maximum events per ingest batch (capped at `500`). |
| `AUDIT_QUEUE_MAX_SIZE` | No | `2000` | Bounded in-memory audit queue capacity. |

## Build & Run

Run via npm / npx:

```bash
npx @agentregistrar/gateway-sidecar
# or install globally:
npm install -g @agentregistrar/gateway-sidecar
CONTROL_PLANE_URL=https://agentregistrar.dev \
GATEWAY_SYNC_TOKEN=ar_gw_... \
GATEWAY_RESOURCE_URI=https://mcp.example.com \
agentregistrar-gateway-sidecar
```

From the monorepo:

```bash
pnpm --filter @agentregistrar/gateway-sidecar build
CONTROL_PLANE_URL=https://agentregistrar.dev \
GATEWAY_SYNC_TOKEN=ar_gw_... \
node packages/gateway-sidecar/dist/index.js
```

Docker (prebuilt GHCR image):

```bash
docker pull ghcr.io/agentregistrar/gateway-sidecar:0.2.1
docker run --rm -p 4100:4100 -p 4101:4101 \
  -e CONTROL_PLANE_URL=https://agentregistrar.dev \
  -e GATEWAY_SYNC_TOKEN=ar_gw_... \
  -e GATEWAY_RESOURCE_URI=https://mcp.example.com \
  ghcr.io/agentregistrar/gateway-sidecar:0.2.1
```

Docker (local build - run `pnpm --filter @agentregistrar/gateway-sidecar build` first so `dist/` is present):

```bash
pnpm --filter @agentregistrar/gateway-sidecar build
docker build -t agentregistrar/gateway-sidecar:0.2.1 packages/gateway-sidecar
docker run --rm -p 4100:4100 -p 4101:4101 \
  -e CONTROL_PLANE_URL=https://agentregistrar.dev \
  -e GATEWAY_SYNC_TOKEN=ar_gw_... \
  agentregistrar/gateway-sidecar:0.2.1
```
