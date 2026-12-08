# `@agentregistrar/cli`

Apache-2.0 CLI and customer-side MCP router (`agentregistrar` and `arctl`) for Agent Registrar: Workload Authorization Grants (WAG) & Transitive Federation (`wag`, `--wag`, `--inbound-auth`), zero-account MCP config scanning and wrapping (`scan`, `wrap`, `unwrap`), shareable community Policy Packs, repo-committed `.agentregistrar.yaml`, Shadow Mode (`mode: monitor`), local MCP target introspection, SQL dialect/column/WHERE/LIMIT and argument policy enforcement, IDE config sync, MPP request attestation, org administration, and in-VPC gateway eject/diagnostics.

## Zero-Account Local Quickstart (No Account Required)

```bash
# Audit local Cursor, Claude Code, Codex, and VS Code MCP configs (blast radius & context token savings)
npx @agentregistrar/cli scan

# List built-in community Policy Packs
npx @agentregistrar/cli packs list

# Wrap local IDE MCP configs behind .agentregistrar.yaml (reversible byte-for-byte in 1 second)
npx @agentregistrar/cli wrap --mode monitor
npx @agentregistrar/cli wrap --pack postgres-readonly --pack github-dev --mode enforce

# Restore original IDE MCP configs byte-for-byte
npx @agentregistrar/cli unwrap
```

## Cloud Quickstart (`agentregistrar init`)

```bash
# Sign in with GitHub or Google via OAuth 2.1 DCR + PKCE (provisions your agent, inbox, and profile)
npx @agentregistrar/cli init

# Or bootstrap non-interactively with an org or gateway token
npx @agentregistrar/cli init --org-token "$AR_ORG_TOKEN" --gateway-key "$AR_GATEWAY_KEY"

# Onboard any Streamable HTTP, WAG-enabled, or stdio MCP server locally
npx @agentregistrar/cli targets add datadog https://mcp.datadog.example/mcp --wag
npx @agentregistrar/cli targets add linear https://mcp.linear.app/mcp --header "Authorization: Bearer $LINEAR_API_KEY"
npx @agentregistrar/cli targets add postgres --stdio "npx -y @modelcontextprotocol/server-postgres $DATABASE_URL" --preset read-only
npx @agentregistrar/cli targets list --local

# Sync Cursor, Claude Code, Codex, VS Code, or OpenClaw to route through agentregistrar router
npx @agentregistrar/cli sync --client cursor

# Run customer-side Virtual MCP Router over stdio, Streamable HTTP, Mode D WAG, or zero-account --local mode
npx @agentregistrar/cli router --local --policy ./.agentregistrar.yaml
npx @agentregistrar/cli router --stdio
npx @agentregistrar/cli router --port 4310
AR_GATEWAY_KEY="$AR_GATEWAY_KEY" npx @agentregistrar/cli router \
  --listen 0.0.0.0:4311 \
  --inbound-auth wag \
  --public-url https://mcp.acme.example/mcp
```

Once `agentregistrar init` saves your `default_agent_id` and OAuth session, `agentregistrar targets add`, `agentregistrar sync`, `agentregistrar router`, `agentregistrar wag`, and `agentregistrar attest` all resolve your default agent automatically. `agentregistrar sync` resolves the absolute `agentregistrar` (or `arctl`) binary path so GUI IDEs do not fail on missing `PATH`, or emits `npx -y @agentregistrar/cli` when run via `npx` or `--npx`.

## Workload Authorization Grants (WAG) & Transitive Federation

```bash
# Inspect your org's WAG OIDC Issuer URL, RFC 8414 metadata, JWKS URL, active kid, and plan usage
npx @agentregistrar/cli wag info

# Mint a wag-scoped headless CLI token for CI / server agents
npx @agentregistrar/cli auth token --scope wag --agent agt_...

# Mint a 45s ES256 oauth-wag+jwt assertion or exchange it via RFC 7523 against a target MCP AS
npx @agentregistrar/cli wag mint --aud https://as.datadog.example --scope metrics:read
npx @agentregistrar/cli wag exchange --resource https://mcp.datadog.example/mcp --scope metrics:read --header

# 1-Step Transitive Federation (Claude -> Agent Registrar -> Datadog) via RFC 8693
npx @agentregistrar/cli wag exchange \
  --subject-token "$CLAUDE_WAG_JWT" \
  --audience https://as.datadog.example \
  --scope metrics:read

# Register & update trusted external WAG issuers (Claude Managed Agents / Claude Tag / Custom)
npx @agentregistrar/cli wag issuers add \
  --label "Claude Managed Agents" \
  --issuer-url https://identity.anthropic.com/agents \
  --profile claude_tag \
  --tenant-claim tenant=org_01example \
  --team <team_uuid> \
  --steward <human_uuid> \
  --allow-outbound-wag \
  --allowed-outbound-audience https://as.datadog.example \
  --allowed-outbound-scope metrics:read
npx @agentregistrar/cli wag issuers update <issuer_id> --allow-outbound-wag true --allowed-outbound-scope metrics:read
npx @agentregistrar/cli wag issuers test <issuer_id>
npx @agentregistrar/cli wag rotate-key
npx @agentregistrar/cli wag revoke-key <kid>
```

## Headless MPP API Identity (`agentregistrar attest`)

```bash
# Uses your OAuth session from `agentregistrar init` (auto-refreshed) or a scoped `ar_cli_*` token
npx @agentregistrar/cli auth token --scope attest --agent agt_...
npx @agentregistrar/cli attest https://api.example.com --header
```

## Org Admin & Gateway Commands

```bash
npx @agentregistrar/cli auth configure --token "$AR_ORG_TOKEN"
npx @agentregistrar/cli auth status
npx @agentregistrar/cli whoami --json
npx @agentregistrar/cli agents list
npx @agentregistrar/cli gateways create --name "Prod GW" --slug prod-gw --platform agentgateway --mode sidecar_sync --resource-uri https://mcp.acme.example/mcp
npx @agentregistrar/cli gateways update <gateway_id> --resource-uri https://mcp.acme.example/mcp
npx @agentregistrar/cli audit decisions --decision deny --json
npx @agentregistrar/cli policies explain --agent agt_... --target postgres --tool run_query --sql "DELETE FROM users" --json
npx @agentregistrar/cli policies export --out ./policies.yaml
npx @agentregistrar/cli policies diff --file ./policies.yaml
npx @agentregistrar/cli policies apply --file ./policies.yaml --dry-run
npx @agentregistrar/cli gateway eject --target agentgateway --out ./deploy/agentregistrar
npx @agentregistrar/cli gateway sync-catalog --target notion --mcp-url https://mcp.internal.example.com/mcp --token "$AR_GATEWAY_KEY"
npx @agentregistrar/cli gateway doctor --sidecar-url http://127.0.0.1:4100 --target notion
```

## Local State & Environment Variables

- `.agentregistrar.yaml`: optional repo-committed local policy, WAG target auth metadata, & pack references (monotonically merged with org ceilings when connected to cloud)
- `~/.config/agentregistrar/config.json` (`0600`): CLI profiles (`AR_API_URL`, `AR_ORG_TOKEN`, `AR_GATEWAY_KEY`, `AR_ORG`, `AR_AGENT_ID`, `default_agent_id`, `agent_email`)
- `~/.agentregistrar/targets.json` (`0600`): local upstream MCP transport, WAG routing metadata, & header/env templates
- `~/.agentregistrar/backups/` (`0600`): byte-for-byte IDE MCP config backups restored by `agentregistrar unwrap`
- `~/.agentregistrar/credentials.json` (`0600`): OAuth 2.1 PKCE sessions (`oauth_sessions`) and scoped headless `ar_cli_*` tokens (`cli_tokens`)
