# `@agentregistrar/cli`

Apache-2.0 CLI and customer-side MCP router (`arctl`, also available as `agentregistrar`) for Agent Registrar, the developer-first Agent Identity Provider. Covers Workload Authorization Grants (WAG) and Transitive Federation (`wag`, `--wag`, `--inbound-auth`), zero-account MCP config scanning, scoring, and wrapping (`scan`, `score`, `wrap`, `unwrap`), shareable community Policy Packs, repo-committed `.agentregistrar.yaml`, Shadow Mode (`mode: monitor`), local shell CLI hooks (`hook`), local secret vault management (`secrets`), local MCP target introspection, SQL statement/table/column/WHERE/LIMIT and argument policy enforcement, IDE config sync, MPP request attestation, org administration, and in-VPC gateway eject and diagnostics.

Install globally to run `arctl` directly (Node.js `>=20.0.0`), or invoke commands with `npx -y @agentregistrar/cli <command>`:

```bash
npm install -g @agentregistrar/cli
```

## Zero-account local quickstart

Audit your local IDE MCP configs, grade any MCP server for policy-readiness, wrap local servers behind `.agentregistrar.yaml`, guard local shell commands, and migrate plaintext secrets to your OS keychain or vault without creating an account.

```bash
# Audit local Cursor, Claude Code, Codex, and VS Code MCP configs (blast radius and context token savings)
arctl scan

# Grade any remote or local MCP server for ToolAnnotations hygiene, context tax, and OAuth 2.1
arctl score https://mcp.example.com/mcp

# List built-in community Policy Packs
arctl packs list

# Wrap local IDE MCP configs behind .agentregistrar.yaml (reversible byte-for-byte)
arctl wrap --mode monitor
arctl wrap --pack postgres-readonly --pack github-dev --mode enforce

# Restore original IDE MCP configs byte-for-byte
arctl unwrap

# Guard high-risk local shell commands (psql, gh, kubectl, terraform, etc.) via client hooks
arctl hook install --client claude-code --mode enforce
arctl hook test "psql -c 'DROP TABLE users'"

# Check available local secret vaults and migrate plaintext target secrets to keychain:// or op://
arctl secrets status
arctl secrets migrate --dry-run
```

## Cloud quickstart (`arctl init`)

Sign in to connect your local machine to your Agent Registrar workspace, onboard remote or local MCP servers, sync your coding tools, and run the customer-side Virtual MCP Router.

```bash
# Sign in with GitHub or Google via OAuth 2.1 DCR + PKCE (provisions your agent, inbox, and profile)
arctl init

# Or bootstrap non-interactively with an org or gateway token
arctl init --org-token "$AR_ORG_TOKEN" --gateway-key "$AR_GATEWAY_KEY"

# Onboard any Streamable HTTP, WAG-enabled, or stdio MCP server locally
arctl targets add datadog https://mcp.datadog.example/mcp --wag
arctl targets add linear https://mcp.linear.app/mcp --header "Authorization: Bearer $LINEAR_API_KEY"
arctl targets add postgres --stdio "npx -y @modelcontextprotocol/server-postgres $DATABASE_URL" --preset read-only
arctl targets list --local

# Sync Cursor, Claude Code, Codex, VS Code, or OpenClaw to route through arctl router
arctl sync --client cursor

# Run customer-side Virtual MCP Router over stdio, Streamable HTTP, Mode D WAG, or zero-account --local mode
arctl router --local --policy ./.agentregistrar.yaml
arctl router --stdio
arctl router --port 4310
AR_GATEWAY_KEY="$AR_GATEWAY_KEY" arctl router \
  --listen 0.0.0.0:4311 \
  --inbound-auth wag \
  --public-url https://mcp.acme.example/mcp
```

Once `arctl init` saves your `default_agent_id` and OAuth session, `arctl targets add`, `arctl sync`, `arctl router`, `arctl wag`, and `arctl attest` all resolve your default agent automatically. `arctl sync` resolves the absolute `arctl` binary path so GUI IDEs do not fail on missing `PATH`, or emits `npx -y @agentregistrar/cli` when run via `npx` or `--npx`.

## Workload Authorization Grants (WAG) and Transitive Federation

Inspect your organization's dedicated WAG issuer, mint or exchange short-lived `oauth-wag+jwt` credentials, and manage trusted external workload issuers such as Claude Managed Agents.

```bash
# Inspect your org's WAG OIDC Issuer URL, RFC 8414 metadata, JWKS URL, active kid, and plan usage
arctl wag info

# Mint a wag-scoped headless CLI token for CI or server agents
arctl auth token --scope wag --agent agt_...

# Mint a 45s ES256 oauth-wag+jwt assertion or exchange it via RFC 7523 against a target MCP AS
arctl wag mint --aud https://as.datadog.example --scope metrics:read
arctl wag exchange --resource https://mcp.datadog.example/mcp --scope metrics:read --header

# 1-step Transitive Federation (Claude -> Agent Registrar -> Datadog) via RFC 8693
arctl wag exchange \
  --subject-token "$CLAUDE_WAG_JWT" \
  --audience https://as.datadog.example \
  --scope metrics:read

# Register and update trusted external WAG issuers (Claude Managed Agents / Claude Tag / Custom)
arctl wag issuers add \
  --label "Claude Managed Agents" \
  --issuer-url https://identity.anthropic.com/agents \
  --profile claude_tag \
  --tenant-claim tenant=org_01example \
  --team <team_uuid> \
  --steward <human_uuid> \
  --allow-outbound-wag \
  --allowed-outbound-audience https://as.datadog.example \
  --allowed-outbound-scope metrics:read
arctl wag issuers update <issuer_id> --allow-outbound-wag true --allowed-outbound-scope metrics:read
arctl wag issuers test <issuer_id>
arctl wag rotate-key
arctl wag revoke-key <kid>
```

## Headless MPP API identity (`arctl attest`)

Mint a short-lived Ed25519 `mpp-attestation+jwt` header for Machine Payments Protocol (MPP) API calls from scripts or CI jobs.

```bash
# Uses your OAuth session from arctl init (auto-refreshed) or a scoped ar_cli_* token
arctl auth token --scope attest --agent agt_...
arctl attest https://api.example.com --header
```

## Org admin and gateway commands

Manage organization profiles, agents, gateways, declarative policies, audit logs, and in-VPC sidecar deployments.

```bash
arctl auth configure --token "$AR_ORG_TOKEN"
arctl auth status
arctl whoami --json
arctl agents list
arctl gateways create --name "Prod GW" --slug prod-gw --platform agentgateway --mode sidecar_sync --resource-uri https://mcp.acme.example/mcp
arctl gateways update <gateway_id> --resource-uri https://mcp.acme.example/mcp
arctl audit decisions --decision deny --json
arctl policies explain --agent agt_... --target postgres --tool run_query --sql "DELETE FROM users" --json
arctl policies export --out ./policies.yaml
arctl policies diff --file ./policies.yaml
arctl policies apply --file ./policies.yaml --dry-run
arctl gateway eject --target agentgateway --out ./deploy/agentregistrar
arctl gateway sync-catalog --target notion --mcp-url https://mcp.internal.example.com/mcp --token "$AR_GATEWAY_KEY"
arctl gateway doctor --sidecar-url http://127.0.0.1:4100 --target notion
```

## Local state and environment variables

- `.agentregistrar.yaml`: optional repo-committed local policy, WAG target auth metadata, and pack references (monotonically merged with org ceilings when connected to cloud)
- `~/.config/agentregistrar/config.json` (`0600`): CLI profiles (`AR_API_URL`, `AR_ORG_TOKEN`, `AR_GATEWAY_KEY`, `AR_ORG`, `AR_AGENT_ID`, `default_agent_id`, `agent_email`)
- `~/.agentregistrar/targets.json` (`0600`): local upstream MCP transport, WAG routing metadata, and header/env templates (supports `keychain://`, `op://`, `bw://`, and `bws://` vault URIs)
- `~/.agentregistrar/backups/` (`0600`): byte-for-byte IDE MCP config backups restored by `arctl unwrap`
- `~/.agentregistrar/credentials.json` (`0600`): OAuth 2.1 PKCE sessions (`oauth_sessions`) and scoped headless `ar_cli_*` tokens (`cli_tokens`)
