# Agent Registrar CLI and In-VPC Sidecar

Apache-2.0 customer-side MCP router, local scanner, Shareable Policy Packs, SQL and argument firewall, and in-VPC Envoy `ext_authz` sidecar for [Agent Registrar](https://agentregistrar.dev).

Keep upstream API keys, database URLs, SQL queries, and tool payloads strictly on your own machines or inside your VPC while enforcing deterministic tool allowlists, SQL dialect and column guards, Shadow Mode (`mode: "monitor"`), runaway loop circuit breakers, and Slack/Telegram step-up approvals across Cursor, Claude Code, Codex, VS Code, OpenClaw, and shared team agents.

## 30-second zero-account quickstart

Requires Node.js `20.0.0` or newer. No Agent Registrar account required for local `scan`, `wrap`, Policy Packs, or `.agentregistrar.yaml`:

```bash
# 1. Audit local Cursor, Claude Code, Codex, and VS Code MCP configs (zero network calls)
npx @agentregistrar/cli scan

# 2. Inspect built-in Shareable Policy Packs
npx @agentregistrar/cli packs list

# 3. Wrap local MCP configs in Shadow Mode (backs up your config and writes .agentregistrar.yaml)
npx @agentregistrar/cli wrap --mode monitor

# 4. Switch to enforcement when ready, or restore your original config byte-for-byte
npx @agentregistrar/cli wrap --mode enforce
npx @agentregistrar/cli unwrap
```

Global install exposes both `agentregistrar` and the short alias `arctl` (avoiding any collision with POSIX `/usr/bin/ar`):

```bash
npm install -g @agentregistrar/cli
agentregistrar --help
arctl --help
```

## What is in this repository

This repository contains the Apache-2.0 customer-side MCP data plane only:

| Package | Purpose |
| :--- | :--- |
| `packages/cli` (`@agentregistrar/cli`) | `agentregistrar` / `arctl` CLI: `scan`, `wrap`, `unwrap`, `packs`, `secrets` (`keychain://`, `op://`, `bw://`, `bws://`), `hook` (`PreToolUse` / `beforeShellExecution`), `router` (`--local`, `--local-approve`, `--stdio`, `--port 4310`), `targets` (`--oauth`, `--vault`), `sync`, `init`, `attest`, `policies`, `audit`, `agents`, `org`, `teams`, and `gateway` (`eject`, `sync-catalog`, `doctor`). |
| `packages/gateway-sidecar` (`@agentregistrar/gateway-sidecar`) | Self-hostable in-VPC policy-sync sidecar exposing HTTP (`:4100`) and Envoy v3 gRPC `ext_authz` (`:4101`) for `agentgateway` and AWS Bedrock AgentCore Gateway. |
| `packages/broker-core` (pure-TS PDP subset) | Zero-I/O fail-closed Policy Decision Point (`evaluate.ts`, `sql-inspector.ts`, `arg-rules.ts`, `tool-classifier.ts`, `glob.ts`). |
| `packages/shared` (public PDP wire schemas) | Public Zod schemas and TypeScript types for policy snapshots, SQL/argument policies, decision events, and Org API key scopes. |

## Core capabilities

- **Context token reduction:** `agentregistrar router` strips disallowed write and admin tools out of `tools/list` before they reach the model context, cutting token bloat and stopping permission-denied retry loops.
- **SQL dialect and safety guards:** Pure-TypeScript fail-closed SQL tokenizer supporting `postgres`, `clickhouse`, `mysql`, `sqlite`, and `auto` profiles. Enforces `allowed_statement_classes`, `allowed_tables`, `denied_tables`, `denied_columns` (fail-closed on `SELECT *`), `require_where_on_write`, and `require_limit_on_select`, while blocking stacked queries, writable CTE smuggling, ClickHouse `url()`/`s3()`/`file()`/`remote()`/`INSERT INTO FUNCTION`, MySQL `/*!50000 ... */` executable comments, and SQLite `PRAGMA`/`ATTACH`.
- **Declarative tool argument rules:** Safe glob, pipe (`|`) alternation, and typed operators (`eq`, `neq`, `in`, `not_in`, `glob`, `not_glob`, `prefix`, `contains`, `gt`, `gte`, `lt`, `lte`, `exists`) with `deny`, `allow_only`, and `stepup` actions plus symmetric 32-hex/dashed UUID canonicalization. Glob patterns also work across `allowed_tools`, `denied_tools`, and `stepup_tools`.
- **Shadow Mode (`mode: "monitor"`):** Evaluates rules normally, logs `would_deny` metadata, and allows calls through so teams can validate policies before switching to `mode: "enforce"`.
- **Repo-committed `.agentregistrar.yaml`:** Checked into git and discovered automatically by `sync` and `router`. Monotonically merges with cloud policy snapshots (`ar-pdp-snapshot+jwt`) when connected to an Agent Registrar Organization.
- **Local secret vaults & upstream OAuth 2.1:** Resolve `keychain://`, `op://` (1Password CLI), `bw://`/`bws://` (Bitwarden CLI), and `$VAR` strictly in-memory (`agentregistrar secrets migrate`), and authenticate hosted Notion/Sentry/Linear/Cloudflare MCP servers via RFC 9728 + PKCE OAuth 2.1 (`agentregistrar targets add --oauth`).
- **Shell CLI hooks (`agentregistrar hook`):** Guard `psql`, `clickhouse-client`, `mysql`, `sqlite3`, `gh`, `git`, `railway`, `aws`, `kubectl`, and `terraform` in Claude Code, Cursor, and Codex using the exact same `.agentregistrar.yaml` policy engine and SQL inspector.
- **Local instant approvals & MCP spec hardening:** Support MCP Elicitation (`elicitation/create`) with zero-self-approval native OS GUI dialog fallback (`--local-approve`), block unauthorized upstream `sampling/createMessage` hijacks fail-closed, and harden secret-read tool annotations.
- **Zero hosted data plane:** Upstream tokens stay in OS Keychain / secret vaults / `~/.agentregistrar/targets.json` (`0600`) or your VPC secret store (`k8s-secrets.example.yaml`). Raw SQL text, tool arguments, and responses never leave customer memory.

## Built-in Shareable Policy Packs

Load any of the 8 built-in packs by name, or load a custom pack from a local file path or HTTPS URL via `--pack <name|path|url>`:

| Pack | Target MCP servers | Starter guardrails |
| :--- | :--- | :--- |
| `github-dev` | GitHub MCP | Keeps reads, PR comments, and draft PRs; hides repo deletion, org admin, and billing; protects `main`, `master`, `production`, and `release/*` branches. |
| `postgres-readonly` | Postgres MCP | Read-only `SELECT` (`dialect: "postgres"`), `require_limit_on_select`, and sensitive `denied_columns`. |
| `clickhouse-readonly` | ClickHouse MCP | Read-only `SELECT` (`dialect: "clickhouse"`), blocks `url()`/`s3()`/`file()`/`remote()`/`INSERT INTO FUNCTION` and sensitive tables. |
| `linear-triage` | Linear MCP (`mcp.linear.app`) | Allowlists safe reads plus `save_issue`/`save_comment` (~74.7% token reduction on 66-tool Linear), blocks deletes/shares/project and doc writes, and guards `team`/`teamId`. |
| `notion-docs` | Notion MCP (`@notionhq/notion-mcp-server` & `mcp.notion.com`) | Allows doc reads, `API-post-search`, `API-query-data-source`, comments, and safe appends; blocks deletes, moves, schema edits, user email scraping, `in_trash`/`archived`, and `replace_content`. |
| `slack-alerts` | Slack MCP (`server-slack` & `slack-mcp-server`) | Covers both `slack_post_message`/`slack_reply_to_thread` and `conversations_add_message`, guards `channel_id` (and `channel`), and blocks `<!channel>`/`<!here>`/`<!everyone>` broadcasts and admin tools. |
| `stripe-support` | Stripe MCP | Read lookups, autonomous refund caps, and step-up approval for higher-value refunds. |
| `filesystem-scoped` | Filesystem MCP | Restricts file access to allowed workspace directories and blocks credential dotfiles. |

Community contributions of new Policy Packs for additional MCP servers are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md) for the pack schema and PR checklist.

## Example `.agentregistrar.yaml`

Place target connections under `targets:` and enforcement rules under top-level `policy_rules:` (nesting policy keys under `targets.<slug>:` fails closed with a validation error):

```yaml
version: 1
mode: monitor
packs:
  - github-dev
  - postgres-readonly
targets:
  postgres:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-postgres", "$DATABASE_URL"]
policy_rules:
  - id: postgres-readonly-guard
    target_slug: postgres
    max_access: read
    sql_policy:
      dialect: postgres
      allowed_statement_classes: ["read_only"]
      denied_tables: ["billing.*", "pii.*"]
      denied_columns: ["password_hash", "ssn", "api_key"]
      require_limit_on_select: true
      require_where_on_write: true
```

## Try interactively and read the docs

- **Interactive Policy Playground (zero login):** [https://agentregistrar.dev/playground](https://agentregistrar.dev/playground)
- **MCP Server Compatibility Matrix:** [https://agentregistrar.dev/compatibility](https://agentregistrar.dev/compatibility)
- **Public documentation:** [https://agentregistrar.dev/docs/mcp-gateways/](https://agentregistrar.dev/docs/mcp-gateways/)
- **Security reports:** `privacy@agentregistrar.dev`

## License

Apache License 2.0. See [LICENSE](./LICENSE).
