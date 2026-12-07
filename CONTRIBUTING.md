# Contributing to Agent Registrar CLI and Sidecar

Thank you for contributing to `@agentregistrar/cli` and `@agentregistrar/gateway-sidecar`. All contributions are licensed under the Apache License 2.0.

## Contributing a new MCP Policy Pack (most wanted)

Shareable Policy Packs let any developer wrap a popular MCP server with safe, tested guardrails in one command (`npx @agentregistrar/cli wrap --pack <name>`). We welcome PRs adding packs for databases, developer tools, cloud platforms, ticketing systems, and internal SaaS MCP servers.

### 1. Where packs live

Built-in Policy Packs live under:

```text
packages/cli/src/policy-packs/
```

Check `packages/cli/src/policy-packs/schema.ts` and `packages/cli/src/policy-packs/builtin.ts` for the exact TypeScript/YAML schema and existing starter packs (`github-dev`, `postgres-readonly`, `clickhouse-readonly`, `linear-triage`, `slack-alerts`, `stripe-support`, `filesystem-scoped`).

### 2. Required pack metadata and rules

Every Policy Pack PR should include:

- `name`: lowercase kebab-case identifier (for example `sentry-triage`, `notion-readonly`, `mysql-analytics`).
- `description`: concise one-sentence summary of what the pack allows and blocks.
- `target_servers`: list of matching MCP server package names, URL patterns, or target slugs so `agentregistrar scan` can recommend the pack automatically.
- `rules`: fail-closed defaults covering:
  - `max_access` (`"read"` or `"write"`).
  - Explicit `allowed_tools` / `denied_tools` / `stepup_tools`.
  - `sql_policy` (for database MCP servers, including `dialect`, `allowed_statement_classes`, `denied_tables`, `denied_columns`, `require_limit_on_select`, and `require_where_on_write`).
  - `argument_rules` (`deny`, `allow_only`, `stepup`) for high-risk parameters such as `branch`, `channel`, `workspace_id`, `path`, or `amount_cents`.
  - Clear, actionable `reason` strings so coding agents can self-correct instead of looping.

### 3. Verify your pack before opening a PR

1. Confirm TypeScript builds cleanly with zero errors:

```bash
pnpm install
pnpm --filter @agentregistrar/cli build
pnpm --filter @agentregistrar/gateway-sidecar build
```

2. Verify your pack appears in `packs list`:

```bash
node packages/cli/dist/index.js packs list
```

3. Include at least three concrete verification examples in your PR description:
   - One benign call that should return `allow`.
   - One destructive or out-of-scope call that should return `deny` with a clear reason.
   - One sensitive write call (if applicable) that triggers `stepup` or `monitor_would_deny` in Shadow Mode.
4. Keep all prose and comments ASCII-only and free of real credentials, tokens, or internal hostnames.

## Other contributions

We also welcome PRs for:

- **SQL dialect hardening (`packages/broker-core/src/pdp/sql-inspector.ts`):** New smuggling bypass vectors or dialect edge cases for `postgres`, `clickhouse`, `mysql`, and `sqlite`.
- **Editor config discovery (`packages/cli/src/ide-configs.ts`):** Support for additional MCP clients in `scan`, `wrap`/`unwrap`, and `sync`.
- **Gateway integration kits (`packages/cli/src/commands/gateway-eject.ts`):** Additional in-VPC gateway targets and Kubernetes secret-injection templates.
- **Sidecar improvements (`packages/gateway-sidecar/`):** Envoy `ext_authz` performance, health diagnostics, and observability.

## Security vulnerabilities

Do not open public GitHub issues for security vulnerabilities or policy bypasses. Report them privately to `privacy@agentregistrar.dev` without including live tokens or customer data.
