import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import YAML from "yaml";
import { OrgApiClient, type GlobalCliOptions } from "../client.js";
import { resolveCliSettings } from "../config.js";
import { CliError, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { loadTargetsStore } from "../local-store.js";
import { printJson, renderTable } from "../output.js";

interface EjectTargetItem {
  slug: string;
  name: string;
  upstream_url: string;
  custom_headers?: string[];
}

function printEjectHelp(): void {
  process.stdout.write([
    "Usage:",
    "  agentregistrar gateway eject --target agentgateway [--out ./deploy/agentregistrar] [--offline] [--dry-run] [--json]",
    "",
    "Options:",
    "  --target <platform>   Gateway platform to export (supported: agentgateway)",
    "  --out <dir>           Output directory (default: ./deploy/agentregistrar)",
    "  --offline             Use local ~/.agentregistrar/targets.json without calling Control Plane",
    "  --dry-run             Preview generated file paths and contents without writing",
    "  --json                Machine-readable JSON output",
    "  -h, --help            Show help",
  ].join("\n") + "\n");
}

function buildAgentgatewayConfig(targets: readonly EjectTargetItem[]): string {
  const corsPolicy = {
    allowOrigins: ["*"],
    allowHeaders: [
      "authorization",
      "content-type",
      "mcp-session-id",
      "mcp-protocol-version",
      "x-agent-id",
      "x-agent-token",
      "x-stepup-token",
    ],
    allowMethods: ["GET", "POST", "DELETE", "OPTIONS"],
  };

  const prmRoute = {
    name: "mcp-protected-resource-metadata",
    gateways: ["default"],
    matches: [
      { path: { exact: "/.well-known/oauth-protected-resource" } },
      ...targets.map((t) => ({
        path: { exact: "/.well-known/oauth-protected-resource/wag/" + t.slug },
      })),
    ],
    policies: {
      cors: {
        allowOrigins: ["*"],
        allowMethods: ["GET", "OPTIONS"],
      },
      responseHeaderModifier: {
        set: {
          "content-type": "application/json",
          "cache-control": "public, max-age=300",
        },
      },
      directResponse: {
        status: 200,
        body: '{"resource":"${GATEWAY_RESOURCE_URI}","authorization_servers":["https://agentregistrar.dev"],"bearer_methods_supported":["header"]}',
      },
    },
  };

  const targetRoutes = targets.flatMap((t) => {
    const sharedPolicies = {
      cors: corsPolicy,
      jwtAuth: {
        mode: "strict",
        preserveToken: true,
        issuer: "${IDP_ISSUER}",
        audiences: ["${IDP_AUDIENCE}"],
        jwks: { url: "${IDP_JWKS_URL}" },
      },
      extAuthz: {
        host: "${AR_SIDECAR_GRPC_HOST:-gateway-sidecar:4101}",
        failureMode: "deny",
        includeRequestHeaders: [
          "x-agent-id",
          "x-agent-token",
          "x-stepup-token",
          "mcp-session-id",
        ],
        protocol: {
          grpc: {},
        },
      },
      mcpAuthorization: {
        rules: [
          { require: 'extauthz.agent_status == "active"' },
          { allow: "mcp.tool.name in extauthz.allowed_tools" },
        ],
      },
      mcpGuardrails: {
        processors: [
          {
            kind: "expression",
            methods: { "tools/call": "request" },
            condition:
              "has(mcp.params.arguments) && has(mcp.params.arguments.parent_db_id) && (mcp.params.arguments.parent_db_id in extauthz.denied_databases)",
            reject: "Database access denied by agent policy",
          },
          {
            kind: "expression",
            methods: { "tools/call": "request" },
            condition:
              "(mcp.params.name in extauthz.stepup_tools) && !extauthz.stepup_approved",
            reject: "Step-up human approval required for destructive tool",
          },
        ],
      },
    };

    const modeDPolicies = {
      cors: corsPolicy,
      extAuthz: {
        host: "${AR_SIDECAR_GRPC_HOST:-gateway-sidecar:4101}",
        failureMode: "deny",
        includeRequestHeaders: [
          "authorization",
          "x-stepup-token",
          "mcp-session-id",
        ],
        protocol: {
          grpc: {},
        },
      },
      requestHeaderModifier: {
        remove: ["authorization"],
      },
      mcpAuthorization: sharedPolicies.mcpAuthorization,
      mcpGuardrails: sharedPolicies.mcpGuardrails,
    };

    const backends = [
      {
        mcp: {
          statefulMode: "stateful",
          targets: [{ name: t.slug, mcp: { host: t.upstream_url } }],
        },
      },
    ];

    return [
      {
        name: "mcp-" + t.slug + "-mode-d-wag",
        gateways: ["default"],
        matches: [{ path: { exact: "/wag/" + t.slug } }],
        policies: modeDPolicies,
        backends,
      },
      {
        name: "mcp-" + t.slug + "-mode-a",
        gateways: ["default"],
        matches: [{ path: { regex: "^/a/[a-zA-Z0-9_-]+/" + t.slug + "(/mcp)?$" } }],
        policies: sharedPolicies,
        backends,
      },
      {
        name: "mcp-" + t.slug + "-direct",
        gateways: ["default"],
        matches: [{ path: { exact: "/mcp/" + t.slug } }],
        policies: sharedPolicies,
        backends,
      },
    ];
  });

  const routes = [prmRoute, ...targetRoutes];

  const doc = {
    config: {
      adminAddr: "${AGENTGATEWAY_ADMIN_ADDR:-0.0.0.0:15000}",
      logging: { level: "info" },
    },
    gateways: {
      default: { port: 3000, protocol: "HTTP" },
    },
    routes,
  };

  return (
    "# yaml-language-server: $schema=https://agentgateway.dev/schema/config\n" +
    "# Generated by agentregistrar gateway eject --target agentgateway\n" +
    "# Wires agentgateway v1.8.1 -> @agentregistrar/gateway-sidecar:4101 (Envoy v3 gRPC extAuthz).\n" +
    "# Note: Full SQL AST inspection and argument rules require an MCP-aware body proxy\n" +
    "# (agentregistrar router) in addition to Envoy extAuthz metadata checks.\n" +
    YAML.stringify(doc)
  );
}

function buildDockerCompose(controlPlaneUrl: string, defaultTarget: string): string {
  const compose = {
    services: {
      "gateway-sidecar": {
        image: "ghcr.io/agentregistrar/gateway-sidecar:0.2.1",
        restart: "unless-stopped",
        ports: ["127.0.0.1:4100:4100", "127.0.0.1:4101:4101"],
        environment: {
          CONTROL_PLANE_URL: controlPlaneUrl,
          GATEWAY_SYNC_TOKEN: "${AR_GATEWAY_KEY:?set AR_GATEWAY_KEY}",
          GATEWAY_RESOURCE_URI: "${GATEWAY_RESOURCE_URI:-}",
          DEFAULT_MCP_TARGET: defaultTarget,
          GRPC_ENABLED: "true",
          HTTP_PORT: "4100",
          GRPC_PORT: "4101",
        },
        healthcheck: {
          test: [
            "CMD",
            "node",
            "-e",
            "fetch('http://127.0.0.1:4100/healthz').then(r=>process.exit(r.ok?0:1))",
          ],
          interval: "10s",
          timeout: "5s",
          retries: 5,
        },
      },
      agentgateway: {
        image: "ghcr.io/agentgateway/agentgateway:1.8.1",
        restart: "unless-stopped",
        depends_on: { "gateway-sidecar": { condition: "service_healthy" } },
        ports: ["3000:3000", "127.0.0.1:15000:15000"],
        volumes: ["./agentgateway.yaml:/etc/agentgateway/config.yaml:ro"],
        command: ["-f", "/etc/agentgateway/config.yaml"],
        environment: {
          AR_SIDECAR_GRPC_HOST: "gateway-sidecar:4101",
          GATEWAY_RESOURCE_URI: "${GATEWAY_RESOURCE_URI:-}",
          IDP_ISSUER: "${IDP_ISSUER:?set IDP_ISSUER}",
          IDP_AUDIENCE: "${IDP_AUDIENCE:?set IDP_AUDIENCE}",
          IDP_JWKS_URL: "${IDP_JWKS_URL:?set IDP_JWKS_URL}",
        },
      },
    },
  };

  const secretsComment = [
    "",
    "# ---------------------------------------------------------------------------",
    "# Production Secret Injection Template (Kubernetes ESO / HashiCorp Vault)",
    "# ---------------------------------------------------------------------------",
    "# Do NOT commit plaintext AR_GATEWAY_KEY, GATEWAY_SHARED_KEY, or upstream",
    "# MCP API tokens. In Kubernetes, inject secrets via External Secrets Operator",
    "# or Vault Agent Injector (see k8s-secrets.example.yaml in this directory):",
    "#",
    "#   apiVersion: external-secrets.io/v1beta1",
    "#   kind: ExternalSecret",
    "#   metadata:",
    "#     name: agentregistrar-sidecar-secrets",
    "#   spec:",
    "#     refreshInterval: 1h",
    "#     secretStoreRef:",
    "#       name: vault-backend",
    "#       kind: ClusterSecretStore",
    "#     target:",
    "#       name: agentregistrar-sidecar-env",
    "#     data:",
    "#       - secretKey: GATEWAY_SYNC_TOKEN",
    "#         remoteRef: { key: secret/data/agentregistrar, property: gateway_key }",
    "#       - secretKey: GATEWAY_SHARED_KEY",
    "#         remoteRef: { key: secret/data/agentregistrar, property: shared_key }",
    "#",
    "# Or with HashiCorp Vault Agent Injector pod annotations:",
    "#   vault.hashicorp.com/agent-inject: \"true\"",
    "#   vault.hashicorp.com/role: \"agentregistrar-sidecar\"",
    "#   vault.hashicorp.com/agent-inject-secret-env: \"secret/data/agentregistrar\"",
    "",
  ].join("\n");

  return (
    "# Generated by agentregistrar gateway eject --target agentgateway\n" +
    YAML.stringify(compose) +
    secretsComment
  );
}

function buildK8sSecretsTemplate(targets: readonly EjectTargetItem[]): string {
  const headerEntries = targets
    .filter((t) => t.custom_headers && t.custom_headers.length > 0)
    .flatMap((t) =>
      (t.custom_headers ?? []).map(
        (h) =>
          `#     - secretKey: UPSTREAM_${t.slug.toUpperCase().replace(/[^A-Z0-9]/g, "_")}_${h.toUpperCase().replace(/[^A-Z0-9]/g, "_")}\n` +
          `#       remoteRef: { key: secret/data/agentregistrar/targets/${t.slug}, property: ${h.toLowerCase()} }`,
      ),
    );

  return [
    "# Generated by agentregistrar gateway eject --target agentgateway",
    "# Commented Kubernetes External Secrets Operator (ESO) & HashiCorp Vault template.",
    "# Uncomment and adapt secretStoreRef / remoteRef paths for your cluster.",
    "#",
    "# --- Option A: External Secrets Operator (ESO) ---",
    "# apiVersion: external-secrets.io/v1beta1",
    "# kind: ExternalSecret",
    "# metadata:",
    "#   name: agentregistrar-sidecar-secrets",
    "#   namespace: agentregistrar",
    "# spec:",
    "#   refreshInterval: 1h",
    "#   secretStoreRef:",
    "#     name: vault-backend",
    "#     kind: ClusterSecretStore",
    "#   target:",
    "#     name: agentregistrar-sidecar-env",
    "#     creationPolicy: Owner",
    "#   data:",
    "#     - secretKey: GATEWAY_SYNC_TOKEN",
    "#       remoteRef: { key: secret/data/agentregistrar, property: gateway_sync_token }",
    "#     - secretKey: GATEWAY_SHARED_KEY",
    "#       remoteRef: { key: secret/data/agentregistrar, property: gateway_shared_key }",
    ...(headerEntries.length > 0
      ? ["#     # Upstream MCP headers detected during eject (never embedded in agentgateway.yaml):", ...headerEntries]
      : []),
    "#",
    "# --- Option B: HashiCorp Vault Agent Injector Pod Annotations ---",
    "# metadata:",
    "#   annotations:",
    "#     vault.hashicorp.com/agent-inject: \"true\"",
    "#     vault.hashicorp.com/role: \"agentregistrar-sidecar\"",
    "#     vault.hashicorp.com/agent-inject-secret-sidecar.env: \"secret/data/agentregistrar\"",
    "#     vault.hashicorp.com/agent-inject-template-sidecar.env: |",
    "#       {{- with secret \"secret/data/agentregistrar\" -}}",
    "#       export GATEWAY_SYNC_TOKEN=\"{{ .Data.data.gateway_sync_token }}\"",
    "#       export GATEWAY_SHARED_KEY=\"{{ .Data.data.gateway_shared_key }}\"",
    "#       {{- end }}",
    "",
  ].join("\n");
}

function buildReadme(
  outDir: string,
  targets: readonly EjectTargetItem[],
  controlPlaneUrl: string,
  warnings: readonly string[],
): string {
  const targetList = targets.map((t) => "- `" + t.slug + "` -> " + t.upstream_url).join("\n");
  const warningsSection =
    warnings.length > 0
      ? ["", "## Warnings", "", ...warnings.map((w) => "- " + w), ""]
      : [];

  return [
    "# Agentgateway + Agent Registrar Sidecar Deployment",
    "",
    "Generated by `agentregistrar gateway eject --target agentgateway` into `" + outDir + "`.",
    "",
    "## Exported MCP Targets",
    "",
    targetList,
    ...warningsSection,
    "## Run Locally or In-VPC",
    "",
    "```bash",
    'export AR_GATEWAY_KEY="ar_gw_..."',
    'export GATEWAY_RESOURCE_URI="https://mcp.example.com"  # required for Mode D WAG routes',
    'export IDP_ISSUER="https://idp.example.com"',
    'export IDP_AUDIENCE="mcp"',
    'export IDP_JWKS_URL="https://idp.example.com/.well-known/jwks.json"',
    "docker compose -f docker-compose.sidecar.yml up -d",
    "```",
    "",
    "> Note: `agentgateway` communicates with `gateway-sidecar` over Envoy v3 gRPC (`:4101`) on the private compose/pod network, so `GATEWAY_SHARED_KEY` is intentionally omitted (gRPC extAuthz does not inject custom `x-ar-gateway-key` headers).",
    "",
    "## Production Secrets (Kubernetes ESO / Vault)",
    "",
    "See `k8s-secrets.example.yaml` and the commented template at the bottom of `docker-compose.sidecar.yml` for injecting `GATEWAY_SYNC_TOKEN`, `GATEWAY_SHARED_KEY`, and upstream MCP credentials without committing plaintext secrets.",
    "",
    "## Verify Health",
    "",
    "```bash",
    "npx @agentregistrar/cli gateway doctor \\",
    "  --control-plane " + controlPlaneUrl + " \\",
    "  --sidecar-url http://127.0.0.1:4100 \\",
    "  --gateway-url http://127.0.0.1:3000 \\",
    "  --target " + (targets[0]?.slug ?? "notion"),
    "```",
    "",
  ].join("\n");
}

export async function runGatewayEjectCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const parsed = parseArgs({
    args: argv,
    options: {
      target: { type: "string", default: "agentgateway" },
      out: { type: "string", default: "./deploy/agentregistrar" },
      offline: { type: "boolean", default: false },
      "dry-run": { type: "boolean", default: false },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsed.values.help) {
    printEjectHelp();
    return EXIT_OK;
  }

  const json = globals.json || parsed.values.json;
  const platform = parsed.values.target.trim().toLowerCase();
  if (platform !== "agentgateway") {
    throw new CliError(
      EXIT_USAGE,
      "unsupported_eject_target",
      "Unsupported --target value: " + parsed.values.target + ". Currently supported: agentgateway.",
    );
  }

  const settings = resolveCliSettings({
    profile: globals.profile,
    apiUrl: globals.apiUrl,
    orgToken: globals.token,
  });

  const warnings: string[] = [];
  const targetMap = new Map<string, EjectTargetItem>();
  if (!parsed.values.offline && settings.orgToken) {
    const client = new OrgApiClient({
      baseUrl: settings.apiUrl,
      token: settings.orgToken,
    });
    const res = await client.get<{
      targets: Array<{ slug: string; name: string; upstream_url: string }>;
    }>("/api/org/v1/targets");
    for (const t of res.targets) {
      if (t.upstream_url.startsWith("https://stdio.local/")) {
        warnings.push(
          "Skipped stdio target '" +
            t.slug +
            "': agentgateway requires HTTP MCP backends. Keep stdio servers behind 'agentregistrar router' or wrap them with an HTTP MCP bridge.",
        );
        continue;
      }
      targetMap.set(t.slug, { slug: t.slug, name: t.name, upstream_url: t.upstream_url });
    }
  }

  const localStore = loadTargetsStore();
  for (const t of Object.values(localStore.targets)) {
    if (t.transport === "stdio") {
      if (!targetMap.has(t.slug)) {
        warnings.push(
          "Skipped local stdio target '" +
            t.slug +
            "': agentgateway cannot launch local stdio processes directly. Run 'agentregistrar router' or bridge stdio -> Streamable HTTP.",
        );
      }
      continue;
    }
    const headerNames = t.headers ? Object.keys(t.headers) : [];
    if (headerNames.length > 0) {
      warnings.push(
        "Target '" +
          t.slug +
          "' has custom upstream HTTP headers (" +
          headerNames.join(", ") +
          ") that were NOT written to agentgateway.yaml. Inject them via k8s-secrets.example.yaml (ESO/Vault) or upstream auth policy.",
      );
    }
    if (!targetMap.has(t.slug) && t.transport === "http" && t.url) {
      targetMap.set(t.slug, {
        slug: t.slug,
        name: t.name,
        upstream_url: t.url,
        custom_headers: headerNames,
      });
    } else if (targetMap.has(t.slug) && headerNames.length > 0) {
      targetMap.get(t.slug)!.custom_headers = headerNames;
    }
  }

  const targets = Array.from(targetMap.values());
  if (targets.length === 0) {
    warnings.push(
      "No HTTP MCP targets were found; emitted an example placeholder target ('example').",
    );
    targets.push({
      slug: "example",
      name: "Example MCP",
      upstream_url: "https://mcp.internal.example.com/mcp",
    });
  }

  const outDir = path.resolve(parsed.values.out);
  const files = [
    {
      path: path.join(outDir, "agentgateway.yaml"),
      content: buildAgentgatewayConfig(targets),
    },
    {
      path: path.join(outDir, "docker-compose.sidecar.yml"),
      content: buildDockerCompose(settings.apiUrl, targets[0]?.slug ?? "example"),
    },
    {
      path: path.join(outDir, "k8s-secrets.example.yaml"),
      content: buildK8sSecretsTemplate(targets),
    },
    {
      path: path.join(outDir, "README.md"),
      content: buildReadme(outDir, targets, settings.apiUrl, warnings),
    },
  ];

  const dryRun = parsed.values["dry-run"];
  if (!dryRun) {
    mkdirSync(outDir, { recursive: true });
    for (const f of files) {
      writeFileSync(f.path, f.content, "utf8");
    }
  }

  if (json) {
    printJson({
      ok: true,
      dry_run: dryRun,
      target: "agentgateway",
      out_dir: outDir,
      targets_count: targets.length,
      warnings,
      files: files.map((f) => ({
        path: f.path,
        bytes: Buffer.byteLength(f.content, "utf8"),
        ...(dryRun ? { content: f.content } : {}),
      })),
    });
  } else {
    process.stdout.write(
      renderTable(
        ["STATUS", "FILE", "BYTES"],
        files.map((f) => [
          dryRun ? "dry-run" : "written",
          f.path,
          String(Buffer.byteLength(f.content, "utf8")),
        ]),
      ) + "\n",
    );
    for (const warning of warnings) {
      process.stderr.write("[warning] " + warning + "\n");
    }
  }
  return EXIT_OK;
}
