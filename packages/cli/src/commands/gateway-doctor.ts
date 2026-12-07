import { parseArgs } from "node:util";
import { z } from "zod";
import { resolveCliSettings } from "../config.js";
import { CliError, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import { printJson } from "../output.js";

const SlugSchema = z
  .string()
  .trim()
  .min(2)
  .max(64)
  .regex(
    /^[a-z0-9][a-z0-9_-]*$/,
    "Target slug must start with [a-z0-9] and contain only [a-z0-9_-]",
  );

const HttpUrlSchema = z
  .string()
  .trim()
  .min(1)
  .max(2048)
  .refine(
    (value) => {
      if (/\s/.test(value)) return false;
      try {
        const parsed = new URL(value);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
      } catch {
        return false;
      }
    },
    { message: "Must be an absolute http:// or https:// URL without spaces" },
  )
  .transform((value) => value.replace(/\/+$/, ""));

const DoctorArgsSchema = z.object({
  controlPlane: HttpUrlSchema,
  gatewayUrl: HttpUrlSchema.optional(),
  sidecarUrl: HttpUrlSchema.optional(),
  target: SlugSchema.default("notion"),
  token: z.string().trim().min(1).optional(),
  timeoutMs: z.coerce.number().int().min(1000).max(60000).default(8000),
  json: z.boolean().default(false),
});

interface DiagnosticCheck {
  name: string;
  ok: boolean;
  detail: string;
}

interface JwkEntry {
  kty?: unknown;
  crv?: unknown;
  alg?: unknown;
  kid?: unknown;
}

function printDoctorHelp(): void {
  process.stdout.write(`Usage:
  agentregistrar gateway doctor [options]

Options:
  --control-plane <url>  Agent Registrar base URL (env: AR_API_URL / AGENTREGISTRAR_CONTROL_PLANE_URL,
                         default: https://agentregistrar.dev)
  --gateway-url <url>    Optional agentgateway base URL to verify fail-closed auth
                         (env: AGENTREGISTRAR_GATEWAY_URL)
  --sidecar-url <url>    Optional gateway-sidecar HTTP base URL (e.g. http://127.0.0.1:4100)
                         (env: SIDECAR_URL)
  --target <slug>        Target MCP slug for smoke probes (default: notion)
  --token <key>          Gateway key ar_gw_... for hosted PDP evaluate probe
                         (env: AR_GATEWAY_KEY / AGENTREGISTRAR_GATEWAY_KEY)
  --timeout-ms <ms>      Request timeout in milliseconds (default: 8000)
  --json                 Output machine-readable JSON
  -h, --help             Show this help message
`);
}

async function checkControlPlaneJwks(
  controlPlane: string,
  timeoutMs: number,
): Promise<DiagnosticCheck> {
  const url = `${controlPlane}/.well-known/jwks.json`;
  try {
    const response = await fetch(url, {
      method: "GET",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      return {
        name: "control_plane_jwks",
        ok: false,
        detail: `GET ${url} returned HTTP ${response.status}`,
      };
    }

    const body = (await response.json()) as { keys?: unknown };
    if (!Array.isArray(body.keys)) {
      return {
        name: "control_plane_jwks",
        ok: false,
        detail: `GET ${url} missing 'keys' array`,
      };
    }

    const es256Keys = (body.keys as JwkEntry[]).filter(
      (key) =>
        key &&
        key.kty === "EC" &&
        (key.alg === "ES256" || key.crv === "P-256"),
    );

    if (es256Keys.length === 0) {
      return {
        name: "control_plane_jwks",
        ok: false,
        detail: `GET ${url} returned ${body.keys.length} key(s), but 0 ES256/P-256 keys`,
      };
    }

    const kids = es256Keys
      .map((k) => (typeof k.kid === "string" ? k.kid : "unnamed"))
      .join(", ");
    return {
      name: "control_plane_jwks",
      ok: true,
      detail: `GET ${url} returned ${es256Keys.length} ES256 key(s) (${kids})`,
    };
  } catch (error) {
    return {
      name: "control_plane_jwks",
      ok: false,
      detail: `GET ${url} failed: ${
        error instanceof Error ? error.message : String(error)
      }`,
    };
  }
}

async function checkPdpOrSidecarConnectivity(opts: {
  controlPlane: string;
  sidecarUrl?: string;
  target: string;
  token?: string;
  timeoutMs: number;
}): Promise<DiagnosticCheck> {
  if (opts.sidecarUrl) {
    const url = `${opts.sidecarUrl}/healthz`;
    try {
      const response = await fetch(url, {
        method: "GET",
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(opts.timeoutMs),
      });
      const body = (await response.json().catch(() => null)) as {
        ok?: boolean;
        ready?: boolean;
        policy_version?: number;
        agents_count?: number;
        targets_count?: number;
        reason?: string;
      } | null;

      if (!response.ok || !body?.ok || !body?.ready) {
        return {
          name: "sidecar_healthz",
          ok: false,
          detail: `GET ${url} returned HTTP ${response.status} (${body?.reason ?? "not ready"})`,
        };
      }

      return {
        name: "sidecar_healthz",
        ok: true,
        detail: `GET ${url} ready (policy_version=${body.policy_version ?? "?"}, agents=${body.agents_count ?? "?"}, targets=${body.targets_count ?? "?"})`,
      };
    } catch (error) {
      return {
        name: "sidecar_healthz",
        ok: false,
        detail: `GET ${url} failed: ${
          error instanceof Error ? error.message : String(error)
        }`,
      };
    }
  }

  const evaluateUrl = `${opts.controlPlane}/api/pdp/v1/decisions/evaluate`;
  if (!opts.token) {
    return {
      name: "hosted_pdp_evaluate",
      ok: false,
      detail:
        "Missing --token (or AR_GATEWAY_KEY) required for hosted /api/pdp/v1/decisions/evaluate probe",
    };
  }

  try {
    const response = await fetch(evaluateUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-ar-gateway-key": opts.token,
      },
      body: JSON.stringify({
        caller_sub: "doctor:probe",
        caller_scopes: [],
        target_slug: opts.target,
      }),
      signal: AbortSignal.timeout(opts.timeoutMs),
    });

    const body = (await response.json().catch(() => null)) as {
      decision_id?: string;
      decision?: string;
      reason_code?: string;
      error?: string;
      message?: string;
    } | null;

    if (!response.ok || !body?.decision_id) {
      return {
        name: "hosted_pdp_evaluate",
        ok: false,
        detail: `POST ${evaluateUrl} returned HTTP ${response.status} (${body?.error ?? body?.message ?? "unexpected response"})`,
      };
    }

    return {
      name: "hosted_pdp_evaluate",
      ok: true,
      detail: `POST ${evaluateUrl} authenticated and evaluated (decision=${body.decision ?? "?"}, reason=${body.reason_code ?? "?"}, id=${body.decision_id})`,
    };
  } catch (error) {
    return {
      name: "hosted_pdp_evaluate",
      ok: false,
      detail: `POST ${evaluateUrl} failed: ${
        error instanceof Error ? error.message : String(error)
      }`,
    };
  }
}

async function checkFailClosedInvalidGatewayKey(opts: {
  controlPlane: string;
  sidecarUrl?: string;
  target: string;
  timeoutMs: number;
}): Promise<DiagnosticCheck> {
  const url = opts.sidecarUrl
    ? `${opts.sidecarUrl}/v1/ext-authz/check`
    : `${opts.controlPlane}/api/pdp/v1/ext-authz/check`;

  try {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "x-ar-gateway-key": "ar_gw_invalid_doctor_probe",
        "x-ar-mcp-target": opts.target,
      },
      signal: AbortSignal.timeout(opts.timeoutMs),
    });

    if (response.status === 401 || response.status === 403) {
      return {
        name: "fail_closed_invalid_key",
        ok: true,
        detail: `POST ${url} rejected invalid gateway key fail-closed with HTTP ${response.status}`,
      };
    }

    return {
      name: "fail_closed_invalid_key",
      ok: false,
      detail: `POST ${url} expected HTTP 401/403 on invalid key, got HTTP ${response.status}`,
    };
  } catch (error) {
    return {
      name: "fail_closed_invalid_key",
      ok: false,
      detail: `POST ${url} failed: ${
        error instanceof Error ? error.message : String(error)
      }`,
    };
  }
}

async function checkGatewayFailClosed(
  gatewayUrl: string,
  target: string,
  timeoutMs: number,
): Promise<DiagnosticCheck> {
  const url = `${gatewayUrl}/mcp/${encodeURIComponent(target)}`;
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "doctor-probe",
        method: "tools/list",
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (response.status === 401 || response.status === 403) {
      return {
        name: "gateway_fail_closed",
        ok: true,
        detail: `POST ${url} without JWT rejected fail-closed with HTTP ${response.status}`,
      };
    }

    return {
      name: "gateway_fail_closed",
      ok: false,
      detail: `POST ${url} without JWT returned HTTP ${response.status} (expected 401/403)`,
    };
  } catch (error) {
    return {
      name: "gateway_fail_closed",
      ok: false,
      detail: `POST ${url} failed: ${
        error instanceof Error ? error.message : String(error)
      }`,
    };
  }
}

/** Executes `agentregistrar gateway doctor`. Returns 0 if all checks pass, else 1. */
export async function runDoctorCommand(
  argv: string[],
  globals: { json: boolean; profile?: string; apiUrl?: string } = { json: false },
): Promise<number> {
  const parsedArgs = parseArgs({
    args: argv,
    options: {
      "control-plane": { type: "string" },
      "gateway-url": { type: "string" },
      "sidecar-url": { type: "string" },
      target: { type: "string" },
      token: { type: "string" },
      "timeout-ms": { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (parsedArgs.values.help) {
    printDoctorHelp();
    return EXIT_OK;
  }

  const env = process.env;
  const resolved = resolveCliSettings({
    profile: globals.profile,
    apiUrl: parsedArgs.values["control-plane"] ?? globals.apiUrl,
    gatewayKey: parsedArgs.values.token,
  });

  const candidate = {
    controlPlane: resolved.apiUrl,
    gatewayUrl: parsedArgs.values["gateway-url"] ?? env.AGENTREGISTRAR_GATEWAY_URL,
    sidecarUrl: parsedArgs.values["sidecar-url"] ?? env.SIDECAR_URL,
    target: parsedArgs.values.target ?? env.AGENTREGISTRAR_TARGET ?? "notion",
    token: resolved.gatewayKey,
    timeoutMs: parsedArgs.values["timeout-ms"] ?? 8000,
    json: globals.json || parsedArgs.values.json,
  };

  const validated = DoctorArgsSchema.safeParse(candidate);
  if (!validated.success) {
    const issue = validated.error.issues[0];
    const pathLabel = issue && issue.path.length > 0 ? `${issue.path.join(".")}: ` : "";
    throw new CliError(
      EXIT_USAGE,
      "invalid_arguments",
      `Invalid argument: ${pathLabel}${issue?.message ?? "Invalid input"}`,
    );
  }

  const opts = validated.data;
  const checks: DiagnosticCheck[] = [];

  checks.push(await checkControlPlaneJwks(opts.controlPlane, opts.timeoutMs));
  checks.push(
    await checkPdpOrSidecarConnectivity({
      controlPlane: opts.controlPlane,
      sidecarUrl: opts.sidecarUrl,
      target: opts.target,
      token: opts.token,
      timeoutMs: opts.timeoutMs,
    }),
  );
  checks.push(
    await checkFailClosedInvalidGatewayKey({
      controlPlane: opts.controlPlane,
      sidecarUrl: opts.sidecarUrl,
      target: opts.target,
      timeoutMs: opts.timeoutMs,
    }),
  );

  if (opts.gatewayUrl) {
    checks.push(
      await checkGatewayFailClosed(opts.gatewayUrl, opts.target, opts.timeoutMs),
    );
  }

  const allOk = checks.every((check) => check.ok);

  if (opts.json) {
    printJson({
      ok: allOk,
      control_plane: opts.controlPlane,
      sidecar_url: opts.sidecarUrl ?? null,
      gateway_url: opts.gatewayUrl ?? null,
      checks,
    });
    return allOk ? EXIT_OK : EXIT_ERROR;
  }

  for (const check of checks) {
    const statusLabel = check.ok ? "PASS" : "FAIL";
    process.stdout.write(`[${statusLabel}] ${check.name}: ${check.detail}\n`);
  }

  process.stdout.write(
    allOk
      ? `\nDoctor passed (${checks.length}/${checks.length} checks).\n`
      : `\nDoctor failed (${checks.filter((c) => !c.ok).length}/${checks.length} check(s) failed).\n`,
  );

  return allOk ? EXIT_OK : EXIT_ERROR;
}
