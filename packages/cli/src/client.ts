import {
  CliError,
  EXIT_AUTH,
  EXIT_ERROR,
  EXIT_NOT_FOUND,
  EXIT_USAGE,
} from "./exit-codes.js";
import { resolveCliSettings } from "./config.js";

export interface GlobalCliOptions {
  json: boolean;
  profile?: string;
  apiUrl?: string;
  token?: string;
}

export class OrgApiClient {
  readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;

  constructor(params: { baseUrl: string; token: string; timeoutMs?: number }) {
    this.baseUrl = params.baseUrl.replace(/\/+$/, "");
    this.token = params.token;
    this.timeoutMs = params.timeoutMs ?? 15_000;
  }

  static fromGlobals(globals: GlobalCliOptions): OrgApiClient {
    const settings = resolveCliSettings({
      profile: globals.profile,
      apiUrl: globals.apiUrl,
      orgToken: globals.token,
    });
    if (!settings.orgToken) {
      throw new CliError(
        EXIT_AUTH,
        "missing_org_token",
        "An organization API key (ar_org_...) is required.",
        "Run 'agentregistrar auth configure --token ar_org_...' or set AR_ORG_TOKEN.",
      );
    }
    return new OrgApiClient({
      baseUrl: settings.apiUrl,
      token: settings.orgToken,
    });
  }

  async request<T>(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    body?: unknown,
  ): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      authorization: `Bearer ${this.token}`,
      accept: "application/json",
    };
    if (body !== undefined) {
      headers["content-type"] = "application/json";
    }

    let response: Response;
    try {
      response = await fetch(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      throw new CliError(
        EXIT_ERROR,
        "network_error",
        `Request to ${url} failed: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }

    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }

    if (!response.ok) {
      const payload =
        parsed && typeof parsed === "object"
          ? (parsed as {
              code?: string;
              error?: string;
              message?: string;
              details?: Record<string, unknown>;
            })
          : null;
      const code = payload?.code ?? payload?.error ?? `http_${response.status}`;
      const message =
        payload?.message ??
        (response.statusText || `HTTP ${response.status} from ${path}`);

      let exitCode = EXIT_ERROR;
      if (response.status === 401 || response.status === 403) {
        exitCode = EXIT_AUTH;
      } else if (response.status === 404) {
        exitCode = EXIT_NOT_FOUND;
      } else if (response.status === 400 || response.status === 422) {
        exitCode = EXIT_USAGE;
      }

      const hint =
        code === "insufficient_scope" && payload?.details
          ? `Required scope: ${JSON.stringify(payload.details)}`
          : response.status === 401
            ? "Verify your AR_ORG_TOKEN or run 'agentregistrar auth configure --token ...'."
            : undefined;

      throw new CliError(exitCode, code, message, hint);
    }

    return (text.length === 0 ? undefined : parsed) as T;
  }

  get<T>(path: string): Promise<T> {
    return this.request<T>("GET", path);
  }

  post<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("POST", path, body);
  }

  patch<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("PATCH", path, body);
  }

  delete<T>(path: string): Promise<T> {
    return this.request<T>("DELETE", path);
  }
}
