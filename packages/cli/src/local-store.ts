import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  PdpAccessMode,
  ToolCapabilityKind,
} from "@agentregistrar/shared";
import {
  resolveRecordSecrets,
  type SecretVaultResolver,
  type VaultResolveOptions,
} from "./vault/index.js";

export type TargetPreset = "read-only" | "standard" | "strict";
export type LocalTargetTransport = "http" | "stdio";

export interface LocalTargetAuthConfig {
  type: "none" | "static_headers" | "oauth2" | "client_credentials" | "wag";
  oauth_scopes?: string[];
  oauth_client_id?: string;
  oauth_issuer?: string;
  tokens_secret_ref?: string;
  client_secret_ref?: string;
  /** Outbound WAG target AS issuer (`aud` claim in minted `oauth-wag+jwt`). */
  audience?: string;
  /** Outbound WAG target AS RFC 7523 token endpoint URL. */
  token_endpoint?: string;
  /** Optional space-delimited OAuth scope requested during WAG exchange. */
  scope?: string;
  /** Optional target account/tenant identifier (`aud_tenant` claim). */
  aud_tenant?: string;
}

export interface LocalTargetToolSummary {
  name: string;
  access_class: PdpAccessMode;
  read_only_hint: boolean;
  destructive_hint: boolean;
  capability_kind: ToolCapabilityKind;
  sql_arg_path: string | null;
  database_arg_path: string | null;
  description?: string | null;
}

export interface LocalTargetConfig {
  slug: string;
  name: string;
  transport: LocalTargetTransport;
  url?: string;
  headers?: Record<string, string>;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  auth?: LocalTargetAuthConfig;
  preset?: TargetPreset;
  tools_summary?: {
    total: number;
    read_only: number;
    write_or_destructive: number;
    sql_tools: string[];
  };
  tools?: LocalTargetToolSummary[];
  updated_at: string;
}

export interface TargetsStoreFile {
  version: 1;
  targets: Record<string, LocalTargetConfig>;
}

export interface StoredCliToken {
  token: string;
  scope: string;
  agent_id: string;
  api_url: string;
  expires_at?: string | null;
  created_at: string;
}

export interface StoredOAuthSession {
  profile: string;
  api_url: string;
  client_id: string;
  access_token: string;
  refresh_token?: string | null;
  human_id?: string | null;
  agent_id?: string | null;
  expires_at?: string | null;
  updated_at: string;
}

export interface CredentialsStoreFile {
  version: 1;
  cli_tokens: Record<string, StoredCliToken>;
  oauth_sessions?: Record<string, StoredOAuthSession>;
}

/**
 * Returns the local Agent Registrar state directory (~/.agentregistrar by default,
 * overridable via AGENTREGISTRAR_HOME for isolated testing or containers).
 */
export function getAgentRegistrarHomeDir(): string {
  const override = process.env.AGENTREGISTRAR_HOME?.trim();
  if (override) {
    return override;
  }
  return path.join(os.homedir(), ".agentregistrar");
}

export function getTargetsStorePath(): string {
  return path.join(getAgentRegistrarHomeDir(), "targets.json");
}

export function getCredentialsStorePath(): string {
  return path.join(getAgentRegistrarHomeDir(), "credentials.json");
}

function writeSecureJsonFile(filePath: string, payload: unknown): string {
  const dir = path.dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    // Ignore on filesystems that do not support POSIX chmod.
  }

  writeFileSync(filePath, `${JSON.stringify(payload, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  try {
    chmodSync(filePath, 0o600);
  } catch {
    // Ignore on filesystems that do not support POSIX chmod.
  }
  return filePath;
}

export function loadTargetsStore(): TargetsStoreFile {
  const filePath = getTargetsStorePath();
  if (!existsSync(filePath)) {
    return { version: 1, targets: {} };
  }
  try {
    const parsed = JSON.parse(readFileSync(filePath, "utf8")) as Partial<TargetsStoreFile>;
    return {
      version: 1,
      targets:
        parsed.targets && typeof parsed.targets === "object"
          ? parsed.targets
          : {},
    };
  } catch {
    return { version: 1, targets: {} };
  }
}

export function saveTargetsStore(store: TargetsStoreFile): string {
  return writeSecureJsonFile(getTargetsStorePath(), store);
}

export function upsertLocalTarget(config: LocalTargetConfig): string {
  const store = loadTargetsStore();
  store.targets[config.slug] = config;
  return saveTargetsStore(store);
}

export function removeLocalTarget(slug: string): { removed: boolean; path: string } {
  const store = loadTargetsStore();
  const key = slug.trim();
  if (!(key in store.targets)) {
    return { removed: false, path: getTargetsStorePath() };
  }
  delete store.targets[key];
  const filePath = saveTargetsStore(store);
  return { removed: true, path: filePath };
}

export function loadCredentialsStore(): CredentialsStoreFile {
  const filePath = getCredentialsStorePath();
  if (!existsSync(filePath)) {
    return { version: 1, cli_tokens: {}, oauth_sessions: {} };
  }
  try {
    const parsed = JSON.parse(readFileSync(filePath, "utf8")) as Partial<CredentialsStoreFile>;
    return {
      version: 1,
      cli_tokens:
        parsed.cli_tokens && typeof parsed.cli_tokens === "object"
          ? parsed.cli_tokens
          : {},
      oauth_sessions:
        parsed.oauth_sessions && typeof parsed.oauth_sessions === "object"
          ? parsed.oauth_sessions
          : {},
    };
  } catch {
    return { version: 1, cli_tokens: {}, oauth_sessions: {} };
  }
}

export function saveCredentialsStore(store: CredentialsStoreFile): string {
  return writeSecureJsonFile(getCredentialsStorePath(), store);
}

export function makeCredentialKey(agentId: string, scope: string): string {
  return `${agentId.trim()}:${scope.trim()}`;
}

export function saveCliToken(entry: StoredCliToken): string {
  const store = loadCredentialsStore();
  store.cli_tokens[makeCredentialKey(entry.agent_id, entry.scope)] = entry;
  return saveCredentialsStore(store);
}

export function findCliToken(params: {
  agentId?: string;
  scope?: string;
  apiUrl?: string;
}): StoredCliToken | null {
  const store = loadCredentialsStore();
  const scope = params.scope?.trim() || "attest";
  const normalizedApiUrl = params.apiUrl ? normalizeBaseUrl(params.apiUrl) : null;
  const matchesApiUrl = (entry: StoredCliToken): boolean =>
    !normalizedApiUrl || normalizeBaseUrl(entry.api_url) === normalizedApiUrl;

  if (params.agentId) {
    const exact = store.cli_tokens[makeCredentialKey(params.agentId, scope)];
    if (exact && matchesApiUrl(exact)) return exact;
  }
  const candidates = Object.values(store.cli_tokens).filter(
    (entry) =>
      entry.scope === scope &&
      (!params.agentId || entry.agent_id === params.agentId) &&
      matchesApiUrl(entry),
  );
  return candidates[0] ?? null;
}

const OAUTH_REFRESH_SKEW_MS = 5 * 60 * 1000;

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

export function saveOAuthSession(session: StoredOAuthSession): string {
  const store = loadCredentialsStore();
  const profileKey = session.profile.trim();
  if (!store.oauth_sessions) {
    store.oauth_sessions = {};
  }
  store.oauth_sessions[profileKey] = {
    ...session,
    profile: profileKey,
    api_url: normalizeBaseUrl(session.api_url),
  };
  return saveCredentialsStore(store);
}

export function loadOAuthSession(
  profileName: string,
  apiUrl?: string,
): StoredOAuthSession | null {
  const store = loadCredentialsStore();
  const session = store.oauth_sessions?.[profileName.trim()] ?? null;
  if (!session) {
    return null;
  }
  if (apiUrl && normalizeBaseUrl(session.api_url) !== normalizeBaseUrl(apiUrl)) {
    return null;
  }
  return session;
}

export function deleteOAuthSession(profileName: string): boolean {
  const store = loadCredentialsStore();
  const key = profileName.trim();
  if (!store.oauth_sessions || !(key in store.oauth_sessions)) {
    return false;
  }
  delete store.oauth_sessions[key];
  saveCredentialsStore(store);
  return true;
}

/**
 * Returns a valid OAuth access token for `profileName` and `apiUrl`, refreshing
 * via `refresh_token` if expired, within 5 minutes of expiry, or `forceRefresh`.
 */
export async function getValidOAuthAccessToken(params: {
  profileName: string;
  apiUrl: string;
  forceRefresh?: boolean;
}): Promise<string | null> {
  const baseUrl = normalizeBaseUrl(params.apiUrl);
  const session = loadOAuthSession(params.profileName, baseUrl);
  if (!session) {
    return null;
  }

  if (!params.forceRefresh) {
    if (!session.expires_at) {
      return session.access_token;
    }
    const expiresMs = Date.parse(session.expires_at);
    if (Number.isFinite(expiresMs) && expiresMs - Date.now() > OAUTH_REFRESH_SKEW_MS) {
      return session.access_token;
    }
  }

  if (!session.refresh_token) {
    return null;
  }

  try {
    const resp = await fetch(baseUrl + "/api/oauth/token", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: session.refresh_token,
        client_id: session.client_id,
      }).toString(),
      signal: AbortSignal.timeout(15_000),
    });
    if (!resp.ok) {
      return null;
    }
    const body = (await resp.json()) as {
      access_token?: unknown;
      refresh_token?: unknown;
      expires_in?: unknown;
    };
    const nextAccessToken =
      typeof body.access_token === "string" && body.access_token.trim()
        ? body.access_token.trim()
        : null;
    if (!nextAccessToken) {
      return null;
    }
    const nextRefreshToken =
      typeof body.refresh_token === "string" && body.refresh_token.trim()
        ? body.refresh_token.trim()
        : session.refresh_token;
    const expiresInSec =
      typeof body.expires_in === "number" && Number.isFinite(body.expires_in)
        ? body.expires_in
        : null;
    const nextExpiresAt =
      expiresInSec !== null
        ? new Date(Date.now() + expiresInSec * 1000).toISOString()
        : session.expires_at ?? null;
    const nowIso = new Date().toISOString();

    const updated: StoredOAuthSession = {
      ...session,
      access_token: nextAccessToken,
      refresh_token: nextRefreshToken,
      expires_at: nextExpiresAt,
      updated_at: nowIso,
    };
    saveOAuthSession(updated);

    if (updated.agent_id) {
      saveCliToken({
        token: nextAccessToken,
        scope: "attest",
        agent_id: updated.agent_id,
        api_url: baseUrl,
        expires_at: nextExpiresAt,
        created_at: nowIso,
      });
    }

    return nextAccessToken;
  } catch {
    return null;
  }
}

/**
 * Expands $VAR / ${VAR} placeholders from process.env at runtime while keeping
 * unexpanded placeholders intact if not set in env.
 */
export function expandEnvPlaceholders(
  raw: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  return raw.replace(
    /\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (match, braced: string | undefined, bare: string | undefined) => {
      const name = braced ?? bare;
      if (!name) return match;
      const value = env[name];
      return value !== undefined ? value : match;
    },
  );
}

export function resolveHeadersMap(
  headers: Record<string, string> | undefined,
): Record<string, string> {
  if (!headers) return {};
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    out[key] = expandEnvPlaceholders(value);
  }
  return out;
}

export function resolveEnvMap(
  envVars: Record<string, string> | undefined,
): Record<string, string> {
  if (!envVars) return {};
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(envVars)) {
    out[key] = expandEnvPlaceholders(value);
  }
  return out;
}

/**
 * Resolves headers expanding both `$VAR`/`${VAR}` placeholders and
 * `keychain://`, `op://`, `bw://`, `bws://` secret vault references.
 */
export async function resolveHeadersMapWithVault(
  headers: Record<string, string> | undefined,
  resolver?: SecretVaultResolver,
  options?: VaultResolveOptions,
): Promise<Record<string, string>> {
  if (!headers) return {};
  if (resolver) {
    return resolver.resolveRecord(headers, options);
  }
  return resolveRecordSecrets(headers, options);
}

/**
 * Resolves stdio environment variables expanding both `$VAR`/`${VAR}` placeholders
 * and `keychain://`, `op://`, `bw://`, `bws://` secret vault references.
 */
export async function resolveEnvMapWithVault(
  envVars: Record<string, string> | undefined,
  resolver?: SecretVaultResolver,
  options?: VaultResolveOptions,
): Promise<Record<string, string>> {
  if (!envVars) return {};
  if (resolver) {
    return resolver.resolveRecord(envVars, options);
  }
  return resolveRecordSecrets(envVars, options);
}
