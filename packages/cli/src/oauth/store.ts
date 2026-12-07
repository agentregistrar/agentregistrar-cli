import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import type { OAuthDiscoveryState } from "@modelcontextprotocol/sdk/client/auth.js";
import type {
  OAuthClientInformationMixed,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { getAgentRegistrarHomeDir } from "../local-store.js";

export interface StoredUpstreamOAuthRecord {
  version: 1;
  target_slug: string;
  server_url: string;
  issuer?: string;
  client_info?: OAuthClientInformationMixed;
  discovery_state?: OAuthDiscoveryState;
  tokens?: OAuthTokens;
  tokens_secret_ref?: string;
  code_verifier?: string;
  updated_at: string;
}

function sanitizeSlugForFilename(slug: string): string {
  const cleaned = slug.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "_");
  return cleaned || "default";
}

export function getUpstreamOAuthDir(): string {
  return path.join(getAgentRegistrarHomeDir(), "oauth");
}

export function getUpstreamOAuthPath(targetSlug: string): string {
  return path.join(getUpstreamOAuthDir(), `${sanitizeSlugForFilename(targetSlug)}.json`);
}

export function loadUpstreamOAuthRecord(
  targetSlug: string,
): StoredUpstreamOAuthRecord | null {
  const filePath = getUpstreamOAuthPath(targetSlug);
  if (!existsSync(filePath)) return null;
  try {
    const raw = readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw) as Partial<StoredUpstreamOAuthRecord>;
    if (!parsed || typeof parsed !== "object" || !parsed.target_slug) {
      return null;
    }
    return {
      version: 1,
      target_slug: parsed.target_slug,
      server_url: parsed.server_url ?? "",
      issuer: parsed.issuer,
      client_info: parsed.client_info,
      discovery_state: parsed.discovery_state,
      tokens: parsed.tokens,
      tokens_secret_ref: parsed.tokens_secret_ref,
      code_verifier: parsed.code_verifier,
      updated_at: parsed.updated_at ?? new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

export function saveUpstreamOAuthRecord(
  targetSlug: string,
  record: StoredUpstreamOAuthRecord,
): string {
  const dir = getUpstreamOAuthDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {}
  const filePath = getUpstreamOAuthPath(targetSlug);
  const next: StoredUpstreamOAuthRecord = {
    ...record,
    version: 1,
    target_slug: targetSlug,
    updated_at: new Date().toISOString(),
  };
  writeFileSync(filePath, JSON.stringify(next, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600,
  });
  try {
    chmodSync(filePath, 0o600);
  } catch {}
  return filePath;
}

export function deleteUpstreamOAuthRecord(targetSlug: string): boolean {
  const filePath = getUpstreamOAuthPath(targetSlug);
  if (!existsSync(filePath)) return false;
  try {
    unlinkSync(filePath);
    return true;
  } catch {
    return false;
  }
}

export function hasUpstreamOAuthTokens(targetSlug: string): boolean {
  const rec = loadUpstreamOAuthRecord(targetSlug);
  return Boolean(rec?.tokens?.access_token || rec?.tokens_secret_ref);
}
