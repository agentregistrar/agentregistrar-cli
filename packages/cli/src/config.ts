import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_API_URL = "https://agentregistrar.dev";
export const DEFAULT_PROFILE_NAME = "default";

export interface CliProfile {
  api_url?: string;
  org_token?: string;
  gateway_key?: string;
  org?: string;
  default_agent_id?: string;
  agent_email?: string;
}

export interface CliConfigFile {
  version: 1;
  active_profile: string;
  profiles: Record<string, CliProfile>;
}

export function getConfigDir(): string {
  const xdg = process.env.XDG_CONFIG_HOME?.trim();
  if (xdg) {
    return path.join(xdg, "agentregistrar");
  }
  return path.join(os.homedir(), ".config", "agentregistrar");
}

export function getConfigPath(): string {
  return path.join(getConfigDir(), "config.json");
}

export function loadCliConfig(): CliConfigFile {
  const configPath = getConfigPath();
  if (!existsSync(configPath)) {
    return {
      version: 1,
      active_profile: DEFAULT_PROFILE_NAME,
      profiles: {},
    };
  }

  try {
    const raw = readFileSync(configPath, "utf8");
    const parsed = JSON.parse(raw) as Partial<CliConfigFile>;
    return {
      version: 1,
      active_profile:
        typeof parsed.active_profile === "string" && parsed.active_profile.trim()
          ? parsed.active_profile.trim()
          : DEFAULT_PROFILE_NAME,
      profiles:
        parsed.profiles && typeof parsed.profiles === "object"
          ? parsed.profiles
          : {},
    };
  } catch {
    return {
      version: 1,
      active_profile: DEFAULT_PROFILE_NAME,
      profiles: {},
    };
  }
}

export function saveCliConfig(config: CliConfigFile): string {
  const dir = getConfigDir();
  const configPath = getConfigPath();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    // Ignore on filesystems that do not support POSIX chmod.
  }

  writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  try {
    chmodSync(configPath, 0o600);
  } catch {
    // Ignore on filesystems that do not support POSIX chmod.
  }

  return configPath;
}

export interface ResolvedCliSettings {
  profileName: string;
  apiUrl: string;
  orgToken?: string;
  gatewayKey?: string;
  org?: string;
  defaultAgentId?: string;
}

export function resolveCliSettings(overrides: {
  profile?: string;
  apiUrl?: string;
  orgToken?: string;
  gatewayKey?: string;
  org?: string;
  defaultAgentId?: string;
} = {}): ResolvedCliSettings {
  const config = loadCliConfig();
  const profileName =
    overrides.profile?.trim() ||
    process.env.AR_PROFILE?.trim() ||
    config.active_profile ||
    DEFAULT_PROFILE_NAME;
  const profile = config.profiles[profileName] ?? {};

  const rawApiUrl =
    overrides.apiUrl?.trim() ||
    process.env.AR_API_URL?.trim() ||
    process.env.AGENTREGISTRAR_CONTROL_PLANE_URL?.trim() ||
    process.env.CONTROL_PLANE_URL?.trim() ||
    profile.api_url?.trim() ||
    DEFAULT_API_URL;

  const apiUrl = rawApiUrl.replace(/\/+$/, "");

  const orgToken =
    overrides.orgToken?.trim() ||
    process.env.AR_ORG_TOKEN?.trim() ||
    profile.org_token?.trim() ||
    undefined;

  const gatewayKey =
    overrides.gatewayKey?.trim() ||
    process.env.AR_GATEWAY_KEY?.trim() ||
    process.env.AGENTREGISTRAR_GATEWAY_KEY?.trim() ||
    process.env.GATEWAY_SYNC_TOKEN?.trim() ||
    process.env.AGENTREGISTRAR_TOKEN?.trim() ||
    profile.gateway_key?.trim() ||
    undefined;

  const org =
    overrides.org?.trim() ||
    process.env.AR_ORG?.trim() ||
    process.env.AGENTREGISTRAR_ORG?.trim() ||
    profile.org?.trim() ||
    undefined;

  const defaultAgentId =
    overrides.defaultAgentId?.trim() ||
    process.env.AR_AGENT_ID?.trim() ||
    profile.default_agent_id?.trim() ||
    undefined;

  return {
    profileName,
    apiUrl,
    orgToken,
    gatewayKey,
    org,
    defaultAgentId,
  };
}
