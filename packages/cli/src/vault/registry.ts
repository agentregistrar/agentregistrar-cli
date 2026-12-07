import {
  BitwardenCliProvider,
  BitwardenSecretsManagerProvider,
} from "./bitwarden-provider.js";
import { KeychainVaultProvider } from "./keychain-provider.js";
import { OnePasswordVaultProvider } from "./onepassword-provider.js";
import {
  containsVaultUri,
  extractVaultUris,
  parseVaultUri,
} from "./parser.js";
import {
  VaultError,
  type SecretVaultProvider,
  type VaultAvailability,
  type VaultResolveOptions,
  type VaultScheme,
} from "./types.js";

interface CacheEntry {
  value: string;
  expiresAt: number;
}

const DEFAULT_CACHE_TTL_MS = 60_000;
const DEFAULT_TIMEOUT_MS = 10_000;

function expandEnvPlaceholdersLocal(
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

export class SecretVaultResolver {
  private readonly providers = new Map<VaultScheme, SecretVaultProvider>();
  private readonly cache = new Map<string, CacheEntry>();
  private readonly knownSecrets = new Set<string>();
  private readonly defaultCacheTtlMs: number;
  private readonly defaultTimeoutMs: number;

  constructor(options?: {
    providers?: SecretVaultProvider[];
    cacheTtlMs?: number;
    timeoutMs?: number;
  }) {
    this.defaultCacheTtlMs = options?.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
    this.defaultTimeoutMs = options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;

    const initialProviders = options?.providers ?? [
      new KeychainVaultProvider(),
      new OnePasswordVaultProvider(),
      new BitwardenCliProvider(),
      new BitwardenSecretsManagerProvider(),
    ];
    for (const provider of initialProviders) {
      this.providers.set(provider.scheme, provider);
    }
  }

  registerProvider(provider: SecretVaultProvider): void {
    this.providers.set(provider.scheme, provider);
  }

  getProvider(scheme: VaultScheme): SecretVaultProvider | undefined {
    return this.providers.get(scheme);
  }

  async detectAvailable(): Promise<VaultAvailability[]> {
    const providers = Array.from(this.providers.values());
    return Promise.all(providers.map((provider) => provider.describeAvailability()));
  }

  async resolveUri(
    uri: string,
    options?: VaultResolveOptions,
  ): Promise<string> {
    const ref = parseVaultUri(uri);
    const provider = this.providers.get(ref.scheme);
    if (!provider) {
      throw new VaultError({
        code: "vault_provider_not_found",
        scheme: ref.scheme,
        uri: ref.raw,
        message: `No vault provider registered for scheme '${ref.scheme}://'.`,
      });
    }

    const cacheTtlMs = options?.cacheTtlMs ?? this.defaultCacheTtlMs;
    const now = Date.now();
    if (cacheTtlMs > 0) {
      const cached = this.cache.get(ref.raw);
      if (cached && cached.expiresAt > now) {
        return cached.value;
      }
    }

    const value = await provider.resolve(ref, {
      timeoutMs: options?.timeoutMs ?? this.defaultTimeoutMs,
      signal: options?.signal,
    });

    if (value.length >= 6) {
      this.knownSecrets.add(value);
    }

    if (cacheTtlMs > 0) {
      this.cache.set(ref.raw, {
        value,
        expiresAt: now + cacheTtlMs,
      });
    }
    return value;
  }

  /**
   * Resolves both $ENV/${ENV} placeholders (when expandEnv !== false) and any
   * standalone or embedded vault URIs inside `input`.
   */
  async resolveString(
    input: string,
    options?: VaultResolveOptions,
  ): Promise<string> {
    let working =
      options?.expandEnv === false
        ? input
        : expandEnvPlaceholdersLocal(input, options?.env ?? process.env);

    if (!containsVaultUri(working)) {
      return working;
    }

    const matches = extractVaultUris(working);
    if (matches.length === 0) {
      return working;
    }

    // Resolve each unique URI once and replace right-to-left to preserve offsets.
    const uniqueUris = Array.from(new Set(matches.map((m) => m.ref.raw)));
    const resolvedMap = new Map<string, string>();
    for (const uri of uniqueUris) {
      const val = await this.resolveUri(uri, options);
      resolvedMap.set(uri, val);
    }

    for (let i = matches.length - 1; i >= 0; i -= 1) {
      const match = matches[i]!;
      const resolved = resolvedMap.get(match.ref.raw) ?? "";
      working =
        working.slice(0, match.start) + resolved + working.slice(match.end);
    }
    return working;
  }

  async resolveRecord(
    record: Record<string, string> | undefined,
    options?: VaultResolveOptions,
  ): Promise<Record<string, string>> {
    if (!record) return {};
    const out: Record<string, string> = {};
    for (const [key, value] of Object.entries(record)) {
      out[key] = await this.resolveString(value, options);
    }
    return out;
  }

  async store(
    uri: string,
    secretValue: string,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<string> {
    const ref = parseVaultUri(uri);
    const provider = this.providers.get(ref.scheme);
    if (!provider || !provider.supportsWrite || !provider.store) {
      throw new VaultError({
        code: "vault_write_unsupported",
        scheme: ref.scheme,
        uri: ref.raw,
        message: `Vault backend '${ref.scheme}://' does not support storing secrets via CLI.`,
        hint: "Use '--backend keychain' or '--backend op', or store the secret in Bitwarden directly and reference its bw:// or bws:// URI.",
      });
    }

    await provider.store(ref, secretValue, {
      timeoutMs: options?.timeoutMs ?? this.defaultTimeoutMs,
      signal: options?.signal,
    });
    this.cache.delete(ref.raw);
    if (secretValue.length >= 6) {
      this.knownSecrets.add(secretValue);
    }
    return ref.raw;
  }

  async remove(
    uri: string,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<boolean> {
    const ref = parseVaultUri(uri);
    const provider = this.providers.get(ref.scheme);
    if (!provider || !provider.remove) {
      return false;
    }
    this.cache.delete(ref.raw);
    return provider.remove(ref, {
      timeoutMs: options?.timeoutMs ?? this.defaultTimeoutMs,
      signal: options?.signal,
    });
  }

  /**
   * Scrubs any secrets resolved in this process from error messages or logs.
   */
  scrub(text: string): string {
    if (!text || this.knownSecrets.size === 0) {
      return text;
    }
    let sanitized = text;
    for (const secret of this.knownSecrets) {
      if (secret.length >= 6 && sanitized.includes(secret)) {
        sanitized = sanitized.split(secret).join("[REDACTED_SECRET]");
      }
    }
    return sanitized;
  }

  clearCache(): void {
    this.cache.clear();
  }
}
