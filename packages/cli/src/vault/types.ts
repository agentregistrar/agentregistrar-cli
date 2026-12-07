export type VaultScheme = "keychain" | "op" | "bw" | "bws";

export const VAULT_SCHEMES: readonly VaultScheme[] = [
  "keychain",
  "op",
  "bw",
  "bws",
] as const;

export interface SecretReference {
  raw: string;
  scheme: VaultScheme;
  segments: string[];
}

export interface VaultAvailability {
  scheme: VaultScheme;
  label: string;
  available: boolean;
  binary: string | null;
  detail: string;
  supportsWrite: boolean;
}

export interface VaultResolveOptions {
  /** In-memory cache TTL in ms (default: 60_000). Set 0 to bypass cache. */
  cacheTtlMs?: number;
  /** Per-provider CLI timeout in ms (default: 10_000). */
  timeoutMs?: number;
  signal?: AbortSignal;
  /** Expand $VAR / ${VAR} placeholders in addition to vault URIs (default: true). */
  expandEnv?: boolean;
  env?: NodeJS.ProcessEnv;
}

export interface SecretVaultProvider {
  readonly scheme: VaultScheme;
  readonly label: string;
  readonly supportsWrite: boolean;
  isAvailable(): Promise<boolean>;
  describeAvailability(): Promise<VaultAvailability>;
  resolve(
    ref: SecretReference,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<string>;
  store?(
    ref: SecretReference,
    secretValue: string,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<void>;
  remove?(
    ref: SecretReference,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<boolean>;
}

export class VaultError extends Error {
  readonly code: string;
  readonly scheme: VaultScheme;
  readonly uri: string;
  readonly hint?: string;

  constructor(params: {
    code: string;
    scheme: VaultScheme;
    uri: string;
    message: string;
    hint?: string;
  }) {
    super(params.message);
    this.name = "VaultError";
    this.code = params.code;
    this.scheme = params.scheme;
    this.uri = params.uri;
    this.hint = params.hint;
  }
}
