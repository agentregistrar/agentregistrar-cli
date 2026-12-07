import {
  buildKeychainUri,
  containsPlaintextSecret,
  containsVaultUri,
  extractVaultUris,
  isVaultScheme,
  isVaultUri,
  parseVaultUri,
  type EmbeddedVaultMatch,
} from "./parser.js";
import { SecretVaultResolver } from "./registry.js";
import type {
  VaultAvailability,
  VaultResolveOptions,
} from "./types.js";

export {
  BitwardenCliProvider,
  BitwardenSecretsManagerProvider,
} from "./bitwarden-provider.js";
export { KeychainVaultProvider } from "./keychain-provider.js";
export { OnePasswordVaultProvider } from "./onepassword-provider.js";
export { SecretVaultResolver } from "./registry.js";
export {
  VAULT_SCHEMES,
  VaultError,
  type SecretReference,
  type SecretVaultProvider,
  type VaultAvailability,
  type VaultResolveOptions,
  type VaultScheme,
} from "./types.js";
export {
  buildKeychainUri,
  containsPlaintextSecret,
  containsVaultUri,
  extractVaultUris,
  isVaultScheme,
  isVaultUri,
  parseVaultUri,
  type EmbeddedVaultMatch,
};

let defaultResolver: SecretVaultResolver | null = null;

export function getDefaultVaultResolver(): SecretVaultResolver {
  if (!defaultResolver) {
    defaultResolver = new SecretVaultResolver();
  }
  return defaultResolver;
}

/**
 * Resolves a single standalone vault URI (`keychain://`, `op://`, `bw://`, `bws://`).
 */
export async function resolveVaultUri(
  uri: string,
  options?: VaultResolveOptions,
): Promise<string> {
  return getDefaultVaultResolver().resolveUri(uri, options);
}

/**
 * Resolves both `$ENV`/`${ENV}` placeholders and standalone or embedded vault URIs in a string.
 */
export async function resolveSecretString(
  value: string,
  options?: VaultResolveOptions,
): Promise<string> {
  return getDefaultVaultResolver().resolveString(value, options);
}

/**
 * Resolves all header or environment-variable values in a record, expanding both
 * `$ENV`/`${ENV}` placeholders and embedded/standalone vault URIs.
 */
export async function resolveRecordSecrets(
  record: Record<string, string> | undefined,
  options?: VaultResolveOptions,
): Promise<Record<string, string>> {
  return getDefaultVaultResolver().resolveRecord(record, options);
}

/**
 * Stores a secret in the OS Keychain and returns its `keychain://<service>/<account>` URI.
 */
export async function storeKeychainSecret(
  service: string,
  account: string,
  value: string,
  options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
): Promise<string> {
  const uri = buildKeychainUri(service, account);
  return getDefaultVaultResolver().store(uri, value, options);
}

/**
 * Removes a secret from the OS Keychain.
 */
export async function deleteKeychainSecret(
  service: string,
  account: string,
  options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
): Promise<boolean> {
  const uri = buildKeychainUri(service, account);
  return getDefaultVaultResolver().remove(uri, options);
}

/**
 * Stores a secret using any write-capable vault URI (`keychain://...` or `op://...`).
 */
export async function storeVaultSecret(
  uri: string,
  value: string,
  options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
): Promise<string> {
  return getDefaultVaultResolver().store(uri, value, options);
}

/**
 * Detects available local vault backends (OS Keychain, 1Password `op`, Bitwarden `bw` & `bws`).
 */
export async function detectAvailableVaults(): Promise<VaultAvailability[]> {
  return getDefaultVaultResolver().detectAvailable();
}

/**
 * Scrubs any resolved secret values from error messages or diagnostic strings.
 */
export function scrubResolvedSecrets(text: string): string {
  return getDefaultVaultResolver().scrub(text);
}
