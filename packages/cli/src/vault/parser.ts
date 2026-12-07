import {
  VAULT_SCHEMES,
  VaultError,
  type SecretReference,
  type VaultScheme,
} from "./types.js";

const STANDALONE_VAULT_URI_RE =
  /^(keychain|op|bw|bws):\/\/([^\s"'`<>|;\r\n\0]+)$/;

const EMBEDDED_VAULT_URI_RE =
  /(?<![A-Za-z0-9+.-])(keychain|op|bw|bws):\/\/([^\s"'`<>|;\r\n\0]+)/g;

const CONTROL_CHAR_RE = /[\r\n\0\x01-\x08\x0b\x0c\x0e-\x1f\x7f]/;

export function isVaultScheme(value: string): value is VaultScheme {
  return (VAULT_SCHEMES as readonly string[]).includes(value);
}

/**
 * Returns true when `value` is a standalone secret vault URI
 * (`keychain://...`, `op://...`, `bw://...`, or `bws://...`).
 */
export function isVaultUri(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
    return false;
  }
  return STANDALONE_VAULT_URI_RE.test(trimmed);
}

/**
 * Returns true when `value` is or contains any embedded vault URI
 * (for example, `"Bearer op://Engineering/Stripe/api_key"`).
 */
export function containsVaultUri(value: string): boolean {
  if (!value) return false;
  EMBEDDED_VAULT_URI_RE.lastIndex = 0;
  return EMBEDDED_VAULT_URI_RE.test(value);
}

/**
 * Parses and validates a single vault URI into scheme + path segments.
 */
export function parseVaultUri(raw: string): SecretReference {
  const trimmed = raw.trim();
  if (CONTROL_CHAR_RE.test(trimmed)) {
    throw new VaultError({
      code: "invalid_vault_uri",
      scheme: "keychain",
      uri: raw,
      message: "Vault URI contains disallowed control characters.",
    });
  }

  const match = STANDALONE_VAULT_URI_RE.exec(trimmed);
  if (!match) {
    throw new VaultError({
      code: "invalid_vault_uri",
      scheme: "keychain",
      uri: raw,
      message:
        "Invalid vault URI '" +
        trimmed +
        "'. Expected keychain://<service>/<account>, op://<vault>/<item>/<field>, bw://<item>/<field>, or bws://<secret-id>.",
    });
  }

  const scheme = match[1] as VaultScheme;
  const body = match[2]!;
  const segments = body
    .split("/")
    .map((segment) => decodeSafeSegment(segment, scheme, trimmed))
    .filter((segment) => segment.length > 0);

  if (scheme === "keychain" && segments.length < 2) {
    throw new VaultError({
      code: "invalid_vault_uri",
      scheme,
      uri: trimmed,
      message:
        "Keychain URI must include both service and account: keychain://<service>/<account>.",
    });
  }

  if (scheme === "op" && segments.length < 3) {
    throw new VaultError({
      code: "invalid_vault_uri",
      scheme,
      uri: trimmed,
      message:
        "1Password URI must include vault, item, and field: op://<vault>/<item>/<field>.",
    });
  }

  if (scheme === "bw" && segments.length < 1) {
    throw new VaultError({
      code: "invalid_vault_uri",
      scheme,
      uri: trimmed,
      message:
        "Bitwarden CLI URI must include an item name or ID: bw://<item-or-id>/<field>.",
    });
  }

  if (scheme === "bws" && segments.length < 1) {
    throw new VaultError({
      code: "invalid_vault_uri",
      scheme,
      uri: trimmed,
      message:
        "Bitwarden Secrets Manager URI must include a secret ID: bws://<secret-id>.",
    });
  }

  return {
    raw: trimmed,
    scheme,
    segments,
  };
}

function decodeSafeSegment(
  segment: string,
  scheme: VaultScheme,
  uri: string,
): string {
  let decoded = segment;
  if (segment.includes("%")) {
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      decoded = segment;
    }
  }
  if (CONTROL_CHAR_RE.test(decoded)) {
    throw new VaultError({
      code: "invalid_vault_uri",
      scheme,
      uri,
      message: "Vault URI segment contains disallowed control characters.",
    });
  }
  return decoded;
}

export interface EmbeddedVaultMatch {
  fullMatch: string;
  start: number;
  end: number;
  ref: SecretReference;
}

/**
 * Extracts all standalone or embedded vault URIs inside a string.
 */
export function extractVaultUris(input: string): EmbeddedVaultMatch[] {
  const matches: EmbeddedVaultMatch[] = [];
  if (!input) return matches;

  EMBEDDED_VAULT_URI_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = EMBEDDED_VAULT_URI_RE.exec(input)) !== null) {
    const raw = m[0];
    const ref = parseVaultUri(raw);
    matches.push({
      fullMatch: raw,
      start: m.index,
      end: m.index + raw.length,
      ref,
    });
  }
  return matches;
}

const ENV_PLACEHOLDER_ONLY_RE =
  /^(?:(?:Bearer|Basic|Token)\s+)?(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)$/i;

const KNOWN_SECRET_PREFIX_RE =
  /(?:^|[\s:=/"'])(?:sk_live_[A-Za-z0-9]{12,}|sk_test_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|rk_test_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|lin_api_[A-Za-z0-9]{16,}|ntn_[A-Za-z0-9]{16,}|secret_[A-Za-z0-9]{20,}|sntrys_[A-Za-z0-9_=.-]{20,}|sntryu_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

const DB_URL_WITH_PASSWORD_RE =
  /^(?:postgres(?:ql)?|mysql|mariadb|clickhouse|redis|rediss|mongodb(?:\+srv)?):\/\/[^:\s/@]+:([^@\s/]+)@/i;

const AUTH_HEADER_SECRET_RE = /^(?:Bearer|Basic|Token)\s+(\S{8,})$/i;

const SENSITIVE_KEY_NAME_RE =
  /(?:^|[_-])(authorization|token|secret|api[_-]?key|apikey|password|passwd|pwd|credential|private[_-]?key|access[_-]?key|database[_-]?url|db[_-]?url|dsn|connection[_-]?string|cookie|x-api-key)(?:$|[_-])/i;

/**
 * Heuristic check for plaintext credentials in header/env values.
 * Returns false when the value is already protected by a vault URI or env placeholder.
 */
export function containsPlaintextSecret(
  value: string,
  keyName?: string,
): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;

  // Already using a secret vault reference or env placeholder only.
  if (containsVaultUri(trimmed)) return false;
  if (ENV_PLACEHOLDER_ONLY_RE.test(trimmed)) return false;

  if (KNOWN_SECRET_PREFIX_RE.test(trimmed)) {
    return true;
  }

  const dbMatch = DB_URL_WITH_PASSWORD_RE.exec(trimmed);
  if (dbMatch && dbMatch[1] && !/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(dbMatch[1])) {
    return true;
  }

  const authMatch = AUTH_HEADER_SECRET_RE.exec(trimmed);
  if (authMatch && authMatch[1]) {
    const tokenPart = authMatch[1];
    if (
      !containsVaultUri(tokenPart) &&
      !/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(tokenPart)
    ) {
      return true;
    }
  }

  if (keyName && SENSITIVE_KEY_NAME_RE.test(keyName.trim())) {
    // Non-trivial literal value assigned to a sensitive key name.
    if (
      trimmed.length >= 8 &&
      !/^(?:true|false|none|null|localhost|127\.0\.0\.1)$/i.test(trimmed) &&
      !/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(trimmed)
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Formats a canonical keychain URI for a service & account pair.
 */
export function buildKeychainUri(service: string, account: string): string {
  const cleanService = service.trim().replace(/^\/+|\/+$/g, "");
  const cleanAccount = account.trim().replace(/^\/+|\/+$/g, "");
  return `keychain://${cleanService}/${cleanAccount}`;
}
