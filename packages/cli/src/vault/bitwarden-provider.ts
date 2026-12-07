import {
  execBinary,
  findBinaryOnPath,
  type ExecBinaryError,
} from "./exec-util.js";
import {
  VaultError,
  type SecretReference,
  type SecretVaultProvider,
  type VaultAvailability,
  type VaultResolveOptions,
} from "./types.js";

interface BitwardenItemPayload {
  id?: string;
  name?: string;
  notes?: string | null;
  login?: {
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    uris?: Array<{ uri?: string | null }>;
  };
  fields?: Array<{
    name?: string | null;
    value?: string | null;
    type?: number;
  }>;
}

function extractBitwardenField(
  item: BitwardenItemPayload,
  fieldName: string,
): string | null {
  const lower = fieldName.toLowerCase();
  if (lower === "password") {
    return typeof item.login?.password === "string" ? item.login.password : null;
  }
  if (lower === "username") {
    return typeof item.login?.username === "string" ? item.login.username : null;
  }
  if (lower === "totp") {
    return typeof item.login?.totp === "string" ? item.login.totp : null;
  }
  if (lower === "notes") {
    return typeof item.notes === "string" ? item.notes : null;
  }
  if (lower === "uri" || lower === "url") {
    const firstUri = item.login?.uris?.[0]?.uri;
    return typeof firstUri === "string" ? firstUri : null;
  }

  if (Array.isArray(item.fields)) {
    const exact = item.fields.find((f) => f.name === fieldName);
    if (exact && typeof exact.value === "string") {
      return exact.value;
    }
    const ci = item.fields.find(
      (f) => typeof f.name === "string" && f.name.toLowerCase() === lower,
    );
    if (ci && typeof ci.value === "string") {
      return ci.value;
    }
  }
  return null;
}

export class BitwardenCliProvider implements SecretVaultProvider {
  readonly scheme = "bw" as const;
  readonly label = "Bitwarden CLI (bw)";
  readonly supportsWrite = false;

  async isAvailable(): Promise<boolean> {
    return findBinaryOnPath("bw") !== null;
  }

  async describeAvailability(): Promise<VaultAvailability> {
    const binary = findBinaryOnPath("bw");
    const hasSession = Boolean(process.env.BW_SESSION?.trim());
    return {
      scheme: this.scheme,
      label: this.label,
      available: binary !== null,
      binary,
      detail: binary
        ? hasSession
          ? `Available via ${binary} (BW_SESSION configured)`
          : `Available via ${binary} (set BW_SESSION via 'export BW_SESSION=$(bw unlock --raw)')`
        : "Not installed. Install Bitwarden CLI ('bw') to resolve bw://<item-or-id>/<field> references.",
      supportsWrite: false,
    };
  }

  async resolve(
    ref: SecretReference,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<string> {
    const binary = findBinaryOnPath("bw");
    if (!binary) {
      throw new VaultError({
        code: "vault_backend_unavailable",
        scheme: "bw",
        uri: ref.raw,
        message: "Bitwarden CLI ('bw') is not installed or not on PATH.",
        hint: "Install Bitwarden CLI from https://bitwarden.com/help/cli/.",
      });
    }

    const itemOrId = ref.segments[0];
    const fieldName = ref.segments.slice(1).join("/") || "password";
    if (!itemOrId) {
      throw new VaultError({
        code: "invalid_vault_uri",
        scheme: "bw",
        uri: ref.raw,
        message: "Bitwarden URI must be bw://<item-or-id>/<field>.",
      });
    }

    let rawJson: string;
    try {
      const res = await execBinary(
        binary,
        ["get", "item", itemOrId, "--raw"],
        options,
      );
      rawJson = res.stdout.trim();
    } catch (err) {
      const execErr = err as ExecBinaryError;
      const stderr = (execErr.stderr ?? "").trim();
      const locked = /locked|unauthenticated|log in|BW_SESSION/i.test(stderr);
      throw new VaultError({
        code: locked ? "vault_auth_required" : "vault_resolve_failed",
        scheme: "bw",
        uri: ref.raw,
        message:
          `Bitwarden CLI failed to fetch '${itemOrId}'` +
          (stderr ? `: ${stderr}` : "."),
        hint: locked
          ? "Unlock Bitwarden first: export BW_SESSION=$(bw unlock --raw)"
          : "Verify the Bitwarden item ID or name exists and run 'bw sync'.",
      });
    }

    let parsed: BitwardenItemPayload;
    try {
      parsed = JSON.parse(rawJson) as BitwardenItemPayload;
    } catch {
      throw new VaultError({
        code: "vault_resolve_failed",
        scheme: "bw",
        uri: ref.raw,
        message: `Bitwarden CLI returned non-JSON output for '${itemOrId}'.`,
      });
    }

    const extracted = extractBitwardenField(parsed, fieldName);
    if (extracted === null) {
      throw new VaultError({
        code: "secret_not_found",
        scheme: "bw",
        uri: ref.raw,
        message: `Field '${fieldName}' was not found on Bitwarden item '${itemOrId}'.`,
        hint: "Supported fields: password, username, notes, totp, uri, or any custom field name.",
      });
    }

    return extracted;
  }
}

export class BitwardenSecretsManagerProvider implements SecretVaultProvider {
  readonly scheme = "bws" as const;
  readonly label = "Bitwarden Secrets Manager (bws)";
  readonly supportsWrite = false;

  async isAvailable(): Promise<boolean> {
    return findBinaryOnPath("bws") !== null;
  }

  async describeAvailability(): Promise<VaultAvailability> {
    const binary = findBinaryOnPath("bws");
    const hasToken = Boolean(process.env.BWS_ACCESS_TOKEN?.trim());
    return {
      scheme: this.scheme,
      label: this.label,
      available: binary !== null,
      binary,
      detail: binary
        ? hasToken
          ? `Available via ${binary} (BWS_ACCESS_TOKEN configured)`
          : `Available via ${binary} (set BWS_ACCESS_TOKEN to authenticate)`
        : "Not installed. Install Bitwarden Secrets Manager CLI ('bws') to resolve bws://<secret-id> references.",
      supportsWrite: false,
    };
  }

  async resolve(
    ref: SecretReference,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<string> {
    const binary = findBinaryOnPath("bws");
    if (!binary) {
      throw new VaultError({
        code: "vault_backend_unavailable",
        scheme: "bws",
        uri: ref.raw,
        message: "Bitwarden Secrets Manager CLI ('bws') is not installed or not on PATH.",
        hint: "Install bws from https://bitwarden.com/help/secrets-manager-cli/.",
      });
    }

    const secretId = ref.segments[0];
    if (!secretId) {
      throw new VaultError({
        code: "invalid_vault_uri",
        scheme: "bws",
        uri: ref.raw,
        message: "Bitwarden Secrets Manager URI must be bws://<secret-id>.",
      });
    }

    try {
      const res = await execBinary(
        binary,
        ["secret", "get", secretId, "--output", "json"],
        options,
      );
      const parsed = JSON.parse(res.stdout) as { value?: unknown };
      if (typeof parsed.value !== "string") {
        throw new VaultError({
          code: "vault_resolve_failed",
          scheme: "bws",
          uri: ref.raw,
          message: `Bitwarden Secrets Manager response for '${secretId}' did not include a string value.`,
        });
      }
      return parsed.value;
    } catch (err) {
      if (err instanceof VaultError) throw err;
      const execErr = err as ExecBinaryError;
      const stderr = (execErr.stderr ?? "").trim();
      const needsToken = /access token|unauthorized|401|BWS_ACCESS_TOKEN/i.test(
        stderr,
      );
      throw new VaultError({
        code: needsToken ? "vault_auth_required" : "vault_resolve_failed",
        scheme: "bws",
        uri: ref.raw,
        message:
          `Bitwarden Secrets Manager failed to fetch '${secretId}'` +
          (stderr ? `: ${stderr}` : "."),
        hint: needsToken
          ? "Set BWS_ACCESS_TOKEN with a machine account access token."
          : "Verify the secret UUID and project permissions in Bitwarden Secrets Manager.",
      });
    }
  }
}
