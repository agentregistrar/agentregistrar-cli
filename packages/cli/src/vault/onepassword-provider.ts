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

export class OnePasswordVaultProvider implements SecretVaultProvider {
  readonly scheme = "op" as const;
  readonly label = "1Password CLI (op)";
  readonly supportsWrite = true;

  async isAvailable(): Promise<boolean> {
    return findBinaryOnPath("op") !== null;
  }

  async describeAvailability(): Promise<VaultAvailability> {
    const binary = findBinaryOnPath("op");
    const hasServiceToken = Boolean(process.env.OP_SERVICE_ACCOUNT_TOKEN?.trim());
    return {
      scheme: this.scheme,
      label: this.label,
      available: binary !== null,
      binary,
      detail: binary
        ? hasServiceToken
          ? `Available via ${binary} (OP_SERVICE_ACCOUNT_TOKEN configured)`
          : `Available via ${binary} (uses 1Password Desktop / 'op signin')`
        : "Not installed. Install 1Password CLI ('op') to resolve op://<vault>/<item>/<field> references.",
      supportsWrite: true,
    };
  }

  async resolve(
    ref: SecretReference,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<string> {
    const binary = findBinaryOnPath("op");
    if (!binary) {
      throw new VaultError({
        code: "vault_backend_unavailable",
        scheme: "op",
        uri: ref.raw,
        message: "1Password CLI ('op') is not installed or not on PATH.",
        hint: "Install 1Password CLI from https://developer.1password.com/docs/cli/get-started/.",
      });
    }

    try {
      const res = await execBinary(
        binary,
        ["read", ref.raw, "--no-newline"],
        options,
      );
      return res.stdout;
    } catch (err) {
      const execErr = err as ExecBinaryError;
      const stderr = (execErr.stderr ?? "").trim();
      const needsAuth = /sign in|not signed in|account is not signed in|authorization/i.test(
        stderr,
      );
      throw new VaultError({
        code: needsAuth ? "vault_auth_required" : "vault_resolve_failed",
        scheme: "op",
        uri: ref.raw,
        message:
          `1Password CLI failed to read '${ref.raw}'` +
          (stderr ? `: ${stderr}` : "."),
        hint: needsAuth
          ? "Authenticate 1Password CLI via 'eval $(op signin)' or set OP_SERVICE_ACCOUNT_TOKEN."
          : "Verify the vault, item, and field exist in 1Password.",
      });
    }
  }

  async store(
    ref: SecretReference,
    secretValue: string,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<void> {
    const binary = findBinaryOnPath("op");
    if (!binary) {
      throw new VaultError({
        code: "vault_backend_unavailable",
        scheme: "op",
        uri: ref.raw,
        message: "1Password CLI ('op') is not installed or not on PATH.",
        hint: "Install 1Password CLI or use '--backend keychain'.",
      });
    }

    const vault = ref.segments[0];
    const item = ref.segments[1];
    const field = ref.segments.slice(2).join(".");
    if (!vault || !item || !field) {
      throw new VaultError({
        code: "invalid_vault_uri",
        scheme: "op",
        uri: ref.raw,
        message: "1Password URI must be op://<vault>/<item>/<field>.",
      });
    }

    // Attempt to edit existing item first; if not found, create a new API Credential item.
    try {
      await execBinary(
        binary,
        ["item", "edit", item, "--vault", vault, `${field}[concealed]=${secretValue}`],
        options,
      );
      return;
    } catch {
      try {
        await execBinary(
          binary,
          [
            "item",
            "create",
            "--category",
            "API Credential",
            "--vault",
            vault,
            "--title",
            item,
            `${field}[concealed]=${secretValue}`,
          ],
          options,
        );
      } catch (err) {
        const execErr = err as ExecBinaryError;
        const stderr = (execErr.stderr ?? "").trim();
        throw new VaultError({
          code: "vault_store_failed",
          scheme: "op",
          uri: ref.raw,
          message:
            `Failed to store '${ref.raw}' in 1Password` +
            (stderr ? `: ${stderr}` : "."),
          hint: "Ensure 'op' is signed in and the target vault exists.",
        });
      }
    }
  }
}
