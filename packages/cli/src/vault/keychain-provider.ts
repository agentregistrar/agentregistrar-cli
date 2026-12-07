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

const WINDOWS_CREDMAN_CSHARP = `
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class ArWinCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CREDENTIAL {
    public uint Flags;
    public uint Type;
    public string TargetName;
    public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public uint CredentialBlobSize;
    public IntPtr CredentialBlob;
    public uint Persist;
    public uint AttributeCount;
    public IntPtr Attributes;
    public string TargetAlias;
    public string UserName;
  }

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredRead(string target, uint type, int reservedFlag, out IntPtr credentialPtr);

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredWrite(ref CREDENTIAL userCredential, uint flags);

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredDelete(string target, uint type, int flags);

  [DllImport("advapi32.dll", SetLastError = true)]
  public static extern void CredFree(IntPtr cred);

  public static string ReadSecret(string target) {
    IntPtr ptr;
    if (!CredRead(target, 1, 0, out ptr)) return null;
    try {
      var cred = (CREDENTIAL)Marshal.PtrToStructure(ptr, typeof(CREDENTIAL));
      if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0) return "";
      byte[] bytes = new byte[cred.CredentialBlobSize];
      Marshal.Copy(cred.CredentialBlob, bytes, 0, (int)cred.CredentialBlobSize);
      return Encoding.UTF8.GetString(bytes);
    } finally {
      CredFree(ptr);
    }
  }

  public static bool WriteSecret(string target, string user, string secret) {
    byte[] bytes = Encoding.UTF8.GetBytes(secret);
    IntPtr blob = Marshal.AllocHGlobal(bytes.Length);
    try {
      Marshal.Copy(bytes, 0, blob, bytes.Length);
      var cred = new CREDENTIAL {
        Type = 1,
        TargetName = target,
        UserName = user,
        CredentialBlobSize = (uint)bytes.Length,
        CredentialBlob = blob,
        Persist = 2
      };
      return CredWrite(ref cred, 0);
    } finally {
      Marshal.FreeHGlobal(blob);
    }
  }

  public static bool DeleteSecret(string target) {
    return CredDelete(target, 1, 0);
  }
}
`;

function splitKeychainRef(ref: SecretReference): {
  service: string;
  account: string;
} {
  const service = ref.segments[0];
  const account = ref.segments.slice(1).join("/");
  if (!service || !account) {
    throw new VaultError({
      code: "invalid_vault_uri",
      scheme: "keychain",
      uri: ref.raw,
      message:
        "Keychain URI must be keychain://<service>/<account> (got '" +
        ref.raw +
        "').",
    });
  }
  return { service, account };
}

function getKeychainBinary(): {
  platform: NodeJS.Platform;
  binary: string | null;
  expectedName: string;
  installHint: string;
} {
  if (process.platform === "darwin") {
    const bin = findBinaryOnPath("/usr/bin/security") ?? findBinaryOnPath("security");
    return {
      platform: "darwin",
      binary: bin,
      expectedName: "/usr/bin/security",
      installHint: "macOS Keychain CLI (/usr/bin/security) is required on darwin.",
    };
  }
  if (process.platform === "linux") {
    const bin = findBinaryOnPath("secret-tool");
    return {
      platform: "linux",
      binary: bin,
      expectedName: "secret-tool",
      installHint:
        "Install libsecret-tools (e.g. 'sudo apt install libsecret-tools' or 'sudo dnf install libsecret') or use op://, bw://, bws://, or ${ENV_VAR}.",
    };
  }
  if (process.platform === "win32") {
    const bin = findBinaryOnPath("pwsh") ?? findBinaryOnPath("powershell.exe");
    return {
      platform: "win32",
      binary: bin,
      expectedName: "powershell.exe",
      installHint: "PowerShell is required to access Windows Credential Manager.",
    };
  }
  return {
    platform: process.platform,
    binary: null,
    expectedName: "os-keychain",
    installHint:
      "OS Keychain is not supported on platform '" +
      process.platform +
      "'. Use op://, bw://, bws://, or ${ENV_VAR}.",
  };
}

export class KeychainVaultProvider implements SecretVaultProvider {
  readonly scheme = "keychain" as const;
  readonly label = "OS Keychain";
  readonly supportsWrite = true;

  async isAvailable(): Promise<boolean> {
    const info = getKeychainBinary();
    return info.binary !== null;
  }

  async describeAvailability(): Promise<VaultAvailability> {
    const info = getKeychainBinary();
    const backendLabel =
      info.platform === "darwin"
        ? "macOS Keychain (security)"
        : info.platform === "linux"
          ? "Linux Secret Service (secret-tool)"
          : info.platform === "win32"
            ? "Windows Credential Manager (PowerShell)"
            : `OS Keychain (${info.platform})`;

    return {
      scheme: this.scheme,
      label: backendLabel,
      available: info.binary !== null,
      binary: info.binary,
      detail: info.binary
        ? `Available via ${info.binary}`
        : `Missing '${info.expectedName}'. ${info.installHint}`,
      supportsWrite: true,
    };
  }

  async resolve(
    ref: SecretReference,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<string> {
    const { service, account } = splitKeychainRef(ref);
    const info = getKeychainBinary();
    if (!info.binary) {
      throw new VaultError({
        code: "vault_backend_unavailable",
        scheme: "keychain",
        uri: ref.raw,
        message: `OS Keychain backend binary '${info.expectedName}' is not available on this machine.`,
        hint: info.installHint,
      });
    }

    if (info.platform === "darwin") {
      try {
        const res = await execBinary(
          info.binary,
          ["find-generic-password", "-s", service, "-a", account, "-w"],
          options,
        );
        return res.stdout.replace(/\r?\n$/, "");
      } catch (err) {
        const execErr = err as ExecBinaryError;
        const stderr = (execErr.stderr ?? "").trim();
        throw new VaultError({
          code: stderr.includes("could not be found")
            ? "secret_not_found"
            : "vault_resolve_failed",
          scheme: "keychain",
          uri: ref.raw,
          message:
            `Failed to read '${ref.raw}' from macOS Keychain` +
            (stderr ? `: ${stderr}` : "."),
          hint: `Store it with: agentregistrar secrets set ${account} --backend keychain`,
        });
      }
    }

    if (info.platform === "linux") {
      try {
        const res = await execBinary(
          info.binary,
          ["lookup", "service", service, "account", account],
          options,
        );
        const value = res.stdout.replace(/\r?\n$/, "");
        if (!value) {
          throw new VaultError({
            code: "secret_not_found",
            scheme: "keychain",
            uri: ref.raw,
            message: `Secret '${ref.raw}' was not found in Linux Secret Service.`,
            hint: `Store it with: agentregistrar secrets set ${account} --backend keychain`,
          });
        }
        return value;
      } catch (err) {
        if (err instanceof VaultError) throw err;
        const execErr = err as ExecBinaryError;
        const stderr = (execErr.stderr ?? "").trim();
        const isDbus =
          /dbus|org\.freedesktop\.secrets|cannot autolaunch|no such interface/i.test(
            stderr,
          );
        throw new VaultError({
          code: isDbus ? "vault_backend_unavailable" : "secret_not_found",
          scheme: "keychain",
          uri: ref.raw,
          message:
            `Failed to read '${ref.raw}' via secret-tool` +
            (stderr ? `: ${stderr}` : "."),
          hint: isDbus
            ? "Linux Secret Service requires an unlocked gnome-keyring/kwallet D-Bus session. On headless servers, use op://, bw://, bws://, or ${ENV_VAR}."
            : `Store it with: agentregistrar secrets set ${account} --backend keychain`,
        });
      }
    }

    if (info.platform === "win32") {
      const target = `${service}/${account}`;
      const psScript = [
        `$ErrorActionPreference = 'Stop'`,
        `Add-Type -TypeDefinition @'`,
        WINDOWS_CREDMAN_CSHARP,
        `'@`,
        `$val = [ArWinCred]::ReadSecret($env:AR_KC_TARGET)`,
        `if ($null -eq $val) { [Console]::Error.WriteLine('SECRET_NOT_FOUND'); exit 4 }`,
        `[Console]::Out.Write($val)`,
      ].join("\n");
      try {
        const res = await execBinary(
          info.binary,
          ["-NoProfile", "-NonInteractive", "-Command", psScript],
          {
            ...options,
            env: {
              ...process.env,
              AR_KC_TARGET: target,
            },
          },
        );
        return res.stdout;
      } catch (err) {
        const execErr = err as ExecBinaryError;
        const stderr = (execErr.stderr ?? "").trim();
        throw new VaultError({
          code: stderr.includes("SECRET_NOT_FOUND")
            ? "secret_not_found"
            : "vault_resolve_failed",
          scheme: "keychain",
          uri: ref.raw,
          message: `Failed to read '${ref.raw}' from Windows Credential Manager.`,
          hint: `Store it with: agentregistrar secrets set ${account} --backend keychain`,
        });
      }
    }

    throw new VaultError({
      code: "vault_backend_unavailable",
      scheme: "keychain",
      uri: ref.raw,
      message: `Unsupported platform '${info.platform}' for OS Keychain.`,
    });
  }

  async store(
    ref: SecretReference,
    secretValue: string,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<void> {
    const { service, account } = splitKeychainRef(ref);
    const info = getKeychainBinary();
    if (!info.binary) {
      throw new VaultError({
        code: "vault_backend_unavailable",
        scheme: "keychain",
        uri: ref.raw,
        message: `OS Keychain backend binary '${info.expectedName}' is not available on this machine.`,
        hint: info.installHint,
      });
    }

    if (info.platform === "darwin") {
      try {
        await execBinary(
          info.binary,
          [
            "add-generic-password",
            "-U",
            "-s",
            service,
            "-a",
            account,
            "-w",
            secretValue,
          ],
          options,
        );
        return;
      } catch (err) {
        const execErr = err as ExecBinaryError;
        throw new VaultError({
          code: "vault_store_failed",
          scheme: "keychain",
          uri: ref.raw,
          message:
            `Failed to store '${ref.raw}' in macOS Keychain` +
            (execErr.stderr ? `: ${execErr.stderr.trim()}` : "."),
        });
      }
    }

    if (info.platform === "linux") {
      try {
        await execBinary(
          info.binary,
          [
            "store",
            "--label",
            `Agent Registrar (${service}/${account})`,
            "service",
            service,
            "account",
            account,
          ],
          {
            ...options,
            stdin: secretValue,
          },
        );
        return;
      } catch (err) {
        const execErr = err as ExecBinaryError;
        const stderr = (execErr.stderr ?? "").trim();
        throw new VaultError({
          code: "vault_store_failed",
          scheme: "keychain",
          uri: ref.raw,
          message:
            `Failed to store '${ref.raw}' via secret-tool` +
            (stderr ? `: ${stderr}` : "."),
          hint: "Ensure an unlocked Linux Secret Service keyring (gnome-keyring / kwallet) is active, or use op:// / bw:// / ${ENV_VAR}.",
        });
      }
    }

    if (info.platform === "win32") {
      const target = `${service}/${account}`;
      const psScript = [
        `$ErrorActionPreference = 'Stop'`,
        `Add-Type -TypeDefinition @'`,
        WINDOWS_CREDMAN_CSHARP,
        `'@`,
        `$secret = [Console]::In.ReadToEnd()`,
        `$ok = [ArWinCred]::WriteSecret($env:AR_KC_TARGET, $env:AR_KC_ACCOUNT, $secret)`,
        `if (-not $ok) { throw 'CredWrite failed' }`,
      ].join("\n");
      try {
        await execBinary(
          info.binary,
          ["-NoProfile", "-NonInteractive", "-Command", psScript],
          {
            ...options,
            stdin: secretValue,
            env: {
              ...process.env,
              AR_KC_TARGET: target,
              AR_KC_ACCOUNT: account,
            },
          },
        );
        return;
      } catch (err) {
        const execErr = err as ExecBinaryError;
        throw new VaultError({
          code: "vault_store_failed",
          scheme: "keychain",
          uri: ref.raw,
          message:
            `Failed to store '${ref.raw}' in Windows Credential Manager` +
            (execErr.stderr ? `: ${execErr.stderr.trim()}` : "."),
        });
      }
    }

    throw new VaultError({
      code: "vault_backend_unavailable",
      scheme: "keychain",
      uri: ref.raw,
      message: `Unsupported platform '${info.platform}' for OS Keychain.`,
    });
  }

  async remove(
    ref: SecretReference,
    options?: Pick<VaultResolveOptions, "timeoutMs" | "signal">,
  ): Promise<boolean> {
    const { service, account } = splitKeychainRef(ref);
    const info = getKeychainBinary();
    if (!info.binary) {
      return false;
    }

    if (info.platform === "darwin") {
      try {
        await execBinary(
          info.binary,
          ["delete-generic-password", "-s", service, "-a", account],
          options,
        );
        return true;
      } catch {
        return false;
      }
    }

    if (info.platform === "linux") {
      try {
        await execBinary(
          info.binary,
          ["clear", "service", service, "account", account],
          options,
        );
        return true;
      } catch {
        return false;
      }
    }

    if (info.platform === "win32") {
      const target = `${service}/${account}`;
      const psScript = [
        `$ErrorActionPreference = 'Stop'`,
        `Add-Type -TypeDefinition @'`,
        WINDOWS_CREDMAN_CSHARP,
        `'@`,
        `$ok = [ArWinCred]::DeleteSecret($env:AR_KC_TARGET)`,
        `if (-not $ok) { exit 4 }`,
      ].join("\n");
      try {
        await execBinary(
          info.binary,
          ["-NoProfile", "-NonInteractive", "-Command", psScript],
          {
            ...options,
            env: {
              ...process.env,
              AR_KC_TARGET: target,
            },
          },
        );
        return true;
      } catch {
        return false;
      }
    }

    return false;
  }
}
