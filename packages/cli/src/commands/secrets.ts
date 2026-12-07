import { parseArgs } from "node:util";
import type { GlobalCliOptions } from "../client.js";
import { CliError, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "../exit-codes.js";
import {
  getTargetsStorePath,
  loadTargetsStore,
  saveTargetsStore,
} from "../local-store.js";
import { printJson, renderTable } from "../output.js";
import {
  VaultError,
  buildKeychainUri,
  containsPlaintextSecret,
  containsVaultUri,
  deleteKeychainSecret,
  detectAvailableVaults,
  isVaultUri,
  parseVaultUri,
  resolveVaultUri,
  storeKeychainSecret,
  storeVaultSecret,
} from "../vault/index.js";

const DEFAULT_KEYCHAIN_SERVICE = "agentregistrar";

function printSecretsHelp(): void {
  process.stdout.write(
    [
      "Usage:",
      "  agentregistrar secrets status [--json]",
      "  agentregistrar secrets set <key-or-uri> [--backend keychain|op|bw] [options]",
      "  agentregistrar secrets migrate [--target <slug>] [--dry-run] [--json]",
      "  agentregistrar secrets test <vault-uri> [--json]",
      "  agentregistrar secrets delete <key-or-uri> [--service <name>] [--json]",
      "",
      "Supported secret URI schemes:",
      "  keychain://<service>/<account>    OS Keychain (macOS security, Linux secret-tool, Windows CredMan)",
      "  op://<vault>/<item>/<field>       1Password CLI (op read)",
      "  bw://<item-or-id>/<field>         Bitwarden CLI (bw get item)",
      "  bws://<secret-id>                 Bitwarden Secrets Manager (bws secret get)",
      "",
      "Options (set):",
      "  --backend <keychain|op|bw>        Vault backend (default: keychain)",
      "  --service <name>                  Keychain service name (default: agentregistrar)",
      "  --vault <name>                    1Password vault name (when using --backend op, default: Private)",
      "  --item <name>                     1Password item name (when using --backend op, default: agentregistrar)",
      "  --value <secret>                  Secret value (prefer --stdin or interactive prompt to avoid shell history)",
      "  --stdin                           Read secret value from stdin",
      "  --json                            Machine-readable JSON output",
      "",
      "Options (migrate):",
      "  --target <slug>                   Migrate only a single target in ~/.agentregistrar/targets.json",
      "  --service <name>                  Keychain service name (default: agentregistrar)",
      "  --dry-run                         Show plaintext secrets that would be migrated without writing",
      "  --json                            Machine-readable JSON output",
    ].join("\n") + "\n",
  );
}

function sanitizeAccountSegment(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 96);
}

/**
 * Splits a header value like `"Bearer sk_live_..."` into `{ prefix: "Bearer ", secret: "sk_live_..." }`
 * so migrated headers keep their auth scheme prefix intact (`"Bearer keychain://..."`).
 */
export function splitAuthPrefix(value: string): {
  prefix: string;
  secret: string;
} {
  const match = /^((?:Bearer|Basic|Token)\s+)(.+)$/i.exec(value);
  if (match && match[1] && match[2]) {
    return {
      prefix: match[1],
      secret: match[2].trim(),
    };
  }
  return {
    prefix: "",
    secret: value,
  };
}

async function readAllStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
}

async function readSecretFromTty(promptLabel: string): Promise<string> {
  if (!process.stdin.isTTY) {
    return readAllStdin();
  }

  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    const stderr = process.stderr;
    stderr.write(promptLabel);
    const wasRaw = Boolean(stdin.isRaw);
    if (typeof stdin.setRawMode === "function") {
      stdin.setRawMode(true);
    }
    stdin.resume();

    let buf = "";
    const cleanup = () => {
      stdin.removeListener("data", onData);
      if (typeof stdin.setRawMode === "function") {
        stdin.setRawMode(wasRaw);
      }
      stdin.pause();
    };

    const onData = (data: Buffer | string) => {
      const str = typeof data === "string" ? data : data.toString("utf8");
      for (const ch of str) {
        if (ch === "\u0003") {
          cleanup();
          stderr.write("\n");
          reject(new CliError(EXIT_USAGE, "cancelled", "Secret entry cancelled."));
          return;
        }
        if (ch === "\r" || ch === "\n") {
          cleanup();
          stderr.write("\n");
          resolve(buf);
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          buf = buf.slice(0, -1);
        } else {
          buf += ch;
        }
      }
    };

    stdin.on("data", onData);
  });
}

function wrapVaultError(err: unknown): never {
  if (err instanceof VaultError) {
    throw new CliError(EXIT_ERROR, err.code, err.message, err.hint);
  }
  throw err;
}

interface TargetSecretScanSummary {
  targets_count: number;
  vault_references: number;
  plaintext_secrets: Array<{
    target: string;
    location: "header" | "env";
    key: string;
  }>;
}

function scanLocalTargetsForSecrets(): TargetSecretScanSummary {
  const store = loadTargetsStore();
  const targets = Object.values(store.targets);
  let vaultReferences = 0;
  const plaintextSecrets: TargetSecretScanSummary["plaintext_secrets"] = [];

  for (const target of targets) {
    if (target.headers) {
      for (const [key, value] of Object.entries(target.headers)) {
        if (containsVaultUri(value)) {
          vaultReferences += 1;
        } else if (containsPlaintextSecret(value, key)) {
          plaintextSecrets.push({ target: target.slug, location: "header", key });
        }
      }
    }
    if (target.env) {
      for (const [key, value] of Object.entries(target.env)) {
        if (containsVaultUri(value)) {
          vaultReferences += 1;
        } else if (containsPlaintextSecret(value, key)) {
          plaintextSecrets.push({ target: target.slug, location: "env", key });
        }
      }
    }
  }

  return {
    targets_count: targets.length,
    vault_references: vaultReferences,
    plaintext_secrets: plaintextSecrets,
  };
}

export async function runSecretsCommand(
  argv: string[],
  globals: GlobalCliOptions,
): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    printSecretsHelp();
    return EXIT_OK;
  }
  const rest = argv.slice(1);

  if (sub === "status") {
    const parsed = parseArgs({
      args: rest,
      options: {
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printSecretsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const vaults = await detectAvailableVaults();
    const scan = scanLocalTargetsForSecrets();

    if (json) {
      printJson({
        ok: true,
        backends: vaults,
        targets_store: getTargetsStorePath(),
        targets_summary: scan,
      });
    } else {
      process.stdout.write(
        renderTable(
          ["SCHEME", "BACKEND", "STATUS", "WRITE", "DETAIL"],
          vaults.map((v) => [
            `${v.scheme}://`,
            v.label,
            v.available ? "available" : "unavailable",
            v.supportsWrite ? "yes" : "read-only",
            v.detail,
          ]),
        ) + "\n",
      );
      process.stdout.write(
        `\nLocal targets (${getTargetsStorePath()}): ` +
          `${scan.targets_count} target(s), ${scan.vault_references} vault URI(s), ` +
          `${scan.plaintext_secrets.length} plaintext secret(s).\n`,
      );
      if (scan.plaintext_secrets.length > 0) {
        process.stdout.write(
          "Hint: Run 'agentregistrar secrets migrate' to move plaintext secrets into OS Keychain.\n",
        );
      }
    }
    return EXIT_OK;
  }

  if (sub === "set") {
    const parsed = parseArgs({
      args: rest,
      options: {
        backend: { type: "string", default: "keychain" },
        service: { type: "string", default: DEFAULT_KEYCHAIN_SERVICE },
        vault: { type: "string", default: "Private" },
        item: { type: "string", default: "agentregistrar" },
        value: { type: "string" },
        stdin: { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printSecretsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const rawKey = parsed.positionals[0]?.trim();
    if (!rawKey) {
      throw new CliError(
        EXIT_USAGE,
        "missing_secret_key",
        "Secret key or URI is required: agentregistrar secrets set <key> --backend keychain|op|bw",
      );
    }

    const backend = parsed.values.backend.trim().toLowerCase();
    if (backend !== "keychain" && backend !== "op" && backend !== "bw" && backend !== "bws") {
      throw new CliError(
        EXIT_USAGE,
        "invalid_backend",
        `Unsupported backend '${parsed.values.backend}'. Expected keychain, op, or bw.`,
      );
    }

    if (backend === "bw" || backend === "bws") {
      throw new CliError(
        EXIT_USAGE,
        "vault_write_unsupported",
        `Backend '${backend}' is read-only from 'agentregistrar secrets set'.`,
        backend === "bw"
          ? "Store the item in Bitwarden (desktop/web/CLI) and reference it as bw://<item-or-id>/<field>."
          : "Create the secret in Bitwarden Secrets Manager and reference it as bws://<secret-id>.",
      );
    }

    let uri: string;
    if (isVaultUri(rawKey)) {
      uri = rawKey;
    } else if (backend === "keychain") {
      uri = buildKeychainUri(parsed.values.service, rawKey);
    } else {
      // backend === "op"
      const segments = rawKey.split("/").filter(Boolean);
      if (segments.length >= 3) {
        uri = `op://${segments.join("/")}`;
      } else if (segments.length === 2) {
        uri = `op://${parsed.values.vault}/${segments[0]}/${segments[1]}`;
      } else {
        uri = `op://${parsed.values.vault}/${parsed.values.item}/${segments[0]}`;
      }
    }

    let secretValue: string;
    if (parsed.values.value !== undefined) {
      secretValue = parsed.values.value;
    } else if (parsed.values.stdin || !process.stdin.isTTY) {
      secretValue = await readAllStdin();
    } else {
      secretValue = await readSecretFromTty(`Enter secret value for ${uri}: `);
    }

    if (!secretValue) {
      throw new CliError(
        EXIT_USAGE,
        "empty_secret_value",
        "Secret value cannot be empty.",
        "Pass --stdin (e.g. printf '%s' \"$SECRET\" | agentregistrar secrets set <key> --stdin) or enter a value at the prompt.",
      );
    }

    let storedUri: string;
    try {
      storedUri = await storeVaultSecret(uri, secretValue);
    } catch (err) {
      wrapVaultError(err);
    }

    const ref = parseVaultUri(storedUri);
    if (json) {
      printJson({
        ok: true,
        stored: true,
        backend: ref.scheme,
        uri: storedUri,
        length: secretValue.length,
      });
    } else {
      process.stdout.write(`Stored secret in ${ref.scheme} vault.\n`);
      process.stdout.write(`Reference URI: ${storedUri}\n`);
      process.stdout.write(
        `Use in targets: --header "Authorization: Bearer ${storedUri}" or --env "API_KEY=${storedUri}"\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "test") {
    const parsed = parseArgs({
      args: rest,
      options: {
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printSecretsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const uri = parsed.positionals[0]?.trim();
    if (!uri || !isVaultUri(uri)) {
      throw new CliError(
        EXIT_USAGE,
        "invalid_vault_uri",
        "Provide a vault URI to test: agentregistrar secrets test keychain://agentregistrar/my-key",
      );
    }

    let resolved: string;
    try {
      resolved = await resolveVaultUri(uri, { cacheTtlMs: 0 });
    } catch (err) {
      wrapVaultError(err);
    }

    const ref = parseVaultUri(uri);
    if (json) {
      printJson({
        ok: true,
        scheme: ref.scheme,
        uri: ref.raw,
        length: resolved.length,
      });
    } else {
      process.stdout.write(
        `Resolved ${ref.raw} via ${ref.scheme}:// (length: ${resolved.length} chars; value not printed).\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "delete" || sub === "rm") {
    const parsed = parseArgs({
      args: rest,
      options: {
        service: { type: "string", default: DEFAULT_KEYCHAIN_SERVICE },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: true,
    });
    if (parsed.values.help) {
      printSecretsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const rawKey = parsed.positionals[0]?.trim();
    if (!rawKey) {
      throw new CliError(
        EXIT_USAGE,
        "missing_secret_key",
        "Provide a key name or keychain:// URI: agentregistrar secrets delete <key>",
      );
    }

    let service = parsed.values.service;
    let account = rawKey;
    if (isVaultUri(rawKey)) {
      const ref = parseVaultUri(rawKey);
      if (ref.scheme !== "keychain") {
        throw new CliError(
          EXIT_USAGE,
          "vault_delete_unsupported",
          `Deleting secrets is only supported for keychain:// URIs (got ${ref.scheme}://).`,
        );
      }
      service = ref.segments[0]!;
      account = ref.segments.slice(1).join("/");
    }

    const removed = await deleteKeychainSecret(service, account);
    const uri = buildKeychainUri(service, account);
    if (json) {
      printJson({ ok: true, removed, uri });
    } else {
      process.stdout.write(
        removed
          ? `Deleted ${uri} from OS Keychain.\n`
          : `Secret ${uri} was not found in OS Keychain.\n`,
      );
    }
    return EXIT_OK;
  }

  if (sub === "migrate") {
    const parsed = parseArgs({
      args: rest,
      options: {
        target: { type: "string" },
        service: { type: "string", default: DEFAULT_KEYCHAIN_SERVICE },
        "dry-run": { type: "boolean", default: false },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
      allowPositionals: false,
    });
    if (parsed.values.help) {
      printSecretsHelp();
      return EXIT_OK;
    }
    const json = globals.json || parsed.values.json;
    const dryRun = parsed.values["dry-run"];
    const service = parsed.values.service.trim() || DEFAULT_KEYCHAIN_SERVICE;
    const filterSlug = parsed.values.target?.trim();

    const store = loadTargetsStore();
    const targets = Object.values(store.targets).filter(
      (t) => !filterSlug || t.slug === filterSlug,
    );

    if (filterSlug && targets.length === 0) {
      throw new CliError(
        EXIT_USAGE,
        "target_not_found",
        `Local target '${filterSlug}' not found in ${getTargetsStorePath()}.`,
      );
    }

    const migrated: Array<{
      target: string;
      location: "header" | "env";
      key: string;
      uri: string;
    }> = [];

    for (const target of targets) {
      if (target.headers) {
        for (const [key, value] of Object.entries(target.headers)) {
          if (!containsPlaintextSecret(value, key)) continue;
          const { prefix, secret } = splitAuthPrefix(value);
          const account = `target-${sanitizeAccountSegment(target.slug)}-header-${sanitizeAccountSegment(key)}`;
          const uri = buildKeychainUri(service, account);
          if (!dryRun) {
            try {
              await storeKeychainSecret(service, account, secret);
            } catch (err) {
              wrapVaultError(err);
            }
            target.headers[key] = `${prefix}${uri}`;
          }
          migrated.push({ target: target.slug, location: "header", key, uri });
        }
      }

      if (target.env) {
        for (const [key, value] of Object.entries(target.env)) {
          if (!containsPlaintextSecret(value, key)) continue;
          const account = `target-${sanitizeAccountSegment(target.slug)}-env-${sanitizeAccountSegment(key)}`;
          const uri = buildKeychainUri(service, account);
          if (!dryRun) {
            try {
              await storeKeychainSecret(service, account, value);
            } catch (err) {
              wrapVaultError(err);
            }
            target.env[key] = uri;
          }
          migrated.push({ target: target.slug, location: "env", key, uri });
        }
      }

      if (!dryRun && migrated.some((m) => m.target === target.slug)) {
        target.updated_at = new Date().toISOString();
      }
    }

    if (!dryRun && migrated.length > 0) {
      saveTargetsStore(store);
    }

    if (json) {
      printJson({
        ok: true,
        dry_run: dryRun,
        store_path: getTargetsStorePath(),
        migrated_count: migrated.length,
        migrated,
      });
    } else if (migrated.length === 0) {
      process.stdout.write(
        `No plaintext secrets found in ${getTargetsStorePath()}.\n`,
      );
    } else {
      process.stdout.write(
        renderTable(
          ["TARGET", "LOCATION", "KEY", "VAULT URI"],
          migrated.map((m) => [m.target, m.location, m.key, m.uri]),
        ) + "\n",
      );
      process.stdout.write(
        dryRun
          ? `\n[dry-run] Would migrate ${migrated.length} plaintext secret(s) into OS Keychain.\n`
          : `\nMigrated ${migrated.length} plaintext secret(s) into OS Keychain and updated ${getTargetsStorePath()}.\n`,
      );
    }
    return EXIT_OK;
  }

  throw new CliError(
    EXIT_USAGE,
    "unknown_subcommand",
    `Unknown secrets subcommand '${sub}'.`,
    "Run 'agentregistrar secrets --help' for available subcommands.",
  );
}
