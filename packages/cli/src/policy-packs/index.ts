import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { CliError, EXIT_ERROR, EXIT_USAGE } from "../exit-codes.js";
import { getBuiltinPolicyPack } from "./builtin.js";
import { PolicyPackSchema, type PolicyPack } from "./schema.js";

const MAX_REMOTE_PACK_BYTES = 512 * 1024;

function parsePackText(raw: string, sourceLabel: string): PolicyPack {
  let parsed: unknown;
  try {
    parsed = sourceLabel.toLowerCase().endsWith(".json")
      ? JSON.parse(raw)
      : YAML.parse(raw);
  } catch (err) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_policy_pack",
      "Failed to parse policy pack '" +
        sourceLabel +
        "': " +
        (err instanceof Error ? err.message : String(err)),
    );
  }

  const validated = PolicyPackSchema.safeParse(parsed);
  if (!validated.success) {
    const issue = validated.error.issues[0];
    throw new CliError(
      EXIT_USAGE,
      "invalid_policy_pack",
      "Invalid policy pack '" +
        sourceLabel +
        "' (" +
        (issue?.path.join(".") || "root") +
        "): " +
        (issue?.message ?? "schema mismatch"),
    );
  }

  return validated.data;
}

/**
 * Loads a Policy Pack by built-in name, local YAML/JSON file path, or HTTPS URL.
 */
export async function loadPolicyPack(
  source: string,
  options: { baseDir?: string; timeoutMs?: number } = {},
): Promise<{ pack: PolicyPack; origin: "builtin" | "file" | "url"; resolved: string }> {
  const trimmed = source.trim();
  if (!trimmed) {
    throw new CliError(
      EXIT_USAGE,
      "invalid_policy_pack",
      "Policy pack name, file path, or HTTPS URL cannot be empty.",
    );
  }

  const builtin = getBuiltinPolicyPack(trimmed);
  if (builtin) {
    return { pack: builtin, origin: "builtin", resolved: builtin.name };
  }

  if (/^https:\/\//i.test(trimmed)) {
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      throw new CliError(
        EXIT_USAGE,
        "invalid_pack_url",
        "Invalid policy pack URL: " + trimmed,
      );
    }
    let resp: Response;
    try {
      resp = await fetch(url.toString(), {
        method: "GET",
        headers: { accept: "application/yaml, text/yaml, application/json, text/plain" },
        signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
      });
    } catch (err) {
      throw new CliError(
        EXIT_ERROR,
        "pack_fetch_failed",
        "Failed to fetch policy pack from " +
          trimmed +
          ": " +
          (err instanceof Error ? err.message : String(err)),
      );
    }
    if (!resp.ok) {
      throw new CliError(
        EXIT_ERROR,
        "pack_fetch_http_" + resp.status,
        "Failed to fetch policy pack from " + trimmed + " (HTTP " + resp.status + ").",
      );
    }
    const raw = await resp.text();
    if (Buffer.byteLength(raw, "utf8") > MAX_REMOTE_PACK_BYTES) {
      throw new CliError(
        EXIT_USAGE,
        "pack_too_large",
        "Remote policy pack exceeds maximum size of 512 KiB.",
      );
    }
    return {
      pack: parsePackText(raw, url.pathname),
      origin: "url",
      resolved: trimmed,
    };
  }

  if (/^http:\/\//i.test(trimmed)) {
    throw new CliError(
      EXIT_USAGE,
      "insecure_pack_url",
      "Remote policy packs must use https:// (refused insecure http:// URL).",
    );
  }

  const resolvedPath = path.resolve(options.baseDir ?? process.cwd(), trimmed);
  if (!existsSync(resolvedPath)) {
    throw new CliError(
      EXIT_USAGE,
      "policy_pack_not_found",
      "Policy pack '" + trimmed + "' not found as a built-in pack or local file.",
      "Run 'agentregistrar packs list' to see built-in packs, or pass a valid file path or https:// URL.",
    );
  }

  const raw = readFileSync(resolvedPath, "utf8");
  return {
    pack: parsePackText(raw, resolvedPath),
    origin: "file",
    resolved: resolvedPath,
  };
}

export * from "./schema.js";
export * from "./builtin.js";
