import { createInterface } from "node:readline/promises";
import { EXIT_USAGE, CliError } from "./exit-codes.js";

/** Redacts secret tokens while keeping safe non-secret prefixes visible. */
export function maskToken(token: string | undefined | null): string {
  if (!token) return "(not set)";
  const trimmed = token.trim();
  if (trimmed.length <= 16) return "***";
  if (trimmed.startsWith("ar_org_") || trimmed.startsWith("ar_gw_") || trimmed.startsWith("ar_cli_")) {
    const secondUnderscore = trimmed.indexOf("_", 7);
    if (secondUnderscore > 0) {
      return `${trimmed.slice(0, secondUnderscore)}...`;
    }
  }
  return `${trimmed.slice(0, 8)}...${trimmed.slice(-4)}`;
}

/** Prints JSON to stdout. */
export function printJson(data: unknown): void {
  process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
}

/** Prints a structured error to stderr (JSON when `--json` is enabled). */
export function printCliError(
  error: { code: string; message: string; hint?: string },
  json: boolean,
): void {
  if (json) {
    process.stderr.write(
      `${JSON.stringify(
        {
          error: error.code,
          code: error.code,
          message: error.message,
          ...(error.hint ? { hint: error.hint } : {}),
        },
        null,
        2,
      )}\n`,
    );
    return;
  }
  process.stderr.write(`Error [${error.code}]: ${error.message}\n`);
  if (error.hint) {
    process.stderr.write(`Hint: ${error.hint}\n`);
  }
}

/** Renders an ASCII table to stdout. */
export function renderTable(
  headers: readonly string[],
  rows: readonly (readonly string[])[],
): string {
  const widths = headers.map((header, idx) =>
    Math.max(header.length, ...rows.map((r) => (r[idx] ?? "").length)),
  );
  const formatRow = (cols: readonly string[]) =>
    cols.map((col, idx) => col.padEnd(widths[idx] ?? 0)).join("  ");
  const separator = widths.map((w) => "-".repeat(w)).join("  ");
  return [formatRow(headers), separator, ...rows.map(formatRow)].join("\n");
}

/**
 * Enforces explicit confirmation for destructive actions.
 * In non-TTY contexts (or when `--json` is set), fails fast with EXIT_USAGE unless `--yes` is passed.
 */
export async function requireConfirmation(params: {
  yes: boolean;
  json: boolean;
  actionDescription: string;
}): Promise<void> {
  if (params.yes) {
    return;
  }

  if (params.json || !process.stdin.isTTY || !process.stdout.isTTY) {
    throw new CliError(
      EXIT_USAGE,
      "confirmation_required",
      `Destructive action '${params.actionDescription}' requires explicit confirmation.`,
      "Re-run with --yes to confirm, or use --dry-run to preview.",
    );
  }

  const rl = createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  try {
    const answer = await rl.question(
      `Confirm ${params.actionDescription}? [y/N] `,
    );
    const normalized = answer.trim().toLowerCase();
    if (normalized !== "y" && normalized !== "yes") {
      throw new CliError(
        EXIT_USAGE,
        "aborted",
        "Action cancelled by user.",
      );
    }
  } finally {
    rl.close();
  }
}

/** Splits a comma-separated list into trimmed non-empty strings. */
export function parseCsvList(value: string | undefined): string[] | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  if (trimmed === "") return [];
  return trimmed
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}
