import { accessSync, constants, existsSync, realpathSync, statSync } from "node:fs";
import path from "node:path";

export function findExecutableOnPath(binNames: readonly string[]): string | null {
  const rawPath = process.env.PATH ?? "";
  if (!rawPath) return null;
  const dirs = rawPath.split(path.delimiter).filter(Boolean);
  for (const binName of binNames) {
    const candidates =
      process.platform === "win32"
        ? [binName + ".cmd", binName + ".exe", binName]
        : [binName];
    for (const dir of dirs) {
      for (const candidate of candidates) {
        const fullPath = path.join(dir, candidate);
        try {
          if (!statSync(fullPath).isFile()) continue;
          if (process.platform !== "win32") {
            accessSync(fullPath, constants.X_OK);
          }
          return fullPath;
        } catch {
          // Not executable or does not exist in this PATH entry.
        }
      }
    }
  }
  return null;
}

function isInvokedViaNpx(argv1: string | undefined): boolean {
  if (process.env.npm_execpath && process.env.npm_lifecycle_event === "npx") {
    return true;
  }
  if (!argv1) return false;
  const normalized = argv1.replace(/\\/g, "/");
  return (
    normalized.includes("/_npx/") ||
    normalized.includes("/.npm/_npx/") ||
    normalized.includes("/npx/")
  );
}

/**
 * Resolves the safest MCP client command/args entry for invoking `agentregistrar router`.
 *
 * Never emits bare `ar` (which collides with POSIX `/usr/bin/ar`). Prefers an
 * absolute binary path so GUI IDEs (Cursor, Claude Desktop/Code, VS Code) launched
 * outside interactive shell PATH still work reliably, or falls back to
 * `npx -y @agentregistrar/cli` when requested or when invoked ephemerally via npx.
 */
export function resolveCliMcpInvocation(
  routerArgs: string[],
  options: { forceNpx?: boolean } = {},
): { command: string; args: string[] } {
  if (options.forceNpx || isInvokedViaNpx(process.argv[1])) {
    return {
      command: "npx",
      args: ["-y", "@agentregistrar/cli", ...routerArgs],
    };
  }

  const onPath = findExecutableOnPath(["agentregistrar", "arctl"]);
  if (onPath) {
    return {
      command: onPath,
      args: routerArgs,
    };
  }

  const entryScript = process.argv[1];
  if (entryScript && existsSync(entryScript)) {
    try {
      const resolvedScript = realpathSync(entryScript);
      if (
        !isInvokedViaNpx(resolvedScript) &&
        !resolvedScript.startsWith("/tmp/") &&
        !resolvedScript.startsWith("/var/tmp/")
      ) {
        return {
          command: process.execPath,
          args: [resolvedScript, ...routerArgs],
        };
      }
    } catch {
      // Fall through to npx fallback.
    }
  }

  return {
    command: "npx",
    args: ["-y", "@agentregistrar/cli", ...routerArgs],
  };
}
