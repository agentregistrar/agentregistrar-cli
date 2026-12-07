import { execFile } from "node:child_process";
import { accessSync, constants } from "node:fs";
import path from "node:path";

export interface ExecBinaryOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
  stdin?: string;
  env?: NodeJS.ProcessEnv;
}

export interface ExecBinaryResult {
  stdout: string;
  stderr: string;
}

export interface ExecBinaryError extends Error {
  code?: string | number | null;
  stderr?: string;
  stdout?: string;
  killed?: boolean;
  signal?: NodeJS.Signals | null;
}

/**
 * Runs a binary directly via execFile (never via a shell) with optional stdin piping.
 */
export function execBinary(
  binary: string,
  args: string[],
  options: ExecBinaryOptions = {},
): Promise<ExecBinaryResult> {
  const timeoutMs = options.timeoutMs ?? 10_000;
  return new Promise((resolve, reject) => {
    const child = execFile(
      binary,
      args,
      {
        timeout: timeoutMs,
        signal: options.signal,
        env: options.env ?? process.env,
        maxBuffer: 2 * 1024 * 1024,
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        if (error) {
          const err = error as ExecBinaryError;
          err.stdout = typeof stdout === "string" ? stdout : String(stdout ?? "");
          err.stderr = typeof stderr === "string" ? stderr : String(stderr ?? "");
          reject(err);
          return;
        }
        resolve({
          stdout: typeof stdout === "string" ? stdout : String(stdout ?? ""),
          stderr: typeof stderr === "string" ? stderr : String(stderr ?? ""),
        });
      },
    );

    if (options.stdin !== undefined && child.stdin) {
      child.stdin.end(options.stdin, "utf8");
    }
  });
}

function isExecutableFile(filePath: string): boolean {
  try {
    accessSync(
      filePath,
      process.platform === "win32" ? constants.F_OK : constants.X_OK,
    );
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves a binary name on PATH (or verifies an absolute path) without spawning a shell.
 */
export function findBinaryOnPath(binaryName: string): string | null {
  if (!binaryName) return null;
  if (path.isAbsolute(binaryName)) {
    return isExecutableFile(binaryName) ? binaryName : null;
  }

  const pathEnv = process.env.PATH ?? "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts =
    process.platform === "win32"
      ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM")
          .split(";")
          .filter(Boolean)
      : [""];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(
        dir,
        process.platform === "win32" && !binaryName.toLowerCase().endsWith(ext.toLowerCase())
          ? binaryName + ext
          : binaryName,
      );
      if (isExecutableFile(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}
