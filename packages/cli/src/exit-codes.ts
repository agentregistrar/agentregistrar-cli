/** Standardized CLI process exit codes. */
export const EXIT_OK = 0;
export const EXIT_ERROR = 1;
export const EXIT_USAGE = 2;
export const EXIT_AUTH = 3;
export const EXIT_NOT_FOUND = 4;

export class CliError extends Error {
  readonly exitCode: number;
  readonly code: string;
  readonly hint?: string;

  constructor(
    exitCode: number,
    code: string,
    message: string,
    hint?: string,
  ) {
    super(message);
    this.name = "CliError";
    this.exitCode = exitCode;
    this.code = code;
    this.hint = hint;
  }
}
