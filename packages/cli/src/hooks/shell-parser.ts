export interface ParsedSimpleCommand {
  /** Leading env assignments like PGPASSWORD=secret */
  env: Record<string, string>;
  /** Binary name (basename of argv[0]) */
  binary: string;
  /** Raw argv[0] */
  rawBinary: string;
  /** Arguments following argv[0] */
  args: string[];
  /** Operator that preceded this command in the pipeline/list */
  precedingOperator: string | null;
  /** Inline heredoc body if attached (e.g. <<EOF ... EOF) */
  heredocBody: string | null;
  /** Inline here-string payload if attached (e.g. <<< "SELECT 1") */
  hereString: string | null;
  /** Plaintext input piped from an immediately preceding echo/printf/cat command */
  pipedStdin: string | null;
}

export interface ShellParseResult {
  commands: ParsedSimpleCommand[];
  obfuscationSignals: string[];
}

interface ShellToken {
  type: "word" | "op";
  value: string;
  quoted: boolean;
}

const SHELL_OPERATORS = new Set(["&&", "||", "|", ";", "\n", "&"]);
const REDIR_OPERATORS = new Set(["<<", "<<-", "<<<", "<", ">", ">>", "2>", "&>"]);

const WRAPPER_BINARIES = new Set([
  "sudo",
  "env",
  "command",
  "nohup",
  "time",
  "nice",
  "ionice",
  "stdbuf",
]);

const ENV_ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=(.*)$/;

const OBFUSCATION_PATTERNS: ReadonlyArray<{ pattern: RegExp; reason: string }> = [
  {
    pattern: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b/i,
    reason: "remote_script_pipe_to_shell",
  },
  {
    pattern: /\bbase64\b[^\n|]*(?:-d|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b/i,
    reason: "encoded_payload_pipe_to_shell",
  },
  {
    pattern: /\bbase64\b[^\n|]*(?:-d|--decode)\b[^\n|]*\|\s*(?:psql|mysql|mariadb|clickhouse-client|clickhouse-local|clickhouse|sqlite3)\b/i,
    reason: "encoded_payload_pipe_to_db_cli",
  },
  {
    pattern: /\beval\b\s+.*(?:\$\(|`|base64|psql|clickhouse-client|clickhouse-local|clickhouse|mysql|sqlite3|\bgh\b|\bgit\b|\baws\b|\bkubectl\b|\bterraform\b|\brailway\b)/i,
    reason: "eval_obfuscated_command",
  },
];

function extractBaseBinary(raw: string): string {
  const cleaned = raw.trim();
  const slashIdx = Math.max(cleaned.lastIndexOf("/"), cleaned.lastIndexOf("\\"));
  return (slashIdx >= 0 ? cleaned.slice(slashIdx + 1) : cleaned).toLowerCase();
}

/**
 * Pure-TS POSIX shell tokenizer handling single quotes, double quotes,
 * backslash escapes, shell list/pipe operators, and redirection operators.
 */
function tokenizeShell(input: string): {
  tokens: ShellToken[];
  heredocs: Map<number, string>;
} {
  const tokens: ShellToken[] = [];
  const heredocs = new Map<number, string>();
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let hasWord = false;
  let wasQuoted = false;

  const flushWord = () => {
    if (hasWord) {
      tokens.push({ type: "word", value: current, quoted: wasQuoted });
      current = "";
      hasWord = false;
      wasQuoted = false;
    }
  };

  let i = 0;
  while (i < input.length) {
    const ch = input[i]!;

    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      hasWord = true;
      i += 1;
      continue;
    }

    if (inDouble) {
      if (ch === "\\") {
        const next = input[i + 1];
        if (next === '"' || next === "\\" || next === "$" || next === "`") {
          current += next;
          i += 2;
          continue;
        }
      }
      if (ch === '"') {
        inDouble = false;
      } else {
        current += ch;
      }
      hasWord = true;
      i += 1;
      continue;
    }

    // Outside quotes
    if (ch === "#") {
      // Comment until newline (only at token boundary)
      if (!hasWord) {
        while (i < input.length && input[i] !== "\n") {
          i += 1;
        }
        continue;
      }
    }

    if (ch === "'") {
      inSingle = true;
      hasWord = true;
      wasQuoted = true;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      hasWord = true;
      wasQuoted = true;
      i += 1;
      continue;
    }

    if (ch === "\\") {
      const next = input[i + 1];
      if (next === "\n") {
        // Line continuation
        i += 2;
        continue;
      }
      if (next !== undefined) {
        current += next;
        hasWord = true;
        i += 2;
        continue;
      }
    }

    if (ch === " " || ch === "\t" || ch === "\r") {
      flushWord();
      i += 1;
      continue;
    }

    // Multi-char operators
    const three = input.slice(i, i + 3);
    if (three === "<<<" || three === "<<-") {
      flushWord();
      tokens.push({ type: "op", value: three, quoted: false });
      i += 3;
      continue;
    }

    const two = input.slice(i, i + 2);
    if (
      two === "&&" ||
      two === "||" ||
      two === "<<" ||
      two === ">>" ||
      two === "2>" ||
      two === "&>"
    ) {
      flushWord();
      tokens.push({ type: "op", value: two, quoted: false });
      i += 2;
      continue;
    }

    if (ch === "|" || ch === ";" || ch === "\n" || ch === "<" || ch === ">") {
      flushWord();
      tokens.push({ type: "op", value: ch, quoted: false });
      i += 1;

      // Capture heredoc bodies right after a newline if any pending <<DELIM appeared on that line.
      if (ch === "\n") {
        // Scan backwards in tokens up to previous newline for << or <<-
        let scan = tokens.length - 2;
        const pendingMarkers: Array<{ opIndex: number; delim: string; stripTabs: boolean }> = [];
        while (scan >= 0 && !(tokens[scan]!.type === "op" && tokens[scan]!.value === "\n")) {
          const tok = tokens[scan]!;
          if (
            tok.type === "op" &&
            (tok.value === "<<" || tok.value === "<<-") &&
            scan + 1 < tokens.length - 1 &&
            tokens[scan + 1]!.type === "word"
          ) {
            pendingMarkers.unshift({
              opIndex: scan,
              delim: tokens[scan + 1]!.value,
              stripTabs: tok.value === "<<-",
            });
          }
          scan -= 1;
        }

        for (const marker of pendingMarkers) {
          const bodyLines: string[] = [];
          while (i < input.length) {
            const nlIdx = input.indexOf("\n", i);
            const line =
              nlIdx === -1 ? input.slice(i) : input.slice(i, nlIdx);
            const checkLine = marker.stripTabs
              ? line.replace(/^\t+/, "")
              : line;
            i = nlIdx === -1 ? input.length : nlIdx + 1;
            if (checkLine.trimEnd() === marker.delim) {
              break;
            }
            bodyLines.push(checkLine);
          }
          heredocs.set(marker.opIndex, bodyLines.join("\n"));
        }
      }
      continue;
    }

    current += ch;
    hasWord = true;
    i += 1;
  }

  flushWord();
  return { tokens, heredocs };
}

function unwrapCommandPrefixes(words: string[]): {
  env: Record<string, string>;
  rawBinary: string;
  args: string[];
} | null {
  const env: Record<string, string> = {};
  let idx = 0;

  while (idx < words.length) {
    const word = words[idx]!;
    const envMatch = ENV_ASSIGNMENT_RE.exec(word);
    if (envMatch) {
      const eq = word.indexOf("=");
      env[word.slice(0, eq)] = word.slice(eq + 1);
      idx += 1;
      continue;
    }

    const base = extractBaseBinary(word);
    if (WRAPPER_BINARIES.has(base)) {
      idx += 1;
      // Skip wrapper flags like `sudo -u postgres`, `env -i FOO=bar`, `timeout 10`
      while (idx < words.length && words[idx]!.startsWith("-")) {
        const flag = words[idx]!;
        idx += 1;
        if (
          (base === "sudo" && (flag === "-u" || flag === "-g" || flag === "-h")) ||
          (base === "env" && flag === "-u")
        ) {
          idx += 1;
        }
      }
      continue;
    }

    if (base === "timeout" && idx + 2 < words.length) {
      idx += 1;
      while (idx < words.length && words[idx]!.startsWith("-")) {
        idx += 1;
      }
      // Skip duration argument
      idx += 1;
      continue;
    }

    break;
  }

  if (idx >= words.length) {
    return null;
  }

  return {
    env,
    rawBinary: words[idx]!,
    args: words.slice(idx + 1),
  };
}

function extractInlinePipedText(cmd: ParsedSimpleCommand): string | null {
  if (cmd.binary === "echo") {
    const filtered = cmd.args.filter((a) => a !== "-n" && a !== "-e" && a !== "-E");
    return filtered.length > 0 ? filtered.join(" ") : null;
  }
  if (cmd.binary === "printf") {
    if (cmd.args.length === 0) return null;
    if (cmd.args.length === 1) return cmd.args[0]!;
    // Handle common `printf "%s" "SQL"` pattern
    if (cmd.args[0] === "%s" || cmd.args[0] === "%s\\n") {
      return cmd.args.slice(1).join(" ");
    }
    return cmd.args.join(" ");
  }
  if (cmd.binary === "cat" && cmd.heredocBody) {
    return cmd.heredocBody;
  }
  if (cmd.binary === "cat" && cmd.hereString) {
    return cmd.hereString;
  }
  return null;
}

function extractSubshellFragments(raw: string): string[] {
  const fragments: string[] = [];
  // Scan for $( ... ) outside single quotes
  let inSingle = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch === "'" && raw[i - 1] !== "\\") {
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle && ch === "$" && raw[i + 1] === "(") {
      let depth = 1;
      let j = i + 2;
      while (j < raw.length && depth > 0) {
        if (raw[j] === "(") depth += 1;
        else if (raw[j] === ")") depth -= 1;
        j += 1;
      }
      if (depth === 0) {
        const inner = raw.slice(i + 2, j - 1).trim();
        if (inner) fragments.push(inner);
        i = j - 1;
      }
    }
  }
  return fragments;
}

/**
 * Parses a shell command string into individual simple commands across pipelines,
 * lists (`&&`, `||`, `;`, newlines), heredocs, here-strings, subshells, and
 * `sh -c` / `bash -c` wrappers.
 */
export function parseShellCommand(
  command: string,
  depth = 0,
): ShellParseResult {
  const obfuscationSignals: string[] = [];
  const trimmed = command.trim();
  if (!trimmed) {
    return { commands: [], obfuscationSignals };
  }

  for (const check of OBFUSCATION_PATTERNS) {
    if (check.pattern.test(trimmed)) {
      obfuscationSignals.push(check.reason);
    }
  }

  const { tokens, heredocs } = tokenizeShell(trimmed);
  const commands: ParsedSimpleCommand[] = [];

  let currentWords: string[] = [];
  let currentHeredoc: string | null = null;
  let currentHereString: string | null = null;
  let precedingOperator: string | null = null;

  const commitSegment = (nextOp: string | null) => {
    if (currentWords.length > 0) {
      const unwrapped = unwrapCommandPrefixes(currentWords);
      if (unwrapped) {
        const parsed: ParsedSimpleCommand = {
          env: unwrapped.env,
          binary: extractBaseBinary(unwrapped.rawBinary),
          rawBinary: unwrapped.rawBinary,
          args: unwrapped.args,
          precedingOperator,
          heredocBody: currentHeredoc,
          hereString: currentHereString,
          pipedStdin: null,
        };

        // If preceded by `|`, propagate inline text from `echo` / `printf` / `cat <<EOF`.
        if (precedingOperator === "|" && commands.length > 0) {
          const prev = commands[commands.length - 1]!;
          const piped = extractInlinePipedText(prev);
          if (piped) {
            parsed.pipedStdin = piped;
          }
        }

        // Recursively inspect `sh -c "..."` / `bash -c "..."` / `zsh -c "..."` (up to depth 3).
        if (
          depth < 3 &&
          (parsed.binary === "sh" ||
            parsed.binary === "bash" ||
            parsed.binary === "zsh" ||
            parsed.binary === "dash")
        ) {
          const cIdx = parsed.args.findIndex(
            (a) => a === "-c" || a === "-lc" || a === "-ec",
          );
          if (cIdx >= 0 && parsed.args[cIdx + 1]) {
            const inner = parseShellCommand(parsed.args[cIdx + 1]!, depth + 1);
            commands.push(...inner.commands);
            obfuscationSignals.push(...inner.obfuscationSignals);
          } else {
            commands.push(parsed);
          }
        } else {
          commands.push(parsed);
        }
      }
    }
    currentWords = [];
    currentHeredoc = null;
    currentHereString = null;
    precedingOperator = nextOp;
  };

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok.type === "op") {
      if (SHELL_OPERATORS.has(tok.value)) {
        commitSegment(tok.value);
        continue;
      }
      if (tok.value === "<<" || tok.value === "<<-") {
        const body = heredocs.get(i);
        if (body !== undefined) {
          currentHeredoc = body;
        }
        // Skip the delimiter word token
        if (i + 1 < tokens.length && tokens[i + 1]!.type === "word") {
          i += 1;
        }
        continue;
      }
      if (tok.value === "<<<") {
        if (i + 1 < tokens.length && tokens[i + 1]!.type === "word") {
          currentHereString = tokens[i + 1]!.value;
          i += 1;
        }
        continue;
      }
      if (REDIR_OPERATORS.has(tok.value)) {
        // Skip target filename token
        if (i + 1 < tokens.length && tokens[i + 1]!.type === "word") {
          i += 1;
        }
        continue;
      }
    }
    currentWords.push(tok.value);
  }
  commitSegment(null);

  // Also parse commands hidden inside $(...) subshells (up to depth 2).
  if (depth < 2) {
    const subshells = extractSubshellFragments(trimmed);
    for (const sub of subshells) {
      const inner = parseShellCommand(sub, depth + 1);
      commands.push(...inner.commands);
      obfuscationSignals.push(...inner.obfuscationSignals);
    }
  }

  return {
    commands,
    obfuscationSignals: Array.from(new Set(obfuscationSignals)),
  };
}
