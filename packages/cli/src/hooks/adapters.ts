import type {
  FormattedHookResponse,
  HookClientKind,
  HookClientOption,
  HookVerdict,
  NormalizedHookInput,
} from "./types.js";

const SHELL_TOOL_NAMES = new Set([
  "bash",
  "shell",
  "terminal",
  "run_terminal_cmd",
  "run_command",
  "execute_command",
  "exec",
  "beforeshellexecution",
]);

function asRecord(val: unknown): Record<string, unknown> | null {
  return val && typeof val === "object" && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function asString(val: unknown): string | null {
  return typeof val === "string" && val.length > 0 ? val : null;
}

/**
 * Parses a raw stdin hook JSON payload from Claude Code, Cursor, or Codex CLI
 * into a unified `NormalizedHookInput`.
 */
export function parseHookStdinPayload(
  rawStdin: string,
  clientHint: HookClientOption,
  fallbackCwd = process.cwd(),
): NormalizedHookInput {
  const trimmed = rawStdin.trim();
  let payload: Record<string, unknown> = {};
  if (trimmed) {
    const parsed = JSON.parse(trimmed) as unknown;
    const rec = asRecord(parsed);
    if (!rec) {
      throw new Error("Hook stdin payload must be a JSON object.");
    }
    payload = rec;
  }

  const eventName =
    asString(payload.hook_event_name) ??
    asString(payload.hookEventName) ??
    asString(payload.event) ??
    "";

  const toolInput = asRecord(payload.tool_input) ?? asRecord(payload.input);
  const topLevelCommand = asString(payload.command);
  const inputCommand =
    asString(toolInput?.command) ??
    asString(toolInput?.cmd) ??
    asString(toolInput?.script);
  const toolName =
    asString(payload.tool_name) ??
    asString(payload.toolName) ??
    (topLevelCommand ? "beforeShellExecution" : "");

  // Detect client if `--client auto`
  let client: HookClientKind;
  if (clientHint !== "auto") {
    client = clientHint;
  } else if (
    eventName === "beforeShellExecution" ||
    (topLevelCommand !== null && !asString(payload.tool_name)) ||
    asString(payload.cursor_version) !== null
  ) {
    client = "cursor";
  } else if (
    asString(payload.codex_session_id) !== null ||
    asString(payload.source) === "codex"
  ) {
    client = "codex";
  } else {
    client = "claude-code";
  }

  const command = inputCommand ?? topLevelCommand;
  const cwd =
    asString(payload.cwd) ??
    asString(payload.workspace_root) ??
    fallbackCwd;

  const isShellTool =
    command !== null &&
    (toolName === "" || SHELL_TOOL_NAMES.has(toolName.toLowerCase()));

  return {
    client,
    eventName:
      eventName ||
      (client === "cursor" ? "beforeShellExecution" : "PreToolUse"),
    toolName: toolName || "Bash",
    command,
    cwd,
    isShellTool,
  };
}

/**
 * Formats a `HookVerdict` into the exact client-expected stdout JSON, stderr
 * message, and exit code for Claude Code, Cursor, or Codex CLI.
 */
export function formatHookResponse(
  client: HookClientKind,
  verdict: HookVerdict,
): FormattedHookResponse {
  if (verdict.decision === "allow") {
    if (client === "cursor") {
      return {
        exitCode: 0,
        stdout: JSON.stringify({ permission: "allow" }) + "\n",
        stderr: "",
      };
    }
    return {
      exitCode: 0,
      stdout: "",
      stderr: "",
    };
  }

  const reasonText =
    `[Agent Registrar] Blocked (${verdict.reason_code}): ${verdict.message}` +
    (verdict.policy_file ? ` [policy: ${verdict.policy_file}]` : "");

  if (client === "cursor") {
    const permission = verdict.decision === "stepup" ? "ask" : "deny";
    return {
      exitCode: 0,
      stdout:
        JSON.stringify({
          permission,
          user_message: reasonText,
          agent_message: reasonText,
        }) + "\n",
      stderr: "",
    };
  }

  // Claude Code & Codex CLI:
  // Emit native PreToolUse block JSON + exit code 2 for fail-closed blocking.
  const permissionDecision = verdict.decision === "stepup" ? "ask" : "deny";
  const decision = verdict.decision === "stepup" ? "ask" : "block";
  const payload = {
    decision,
    reason: reasonText,
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision,
      permissionDecisionReason: reasonText,
    },
  };

  return {
    exitCode: verdict.decision === "stepup" ? 0 : 2,
    stdout: JSON.stringify(payload) + "\n",
    stderr: verdict.decision === "stepup" ? "" : reasonText + "\n",
  };
}
