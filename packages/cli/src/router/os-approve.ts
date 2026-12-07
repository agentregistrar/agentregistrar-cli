import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { findExecutableOnPath } from "../binary-resolve.js";
import { formatLocalArgsPreview } from "./elicitation.js";

const execFileAsync = promisify(execFile);

export type OsApprovalOutcome =
  | { status: "approved"; backend: "osascript" | "zenity" | "kdialog" | "powershell" }
  | { status: "denied"; reason: string; backend: "osascript" | "zenity" | "kdialog" | "powershell" }
  | { status: "unavailable"; reason: string };

export type DetectedOsDialogBackend = "osascript" | "zenity" | "kdialog" | "powershell" | null;

/**
 * Detects whether an out-of-band native OS desktop confirmation dialog is
 * available. Always returns `null` in CI, SSH, or headless sessions so the
 * router fails closed (NEVER falling back to agent-accessible stdin or shell).
 */
export function detectNativeOsDialogBackend(): DetectedOsDialogBackend {
  if (
    process.env.CI === "true" ||
    process.env.CI === "1" ||
    process.env.SSH_CONNECTION ||
    process.env.SSH_TTY
  ) {
    return null;
  }

  if (process.platform === "darwin") {
    return findExecutableOnPath(["osascript"]) ? "osascript" : null;
  }

  if (process.platform === "linux") {
    if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) {
      return null;
    }
    if (findExecutableOnPath(["zenity"])) return "zenity";
    if (findExecutableOnPath(["kdialog"])) return "kdialog";
    return null;
  }

  if (process.platform === "win32") {
    return findExecutableOnPath(["powershell.exe", "powershell"]) ? "powershell" : null;
  }

  return null;
}

/**
 * Prompts the human operator out-of-band via a native OS GUI modal dialog
 * (macOS `osascript`, Linux `zenity`/`kdialog`, Windows WinForms MessageBox).
 *
 * Zero-self-approval invariants:
 * - Strictly uses `execFile` with argv / env (zero shell interpolation).
 * - Default button is always "Deny" and dialog times out fail-closed.
 * - Never prints any approval command, URL, or bearer token to stdout/stderr/MCP.
 */
export async function requestOsStepupApproval(params: {
  agentId: string;
  targetSlug: string;
  toolName: string;
  args: Record<string, unknown>;
  argsHash: string;
  matchedRuleId?: string | null;
  summary?: string | null;
  timeoutSeconds?: number;
}): Promise<OsApprovalOutcome> {
  const backend = detectNativeOsDialogBackend();
  if (!backend) {
    return {
      status: "unavailable",
      reason:
        "No interactive desktop dialog available (headless/CI/SSH). Configure Slack/Telegram approvals or an elicitation-capable MCP client.",
    };
  }

  const timeoutSec = Math.min(120, Math.max(10, params.timeoutSeconds ?? 60));
  const title = "Agent Registrar Step-Up Approval";
  const shortHash = params.argsHash.replace(/^sha256:/, "").slice(0, 12);
  const body = [
    `Agent:  ${params.agentId}`,
    `Target: ${params.targetSlug}  |  Tool: ${params.toolName}`,
    ...(params.matchedRuleId ? [`Rule:   ${params.matchedRuleId}`] : []),
    ...(params.summary ? [`Reason: ${params.summary}`] : []),
    formatLocalArgsPreview(params.args, 320),
    `Args SHA-256: ${shortHash}`,
    "",
    "Approve this exact tool invocation once?",
  ].join("\n");

  if (backend === "osascript") {
    const script = [
      "on run argv",
      "  set dlgTitle to item 1 of argv",
      "  set dlgBody to item 2 of argv",
      "  set dlgTimeout to (item 3 of argv) as integer",
      '  set res to display dialog dlgBody with title dlgTitle buttons {"Deny", "Approve Once"} default button "Deny" cancel button "Deny" with icon caution giving up after dlgTimeout',
      "  if gave up of res then",
      '    return "TIMEOUT"',
      "  end if",
      "  return button returned of res",
      "end run",
    ].join("\n");

    try {
      const { stdout } = await execFileAsync(
        "/usr/bin/osascript",
        ["-e", script, "--", title, body, String(timeoutSec)],
        { timeout: (timeoutSec + 5) * 1000 },
      );
      if (stdout.trim() === "Approve Once") {
        return { status: "approved", backend };
      }
      return {
        status: "denied",
        backend,
        reason:
          stdout.trim() === "TIMEOUT"
            ? "OS approval dialog timed out (fail-closed)."
            : "Denied in macOS approval dialog.",
      };
    } catch {
      return {
        status: "denied",
        backend,
        reason: "Denied or cancelled in macOS approval dialog.",
      };
    }
  }

  if (backend === "zenity") {
    try {
      await execFileAsync(
        "zenity",
        [
          "--question",
          "--title",
          title,
          "--text",
          body,
          "--ok-label",
          "Approve Once",
          "--cancel-label",
          "Deny",
          "--default-cancel",
          "--no-markup",
          "--timeout",
          String(timeoutSec),
        ],
        { timeout: (timeoutSec + 5) * 1000 },
      );
      return { status: "approved", backend };
    } catch (err) {
      const code = (err as { code?: number })?.code;
      return {
        status: "denied",
        backend,
        reason:
          code === 5
            ? "OS approval dialog timed out (fail-closed)."
            : "Denied or cancelled in desktop approval dialog.",
      };
    }
  }

  if (backend === "kdialog") {
    try {
      await execFileAsync(
        "kdialog",
        [
          "--title",
          title,
          "--yes-label",
          "Approve Once",
          "--no-label",
          "Deny",
          "--defaultno",
          "--yesno",
          body,
        ],
        { timeout: timeoutSec * 1000 },
      );
      return { status: "approved", backend };
    } catch {
      return {
        status: "denied",
        backend,
        reason: "Denied or cancelled in KDE approval dialog.",
      };
    }
  }

  // Windows PowerShell WinForms TopMost MessageBox (default button = No/Deny)
  const psScript =
    "Add-Type -AssemblyName System.Windows.Forms; " +
    "$r = [System.Windows.Forms.MessageBox]::Show($env:AR_DIALOG_BODY, $env:AR_DIALOG_TITLE, " +
    "[System.Windows.Forms.MessageBoxButtons]::YesNo, " +
    "[System.Windows.Forms.MessageBoxIcon]::Warning, " +
    "[System.Windows.Forms.MessageBoxDefaultButton]::Button2, " +
    "[System.Windows.Forms.MessageBoxOptions]::DefaultDesktopOnly); " +
    "Write-Output $r";
  try {
    const { stdout } = await execFileAsync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", psScript],
      {
        timeout: timeoutSec * 1000,
        env: {
          ...process.env,
          AR_DIALOG_TITLE: title,
          AR_DIALOG_BODY: body,
        },
      },
    );
    if (stdout.trim() === "Yes") {
      return { status: "approved", backend };
    }
    return {
      status: "denied",
      backend,
      reason: "Denied in Windows approval dialog.",
    };
  } catch {
    return {
      status: "denied",
      backend,
      reason: "Windows approval dialog timed out or was cancelled.",
    };
  }
}
