import type {
  ClientCapabilities,
  ElicitRequestFormParams,
  ElicitRequestURLParams,
  ElicitResult,
} from "@modelcontextprotocol/sdk/types.js";

export interface ClientElicitationCapabilities {
  supportsForm: boolean;
  supportsUrl: boolean;
}

export type ElicitInputFn = (
  params: ElicitRequestFormParams | ElicitRequestURLParams,
) => Promise<ElicitResult>;

export type FormApprovalOutcome =
  | { status: "approved"; note?: string }
  | { status: "denied"; reason: string }
  | { status: "cancelled"; reason: string }
  | { status: "unsupported" };

export type UrlElicitationOutcome =
  | { status: "accepted_url" }
  | { status: "declined"; reason: string }
  | { status: "cancelled"; reason: string }
  | { status: "unsupported" };

/**
 * Inspects MCP `initialize` client capabilities to determine whether the host
 * supports Form Mode (`elicitation.form` or `2025-06-18` empty `elicitation: {}`)
 * and/or URL Mode (`elicitation.url`).
 */
export function detectElicitationCapabilities(
  caps: ClientCapabilities | undefined,
): ClientElicitationCapabilities {
  if (!caps?.elicitation || typeof caps.elicitation !== "object") {
    return { supportsForm: false, supportsUrl: false };
  }
  const el = caps.elicitation as Record<string, unknown>;
  const keys = Object.keys(el);
  const supportsUrl = "url" in el && el.url !== false;
  const supportsForm =
    ("form" in el && el.form !== false) || keys.length === 0;
  return { supportsForm, supportsUrl };
}

/**
 * Builds a concise, human-readable preview of the tool call arguments for local
 * in-IDE approval prompts. Truncates safely and masks obvious secret-like tokens.
 */
export function formatLocalArgsPreview(
  args: Record<string, unknown>,
  maxLen = 400,
): string {
  const sql =
    typeof args.sql === "string"
      ? args.sql
      : typeof args.query === "string"
        ? args.query
        : typeof args.statement === "string"
          ? args.statement
          : null;
  let text = sql ? `SQL: ${sql.trim()}` : `Args: ${JSON.stringify(args)}`;
  // Redact obvious JWT/Bearer strings before rendering to UI.
  text = text
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, "[REDACTED_JWT]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]");
  if (text.length > maxLen) {
    return text.slice(0, maxLen - 3) + "...";
  }
  return text;
}

/**
 * Requests an in-IDE human approval via MCP Form Mode Elicitation
 * (`elicitation/create` with `mode: "form"`).
 *
 * Security invariants:
 * - Never asks for credentials or secrets (prohibited by MCP spec).
 * - Displays the exact local SQL/arguments and SHA-256 `args_hash` prefix.
 * - Defaults fail-closed unless `action === "accept"` AND `decision === "approve_once"`.
 */
export async function requestMcpFormElicitation(
  elicitInput: ElicitInputFn,
  params: {
    agentId: string;
    targetSlug: string;
    toolName: string;
    args: Record<string, unknown>;
    argsHash: string;
    matchedRuleId?: string | null;
    summary?: string | null;
  },
): Promise<FormApprovalOutcome> {
  const preview = formatLocalArgsPreview(params.args, 420);
  const shortHash = params.argsHash.replace(/^sha256:/, "").slice(0, 12);
  const lines = [
    "Agent Registrar Step-Up Approval Required",
    `Agent:  ${params.agentId}`,
    `Target: ${params.targetSlug}  |  Tool: ${params.toolName}`,
    ...(params.matchedRuleId ? [`Rule:   ${params.matchedRuleId}`] : []),
    ...(params.summary ? [`Reason: ${params.summary}`] : []),
    preview,
    `Args SHA-256: ${shortHash}`,
  ];

  const req: ElicitRequestFormParams = {
    mode: "form",
    message: lines.join("\n"),
    requestedSchema: {
      type: "object",
      properties: {
        decision: {
          type: "string",
          title: "Decision",
          description: "Approve this exact tool invocation once, or deny it.",
          oneOf: [
            { const: "approve_once", title: "Approve this exact call once" },
            { const: "deny", title: "Deny call" },
          ],
          default: "deny",
        },
        note: {
          type: "string",
          title: "Optional audit note",
          maxLength: 200,
        },
      },
      required: ["decision"],
    },
  };

  try {
    const result = await elicitInput(req);
    if (result.action === "accept") {
      const decision =
        result.content && typeof result.content.decision === "string"
          ? result.content.decision
          : "";
      const note =
        result.content && typeof result.content.note === "string"
          ? result.content.note.trim() || undefined
          : undefined;
      if (decision === "approve_once") {
        return { status: "approved", note };
      }
      return {
        status: "denied",
        reason: note || "Denied by operator in IDE elicitation prompt.",
      };
    }
    if (result.action === "decline") {
      return { status: "denied", reason: "Declined by operator in IDE elicitation prompt." };
    }
    return { status: "cancelled", reason: "Cancelled by operator in IDE elicitation prompt." };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (
      msg.toLowerCase().includes("method not found") ||
      msg.toLowerCase().includes("not supported") ||
      msg.toLowerCase().includes("capability")
    ) {
      return { status: "unsupported" };
    }
    return {
      status: "denied",
      reason: "IDE elicitation failed (fail-closed): " + msg.slice(0, 160),
    };
  }
}

/**
 * Issues an MCP URL Mode Elicitation (`elicitation/create` with `mode: "url"`)
 * pointing at an authenticated Control Plane approval URL.
 *
 * Security note: `accepted_url` only confirms the user agreed to open the URL;
 * the router MUST still verify the signed `ar-stepup+jwt` from the Control Plane.
 */
export async function requestMcpUrlElicitation(
  elicitInput: ElicitInputFn,
  params: {
    elicitationId: string;
    approvalUrl: string;
    agentId: string;
    targetSlug: string;
    toolName: string;
    summary?: string | null;
  },
): Promise<UrlElicitationOutcome> {
  const req: ElicitRequestURLParams = {
    mode: "url",
    elicitationId: params.elicitationId,
    url: params.approvalUrl,
    message:
      `Agent ${params.agentId} requests step-up approval for ${params.targetSlug}__${params.toolName}` +
      (params.summary ? ` (${params.summary})` : "") +
      ". Open the Agent Registrar approval link to review and approve.",
  };

  try {
    const result = await elicitInput(req);
    if (result.action === "accept") {
      return { status: "accepted_url" };
    }
    if (result.action === "decline") {
      return { status: "declined", reason: "Operator declined URL approval prompt." };
    }
    return { status: "cancelled", reason: "Operator cancelled URL approval prompt." };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (
      msg.toLowerCase().includes("method not found") ||
      msg.toLowerCase().includes("not supported") ||
      msg.toLowerCase().includes("capability")
    ) {
      return { status: "unsupported" };
    }
    return { status: "unsupported" };
  }
}
