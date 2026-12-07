export type StepupWaitOutcome =
  | {
      status: "approved";
      approval_id: string;
      approval_url: string | null;
      stepup_token: string;
    }
  | {
      status: "pending_approval";
      approval_id: string | null;
      approval_url: string | null;
      retry_hint: string;
    }
  | {
      status: "denied" | "expired";
      approval_id: string;
      approval_url: string | null;
      reason: string;
    };

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function requestAndWaitForStepup(params: {
  controlPlaneUrl?: string;
  gatewayKey?: string;
  agentId: string;
  targetSlug: string;
  toolName: string;
  callerSub: string;
  argsHash?: string;
  reason?: string;
  waitSeconds: number;
  pollIntervalMs?: number;
}): Promise<StepupWaitOutcome> {
  const baseUrl = params.controlPlaneUrl?.replace(/\/+$/, "");
  if (!baseUrl || !params.gatewayKey) {
    return {
      status: "pending_approval",
      approval_id: null,
      approval_url: null,
      retry_hint: "Step-up approval required in Control Plane. Re-invoke with a valid step-up approval.",
    };
  }

  const reqPayload = {
    agent_id: params.agentId,
    target_slug: params.targetSlug,
    tool_name: params.toolName,
    caller_sub: params.callerSub,
    ...(params.argsHash ? { args_hash: params.argsHash } : {}),
    ...(params.reason ? { reason: params.reason.slice(0, 500) } : {}),
  };

  const headers = {
    authorization: "Bearer " + params.gatewayKey,
    "content-type": "application/json",
    accept: "application/json",
  };

  let createResp = await fetch(baseUrl + "/api/pdp/v1/stepup/request", {
    method: "POST",
    headers,
    body: JSON.stringify(reqPayload),
    signal: AbortSignal.timeout(10_000),
  });

  if (createResp.status === 404) {
    createResp = await fetch(baseUrl + "/api/pdp/v1/stepup-requests", {
      method: "POST",
      headers,
      body: JSON.stringify(reqPayload),
      signal: AbortSignal.timeout(10_000),
    });
  }

  if (!createResp.ok) {
    return {
      status: "pending_approval",
      approval_id: null,
      approval_url: null,
      retry_hint: "Failed to submit step-up request (HTTP " + createResp.status + "). Re-invoke after approving in Portal.",
    };
  }

  const created = (await createResp.json()) as {
    approval?: { id?: string; status?: string; stepup_token?: string };
    approval_id?: string;
    approval_url?: string;
    stepup_token?: string;
  };

  const approvalId = created.approval?.id ?? created.approval_id ?? null;
  const approvalUrl = created.approval_url ?? null;
  const immediateToken = created.stepup_token ?? created.approval?.stepup_token;
  if (approvalId && immediateToken) {
    return {
      status: "approved",
      approval_id: approvalId,
      approval_url: approvalUrl,
      stepup_token: immediateToken,
    };
  }

  if (!approvalId || params.waitSeconds <= 0) {
    return {
      status: "pending_approval",
      approval_id: approvalId,
      approval_url: approvalUrl,
      retry_hint: "Approval pending. Re-invoke this tool once approved.",
    };
  }

  const deadlineMs = Date.now() + params.waitSeconds * 1000;
  const pollScheduleMs = params.pollIntervalMs
    ? [params.pollIntervalMs]
    : [300, 600, 1500];
  let attempt = 0;
  while (Date.now() < deadlineMs) {
    const nextInterval =
      pollScheduleMs[Math.min(attempt, pollScheduleMs.length - 1)] ?? 1500;
    attempt += 1;
    await sleep(Math.min(nextInterval, Math.max(50, deadlineMs - Date.now())));
    try {
      const pollResp = await fetch(baseUrl + "/api/pdp/v1/stepup/" + encodeURIComponent(approvalId), {
        method: "GET",
        headers: {
          authorization: "Bearer " + params.gatewayKey,
          accept: "application/json",
        },
        signal: AbortSignal.timeout(8_000),
      });
      if (pollResp.status === 404) {
        break;
      }
      if (!pollResp.ok) continue;
      const pollBody = (await pollResp.json()) as {
        status?: string;
        stepup_token?: string;
        approval?: { status?: string; stepup_token?: string };
      };
      const status = pollBody.approval?.status ?? pollBody.status;
      const token = pollBody.stepup_token ?? pollBody.approval?.stepup_token;
      if (status === "approved" && token) {
        return {
          status: "approved",
          approval_id: approvalId,
          approval_url: approvalUrl,
          stepup_token: token,
        };
      }
      if (status === "denied" || status === "expired") {
        return {
          status,
          approval_id: approvalId,
          approval_url: approvalUrl,
          reason: "Step-up approval " + status + " by reviewer.",
        };
      }
    } catch {
      // Transient poll error; continue until waitSeconds expires.
    }
  }

  return {
    status: "pending_approval",
    approval_id: approvalId,
    approval_url: approvalUrl,
    retry_hint: "Approval is still pending after " + params.waitSeconds + "s. Re-invoke this tool once approved.",
  };
}
