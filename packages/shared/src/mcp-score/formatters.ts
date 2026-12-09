/**
 * Pure-TS formatters, Markdown generators, Obsidian SVG README badge renderer,
 * and secret scrubber for the Agent Registrar MCP Policy-Readiness Scorecard.
 * Zero Node, DB, or HTTP dependencies.
 */

import { getCheckPointImpact, gradeColorForGrade, RUBRIC_VERSION } from "./rubric";
import type {
  GradeBadgeOptions,
  McpScoreReport,
  ScorecardServerEntry,
  ScoreCheckResult,
  ScrubSecretsResult,
  SecretScanMatch,
} from "./types";

interface SecretPatternRule {
  id: string;
  pattern: RegExp;
  replace: (match: string, ...groups: string[]) => string;
}

const SECRET_RULES: readonly SecretPatternRule[] = [
  {
    id: "private_key_pem",
    pattern:
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: () => "[REDACTED_PRIVATE_KEY]",
  },
  {
    id: "bearer_token",
    pattern: /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{20,})/gi,
    replace: (match, prefix, token) => {
      if (typeof token === "string" && (token.startsWith("$") || token.startsWith("<"))) {
        return match;
      }
      return `${prefix}[REDACTED_BEARER_TOKEN]`;
    },
  },
  {
    id: "openai_anthropic_stripe_sk",
    pattern: /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|(?:rk|pk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g,
    replace: () => "[REDACTED_API_KEY]",
  },
  {
    id: "github_token",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replace: () => "[REDACTED_GITHUB_TOKEN]",
  },
  {
    id: "slack_token",
    pattern: /\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})\b/g,
    replace: () => "[REDACTED_SLACK_TOKEN]",
  },
  {
    id: "notion_token",
    pattern: /\b(?:ntn_[A-Za-z0-9]{20,}|secret_[A-Za-z0-9]{20,})\b/g,
    replace: () => "[REDACTED_NOTION_TOKEN]",
  },
  {
    id: "linear_api_key",
    pattern: /\blin_api_[A-Za-z0-9]{20,}\b/g,
    replace: () => "[REDACTED_LINEAR_KEY]",
  },
  {
    id: "aws_access_key_id",
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    replace: () => "[REDACTED_AWS_KEY]",
  },
  {
    id: "google_api_key",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replace: () => "[REDACTED_GOOGLE_KEY]",
  },
  {
    id: "jwt_token",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replace: () => "[REDACTED_JWT]",
  },
  {
    id: "url_embedded_credentials",
    pattern: /\b((?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss):\/\/)([^/\s:@]+):([^/\s@]+)@/gi,
    replace: (match, proto, user, pass) => {
      if (typeof pass === "string" && (pass.startsWith("$") || pass.startsWith("<"))) {
        return match;
      }
      return `${proto}${user}:[REDACTED_PASSWORD]@`;
    },
  },
  {
    id: "query_string_secret",
    pattern: /([?&](?:api_key|apikey|token|access_token|secret|key|password|auth)=)([^&\s"'`]{8,})/gi,
    replace: (match, prefix, val) => {
      if (typeof val === "string" && (val.startsWith("$") || val.startsWith("<"))) {
        return match;
      }
      return `${prefix}[REDACTED]`;
    },
  },
];

function redactPreview(raw: string): string {
  if (raw.length <= 8) return "[redacted]";
  return `${raw.slice(0, 4)}...(${raw.length} chars)`;
}

/**
 * Scans text for potential leaked secrets (bearer tokens, vendor API keys,
 * JWTs, PEM private keys, embedded URL passwords, query-string tokens) and
 * returns both a scrubbed copy and a list of redacted finding records.
 */
export function scrubPotentialSecrets(input: string): ScrubSecretsResult {
  const findings: SecretScanMatch[] = [];
  let sanitized = input;

  for (const rule of SECRET_RULES) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    sanitized = sanitized.replace(regex, (match, ...args) => {
      const replacement = rule.replace(match, ...(args.slice(0, -2) as string[]));
      if (replacement !== match) {
        findings.push({
          rule: rule.id,
          redactedSample: redactPreview(match),
        });
      }
      return replacement;
    });
  }

  return { sanitized, findings };
}

function formatNumber(n: number): string {
  return n.toLocaleString("en-US");
}

function formatAffectedToolsList(tools: readonly string[], maxItems = 8): string {
  if (tools.length === 0) return "";
  const shown = tools.slice(0, maxItems).map((t) => `\`${t}\``);
  if (tools.length > maxItems) {
    shown.push(`+${tools.length - maxItems} more`);
  }
  return shown.join(", ");
}

function sortFixChecks(checks: readonly ScoreCheckResult[]): ScoreCheckResult[] {
  return checks
    .filter((c) => !c.notEvaluated && (!c.passed || c.criticalFlag))
    .sort((a, b) => {
      if (a.criticalFlag !== b.criticalFlag) return a.criticalFlag ? -1 : 1;
      const gainA = getCheckPointImpact(a);
      const gainB = getCheckPointImpact(b);
      if (gainA !== gainB) return gainB - gainA;
      return a.id.localeCompare(b.id);
    });
}

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Generates a constructive, copy-pasteable GitHub Issue or PR fix checklist
 * in plain ASCII Markdown.
 */
export function generateFixMarkdown(
  report: McpScoreReport,
  options?: {
    scorecardUrl?: string;
    includeYaml?: boolean;
    yamlText?: string;
  },
): string {
  const lines: string[] = [];
  const modeLabel =
    report.mode === "full"
      ? "Full mode (4 pillars, 100 pts)"
      : "Static schema mode (3 pillars normalized from 80 pts to 100)";

  lines.push(`## MCP Policy-Readiness Report: ${report.serverName}`);
  lines.push("");
  lines.push(
    `- **Grade:** ${report.grade} (${report.score}/100)${report.hardCapped ? ` - capped at C+ from ${report.uncappedGrade} due to a critical flag` : ""}`,
  );
  lines.push(`- **Headline finding:** ${report.headlineFinding}`);
  lines.push(`- **Mode:** ${modeLabel}`);
  lines.push(
    `- **Scoring rules:** v${report.rubricVersion || RUBRIC_VERSION} | **Tested:** ${report.testedAt}${report.version ? ` | **Version:** \`${report.version}\`` : ""}`,
  );
  if (options?.scorecardUrl) {
    lines.push(`- **Full report:** ${options.scorecardUrl}`);
  }
  lines.push("");

  lines.push("### Measured surface");
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("| :--- | :--- |");
  lines.push(`| Tools discovered | ${report.metrics.totalTools} (${report.metrics.effectiveReadTools} read / ${report.metrics.effectiveWriteTools} write fail-closed) |`);
  lines.push(`| Raw schema tokens (~4 chars/tok) | ${formatNumber(report.metrics.totalTokens)} |`);
  lines.push(`| ToolAnnotations coverage | ${report.metrics.annotatedTools}/${report.metrics.totalTools} (${report.metrics.annotationCoveragePct}%) |`);
  lines.push(
    `| Projected scoped tokens | ${formatNumber(report.projectedSavings.scopedTokens)} (-${report.projectedSavings.savingsPercent}%, ${report.projectedSavings.scopedTools} tools) |`,
  );
  lines.push(`| WAG headless auth | ${formatWagStatusLabel(report)} |`);
  lines.push("");

  if (report.criticalReasons.length > 0) {
    lines.push("### Critical flags (hard cap at C+)");
    lines.push("");
    for (const reason of report.criticalReasons) {
      lines.push(`- ${reason}`);
    }
    lines.push("");
  }

  lines.push("### Pillar breakdown");
  lines.push("");
  lines.push("| Pillar | Score | Status |");
  lines.push("| :--- | :---: | :--- |");
  for (const pillar of report.pillars) {
    if (!pillar.evaluated) {
      lines.push(`| ${pillar.label} | N/A | ${pillar.note ?? "Not evaluated"} |`);
    } else {
      lines.push(
        `| ${pillar.label} | ${pillar.pointsAwarded}/${pillar.pointsMax} (${pillar.percentage}%) | Evaluated |`,
      );
    }
  }
  lines.push("");

  const fixChecks = sortFixChecks(report.checks);
  lines.push("### Maintainer fix checklist");
  lines.push("");

  if (fixChecks.length === 0) {
    lines.push(
      "All evaluated checks passed with full credit under scoring rules v" +
        (report.rubricVersion || RUBRIC_VERSION) +
        ".",
    );
    lines.push("");
  } else {
    for (const check of fixChecks) {
      const gain = getCheckPointImpact(check);
      const capTag = check.criticalFlag ? ", removes C+ cap" : "";
      const ptsLabel =
        check.pointsMax === 0 ? `+${gain} pts penalty removed` : `+${gain} pts`;
      lines.push(
        `- [ ] **${check.title}** (${ptsLabel}${capTag}, \`${check.id}\`): ${check.summary}`,
      );
      if (check.affectedTools.length > 0) {
        lines.push(`  - Affected tools: ${formatAffectedToolsList(check.affectedTools)}`);
      }
      if (check.remediation) {
        lines.push(`  - Suggested fix: ${check.remediation}`);
      }
      if (check.fixSnippet) {
        lines.push("");
        lines.push("  ```json");
        for (const snippetLine of check.fixSnippet.split("\n")) {
          lines.push(`  ${snippetLine}`);
        }
        lines.push("  ```");
      }
    }
    lines.push("");
  }

  if (options?.includeYaml && options.yamlText) {
    lines.push("### Operator quick-fix (.agentregistrar.yaml)");
    lines.push("");
    lines.push("```yaml");
    lines.push(options.yamlText.trimEnd());
    lines.push("```");
    lines.push("");
  }

  return lines.join("\n").trimEnd() + "\n";
}

/**
 * Formats a concise human-readable WAG headless auth status label for a report.
 */
export function formatWagStatusLabel(report: McpScoreReport): string {
  if (report.mode === "static_schema") {
    return "Not evaluated (static mode)";
  }
  if (report.transport === "stdio") {
    return "N/A (local stdio)";
  }
  const wagStatus = report.probeSummary?.wagStatus;
  if (wagStatus === "supported" || report.probeSummary?.supportsWag === true) {
    return "Supported (WAG)";
  }
  if (wagStatus === "partial_jwt_bearer") {
    return "Partial (jwt-bearer only)";
  }
  if (wagStatus === "not_applicable") {
    return "N/A (public read-only)";
  }
  if (wagStatus === "unsupported") {
    return "Not supported";
  }
  const wagCheck = report.checks.find((c) => c.id === "auth.wag_support");
  if (wagCheck) {
    if (/public read-only/i.test(wagCheck.summary)) return "N/A (public read-only)";
    if (wagCheck.passed) return "Supported (WAG)";
    if (wagCheck.pointsAwarded > 0) return "Partial (jwt-bearer only)";
    return "Not supported";
  }
  return "Not evaluated";
}

/**
 * Generates `servers/<slug>/README.md` for `github.com/agentregistrar/mcp-scorecard`.
 */
export function generateServerReadmeMarkdown(
  entry: ScorecardServerEntry,
  options?: {
    badgeUrl?: string;
    reportPageUrl?: string;
    yamlText?: string;
  },
): string {
  const report = entry.report;
  const reportPageUrl =
    options?.reportPageUrl ?? `https://agentregistrar.dev/scorecard/${entry.slug}`;
  const badgeUrl =
    options?.badgeUrl ?? `https://agentregistrar.dev/scorecard/badge/${entry.slug}.svg`;

  const lines: string[] = [];
  lines.push(`# ${entry.name}`);
  lines.push("");
  lines.push(`[![MCP Policy-Readiness Grade](${badgeUrl})](${reportPageUrl})`);
  lines.push("");
  lines.push(`- **Slug:** \`${entry.slug}\``);
  lines.push(`- **Vendor:** ${entry.vendor}`);
  lines.push(`- **Category:** ${entry.category}`);
  lines.push(`- **Transport:** \`${entry.transport}\``);
  lines.push(`- **Tested version:** \`${entry.version}\``);
  lines.push(`- **Tested date:** ${entry.testedAt}`);
  lines.push(`- **Scoring rules:** v${report.rubricVersion || RUBRIC_VERSION}`);
  if (entry.repoUrl) {
    lines.push(`- **Upstream repository:** ${entry.repoUrl}`);
  }
  lines.push(`- **Interactive report:** ${reportPageUrl}`);
  lines.push("");

  lines.push("## Summary");
  lines.push("");
  lines.push(
    `**Grade: ${report.grade} (${report.score}/100)**${report.hardCapped ? ` - hard-capped at C+ from ${report.uncappedGrade}` : ""}`,
  );
  lines.push("");
  lines.push(`Headline finding: ${report.headlineFinding}`);
  lines.push("");

  if (report.criticalReasons.length > 0) {
    lines.push("### Critical flags");
    lines.push("");
    for (const reason of report.criticalReasons) {
      lines.push(`- ${reason}`);
    }
    lines.push("");
  }

  lines.push("## Pillar scores");
  lines.push("");
  lines.push("| Pillar | Points | Percent |");
  lines.push("| :--- | :---: | :---: |");
  for (const pillar of report.pillars) {
    if (!pillar.evaluated) {
      lines.push(`| ${pillar.label} | Not evaluated | - |`);
    } else {
      lines.push(
        `| ${pillar.label} | ${pillar.pointsAwarded} / ${pillar.pointsMax} | ${pillar.percentage}% |`,
      );
    }
  }
  lines.push("");

  const fixChecks = sortFixChecks(report.checks);
  lines.push("## Maintainer fix plan");
  lines.push("");
  if (fixChecks.length === 0) {
    lines.push("Zero deductions recorded under scoring rules v" + (report.rubricVersion || RUBRIC_VERSION) + ".");
    lines.push("");
  } else {
    for (const check of fixChecks) {
      const gain = getCheckPointImpact(check);
      const capTag = check.criticalFlag ? ", removes C+ cap" : "";
      const ptsLabel =
        check.pointsMax === 0 ? `+${gain} pts penalty removed` : `+${gain} pts`;
      lines.push(`- **${check.title}** (${ptsLabel}${capTag}, \`${check.id}\`): ${check.summary}`);
      if (check.affectedTools.length > 0) {
        lines.push(`  - Affected tools: ${formatAffectedToolsList(check.affectedTools)}`);
      }
      if (check.remediation) {
        lines.push(`  - Fix: ${check.remediation}`);
      }
    }
    lines.push("");
  }

  if (entry.labFieldNotes.length > 0) {
    lines.push("## Lab-verified runtime quirks (not scored)");
    lines.push("");
    lines.push(
      "These runtime findings were observed in live lab testing and are excluded from the automated numeric grade.",
    );
    lines.push("");
    for (const note of entry.labFieldNotes) {
      lines.push(`- **${note.title}** (\`${note.id}\`): ${note.summary}`);
      if (note.mitigation) {
        lines.push(`  - Mitigation: ${note.mitigation}`);
      }
    }
    lines.push("");
  }

  lines.push("## Operator quick-fix");
  lines.push("");
  lines.push(
    `- **Policy pack source:** \`${entry.yamlSource}\` (see [\`agentregistrar.yaml\`](./agentregistrar.yaml))`,
  );
  lines.push(
    `- **Projected context savings:** ${formatNumber(report.projectedSavings.rawTokens)} -> ${formatNumber(report.projectedSavings.scopedTokens)} tokens (-${report.projectedSavings.savingsPercent}%)`,
  );
  lines.push("");
  lines.push("```shell");
  lines.push(entry.addCommand);
  lines.push("```");
  lines.push("");

  if (options?.yamlText) {
    lines.push("```yaml");
    lines.push(options.yamlText.trimEnd());
    lines.push("```");
    lines.push("");
  }

  lines.push("## Tool-by-tool audit");
  lines.push("");
  lines.push("| Tool | Tokens | readOnlyHint | destructiveHint | Classifier | Flags |");
  lines.push("| :--- | :---: | :---: | :---: | :---: | :--- |");
  for (const row of report.tools) {
    const ro = row.rawReadOnlyHint === null ? "unset" : String(row.rawReadOnlyHint);
    const dest = row.rawDestructiveHint === null ? "unset" : String(row.rawDestructiveHint);
    const flagsText = row.flags.length > 0 ? row.flags.join(", ") : "-";
    lines.push(
      `| \`${row.name}\` | ${formatNumber(row.estimatedTokens)} | ${ro} | ${dest} | ${row.effectiveAccessClass} | ${flagsText} |`,
    );
  }
  lines.push("");

  lines.push("## Reproduce and re-scan");
  lines.push("");
  lines.push("```shell");
  lines.push(entry.reproduceCommand);
  lines.push("```");
  lines.push("");

  return lines.join("\n").trimEnd() + "\n";
}

/**
 * Renders a self-contained static Obsidian SVG README badge with zero external
 * network or font dependencies.
 */
export function renderScoreBadgeSvg(options: GradeBadgeOptions): string {
  const label = (options.label ?? "MCP Policy-Readiness").trim();
  const score = Math.max(0, Math.min(100, Math.round(options.score)));
  const grade = options.grade;
  const accent = gradeColorForGrade(grade);
  const valueText = `${grade} | ${score}/100`;

  // Conservative deterministic widths for 11px sans/mono labels.
  const leftWidth = Math.max(108, Math.round(label.length * 6.6) + 20);
  const rightWidth = Math.max(76, Math.round(valueText.length * 6.9) + 20);
  const totalWidth = leftWidth + rightWidth;
  const height = 22;

  const titleParts = [
    options.serverName ? `${options.serverName} - ` : "",
    `${label}: ${grade} (${score}/100)`,
    options.hardCapped ? " [capped at C+]" : "",
    options.rubricVersion ? ` | scoring rules v${options.rubricVersion}` : "",
    options.testedAt ? ` | tested ${options.testedAt}` : "",
  ];
  const accessibleTitle = escapeXml(titleParts.join(""));
  const safeLabel = escapeXml(label);
  const safeValue = escapeXml(valueText);

  const leftCenterX = (leftWidth / 2).toFixed(1);
  const rightCenterX = (leftWidth + rightWidth / 2).toFixed(1);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="${height}" viewBox="0 0 ${totalWidth} ${height}" role="img" aria-label="${accessibleTitle}">`,
    `  <title>${accessibleTitle}</title>`,
    `  <clipPath id="ar-badge-clip">`,
    `    <rect width="${totalWidth}" height="${height}" rx="4" fill="#ffffff"/>`,
    `  </clipPath>`,
    `  <g clip-path="url(#ar-badge-clip)">`,
    `    <rect width="${leftWidth}" height="${height}" fill="#0b0e13"/>`,
    `    <rect x="${leftWidth}" width="${rightWidth}" height="${height}" fill="#141923"/>`,
    `    <rect x="${leftWidth}" width="1" height="${height}" fill="#263042"/>`,
    `  </g>`,
    `  <rect x="0.5" y="0.5" width="${totalWidth - 1}" height="${height - 1}" rx="3.5" fill="none" stroke="#263042"/>`,
    `  <g font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif" font-size="11" text-anchor="middle">`,
    `    <text x="${leftCenterX}" y="14.5" fill="#d8dee9" font-weight="500">${safeLabel}</text>`,
    `    <text x="${rightCenterX}" y="14.5" fill="${accent}" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-weight="700">${safeValue}</text>`,
    `  </g>`,
    `</svg>`,
  ].join("\n");
}
