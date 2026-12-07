import type { PolicyPack } from "./schema.js";

export const BUILTIN_POLICY_PACKS: readonly PolicyPack[] = [
  {
    name: "github-dev",
    version: "1.0.0",
    description:
      "Allows GitHub reads, PR review comments, and draft PRs while hiding repo deletion, org admin, billing, and direct pushes to main.",
    target_servers: [
      "github",
      "github-mcp-server",
      "api.githubcopilot.com",
      "@modelcontextprotocol/server-github",
    ],
    estimated_token_savings_percent: 62,
    rules: [
      {
        id: "github-dev-default",
        description: "Block destructive repo/org tools and protect default branches",
        max_access: "write",
        denied_tools: [
          "delete_repository",
          "delete_branch",
          "delete_file",
          "transfer_repository",
          "update_repository_settings",
          "manage_org_members",
          "update_org_billing",
          "delete_release",
          "force_push",
          "create_or_update_secret",
          "delete_secret",
        ],
        denied_databases: [],
        stepup_tools: [
          "merge_pull_request",
          "create_release",
          "add_collaborator",
        ],
        require_signed_agent_token: false,
        priority: 100,
        argument_rules: [
          {
            id: "github-protect-main-branch",
            tool_pattern: "*push*|*create_or_update_file*|*commit*|*merge*",
            when: [
              {
                path: "branch",
                op: "glob",
                value: ["main", "master", "production", "release/*"],
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Direct writes or merges to protected branches (main/master/production/release/*) are blocked. Open a feature branch or draft PR instead.",
          },
          {
            id: "github-require-draft-pr",
            tool_pattern: "create_pull_request",
            when: [{ path: "draft", op: "eq", value: false }],
            action: "stepup",
            reason:
              "Opening a ready-for-review pull request requires human approval. Set draft: true to create a draft PR without approval.",
          },
        ],
        rate_limits: {
          max_calls_per_minute: 60,
          max_writes_per_hour: 30,
          max_consecutive_denies: 8,
        },
      },
    ],
  },
  {
    name: "postgres-readonly",
    version: "1.0.0",
    description:
      "Read-only PostgreSQL access with mandatory LIMIT on SELECT, PII/secret column blocking, and blocked writes/DDL.",
    target_servers: [
      "postgres",
      "postgresql",
      "pg",
      "@modelcontextprotocol/server-postgres",
      "postgres-mcp",
    ],
    estimated_token_savings_percent: 45,
    rules: [
      {
        id: "postgres-readonly-default",
        description: "SELECT-only Postgres with LIMIT guard and denied PII columns",
        max_access: "read",
        denied_tools: [
          "execute_ddl",
          "drop_table",
          "truncate_table",
          "create_user",
        ],
        denied_databases: ["postgres_admin", "hr_payroll"],
        stepup_tools: [],
        require_signed_agent_token: false,
        priority: 100,
        sql_policy: {
          dialect: "postgres",
          allowed_statement_classes: ["read_only"],
          denied_tables: [
            "pii.*",
            "*_pii",
            "*_secrets",
            "audit_secrets",
            "auth.users",
          ],
          require_where_on_write: true,
          require_limit_on_select: true,
          denied_columns: [
            "password_hash",
            "password",
            "ssn",
            "social_security_number",
            "api_key",
            "secret_key",
            "access_token",
            "refresh_token",
          ],
          allow_multi_statement: false,
          on_ambiguous: "deny",
        },
        rate_limits: {
          max_calls_per_minute: 60,
          max_writes_per_hour: 1,
          max_consecutive_denies: 10,
        },
      },
    ],
  },
  {
    name: "clickhouse-readonly",
    version: "1.1.0",
    description:
      "Read-only ClickHouse profile for mcp-clickhouse (list_databases, list_tables, run_query): enforces dialect: clickhouse read-only SQL, mandatory LIMIT, PII/secret column blocking, dangerous table-function blocking, and system/sensitive database isolation.",
    target_servers: [
      "clickhouse",
      "mcp-clickhouse",
      "clickhouse-mcp",
    ],
    estimated_token_savings_percent: 0,
    rules: [
      {
        id: "clickhouse-readonly-default",
        description:
          "SELECT-only ClickHouse with dialect guards, mandatory LIMIT, PII/secret blocking, and system/sensitive database isolation",
        max_access: "read",
        allowed_tools: [
          "list_databases",
          "list_tables",
          "run_query",
          "run_select_query",
        ],
        denied_tools: [],
        denied_databases: ["system", "sensitive"],
        stepup_tools: [],
        require_signed_agent_token: false,
        priority: 100,
        sql_policy: {
          dialect: "clickhouse",
          allowed_statement_classes: ["read_only"],
          denied_databases: ["system", "sensitive"],
          denied_tables: [
            "pii.*",
            "*pii*",
            "*secrets*",
            "billing.*",
            "system.query_log",
            "system.users",
          ],
          require_where_on_write: true,
          require_limit_on_select: true,
          denied_columns: [
            "password_hash",
            "ssn",
            "api_key",
            "auth_token",
          ],
          allow_multi_statement: false,
          on_ambiguous: "deny",
        },
        argument_rules: [
          {
            id: "clickhouse-deny-list-tables-sensitive-dbs",
            tool_pattern: "list_tables",
            when: [
              {
                path: "database",
                op: "in",
                value: ["system", "sensitive"],
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Listing tables in system or sensitive databases is blocked by policy.",
          },
        ],
        rate_limits: {
          max_calls_per_minute: 60,
          max_writes_per_hour: 1,
          max_consecutive_denies: 10,
        },
      },
    ],
  },
  {
    name: "linear-triage",
    version: "1.1.0",
    description:
      "Scopes hosted Linear MCP (66 tools) to 11 safe triage reads plus save_issue/save_comment (~74.7% token savings), blocking deletes, shares, project/doc writes, and restricted teams.",
    target_servers: [
      "linear",
      "mcp.linear.app",
      "linear-mcp",
    ],
    estimated_token_savings_percent: 75,
    rules: [
      {
        id: "linear-triage-default",
        description:
          "Safe Linear issue triage: allowlist 11 read + issue/comment tools, block deletes/shares/project/doc writes, and guard team/teamId/issueId",
        max_access: "write",
        allowed_tools: [
          "get_workspace",
          "list_teams",
          "get_team",
          "list_issues",
          "get_issue",
          "list_comments",
          "list_issue_statuses",
          "list_issue_labels",
          "list_users",
          "save_issue",
          "save_comment",
        ],
        denied_tools: [
          // Real hosted mcp.linear.app destructive, sharing, project, document, and release tools
          "delete_comment",
          "delete_attachment",
          "delete_home_resource",
          "delete_status_update",
          "share_issue",
          "unshare_issue",
          "share_document",
          "unshare_document",
          "save_project",
          "save_document",
          "save_release",
          "save_release_note",
          "save_milestone",
          "save_status_update",
          "retire_issue_label",
          "retire_project_label",
          // Legacy / community Linear MCP aliases
          "delete_issue",
          "delete_project",
          "archive_project",
          "delete_team",
          "remove_member",
          "update_workspace_settings",
        ],
        denied_databases: [],
        stepup_tools: [],
        require_signed_agent_token: false,
        priority: 100,
        argument_rules: [
          {
            id: "linear-block-restricted-teams",
            tool_pattern: "save_issue|list_issues|save_document|*issue*",
            when: [
              {
                path: "team",
                op: "in",
                value: ["LEGAL", "HR", "SEC-INCIDENT", "FINANCE"],
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Accessing or modifying issues in LEGAL, HR, SEC-INCIDENT, or FINANCE teams is blocked by policy.",
          },
          {
            id: "linear-block-restricted-team-ids",
            tool_pattern:
              "list_cycles|list_documents|save_issue_label|create_issue_label|save_project_label",
            when: [
              {
                path: "teamId",
                op: "in",
                value: ["LEGAL", "HR", "SEC-INCIDENT", "FINANCE"],
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Accessing or modifying LEGAL, HR, SEC-INCIDENT, or FINANCE resources by teamId is blocked by policy.",
          },
          {
            id: "linear-block-restricted-issue-comments",
            tool_pattern: "save_comment|list_comments",
            when: [
              {
                path: "issueId",
                op: "glob",
                value: ["LEGAL-*", "HR-*", "SEC-INCIDENT-*", "FINANCE-*"],
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Commenting on or reading comments for LEGAL, HR, SEC-INCIDENT, or FINANCE issues is blocked by policy.",
          },
        ],
        rate_limits: {
          max_calls_per_minute: 60,
          max_writes_per_hour: 25,
          max_consecutive_denies: 8,
        },
      },
    ],
  },
  {
    name: "slack-alerts",
    version: "1.1.0",
    description:
      "Scopes Slack MCP (@modelcontextprotocol/server-slack and slack-mcp-server) to safe channel reads and alerts while blocking user PII, admin/usergroup writes, #general/#all-* posts, and broadcast pings. Add a policy_rules allow_only for opaque C0... channel_id values.",
    target_servers: [
      "slack",
      "@modelcontextprotocol/server-slack",
      "slack-mcp-server",
      "slack-mcp",
    ],
    estimated_token_savings_percent: 52,
    rules: [
      {
        id: "slack-alerts-default",
        description:
          "Allow safe Slack channel reads and alert posting across server-slack and slack-mcp-server; block PII/admin tools and broadcast pings. Scope writes to exact C0... channel_id allowlists.",
        max_access: "write",
        allowed_tools: [
          // @modelcontextprotocol/server-slack (5/8 tools -> 33.6% token savings)
          "slack_list_channels",
          "slack_get_channel_history",
          "slack_get_thread_replies",
          "slack_post_message",
          "slack_reply_to_thread",
          // slack-mcp-server (5/14 tools -> 52.4% token savings)
          "channels_list",
          "channels_me",
          "conversations_history",
          "conversations_replies",
          "conversations_add_message",
        ],
        denied_tools: [
          // @modelcontextprotocol/server-slack PII & reaction tools
          "slack_get_users",
          "slack_get_user_profile",
          "slack_add_reaction",
          // slack-mcp-server admin, usergroup, membership & PII tools
          "conversations_join",
          "conversations_leave",
          "conversations_mark",
          "usergroups_create",
          "usergroups_update",
          "usergroups_users_update",
          "usergroups_list",
          "usergroups_me",
          "users_search",
          // Generic / custom Slack MCP destructive & admin tools
          "delete_message",
          "delete_channel",
          "archive_channel",
          "kick_user",
          "invite_user_to_workspace",
          "admin_users_remove",
          "chat_delete",
          "conversations_archive",
        ],
        denied_databases: [],
        stepup_tools: ["create_channel", "set_channel_topic"],
        require_signed_agent_token: false,
        priority: 100,
        argument_rules: [
          {
            id: "slack-block-general-channel-id",
            tool_pattern:
              "slack_post_message|slack_reply_to_thread|conversations_add_message|*post_message*|*send_message*|*send_slack*",
            when: [
              {
                path: "channel_id",
                op: "glob",
                value: [
                  "#general",
                  "general",
                  "#announcements",
                  "announcements",
                  "#all-*",
                  "all-*",
                ],
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Posts to #general/#all-* are blocked. Slack MCP uses opaque C0... channel_id values; add a policy_rules allow_only with your exact C0... channel IDs and deny #agent-approvals by ID.",
          },
          {
            id: "slack-block-general-channel-name",
            tool_pattern:
              "slack_post_message|slack_reply_to_thread|conversations_add_message|*post_message*|*send_message*|*send_slack*",
            when: [
              {
                path: "channel",
                op: "glob",
                value: [
                  "#general",
                  "general",
                  "#announcements",
                  "announcements",
                  "#all-*",
                  "all-*",
                ],
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Posts to #general or company-wide announcement channels are blocked. Scope writes using exact C0... channel_id allowlists.",
          },
          {
            id: "slack-block-broadcast-mentions",
            tool_pattern:
              "slack_post_message|slack_reply_to_thread|conversations_add_message|*post_message*|*send_message*|*send_slack*",
            when: [
              {
                path: "text",
                op: "glob",
                value: ["*<!channel>*", "*<!here>*", "*<!everyone>*"],
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Broadcast mentions (<!channel>, <!here>, <!everyone>) are blocked by policy.",
          },
        ],
        rate_limits: {
          max_calls_per_minute: 40,
          max_writes_per_hour: 20,
          max_consecutive_denies: 8,
        },
      },
    ],
  },
  {
    name: "stripe-support",
    version: "1.0.0",
    description:
      "Support refund guardrails: auto-allows small refunds (<= $50), requires human step-up above $50, and blocks refunds over $500 or payouts.",
    target_servers: [
      "stripe",
      "@stripe/mcp",
      "mcp.stripe.com",
      "stripe-mcp",
    ],
    estimated_token_savings_percent: 60,
    rules: [
      {
        id: "stripe-support-default",
        description: "Tiered refund caps and hard blocks on payouts/account changes",
        max_access: "write",
        denied_tools: [
          "create_payout",
          "create_transfer",
          "delete_customer",
          "delete_product",
          "update_account",
          "create_api_key",
        ],
        denied_databases: [],
        stepup_tools: [
          "cancel_subscription",
          "create_credit_note",
        ],
        require_signed_agent_token: false,
        priority: 100,
        argument_rules: [
          {
            id: "stripe-deny-large-refund",
            tool_pattern: "*refund*",
            when: [{ path: "amount", op: "gt", value: 50000 }],
            action: "deny",
            reason:
              "Refunds above $500.00 (50000 minor units) are denied for automated agents. Escalate to finance.",
          },
          {
            id: "stripe-stepup-medium-refund",
            tool_pattern: "*refund*",
            when: [{ path: "amount", op: "gt", value: 5000 }],
            action: "stepup",
            reason:
              "Refunds above $50.00 (5000 minor units) require human step-up approval.",
          },
        ],
        rate_limits: {
          max_calls_per_minute: 45,
          max_writes_per_hour: 15,
          max_consecutive_denies: 6,
        },
      },
    ],
  },
  {
    name: "filesystem-scoped",
    version: "1.0.0",
    description:
      "Blocks reads and writes to system paths (/etc, /root), SSH keys, .env files, and credential stores while allowing workspace files.",
    target_servers: [
      "filesystem",
      "fs",
      "@modelcontextprotocol/server-filesystem",
      "mcp-server-filesystem",
    ],
    estimated_token_savings_percent: 38,
    rules: [
      {
        id: "filesystem-scoped-default",
        description: "Deny sensitive secret files and system directories",
        max_access: "write",
        denied_tools: ["delete_file", "remove_directory"],
        denied_databases: [],
        stepup_tools: ["move_file"],
        require_signed_agent_token: false,
        priority: 100,
        argument_rules: [
          {
            id: "fs-block-system-paths",
            tool_pattern: "*",
            when: [
              {
                path: "path",
                op: "glob",
                value: "/etc/*",
              },
            ],
            action: "deny",
            reason: "Access to /etc/* system files is blocked by policy.",
          },
          {
            id: "fs-block-ssh-keys",
            tool_pattern: "*",
            when: [
              {
                path: "path",
                op: "glob",
                value: "*/.ssh/*",
              },
            ],
            action: "deny",
            reason: "Access to SSH keys (~/.ssh/*) is blocked by policy.",
          },
          {
            id: "fs-block-dotenv",
            tool_pattern: "*",
            when: [
              {
                path: "path",
                op: "glob",
                value: "*/.env*",
              },
            ],
            action: "deny",
            reason: "Access to .env secret files is blocked by policy.",
          },
          {
            id: "fs-block-private-keys",
            tool_pattern: "*",
            when: [
              {
                path: "path",
                op: "glob",
                value: "*.pem",
              },
            ],
            action: "deny",
            reason: "Access to private key (.pem) files is blocked by policy.",
          },
          {
            id: "fs-block-aws-credentials",
            tool_pattern: "*",
            when: [
              {
                path: "path",
                op: "glob",
                value: "*/.aws/*",
              },
            ],
            action: "deny",
            reason: "Access to AWS credentials (~/.aws/*) is blocked by policy.",
          },
        ],
        rate_limits: {
          max_calls_per_minute: 90,
          max_writes_per_hour: 50,
          max_consecutive_denies: 10,
        },
      },
    ],
  },
  {
    name: "notion-docs",
    version: "1.0.0",
    description:
      "Allows Notion page/database search, reads, comments, and non-destructive block appends across @notionhq/notion-mcp-server (API-*) and hosted mcp.notion.com (notion-*), while blocking deletes, moves, schema edits, trash/archive flags, full-page markdown overwrites, and user-directory email enumeration.",
    target_servers: [
      "notion",
      "notion-mcp-server",
      "@notionhq/notion-mcp-server",
      "mcp.notion.com",
      "notion-mcp",
    ],
    estimated_token_savings_percent: 44,
    rules: [
      {
        id: "notion-docs-default",
        description:
          "Safe Notion knowledge-base access: doc reads + API-post-search + API-query-data-source + safe comments/appends; block deletes, moves, schema edits, trash/archive flags, replace_content, and user PII",
        // Must be "write" because @notionhq/notion-mcp-server annotates POST search/query tools with destructiveHint: true
        max_access: "write",
        denied_tools: [
          // Official @notionhq/notion-mcp-server (v2.6.1) destructive / schema / PII tools
          "API-delete-a-block",
          "API-move-page",
          "API-update-a-data-source",
          "API-create-a-data-source",
          "API-get-user",
          "API-get-users",
          // Hosted mcp.notion.com equivalents
          "notion-move-pages",
          "notion-delete-page",
          "notion-update-database",
          "notion-create-database",
          "notion-get-users",
        ],
        denied_databases: [],
        stepup_tools: [
          "API-post-page",
          "API-update-a-block",
          "notion-create-pages",
          "notion-update-page",
        ],
        require_signed_agent_token: false,
        priority: 100,
        argument_rules: [
          {
            id: "notion-block-page-trash",
            tool_pattern: "API-patch-page|notion-update-page",
            when: [{ path: "in_trash", op: "eq", value: true }],
            action: "deny",
            reason:
              "Trashing Notion pages (in_trash: true) is blocked by policy.",
          },
          {
            id: "notion-block-page-archive",
            tool_pattern: "API-patch-page|notion-update-page",
            when: [{ path: "archived", op: "eq", value: true }],
            action: "deny",
            reason:
              "Archiving Notion pages (archived: true) is blocked by policy.",
          },
          {
            id: "notion-block-block-archive",
            tool_pattern: "API-update-a-block",
            when: [{ path: "archived", op: "eq", value: true }],
            action: "deny",
            reason:
              "Archiving Notion blocks (archived: true) is blocked by policy.",
          },
          {
            id: "notion-block-markdown-full-replace",
            tool_pattern: "API-update-page-markdown|notion-update-page",
            when: [
              {
                path: "type",
                op: "eq",
                value: "replace_content",
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Full-page Markdown replacement (type: replace_content) is blocked by policy. Use targeted update_content or insert_content instead.",
          },
          {
            id: "notion-block-hosted-replace-content",
            tool_pattern: "notion-update-page",
            when: [
              {
                path: "command",
                op: "eq",
                value: "replace_content",
                case_insensitive: true,
              },
            ],
            action: "deny",
            reason:
              "Full-page replacement (command: replace_content) is blocked by policy. Use targeted updates instead.",
          },
        ],
        rate_limits: {
          max_calls_per_minute: 60,
          max_writes_per_hour: 30,
          max_consecutive_denies: 8,
        },
      },
    ],
  },
];

export function listBuiltinPolicyPacks(): readonly PolicyPack[] {
  return BUILTIN_POLICY_PACKS;
}

export function getBuiltinPolicyPack(name: string): PolicyPack | null {
  const normalized = name.trim().toLowerCase();
  return (
    BUILTIN_POLICY_PACKS.find((p) => p.name.toLowerCase() === normalized) ?? null
  );
}

/**
 * Recommends a built-in Policy Pack for a discovered MCP server based on its
 * slug, command/URL, and optional discovered tool names.
 */
export function recommendPolicyPackForServer(params: {
  slug: string;
  endpoint?: string;
  toolNames?: readonly string[];
}): PolicyPack | null {
  const haystack = [
    params.slug,
    params.endpoint ?? "",
    ...(params.toolNames ?? []).slice(0, 30),
  ]
    .join(" ")
    .toLowerCase();

  for (const pack of BUILTIN_POLICY_PACKS) {
    for (const token of pack.target_servers) {
      if (haystack.includes(token.toLowerCase())) {
        return pack;
      }
    }
  }

  if (haystack.includes("sqlite") || haystack.includes("mysql") || haystack.includes("sql")) {
    return getBuiltinPolicyPack("postgres-readonly");
  }

  return null;
}
