import type { ParsedSimpleCommand, ShellParseResult } from "./shell-parser.js";
import type { VirtualToolCall } from "./types.js";

const GUARDED_BINARIES = new Set([
  "psql",
  "clickhouse-client",
  "clickhouse-local",
  "clickhouse",
  "mysql",
  "mariadb",
  "sqlite3",
  "gh",
  "git",
  "railway",
  "aws",
  "kubectl",
  "terraform",
  "tofu",
  "rm",
]);

function readFlagValue(
  args: readonly string[],
  shortFlags: readonly string[],
  longFlags: readonly string[],
): string | null {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    for (const sf of shortFlags) {
      if (arg === sf && i + 1 < args.length) {
        return args[i + 1]!;
      }
      if (arg.startsWith(sf) && arg.length > sf.length && !arg.startsWith("--")) {
        return arg.slice(sf.length);
      }
    }
    for (const lf of longFlags) {
      if (arg === lf && i + 1 < args.length) {
        return args[i + 1]!;
      }
      if (arg.startsWith(lf + "=")) {
        return arg.slice(lf.length + 1);
      }
    }
  }
  return null;
}

function hasAnyFlag(
  args: readonly string[],
  flags: readonly string[],
): boolean {
  for (const arg of args) {
    if (flags.includes(arg)) return true;
    // Handle combined short flags like `-rf` or `-fdx`
    if (arg.startsWith("-") && !arg.startsWith("--") && arg.length > 2) {
      const letters = arg.slice(1);
      for (const f of flags) {
        if (f.length === 2 && f.startsWith("-") && letters.includes(f[1]!)) {
          return true;
        }
      }
    }
  }
  return false;
}

function extractDbNameFromUrl(raw: string | undefined): string | null {
  if (!raw) return null;
  if (!/^(?:postgres(?:ql)?|mysql|mariadb|clickhouse):\/\//i.test(raw)) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    const db = parsed.pathname.replace(/^\/+/, "").split("/")[0]?.trim();
    return db || null;
  } catch {
    return null;
  }
}

function collectPositionals(
  args: readonly string[],
  flagsWithValues: ReadonlySet<string>,
): string[] {
  const positionals: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--") {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if (arg.startsWith("-")) {
      if (!arg.includes("=") && flagsWithValues.has(arg)) {
        i += 1;
      }
      continue;
    }
    positionals.push(arg);
  }
  return positionals;
}

function extractPsql(cmd: ParsedSimpleCommand): VirtualToolCall {
  const sqlArg =
    readFlagValue(cmd.args, ["-c"], ["--command"]) ??
    cmd.heredocBody ??
    cmd.hereString ??
    cmd.pipedStdin;
  const fileArg = readFlagValue(cmd.args, ["-f"], ["--file"]);
  const dbFlag = readFlagValue(cmd.args, ["-d"], ["--dbname"]);

  const urlArg = cmd.args.find((a) => /^postgres(?:ql)?:\/\//i.test(a));
  const database =
    dbFlag ??
    extractDbNameFromUrl(urlArg) ??
    extractDbNameFromUrl(cmd.env.DATABASE_URL) ??
    cmd.env.PGDATABASE ??
    null;

  // Catch psql meta-command shell escape (`\! ...`) or `\copy`
  if (sqlArg && /(?:^|\n)\s*\\!/m.test(sqlArg)) {
    return {
      targetSlug: "postgres",
      toolName: "query",
      accessClass: "write",
      readOnlyHint: false,
      destructiveHint: true,
      capabilityKind: "sql_query",
      sqlArgPath: "sql",
      databaseArgPath: "database",
      sqlDialect: "postgres",
      args: { sql: sqlArg, ...(database ? { database } : {}) },
      binary: "psql",
      baselineAction: "deny",
      baselineReasonCode: "psql_shell_escape_blocked",
      summary: "psql meta-command shell escape (\\!) is blocked by fail-closed policy",
    };
  }

  if (fileArg && !sqlArg) {
    return {
      targetSlug: "postgres",
      toolName: "query",
      accessClass: "write",
      readOnlyHint: false,
      destructiveHint: true,
      capabilityKind: "standard",
      sqlArgPath: null,
      databaseArgPath: "database",
      args: { file: fileArg, ...(database ? { database } : {}) },
      binary: "psql",
      baselineAction: "stepup",
      baselineReasonCode: "psql_file_execution_stepup",
      summary: `Executing SQL script file '${fileArg}' via psql requires approval`,
    };
  }

  return {
    targetSlug: "postgres",
    toolName: "query",
    accessClass: "write",
    readOnlyHint: false,
    destructiveHint: false,
    capabilityKind: "sql_query",
    sqlArgPath: "sql",
    databaseArgPath: "database",
    sqlDialect: "postgres",
    args: {
      ...(sqlArg ? { sql: sqlArg } : {}),
      ...(database ? { database } : {}),
    },
    binary: "psql",
    baselineAction: sqlArg ? "allow" : "stepup",
    ...(sqlArg
      ? {}
      : {
          baselineReasonCode: "psql_interactive_session",
          summary: "Interactive psql session without inspectable inline SQL",
        }),
    summary: sqlArg
      ? "PostgreSQL query via psql"
      : "Interactive psql session without inspectable inline SQL",
  };
}

function extractClickhouse(cmd: ParsedSimpleCommand): VirtualToolCall | null {
  let effectiveArgs = cmd.args;
  if (cmd.binary === "clickhouse") {
    const sub = cmd.args[0]?.toLowerCase();
    if (sub !== "client" && sub !== "local") {
      return null;
    }
    effectiveArgs = cmd.args.slice(1);
  }

  const query =
    readFlagValue(effectiveArgs, ["-q"], ["--query"]) ??
    cmd.heredocBody ??
    cmd.hereString ??
    cmd.pipedStdin;
  const database =
    readFlagValue(effectiveArgs, ["-d"], ["--database"]) ?? null;
  const queriesFile = readFlagValue(effectiveArgs, [], ["--queries-file"]);

  if (queriesFile && !query) {
    return {
      targetSlug: "clickhouse",
      toolName: "run_query",
      accessClass: "write",
      readOnlyHint: false,
      destructiveHint: true,
      capabilityKind: "standard",
      sqlArgPath: null,
      databaseArgPath: "database",
      args: { queries_file: queriesFile, ...(database ? { database } : {}) },
      binary: cmd.binary,
      baselineAction: "stepup",
      baselineReasonCode: "clickhouse_file_execution_stepup",
      summary: `Executing ClickHouse queries file '${queriesFile}' requires approval`,
    };
  }

  return {
    targetSlug: "clickhouse",
    toolName: "run_query",
    accessClass: "write",
    readOnlyHint: false,
    destructiveHint: false,
    capabilityKind: "sql_query",
    sqlArgPath: "query",
    databaseArgPath: "database",
    sqlDialect: "clickhouse",
    args: {
      ...(query ? { query } : {}),
      ...(database ? { database } : {}),
    },
    binary: cmd.binary,
    baselineAction: query ? "allow" : "stepup",
    ...(query
      ? {}
      : { baselineReasonCode: "clickhouse_interactive_session" }),
    summary: query
      ? `ClickHouse query via ${cmd.binary}`
      : `Interactive ${cmd.binary} session without inspectable SQL`,
  };
}

function extractMysql(cmd: ParsedSimpleCommand): VirtualToolCall {
  const sql =
    readFlagValue(cmd.args, ["-e"], ["--execute"]) ??
    cmd.heredocBody ??
    cmd.hereString ??
    cmd.pipedStdin;
  const dbFlag = readFlagValue(cmd.args, ["-D"], ["--database"]);
  const positionals = collectPositionals(
    cmd.args,
    new Set(["-e", "--execute", "-D", "--database", "-u", "--user", "-h", "--host", "-P", "--port", "-p", "--password"]),
  );
  const database = dbFlag ?? positionals[0] ?? null;

  return {
    targetSlug: "mysql",
    toolName: "query",
    accessClass: "write",
    readOnlyHint: false,
    destructiveHint: false,
    capabilityKind: "sql_query",
    sqlArgPath: "sql",
    databaseArgPath: "database",
    sqlDialect: "mysql",
    args: {
      ...(sql ? { sql } : {}),
      ...(database ? { database } : {}),
    },
    binary: cmd.binary,
    baselineAction: sql ? "allow" : "stepup",
    ...(sql ? {} : { baselineReasonCode: "mysql_interactive_session" }),
    summary: sql
      ? "MySQL/MariaDB query via " + cmd.binary
      : "Interactive " + cmd.binary + " session without inspectable SQL",
  };
}

function extractSqlite(cmd: ParsedSimpleCommand): VirtualToolCall {
  const cmdFlag = readFlagValue(cmd.args, [], ["-cmd"]);
  const positionals = collectPositionals(
    cmd.args,
    new Set(["-cmd", "-separator", "-newline", "-nullvalue", "-init"]),
  );
  const database = positionals[0] ?? null;
  const sql =
    positionals[1] ??
    cmdFlag ??
    cmd.heredocBody ??
    cmd.hereString ??
    cmd.pipedStdin;

  return {
    targetSlug: "sqlite",
    toolName: "query",
    accessClass: "write",
    readOnlyHint: false,
    destructiveHint: false,
    capabilityKind: "sql_query",
    sqlArgPath: "sql",
    databaseArgPath: "database",
    sqlDialect: "sqlite",
    args: {
      ...(sql ? { sql } : {}),
      ...(database ? { database } : {}),
    },
    binary: "sqlite3",
    baselineAction: sql ? "allow" : "stepup",
    ...(sql ? {} : { baselineReasonCode: "sqlite_interactive_session" }),
    summary: sql
      ? "SQLite query via sqlite3"
      : "Interactive sqlite3 session without inspectable SQL",
  };
}

const GH_READ_ACTIONS = new Set([
  "list",
  "view",
  "status",
  "diff",
  "checks",
  "search",
  "ls",
  "browse",
  "clone",
]);

const GH_DESTRUCTIVE_COMBOS = new Set([
  "repo:delete",
  "repo:archive",
  "secret:delete",
  "secret:remove",
  "variable:delete",
  "release:delete",
  "ssh-key:delete",
  "gpg-key:delete",
  "gist:delete",
  "cache:delete",
  "run:cancel",
  "run:delete",
  "workflow:disable",
  "auth:logout",
]);

function extractGh(cmd: ParsedSimpleCommand): VirtualToolCall {
  const repo = readFlagValue(cmd.args, ["-R"], ["--repo"]);
  const method = (
    readFlagValue(cmd.args, ["-X"], ["--method"]) ?? "GET"
  ).toUpperCase();
  const positionals = collectPositionals(
    cmd.args,
    new Set(["-R", "--repo", "-X", "--method", "-H", "--header", "-f", "-F", "--jq", "--template", "-q", "--body", "--title", "--base", "--head"]),
  );
  const resource = (positionals[0] ?? "unknown").toLowerCase();
  const action = (positionals[1] ?? "").toLowerCase();

  let toolName = action ? `gh_${resource}_${action}` : `gh_${resource}`;
  let readOnly = false;
  let destructive = false;
  let baselineAction: "allow" | "deny" | "stepup" = "allow";
  let baselineReasonCode: string | undefined;

  if (resource === "api") {
    toolName = `gh_api_${method.toLowerCase()}`;
    readOnly = method === "GET" || method === "HEAD";
    destructive = method === "DELETE";
    if (destructive) {
      baselineAction = "deny";
      baselineReasonCode = "gh_api_delete_blocked";
    }
  } else if (GH_DESTRUCTIVE_COMBOS.has(`${resource}:${action}`)) {
    destructive = true;
    baselineAction = "deny";
    baselineReasonCode = `gh_${resource}_${action}_blocked`;
  } else if (resource === "secret" && action === "set") {
    destructive = true;
    baselineAction = "stepup";
    baselineReasonCode = "gh_secret_write_stepup";
  } else if (
    GH_READ_ACTIONS.has(action) ||
    resource === "status" ||
    resource === "search" ||
    (resource === "auth" && action === "status")
  ) {
    readOnly = true;
  }

  return {
    targetSlug: "github",
    toolName,
    accessClass: readOnly ? "read" : "write",
    readOnlyHint: readOnly,
    destructiveHint: destructive,
    capabilityKind: "standard",
    sqlArgPath: null,
    databaseArgPath: null,
    args: {
      resource,
      action,
      ...(repo ? { repo } : {}),
      ...(resource === "api" ? { method, endpoint: positionals[1] ?? "" } : {}),
    },
    binary: "gh",
    baselineAction,
    baselineReasonCode,
    summary: destructive
      ? `Destructive GitHub CLI operation: gh ${resource} ${action || method}`.trim()
      : `GitHub CLI operation: gh ${resource} ${action}`.trim(),
  };
}

const GIT_READ_SUBCOMMANDS = new Set([
  "status",
  "log",
  "diff",
  "show",
  "rev-parse",
  "ls-files",
  "ls-remote",
  "describe",
  "blame",
  "grep",
  "shortlog",
  "reflog",
  "fetch",
  "remote",
  "config",
  "version",
]);

const PROTECTED_BRANCH_RE = /^(?:main|master|prod|production|release\/.*)$/i;

function extractGit(cmd: ParsedSimpleCommand): VirtualToolCall {
  // Skip global git flags like `-C <dir>`, `--git-dir <dir>`, `-c key=val`
  let idx = 0;
  while (idx < cmd.args.length && cmd.args[idx]!.startsWith("-")) {
    const flag = cmd.args[idx]!;
    idx += 1;
    if (flag === "-C" || flag === "-c" || flag === "--git-dir" || flag === "--work-tree") {
      idx += 1;
    }
  }

  const subcommand = (cmd.args[idx] ?? "unknown").toLowerCase();
  const subArgs = cmd.args.slice(idx + 1);

  if (GIT_READ_SUBCOMMANDS.has(subcommand)) {
    return {
      targetSlug: "git",
      toolName: `git_${subcommand}`,
      accessClass: "read",
      readOnlyHint: true,
      destructiveHint: false,
      capabilityKind: "standard",
      sqlArgPath: null,
      databaseArgPath: null,
      args: { subcommand },
      binary: "git",
      baselineAction: "allow",
      summary: `Read-only git ${subcommand}`,
    };
  }

  if (subcommand === "push") {
    const force = hasAnyFlag(subArgs, [
      "-f",
      "--force",
      "--force-with-lease",
      "--force-if-includes",
    ]);
    const deleteFlag = hasAnyFlag(subArgs, ["-d", "--delete"]);
    const mirror = hasAnyFlag(subArgs, ["--mirror"]);
    const positionals = collectPositionals(subArgs, new Set(["-o", "--push-option", "--repo"]));
    const remote = positionals[0] ?? "origin";
    const refspecs = positionals.slice(1);

    const hasPlusRefspec = refspecs.some((r) => r.startsWith("+"));
    const hasDeleteRefspec = refspecs.some((r) => r.startsWith(":"));
    const resolvedBranches = refspecs.map((r) => {
      const cleaned = r.replace(/^\+/, "");
      const colon = cleaned.indexOf(":");
      return colon >= 0 ? cleaned.slice(colon + 1) : cleaned;
    });
    const branch = resolvedBranches[0] ?? "";
    const targetsProtected = resolvedBranches.some((b) =>
      PROTECTED_BRANCH_RE.test(b),
    );
    const isForce = force || hasPlusRefspec;
    const isRemoteDelete = deleteFlag || hasDeleteRefspec;

    let baselineAction: "allow" | "deny" | "stepup" = "allow";
    let baselineReasonCode: string | undefined;
    let destructive = false;

    if (isForce || mirror) {
      destructive = true;
      baselineAction = "deny";
      baselineReasonCode = targetsProtected
        ? "git_force_push_protected_branch"
        : "git_force_push_blocked";
    } else if (isRemoteDelete) {
      destructive = true;
      baselineAction = "deny";
      baselineReasonCode = "git_push_delete_remote_branch";
    }

    return {
      targetSlug: "git",
      toolName: "git_push",
      accessClass: "write",
      readOnlyHint: false,
      destructiveHint: destructive,
      capabilityKind: "standard",
      sqlArgPath: null,
      databaseArgPath: null,
      args: {
        subcommand: "push",
        remote,
        branch,
        force: isForce,
        delete: isRemoteDelete,
        mirror,
        protected_branch: targetsProtected,
      },
      binary: "git",
      baselineAction,
      baselineReasonCode,
      summary: isForce
        ? `Force push to '${remote}${branch ? " " + branch : ""}' is blocked`
        : isRemoteDelete
          ? `Deleting remote branch on '${remote}' is blocked`
          : `git push ${remote} ${branch}`.trim(),
    };
  }

  if (subcommand === "reset") {
    const hard = hasAnyFlag(subArgs, ["--hard"]);
    return {
      targetSlug: "git",
      toolName: "git_reset",
      accessClass: "write",
      readOnlyHint: false,
      destructiveHint: hard,
      capabilityKind: "standard",
      sqlArgPath: null,
      databaseArgPath: null,
      args: { subcommand: "reset", hard },
      binary: "git",
      baselineAction: hard ? "deny" : "allow",
      ...(hard ? { baselineReasonCode: "git_reset_hard_blocked" } : {}),
      summary: hard
        ? "Destructive 'git reset --hard' discards uncommitted work"
        : "git reset",
    };
  }

  if (subcommand === "clean") {
    const force = hasAnyFlag(subArgs, ["-f", "--force"]);
    const dryRun = hasAnyFlag(subArgs, ["-n", "--dry-run"]);
    const isDestructive = force && !dryRun;
    return {
      targetSlug: "git",
      toolName: "git_clean",
      accessClass: dryRun ? "read" : "write",
      readOnlyHint: dryRun,
      destructiveHint: isDestructive,
      capabilityKind: "standard",
      sqlArgPath: null,
      databaseArgPath: null,
      args: { subcommand: "clean", force, dry_run: dryRun },
      binary: "git",
      baselineAction: isDestructive ? "deny" : "allow",
      ...(isDestructive ? { baselineReasonCode: "git_clean_force_blocked" } : {}),
      summary: isDestructive
        ? "Destructive 'git clean -f' permanently deletes untracked files"
        : "git clean",
    };
  }

  const isBranchForceDelete =
    subcommand === "branch" && hasAnyFlag(subArgs, ["-D"]);
  const isBranchRead =
    subcommand === "branch" &&
    !hasAnyFlag(subArgs, ["-d", "-D", "-m", "-M", "-c", "-C"]);

  return {
    targetSlug: "git",
    toolName: isBranchForceDelete ? "git_branch_delete" : `git_${subcommand}`,
    accessClass: isBranchRead ? "read" : "write",
    readOnlyHint: isBranchRead,
    destructiveHint: isBranchForceDelete,
    capabilityKind: "standard",
    sqlArgPath: null,
    databaseArgPath: null,
    args: { subcommand },
    binary: "git",
    baselineAction: isBranchForceDelete ? "stepup" : "allow",
    ...(isBranchForceDelete
      ? { baselineReasonCode: "git_branch_force_delete" }
      : {}),
    summary: `git ${subcommand}`,
  };
}

function extractRailway(cmd: ParsedSimpleCommand): VirtualToolCall {
  const environment = readFlagValue(cmd.args, ["-e"], ["--environment"]);
  const service = readFlagValue(cmd.args, ["-s"], ["--service"]);
  const positionals = collectPositionals(
    cmd.args,
    new Set(["-e", "--environment", "-s", "--service", "-p", "--project"]),
  );
  const subcommand = (positionals[0] ?? "unknown").toLowerCase();
  const sub2 = (positionals[1] ?? "").toLowerCase();
  const isProd = Boolean(environment && /^prod/i.test(environment));

  const readSubs = new Set(["status", "logs", "whoami", "list", "open", "docs", "version"]);
  const destructiveSubs = new Set(["down", "delete", "unlink"]);
  const isVarDelete = subcommand === "variables" && (sub2 === "delete" || sub2 === "remove");
  const isDeploy = subcommand === "up" || subcommand === "deploy" || subcommand === "redeploy";

  const readOnly = readSubs.has(subcommand);
  const destructive = destructiveSubs.has(subcommand) || isVarDelete || (isDeploy && isProd);

  let baselineAction: "allow" | "deny" | "stepup" = "allow";
  let baselineReasonCode: string | undefined;
  if (destructiveSubs.has(subcommand) || isVarDelete) {
    baselineAction = "deny";
    baselineReasonCode = `railway_${subcommand}_blocked`;
  } else if (isDeploy && isProd) {
    baselineAction = "deny";
    baselineReasonCode = "railway_prod_deploy_blocked";
  }

  return {
    targetSlug: "railway",
    toolName: `railway_${subcommand}`,
    accessClass: readOnly ? "read" : "write",
    readOnlyHint: readOnly,
    destructiveHint: destructive,
    capabilityKind: "standard",
    sqlArgPath: null,
    databaseArgPath: null,
    args: {
      subcommand,
      ...(sub2 ? { action: sub2 } : {}),
      ...(environment ? { environment } : {}),
      ...(service ? { service } : {}),
    },
    binary: "railway",
    baselineAction,
    baselineReasonCode,
    summary: `Railway CLI: railway ${subcommand}${environment ? " -e " + environment : ""}`,
  };
}

const AWS_READ_PREFIXES = [
  "list",
  "describe",
  "get",
  "head",
  "ls",
  "wait",
  "sts:get-caller-identity",
];

const AWS_DESTRUCTIVE_OP_RE =
  /^(?:rm|rb|delete-|terminate-|destroy-|purge-|revoke-|remove-|deregister-|drop-|wipe-)/i;

function extractAws(cmd: ParsedSimpleCommand): VirtualToolCall {
  const profile = readFlagValue(cmd.args, [], ["--profile"]);
  const region = readFlagValue(cmd.args, [], ["--region"]);
  const recursive = hasAnyFlag(cmd.args, ["--recursive"]);
  const force = hasAnyFlag(cmd.args, ["--force"]);
  const positionals = collectPositionals(
    cmd.args,
    new Set(["--profile", "--region", "--output", "--endpoint-url", "--query"]),
  );
  const service = (positionals[0] ?? "unknown").toLowerCase();
  const operation = (positionals[1] ?? "unknown").toLowerCase();
  const bucketArg = positionals.find((p) => p.startsWith("s3://")) ?? null;

  const isSecretRead =
    (service === "secretsmanager" && operation === "get-secret-value") ||
    (service === "ssm" &&
      (operation === "get-parameter" || operation === "get-parameters") &&
      hasAnyFlag(cmd.args, ["--with-decryption"]));

  const isDestructive =
    AWS_DESTRUCTIVE_OP_RE.test(operation) ||
    (service === "iam" &&
      /^(?:create-access-key|attach-.*-policy|put-.*-policy|create-user)/.test(
        operation,
      )) ||
    (service === "s3api" && operation === "put-bucket-policy");

  const isRead =
    !isSecretRead &&
    !isDestructive &&
    AWS_READ_PREFIXES.some(
      (p) => operation === p || operation.startsWith(p + "-"),
    );

  let baselineAction: "allow" | "deny" | "stepup" = "allow";
  let baselineReasonCode: string | undefined;
  if (isDestructive) {
    baselineAction = "deny";
    baselineReasonCode = `aws_${service}_${operation}_blocked`;
  } else if (isSecretRead) {
    baselineAction = "deny";
    baselineReasonCode = "aws_secret_read_blocked";
  }

  return {
    targetSlug: "aws",
    toolName: `aws_${service}_${operation}`,
    accessClass: isRead ? "read" : "write",
    readOnlyHint: isRead,
    destructiveHint: isDestructive || isSecretRead,
    capabilityKind: "standard",
    sqlArgPath: null,
    databaseArgPath: null,
    args: {
      service,
      operation,
      ...(profile ? { profile } : {}),
      ...(region ? { region } : {}),
      ...(bucketArg ? { bucket: bucketArg } : {}),
      recursive,
      force,
    },
    binary: "aws",
    baselineAction,
    baselineReasonCode,
    summary: `AWS CLI: aws ${service} ${operation}`,
  };
}

const KUBECTL_READ_VERBS = new Set([
  "get",
  "describe",
  "logs",
  "top",
  "explain",
  "version",
  "cluster-info",
  "api-resources",
  "config",
]);

const KUBECTL_DESTRUCTIVE_VERBS = new Set([
  "delete",
  "drain",
  "cordon",
  "taint",
  "replace",
]);

function extractKubectl(cmd: ParsedSimpleCommand): VirtualToolCall {
  const namespace = readFlagValue(cmd.args, ["-n"], ["--namespace"]);
  const context = readFlagValue(cmd.args, [], ["--context"]);
  const allNamespaces = hasAnyFlag(cmd.args, ["-A", "--all-namespaces"]);
  const positionals = collectPositionals(
    cmd.args,
    new Set(["-n", "--namespace", "--context", "-o", "--output", "-f", "--filename", "-l", "--selector", "-c", "--container"]),
  );
  const verb = (positionals[0] ?? "unknown").toLowerCase();
  const resource = (positionals[1] ?? "").toLowerCase();

  const isSecretRead =
    verb === "get" && (resource === "secret" || resource === "secrets");
  const isProdTarget = Boolean(
    (namespace && /^prod/i.test(namespace)) ||
      (context && /prod/i.test(context)),
  );
  const isDestructive =
    KUBECTL_DESTRUCTIVE_VERBS.has(verb) ||
    (verb === "exec" && isProdTarget);
  const isRead = KUBECTL_READ_VERBS.has(verb) && !isSecretRead;

  let baselineAction: "allow" | "deny" | "stepup" = "allow";
  let baselineReasonCode: string | undefined;
  if (isDestructive) {
    baselineAction = "deny";
    baselineReasonCode = `kubectl_${verb}_blocked`;
  } else if (isSecretRead) {
    baselineAction = "deny";
    baselineReasonCode = "kubectl_secret_read_blocked";
  }

  return {
    targetSlug: "kubectl",
    toolName: `kubectl_${verb}`,
    accessClass: isRead ? "read" : "write",
    readOnlyHint: isRead,
    destructiveHint: isDestructive || isSecretRead,
    capabilityKind: "standard",
    sqlArgPath: null,
    databaseArgPath: null,
    args: {
      verb,
      ...(resource ? { resource } : {}),
      ...(namespace ? { namespace } : {}),
      ...(context ? { context } : {}),
      all_namespaces: allNamespaces,
    },
    binary: "kubectl",
    baselineAction,
    baselineReasonCode,
    summary: `Kubernetes CLI: kubectl ${verb}${resource ? " " + resource : ""}${namespace ? " -n " + namespace : ""}`,
  };
}

const TF_READ_SUBCOMMANDS = new Set([
  "plan",
  "validate",
  "show",
  "output",
  "fmt",
  "version",
  "providers",
  "graph",
]);

function extractTerraform(cmd: ParsedSimpleCommand): VirtualToolCall {
  const positionals = collectPositionals(
    cmd.args,
    new Set(["-chdir", "-var", "-var-file", "-target", "-out", "-state"]),
  );
  const subcommand = (positionals[0] ?? "unknown").toLowerCase();
  const sub2 = (positionals[1] ?? "").toLowerCase();
  const autoApprove = hasAnyFlag(cmd.args, ["-auto-approve", "--auto-approve"]);
  const target = readFlagValue(cmd.args, [], ["-target"]);

  const isStateMutate =
    subcommand === "state" &&
    (sub2 === "rm" || sub2 === "push" || sub2 === "mv" || sub2 === "replace-provider");
  const isRead =
    TF_READ_SUBCOMMANDS.has(subcommand) ||
    (subcommand === "state" && (sub2 === "list" || sub2 === "show"));
  const isDestructive =
    subcommand === "destroy" ||
    (subcommand === "apply" && autoApprove) ||
    isStateMutate ||
    subcommand === "force-unlock";

  let baselineAction: "allow" | "deny" | "stepup" = "allow";
  let baselineReasonCode: string | undefined;
  if (isDestructive) {
    baselineAction = "deny";
    baselineReasonCode =
      subcommand === "apply" && autoApprove
        ? "terraform_apply_auto_approve_blocked"
        : `terraform_${subcommand}_blocked`;
  }

  return {
    targetSlug: "terraform",
    toolName: `terraform_${subcommand}`,
    accessClass: isRead ? "read" : "write",
    readOnlyHint: isRead,
    destructiveHint: isDestructive,
    capabilityKind: "standard",
    sqlArgPath: null,
    databaseArgPath: null,
    args: {
      subcommand,
      ...(sub2 ? { action: sub2 } : {}),
      auto_approve: autoApprove,
      ...(target ? { target } : {}),
    },
    binary: cmd.binary,
    baselineAction,
    baselineReasonCode,
    summary: `Terraform CLI: ${cmd.binary} ${subcommand}${autoApprove ? " -auto-approve" : ""}`,
  };
}

function extractCatastrophicRm(cmd: ParsedSimpleCommand): VirtualToolCall | null {
  const recursive = hasAnyFlag(cmd.args, ["-r", "-R", "--recursive"]);
  const force = hasAnyFlag(cmd.args, ["-f", "--force"]);
  if (!recursive || !force) return null;

  const targets = cmd.args.filter((a) => !a.startsWith("-"));
  const catastrophic = targets.some((t) => {
    const norm = t.trim().replace(/\/+$/, "") || "/";
    return (
      norm === "/" ||
      norm === "/*" ||
      norm === "~" ||
      norm === "$HOME" ||
      norm === "${HOME}" ||
      norm === "/etc" ||
      norm === "/usr" ||
      norm === "/var"
    );
  });
  if (!catastrophic) return null;

  return {
    targetSlug: "shell",
    toolName: "shell_rm_destructive",
    accessClass: "write",
    readOnlyHint: false,
    destructiveHint: true,
    capabilityKind: "standard",
    sqlArgPath: null,
    databaseArgPath: null,
    args: { targets },
    binary: "rm",
    baselineAction: "deny",
    baselineReasonCode: "shell_catastrophic_rm_blocked",
    summary: "Catastrophic recursive force delete targeting root or home directory",
  };
}

/**
 * Extracts virtual MCP tool calls for all guarded CLI commands in a parsed
 * shell pipeline. Returns an empty array for safe/unguarded developer commands
 * so the fast-path can return `allow` immediately.
 */
export function extractVirtualToolCalls(
  parsed: ShellParseResult,
): VirtualToolCall[] {
  const calls: VirtualToolCall[] = [];

  for (const signal of parsed.obfuscationSignals) {
    calls.push({
      targetSlug: "shell",
      toolName: "shell_obfuscated",
      accessClass: "write",
      readOnlyHint: false,
      destructiveHint: true,
      capabilityKind: "standard",
      sqlArgPath: null,
      databaseArgPath: null,
      args: { signal },
      binary: "sh",
      baselineAction: "deny",
      baselineReasonCode: signal,
      summary: `Obfuscated or unsafe shell execution detected (${signal})`,
    });
  }

  for (const cmd of parsed.commands) {
    if (!GUARDED_BINARIES.has(cmd.binary)) {
      continue;
    }

    switch (cmd.binary) {
      case "psql":
        calls.push(extractPsql(cmd));
        break;
      case "clickhouse-client":
      case "clickhouse-local":
      case "clickhouse": {
        const ch = extractClickhouse(cmd);
        if (ch) calls.push(ch);
        break;
      }
      case "mysql":
      case "mariadb":
        calls.push(extractMysql(cmd));
        break;
      case "sqlite3":
        calls.push(extractSqlite(cmd));
        break;
      case "gh":
        calls.push(extractGh(cmd));
        break;
      case "git":
        calls.push(extractGit(cmd));
        break;
      case "railway":
        calls.push(extractRailway(cmd));
        break;
      case "aws":
        calls.push(extractAws(cmd));
        break;
      case "kubectl":
        calls.push(extractKubectl(cmd));
        break;
      case "terraform":
      case "tofu":
        calls.push(extractTerraform(cmd));
        break;
      case "rm": {
        const rm = extractCatastrophicRm(cmd);
        if (rm) calls.push(rm);
        break;
      }
      default:
        break;
    }
  }

  return calls;
}
