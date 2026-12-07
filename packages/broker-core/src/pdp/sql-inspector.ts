/**
 * Pure-TS fail-closed SQL lexer, statement classifier, and database/table
 * object extractor. Zero native, WASM, Node, or DOM dependencies.
 */
import type { SqlDialect, SqlInspectionClass } from "@agentregistrar/shared";
import { globMatch } from "./glob";

export interface SqlTableRef {
  database: string | null;
  schema: string | null;
  table: string;
  fqn: string;
}

export interface SqlInspectionResult {
  statement_class: SqlInspectionClass;
  referenced_databases: string[];
  referenced_tables: string[];
  tables: SqlTableRef[];
  referenced_columns: string[];
  has_wildcard_select: boolean;
  has_where_clause: boolean;
  has_limit_clause: boolean;
  has_write_without_where: boolean;
  has_select_without_limit: boolean;
  dialect: SqlDialect;
  ambiguous_reason?: string;
}

export interface InspectSqlOptions {
  defaultDatabase?: string | null;
  dialect?: SqlDialect;
}

type TokenKind =
  | "word"
  | "quoted_ident"
  | "string"
  | "number"
  | "punct"
  | "comment";

interface SqlToken {
  kind: TokenKind;
  value: string;
  upper: string;
}

const ALWAYS_DDL_DESTRUCTIVE = new Set([
  "DROP",
  "TRUNCATE",
  "ALTER",
  "DELETE",
  "GRANT",
  "REVOKE",
  "COPY",
  "ATTACH",
  "DETACH",
  "CREATE",
  "VACUUM",
  "RENAME",
  "LOCK",
  "UNLOCK",
  "EXECUTE",
  "EXEC",
  "CALL",
  "PREPARE",
  "DEALLOCATE",
  "LOAD",
  "OUTFILE",
  "DUMPFILE",
  "PRAGMA",
]);

/**
 * Statement-leading DDL / admin commands (e.g. ClickHouse `EXCHANGE TABLES`,
 * `SYSTEM RELOAD ...`, `KILL QUERY`, `OPTIMIZE TABLE`). Checked only at the
 * statement leader so identifiers like `system.tables` or column `exchange`
 * inside `SELECT` queries are not misclassified as `ddl_destructive`.
 */
const LEADING_DDL_DESTRUCTIVE = new Set([
  "EXCHANGE",
  "SYSTEM",
  "KILL",
  "OPTIMIZE",
]);

const WRITE_KEYWORDS = new Set(["INSERT", "UPDATE", "MERGE", "UPSERT"]);

const READ_ONLY_LEADERS = new Set([
  "SELECT",
  "WITH",
  "EXPLAIN",
  "SHOW",
  "DESCRIBE",
  "DESC",
  "VALUES",
  "TABLE",
]);

const DANGEROUS_BARE_WORDS = new Set([
  "PG_READ_FILE",
  "PG_READ_BINARY_FILE",
  "PG_LS_DIR",
  "PG_STAT_FILE",
  "LO_IMPORT",
  "LO_EXPORT",
  "LO_GET",
  "LO_PUT",
  "DBLINK",
  "DBLINK_EXEC",
  "DBLINK_CONNECT",
  "XP_CMDSHELL",
  "LOAD_FILE",
  "QUERY_TO_XML",
  "POSTGRES_FDW_HANDLER",
]);

const DANGEROUS_CALL_WORDS = new Set([
  "FILE",
  "FILECLUSTER",
  "URL",
  "URLCLUSTER",
  "REMOTE",
  "REMOTESECURE",
  "S3",
  "S3CLUSTER",
  "HDFS",
  "HDFSCLUSTER",
  "GCS",
  "GCSCLUSTER",
  "AZUREBLOBSTORAGE",
  "AZUREBLOBSTORAGECLUSTER",
  "CLUSTERALLREPLICAS",
  "EXECUTABLE",
  "EXECUTABLEPOOL",
  "MONGODB",
  "REDIS",
  "SQLITE",
  "ICEBERG",
  "ICEBERGS3",
  "ICEBERGS3CLUSTER",
  "ICEBERGCLUSTER",
  "ICEBERGAZURE",
  "ICEBERGAZURECLUSTER",
  "ICEBERGLOCAL",
  "ICEBERGHDFS",
  "ICEBERGHDFSCLUSTER",
  "DELTALAKE",
  "DELTALAKES3",
  "DELTALAKES3CLUSTER",
  "DELTALAKECLUSTER",
  "DELTALAKEAZURE",
  "DELTALAKEAZURECLUSTER",
  "DELTALAKELOCAL",
  "HUDI",
  "HUDICLUSTER",
  "PAIMON",
  "PAIMONCLUSTER",
  "HTTP_GET",
  "HTTP_POST",
]);

const CLICKHOUSE_EXTERNAL_TABLE_FUNCTIONS = new Set([
  "MYSQL",
  "POSTGRESQL",
  "JDBC",
  "ODBC",
  "CLUSTER",
  "INPUT",
]);

const SQL_KEYWORDS = new Set([
  "SELECT",
  "DISTINCT",
  "ALL",
  "FROM",
  "WHERE",
  "PREWHERE",
  "AND",
  "OR",
  "NOT",
  "IN",
  "IS",
  "NULL",
  "TRUE",
  "FALSE",
  "AS",
  "ON",
  "USING",
  "JOIN",
  "INNER",
  "LEFT",
  "RIGHT",
  "FULL",
  "OUTER",
  "CROSS",
  "NATURAL",
  "STRAIGHT_JOIN",
  "LATERAL",
  "ONLY",
  "GROUP",
  "BY",
  "ORDER",
  "ASC",
  "DESC",
  "NULLS",
  "FIRST",
  "LAST",
  "HAVING",
  "LIMIT",
  "OFFSET",
  "FETCH",
  "NEXT",
  "ROW",
  "ROWS",
  "FOR",
  "SHARE",
  "NOWAIT",
  "SKIP",
  "LOCKED",
  "UNION",
  "INTERSECT",
  "EXCEPT",
  "WITH",
  "RECURSIVE",
  "MATERIALIZED",
  "INSERT",
  "INTO",
  "VALUES",
  "DEFAULT",
  "UPDATE",
  "SET",
  "DELETE",
  "MERGE",
  "UPSERT",
  "REPLACE",
  "RETURNING",
  "CONFLICT",
  "DO",
  "NOTHING",
  "DUPLICATE",
  "KEY",
  "CASE",
  "WHEN",
  "THEN",
  "ELSE",
  "END",
  "CAST",
  "BETWEEN",
  "LIKE",
  "ILIKE",
  "SIMILAR",
  "TO",
  "EXISTS",
  "ANY",
  "SOME",
  "OVER",
  "PARTITION",
  "WINDOW",
  "FILTER",
  "WITHIN",
  "QUALIFY",
  "SETTINGS",
  "FORMAT",
  "EXPLAIN",
  "ANALYZE",
  "ANALYSE",
  "VERBOSE",
  "COSTS",
  "BUFFERS",
  "TIMING",
  "SHOW",
  "TABLES",
  "COLUMNS",
  "DATABASES",
  "DESCRIBE",
  "TABLE",
  "CREATE",
  "ALTER",
  "DROP",
  "TRUNCATE",
  "GRANT",
  "REVOKE",
  "COPY",
  "ATTACH",
  "DETACH",
  "PRAGMA",
  "VACUUM",
  "RENAME",
  "LOCK",
  "UNLOCK",
  "EXECUTE",
  "EXEC",
  "CALL",
  "PREPARE",
  "DEALLOCATE",
  "LOAD",
  "OUTFILE",
  "DUMPFILE",
  "IF",
  "FUNCTION",
  "DATABASE",
  "SCHEMA",
  "INDEX",
  "VIEW",
  "TRIGGER",
  "ROLE",
  "SESSION",
  "CURRENT_TIMESTAMP",
  "CURRENT_DATE",
  "CURRENT_TIME",
  "CURRENT_USER",
  "INTERVAL",
  "ARRAY",
  "ESCAPE",
  "COLLATE",
  "PRIMARY",
  "FOREIGN",
  "REFERENCES",
  "CASCADE",
  "RESTRICT",
  "CHECK",
  "CONSTRAINT",
  "UNIQUE",
  "BEGIN",
  "COMMIT",
  "ROLLBACK",
  "TRANSACTION",
  "SAVEPOINT",
]);

const FROM_CLAUSE_STOPPERS = new Set([
  "WHERE",
  "JOIN",
  "INNER",
  "LEFT",
  "RIGHT",
  "FULL",
  "CROSS",
  "NATURAL",
  "STRAIGHT_JOIN",
  "ON",
  "USING",
  "GROUP",
  "ORDER",
  "HAVING",
  "LIMIT",
  "OFFSET",
  "FETCH",
  "FOR",
  "UNION",
  "INTERSECT",
  "EXCEPT",
  "WINDOW",
  "SET",
  "VALUES",
  "RETURNING",
  "INTO",
  "QUALIFY",
  "PREWHERE",
  "SETTINGS",
  "FORMAT",
]);

const NON_TABLE_FROM_FUNCTIONS = new Set([
  "EXTRACT",
  "TRIM",
  "SUBSTRING",
  "OVERLAY",
  "POSITION",
]);

function isWordStart(ch: string): boolean {
  return (
    (ch >= "A" && ch <= "Z") ||
    (ch >= "a" && ch <= "z") ||
    ch === "_"
  );
}

function isWordCont(ch: string): boolean {
  return isWordStart(ch) || (ch >= "0" && ch <= "9") || ch === "$";
}

function isDigit(ch: string): boolean {
  return ch >= "0" && ch <= "9";
}

function isWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
}

function parseDollarTag(sql: string, startIdx: number): string | null {
  if (sql[startIdx] !== "$") {
    return null;
  }
  let idx = startIdx + 1;
  if (sql[idx] === "$") {
    return "$$";
  }
  if (idx >= sql.length || !isWordStart(sql[idx]!)) {
    return null;
  }
  while (idx < sql.length && (isWordStart(sql[idx]!) || isDigit(sql[idx]!))) {
    idx += 1;
  }
  if (sql[idx] === "$") {
    return sql.slice(startIdx, idx + 1);
  }
  return null;
}

type TokenizeResult =
  | { ok: true; tokens: SqlToken[] }
  | { ok: false; reason: string };

function tokenizeSql(sql: string, dialect: SqlDialect): TokenizeResult {
  const tokens: SqlToken[] = [];
  let i = 0;
  const len = sql.length;

  const allowHashLineComment = dialect === "auto" || dialect === "mysql";
  const allowPostgresEscapeString = dialect === "auto" || dialect === "postgres";
  const allowDollarQuote = dialect === "auto" || dialect === "postgres";
  const allowBackslashStringEscape =
    dialect === "mysql" || dialect === "clickhouse";

  while (i < len) {
    const ch = sql[i]!;

    if (isWhitespace(ch)) {
      i += 1;
      continue;
    }

    // Line comment: `-- ...`
    if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      const end = nl === -1 ? len : nl + 1;
      tokens.push({ kind: "comment", value: sql.slice(i, end), upper: "" });
      i = end;
      continue;
    }

    // MySQL `#` line comment (exclude Postgres JSON operators `#>`, `#>>`, `#-`)
    if (
      allowHashLineComment &&
      ch === "#" &&
      sql[i + 1] !== ">" &&
      sql[i + 1] !== "-"
    ) {
      const nl = sql.indexOf("\n", i + 1);
      const end = nl === -1 ? len : nl + 1;
      tokens.push({ kind: "comment", value: sql.slice(i, end), upper: "" });
      i = end;
      continue;
    }

    // Block comment `/* ... */` (reject MySQL `/*!...*/`, nested `/*`, unclosed)
    if (ch === "/" && sql[i + 1] === "*") {
      if (sql[i + 2] === "!") {
        return { ok: false, reason: "mysql_executable_comment" };
      }
      const closeIdx = sql.indexOf("*/", i + 2);
      if (closeIdx === -1) {
        return { ok: false, reason: "unclosed_comment" };
      }
      const body = sql.slice(i + 2, closeIdx);
      if (body.includes("/*")) {
        return { ok: false, reason: "nested_block_comment" };
      }
      tokens.push({
        kind: "comment",
        value: sql.slice(i, closeIdx + 2),
        upper: "",
      });
      i = closeIdx + 2;
      continue;
    }

    // Postgres E'...' escape string literal
    if (
      allowPostgresEscapeString &&
      (ch === "E" || ch === "e") &&
      sql[i + 1] === "'"
    ) {
      let j = i + 2;
      let closed = false;
      while (j < len) {
        const c = sql[j]!;
        if (c === "\\") {
          j += 2;
          continue;
        }
        if (c === "'") {
          if (sql[j + 1] === "'") {
            j += 2;
            continue;
          }
          closed = true;
          j += 1;
          break;
        }
        j += 1;
      }
      if (!closed) {
        return { ok: false, reason: "unclosed_string" };
      }
      tokens.push({ kind: "string", value: sql.slice(i, j), upper: "" });
      i = j;
      continue;
    }

    // Single-quoted string literal
    if (ch === "'") {
      let j = i + 1;
      let closed = false;
      while (j < len) {
        const c = sql[j]!;
        if (c === "\\") {
          if (allowBackslashStringEscape) {
            j += 2;
            continue;
          }
          if (dialect === "auto" && sql[j + 1] === "'") {
            return { ok: false, reason: "ambiguous_backslash_escape" };
          }
        }
        if (c === "'") {
          if (sql[j + 1] === "'") {
            j += 2;
            continue;
          }
          closed = true;
          j += 1;
          break;
        }
        j += 1;
      }
      if (!closed) {
        return { ok: false, reason: "unclosed_string" };
      }
      tokens.push({ kind: "string", value: sql.slice(i, j), upper: "" });
      i = j;
      continue;
    }

    // Quoted identifiers: `"..."`, `` `...` ``, `[...]`
    if (ch === '"' || ch === "`" || ch === "[") {
      const closeChar = ch === "[" ? "]" : ch;
      let j = i + 1;
      let out = "";
      let closed = false;
      while (j < len) {
        const c = sql[j]!;
        if (c === closeChar) {
          if (sql[j + 1] === closeChar) {
            out += closeChar;
            j += 2;
            continue;
          }
          closed = true;
          j += 1;
          break;
        }
        out += c;
        j += 1;
      }
      if (!closed) {
        return { ok: false, reason: "unclosed_identifier" };
      }
      tokens.push({
        kind: "quoted_ident",
        value: out,
        upper: out.toUpperCase(),
      });
      i = j;
      continue;
    }

    // Postgres dollar-quoted string (`$$...$$` or `$tag$...$tag$`)
    if (ch === "$") {
      const tag = parseDollarTag(sql, i);
      if (tag) {
        if (!allowDollarQuote) {
          return { ok: false, reason: "unsupported_dollar_quote" };
        }
        const closeIdx = sql.indexOf(tag, i + tag.length);
        if (closeIdx === -1) {
          return { ok: false, reason: "unclosed_dollar_quote" };
        }
        const end = closeIdx + tag.length;
        tokens.push({ kind: "string", value: sql.slice(i, end), upper: "" });
        i = end;
        continue;
      }
    }

    // Numeric literal
    if (isDigit(ch)) {
      let j = i + 1;
      while (
        j < len &&
        (isDigit(sql[j]!) ||
          sql[j] === "." ||
          sql[j] === "x" ||
          sql[j] === "X" ||
          (sql[j]! >= "a" && sql[j]! <= "f") ||
          (sql[j]! >= "A" && sql[j]! <= "F"))
      ) {
        j += 1;
      }
      tokens.push({ kind: "number", value: sql.slice(i, j), upper: "" });
      i = j;
      continue;
    }

    // Unquoted identifier or keyword
    if (isWordStart(ch)) {
      let j = i + 1;
      while (j < len && isWordCont(sql[j]!)) {
        j += 1;
      }
      const value = sql.slice(i, j);
      tokens.push({ kind: "word", value, upper: value.toUpperCase() });
      i = j;
      continue;
    }

    // Punctuation / operators
    tokens.push({ kind: "punct", value: ch, upper: ch });
    i += 1;
  }

  return { ok: true, tokens };
}

function isIdentToken(tok: SqlToken | undefined): tok is SqlToken {
  return tok !== undefined && (tok.kind === "word" || tok.kind === "quoted_ident");
}

function skipBalancedParens(tokens: readonly SqlToken[], openIdx: number): number {
  if (tokens[openIdx]?.value !== "(") {
    return openIdx;
  }
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i += 1) {
    if (tokens[i]?.value === "(") {
      depth += 1;
    } else if (tokens[i]?.value === ")") {
      depth -= 1;
      if (depth === 0) {
        return i + 1;
      }
    }
  }
  return tokens.length;
}

function collectCteNames(tokens: readonly SqlToken[]): Set<string> {
  const cteNames = new Set<string>();

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok?.kind !== "word" || tok.upper !== "WITH") {
      continue;
    }
    let idx = i + 1;
    if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "RECURSIVE") {
      idx += 1;
    }

    while (idx < tokens.length) {
      const nameTok = tokens[idx];
      if (!isIdentToken(nameTok)) {
        break;
      }
      const candidateName = nameTok.value.toLowerCase();
      idx += 1;

      // Optional CTE column list: `cte_name(col1, col2)`
      if (tokens[idx]?.value === "(") {
        idx = skipBalancedParens(tokens, idx);
      }

      if (tokens[idx]?.kind !== "word" || tokens[idx]?.upper !== "AS") {
        break;
      }
      idx += 1;

      // Optional Postgres `[NOT] MATERIALIZED`
      if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "NOT") {
        idx += 1;
      }
      if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "MATERIALIZED") {
        idx += 1;
      }

      if (tokens[idx]?.value !== "(") {
        break;
      }

      cteNames.add(candidateName);
      idx = skipBalancedParens(tokens, idx);

      if (tokens[idx]?.value === ",") {
        idx += 1;
        continue;
      }
      break;
    }
  }

  return cteNames;
}

interface ParsedQualifiedIdent {
  parts: string[];
  nextIdx: number;
}

function parseQualifiedIdent(
  tokens: readonly SqlToken[],
  startIdx: number,
): ParsedQualifiedIdent | null {
  const first = tokens[startIdx];
  if (!isIdentToken(first)) {
    return null;
  }
  const parts = [first.value.toLowerCase()];
  let idx = startIdx + 1;

  while (tokens[idx]?.value === "." && isIdentToken(tokens[idx + 1])) {
    parts.push(tokens[idx + 1]!.value.toLowerCase());
    idx += 2;
    if (parts.length >= 3) {
      break;
    }
  }

  return { parts, nextIdx: idx };
}

function buildTableRef(
  parts: readonly string[],
  defaultDatabase: string | null,
): SqlTableRef | null {
  if (parts.length === 1) {
    const table = parts[0]!;
    if (defaultDatabase) {
      return {
        database: defaultDatabase,
        schema: null,
        table,
        fqn: `${defaultDatabase}.${table}`,
      };
    }
    return {
      database: null,
      schema: null,
      table,
      fqn: table,
    };
  }

  if (parts.length === 2) {
    const first = parts[0]!;
    const table = parts[1]!;
    if (defaultDatabase) {
      const fqn =
        first === defaultDatabase
          ? `${defaultDatabase}.${table}`
          : `${defaultDatabase}.${first}.${table}`;
      return {
        database: defaultDatabase,
        schema: first,
        table,
        fqn,
      };
    }
    return {
      database: first,
      schema: first,
      table,
      fqn: `${first}.${table}`,
    };
  }

  const database = parts[0]!;
  const schema = parts[1]!;
  const table = parts[2]!;
  return {
    database,
    schema,
    table,
    fqn: `${database}.${schema}.${table}`,
  };
}

function extractPhysicalTables(
  tokens: readonly SqlToken[],
  cteNames: ReadonlySet<string>,
  defaultDatabase: string | null,
): { tables: SqlTableRef[]; extraDatabases: string[] } {
  const refsByFqn = new Map<string, SqlTableRef>();
  const extraDatabases = new Set<string>();

  const recordParts = (parts: readonly string[]) => {
    if (parts.length === 1 && cteNames.has(parts[0]!)) {
      return;
    }
    const ref = buildTableRef(parts, defaultDatabase);
    if (ref && !refsByFqn.has(ref.fqn)) {
      refsByFqn.set(ref.fqn, ref);
    }
  };

  // Track parenthesis stack to distinguish `EXTRACT(... FROM col)` from subqueries.
  const parenFunctionStack: boolean[] = [];

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;

    if (tok.value === "(") {
      const prev = tokens[i - 1];
      const isNonTableFunc =
        prev?.kind === "word" && NON_TABLE_FROM_FUNCTIONS.has(prev.upper);
      parenFunctionStack.push(isNonTableFunc);
      continue;
    }
    if (tok.value === ")") {
      parenFunctionStack.pop();
      continue;
    }

    if (tok.kind !== "word") {
      continue;
    }

    const upper = tok.upper;

    // `SHOW TABLES [FROM|IN db]` / `SHOW COLUMNS FROM tbl [FROM|IN db]`
    if (upper === "SHOW") {
      const next = tokens[i + 1];
      if (next?.kind === "word" && next.upper === "TABLES") {
        const prep = tokens[i + 2];
        if (
          prep?.kind === "word" &&
          (prep.upper === "FROM" || prep.upper === "IN") &&
          isIdentToken(tokens[i + 3])
        ) {
          extraDatabases.add(tokens[i + 3]!.value.toLowerCase());
        }
      } else if (next?.kind === "word" && next.upper === "COLUMNS") {
        if (tokens[i + 2]?.kind === "word" && tokens[i + 2]?.upper === "FROM") {
          const parsed = parseQualifiedIdent(tokens, i + 3);
          if (parsed) {
            recordParts(parsed.parts);
            const maybeIn = tokens[parsed.nextIdx];
            if (
              maybeIn?.kind === "word" &&
              (maybeIn.upper === "FROM" || maybeIn.upper === "IN") &&
              isIdentToken(tokens[parsed.nextIdx + 1])
            ) {
              extraDatabases.add(
                tokens[parsed.nextIdx + 1]!.value.toLowerCase(),
              );
            }
          }
        }
      }
      continue;
    }

    // `DESCRIBE tbl` / `DESC tbl` only at leading position
    if ((upper === "DESCRIBE" || upper === "DESC") && i === 0) {
      const parsed = parseQualifiedIdent(tokens, i + 1);
      if (parsed) {
        recordParts(parsed.parts);
      }
      continue;
    }

    // `FROM` (outside `EXTRACT`/`TRIM`/`SUBSTRING`/`POSITION` function parens)
    if (upper === "FROM") {
      const inNonTableFunc =
        parenFunctionStack[parenFunctionStack.length - 1] === true;
      if (inNonTableFunc) {
        continue;
      }

      let idx = i + 1;
      while (idx < tokens.length) {
        if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "LATERAL") {
          idx += 1;
        }
        if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "ONLY") {
          idx += 1;
        }
        if (tokens[idx]?.value === "(") {
          break;
        }
        const parsed = parseQualifiedIdent(tokens, idx);
        if (!parsed) {
          break;
        }
        // Skip table-valued function calls like `generate_series(1, 10)`
        if (tokens[parsed.nextIdx]?.value === "(") {
          idx = skipBalancedParens(tokens, parsed.nextIdx);
        } else {
          recordParts(parsed.parts);
          idx = parsed.nextIdx;
        }

        // Skip optional alias `[AS] alias [(col1, ...)]`
        if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "AS") {
          idx += 1;
        }
        if (
          isIdentToken(tokens[idx]) &&
          !FROM_CLAUSE_STOPPERS.has(tokens[idx]!.upper)
        ) {
          idx += 1;
          if (tokens[idx]?.value === "(") {
            idx = skipBalancedParens(tokens, idx);
          }
        }

        if (tokens[idx]?.value === ",") {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }

    // `JOIN tbl`
    if (upper === "JOIN") {
      let idx = i + 1;
      if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "LATERAL") {
        idx += 1;
      }
      if (tokens[idx]?.value !== "(") {
        const parsed = parseQualifiedIdent(tokens, idx);
        if (parsed && tokens[parsed.nextIdx]?.value !== "(") {
          recordParts(parsed.parts);
        }
      }
      continue;
    }

    // `INTO tbl` (`INSERT INTO`, `MERGE INTO`, `REPLACE INTO`, `SELECT ... INTO`)
    if (upper === "INTO") {
      const parsed = parseQualifiedIdent(tokens, i + 1);
      if (parsed && tokens[parsed.nextIdx]?.value !== "(") {
        // Ignore `INTO OUTFILE` / `INTO DUMPFILE` / ClickHouse `INTO FUNCTION`
        const firstUpper = parsed.parts[0]?.toUpperCase();
        if (
          firstUpper !== "OUTFILE" &&
          firstUpper !== "DUMPFILE" &&
          firstUpper !== "FUNCTION"
        ) {
          recordParts(parsed.parts);
        }
      }
      continue;
    }

    // `UPDATE tbl` (skip `ON CONFLICT ... DO UPDATE SET` / `ON DUPLICATE KEY UPDATE`)
    if (upper === "UPDATE") {
      const prev = tokens[i - 1];
      if (
        prev?.kind === "word" &&
        (prev.upper === "DO" || prev.upper === "KEY")
      ) {
        continue;
      }
      let idx = i + 1;
      if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "ONLY") {
        idx += 1;
      }
      const parsed = parseQualifiedIdent(tokens, idx);
      if (parsed) {
        recordParts(parsed.parts);
      }
      continue;
    }

    // `TABLE tbl` (`TRUNCATE [TABLE]`, `ALTER TABLE`, `DROP TABLE`, `CREATE TABLE`, `LOCK TABLE`, standalone `TABLE`)
    if (
      upper === "TABLE" ||
      upper === "TRUNCATE" ||
      upper === "COPY"
    ) {
      let idx = i + 1;
      if (upper === "TRUNCATE" && tokens[idx]?.kind === "word" && tokens[idx]?.upper === "TABLE") {
        idx += 1;
      }
      if (
        tokens[idx]?.kind === "word" &&
        tokens[idx]?.upper === "IF" &&
        tokens[idx + 1]?.kind === "word" &&
        (tokens[idx + 1]?.upper === "EXISTS" ||
          (tokens[idx + 1]?.upper === "NOT" && tokens[idx + 2]?.upper === "EXISTS"))
      ) {
        idx += tokens[idx + 1]?.upper === "NOT" ? 3 : 2;
      }
      if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "ONLY") {
        idx += 1;
      }
      const parsed = parseQualifiedIdent(tokens, idx);
      if (parsed) {
        recordParts(parsed.parts);
      }
      continue;
    }
  }

  return {
    tables: Array.from(refsByFqn.values()),
    extraDatabases: Array.from(extraDatabases),
  };
}

function findLeadingWordToken(tokens: readonly SqlToken[]): {
  token: SqlToken | null;
  index: number;
} {
  let idx = 0;
  while (tokens[idx]?.value === "(") {
    idx += 1;
  }
  const tok = tokens[idx] ?? null;
  return { token: tok, index: idx };
}

function classifyTokens(
  tokens: readonly SqlToken[],
  dialect: SqlDialect,
): {
  statementClass: SqlInspectionClass;
  ambiguousReason?: string;
} {
  const { token: leader, index: leaderIdx } = findLeadingWordToken(tokens);
  const leaderUpper = leader?.kind === "word" ? leader.upper : "";

  let hasWrite = false;
  let hasDdlDestructive = false;
  let hasDangerous = false;
  let dangerousReason: string | undefined;
  let hasSelectOrValues = false;

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok.kind !== "word") {
      continue;
    }
    const upper = tok.upper;

    if (upper === "SELECT" || upper === "VALUES" || upper === "TABLE") {
      hasSelectOrValues = true;
    }

    if (DANGEROUS_BARE_WORDS.has(upper)) {
      hasDangerous = true;
      dangerousReason = "dangerous_sql_function";
    }
    if (DANGEROUS_CALL_WORDS.has(upper) && tokens[i + 1]?.value === "(") {
      hasDangerous = true;
      dangerousReason = "dangerous_sql_function";
    }
    if (
      CLICKHOUSE_EXTERNAL_TABLE_FUNCTIONS.has(upper) &&
      tokens[i + 1]?.value === "("
    ) {
      const prevUpper =
        tokens[i - 1]?.kind === "word" ? tokens[i - 1]!.upper : "";
      if (
        dialect === "clickhouse" ||
        prevUpper === "FROM" ||
        prevUpper === "JOIN" ||
        prevUpper === "FUNCTION" ||
        prevUpper === "TABLE" ||
        prevUpper === "DESCRIBE" ||
        prevUpper === "DESC"
      ) {
        hasDangerous = true;
        dangerousReason = "clickhouse_external_table_function";
      }
    }

    // ClickHouse `INSERT INTO FUNCTION ...` external sink write
    if (
      upper === "INTO" &&
      tokens[i + 1]?.kind === "word" &&
      tokens[i + 1]?.upper === "FUNCTION"
    ) {
      hasDangerous = true;
      dangerousReason = "clickhouse_insert_into_function";
    }

    if (ALWAYS_DDL_DESTRUCTIVE.has(upper)) {
      hasDdlDestructive = true;
    }

    if (LEADING_DDL_DESTRUCTIVE.has(upper) && i === leaderIdx) {
      hasDdlDestructive = true;
    }

    if (upper === "DO" && i === leaderIdx) {
      hasDdlDestructive = true;
    }

    if (upper === "SET" && i === leaderIdx) {
      const nextUpper = tokens[i + 1]?.kind === "word" ? tokens[i + 1]!.upper : "";
      if (nextUpper === "ROLE" || nextUpper === "SESSION") {
        hasDdlDestructive = true;
      } else {
        return { statementClass: "ambiguous", ambiguousReason: "session_mutation_statement" };
      }
    }

    if (upper === "REPLACE") {
      // `REPLACE(str, from, to)` is a harmless string function; `REPLACE INTO` or leading `REPLACE` is a write.
      if (tokens[i + 1]?.value !== "(") {
        hasWrite = true;
      }
    }

    if (WRITE_KEYWORDS.has(upper)) {
      hasWrite = true;
    }

    // `SELECT ... INTO tbl` creates/writes a table
    if (
      upper === "INTO" &&
      (leaderUpper === "SELECT" || leaderUpper === "WITH" || leaderUpper === "EXPLAIN")
    ) {
      hasWrite = true;
    }
  }

  if (hasDdlDestructive) {
    return { statementClass: "ddl_destructive" };
  }
  if (hasDangerous) {
    return {
      statementClass: "ambiguous",
      ambiguousReason: dangerousReason ?? "dangerous_sql_function",
    };
  }
  if (hasWrite) {
    return { statementClass: "write" };
  }

  if (leader?.kind === "word" && READ_ONLY_LEADERS.has(leaderUpper)) {
    if (leaderUpper === "WITH" && !hasSelectOrValues) {
      return { statementClass: "ambiguous", ambiguousReason: "with_without_select" };
    }
    return { statementClass: "read_only" };
  }

  return { statementClass: "ambiguous", ambiguousReason: "unrecognized_statement" };
}

const WHERE_END_STOPPERS = new Set([
  "RETURNING",
  "UNION",
  "INTERSECT",
  "EXCEPT",
  "ORDER",
  "GROUP",
  "HAVING",
  "LIMIT",
  "OFFSET",
  "FETCH",
  "FORMAT",
  "SETTINGS",
]);

function analyzeWriteWhereClauses(tokens: readonly SqlToken[]): {
  hasWhereClause: boolean;
  hasWriteWithoutWhere: boolean;
} {
  let hasAnyWhere = false;
  let hasWriteWithoutWhere = false;

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok.kind !== "word") {
      continue;
    }
    const upper = tok.upper;
    if (upper === "WHERE" || upper === "PREWHERE") {
      const next = tokens[i + 1];
      if (
        next &&
        next.value !== ")" &&
        !(next.kind === "word" && WHERE_END_STOPPERS.has(next.upper))
      ) {
        hasAnyWhere = true;
      }
    }

    const isUpdateStmt =
      upper === "UPDATE" &&
      !(
        tokens[i - 1]?.kind === "word" &&
        (tokens[i - 1]!.upper === "DO" ||
          tokens[i - 1]!.upper === "KEY" ||
          tokens[i - 1]!.upper === "FOR" ||
          tokens[i - 1]!.upper === "ON")
      );
    const isDeleteStmt =
      upper === "DELETE" &&
      !(tokens[i - 1]?.kind === "word" && tokens[i - 1]!.upper === "ON");

    if (!isUpdateStmt && !isDeleteStmt) {
      continue;
    }

    let relDepth = 0;
    let foundWhereForThisWrite = false;
    for (let j = i + 1; j < tokens.length; j += 1) {
      const cur = tokens[j]!;
      if (cur.value === "(") {
        relDepth += 1;
        continue;
      }
      if (cur.value === ")") {
        if (relDepth === 0) {
          break;
        }
        relDepth -= 1;
        continue;
      }
      if (relDepth !== 0 || cur.kind !== "word") {
        continue;
      }
      if (cur.upper === "WHERE") {
        const condTok = tokens[j + 1];
        if (
          condTok &&
          condTok.value !== ")" &&
          !(condTok.kind === "word" && WHERE_END_STOPPERS.has(condTok.upper))
        ) {
          foundWhereForThisWrite = true;
        }
        break;
      }
      if (
        cur.upper === "RETURNING" ||
        cur.upper === "UNION" ||
        cur.upper === "INTERSECT" ||
        cur.upper === "EXCEPT"
      ) {
        break;
      }
    }

    if (!foundWhereForThisWrite) {
      hasWriteWithoutWhere = true;
    }
  }

  return {
    hasWhereClause: hasAnyWhere,
    hasWriteWithoutWhere,
  };
}

function analyzeTopLevelSelectLimit(tokens: readonly SqlToken[]): {
  hasLimitClause: boolean;
  hasSelectWithoutLimit: boolean;
} {
  let idx = 0;
  while (tokens[idx]?.value === "(") {
    idx += 1;
  }

  // Skip leading `EXPLAIN [ANALYZE] [(...)]`
  if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "EXPLAIN") {
    idx += 1;
    while (idx < tokens.length) {
      if (tokens[idx]?.value === "(") {
        idx = skipBalancedParens(tokens, idx);
        continue;
      }
      if (
        tokens[idx]?.kind === "word" &&
        (tokens[idx]!.upper === "ANALYZE" ||
          tokens[idx]!.upper === "ANALYSE" ||
          tokens[idx]!.upper === "VERBOSE" ||
          tokens[idx]!.upper === "QUERY" ||
          tokens[idx]!.upper === "PLAN" ||
          tokens[idx]!.upper === "EXTENDED")
      ) {
        idx += 1;
        continue;
      }
      break;
    }
  }

  // Skip leading `WITH [RECURSIVE] ...` (ANSI CTEs and ClickHouse scalar `WITH expr AS alias`)
  if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "WITH") {
    idx += 1;
    if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "RECURSIVE") {
      idx += 1;
    }
    const TOP_LEVEL_AFTER_WITH = new Set([
      "SELECT",
      "VALUES",
      "TABLE",
      "INSERT",
      "UPDATE",
      "DELETE",
      "MERGE",
      "UPSERT",
      "REPLACE",
    ]);
    while (idx < tokens.length) {
      if (
        tokens[idx]?.kind === "word" &&
        TOP_LEVEL_AFTER_WITH.has(tokens[idx]!.upper)
      ) {
        break;
      }

      // Standard ANSI CTE: `cte_name [(cols)] AS [[NOT] MATERIALIZED] (...)`
      const itemStart = idx;
      let matchedCte = false;
      if (isIdentToken(tokens[idx])) {
        let probe = idx + 1;
        if (tokens[probe]?.value === "(") {
          probe = skipBalancedParens(tokens, probe);
        }
        if (tokens[probe]?.kind === "word" && tokens[probe]?.upper === "AS") {
          probe += 1;
          if (tokens[probe]?.kind === "word" && tokens[probe]?.upper === "NOT") {
            probe += 1;
          }
          if (
            tokens[probe]?.kind === "word" &&
            tokens[probe]?.upper === "MATERIALIZED"
          ) {
            probe += 1;
          }
          if (tokens[probe]?.value === "(") {
            idx = skipBalancedParens(tokens, probe);
            matchedCte = true;
          }
        }
      }

      if (matchedCte) {
        if (tokens[idx]?.value === ",") {
          idx += 1;
          continue;
        }
        break;
      }

      // ClickHouse scalar/expression WITH item (`<expr> AS alias` [, ...]):
      // scan at paren depth 0 until `,` or a top-level statement keyword.
      idx = itemStart;
      while (idx < tokens.length) {
        if (tokens[idx]?.value === "(") {
          idx = skipBalancedParens(tokens, idx);
          continue;
        }
        if (tokens[idx]?.value === ",") {
          idx += 1;
          break;
        }
        if (
          tokens[idx]?.kind === "word" &&
          TOP_LEVEL_AFTER_WITH.has(tokens[idx]!.upper)
        ) {
          break;
        }
        idx += 1;
      }
      if (
        tokens[idx]?.kind === "word" &&
        TOP_LEVEL_AFTER_WITH.has(tokens[idx]!.upper)
      ) {
        break;
      }
    }
  }

  while (tokens[idx]?.value === "(") {
    idx += 1;
  }

  const isTopLevelSelect =
    tokens[idx]?.kind === "word" && tokens[idx]?.upper === "SELECT";

  let depth = 0;
  let foundTopLevelLimit = false;
  for (let i = idx; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok.value === "(") {
      depth += 1;
      continue;
    }
    if (tok.value === ")") {
      if (depth > 0) {
        depth -= 1;
      }
      continue;
    }
    if (depth !== 0 || tok.kind !== "word") {
      continue;
    }
    if (tok.upper === "LIMIT") {
      const arg = tokens[i + 1];
      if (
        arg &&
        !(arg.kind === "word" && arg.upper === "ALL") &&
        !(arg.kind === "word" && WHERE_END_STOPPERS.has(arg.upper))
      ) {
        foundTopLevelLimit = true;
        break;
      }
    }
    if (
      tok.upper === "FETCH" &&
      tokens[i + 1]?.kind === "word" &&
      (tokens[i + 1]!.upper === "FIRST" || tokens[i + 1]!.upper === "NEXT")
    ) {
      foundTopLevelLimit = true;
      break;
    }
  }

  return {
    hasLimitClause: foundTopLevelLimit,
    hasSelectWithoutLimit: isTopLevelSelect && !foundTopLevelLimit,
  };
}

function collectNonColumnTokenIndices(
  tokens: readonly SqlToken[],
  cteNames: ReadonlySet<string>,
): Set<number> {
  const skip = new Set<number>();

  const markQualified = (startIdx: number): number => {
    const parsed = parseQualifiedIdent(tokens, startIdx);
    if (!parsed) return startIdx;
    for (let k = startIdx; k < parsed.nextIdx; k += 1) {
      skip.add(k);
    }
    return parsed.nextIdx;
  };

  const parenFuncStack: boolean[] = [];

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok.value === "(") {
      const prev = tokens[i - 1];
      const isNonTable =
        prev?.kind === "word" && NON_TABLE_FROM_FUNCTIONS.has(prev.upper);
      parenFuncStack.push(isNonTable);
      continue;
    }
    if (tok.value === ")") {
      parenFuncStack.pop();
      continue;
    }
    if (tok.kind !== "word") {
      continue;
    }

    const upper = tok.upper;

    if (upper === "FORMAT" && isIdentToken(tokens[i + 1])) {
      skip.add(i + 1);
      continue;
    }

    if (upper === "AS" && isIdentToken(tokens[i + 1])) {
      // Skip output/table alias (and CAST target type)
      skip.add(i + 1);
      continue;
    }

    if (upper === "WITH") {
      let idx = i + 1;
      if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "RECURSIVE") {
        idx += 1;
      }
      while (idx < tokens.length && isIdentToken(tokens[idx])) {
        if (cteNames.has(tokens[idx]!.value.toLowerCase())) {
          skip.add(idx);
        }
        idx += 1;
        if (tokens[idx]?.value === "(") {
          idx = skipBalancedParens(tokens, idx);
        }
        if (tokens[idx]?.kind !== "word" || tokens[idx]?.upper !== "AS") {
          break;
        }
        idx += 1;
        if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "NOT") {
          idx += 1;
        }
        if (
          tokens[idx]?.kind === "word" &&
          tokens[idx]?.upper === "MATERIALIZED"
        ) {
          idx += 1;
        }
        if (tokens[idx]?.value !== "(") {
          break;
        }
        idx = skipBalancedParens(tokens, idx);
        if (tokens[idx]?.value === ",") {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }

    if (upper === "FROM" && parenFuncStack[parenFuncStack.length - 1] !== true) {
      let idx = i + 1;
      while (idx < tokens.length) {
        if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "LATERAL") {
          idx += 1;
        }
        if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "ONLY") {
          idx += 1;
        }
        if (tokens[idx]?.value === "(") {
          break;
        }
        const parsed = parseQualifiedIdent(tokens, idx);
        if (!parsed) break;
        if (tokens[parsed.nextIdx]?.value === "(") {
          idx = skipBalancedParens(tokens, parsed.nextIdx);
        } else {
          idx = markQualified(idx);
        }
        if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "AS") {
          idx += 1;
        }
        if (
          isIdentToken(tokens[idx]) &&
          !FROM_CLAUSE_STOPPERS.has(tokens[idx]!.upper)
        ) {
          skip.add(idx);
          idx += 1;
          if (tokens[idx]?.value === "(") {
            idx = skipBalancedParens(tokens, idx);
          }
        }
        if (tokens[idx]?.value === ",") {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }

    if (upper === "JOIN") {
      let idx = i + 1;
      if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "LATERAL") {
        idx += 1;
      }
      if (tokens[idx]?.value !== "(") {
        const nextIdx = markQualified(idx);
        if (tokens[nextIdx]?.kind === "word" && tokens[nextIdx]?.upper === "AS") {
          skip.add(nextIdx + 1);
        } else if (
          isIdentToken(tokens[nextIdx]) &&
          !FROM_CLAUSE_STOPPERS.has(tokens[nextIdx]!.upper)
        ) {
          skip.add(nextIdx);
        }
      }
      continue;
    }

    if (upper === "INTO" || upper === "UPDATE" || upper === "TABLE" || upper === "TRUNCATE" || upper === "COPY") {
      let idx = i + 1;
      if (upper === "TRUNCATE" && tokens[idx]?.kind === "word" && tokens[idx]?.upper === "TABLE") {
        idx += 1;
      }
      if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "ONLY") {
        idx += 1;
      }
      const nextIdx = markQualified(idx);
      if (
        upper === "UPDATE" &&
        isIdentToken(tokens[nextIdx]) &&
        !FROM_CLAUSE_STOPPERS.has(tokens[nextIdx]!.upper)
      ) {
        skip.add(nextIdx);
      }
      continue;
    }
  }

  return skip;
}

function extractColumnRefsAndWildcards(
  tokens: readonly SqlToken[],
  cteNames: ReadonlySet<string>,
): { referencedColumns: string[]; hasWildcardSelect: boolean } {
  const skipIndices = collectNonColumnTokenIndices(tokens, cteNames);
  const cols = new Set<string>();
  let hasWildcardSelect = false;

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;

    // Detect `SELECT *`, `SELECT DISTINCT *`, `SELECT a, *`, `SELECT t.*`, `RETURNING *`, `RETURNING t.*`
    if (tok.kind === "punct" && tok.value === "*") {
      const prev = tokens[i - 1];
      if (prev?.value === ".") {
        hasWildcardSelect = true;
      } else if (
        prev?.kind === "word" &&
        (prev.upper === "SELECT" ||
          prev.upper === "DISTINCT" ||
          prev.upper === "ALL" ||
          prev.upper === "RETURNING")
      ) {
        hasWildcardSelect = true;
      } else if (prev?.value === ",") {
        hasWildcardSelect = true;
      }
      continue;
    }

    if (skipIndices.has(i) || !isIdentToken(tok)) {
      continue;
    }

    // Skip SQL keywords when unquoted
    if (tok.kind === "word" && SQL_KEYWORDS.has(tok.upper)) {
      continue;
    }

    // Skip function names (`fn(...)`)
    if (tokens[i + 1]?.value === "(") {
      continue;
    }

    // Parse dot-qualified column reference (`u.password_hash` or `public.users.password_hash`)
    if (tokens[i + 1]?.value === "." && isIdentToken(tokens[i + 2])) {
      const parsed = parseQualifiedIdent(tokens, i);
      if (parsed && parsed.parts.length >= 2) {
        // Ignore if the final part is a function call (`schema.fn(...)`)
        if (tokens[parsed.nextIdx]?.value !== "(") {
          const colName = parsed.parts[parsed.parts.length - 1]!;
          cols.add(colName);
          cols.add(parsed.parts.join("."));
        }
        i = parsed.nextIdx - 1;
        continue;
      }
    }

    // Ignore qualifier immediately preceding `.*` (e.g. `u` in `u.*`)
    if (tokens[i + 1]?.value === "." && tokens[i + 2]?.value === "*") {
      continue;
    }

    cols.add(tok.value.toLowerCase());
  }

  return {
    referencedColumns: Array.from(cols).sort(),
    hasWildcardSelect,
  };
}

/**
 * Inspects a raw SQL string fail-closed, returning its statement classification,
 * normalized referenced database/table/column objects, and safety guard signals.
 */
export function inspectSqlQuery(
  sql: string,
  options: InspectSqlOptions = {},
): SqlInspectionResult {
  const dialect: SqlDialect = options.dialect ?? "auto";
  const defaultDatabase = options.defaultDatabase?.trim()
    ? options.defaultDatabase.trim().toLowerCase()
    : null;

  const defaultDbs = defaultDatabase ? [defaultDatabase] : [];

  const emptyFailure = (reason: string): SqlInspectionResult => ({
    statement_class: "ambiguous",
    referenced_databases: defaultDbs,
    referenced_tables: [],
    tables: [],
    referenced_columns: [],
    has_wildcard_select: false,
    has_where_clause: false,
    has_limit_clause: false,
    has_write_without_where: false,
    has_select_without_limit: false,
    dialect,
    ambiguous_reason: reason,
  });

  if (typeof sql !== "string" || sql.trim().length === 0) {
    return emptyFailure("empty_sql");
  }

  const tokenized = tokenizeSql(sql, dialect);
  if (!tokenized.ok) {
    return emptyFailure(tokenized.reason);
  }

  const nonComment = tokenized.tokens.filter((tok) => tok.kind !== "comment");
  while (
    nonComment.length > 0 &&
    nonComment[nonComment.length - 1]?.value === ";"
  ) {
    nonComment.pop();
  }

  if (nonComment.length === 0) {
    return emptyFailure("empty_sql");
  }

  const cteNames = collectCteNames(nonComment);
  const { tables, extraDatabases } = extractPhysicalTables(
    nonComment,
    cteNames,
    defaultDatabase,
  );
  const { referencedColumns, hasWildcardSelect } =
    extractColumnRefsAndWildcards(nonComment, cteNames);
  const { hasWhereClause, hasWriteWithoutWhere } =
    analyzeWriteWhereClauses(nonComment);
  const { hasLimitClause, hasSelectWithoutLimit } =
    analyzeTopLevelSelectLimit(nonComment);

  const dbSet = new Set<string>(defaultDbs);
  for (const db of extraDatabases) {
    dbSet.add(db);
  }
  for (const t of tables) {
    if (t.database) {
      dbSet.add(t.database);
    }
  }

  if (nonComment.some((tok) => tok.value === ";")) {
    return {
      statement_class: "multi_statement",
      referenced_databases: Array.from(dbSet).sort(),
      referenced_tables: tables.map((t) => t.fqn).sort(),
      tables,
      referenced_columns: referencedColumns,
      has_wildcard_select: hasWildcardSelect,
      has_where_clause: hasWhereClause,
      has_limit_clause: hasLimitClause,
      has_write_without_where: hasWriteWithoutWhere,
      has_select_without_limit: hasSelectWithoutLimit,
      dialect,
      ambiguous_reason: "multi_statement",
    };
  }

  const { statementClass, ambiguousReason } = classifyTokens(
    nonComment,
    dialect,
  );

  return {
    statement_class: statementClass,
    referenced_databases: Array.from(dbSet).sort(),
    referenced_tables: tables.map((t) => t.fqn).sort(),
    tables,
    referenced_columns: referencedColumns,
    has_wildcard_select: hasWildcardSelect,
    has_where_clause: hasWhereClause,
    has_limit_clause: hasLimitClause,
    has_write_without_where: hasWriteWithoutWhere,
    has_select_without_limit: hasSelectWithoutLimit,
    dialect,
    ...(ambiguousReason ? { ambiguous_reason: ambiguousReason } : {}),
  };
}

/** Case-insensitive safe SQL object glob matching (`pii.*`, `*.credit_cards`). */
export function matchSqlGlob(pattern: string, candidate: string): boolean {
  return globMatch(pattern.trim(), candidate.trim(), true);
}

/**
 * Matches a {@link SqlTableRef} against a glob pattern (`pii.*`, `*.credit_cards`,
 * `prod.analytics.events`), handling 1-part, 2-part, and 3-part qualifiers.
 */
export function matchSqlTableRef(pattern: string, ref: SqlTableRef): boolean {
  const candidates = new Set<string>([ref.fqn]);
  if (ref.schema) {
    candidates.add(`${ref.schema}.${ref.table}`);
  }
  if (ref.database && ref.schema) {
    candidates.add(`${ref.database}.${ref.schema}.${ref.table}`);
  }
  for (const candidate of candidates) {
    if (matchSqlGlob(pattern, candidate)) {
      return true;
    }
  }
  return false;
}

/**
 * Matches a referenced column name against a `denied_columns` pattern
 * (e.g. `password_hash`, `*_secret`, `users.ssn`, `*.api_key`), expanding bare
 * column references against the query's referenced tables.
 */
export function matchSqlColumnRef(
  pattern: string,
  columnRef: string,
  tables: readonly SqlTableRef[],
): boolean {
  const normalizedPattern = pattern.trim().toLowerCase();
  if (!normalizedPattern) {
    return false;
  }
  const normalizedCol = columnRef.trim().toLowerCase();
  const bareCol = normalizedCol.includes(".")
    ? normalizedCol.slice(normalizedCol.lastIndexOf(".") + 1)
    : normalizedCol;

  const candidates = new Set<string>([normalizedCol, bareCol]);
  if (normalizedPattern.includes(".")) {
    for (const ref of tables) {
      candidates.add(`${ref.table}.${bareCol}`);
      candidates.add(`${ref.fqn}.${bareCol}`);
      if (ref.schema) {
        candidates.add(`${ref.schema}.${ref.table}.${bareCol}`);
      }
    }
  }

  for (const candidate of candidates) {
    if (matchSqlGlob(normalizedPattern, candidate)) {
      return true;
    }
  }
  return false;
}
