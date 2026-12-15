// The work of one SQLite query process: a read-only connection behind the
// authorizer, and one job at a time inside its own read transaction, so the placement
// check, the views, the rows and the coverage read all see one snapshot of the
// generation. The process's entry (query-main.ts) feeds it jobs and passes what it gives
// to the result pipe; tests also drive it in their own process, to try what the
// authorizer and SQLite refuse without the text check in front.
//
// Physical names never leave it: columns, plans and messages name logical tables.

import { closeSync, mkdirSync, openSync, statSync, writeSync } from "node:fs";
import { DatabaseSync, type SQLInputValue, type SQLOutputValue, type StatementSync } from "node:sqlite";
import { csvCell } from "../../shared/csv.ts";
import type { QueryColumn, QueryErrorBody, QueryParamValue } from "../../shared/data/api.ts";
import { columnsOf, REMOVED, suggestTable, TABLE_BY_NAME } from "../../shared/data/catalog.ts";
import { MSG } from "../../shared/data/messages.ts";
import { checkText, firstWords, namedTables, tokenize, toPositional } from "../../shared/data/sql-text.ts";
import type { Shape } from "../../shared/data/types.ts";
import { FRAME_ROWS_BYTES } from "../child/ipc.ts";
import type { EngineEnd, QueryJob, QueryScope, TableStatusRows } from "../types.ts";
import { type AuthorizerState, authorizerState, makeAuthorizer } from "./authorizer.ts";
import { quoteName } from "./ddl.ts";
import { ACCOUNTS, META, SHAPES, TABLES } from "./names.ts";
import { registerHelpers } from "./udf.ts";
import { candidates, checkScope, type GenerationTables, type JobViews, jobViews, type Mapped, MAX_CLOSURE, Unwritable, VIEW_COMPOUND } from "./views.ts";

/** Users get 50 terms in a compound SELECT; Keelson's views are made under SQLite's own ceiling (VIEW_COMPOUND). */
const USER_COMPOUND = 50;
/** What Show plan puts in front of the user's statement. */
const PLAN_PREFIX = "EXPLAIN QUERY PLAN ";
/** The text check refuses a statement over 100,000 characters (UTF-16 units); this limit only has to admit every
 *  statement it lets through. SQLite counts UTF-8 bytes, at most three for each unit, and Show plan adds its prefix,
 *  so a statement the check accepts never meets SQLite's own "string or blob too big". */
const SQL_LENGTH = 3 * 100_000 + PLAN_PREFIX.length;
/** The longest view Keelson writes: 500 arms of 200 columns. */
const VIEW_SQL_LENGTH = 20_000_000;
/** The longest value a user statement may make. A view's text is a value too, in sqlite_temp_schema: 500 arms
 *  of the widest table pass 1 MB, so views are made under VIEW_SQL_LENGTH and the limit comes back before the user's turn. */
const VALUE_LENGTH = 1_000_000;
/** Blobs are shown as hex, cut at 1,024 bytes. */
const BLOB_BYTES = 1024;
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const QUERY_WORDS = new Set(["select", "with", "values"]);
const NAME = /^[a-z_][a-z0-9_]{0,62}$/;
const PHYSICAL = /^__kd_[a-z0-9_]{1,64}$/;

export interface RunnerOptions {
  file: string;
  tempDir: string;
  /** The widest view the generation can make, entity_id included. */
  widest: number;
  /** Tests only: false skips the runner's own text check, to try what the authorizer and SQLite refuse on their own. */
  textCheck?: boolean;
  /** Tests only: record every authorizer call with the mode it was judged in (AuthorizerState.trace). */
  trace?: boolean;
}

/** Where a job's answer goes: the result pipe and IPC in a query process, arrays in tests. */
export interface JobSink {
  /** The columns, once the statement is prepared and the first rows are read, since a column without an origin takes its
   *  type from its first value. Never for an export. */
  head(columns: QueryColumn[]): void;
  /** A chunk of rows, as EngineResult.rows describes them. Resolves when the reader can take more. */
  rows(chunk: Uint8Array): Promise<void>;
  /** A failure before the head (for an export, before its file was written): nothing else follows. */
  failed(error: QueryErrorBody, unavailable?: "moving" | "unavailable"): void;
  /** A failure after the head; end follows. */
  error(error: QueryErrorBody): Promise<void>;
  /** The last thing a job gives, unless it failed. */
  end(end: EngineEnd): Promise<void>;
}

export interface RunHooks {
  /** Tests only: once the statement is prepared, before its first step, where test/data-sqlite.test.ts changes the
   *  schema under it. */
  afterPrepare?(): void;
}

/** What the job's snapshot holds for it (step 3 of run()). */
interface Snapshot {
  generation: number;
  tables: GenerationTables;
  accounts: { accountId: string; entityId: number; movingFrom: number | null; scanId: number | null; seq: number; projectedAt: string }[];
}

type Failure = { error: QueryErrorBody; unavailable?: "moving" | "unavailable" };

const body = (message: string, position: number | null = null): QueryErrorBody => ({ message: cut(message), position });
const literal = (text: string): string => `'${text.replaceAll("'", "''")}'`;

/** Every message is cut to 300 characters, as src/data/errors.ts cuts the others, never splitting a pair of UTF-16 units. */
function cut(message: string): string {
  if (message.length <= 300) return message;
  let end = 299;
  const last = message.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end--;
  return `${message.slice(0, end)}…`;
}

/** A parameter as SQLite takes it: whole numbers and booleans as integers, so they compare and print as integers. */
function bind(v: QueryParamValue): SQLInputValue {
  if (typeof v === "boolean") return v ? 1n : 0n;
  if (typeof v === "number" && Number.isSafeInteger(v)) return BigInt(v);
  return v;
}

function blobText(v: Uint8Array): string {
  return `0x${Buffer.from(v.subarray(0, BLOB_BYTES)).toString("hex")}${v.length > BLOB_BYTES ? "…" : ""}`;
}

/** One value as JSON: integers beyond ±(2^53−1) and non-finite reals as strings, blobs as hex, a catalog boolean
 *  column as true or false. */
function json(v: SQLOutputValue, boolean: boolean): string {
  if (v === null) return "null";
  if (typeof v === "bigint") {
    if (boolean) return v === 0n ? "false" : "true";
    return v >= -MAX_SAFE && v <= MAX_SAFE ? v.toString() : `"${v}"`;
  }
  if (typeof v === "number") {
    if (boolean) return v === 0 ? "false" : "true";
    if (Number.isFinite(v)) return JSON.stringify(v);
    return Number.isNaN(v) ? '"NaN"' : v > 0 ? '"Infinity"' : '"-Infinity"';
  }
  if (typeof v === "string") return JSON.stringify(v);
  return JSON.stringify(blobText(v));
}

/** One value as CSV text, before csvCell. */
function csvText(v: SQLOutputValue, boolean: boolean): string | null {
  if (v === null) return null;
  if (typeof v === "bigint") return boolean ? (v === 0n ? "false" : "true") : v.toString();
  if (typeof v === "number") return boolean ? (v === 0 ? "false" : "true") : String(v);
  if (typeof v === "string") return v;
  return blobText(v);
}

/** A column's type from a value, for columns without an origin. */
function typeOf(v: SQLOutputValue): QueryColumn["type"] {
  if (typeof v === "bigint") return "integer";
  if (typeof v === "number") return "real";
  return "text";
}

/** prepare() ignores what follows the first statement: what it compiled must be the start of the text, and the rest only
 *  whitespace, comments and semicolons. */
function onlyTail(text: string, source: string): boolean {
  if (!text.startsWith(source)) return false;
  return tokenize(text.slice(source.length)).every((t) => t.kind === "space" || t.kind === "comment" || t.kind === "semicolon");
}

/** Finalizes a statement now (Node.js has StatementSync#close; its types don't say so yet), so nothing is left to be
 *  prepared again later. */
function finalize(stmt: StatementSync): void {
  (stmt as unknown as { close(): void }).close();
}

function sqliteError(e: unknown): e is Error & { errcode?: number } {
  return e instanceof Error && (e as { code?: unknown }).code === "ERR_SQLITE_ERROR";
}

/** Physical and internal names in SQLite's own words: a job's table by its logical name, anything else under the prefix as
 *  "a table", and the schema names dropped. */
function mapNames(text: string, logical: ReadonlyMap<string, string> | undefined): string {
  return text
    .replace(/\b(main|temp)\./g, "")
    .replace(/sqlite_autoindex_[A-Za-z0-9_$]*__kd_[A-Za-z0-9_$]*/g, "a table")
    .replace(/[A-Za-z0-9_$]*__kd_[A-Za-z0-9_$]*/gi, (name) => logical?.get(name) ?? "a table");
}

/**
 * One generation's connection, and the jobs run on it, one at a time. The authorizer is `closed` between jobs.
 */
export class QueryRunner {
  readonly file: string;
  /** The generation the file says it is (__kd_x_meta). */
  readonly generation: number;
  private readonly db: DatabaseSync;
  private readonly state: AuthorizerState;
  private readonly tempDir: string;
  private readonly textCheck: boolean;
  /** The instant today's date is read from by the helpers: the job's clock, or the real one when the job started. */
  private now = Date.now();
  private busy = false;

  constructor(o: RunnerOptions) {
    this.file = o.file;
    this.tempDir = o.tempDir;
    this.textCheck = o.textCheck !== false;
    // temp_store_directory refuses a folder that doesn't exist.
    mkdirSync(o.tempDir, { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(o.file, {
      readOnly: true,
      allowExtension: false,
      enableDoubleQuotedStringLiterals: false,
      readBigInts: true,
      timeout: 2000,
      limits: {
        attach: 0,
        length: VALUE_LENGTH,
        sqlLength: SQL_LENGTH,
        column: Math.max(200, o.widest + 1),
        exprDepth: 1000,
        compoundSelect: VIEW_COMPOUND,
        functionArg: 32,
        likePatternLength: 1000,
        variableNumber: 100,
        triggerDepth: 0,
      },
    });
    this.state = authorizerState();
    if (o.trace) this.state.trace = [];
    try {
      this.db.setAuthorizer(makeAuthorizer(this.state));
      registerHelpers(this.db, () => this.now);
      let generation = 0;
      this.trusted(() => {
        this.db.exec(
          `PRAGMA trusted_schema = 0; PRAGMA temp_store = 1; PRAGMA cache_size = -16000; PRAGMA mmap_size = 0; PRAGMA threads = 0;
           PRAGMA temp_store_directory = ${literal(o.tempDir)}; PRAGMA query_only = 1;`,
        );
        for (const row of this.all("SELECT name FROM pragma_module_list")) {
          const name = String(row.name);
          if (name !== "json_each" && name !== "json_tree") this.state.modules.add(name);
        }
        generation = Number(this.all(`SELECT value FROM ${META} WHERE key = 'generation'`)[0]?.value ?? 0);
        // A generation from another catalog may hold a wider table than the running code knows.
        let widest = 0;
        for (const row of this.all(`SELECT shape FROM ${SHAPES}`)) {
          const shape = JSON.parse(String(row.shape)) as Shape;
          widest = Math.max(widest, shape.columns.length);
        }
        if (widest + 1 > this.db.limits.column) this.db.limits.column = widest + 1;
      });
      this.generation = generation;
    } catch (e) {
      this.db.close();
      throw e;
    }
  }

  /** For tests: every authorizer call so far, when made with `trace`. */
  get trace(): AuthorizerState["trace"] {
    return this.state.trace;
  }

  /** For tests: the authorizer's mode now. */
  get mode(): AuthorizerState["mode"] {
    return this.state.mode;
  }

  close(): void {
    this.state.mode = "closed";
    if (this.db.isOpen) this.db.close();
  }

  /** Runs Keelson's own statements, then closes the authorizer again. */
  private trusted<T>(work: () => T): T {
    this.state.mode = "trusted";
    try {
      return work();
    } finally {
      this.state.mode = "closed";
    }
  }

  /** A trusted statement's rows; the statement is finalized at once, so none is left to be prepared again later. */
  private all(sql: string): Record<string, SQLOutputValue>[] {
    const stmt = this.db.prepare(sql);
    try {
      return stmt.all() as Record<string, SQLOutputValue>[];
    } finally {
      finalize(stmt);
    }
  }

  /** Runs one job: answers through the sink, and never throws for anything about the job itself. */
  async run(job: QueryJob, sink: JobSink, hooks: RunHooks = {}): Promise<void> {
    if (this.busy) throw new Error("A query process runs one job at a time.");
    this.busy = true;
    try {
      await this.job(job, sink, hooks);
    } finally {
      this.busy = false;
    }
  }

  private async job(job: QueryJob, sink: JobSink, hooks: RunHooks): Promise<void> {
    const started = performance.now();
    const clock = job.clock === null ? Number.NaN : Date.parse(job.clock);
    this.now = Number.isNaN(clock) ? Date.now() : clock;
    const state = this.state;
    state.denied = [];
    state.read = new Set();
    state.views = new Map();
    state.bases = new Map();
    state.logical = new Map();

    // 1. The text again (the process doesn't rely on its parent), the temporary folder, and what the views will write.
    if (this.textCheck) {
      const check = checkText(job.sql, { backend: "sqlite", plan: job.plan });
      if (!check.ok) return sink.failed(body(check.message, check.position));
    }
    if (!this.ensureTemp()) return sink.failed(body(MSG.tempFolder), "unavailable");
    if (job.scope.entities.length > MAX_CLOSURE) return sink.failed(body(MSG.closure));
    try {
      checkScope(job.scope);
    } catch {
      return sink.failed(body(MSG.unreadable), "unavailable");
    }
    const text = this.textCheck ? toPositional(job.sql, "sqlite").text : job.positional;
    const source = job.plan ? `${PLAN_PREFIX}${text}` : text;
    const names = [...new Set([...job.tables, ...(this.textCheck ? namedTables(job.sql) : [])])];

    let stmt: StatementSync | null = null;
    let views: JobViews | null = null;
    let snapshot: Snapshot | null = null;
    let failure: Failure | null = null;
    let afterHead: QueryErrorBody | null = null;
    let headSent = false;
    let truncated: EngineEnd["truncated"] = false;
    let rowCount = 0;
    let planLines: string[] | null = null;
    let status: TableStatusRows[] = [];
    let plan: string[] | null = null;
    try {
      // Steps 2 to 7 in a function of their own: leaving it early still reaches the code after `finally`.
      await (async (): Promise<void> => {
        // 2 and 3. The first read starts the snapshot: everything after it, the user's rows included, sees the same state.
        state.mode = "trusted";
        if (this.db.isTransaction) this.db.exec("ROLLBACK");
        this.db.exec("BEGIN");
        snapshot = this.snapshot(job.scope, candidates(names));

        // 4. Placement, in that snapshot (misplaced).
        if (misplaced(job.scope, snapshot.accounts)) {
          failure = { error: body(MSG.moving), unavailable: "moving" };
          return;
        }

        // 5. The views, then the user's limits and policy.
        views = jobViews(names, job.scope, snapshot.tables);
        this.db.exec("PRAGMA query_only = 0");
        this.db.limits.sqlLength = VIEW_SQL_LENGTH;
        this.db.limits.length = VIEW_SQL_LENGTH;
        try {
          for (const statement of views.statements) this.db.exec(statement);
        } finally {
          this.db.limits.sqlLength = SQL_LENGTH;
          this.db.limits.length = VALUE_LENGTH;
          this.db.exec("PRAGMA query_only = 1");
        }
        state.views = views.views;
        state.bases = views.bases;
        state.logical = views.logical;
        this.db.limits.compoundSelect = USER_COMPOUND;
        state.mode = "user";

        // 6. Prepare, check the tail, and read the columns.
        try {
          stmt = this.db.prepare(source);
        } catch (e) {
          failure = { error: this.message(e, "prepare", job, views) };
          return;
        }
        if (!onlyTail(source, stmt.sourceSQL)) {
          failure = { error: body(MSG.oneStatement) };
          return;
        }
        // Plain EXPLAIN only compiles, so the authorizer allows it, and its bytecode shows root pages, which differ with
        // what exists. Show plan's own prefix is the only EXPLAIN that runs.
        if (!job.plan && firstWords(stmt.sourceSQL, 1)[0] === "explain") {
          failure = { error: body(MSG.readOnly) };
          return;
        }
        hooks.afterPrepare?.();
        const columns = this.columns(stmt, views);
        const booleans = columns.map((c) => c.origin !== null && c.type === "boolean");
        stmt.setReturnArrays(true);
        const rows = stmt.iterate(...job.params.map(bind)) as Iterator<SQLOutputValue[]>;

        // 7. The rows, under the caps. The policy stays in force while the statement lives.
        if (job.plan) {
          planLines = [];
          for (let next = rows.next(); !next.done; next = rows.next()) planLines.push(String(next.value[3] ?? ""));
          sink.head([]);
          headSent = true;
        } else if (job.exportFile !== null) {
          ({ truncated, rowCount } = this.writeCsv(job, rows, columns, booleans));
          headSent = true;
        } else {
          const send = (): void => {
            sink.head(columns);
            headSent = true;
          };
          // Columns without an origin are typed by their first value; the head waits for it, at most until the first chunk.
          let untyped = columns.filter((c) => c.origin === null).length;
          let frame: string[] = [];
          let frameBytes = 0;
          let total = 0;
          const flush = async (): Promise<void> => {
            if (!headSent) send();
            if (!frame.length) return;
            const chunk = Buffer.from(frame.join(""));
            frame = [];
            frameBytes = 0;
            await sink.rows(chunk);
          };
          try {
            for (let next = rows.next(); !next.done; next = rows.next()) {
              if (rowCount === job.limit) {
                truncated = "rows";
                break;
              }
              const row = next.value;
              const text = `${rowCount ? "," : ""}[${row.map((v, i) => json(v, booleans[i])).join(",")}]`;
              const bytes = Buffer.byteLength(text);
              if (total + bytes > job.maxBytes) {
                truncated = "bytes";
                break;
              }
              if (untyped && !headSent) {
                for (let i = 0; i < columns.length; i++) {
                  if (columns[i].type === "unknown" && columns[i].origin === null && row[i] !== null) {
                    columns[i].type = typeOf(row[i]);
                    untyped--;
                  }
                }
              }
              if (frame.length && frameBytes + bytes > FRAME_ROWS_BYTES) await flush();
              frame.push(text);
              frameBytes += bytes;
              total += bytes;
              rowCount++;
              if (!headSent && !untyped) send();
            }
          } catch (e) {
            // The rows before a failure are sent, so the end's rowCount counts what the reader got.
            if (headSent) await flush();
            throw e;
          }
          await flush();
        }
      })();
    } catch (e) {
      if (e instanceof Unwritable) failure = { error: body(MSG.unreadable), unavailable: "unavailable" };
      else if (!headSent) failure = { error: this.message(e, "step", job, views) };
      else afterHead = this.message(e, "step", job, views);
    } finally {
      // 8. Closed while the statement is finalized, then trusted for Keelson's reads in the same snapshot, then the
      // snapshot ends and the views with it.
      state.mode = "closed";
      try {
        if (stmt) finalize(stmt);
      } catch {
        // Already finalized.
      }
      state.mode = "trusted";
      try {
        if (snapshot && views && !failure) {
          status = this.status(snapshot, job.scope, state.read);
          if (planLines) plan = this.plan(planLines, views);
        }
      } catch {
        // Coverage is reported from what could be read; a generation without it reports none.
        status = [];
      }
      try {
        this.endSnapshot();
      } finally {
        this.db.limits.compoundSelect = VIEW_COMPOUND;
        state.mode = "closed";
      }
    }

    if (failure) return sink.failed(failure.error, failure.unavailable);
    if (afterHead) await sink.error(afterHead);
    const accounts = new Set(job.scope.accounts);
    // Assigned inside the steps' function, which the compiler's narrowing doesn't follow.
    const snap = snapshot as Snapshot | null;
    await sink.end({
      truncated,
      rowCount,
      elapsedMs: Math.round(performance.now() - started),
      generation: snap?.generation ?? this.generation,
      projected: (snap?.accounts ?? [])
        .filter((a) => accounts.has(a.accountId))
        .map((a) => ({ accountId: a.accountId, scanId: a.scanId, seq: a.seq, projectedAt: a.projectedAt })),
      read: [...state.read].sort(),
      status,
      plan,
      error: afterHead,
    });
  }

  /**
   * Step 8 of run(), in trusted mode: ends the snapshot with no view of the job left. The views are dropped and the
   * transaction committed, which writes only the temporary schema. A ROLLBACK would do the same, but SQLite forgets every
   * schema of a connection when it rolls back a schema change, the main one too, so the next job would read the
   * generation's schema again: with a thousand entities' tables that took about half a second a query. ROLLBACK stays
   * the way out when anything here fails.
   */
  private endSnapshot(): void {
    if (!this.db.isTransaction) return;
    try {
      this.db.exec("PRAGMA query_only = 0");
      try {
        for (const row of this.all("SELECT name FROM sqlite_temp_schema WHERE type = 'view'")) this.db.exec(`DROP VIEW temp.${quoteName(String(row.name))}`);
        this.db.exec("COMMIT");
      } finally {
        this.db.exec("PRAGMA query_only = 1");
      }
    } catch {
      if (this.db.isTransaction) this.db.exec("ROLLBACK");
    }
  }

  /** Makes the temporary folder again when something removed it. */
  private ensureTemp(): boolean {
    try {
      mkdirSync(this.tempDir, { recursive: true, mode: 0o700 });
      return statSync(this.tempDir).isDirectory();
    } catch {
      return false;
    }
  }

  /** Step 3 of run(): the generation, the mappings and shapes of the tables the text may need, and the closure's accounts. Every
   *  number and name written here was checked (checkScope, NAME). */
  private snapshot(scope: QueryScope, logical: readonly string[]): Snapshot {
    const generation = Number(this.all(`SELECT value FROM ${META} WHERE key = 'generation'`)[0]?.value ?? 0);
    const closure = scope.entities.map((e) => e.entityId);
    const names = [...new Set([...logical, "table_status"])].filter((n) => NAME.test(n));
    const tables = new Map<string, Map<number, Mapped>>();
    const shapes = new Map<string, Shape>();
    const list = names.map(literal).join(", ");
    for (const row of this.all(
      `SELECT entity_id, logical, physical, hash FROM ${TABLES} WHERE logical IN (${list}) AND entity_id IN (${[0, ...closure].join(", ")})`,
    )) {
      const name = String(row.logical);
      let byEntity = tables.get(name);
      if (!byEntity) tables.set(name, (byEntity = new Map()));
      byEntity.set(Number(row.entity_id), { physical: String(row.physical), hash: String(row.hash) });
    }
    for (const row of this.all(`SELECT logical, hash, shape FROM ${SHAPES} WHERE logical IN (${list})`)) {
      shapes.set(`${row.logical}\n${row.hash}`, JSON.parse(String(row.shape)) as Shape);
    }
    const accounts: Snapshot["accounts"] = [];
    if (closure.length) {
      const ids = closure.join(", ");
      for (const row of this.all(
        `SELECT account_id, entity_id, moving_from, scan_id, seq, projected_at FROM ${ACCOUNTS} WHERE entity_id IN (${ids}) OR moving_from IN (${ids})`,
      )) {
        accounts.push({
          accountId: String(row.account_id),
          entityId: Number(row.entity_id),
          movingFrom: row.moving_from === null ? null : Number(row.moving_from),
          scanId: row.scan_id === null ? null : Number(row.scan_id),
          seq: Number(row.seq),
          projectedAt: String(row.projected_at),
        });
      }
    }
    return { generation, tables: { tables, shapes }, accounts };
  }

  /** Each column, with its origin mapped to the logical table and the generation's type. */
  private columns(stmt: StatementSync, views: JobViews): QueryColumn[] {
    return stmt.columns().map((c) => {
      const logical = c.table !== null && c.database === "main" ? views.logical.get(c.table) : undefined;
      const def = logical && c.column !== null ? views.shapes.get(logical)?.columns.find((x) => x.name === c.column) : undefined;
      if (logical && def) return { name: c.name, type: def.type, origin: { table: logical, column: def.name } };
      return { name: c.name, type: "unknown", origin: null };
    });
  }

  /** An export's file: a BOM, the header, then each row through csvCell, under the row and byte caps. */
  private writeCsv(
    job: QueryJob,
    rows: Iterator<SQLOutputValue[]>,
    columns: readonly QueryColumn[],
    booleans: readonly boolean[],
  ): { truncated: EngineEnd["truncated"]; rowCount: number } {
    const fd = openSync(job.exportFile ?? "", "w", 0o600);
    let truncated: EngineEnd["truncated"] = false;
    let rowCount = 0;
    try {
      let pending = `﻿${columns.map((c) => csvCell(c.name)).join(",")}`;
      let total = Buffer.byteLength(pending);
      for (let next = rows.next(); !next.done; next = rows.next()) {
        if (rowCount === job.limit) {
          truncated = "rows";
          break;
        }
        const line = `\r\n${next.value.map((v, i) => csvCell(csvText(v, booleans[i]))).join(",")}`;
        const bytes = Buffer.byteLength(line);
        if (total + bytes > job.maxBytes) {
          truncated = "bytes";
          break;
        }
        pending += line;
        total += bytes;
        rowCount++;
        if (pending.length >= FRAME_ROWS_BYTES) {
          writeSync(fd, pending);
          pending = "";
        }
      }
      writeSync(fd, pending);
    } finally {
      closeSync(fd);
    }
    return { truncated, rowCount };
  }

  /** table_status for the tables the authorizer saw read and the scope's accounts, from the job's snapshot. */
  private status(snapshot: Snapshot, scope: QueryScope, read: ReadonlySet<string>): TableStatusRows[] {
    const tables = [...read].filter((t) => NAME.test(t));
    const byEntity = snapshot.tables.tables.get("table_status");
    if (!tables.length || !byEntity) return [];
    const accounts = new Set(scope.accounts);
    const found = new Map<string, TableStatusRows["rows"]>();
    for (const e of scope.entities) {
      const mapped = byEntity.get(e.entityId);
      if (!mapped || e.entityId === 0 || !PHYSICAL.test(mapped.physical)) continue;
      const rows = this.all(
        `SELECT account_id, table_name, state, reason FROM main."${mapped.physical}"
         WHERE state IN ('partial', 'unknown') AND table_name IN (${tables.map(literal).join(", ")})`,
      );
      for (const row of rows) {
        const accountId = String(row.account_id);
        if (!accounts.has(accountId)) continue;
        const table = String(row.table_name);
        let list = found.get(table);
        if (!list) found.set(table, (list = []));
        list.push({ accountId, state: row.state === "partial" ? "partial" : "unknown", reason: row.reason === null ? null : String(row.reason) });
      }
    }
    return [...found]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([table, rows]) => ({ table, rows: rows.sort((a, b) => (a.accountId < b.accountId ? -1 : a.accountId > b.accountId ? 1 : 0)) }));
  }

  /** Show plan's lines with physical names mapped back: a table to its logical name, an index to "an index of <table>
   *  (<columns>)", read with PRAGMA index_info. */
  private plan(lines: readonly string[], views: JobViews): string[] {
    const described = new Map<string, string>();
    const index = (name: string): string => {
      let text = described.get(name);
      if (text === undefined) {
        text = "an index";
        if (/^[A-Za-z0-9_]+$/.test(name)) {
          const owner = this.all(`SELECT tbl_name FROM sqlite_schema WHERE type = 'index' AND name = ${literal(name)}`)[0]?.tbl_name;
          const table = owner === undefined ? undefined : views.logical.get(String(owner));
          const columns = this.all(`SELECT name FROM pragma_index_info(${literal(name)}) ORDER BY seqno`).map((r) => String(r.name));
          if (table) text = `an index of ${table}${columns.length ? ` (${columns.join(", ")})` : ""}`;
        }
        described.set(name, text);
      }
      return text;
    };
    return lines.map((line) =>
      line
        .replace(/\b(main|temp)\./g, "")
        .replace(/sqlite_autoindex_[A-Za-z0-9_]*__kd_[A-Za-z0-9_]*/g, index)
        .replace(/__kd_i_[a-z0-9_]+/g, index)
        .replace(/[A-Za-z0-9_$]*__kd_[A-Za-z0-9_$]*/gi, (name) => views.logical.get(name) ?? "a table"),
    );
  }

  /** A failure in SQLite's or the authorizer's words, in this order: the first refusal, then statements that aren't
   *  queries, then missing names (noTable, noColumn: a removed or renamed name says so), then SQLite's own words with
   *  names mapped. */
  private message(e: unknown, stage: "prepare" | "step", job: QueryJob, views: JobViews | null): QueryErrorBody {
    const first = this.state.denied[0];
    if (first) {
      if (first.kind === "read") return body(this.noTable(first.table, null, job));
      if (first.kind === "function") return body(MSG.noFunction(first.name.toLowerCase()));
      return body(MSG.readOnly);
    }
    if (!sqliteError(e)) return body(MSG.failed);
    // VACUUM INTO is the one statement the authorizer isn't asked about; the read transaction refuses it.
    if (!QUERY_WORDS.has(firstWords(job.sql, 1)[0] ?? "")) return body(MSG.readOnly);
    const raw = e.message;
    let m = /^no such table: (.+)$/.exec(raw);
    if (m) return body(this.noTable(m[1], views, job));
    // An eponymous module SQLite connects while preparing, before the authorizer is asked (fts4aux): it doesn't exist either.
    m = /^(?:invalid arguments to (\w+) constructor|vtable constructor failed: (\w+))$/.exec(raw);
    if (m) return body(this.noTable(m[1] ?? m[2], null, job));
    m = /^no such function: (.+)$/.exec(raw);
    if (m) return body(MSG.noFunction(m[1].toLowerCase()));
    m = /^no such column: (.+)$/.exec(raw);
    if (m && views) {
      const named = noColumn(m[1], views);
      if (named) return body(named);
    }
    if (stage === "prepare" && (e.errcode === 7 || raw === "out of memory")) return body(MSG.tooLarge);
    return body(mapNames(raw, views?.logical));
  }

  /** "There's no table …", the same for a name that is missing and one that was refused, unless the catalog says the
   *  name was removed or renamed (REMOVED). The name is lowercased; a job's physical table is named by its logical table. */
  private noTable(raw: string, views: JobViews | null, job: QueryJob): string {
    let name = raw.replace(/^(main|temp)\./i, "");
    name = (views?.logical.get(name) ?? name).toLowerCase();
    // SQLite names its schema table sqlite_master whatever the text called it.
    const aliases: Record<string, string> = { sqlite_master: "sqlite_schema", sqlite_temp_master: "sqlite_temp_schema" };
    const alias = aliases[name];
    if (alias && !job.sql.toLowerCase().includes(name) && job.sql.toLowerCase().includes(alias)) name = alias;
    const removed = REMOVED[name];
    if (removed) return removed.became ? MSG.renamed(name, removed.became, removed.version) : MSG.removed(name, removed.version);
    return MSG.noTable(name, suggestTable(name));
  }
}

/** "no such column" for a name the running catalog knows better: removed or renamed for good, or arriving with the
 *  next rebuild. Null keeps SQLite's words. */
function noColumn(raw: string, views: JobViews): string | null {
  const parts = raw.split(".");
  const column = parts[parts.length - 1].toLowerCase();
  const qualifier = parts.length > 1 ? parts[parts.length - 2].toLowerCase() : null;
  const logical = qualifier && views.shapes.has(qualifier) ? [qualifier] : [...views.shapes.keys()];
  for (const table of logical) {
    const removed = REMOVED[`${table}.${column}`];
    if (removed) {
      return removed.became ? MSG.renamed(`${table}.${column}`, removed.became, removed.version) : MSG.removed(`${table}.${column}`, removed.version);
    }
  }
  for (const table of logical) {
    const def = TABLE_BY_NAME.get(table);
    const known = def ? columnsOf(def).some((c) => c.name === column) : false;
    if (known && !views.shapes.get(table)?.columns.some((c) => c.name === column)) return MSG.arriving;
  }
  return null;
}

/** Step 4 of run(): an account stored under a closure entity that the job doesn't list for it, or a move under way that
 *  touches the closure, means the data store is applying a change. */
function misplaced(scope: QueryScope, accounts: Snapshot["accounts"]): boolean {
  const closure = new Map(scope.entities.map((e) => [e.entityId, new Set(e.accounts)]));
  for (const a of accounts) {
    if (a.movingFrom !== null && (closure.has(a.entityId) || closure.has(a.movingFrom))) return true;
    const listed = closure.get(a.entityId);
    if (listed && !listed.has(a.accountId)) return true;
  }
  return false;
}
