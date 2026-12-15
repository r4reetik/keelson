// PostgreSQL's engine: user SQL runs on a query role's connection, inside a
// read-only transaction whose row-level security sees only the scope's accounts, with
// rows encoded to JSON as they arrive under the same caps as SQLite's. It also checks the
// roles and runs the self-test that says whether limited users may use SQL.
//
// Each slot of the query pool signs in as its own role, so concurrent queries never share
// one; a job's scope reaches the policies through a grant made on the owner's pool, bound
// to the query connection's server process and dropped when the job ends. ROLLBACK, then
// DISCARD ALL and a new seed for random(), leave nothing of one job for the next. A job's
// rows wait in memory only while it holds its gate slot: it ends once they are read.

import { createHash, randomBytes } from "node:crypto";
import { type FileHandle, open } from "node:fs/promises";
import { REMOVED, TABLE_BY_NAME, columnsOf, suggestTable } from "../../shared/data/catalog.ts";
import type { EngineStats, QueryColumn, QueryErrorBody } from "../../shared/data/api.ts";
import { MSG } from "../../shared/data/messages.ts";
import { toPositional, tokenize } from "../../shared/data/sql-text.ts";
import type { LogicalType, Shape, TableDef } from "../../shared/data/types.ts";
import { csvCell } from "../../shared/csv.ts";
import type { EngineReport, QueryEngine } from "../engine.ts";
import { DataUnavailable, QueryError } from "../errors.ts";
import type { DataConfig, EngineEnd, EngineExport, EngineResult, QueryJob, TableStatusRows } from "../types.ts";
import { checkOwner, checkQueryConnection, checkRelations, checkRoles, hardeningSql, selfTest, anotherKeelson } from "./checks.ts";
import { PgConnection, PgError, type PgField, PgPool, type PgResult, type PgValue } from "./client.ts";
import { PG_LAYOUT, type PgNames, baseSql, parseShape, pgNames } from "./ddl.ts";
import { deniedIdentifier } from "./denylist.ts";
import { ensureRoles } from "./roles.ts";
import { textArray } from "./types.ts";
import type { PgConfig } from "./url.ts";

const MIB = 1024 * 1024;
/** "DECLARE keelson_c NO SCROLL CURSOR FOR\n": a server position less this, less one, is an offset in the positional text. */
const CURSOR_PREFIX = "DECLARE keelson_c NO SCROLL CURSOR FOR\n";
/** Chunks of JSON text: flushed once this full, never past 1 MB unless one row is larger. */
const FLUSH_BYTES = 256 * 1024;
const MAX_CHUNK = 1024 * 1024;
/** An export's FETCH: at most this many rows, and as many as fit about EXPORT_BATCH_BYTES of CSV going by the widest
 *  line so far, starting from one and growing fourfold; with more than one row a FETCH may take EXPORT_FETCH_BYTES, so
 *  rows that suddenly grow can't fill the main process's memory. */
const EXPORT_BATCH = 1000;
const EXPORT_BATCH_BYTES = 4 * MIB;
const EXPORT_FETCH_BYTES = 32 * MIB;
/** Written to the export's file this much at a time. */
const EXPORT_WRITE_BYTES = MIB;
const PURGE_MS = 5 * 60_000;
const SELF_TEST_MS = 6 * 60 * 60_000;
/** A check that failed is tried again this often, so a passing check lets queries run again soon. */
const FAILED_CHECK_RETRY_MS = 60_000;
const WATCH_MS = 30_000;
const FIRST_RETRY_MS = 5000;
const MAX_RETRY_MS = 5 * 60_000;
const LATENCY_WINDOW_MS = 15 * 60_000;
export const NOT_HARDENED = "PostgreSQL isn't hardened for Keelson: users limited to some entities can't use SQL.";
export const OLD_SCHEMA_WARNING = "An old copy of the SQL data is still in PostgreSQL (schema keelson_old). Keelson keeps trying to drop it.";

const utf8 = new TextEncoder();

/** The settings the text of an answer depends on. PostgreSQL reports a change only at ReadyForQuery, and the
 *  ROLLBACK that ends a query would undo it first, so they are read inside the transaction, before it ends. */
const REPORTED = ["client_encoding", "DateStyle", "IntervalStyle", "TimeZone", "standard_conforming_strings", "integer_datetimes"];
const SETTINGS_SQL = `SELECT ${REPORTED.map((n) => `pg_catalog.current_setting('${n}')`).join(", ")}`;

/** Whether the query changed a setting the connection's answers were read under. */
function settingsChanged(conn: PgConnection, result: PgResult | PgError | undefined): boolean {
  if (!result || result instanceof PgError) return false;
  const row = result.rows[0];
  return REPORTED.some((name, i) => {
    const known = conn.parameters.get(name);
    return known !== undefined && row?.[i] !== known;
  });
}

const settingError = () => new PgError("The query changed a connection setting Keelson relies on.", { code: "KEELSON_SETTING" });
const lockSql = "SELECT pg_catalog.pg_try_advisory_lock(pg_catalog.hashtextextended('keelson.data', 0))";

/** A logical type from a result column's type OID. */
function typeOfOid(oid: number): LogicalType {
  switch (oid) {
    case 16:
      return "boolean";
    case 20:
    case 21:
    case 23:
      return "integer";
    case 700:
    case 701:
    case 1700:
      return "real";
    case 1184:
    case 1114:
      return "timestamp";
    case 1082:
      return "date";
    case 114:
    case 3802:
      return "json";
    case 869:
      return "inet";
    case 650:
      return "cidr";
    default:
      return "text";
  }
}

interface Origin {
  table: string;
  column: string;
  type: LogicalType;
}
interface RelationMap {
  generation: number;
  columns: Map<number, Map<number, Origin>>;
}

/** What a running job can be stopped for. */
interface Running {
  started: number;
  stop: AbortController;
  why: "pressure" | null;
}

/** An async queue of the result's chunks: the wire pushes rows as they arrive, the plane pulls. `taken` settles once
 *  the reader has had every chunk or stopped reading, or the queue was dropped: until then the job, and its gate slot,
 *  stay held, so the rows waiting here are bounded by the gate as SQLite's are by its paused pipe. */
class Chunks implements AsyncIterable<Uint8Array> {
  #items: Uint8Array[] = [];
  #done = false;
  #wake: (() => void) | null = null;
  #taken!: () => void;
  readonly taken = new Promise<void>((resolve) => {
    this.#taken = resolve;
  });
  push(chunk: Uint8Array): void {
    if (this.#done) return;
    this.#items.push(chunk);
    this.#wake?.();
  }
  end(): void {
    this.#done = true;
    this.#wake?.();
  }
  /** Drops what the reader didn't take, so the memory goes now; the reader sees the rows end. */
  drop(): void {
    this.#items = [];
    this.end();
    this.#taken();
  }
  async *[Symbol.asyncIterator](): AsyncIterator<Uint8Array> {
    try {
      for (;;) {
        const next = this.#items.shift();
        if (next) {
          yield next;
          continue;
        }
        if (this.#done) return;
        await new Promise<void>((resolve) => {
          this.#wake = resolve;
        });
        this.#wake = null;
      }
    } finally {
      this.#taken();
    }
  }
}

/** The scope's state, as scope_state() and table_status answer it in the job's snapshot. */
interface Entered {
  generation: number;
  projected: EngineEnd["projected"];
  status: TableStatusRows[];
}

/** Every message is cut to 300 characters, as src/data/errors.ts cuts the others, never splitting a pair of UTF-16 units. */
function cut(message: string): string {
  if (message.length <= 300) return message;
  let end = 299;
  const last = message.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end--;
  return `${message.slice(0, end)}…`;
}
const clean = (message: string): string => cut(message.replace(/\bkeelson\./g, ""));

/** The UTF-16 offset of a code-point offset in text, or null past its end. */
function utf16At(text: string, codePoints: number): number | null {
  let units = 0;
  let points = 0;
  while (points < codePoints) {
    if (units >= text.length) return null;
    const c = text.charCodeAt(units);
    units += c >= 0xd800 && c <= 0xdbff && units + 1 < text.length ? 2 : 1;
    points++;
  }
  return units <= text.length ? units : null;
}

export class PostgresEngine implements QueryEngine {
  readonly #config: DataConfig;
  readonly #log: (line: string) => void;
  readonly #owner: PgConfig;
  readonly #names: PgNames;
  readonly #denyList: boolean;
  #control: PgConnection | null = null;
  #ownerPool: PgPool | null = null;
  #queryPool: PgPool | null = null;
  #passwords: string[] = [];
  #started = false;
  #closed = false;
  #starting: Promise<void> | null = null;
  /** The start attempt under way, which close() waits for, so nothing it makes outlives the engine. */
  #attempting: Promise<void> | null = null;
  #retryMs = FIRST_RETRY_MS;
  #retryTimer: NodeJS.Timeout | null = null;
  /** Rejects a start that is waiting to try again, when the engine closes. */
  #stopStarting: (() => void) | null = null;
  #timers: NodeJS.Timeout[] = [];
  #failed: string | null = null;
  #relationsFailed: string | null = null;
  #startWarnings: string[] = [];
  #roleWarnings: string[] = [];
  /** Why the last checkRoles and self-test failed: queries are refused until a check passes. */
  #checkFailed: string | null = null;
  #checkFailedAt = 0;
  #oldSince: number | null = null;
  #serverVersion = "";
  #unlogged: boolean;
  #hardened: boolean | null = null;
  #leaks: string[] = [];
  #checkedAt: string | null = null;
  #selfTesting: Promise<void> | null = null;
  #relations: RelationMap | null = null;
  #relationsLoading: Promise<RelationMap> | null = null;
  readonly #running = new Set<Running>();
  /** Jobs PostgreSQL is done with whose rows the reader hasn't taken yet (#untilTaken). */
  readonly #reading = new Set<Running>();
  #paused: { until: number; release: Promise<void>; resolve: () => void; lapse: NodeJS.Timeout } | null = null;
  #served = 0;
  readonly #latencies: { at: number; ms: number }[] = [];
  readonly #killed = { timeout: 0, memory: 0, disk: 0, cancel: 0, crash: 0, pressure: 0 };
  readonly #warned = new Set<string>();
  readonly #testing: { denyList?: boolean; beforeCleanUp?: (conn: PgConnection) => Promise<void> } | undefined;

  /** `testing` is for test/postgres-backend.test.ts only: with denyList false, the deny-list (denylist.ts) isn't applied, so a
   *  test can reach what only the server's own guards stop; beforeCleanUp runs on a query's connection after the query,
   *  before #cleanUp, so a test can leave session state there. Production never sets it. */
  constructor(o: {
    config: DataConfig;
    log: (line: string) => void;
    testing?: { denyList?: boolean; beforeCleanUp?: (conn: PgConnection) => Promise<void> };
  }) {
    if (!o.config.owner || !o.config.rolePrefix) throw new Error("The PostgreSQL engine needs the owner's connection and a role prefix.");
    this.#config = o.config;
    this.#log = o.log;
    this.#owner = o.config.owner;
    this.#names = pgNames(o.config.owner, o.config.rolePrefix);
    this.#denyList = o.testing?.denyList ?? true;
    this.#testing = o.testing;
    this.#unlogged = o.config.unlogged;
  }

  get backend(): "postgres" {
    return "postgres";
  }

  /** null until the self-test ran; false: users limited to some entities get no SQL. */
  get hardened(): boolean | null {
    return this.#hardened;
  }

  get #tempMb(): number {
    return Math.max(1, Math.round(this.#config.tempQuotaBytes / MIB));
  }

  /** Resolves at the first start that succeeds; while one fails, tries again 5 s later, doubling to 5 minutes. */
  start(): Promise<void> {
    if (this.#closed) return Promise.reject(new DataUnavailable(MSG.stopping));
    this.#starting ??= new Promise<void>((resolve, reject) => {
      this.#stopStarting = () => reject(new DataUnavailable(MSG.stopping));
      const run = () => {
        const current = attempt().finally(() => {
          if (this.#attempting === current) this.#attempting = null;
        });
        this.#attempting = current;
      };
      const attempt = async () => {
        this.#retryTimer = null;
        if (this.#closed) {
          reject(new DataUnavailable(MSG.stopping));
          return;
        }
        try {
          await this.#startOnce();
          // close() came while the start was under way: what it made goes too.
          if (this.#closed) throw new DataUnavailable(MSG.stopping);
          this.#retryMs = FIRST_RETRY_MS;
          resolve();
        } catch (e) {
          await this.#teardown();
          if (this.#closed) {
            reject(new DataUnavailable(MSG.stopping));
            return;
          }
          this.#failed = e instanceof Error ? e.message : String(e);
          this.#logOnce(`data postgres start failed: ${this.#failed}`);
          this.#retryTimer = setTimeout(run, this.#retryMs);
          this.#retryTimer.unref();
          this.#retryMs = Math.min(this.#retryMs * 2, MAX_RETRY_MS);
        }
      };
      run();
    });
    return this.#starting;
  }

  #logOnce(line: string): void {
    if (this.#warned.has(line)) return;
    this.#warned.add(line);
    this.#log(line);
  }

  /** Stops a start that close() overtook, at its next step; the attempt then tears down what it made. */
  #alive(): void {
    if (this.#closed) throw new DataUnavailable(MSG.stopping);
  }

  async #startOnce(): Promise<void> {
    const names = this.#names;
    // 1. The control connection, its lock and the owner's checks.
    const control = await PgConnection.connect(this.#owner, { applicationName: "keelson-owner" });
    this.#control = control;
    this.#alive();
    this.#serverVersion = control.parameters.get("server_version") ?? String(control.serverVersion);
    const owner = await checkOwner(control, { names, config: this.#owner });
    if (owner.problems.length) throw new Error(owner.problems.join(" "));
    const lock = await control.query(lockSql);
    if (lock.rows[0]?.[0] !== true) throw new Error(anotherKeelson(names.database));
    this.#startWarnings = owner.warnings;
    for (const warning of owner.warnings) this.#logOnce(`data postgres warning: ${warning}`);
    this.#alive();
    // 2. The roles, then the base. A store of another layout is emptied first; the writer then builds in full.
    this.#passwords = await ensureRoles(control, { names, connections: this.#config.connections, exportTimeoutMs: this.#config.exportTimeoutMs });
    // The table is named only once it is known to exist: a query that names a missing table fails when it is planned.
    const exists = await control.query("SELECT pg_catalog.to_regclass('keelson_private.state') IS NOT NULL");
    const layout = exists.rows[0]?.[0] === true ? await control.query("SELECT layout FROM keelson_private.state WHERE id = 1") : null;
    const found = layout?.rows[0]?.[0];
    if (found !== null && found !== undefined && Number(found) !== PG_LAYOUT) {
      this.#log(`data postgres layout ${String(found)} replaced by ${PG_LAYOUT}`);
      await control.simple("DROP SCHEMA IF EXISTS keelson, keelson_api, keelson_private, keelson_next, keelson_old CASCADE");
    }
    await control.simple("BEGIN");
    try {
      for (const sql of baseSql(names, { unlogged: this.#config.unlogged })) await control.query(sql);
      await control.simple("COMMIT");
    } catch (e) {
      if (!control.broken) await control.simple("ROLLBACK").catch(() => {});
      throw e;
    }
    // 3. The pools.
    this.#alive();
    this.#ownerPool = new PgPool({ size: 2, config: () => this.#owner, applicationName: "keelson-owner" });
    this.#queryPool = new PgPool({
      size: this.#config.connections,
      config: (slot) => this.#slotConfig(slot),
      applicationName: "keelson-query",
      onConnect: (c, slot) => checkQueryConnection(c, slot, { names }),
    });
    // 4. The roles' checks and the self-test.
    await this.#check();
    // 5. Expired grants.
    await this.#purge();
    // 6. The current generation's relations.
    const state = await this.#owned((c) => c.query("SELECT generation, unlogged FROM keelson_private.state WHERE id = 1"));
    const [generation, unlogged] = state.rows[0] ?? [];
    this.#unlogged = unlogged === true;
    this.#relationsFailed = null;
    if (generation !== null && generation !== undefined) await this.#checkGeneration(Number(generation));
    this.#alive();
    this.#failed = null;
    this.#started = true;
    this.#timers.push(
      setInterval(() => void this.#housekeeping(), PURGE_MS),
      setInterval(() => void this.recheck().catch(() => {}), SELF_TEST_MS),
    );
    this.#timers.push(setInterval(() => void this.#watch(), WATCH_MS));
    for (const t of this.#timers) t.unref();
  }

  #slotConfig(slot: number): PgConfig {
    return { ...this.#owner, user: this.#names.query(slot), password: this.#passwords[slot - 1] ?? null };
  }

  /** The control connection still holds the lock; when it was lost (the server restarted), everything starts again. */
  async #watch(): Promise<void> {
    if (this.#closed || !this.#started || !this.#control) return;
    try {
      await this.#control.query("SELECT 1", [], { timeoutMs: 10_000 });
      if (this.#checkFailed && Date.now() - this.#checkFailedAt >= FAILED_CHECK_RETRY_MS) await this.recheck().catch(() => {});
    } catch (e) {
      if (this.#closed) return;
      this.#log("data postgres control connection lost; starting again");
      this.#failed = e instanceof Error ? e.message : String(e);
      this.#started = false;
      await this.#teardown();
      this.#starting = null;
      void this.start().catch(() => {});
    }
  }

  async #teardown(): Promise<void> {
    for (const t of this.#timers) clearInterval(t);
    this.#timers = [];
    const pools = [this.#ownerPool, this.#queryPool];
    this.#ownerPool = null;
    this.#queryPool = null;
    const control = this.#control;
    this.#control = null;
    await Promise.all([...pools.map((p) => p?.close()), control?.close().catch(() => {})]);
  }

  #owned<T>(work: (c: PgConnection) => Promise<T>): Promise<T> {
    const pool = this.#ownerPool;
    if (!pool) return Promise.reject(new DataUnavailable(this.#closed ? MSG.stopping : MSG.unreachable));
    return pool.use(work);
  }

  /** checkRoles and the self-test: the verdict on hardening, the leaks and the warnings. A check that fails, or can't
   *  run, refuses queries (the plane is failed) and stops the ones running, until a check passes. */
  async #check(): Promise<void> {
    this.#selfTesting ??= (async () => {
      try {
        const roles = await this.#owned((c) => checkRoles(c, { names: this.#names, connections: this.#config.connections, tempMb: this.#tempMb }));
        this.#roleWarnings = roles.warnings;
        for (const warning of roles.warnings) this.#logOnce(`data postgres warning: ${warning}`);
        if (roles.problems.length) throw new Error(roles.problems.join(" "));
        const conn = await PgConnection.connect(this.#slotConfig(1), { applicationName: "keelson-query" });
        try {
          await checkQueryConnection(conn, 1, { names: this.#names });
        } catch (e) {
          await conn.close();
          throw e;
        }
        const verdict = await selfTest(conn);
        this.#hardened = verdict.hardened;
        this.#leaks = verdict.leaks;
        this.#checkedAt = new Date().toISOString();
        this.#checkFailed = null;
        if (!verdict.hardened) this.#logOnce(`data postgres not hardened: ${verdict.leaks.length} probes answered`);
      } catch (e) {
        this.#checkFailed = e instanceof Error ? e.message : String(e);
        this.#checkFailedAt = Date.now();
        this.#hardened = null;
        this.#checkedAt = new Date().toISOString();
        for (const r of this.#running) r.stop.abort();
        throw e;
      } finally {
        this.#selfTesting = null;
      }
    })();
    return this.#selfTesting;
  }

  async #purge(): Promise<void> {
    await this.#owned((c) => c.query("DELETE FROM keelson_private.scope_grants WHERE expires_at < now() - interval '1 minute'"));
  }

  async #housekeeping(): Promise<void> {
    try {
      await this.#purge();
      const old = await this.#owned((c) => c.query("SELECT pg_catalog.to_regnamespace('keelson_old') IS NOT NULL"));
      if (old.rows[0]?.[0] === true) this.#oldSince ??= Date.now();
      else this.#oldSince = null;
      if (this.#oldLate()) this.#logOnce(`data postgres warning: ${OLD_SCHEMA_WARNING}`);
    } catch (e) {
      this.#log(`data postgres housekeeping failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  /** keelson_old, the generation a swap replaced, is still there after the longest export and a minute, by when it
   *  should have been dropped. */
  #oldLate(): boolean {
    return this.#oldSince !== null && Date.now() - this.#oldSince > this.#config.exportTimeoutMs + 60_000;
  }

  /** Runs checkRelations on a generation's tables and reads their relation map. */
  async #checkGeneration(generation: number): Promise<void> {
    const shapes = await this.#owned((c) => c.query("SELECT table_name, shape FROM keelson_private.shapes WHERE generation = $1", [String(generation)]));
    const tables = shapes.rows.map(([name, shape]) => ({ def: defOf(String(name), String(shape)), shape: String(shape) }));
    const check = await this.#owned((c) => checkRelations(c, { names: this.#names, schema: "keelson", tables, unlogged: this.#unlogged }));
    if (check.problems.length) {
      this.#relationsFailed = check.problems.join(" ");
      this.#log(`data postgres relations refused for generation ${generation}`);
      return;
    }
    this.#relationsFailed = null;
    this.#relations = null;
  }

  async #relationMap(generation: number): Promise<RelationMap> {
    if (this.#relations?.generation === generation) return this.#relations;
    const loading = this.#relationsLoading;
    if (loading) {
      const map = await loading;
      if (map.generation === generation) return map;
    }
    const next = this.#owned(async (c) => {
      const r = await c.query(
        `SELECT c.oid, c.relname, a.attnum, a.attname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
         WHERE c.relnamespace = 'keelson'::pg_catalog.regnamespace AND c.relkind = 'r' AND a.attnum > 0`,
      );
      const columns = new Map<number, Map<number, Origin>>();
      for (const [oid, relname, attnum, attname] of r.rows) {
        const def = TABLE_BY_NAME.get(String(relname));
        const type = def ? columnsOf(def).find((c) => c.name === attname)?.type : undefined;
        if (!type || def?.name !== relname) continue;
        const m = columns.get(Number(oid)) ?? new Map<number, Origin>();
        m.set(Number(attnum), { table: String(relname), column: String(attname), type });
        columns.set(Number(oid), m);
      }
      return { generation, columns };
    });
    this.#relationsLoading = next;
    try {
      const map = await next;
      this.#relations = map;
      return map;
    } finally {
      if (this.#relationsLoading === next) this.#relationsLoading = null;
    }
  }

  /** Refuses what can't run, before a connection is taken. */
  #refuse(job: QueryJob): void {
    if (this.#closed) throw new DataUnavailable(MSG.stopping);
    if (job.plan) throw new QueryError(MSG.plan);
    if (this.#denyList) {
      const denied = deniedIdentifier(tokenize(job.sql));
      if (denied) throw new QueryError(MSG.denied(denied.name), denied.position);
    }
    if (this.#failed || this.#relationsFailed || this.#checkFailed) throw new DataUnavailable(MSG.unreachable);
    if (!this.#started || !this.#queryPool || !this.#ownerPool) throw new DataUnavailable(MSG.preparing);
  }

  async #dispatch(signal: AbortSignal): Promise<void> {
    while (this.#paused && !signal.aborted) {
      const paused = this.#paused;
      await Promise.race([paused.release, new Promise<void>((resolve) => signal.addEventListener("abort", () => resolve(), { once: true }))]);
      if (this.#paused === paused) break;
    }
    if (signal.aborted) throw new QueryError(MSG.failed, null, "cancelled");
  }

  run(job: QueryJob, signal: AbortSignal): Promise<EngineResult> {
    try {
      this.#refuse(job);
    } catch (e) {
      return Promise.reject(e);
    }
    return new Promise<EngineResult>((resolve, reject) => {
      void this.#execute(job, signal, { resolve, reject });
    });
  }

  async #execute(job: QueryJob, signal: AbortSignal, head: { resolve: (r: EngineResult) => void; reject: (e: unknown) => void }): Promise<void> {
    const started = performance.now();
    const deadline = Date.now() + job.timeoutMs;
    const running: Running = { started, stop: new AbortController(), why: null };
    const stop = AbortSignal.any([signal, running.stop.signal]);
    const chunks = new Chunks();
    let headSent = false;
    let resolveEnd!: (e: EngineEnd) => void;
    const end = new Promise<EngineEnd>((r) => {
      resolveEnd = r;
    });
    const fail = (e: unknown) => {
      this.#count(e, running);
      head.reject(e);
    };
    let ended: EngineEnd | null = null;
    try {
      await this.#dispatch(stop);
      this.#running.add(running);
      const pool = this.#queryPool;
      if (!pool) throw new DataUnavailable(MSG.unreachable);
      await pool.use(async (conn) => {
        const token = randomBytes(32).toString("base64url");
        const hash = `\\x${createHash("sha256").update(token).digest("hex")}`;
        await this.#grant(conn, job, hash, stop);
        let rolledBack = false;
        try {
          const entered = await this.#enter(conn, job, token, stop, deadline);
          const map = await this.#relationMap(entered.generation).catch(() => null);
          let columns: QueryColumn[] = [];
          let rowCount = 0;
          let bytes = 0;
          let truncated: EngineEnd["truncated"] = false;
          let parts: string[] = [];
          let partBytes = 0;
          const flush = () => {
            if (!parts.length) return;
            chunks.push(utf8.encode(parts.join("")));
            parts = [];
            partBytes = 0;
          };
          const sendHead = () => {
            if (headSent) return;
            headSent = true;
            head.resolve({ head: { columns }, rows: chunks, end });
          };
          const steps = [
            { sql: `${CURSOR_PREFIX}${job.positional}\n`, params: job.params.map(paramText) },
            {
              sql: `FETCH FORWARD ${job.limit + 1} FROM keelson_c`,
              describe: true,
              onFields: (fields: readonly PgField[]) => {
                columns = fields.map((f) => columnOf(f, map));
                sendHead();
              },
              onRow: (row: PgValue[]): boolean | undefined => {
                if (truncated) return;
                if (rowCount >= job.limit) {
                  truncated = "rows";
                  return;
                }
                const json = (rowCount ? "," : "") + JSON.stringify(row);
                const size = Buffer.byteLength(json);
                if (bytes + size > job.maxBytes) {
                  truncated = "bytes";
                  return false;
                }
                if (partBytes && partBytes + size > MAX_CHUNK) flush();
                parts.push(json);
                partBytes += size;
                bytes += size;
                rowCount++;
                if (partBytes >= FLUSH_BYTES) flush();
              },
            },
            { sql: SETTINGS_SQL },
            { sql: "ROLLBACK" },
          ];
          const results = await conn.pipeline(steps, { signal: stop, timeoutMs: Math.max(1, deadline - Date.now()), maxBytes: job.maxBytes });
          rolledBack = !(results[3] instanceof PgError);
          const changed = settingsChanged(conn, results[2]);
          // The rows were written under the changed setting: the result fails, and the connection isn't used again.
          if (changed) await conn.close();
          const failure = (results[0] instanceof PgError && results[0]) || (results[1] instanceof PgError && results[1]) || (changed ? settingError() : null);
          let error: QueryErrorBody | null = null;
          if (failure) {
            if (failure.code === "KEELSON_TOO_LARGE") truncated = "bytes";
            else if ((truncated as EngineEnd["truncated"]) === "bytes" && failure.code === "KEELSON_CANCELLED" && !stop.aborted) {
              // The guard above stopped the command itself.
            } else {
              const mapped = this.#map(failure, job, running);
              if (!headSent) throw mapped;
              this.#count(mapped, running);
              error = { message: mapped.message, position: mapped instanceof QueryError ? mapped.position : null };
            }
          }
          sendHead();
          flush();
          chunks.end();
          const elapsedMs = Math.round(performance.now() - started);
          this.#served++;
          this.#latencies.push({ at: Date.now(), ms: elapsedMs });
          ended = {
            truncated,
            rowCount,
            elapsedMs,
            generation: entered.generation,
            projected: entered.projected,
            read: [...job.tables],
            status: entered.status,
            plan: null,
            error,
          };
        } finally {
          await this.#beforeCleanUp(conn);
          await this.#cleanUp(conn, rolledBack);
          this.#dropGrant(hash);
        }
      }, stop);
    } catch (e) {
      const mapped = e instanceof QueryError || e instanceof DataUnavailable ? e : this.#map(e, job, running);
      if (!headSent) fail(mapped);
      else {
        // The head went out, so the failure is the result's: its error, after the rows so far.
        this.#count(mapped, running);
        chunks.end();
        ended = {
          truncated: false,
          rowCount: 0,
          elapsedMs: Math.round(performance.now() - started),
          generation: this.#relations?.generation ?? 0,
          projected: [],
          read: [...job.tables],
          status: [],
          plan: null,
          error: { message: mapped.message, position: mapped instanceof QueryError ? mapped.position : null },
        };
      }
    }
    // PostgreSQL is done with it and the connection is back in the pool, so a pause or pressure no longer waits for it or
    // stops it; the job, and so its gate slot, ends only once its rows are read.
    this.#running.delete(running);
    if (!ended) return;
    this.#reading.add(running);
    try {
      resolveEnd(await this.#untilTaken(chunks, ended, job, running, stop, deadline));
    } finally {
      this.#reading.delete(running);
    }
  }

  /** Waits for the reader to take every chunk. A reader that hasn't by the job's time limit, or that went away, or a job
   *  stopped (pressure, close, a failed check), drops what is left, and the result ends with its error. */
  async #untilTaken(chunks: Chunks, ended: EngineEnd, job: QueryJob, running: Running, stop: AbortSignal, deadline: number): Promise<EngineEnd> {
    let timer: NodeJS.Timeout | null = null;
    let onAbort: (() => void) | null = null;
    const why = await Promise.race([
      chunks.taken.then(() => "taken" as const),
      new Promise<"timeout">((resolve) => {
        timer = setTimeout(() => resolve("timeout"), Math.max(0, deadline - Date.now()));
      }),
      new Promise<"stopped">((resolve) => {
        onAbort = () => resolve("stopped");
        if (stop.aborted) onAbort();
        else stop.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
    if (timer) clearTimeout(timer);
    if (onAbort) stop.removeEventListener("abort", onAbort);
    if (why === "taken") return ended;
    chunks.drop();
    if (ended.error) return ended;
    const e =
      why === "timeout"
        ? new QueryError(MSG.timeout(Math.round(job.timeoutMs / 1000)), null, "timeout")
        : running.why === "pressure"
          ? new QueryError(MSG.pressure, null, "pressure")
          : new QueryError(MSG.failed, null, "cancelled");
    this.#count(e, running);
    return { ...ended, error: { message: e.message, position: null } };
  }

  /** The scope grant, on the owner's pool: only the token's SHA-256 is sent. */
  async #grant(conn: PgConnection, job: QueryJob, hash: string, signal: AbortSignal): Promise<void> {
    const pool = this.#ownerPool;
    if (!pool) throw new DataUnavailable(MSG.unreachable);
    await pool.use(
      (c) =>
        c.query(
          `INSERT INTO keelson_private.scope_grants (token_hash, backend_pid, accounts, entities, expires_at)
           VALUES ($1::bytea, $2::integer, $3::text[], $4::bigint[], now() + $5::integer * interval '1 millisecond')`,
          [hash, String(conn.pid), textArray(job.scope.accounts), textArray(job.scope.entities.map((e) => e.entityId)), String(job.timeoutMs + 5000)],
          { signal },
        ),
      signal,
    );
  }

  #dropGrant(hash: string): void {
    const pool = this.#ownerPool;
    if (!pool) return;
    pool
      .use((c) => c.query("DELETE FROM keelson_private.scope_grants WHERE token_hash = $1::bytea", [hash]))
      .catch((e: unknown) => {
        this.#log(`data postgres grant left to the purge: ${e instanceof Error ? e.message : String(e)}`);
      });
  }

  /** The transaction, the scope, the state in the job's snapshot, and the judgement on it. */
  async #enter(conn: PgConnection, job: QueryJob, token: string, signal: AbortSignal, deadline: number): Promise<Entered> {
    const tables = [...new Set(job.tables.map((t) => TABLE_BY_NAME.get(t)?.name ?? t))];
    const results = await conn.pipeline(
      [
        { sql: "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY" },
        { sql: "SELECT keelson_api.enter($1, $2)", params: [token, String(job.timeoutMs)] },
        { sql: "SELECT generation, intact, accounts FROM keelson_api.scope_state()", describe: true },
        {
          sql: "SELECT account_id, table_name, state, reason FROM keelson.table_status WHERE table_name = ANY ($1::text[]) AND state <> 'read'",
          params: [textArray(tables)],
          describe: true,
        },
      ],
      { signal, timeoutMs: Math.max(1, deadline - Date.now()) },
    );
    for (const r of results.slice(0, 2)) if (r instanceof PgError) throw this.#map(r, job, null);
    const state = results[2];
    if (state instanceof PgError) throw this.#map(state, job, null);
    const row = state.rows[0];
    if (!row) throw new QueryError(MSG.failed, null, "crash");
    const [generation, intact, accountsJson] = row;
    if (generation === null || intact !== true) throw new DataUnavailable(MSG.preparing);
    const stored = JSON.parse(String(accountsJson)) as [string, number, number | null, number | null, number, string][];
    const listed = new Map(job.scope.entities.map((e) => [e.entityId, new Set(e.accounts)]));
    const home = new Map<string, number>();
    for (const e of job.scope.entities) for (const a of e.accounts) home.set(a, e.entityId);
    const scope = new Set(job.scope.accounts);
    const projected: EngineEnd["projected"] = [];
    for (const [accountId, entityId, movingFrom, scanId, seq, projectedAt] of stored) {
      const entity = Number(entityId);
      if (movingFrom !== null) throw new DataUnavailable(MSG.moving, null, "moving");
      if (listed.has(entity) && !listed.get(entity)?.has(accountId)) throw new DataUnavailable(MSG.moving, null, "moving");
      if (scope.has(accountId)) {
        if (home.get(accountId) !== entity) throw new DataUnavailable(MSG.moving, null, "moving");
        projected.push({ accountId, scanId: scanId === null ? null : Number(scanId), seq: Number(seq), projectedAt });
      }
    }
    const statusResult = results[3];
    if (statusResult instanceof PgError) throw this.#map(statusResult, job, null);
    const byTable = new Map<string, TableStatusRows["rows"]>();
    for (const [accountId, table, st, reason] of (statusResult as PgResult).rows) {
      const list = byTable.get(String(table)) ?? [];
      list.push({ accountId: String(accountId), state: st === "partial" ? "partial" : "unknown", reason: reason === null ? null : String(reason) });
      byTable.set(String(table), list);
    }
    return { generation: Number(generation), projected, status: [...byTable].map(([table, rows]) => ({ table, rows })) };
  }

  async #beforeCleanUp(conn: PgConnection): Promise<void> {
    const hook = this.#testing?.beforeCleanUp;
    if (hook && !conn.broken) await hook(conn).catch(() => {});
  }

  /** After every query: ROLLBACK when the pipeline's didn't run, then DISCARD ALL as its own command, then a new seed for
   *  random(), which DISCARD ALL keeps, so one job's setseed() never decides the next one's; the pool closes what isn't idle. */
  async #cleanUp(conn: PgConnection, rolledBack: boolean): Promise<void> {
    if (conn.broken) return;
    try {
      if (!rolledBack) await conn.simple("ROLLBACK", { timeoutMs: 5000 });
      await conn.simple("DISCARD ALL", { timeoutMs: 5000 });
      await conn.simple(`SELECT pg_catalog.setseed(${freshSeed()})`, { timeoutMs: 5000 });
    } catch {
      // The connection is broken now, or wasn't idle: the pool closes it on release.
    }
  }

  /** A failure as the answer a user gets, in the words of MSG (src/shared/data/messages.ts). */
  #map(e: unknown, job: QueryJob, running: Running | null): QueryError | DataUnavailable {
    if (e instanceof QueryError || e instanceof DataUnavailable) return e;
    if (!(e instanceof PgError)) {
      this.#log(`data postgres query failed: ${e instanceof Error ? e.name : "unknown"}`);
      return new QueryError(MSG.failed, null, "crash");
    }
    const position = this.#position(e.position, job);
    switch (e.code) {
      case "42P01": {
        const name = (/relation "([^"]+)" does not exist/.exec(e.message)?.[1] ?? "").toLowerCase().replace(/^keelson\./, "");
        const removed = Object.hasOwn(REMOVED, name) ? REMOVED[name] : null;
        if (removed) return new QueryError(removed.became ? MSG.renamed(name, removed.became, removed.version) : MSG.removed(name, removed.version), position);
        return new QueryError(cut(MSG.noTable(name, suggestTable(name))), position);
      }
      case "42883": {
        const name = /^function ([^(]+)\(/.exec(e.message)?.[1];
        if (!name) return new QueryError(clean(e.message), position);
        return new QueryError(cut(MSG.noFunction(name.toLowerCase().replace(/^keelson\./, ""))), position);
      }
      case "42501":
        return new QueryError(MSG.cantRead, position);
      case "25006":
        return new QueryError(MSG.readOnly, position);
      case "57014":
      case "KEELSON_TIMEOUT":
        return new QueryError(MSG.timeout(Math.round(job.timeoutMs / 1000)), null, "timeout");
      case "53400":
        return new QueryError(MSG.temp(this.#tempMb), null, "temp");
      case "53100":
        return new DataUnavailable(MSG.diskFull, null, "disk");
      case "53200":
        return new QueryError(clean(e.message), null, "memory");
      case "54000":
      case "54001":
        return new QueryError(MSG.tooLarge, position);
      case "KEELSON_SETTING":
        return new QueryError(MSG.setting);
      case "KEELSON_CANCELLED":
        if (running?.why === "pressure") return new QueryError(MSG.pressure, null, "pressure");
        return new QueryError(MSG.failed, null, "cancelled");
      case "KEELSON_CONNECT":
      case "KEELSON_TLS":
      case "KEELSON_AUTH":
      case "KEELSON_PROTOCOL":
        this.#logOnce(`data postgres unreachable: ${e.message}`);
        return new DataUnavailable(MSG.unreachable);
      default:
        if (e.fromServer) return new QueryError(clean(e.message), position);
        return new QueryError(MSG.failed, null, "crash");
    }
  }

  /** A server position (1-based, in characters of the DECLARE as sent) as a UTF-16 offset in the SQL as written. */
  #position(position: number | null, job: QueryJob): number | null {
    if (position === null) return null;
    const points = position - (CURSOR_PREFIX.length + 1);
    if (points < 0) return null;
    const units = utf16At(job.positional, points);
    if (units === null || units > job.positional.length) return null;
    return toPositional(job.sql, "postgres").back(units);
  }

  #count(e: unknown, running: Running | null): void {
    const outcome = e instanceof QueryError || e instanceof DataUnavailable ? e.outcome : "crash";
    if (running?.why === "pressure" || outcome === "pressure") this.#killed.pressure++;
    else if (outcome === "timeout") this.#killed.timeout++;
    else if (outcome === "memory") this.#killed.memory++;
    else if (outcome === "temp" || outcome === "disk") this.#killed.disk++;
    else if (outcome === "cancelled") this.#killed.cancel++;
    else if (outcome === "crash") this.#killed.crash++;
  }

  async exportCsv(job: QueryJob, signal: AbortSignal): Promise<EngineExport> {
    this.#refuse(job);
    const file = job.exportFile;
    if (!file) throw new QueryError(MSG.failed, null, "crash");
    const started = performance.now();
    const deadline = Date.now() + job.timeoutMs;
    const running: Running = { started, stop: new AbortController(), why: null };
    const stop = AbortSignal.any([signal, running.stop.signal]);
    try {
      await this.#dispatch(stop);
      this.#running.add(running);
      const pool = this.#queryPool;
      if (!pool) throw new DataUnavailable(MSG.unreachable);
      return await pool.use(async (conn) => {
        const token = randomBytes(32).toString("base64url");
        const hash = `\\x${createHash("sha256").update(token).digest("hex")}`;
        await this.#grant(conn, job, hash, stop);
        let rolledBack = false;
        let out: FileHandle | null = null;
        try {
          const entered = await this.#enter(conn, job, token, stop, deadline);
          const [declared] = await conn.pipeline([{ sql: `${CURSOR_PREFIX}${job.positional}\n`, params: job.params.map(paramText) }], {
            signal: stop,
            timeoutMs: Math.max(1, deadline - Date.now()),
          });
          if (declared instanceof PgError) throw this.#map(declared, job, running);
          out = await open(file, "w", 0o600);
          let rowCount = 0;
          let bytes = 0;
          let truncated: EngineEnd["truncated"] = false;
          let error: QueryErrorBody | null = null;
          let wroteHead = false;
          const handle = out;
          /** The batch's lines, written a megabyte at a time, each write awaited before the next fetch. */
          const write = async (fields: readonly PgField[], lines: string[]) => {
            let text = "";
            if (!wroteHead) {
              text = `\ufeff${fields.map((f) => csvCell(f.name)).join(",")}\r\n`;
              wroteHead = true;
            }
            for (const line of lines) {
              text += line;
              if (text.length >= EXPORT_WRITE_BYTES) {
                await handle.write(text);
                text = "";
              }
            }
            if (text) await handle.write(text);
          };
          let size = 1;
          let widest = 0;
          for (;;) {
            const left = deadline - Date.now();
            if (left <= 0) {
              error = { message: MSG.timeout(Math.round(job.timeoutMs / 1000)), position: null };
              this.#killed.timeout++;
              break;
            }
            const want = Math.max(1, Math.min(size, this.#config.exportRows - rowCount + 1));
            const budget = Math.max(0, job.maxBytes - bytes);
            const lines: string[] = [];
            let received = 0;
            let fields: readonly PgField[] = [];
            // Rows go straight to CSV lines and aren't kept; with more than one row a fetch may take EXPORT_FETCH_BYTES.
            let batch: PgResult | null = null;
            let failure: unknown = null;
            try {
              const [result] = await conn.pipeline(
                [
                  {
                    sql: `FETCH FORWARD ${want} FROM keelson_c`,
                    describe: true,
                    onFields: (f: readonly PgField[]) => {
                      fields = f;
                    },
                    onRow: (row: PgValue[]): undefined => {
                      received++;
                      if (truncated) return;
                      if (rowCount >= this.#config.exportRows) {
                        truncated = "rows";
                        return;
                      }
                      const line = `${row.map(csvCell).join(",")}\r\n`;
                      const length = Buffer.byteLength(line);
                      widest = Math.max(widest, length);
                      if (bytes + length > job.maxBytes) {
                        truncated = "bytes";
                        return;
                      }
                      lines.push(line);
                      bytes += length;
                      rowCount++;
                    },
                  },
                ],
                { signal: stop, timeoutMs: left, maxBytes: want === 1 ? budget : Math.min(budget, EXPORT_FETCH_BYTES) },
              );
              if (result instanceof PgError) failure = result;
              else batch = result;
            } catch (e) {
              failure = e;
            }
            if (failure instanceof PgError && failure.code === "KEELSON_TOO_LARGE") {
              truncated = "bytes";
              failure = null;
            }
            if (failure && !wroteHead && !lines.length) throw this.#map(failure, job, running);
            await write(batch?.fields.length ? batch.fields : fields, lines);
            if (failure) {
              const mapped = this.#map(failure, job, running);
              this.#count(mapped, running);
              error = { message: mapped.message, position: mapped instanceof QueryError ? mapped.position : null };
              break;
            }
            if (truncated || received < want) break;
            size = Math.min(EXPORT_BATCH, size * 4, Math.max(1, Math.floor(EXPORT_BATCH_BYTES / Math.max(1, widest))));
          }
          if (!conn.broken) {
            const settings = await conn.query(SETTINGS_SQL, [], { timeoutMs: 5000 }).catch((e: unknown) => (e instanceof PgError ? e : undefined));
            if (settingsChanged(conn, settings)) {
              await conn.close();
              if (!error) {
                const mapped = this.#map(settingError(), job, running);
                this.#count(mapped, running);
                error = { message: mapped.message, position: null };
              }
            }
          }
          if (!conn.broken) {
            await conn.simple("ROLLBACK", { timeoutMs: 5000 }).catch(() => {});
            rolledBack = !conn.broken;
          }
          const elapsedMs = Math.round(performance.now() - started);
          this.#served++;
          this.#latencies.push({ at: Date.now(), ms: elapsedMs });
          return {
            file,
            end: {
              truncated,
              rowCount,
              elapsedMs,
              generation: entered.generation,
              projected: entered.projected,
              read: [...job.tables],
              status: entered.status,
              plan: null,
              error,
            },
          };
        } finally {
          await out?.close();
          await this.#cleanUp(conn, rolledBack);
          this.#dropGrant(hash);
        }
      }, stop);
    } catch (e) {
      const mapped = this.#map(e, job, running);
      this.#count(mapped, running);
      throw mapped;
    } finally {
      this.#running.delete(running);
    }
  }

  reopen(generation: number, file: string | null): void {
    void file;
    this.#relations = null;
    if (!this.#started) return;
    void (async () => {
      try {
        const state = await this.#owned((c) => c.query("SELECT unlogged FROM keelson_private.state WHERE id = 1"));
        this.#unlogged = state.rows[0]?.[0] === true;
        await this.#checkGeneration(generation);
      } catch (e) {
        this.#relationsFailed = e instanceof Error ? e.message : String(e);
      }
    })();
  }

  async pause(ms: number): Promise<void> {
    if (!this.#paused) {
      let resolve!: () => void;
      const release = new Promise<void>((r) => {
        resolve = r;
      });
      // A pause the host never ends would hold every query: it lapses on its own after a while. resume() clears the
      // timer, so it never ends a later pause.
      const lapse = setTimeout(() => {
        if (this.#paused?.lapse === lapse) this.resume();
      }, Math.max(ms, 1) + 30_000);
      lapse.unref();
      this.#paused = { until: Date.now() + ms, release, resolve, lapse };
    }
    const until = Date.now() + ms;
    while (this.#running.size && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
  }

  resume(): void {
    const paused = this.#paused;
    this.#paused = null;
    if (paused) clearTimeout(paused.lapse);
    paused?.resolve();
  }

  stopLongest(reason: "wal" | "disk"): void {
    void reason;
    let longest: Running | null = null;
    for (const r of this.#running) if (!longest || r.started < longest.started) longest = r;
    if (!longest) return;
    longest.why = "pressure";
    longest.stop.abort();
  }

  stats(): EngineStats {
    const now = Date.now();
    while (this.#latencies.length && now - this.#latencies[0].at > LATENCY_WINDOW_MS) this.#latencies.shift();
    const sorted = this.#latencies.map((l) => l.ms).sort((a, b) => a - b);
    const pct = (p: number) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.ceil(p * sorted.length) - 1)] : null);
    const pool = this.#queryPool?.stats();
    return {
      processes: pool?.open ?? 0,
      busy: pool?.busy ?? 0,
      served: this.#served,
      p50Ms: pct(0.5),
      p95Ms: pct(0.95),
      killed: { ...this.#killed },
      pausedUntil: this.#paused ? new Date(this.#paused.until).toISOString() : null,
    };
  }

  /** For admins' status (GET /api/data/status): the reason it refuses queries, the warnings, and `postgres` (server version, unlogged,
   *  roles, connections and busy ones, hardened, the leaks, the hardening script while not hardened or a role misses its
   *  settings, when it was checked). */
  report(): EngineReport {
    const warnings = [...this.#startWarnings, ...this.#roleWarnings];
    if (this.#hardened === false) warnings.push(NOT_HARDENED);
    if (this.#oldLate()) warnings.push(OLD_SCHEMA_WARNING);
    const pool = this.#queryPool?.stats();
    const names = this.#names;
    return {
      failed: this.#failed ?? this.#relationsFailed ?? this.#checkFailed,
      warnings,
      postgres: {
        serverVersion: this.#serverVersion,
        unlogged: this.#unlogged,
        roles: [names.reader, ...Array.from({ length: this.#config.connections }, (_, k) => names.query(k + 1))],
        connections: pool?.open ?? 0,
        busy: pool?.busy ?? 0,
        hardened: this.#hardened,
        leaks: [...this.#leaks],
        // Also once hardened while a role misses its settings (more connections, a new temporary-space limit): the
        // warning asks for the script again, so it is there to copy.
        hardeningSql:
          this.#hardened === true && !this.#roleWarnings.length ? null : hardeningSql({ names, connections: this.#config.connections, tempMb: this.#tempMb }),
        checkedAt: this.#checkedAt,
      },
    };
  }

  /** checkRoles and the self-test again, as at start; POST /api/data/check. */
  async recheck(): Promise<void> {
    if (!this.#started) return;
    try {
      await this.#check();
    } catch (e) {
      this.#log(`data postgres check failed: ${e instanceof Error ? e.message : String(e)}`);
      throw e;
    }
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    if (this.#retryTimer) {
      clearTimeout(this.#retryTimer);
      this.#retryTimer = null;
      this.#stopStarting?.();
    }
    this.resume();
    for (const r of [...this.#running, ...this.#reading]) r.stop.abort();
    // What exists now goes at once, which ends the start's waits on it; then the start under way, which stops at its
    // next step and tears down what it made after this; then anything left.
    await this.#teardown();
    await this.#attempting;
    await this.#teardown();
  }
}

/** A seed for setseed() from node:crypto: 48 random bits, as a number between -1 and 1. */
function freshSeed(): string {
  return String(randomBytes(6).readUIntBE(0, 6) / 2 ** 47 - 1);
}

/** A parameter in text form: null as NULL, booleans as true and false, numbers as their decimal text. */
function paramText(v: string | number | boolean | null): string | null {
  if (v === null) return null;
  if (typeof v === "boolean") return v ? "true" : "false";
  return String(v);
}

function columnOf(f: PgField, map: RelationMap | null): QueryColumn {
  const origin = f.tableOid ? map?.columns.get(f.tableOid)?.get(f.column) : undefined;
  if (origin) return { name: f.name, type: origin.type, origin: { table: origin.table, column: origin.column } };
  return { name: f.name, type: typeOfOid(f.typeOid), origin: null };
}

/** The catalog's definition of a stored table, or one made from its shape when the running catalog doesn't have it. */
export function defOf(name: string, shape: string): TableDef {
  const known = TABLE_BY_NAME.get(name);
  if (known && known.name === name) return known;
  const s: Shape = parseShape(shape);
  return {
    name,
    group: "core",
    scope: s.scope,
    ...(s.alsoGlobal ? { alsoGlobal: true as const } : {}),
    description: "",
    columns: [],
    key: [],
    indexes: [],
    platforms: "all",
  };
}
