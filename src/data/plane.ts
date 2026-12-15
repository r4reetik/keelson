// The data plane: everything the rest of Keelson calls to use its SQL data. It holds
// the writer's host, the gate and one engine (SQLite's query processes or PostgreSQL's
// query roles), turns a request's view into the closure a query may read, and answers
// status, schema and coverage from memory, without SQL. Each query and export is logged
// with metadata only: never its SQL, a value, an error's text or an account ID.

import { rm } from "node:fs/promises";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { tempFolder } from "../core/temp.ts";
import type { SessionUser } from "../shared/api.ts";
import { columnsOf, keyOf, TABLE_BY_NAME, TABLES } from "../shared/data/catalog.ts";
import { HELPERS, helperSignature } from "../shared/data/helpers.ts";
import { MSG } from "../shared/data/messages.ts";
import { checkText, namedTables, toPositional } from "../shared/data/sql-text.ts";
import type {
  CoverageResponse,
  DataAdminStatus,
  DataStatus,
  EngineStats,
  Freshness,
  QueryNote,
  QueryTrailer,
  SchemaColumn,
  SchemaResponse,
  SchemaTable,
  TableUse,
} from "../shared/data/api.ts";
import type { DataBackend, TableDef } from "../shared/data/types.ts";
import { PROVIDER_INFO, type ProviderId } from "../shared/providers.ts";
import { can } from "../shared/roles.ts";
import { displayName } from "../shared/scope.ts";
import type { Change } from "../store/changes.ts";
import type { Account, Entity, Repo, Scope } from "../store/repo.ts";
import type { WorkRef } from "./child/ipc.ts";
import type { QueryEngine } from "./engine.ts";
import { DataUnavailable, outcomeOf, QueryError, type QueryOutcome, toHttp } from "./errors.ts";
import { type GateOptions, QueryGate } from "./gate.ts";
import { PostgresEngine } from "./postgres/runner.ts";
import { describePg } from "./postgres/url.ts";
import { isMoving, queryScope, SQLITE_CLOSURE_LIMIT, UnreadableScope } from "./scope.ts";
import { QueryPool } from "./sqlite/pool.ts";
import type {
  DataConfig,
  EngineEnd,
  EngineResult,
  PlaneExport,
  PlaneRequest,
  PlaneResult,
  PlaneState,
  PlaneTestHooks,
  QueryJob,
  QueryScope,
  Tuning,
} from "./types.ts";
import { HttpError } from "../server/errors.ts";
import { exitSafetyNet, freeSpace, NETWORK_STORAGE, onNetworkStorage, type StoreFiles, WriterHost } from "./writer/host.ts";

export interface DataPlaneOptions {
  repo: Repo;
  /** The control store's file, which the writer opens read-only. */
  controlPath: string;
  config: DataConfig;
  /** From dataConfig; any problem puts the plane in `failed`. */
  problems: string[];
  log: (line: string) => void;
  /** Tests only. */
  tuning?: Tuning;
  /** Tests only: the engine, gate, writer entry or store files to use instead of the real ones (see PlaneParts).
   *  Production never sets it. */
  parts?: PlaneParts;
}

/** The gate as the plane uses it. */
export type Gate = Pick<QueryGate, "run" | "close" | "stats">;

/** Tests only: what the plane would otherwise make itself, so its own behaviour can be tested with replacements. */
export interface PlaneParts {
  engine?: (o: { config: DataConfig; tempDir: string; log: (line: string) => void; tuning?: Tuning }) => QueryEngine;
  gate?: (o: GateOptions) => Gate;
  /** The writer's entry file. */
  writerEntry?: string;
  files?: StoreFiles;
}

const GIB = 1024 * 1024 * 1024;
/** Admins are warned when free space comes within this of the floor. */
const LOW_DISK_MARGIN = GIB;
/** The gate's wait for a slot. */
const GATE_WAIT_MS = 30_000;
/** How long close() waits for a start still under way before closing what it made. */
const BOOT_WAIT_MS = 2000;
/** How long close() waits for the engine: its own close takes up to 2 s, and a margin for its timers. */
const ENGINE_CLOSE_MS = 3000;

/** Whether a table applies to an account on this platform (TableDef.platforms). */
export const appliesTo = (t: TableDef, platform: ProviderId): boolean => t.platforms === "all" || t.platforms.includes(platform);

/** The kind of a scope key, for the log line: all, e, a or s. Never its IDs. */
export function scopeKind(key: string): "all" | "e" | "a" | "s" {
  if (key.startsWith("e:")) return "e";
  if (key.startsWith("a:")) return "a";
  if (key.startsWith("s:")) return "s";
  return "all";
}

/** Waits for a promise, or ms, whichever comes first; true when it settled. */
function within(p: Promise<unknown> | null | undefined, ms: number): Promise<boolean> {
  if (!p) return Promise.resolve(true);
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    p.then(
      () => true,
      () => true,
    ),
    new Promise<boolean>((resolve) => {
      timer = setTimeout(() => resolve(false), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

/** An error's class only, for logs: its message could hold what someone's SQL produced, or a path. */
const errorClass = (e: unknown): string => (e instanceof Error ? e.name : typeof e);

const EMPTY_STATS: EngineStats = {
  processes: 0,
  busy: 0,
  served: 0,
  p50Ms: null,
  p95Ms: null,
  killed: { timeout: 0, memory: 0, disk: 0, cancel: 0, crash: 0, pressure: 0 },
  pausedUntil: null,
};

/** What a query needs besides its job: the accounts and entities its trailer names, by display name. */
interface QueryContext {
  scope: QueryScope;
  accounts: readonly Account[];
  entities: readonly Entity[];
}

export class DataPlane {
  readonly #repo: Repo;
  readonly #controlPath: string;
  readonly #config: DataConfig;
  readonly #problems: readonly string[];
  readonly #log: (line: string) => void;
  readonly #tuning: Tuning | undefined;
  readonly #parts: PlaneParts;
  readonly #backend: DataBackend;

  #started = false;
  #closing = false;
  #closed: Promise<void> | null = null;
  #booting: Promise<void> | null = null;
  #unsubscribe: (() => void) | null = null;
  /** Why the plane is failed: a configuration problem, or a part that couldn't start. In the operator's words. */
  #failure: string | null = null;
  #tempDir: string | null = null;
  #host: WriterHost | null = null;
  #engine: QueryEngine | null = null;
  /** PostgreSQL forks the writer only after the engine's first successful start, which makes the base schema. */
  #engineStarted = false;
  #gate: Gate | null = null;
  #jobs = 0;
  #clock: string | null = null;
  #networkStorage = false;
  /** The free space read by recheck(), when it is newer than the writer's metrics. */
  #disk: { freeBytes: number; at: number } | null = null;
  #rechecking: Promise<void> | null = null;
  #bootSettled = false;
  readonly #waiters = new Set<() => void>();

  constructor(o: DataPlaneOptions) {
    this.#repo = o.repo;
    this.#controlPath = o.controlPath;
    this.#config = o.config;
    this.#problems = [...o.problems];
    this.#log = o.log;
    this.#tuning = o.tuning;
    this.#parts = o.parts ?? {};
    this.#backend = o.config.backend === "postgres" ? "postgres" : "sqlite";
    if (o.config.backend === "off") this.#failure = MSG.off;
    else if (this.#problems.length) this.#failure = this.#problems.join(" ");
  }

  // ── State ───────────────────────────────────────────────────────────────────────

  /** Where the plane is in its life, as status() and the routes report it. */
  get state(): PlaneState {
    if (this.#config.backend === "off") return "off";
    if (this.#closing) return "stopping";
    if (this.#failure || this.#engineFailure()) return "failed";
    const host = this.#host;
    if (!host || !this.#engineStarted) return "starting";
    switch (host.writerState) {
      case "failed":
        return "failed";
      case "building":
        return "building";
      case "rebuilding":
        return "rebuilding";
      case "ready":
        return host.placementKnown ? "ready" : "starting";
      default:
        // The writer hasn't said anything yet; a generation it built before is still there to read once the writer has
        // said where it holds each account, since a move that was under way when Keelson stopped must be refused.
        return host.generation !== null && host.placementKnown ? "ready" : "starting";
    }
  }

  #engineFailure(): string | null {
    if (!this.#engine) return null;
    try {
      return this.#engine.report().failed;
    } catch {
      return null;
    }
  }

  /** Why the plane is failed, in the operator's words; null when it isn't. */
  #failureMessage(): string | null {
    if (this.#failure) return this.#failure;
    const engine = this.#engineFailure();
    if (engine) return engine;
    if (this.#host?.writerState === "failed") return this.#host.message ?? "The SQL data's writer failed.";
    return null;
  }

  // ── Life cycle ──────────────────────────────────────────────────────────────────

  /** Returns at once; failures go to the state. */
  start(): void {
    if (this.#started || this.#closing) return;
    this.#started = true;
    if (this.#failure) {
      // A configuration problem: nothing starts, and admins see it in Settings.
      if (this.#config.backend !== "off") this.#log(`data plane failed reason=config problems=${this.#problems.length}`);
      return;
    }
    try {
      this.#host = new WriterHost({
        config: this.#config,
        controlPath: this.#controlPath,
        repo: this.#repo,
        log: this.#log,
        tuning: this.#tuning,
        entry: this.#parts.writerEntry,
        files: this.#parts.files,
        onChange: () => this.#wake(),
      });
    } catch (e) {
      this.#fail("The SQL data's writer couldn't be prepared", e);
      return;
    }
    // Changes notified before the writer is up wait in the host, in order.
    this.#unsubscribe = this.#repo.changes.on((c) => this.notify(c));
    this.#booting = this.#boot()
      .catch((e) => this.#fail("Keelson's SQL data couldn't start", e))
      .finally(() => {
        this.#bootSettled = true;
      });
  }

  async #boot(): Promise<void> {
    const tempDir = await tempFolder("sql");
    if (this.#closing) {
      await rm(tempDir, { recursive: true, force: true });
      return;
    }
    this.#tempDir = tempDir;
    exitSafetyNet.folder(tempDir);

    const slots = this.#backend === "sqlite" ? this.#config.budget.queryProcesses : this.#config.connections;
    const gateOptions: GateOptions = {
      slots,
      queue: Math.max(16, 8 * slots),
      perKeyWaiting: 8,
      perKeyRunning: Math.max(1, slots - 1),
      waitMs: GATE_WAIT_MS,
    };
    this.#gate = this.#parts.gate ? this.#parts.gate(gateOptions) : new QueryGate(gateOptions);
    const engine = this.#parts.engine
      ? this.#parts.engine({ config: this.#config, tempDir, log: this.#log, tuning: this.#tuning })
      : this.#backend === "sqlite"
        ? new QueryPool({ config: this.#config, tempDir, log: this.#log, tuning: this.#tuning })
        : new PostgresEngine({ config: this.#config, log: this.#log });
    this.#engine = engine;

    const storeDir = this.#backend === "sqlite" ? (this.#config.storeDir ?? join(tempDir, "datastore")) : null;
    // A store's folder not made yet (a first start) is judged by the folder it will be made in.
    if (storeDir && onNetworkStorage(storeDir)) {
      this.#networkStorage = true;
      this.#log("data warning network-storage");
    }
    await engine.start();
    if (this.#closing) return;
    this.#engineStarted = true;
    // On PostgreSQL the engine has made the base schema by now, so the writer always finds it.
    this.#host?.start({ tempDir, storeDir, engine });
    this.#wake();
  }

  #fail(what: string, e: unknown): void {
    if (this.#closing) return;
    this.#failure = `${what}: ${e instanceof Error ? e.message : String(e)}`;
    this.#log(`data plane failed reason=start error=${errorClass(e)}`);
    this.#wake();
  }

  /** Stops the writer and the engine without hanging. Idempotent; later calls return the same promise. */
  close(): Promise<void> {
    this.#closed ??= this.#doClose();
    return this.#closed;
  }

  async #doClose(): Promise<void> {
    this.#closing = true;
    this.#wake();
    this.#unsubscribe?.();
    this.#unsubscribe = null;
    // 1. Queued queries get MSG.stopping, and new ones are refused.
    try {
      this.#gate?.close();
    } catch (e) {
      this.#log(`data close gate error=${errorClass(e)}`);
    }
    // A start still under way: its next step sees `closing` and stops; what it made by then is closed below.
    await within(this.#booting, BOOT_WAIT_MS);
    // 2 and 3. Running queries are stopped at once, and the writer finishes or rolls back its transaction.
    const engine = this.#engine;
    const closingEngine = engine
      ? (async () => {
          try {
            await engine.close();
          } catch (e) {
            this.#log(`data close engine error=${errorClass(e)}`);
          }
        })()
      : null;
    await Promise.all([within(closingEngine, ENGINE_CLOSE_MS), this.#host?.stop()]);
    // 4. The temporary folder, with any export nobody sent.
    const dir = this.#tempDir;
    if (dir) {
      await rm(dir, { recursive: true, force: true }).catch(() => {});
      exitSafetyNet.forgetFolder(dir);
    }
    this.#wake();
  }

  /** From repo.changes. */
  notify(c: Change): void {
    if (this.#closing) return;
    this.#host?.notify(c);
  }

  /** Whether this user may run SQL here (Session.sql): false only for a user limited to some entities on a
   *  PostgreSQL whose self-test hasn't passed (engine.hardened isn't true). */
  sqlFor(user: SessionUser): boolean {
    if (this.#backend !== "postgres" || user.entities === null) return true;
    return this.#engine?.hardened === true;
  }

  // ── Queries ─────────────────────────────────────────────────────────────────────

  /** Throws QueryError, DataUnavailable or Busy before the head; a failure after it ends the trailer with `error`.
   *  Writes the query's log line when it ends, however it ends. */
  async query(req: PlaneRequest, signal: AbortSignal): Promise<PlaneResult> {
    const started = performance.now();
    const log = this.#logger("query", req, started);
    let ctx: QueryContext;
    let result: EngineResult;
    try {
      const prepared = this.#prepare(req, false);
      ctx = prepared.ctx;
      result = await this.#gated(
        req.gateKey,
        "query",
        signal,
        (s) => (this.#engine as QueryEngine).run(prepared.job, s),
        (r) => r.end,
      );
    } catch (e) {
      log(0, false, this.#outcome(e, signal));
      throw e;
    }
    const counted = countRows(result.rows);
    const trailer = result.end.then(
      (end) => {
        log(end.rowCount, end.truncated, signal.aborted ? "cancelled" : end.error ? lateOutcome(end.error.message) : "ok");
        return this.#trailer(end, ctx);
      },
      (e: unknown) => {
        // A failure after the head: the rows sent stand, and the trailer says what went wrong.
        log(counted.count(), false, this.#outcome(e, signal));
        const http = toHttp(e);
        return this.#trailer(this.#endWithout(ctx), ctx, { message: http?.message ?? MSG.failed, position: http?.position ?? null });
      },
    );
    return { columns: result.head.columns, rows: counted.rows, trailer };
  }

  /** A refusal's outcome for the log line; the plane's own 403 for a user without SQL here is `unavailable`. */
  #outcome(e: unknown, signal: AbortSignal): QueryOutcome {
    if (e instanceof HttpError && !signal.aborted) return "unavailable";
    return outcomeOf(e, signal.aborted);
  }

  /** A query's result as a CSV file. The route sends the file, then calls cleanup(). Logs `data export`. */
  async exportCsv(req: PlaneRequest, signal: AbortSignal): Promise<PlaneExport> {
    const started = performance.now();
    const log = this.#logger("export", req, started);
    let file: string | null = null;
    try {
      const prepared = this.#prepare(req, true);
      file = prepared.job.exportFile;
      const out = await this.#gated(req.gateKey, "export", signal, (s) => (this.#engine as QueryEngine).exportCsv(prepared.job, s), null);
      file = out.file;
      const end = out.end;
      if (end.error) throw new QueryError(end.error.message, end.error.position, lateOutcome(end.error.message));
      if (signal.aborted) throw signal.reason ?? new Error("aborted");
      log(end.rowCount, end.truncated, "ok");
      const done = out.file;
      file = null;
      return {
        file: done,
        truncated: end.truncated,
        rowCount: end.rowCount,
        cleanup: () => rm(done, { force: true }),
      };
    } catch (e) {
      log(0, false, this.#outcome(e, signal));
      throw e;
    } finally {
      // A file that won't be sent never outlives the request.
      if (file) await rm(file, { force: true }).catch(() => {});
    }
  }

  /** The query's or export's log line, written once. */
  #logger(kind: "query" | "export", req: PlaneRequest, started: number) {
    let done = false;
    return (rows: number, truncated: false | "rows" | "bytes", outcome: QueryOutcome): void => {
      if (done) return;
      done = true;
      const ms = Math.round(performance.now() - started);
      this.#log(
        `data ${kind} user=#${req.user.id} scope=${scopeKind(req.scope.key)} backend=${this.#backend} ms=${ms} rows=${rows} truncated=${truncated || "no"} outcome=${outcome}`,
      );
    };
  }

  /** The refusals before a query runs (the plane's state, the user, the scope, the text), then the job. */
  #prepare(req: PlaneRequest, exporting: boolean): { job: QueryJob; ctx: QueryContext } {
    this.#refuseUnlessReady();
    // The route refuses first; the plane holds the line too, so a route that forgot can't run SQL on a PostgreSQL
    // whose statistics would show other entities' counts.
    if (!this.sqlFor(req.user)) throw new HttpError(403, MSG.limited, "role");
    const allEntities = this.#repo.entities.list();
    const allAccounts = this.#repo.accounts.list();
    let scope: QueryScope;
    try {
      scope = queryScope(req.scope, allEntities, allAccounts);
    } catch (e) {
      if (e instanceof UnreadableScope) this.#log(`data unreadable account=#${e.position}`);
      throw e;
    }
    if (isMoving(scope, this.#host?.placement ?? [], allAccounts)) throw new DataUnavailable(MSG.moving, 1, "moving");

    const plan = !exporting && req.plan;
    const check = checkText(req.sql, { backend: this.#backend, plan });
    if (!check.ok) throw new QueryError(check.message, check.position);
    if (this.#backend === "sqlite" && scope.entities.length > SQLITE_CLOSURE_LIMIT) throw new QueryError(MSG.closure);

    const positional = toPositional(req.sql, this.#backend);
    // Own values only: a name like `constructor` mustn't reach Object's, and only what a process can be sent is bound.
    const params = positional.order.map((name) => {
      const value = Object.hasOwn(req.params, name) ? req.params[name] : null;
      if (value === null || typeof value === "string" || typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value))) return value;
      throw new QueryError(`The value of :${name} must be text, a number, true, false or null.`);
    });
    const id = ++this.#jobs;
    const job: QueryJob = {
      id,
      sql: req.sql,
      positional: positional.text,
      params,
      tables: namedTables(req.sql),
      scope,
      limit: exporting ? this.#config.exportRows : Math.min(Math.max(1, Math.floor(req.limit) || 1), this.#config.rows),
      maxBytes: exporting ? this.#config.exportBytes : this.#config.resultBytes,
      timeoutMs: exporting ? this.#config.exportTimeoutMs : this.#config.timeoutMs,
      plan,
      exportFile: exporting ? join(this.#tempDir as string, `export-${id}-${randomBytes(6).toString("hex")}.csv`) : null,
      clock: this.#clock,
    };
    const own = new Set(scope.accounts);
    const closure = new Set(scope.entities.map((e) => e.entityId));
    return {
      job,
      ctx: { scope, accounts: allAccounts.filter((a) => own.has(a.id)), entities: allEntities.filter((e) => closure.has(e.id)) },
    };
  }

  /** A plane that can't run a query now says why, with 503 code `data`. */
  #refuseUnlessReady(): void {
    switch (this.state) {
      case "off":
        throw new DataUnavailable(MSG.off);
      case "stopping":
        throw new DataUnavailable(MSG.stopping);
      case "failed":
        throw new DataUnavailable(MSG.unreachable);
      case "starting":
      case "building":
        throw new DataUnavailable(MSG.preparing, 5);
      case "ready":
      case "rebuilding":
        break;
    }
    if (!this.#engine || !this.#gate) throw new DataUnavailable(MSG.preparing, 5);
    // Until the writer has said where it holds each account, a move under way when Keelson stopped can't be told.
    if (this.#host && !this.#host.placementKnown) throw new DataUnavailable(MSG.preparing, 5);
    const free = this.#freeBytes();
    if (this.#backend === "sqlite" && free !== null && free < this.#config.diskFloorBytes) throw new DataUnavailable(MSG.diskFull, 60, "disk");
  }

  /** The newest reading of the store's free space: the writer's metrics, or recheck()'s own when it is newer. */
  #freeBytes(): number | null {
    const host = this.#host;
    const metrics = host?.metrics ?? null;
    const disk = this.#disk;
    if (disk && (!metrics || disk.at >= (host?.metricsAt ?? 0))) return disk.freeBytes;
    return metrics?.freeBytes ?? null;
  }

  /**
   * Runs work through the gate and gives back what it resolves with, while the slot stays held until `until` of it
   * settles: a query's slot is free only once its rows are done, not when its head is known.
   */
  #gated<T>(
    key: string,
    kind: "query" | "export",
    signal: AbortSignal,
    work: (s: AbortSignal) => Promise<T>,
    until: ((value: T) => Promise<unknown>) | null,
  ): Promise<T> {
    const gate = this.#gate;
    if (!gate) return Promise.reject(new DataUnavailable(MSG.preparing, 5));
    return new Promise<T>((resolve, reject) => {
      let given = false;
      const done = gate.run(key, kind, signal, async (s) => {
        const value = await work(s);
        given = true;
        resolve(value);
        if (until) await until(value).catch(() => {});
      });
      done.catch((e: unknown) => {
        if (!given) reject(e);
      });
    });
  }

  /** An end record for a query whose engine failed after its head: what the host knows stands in for its snapshot. */
  #endWithout(ctx: QueryContext): EngineEnd {
    const projected = ctx.scope.accounts.flatMap((id) => {
      const p = this.#host?.projectedOf(id);
      return p ? [{ accountId: id, scanId: p.scanId, seq: p.seq, projectedAt: p.projectedAt }] : [];
    });
    return {
      truncated: false,
      rowCount: 0,
      elapsedMs: 0,
      generation: this.#host?.generation ?? 0,
      projected,
      read: [],
      status: [],
      plan: null,
      error: null,
    };
  }

  /** The trailer: the tables read, the notes, and the freshness, from the engine's end record and the host's memory. */
  #trailer(end: EngineEnd, ctx: QueryContext, error = end.error): QueryTrailer {
    const tables: TableUse[] = [];
    const notes: QueryNote[] = [];
    const seen = new Set<string>();
    for (const name of end.read) {
      const def = TABLE_BY_NAME.get(name);
      if (!def || seen.has(def.name)) continue;
      seen.add(def.name);
      const rows = end.status.filter((s) => s.table === name || s.table === def.name).flatMap((s) => s.rows);
      const states = rows.map((r) => ({ accountId: r.accountId, state: r.state, reason: r.reason }));
      tables.push(this.#tableUse(def, ctx, states));
      notes.push(...this.#notes(def, ctx, states));
    }
    return {
      truncated: end.truncated,
      elapsedMs: end.elapsedMs,
      backend: this.#backend,
      tables,
      notes,
      freshness: this.#freshnessOf(end, ctx),
      plan: end.plan,
      error,
    };
  }

  /** How a table stands in a scope: account tables count the scope's accounts it applies to, and their states. */
  #tableUse(def: TableDef, ctx: QueryContext, states: readonly { accountId: string; state: string }[]): TableUse {
    if (def.scope !== "account") return { table: def.name, scope: def.scope, applies: null, read: 0, partial: 0, unknown: 0 };
    const applying = new Set(ctx.accounts.filter((a) => appliesTo(def, a.provider)).map((a) => a.id));
    const mine = states.filter((s) => applying.has(s.accountId));
    const partial = mine.filter((s) => s.state === "partial").length;
    const unknown = mine.filter((s) => s.state === "unknown").length;
    return { table: def.name, scope: def.scope, applies: applying.size, read: Math.max(0, applying.size - partial - unknown), partial, unknown };
  }

  /** One note per table, state and reason, naming every account of the scope it concerns; and the notes for tables that don't apply. */
  #notes(def: TableDef, ctx: QueryContext, states: readonly { accountId: string; state: string; reason: string | null }[]): QueryNote[] {
    const notes: QueryNote[] = [];
    const byId = new Map(ctx.accounts.map((a) => [a.id, a]));
    const groups = new Map<string, { kind: "unknown" | "partial"; reason: string; ids: string[] }>();
    for (const s of states) {
      if (s.state !== "unknown" && s.state !== "partial") continue;
      const account = byId.get(s.accountId);
      if (!account || (def.scope === "account" && !appliesTo(def, account.provider))) continue;
      const reason = s.reason ?? "";
      const key = `${s.state}\u0000${reason}`;
      const group = groups.get(key) ?? { kind: s.state, reason, ids: [] };
      if (!group.ids.includes(s.accountId)) group.ids.push(s.accountId);
      groups.set(key, group);
    }
    for (const kind of ["unknown", "partial"] as const) {
      for (const g of groups.values()) {
        if (g.kind !== kind) continue;
        notes.push({
          kind,
          table: def.name,
          text: g.reason,
          accounts: g.ids.flatMap((id) => {
            const a = byId.get(id);
            return a ? [{ id: a.id, name: displayName(a), platform: a.provider }] : [];
          }),
          entities: [],
        });
      }
    }
    if (def.scope !== "account") return notes;
    // A table only of the per-entity view from outside (Sonar's): PROVIDER_INFO says which provider that is.
    const sonar = def.platforms !== "all" && def.platforms.length === 1 && PROVIDER_INFO[def.platforms[0]].perEntity === true;
    if (sonar) {
      // Sonar's tables: say which entities of the view Sonar doesn't watch.
      const watched = new Set(
        this.#repo.accounts
          .list()
          .filter((a) => PROVIDER_INFO[a.provider].perEntity === true)
          .map((a) => a.entityId),
      );
      const unwatched = ctx.entities.filter((e) => !watched.has(e.id));
      if (unwatched.length)
        notes.push({ kind: "sonar_off", table: def.name, text: MSG.sonarOff, accounts: [], entities: unwatched.map((e) => ({ id: e.id, name: e.name })) });
      // A narrowed view of an entity Sonar watches (one Cloudflare account) has none of Sonar's accounts either.
      if (unwatched.length < ctx.entities.length && !ctx.accounts.some((a) => appliesTo(def, a.provider)))
        notes.push({ kind: "not_applicable", table: def.name, text: MSG.notApplicable, accounts: [], entities: [] });
    } else if (!ctx.accounts.some((a) => appliesTo(def, a.provider))) {
      notes.push({ kind: "not_applicable", table: def.name, text: MSG.notApplicable, accounts: [], entities: [] });
    }
    return notes;
  }

  /** Whether an account is behind, against the projected scan a query's snapshot saw. */
  #behindIn(accountId: string, projected: ReadonlyMap<string, number | null>): boolean {
    const host = this.#host;
    if (!host) return false;
    const latest = host.latestDone(accountId);
    if (host.projectedOf(accountId)?.entityPending) return true;
    if (!projected.has(accountId)) return latest !== null;
    return projected.get(accountId) !== latest;
  }

  #freshnessOf(end: EngineEnd, ctx: QueryContext): Freshness {
    const projected = new Map(end.projected.map((p) => [p.accountId, p.scanId]));
    const behind = ctx.accounts.filter((a) => this.#behindIn(a.id, projected)).map((a) => ({ id: a.id, name: displayName(a) }));
    const own = new Set(ctx.scope.accounts);
    let seq = 0;
    let asOf: string | null = null;
    for (const p of end.projected) {
      if (!own.has(p.accountId)) continue;
      if (p.seq > seq) seq = p.seq;
      if (asOf === null || p.projectedAt > asOf) asOf = p.projectedAt;
    }
    const rebuilding = this.state === "rebuilding";
    // While the writer is down nothing is applied, so every view counts as behind.
    const stalled = !!this.#host?.restarting;
    return {
      state: rebuilding ? "rebuilding" : behind.length || stalled ? "behind" : "ready",
      generation: end.generation,
      version: `${end.generation}.${seq}`,
      asOf,
      behind,
      frozenAt: rebuilding ? (this.#host?.frozenAt ?? null) : null,
    };
  }

  // ── Schema, coverage, status ────────────────────────────────────────────────────

  /** GET /api/data/schema: from the catalog and the generation's shapes; only `accounts` depends on the scope. */
  schema(scope: Scope): SchemaResponse {
    this.#schema ??= TABLES.map((t) => schemaTable(t));
    return {
      backend: this.#backend,
      tables: this.#schema.map((t) => {
        const def = TABLE_BY_NAME.get(t.name) as TableDef;
        return { ...t, accounts: def.scope === "account" ? scope.accounts.filter((a) => appliesTo(def, a.provider)).length : null };
      }),
      helpers: HELPERS.map((h) => ({
        name: h.name,
        signature: helperSignature(h),
        returns: h.returns,
        description: h.description,
      })),
    };
  }
  #schema: SchemaTable[] | null = null;

  /** GET /api/data/coverage: from WriterHost's memory, filtered to the scope's accounts. */
  coverage(scope: Scope): CoverageResponse {
    const accounts = scope.accounts;
    const closure = new Set(accounts.map((a) => a.entityId));
    if (scope.entity) closure.add(scope.entity.id);
    const ctx: QueryContext = {
      scope: {
        key: scope.key,
        entities: [...closure].map((entityId) => ({ entityId, accounts: [] })),
        accounts: accounts.map((a) => a.id),
        narrowed: false,
        signature: "",
      },
      accounts,
      entities: this.#repo.entities.list().filter((e) => closure.has(e.id)),
    };
    const tables: TableUse[] = [];
    const notes: QueryNote[] = [];
    for (const def of TABLES) {
      if (def.scope !== "account") continue;
      const applying = accounts.filter((a) => appliesTo(def, a.provider));
      if (!applying.length) continue;
      const states = applying.flatMap((a) => {
        const t = this.#host?.projectedOf(a.id)?.tables.find((s) => s.table === def.name);
        return t ? [{ accountId: a.id, state: t.state, reason: t.reason }] : [];
      });
      const partial = states.filter((s) => s.state === "partial").length;
      const unknown = states.filter((s) => s.state === "unknown").length;
      const read = states.filter((s) => s.state === "read").length;
      tables.push({ table: def.name, scope: def.scope, applies: applying.length, read, partial, unknown });
      notes.push(...this.#notes(def, ctx, states));
    }
    return { tables, notes };
  }

  /** GET /api/data/status: scoped for everyone; `admin` only when the user's role has `settings`. */
  status(user: SessionUser, scope: Scope): DataStatus {
    const state = this.state;
    const host = this.#host;
    const behind = host ? scope.accounts.filter((a) => host.isBehind(a.id)).map((a) => ({ id: a.id, name: displayName(a) })) : [];
    const stalled = !!host?.restarting;
    const status: DataStatus = {
      backend: this.#config.backend === "off" ? "off" : this.#backend,
      state: state === "starting" || state === "building" ? "building" : state === "ready" ? (behind.length || stalled ? "updating" : "ready") : state,
      sql: this.sqlFor(user),
      generation: host?.generation ?? null,
      builtAt: host?.lastBuild?.finishedAt ?? null,
      updatedAt: this.#updatedAt(scope),
      behind,
      // Over the scope's own accounts: the writer's figures are instance-wide, and are for admins only.
      progress:
        host?.fullBuild && (state === "building" || state === "rebuilding")
          ? { done: scope.accounts.filter((a) => host.projectedInBuild(a.id)).length, total: scope.accounts.length }
          : null,
    };
    if (can(user.role, "settings")) status.admin = this.#admin();
    return status;
  }

  #updatedAt(scope: Scope): string | null {
    let newest: string | null = null;
    for (const a of scope.accounts) {
      const at = this.#host?.projectedOf(a.id)?.projectedAt;
      if (at && (newest === null || at > newest)) newest = at;
    }
    return newest;
  }

  /** ScanStatus.data, how current the SQL data is for a view: the newest projected_at among the scope's accounts, and how many of them are behind. */
  freshness(scope: Scope): { updatedAt: string | null; behind: number } {
    const host = this.#host;
    return { updatedAt: this.#updatedAt(scope), behind: host ? scope.accounts.filter((a) => host.isBehind(a.id)).length : 0 };
  }

  /** Instance-wide numbers for admins, from memory. */
  #admin(): DataAdminStatus {
    const host = this.#host;
    const metrics = host?.metrics ?? null;
    const accounts = this.#repo.accounts.list();
    const entities = this.#repo.entities.list();
    const names = new Map(accounts.map((a) => [a.id, displayName(a)]));
    const entityNames = new Map(entities.map((e) => [e.id, e.name]));
    let report: ReturnType<QueryEngine["report"]> | null = null;
    try {
      report = this.#engine?.report() ?? null;
    } catch {
      report = null;
    }
    let stats: EngineStats = EMPTY_STATS;
    try {
      stats = this.#engine?.stats() ?? EMPTY_STATS;
    } catch {
      stats = EMPTY_STATS;
    }
    let gate = { running: 0, waiting: 0, refused: 0 };
    try {
      gate = this.#gate?.stats() ?? gate;
    } catch {
      // A gate that can't count reports nothing.
    }

    const warnings: string[] = [];
    if (this.#networkStorage) warnings.push(NETWORK_STORAGE);
    const free = this.#freeBytes();
    if (free !== null && this.#backend === "sqlite" && free < this.#config.diskFloorBytes + LOW_DISK_MARGIN)
      warnings.push(`The disk that holds the SQL data has ${gb(free)} GB free. Queries and updates stop below ${gb(this.#config.diskFloorBytes)} GB.`);
    if (this.#backend === "sqlite" && entities.length > SQLITE_CLOSURE_LIMIT) warnings.push("PostgreSQL is recommended for more than 500 entities.");
    if (host?.restarting) warnings.push("Updates to the SQL data are paused while its writer restarts.");
    if (host?.message && host.writerState !== "failed") warnings.push(host.message);
    for (const w of report?.warnings ?? []) warnings.push(w);

    const behindIds = host ? accounts.filter((a) => host.isBehind(a.id)) : [];
    let oldest: string | null = null;
    for (const a of behindIds) {
      const since = host?.behindSince(a.id) ?? null;
      if (since && (oldest === null || since < oldest)) oldest = since;
    }
    const progress = host?.progress;
    const describe = (w: WorkRef): string => workName(w, names, entityNames);
    return {
      target:
        this.#backend === "sqlite"
          ? `SQLite in ${this.#config.storeDir ?? (this.#tempDir ? join(this.#tempDir, "datastore") : "Keelson's temporary folder")}`
          : this.#config.owner
            ? describePg(this.#config.owner)
            : "PostgreSQL",
      message: this.#failureMessage(),
      warnings,
      pending: (host?.pending ?? 0) + (host?.queued ?? 0),
      progress: progress && progress.total !== null ? { done: progress.done, total: progress.total } : null,
      dataBytes: metrics?.dataBytes ?? null,
      walBytes: metrics?.walBytes ?? null,
      freeBytes: free,
      floorBytes: this.#config.diskFloorBytes,
      lastBuild: host?.lastBuild
        ? { startedAt: host.lastBuild.startedAt, finishedAt: host.lastBuild.finishedAt, ms: host.lastBuild.ms, rows: host.lastBuild.rows }
        : null,
      writer: {
        state: host?.running ? "running" : host?.restarting ? "restarting" : "stopped",
        rssBytes: metrics?.rssBytes ?? null,
        heapUsedBytes: metrics?.heapUsedBytes ?? null,
        heapLimitBytes: metrics?.heapLimitBytes ?? this.#config.budget.writerMemoryMb * 1024 * 1024,
        restarts: host?.restarts ?? 0,
        lastExit: host?.lastExit ?? null,
        unit: host?.working ? describe(host.working) : null,
        pausedUntil: host?.pausedUntil ?? null,
      },
      behind: { accounts: behindIds.length, oldestSince: oldest },
      skipped: (host?.skipped ?? []).map((s) => ({
        account: "accountId" in s.work ? (names.get(s.work.accountId) ?? s.work.accountId) : describe(s.work),
        reason:
          s.cause === "memory"
            ? `Preparing ${describe(s.work)} ran the writer out of memory twice. An admin can raise KEELSON_DATA_WRITER_MEMORY.`
            : `Preparing ${describe(s.work)} stopped the writer twice.`,
      })),
      pool: { ...stats, ...gate },
      postgres: report?.postgres ?? null,
    };
  }

  /** An admin asked for a full build; does nothing while one runs. */
  rebuild(): void {
    const host = this.#host;
    if (!host || this.#closing) return;
    if (host.writerState === "building" || host.writerState === "rebuilding" || host.rebuildRequested) return;
    host.rebuild();
  }

  /** POST /api/data/check: the engine's recheck() and the storage checks; the result shows in status. Calls made
   *  while one runs share it, so the engine is never started twice at once. */
  recheck(): Promise<void> {
    this.#rechecking ??= this.#doRecheck().finally(() => {
      this.#rechecking = null;
    });
    return this.#rechecking;
  }

  async #doRecheck(): Promise<void> {
    if (this.#closing) return;
    if (this.#backend === "sqlite") {
      const dir = this.#config.storeDir ?? (this.#tempDir ? join(this.#tempDir, "datastore") : null);
      this.#networkStorage = !!dir && onNetworkStorage(dir);
      const bytes = dir ? freeSpace(dir) : null;
      if (bytes !== null) this.#disk = { freeBytes: bytes, at: Date.now() };
    }
    const engine = this.#engine;
    if (!engine) return;
    // A PostgreSQL that couldn't be reached at start is tried again, and the writer starts once it answers; not
    // while the first start is still under way.
    if (this.#bootSettled && !this.#engineStarted && this.#tempDir && this.#failure && !this.#problems.length) {
      try {
        await engine.start();
        if (this.#closing) return;
        this.#failure = null;
        this.#engineStarted = true;
        this.#host?.start({
          tempDir: this.#tempDir,
          storeDir: this.#backend === "sqlite" ? (this.#config.storeDir ?? join(this.#tempDir, "datastore")) : null,
          engine,
        });
      } catch (e) {
        this.#fail("Keelson's SQL data couldn't start", e);
        return;
      } finally {
        this.#wake();
      }
    }
    await engine.recheck();
    this.#wake();
  }

  // ── Waiting ─────────────────────────────────────────────────────────────────────

  /** What idle() still waits for: empty when the plane has caught up with `target`. */
  #waitingFor(target: number): string[] {
    const host = this.#host;
    const state = this.state;
    const waiting: string[] = [];
    if (state !== "ready") waiting.push(`the state to be ready (it is ${state})`);
    if (!host) return waiting;
    if (host.applied < target) waiting.push(`change ${target} to be applied (${host.applied} is)`);
    if (host.queued > 0) waiting.push(`${host.queued} changes held in Keelson`);
    if (host.pending > 0) waiting.push(`${host.pending} changes pending in the writer`);
    if (host.rebuildRequested) waiting.push("a rebuild that was asked for");
    return waiting;
  }

  /** Resolves once every change notified before the call is applied (the writer's `applied`), the state is ready, nothing is
   *  pending and no build runs; rejects after ms (default 30,000) with an Error naming what it waited for. A plane that
   *  is failed or stopping rejects at once, saying so. */
  idle(ms = 30_000): Promise<void> {
    const target = this.#host?.notified ?? 0;
    return new Promise<void>((resolve, reject) => {
      let timer: NodeJS.Timeout | undefined;
      const finish = (error: Error | null): void => {
        this.#waiters.delete(check);
        clearTimeout(timer);
        if (error) reject(error);
        else resolve();
      };
      const check = (): void => {
        const state = this.state;
        if (state === "failed" || state === "stopping" || state === "off") {
          const why = state === "failed" ? `: ${this.#failureMessage() ?? "no reason given"}` : "";
          finish(new Error(`The SQL data can't become idle: the plane is ${state}${why}`));
          return;
        }
        if (!this.#waitingFor(target).length) finish(null);
      };
      this.#waiters.add(check);
      timer = setTimeout(() => finish(new Error(`The SQL data wasn't idle after ${ms} ms: waiting for ${this.#waitingFor(target).join(", ")}.`)), ms);
      check();
    });
  }

  #wake(): void {
    for (const check of [...this.#waiters]) check();
  }

  /** Tests only: each method throws unless the plane was made with `tuning`. */
  get test(): PlaneTestHooks {
    const allowed = (): WriterHost | null => {
      if (!this.#tuning) throw new Error("DataPlane.test is for tests: make the plane with `tuning`.");
      return this.#host;
    };
    return {
      pause: (on) => allowed()?.pause(on),
      hold: (at) => allowed()?.hold(at),
      clock: (iso) => {
        const host = allowed();
        this.#clock = iso;
        host?.clock(iso);
      },
      refresh: () => allowed()?.refresh(),
    };
  }
}

const gb = (bytes: number): string => (bytes / GIB).toFixed(1);

/** Whether a message is a sentence of MSG made with some number: its text around the number, with digits between. */
function madeWithNumber(message: string, make: (n: number) => string): boolean {
  const [before, after] = make(987654321).split("987654321");
  if (!message.startsWith(before) || !message.endsWith(after) || message.length <= before.length + after.length) return false;
  return /^\d+(\.\d+)?$/.test(message.slice(before.length, message.length - after.length));
}

/**
 * What stopped a query after its head, for its log line. EngineEnd carries only the message, so the guards' fixed sentences are
 * recognised, whatever their numbers; anything else is the query's own error.
 */
export function lateOutcome(message: string): QueryOutcome {
  if (madeWithNumber(message, MSG.timeout)) return "timeout";
  if (madeWithNumber(message, MSG.memory) || message === MSG.oom) return "memory";
  if (madeWithNumber(message, MSG.temp)) return "temp";
  if (message === MSG.pressure) return "pressure";
  if (message === MSG.crashed) return "crash";
  if (message === MSG.quarantined) return "quarantined";
  if (message === MSG.stopping || message === MSG.unreachable) return "unavailable";
  return "query";
}

/**
 * The rows passed on, counted as they go, for the log line of a query that fails after its head. Each chunk holds whole
 * rows as JSON arrays: a row starts at each "[" outside a string at depth 0. UTF-8's bytes past ASCII never look like
 * a quote, a backslash or a bracket.
 */
export function countRows(rows: AsyncIterable<Uint8Array>): { rows: AsyncIterable<Uint8Array>; count(): number } {
  let count = 0;
  let depth = 0;
  let inString = false;
  let escaped = false;
  async function* pass(): AsyncGenerator<Uint8Array> {
    for await (const chunk of rows) {
      for (const b of chunk) {
        if (inString) {
          if (escaped) escaped = false;
          else if (b === 0x5c) escaped = true;
          else if (b === 0x22) inString = false;
        } else if (b === 0x22) inString = true;
        else if (b === 0x5b || b === 0x7b) {
          if (depth === 0) count++;
          depth++;
        } else if (b === 0x5d || b === 0x7d) depth--;
      }
      yield chunk;
    }
  }
  return { rows: pass(), count: () => count };
}

/** A work item in admins' words: admins see every account, so names are shown. */
function workName(w: WorkRef, accounts: ReadonlyMap<string, string>, entities: ReadonlyMap<number, string>): string {
  const account = (id: string) => accounts.get(id) ?? "an account that was removed";
  switch (w.kind) {
    case "account":
      return `the account ${account(w.accountId)}`;
    case "image":
      return `an image of ${account(w.accountId)}`;
    case "repository":
      return `the dependencies of ${w.unit} in ${account(w.accountId)}`;
    case "history":
      return `the history of ${account(w.accountId)} for ${w.day}`;
    case "entity":
      return `the entity ${entities.get(w.entityId) ?? "that was removed"}`;
    case "global":
      return "the tables for every entity";
    case "build":
      return w.entityId === null ? "a build of the tables for every entity" : `a build of the entity ${entities.get(w.entityId) ?? "that was removed"}`;
  }
}

/** A catalog table as the schema lists it, without `accounts`, which depends on the scope. */
function schemaTable(t: TableDef): SchemaTable {
  // Stored copies of renamed columns are named by their old name; their new name is the column that lists it.
  const renamedTo = new Map<string, string>();
  for (const c of t.columns) for (const old of c.renamedFrom ?? []) renamedTo.set(old, c.name);
  const columns: SchemaColumn[] = columnsOf(t).map((c) => ({
    name: c.name,
    type: c.type,
    nullable: c.nullable,
    nullMeans: c.nullMeans ?? "unknown",
    description: c.description,
    values: c.values ? [...c.values] : null,
    role: c.role ?? null,
    joins: (c.joins ?? []).map((j) => ({ ...j })),
    pii: !!c.pii,
    renamedTo: renamedTo.get(c.name) ?? null,
    // The main process never opens the data store, so it can't tell a column the generation lacks (see the notes).
    arriving: false,
  }));
  return {
    name: t.name,
    group: t.group,
    scope: t.scope,
    description: t.description,
    columns,
    key: keyOf(t),
    platforms: t.platforms === "all" ? "all" : [...t.platforms],
    renamedFrom: [...(t.renamedFrom ?? [])],
    accounts: null,
  };
}
