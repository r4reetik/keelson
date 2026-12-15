// The PostgreSQL sink: what the writer writes through when the data store is a
// PostgreSQL database. Rows are copied in with COPY, builds are made in a schema of their
// own and swapped in with renames, and a sentinel says whether the tables survived a crash.
//
// Every logical table exists once, for every entity, so making and dropping an entity's
// tables is nothing outside a build. The writer's one connection is used by one thing at a
// time: a transaction, a read, or the background drop of the previous generation.

import { TABLES, TABLE_BY_NAME, columnsOf, keyOf, shapeHash, shapeOf, standardColumns } from "../../shared/data/catalog.ts";
import type { DataBackend, TableDef, TableGroup } from "../../shared/data/types.ts";
import { checkRelations } from "../postgres/checks.ts";
import { PgConnection, PgError, quoteIdent } from "../postgres/client.ts";
import { PG_LAYOUT, PG_TYPES, type PgNames, helperSql, indexSql, pgNames, tableSql } from "../postgres/ddl.ts";
import { copyText, textArray } from "../postgres/types.ts";
import type { PgConfig } from "../postgres/url.ts";
import type { Row } from "../project/types.ts";
import type { AccountState, KeyTuple, Sink, SinkHooks, SinkState, SinkTx, SqlValue, Stmt } from "./sink.ts";
import { keyType, pgKeyExpr, pgKeyOf } from "./statements.ts";

const SWAP_RETRY_MS = 30_000;
const DROP_RETRY_MS = 10_000;
/** After this long, keelson_old is tried every minute and admins are told: the longest export and a minute. */
const DROP_PATIENCE_MS = 6 * 60_000;
const OLD_SCHEMA_WARNING = "An old copy of the SQL data is still in PostgreSQL (schema keelson_old). Keelson keeps trying to drop it.";

const q = quoteIdent;

/** The writer's connection was lost and the data store isn't what the sink held when it came back: a restart or a
 *  failover emptied unlogged tables, or the state moved on. Every call fails with it until open() reads the store again. */
export class PgSinkLost extends Error {
  constructor() {
    super("The connection to PostgreSQL was lost, and the SQL data changed meanwhile. The writer opens it again before it goes on.");
    this.name = "PgSinkLost";
  }
}

/** A writer's parameter in text form. */
function param(v: SqlValue): string | null {
  if (v === null) return null;
  if (typeof v === "boolean") return v ? "true" : "false";
  return String(v);
}

/** The statements of one runMany pipeline. */
const PIPELINE_STEPS = 5_000;
const isLockFailure = (e: unknown): boolean => e instanceof PgError && (e.code === "55P03" || e.code === "57014" || e.code === "40P01");

interface Build {
  generation: number;
  full: boolean;
  /** The logical tables this build writes, in keelson_next. */
  tables: Set<string>;
}

const sleep = (ms: number) =>
  new Promise<void>((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });

/** `swapRetryMs` and `dropRetryMs` are for tests only: how long a swap that couldn't get its locks waits (30 s), and how
 *  often keelson_old is tried (10 s). Production never sets them. */
export function pgSink(o: { owner: PgConfig; rolePrefix: string; unlogged: boolean; hooks: SinkHooks; swapRetryMs?: number; dropRetryMs?: number }): Sink {
  return new PgSink(o);
}

class PgSink implements Sink {
  readonly backend: DataBackend = "postgres";
  readonly #owner: PgConfig;
  readonly #names: PgNames;
  readonly #unlogged: boolean;
  readonly #hooks: SinkHooks;
  readonly #swapRetryMs: number;
  readonly #dropRetryMs: number;
  #conn: PgConnection | null = null;
  #turn: Promise<unknown> = Promise.resolve();
  #closed = false;
  #generation: number | null = null;
  #stateUnlogged: boolean | null = null;
  #build: Build | null = null;
  /** Each placed account's entity and platform: what insert adds as the standard columns. */
  readonly #placement = new Map<string, { entityId: number; platform: string }>();
  #dropping: Promise<void> | null = null;
  /** open() has read the store, so a later connection is a reconnect, checked against what the sink holds. */
  #opened = false;
  #lost: PgSinkLost | null = null;
  #dropTimer: NodeJS.Timeout | null = null;

  constructor(o: { owner: PgConfig; rolePrefix: string; unlogged: boolean; hooks: SinkHooks; swapRetryMs?: number; dropRetryMs?: number }) {
    this.#owner = o.owner;
    this.#names = pgNames(o.owner, o.rolePrefix);
    this.#unlogged = o.unlogged;
    this.#hooks = o.hooks;
    this.#swapRetryMs = o.swapRetryMs ?? SWAP_RETRY_MS;
    this.#dropRetryMs = o.dropRetryMs ?? DROP_RETRY_MS;
  }

  /** One user of the connection at a time. `opening` is open()'s, which reads the store whatever happened before. */
  #exclusive<T>(fn: (c: PgConnection) => Promise<T>, opening = false): Promise<T> {
    const run = this.#turn.then(async () => fn(await this.#connection(opening)));
    this.#turn = run.catch(() => {});
    return run;
  }

  async #connection(opening: boolean): Promise<PgConnection> {
    if (this.#closed) throw new Error("The PostgreSQL sink is closed.");
    if (this.#lost && !opening) throw this.#lost;
    if (this.#conn && !this.#conn.broken) return this.#conn;
    const c = await PgConnection.connect(this.#owner, { applicationName: "keelson-writer" });
    try {
      await c.simple("SET synchronous_commit = off; SET maintenance_work_mem = '512MB'; SET lock_timeout = '10s'; SET statement_timeout = 0");
      // A reconnect: what the sink holds is only true while the store still holds it.
      if (this.#opened && !opening) await this.#verify(c);
    } catch (e) {
      await c.close().catch(() => {});
      throw e;
    }
    this.#conn = c;
    return c;
  }

  /** The state, the sentinel and the build are what the sink last saw; otherwise it is lost until open(). */
  async #verify(c: PgConnection): Promise<void> {
    const state = await c.query("SELECT generation, building FROM keelson_private.state WHERE id = 1");
    const [generation, building] = state.rows[0] ?? [];
    const sentinel = await c.query("SELECT generation FROM keelson_private.sentinel");
    const held = new Set(sentinel.rows.map((r) => Number(r[0])));
    const next = await c.query("SELECT pg_catalog.to_regnamespace('keelson_next') IS NOT NULL");
    const asNumber = (v: unknown) => (v === null || v === undefined ? null : Number(v));
    const current = this.#generation;
    const build = this.#build;
    const same =
      (current === null || (asNumber(generation) === current && held.has(current))) &&
      (build === null || (asNumber(building) === build.generation && next.rows[0]?.[0] === true));
    if (same) return;
    this.#lost = new PgSinkLost();
    this.#hooks.log("data postgres writer reconnected to changed data; it opens the store again");
    throw this.#lost;
  }

  /** Where a logical table's rows go now: the build's schema for the tables it writes, else keelson. */
  #where(table: string): string {
    return this.#build?.tables.has(table) ? "keelson_next" : "keelson";
  }

  #qualified(table: string): string {
    return `${this.#where(table)}.${q(table)}`;
  }

  /** {table} in a statement, for each logical table it names. */
  #sql(stmt: Stmt): string {
    return stmt.postgres.replace(/\{([a-z_][a-z0-9_]*)\}/g, (whole, name: string) => (TABLE_BY_NAME.get(name)?.name === name ? this.#qualified(name) : whole));
  }

  /** The generation private rows are written to: the build's, else the current one. */
  #writing(): number {
    const g = this.#build?.generation ?? this.#generation;
    if (g === null) throw new Error("The PostgreSQL data store has no generation to write to yet.");
    return g;
  }

  open(): Promise<SinkState> {
    return this.#exclusive(async (c) => {
      this.#lost = null;
      const state = await c.query("SELECT layout, generation, building, unlogged FROM keelson_private.state WHERE id = 1");
      const [layout, generation, building, unlogged] = state.rows[0] ?? [];
      const sentinel = await c.query("SELECT generation FROM keelson_private.sentinel");
      const held = new Set(sentinel.rows.map((r) => Number(r[0])));
      this.#stateUnlogged = unlogged === true;
      // A generation is only trusted when the sentinel, which has the data tables' persistence, still holds it: a crash or a
      // failover empties unlogged tables. A store of another layout, or made with the other persistence, is built again.
      const usable =
        generation !== null &&
        generation !== undefined &&
        held.has(Number(generation)) &&
        Number(layout) === PG_LAYOUT &&
        this.#stateUnlogged === this.#unlogged;
      this.#generation = usable ? Number(generation) : null;
      const next = await c.query("SELECT pg_catalog.to_regnamespace('keelson_next') IS NOT NULL");
      this.#build = null;
      let resumable: SinkState["building"] = null;
      if (building !== null && building !== undefined && next.rows[0]?.[0] === true) {
        const g = Number(building);
        const done = await c.query("SELECT key FROM keelson_private.meta WHERE generation = $1 AND key LIKE 'build:done:%'", [String(g)]);
        resumable = { generation: g, done: done.rows.map((r) => Number(String(r[0]).slice("build:done:".length))).filter(Number.isFinite) };
      }
      const meta: Record<string, string> = {};
      const accounts = new Map<string, AccountState>();
      this.#placement.clear();
      if (this.#generation !== null) {
        const g = String(this.#generation);
        for (const [key, value] of (await c.query("SELECT key, value FROM keelson_private.meta WHERE generation = $1", [g])).rows)
          meta[String(key)] = String(value);
        const rows = await c.query(
          `SELECT account_id, entity_id, platform, moving_from, scan_id, seq,
                  to_char(projected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), history_day::text, history_scan_id, history_filled
           FROM keelson_private.accounts WHERE generation = $1`,
          [g],
        );
        for (const [accountId, entityId, platform, movingFrom, scanId, seq, projectedAt, historyDay, historyScanId, historyFilled] of rows.rows) {
          const a: AccountState = {
            accountId: String(accountId),
            entityId: Number(entityId),
            platform: String(platform) as AccountState["platform"],
            movingFrom: movingFrom === null ? null : Number(movingFrom),
            scanId: scanId === null ? null : Number(scanId),
            seq: Number(seq),
            projectedAt: String(projectedAt),
            historyDay: historyDay === null ? null : String(historyDay),
            historyScanId: historyScanId === null ? null : Number(historyScanId),
            historyFilled: historyFilled === true,
          };
          accounts.set(a.accountId, a);
          this.#placement.set(a.accountId, { entityId: a.entityId, platform: a.platform });
        }
      }
      this.#opened = true;
      return { generation: this.#generation, building: resumable, meta, accounts };
    }, true);
  }

  tx<T>(fn: (w: SinkTx) => Promise<T>): Promise<T> {
    return this.#exclusive(async (c) => {
      await c.simple("BEGIN");
      try {
        const result = await fn(this.#txOn(c));
        await c.simple("COMMIT");
        return result;
      } catch (e) {
        if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
        throw e;
      }
    });
  }

  all<T>(entityId: number | null, stmt: Stmt, params: readonly SqlValue[]): Promise<T[]> {
    void entityId;
    return this.#exclusive((c) => this.#rows<T>(c, stmt, params));
  }

  async #rows<T>(c: PgConnection, stmt: Stmt, params: readonly SqlValue[]): Promise<T[]> {
    const r = await c.query(this.#sql(stmt), params.map(param));
    return r.rows.map((row) => Object.fromEntries(r.fields.map((f, i) => [f.name, row[i]])) as T);
  }

  #txOn(c: PgConnection): SinkTx {
    return {
      insert: (entityId, accountId, table, rows) => this.#insert(c, entityId, accountId, table, rows),
      deleteRange: (entityId, accountId, table, from, to) => this.#deleteRange(c, entityId, accountId, table, from, to),
      deleteIn: (entityId, accountId, table, columns, tuples) => this.#deleteIn(c, entityId, accountId, table, columns, tuples),
      run: async (entityId, stmt, params) => {
        void entityId;
        return (await c.query(this.#sql(stmt), params.map(param))).rowCount;
      },
      runMany: async (entityId, stmt, lists) => {
        void entityId;
        const sql = this.#sql(stmt);
        let n = 0;
        // A pipeline is sent whole: a bounded one keeps what is held in memory for it small.
        for (let i = 0; i < lists.length; i += PIPELINE_STEPS) {
          const results = await c.pipeline(lists.slice(i, i + PIPELINE_STEPS).map((params) => ({ sql, params: params.map(param) })));
          for (const r of results) {
            if (r instanceof PgError) throw r;
            n += r.rowCount;
          }
        }
        return n;
      },
      all: <T>(entityId: number | null, stmt: Stmt, params: readonly SqlValue[]) => {
        void entityId;
        return this.#rows<T>(c, stmt, params);
      },
      putAccount: (a) => this.#putAccount(c, a),
      removeAccount: async (accountId) => {
        const g = String(this.#writing());
        await c.query("DELETE FROM keelson_private.accounts WHERE generation = $1 AND account_id = $2", [g, accountId]);
        await c.query("DELETE FROM keelson_private.units WHERE generation = $1 AND account_id = $2", [g, accountId]);
        this.#placement.delete(accountId);
      },
      putUnits: async (accountId, stamps) => {
        const g = String(this.#writing());
        for (const [unit, stamp] of stamps) {
          if (stamp === null) await c.query("DELETE FROM keelson_private.units WHERE generation = $1 AND account_id = $2 AND unit = $3", [g, accountId, unit]);
          else
            await c.query(
              `INSERT INTO keelson_private.units (generation, account_id, unit, stamp) VALUES ($1, $2, $3, $4)
               ON CONFLICT (generation, account_id, unit) DO UPDATE SET stamp = EXCLUDED.stamp`,
              [g, accountId, unit, stamp],
            );
        }
      },
      units: async (accountId) => {
        const r = await c.query("SELECT unit, stamp FROM keelson_private.units WHERE generation = $1 AND account_id = $2", [
          String(this.#writing()),
          accountId,
        ]);
        return new Map(r.rows.map(([unit, stamp]) => [String(unit), String(stamp)]));
      },
      setMeta: (values) => this.#setMeta(c, this.#writing(), values),
    };
  }

  async #setMeta(c: PgConnection, generation: number, values: Readonly<Record<string, string | null>>): Promise<void> {
    for (const [key, value] of Object.entries(values)) {
      if (value === null) await c.query("DELETE FROM keelson_private.meta WHERE generation = $1 AND key = $2", [String(generation), key]);
      else
        await c.query(
          "INSERT INTO keelson_private.meta (generation, key, value) VALUES ($1, $2, $3) ON CONFLICT (generation, key) DO UPDATE SET value = EXCLUDED.value",
          [String(generation), key, value],
        );
    }
  }

  async #putAccount(c: PgConnection, a: AccountState): Promise<void> {
    await c.query(
      `INSERT INTO keelson_private.accounts (generation, account_id, entity_id, platform, moving_from, scan_id, seq, projected_at,
         history_day, history_scan_id, history_filled)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz, $9::date, $10, $11)
       ON CONFLICT (generation, account_id) DO UPDATE SET entity_id = EXCLUDED.entity_id, platform = EXCLUDED.platform,
         moving_from = EXCLUDED.moving_from, scan_id = EXCLUDED.scan_id, seq = EXCLUDED.seq, projected_at = EXCLUDED.projected_at,
         history_day = EXCLUDED.history_day, history_scan_id = EXCLUDED.history_scan_id, history_filled = EXCLUDED.history_filled`,
      [
        String(this.#writing()),
        a.accountId,
        String(a.entityId),
        a.platform,
        param(a.movingFrom),
        param(a.scanId),
        String(a.seq),
        a.projectedAt,
        param(a.historyDay),
        param(a.historyScanId),
        a.historyFilled ? "true" : "false",
      ],
    );
    this.#placement.set(a.accountId, { entityId: a.entityId, platform: a.platform });
  }

  #def(table: string): TableDef {
    const def = TABLE_BY_NAME.get(table);
    if (!def || def.name !== table) throw new Error(`The catalog has no table ${table}.`);
    return def;
  }

  async #insert(c: PgConnection, entityId: number, accountId: string | null, table: string, rows: Iterable<Row>): Promise<number> {
    const def = this.#def(table);
    const own = columnsOf(def).slice(standardColumns(def).length);
    let standard: string[] = [];
    if (def.scope === "account") {
      if (accountId === null) throw new Error(`Rows of ${table} need an account.`);
      const placed = this.#placement.get(accountId);
      if (!placed) throw new Error(`The writer inserts rows of an account it hasn't placed (${table}).`);
      standard = [copyText("text", accountId), copyText("integer", entityId), copyText("text", placed.platform)];
    } else if (def.scope === "entity") {
      standard = [def.alsoGlobal && entityId === 0 ? "\\N" : copyText("integer", entityId)];
    }
    const names = columnsOf(def).map((col) => q(col.name));
    const head = standard.join("\t");
    function* lines(): Generator<string> {
      for (const row of rows) {
        const cells = own.map((col) => copyText(col.type, (row[col.name] ?? null) as Parameters<typeof copyText>[1]));
        yield head ? (cells.length ? `${head}\t${cells.join("\t")}` : head) : cells.join("\t");
      }
    }
    return c.copyIn(`COPY ${this.#qualified(table)} (${names.join(", ")}) FROM STDIN`, lines());
  }

  async #deleteRange(c: PgConnection, entityId: number, accountId: string, table: string, from: KeyTuple | null, to: KeyTuple | null): Promise<number> {
    void entityId;
    const def = this.#def(table);
    const key = keyOf(def).filter((k) => k !== "account_id");
    const params: (string | null)[] = [accountId];
    const conditions = ["account_id = $1"];
    // A bound may hold the whole key, account_id first, or only the table's own key columns.
    const own = (t: KeyTuple) => (t.length === key.length + 1 ? t.slice(1) : t);
    const bound = (t: KeyTuple, op: ">" | "<=") => {
      if (!key.length) return;
      const values = own(t);
      if (values.length !== key.length) throw new Error(`A key range of ${table} must have ${key.length} values.`);
      // Both sides in the writer's order (pgKeyOf), never PostgreSQL's own order of inet and cidr: #replace cuts its
      // steps with keyAt and compareKeys in text order, and a delete in another order covers other rows than the insert.
      const marks = values.map((v, i) => {
        params.push(param(v));
        const type = keyType(def, key[i]);
        return pgKeyOf(type, `$${params.length}::${PG_TYPES[type]}`);
      });
      conditions.push(`(${key.map((k) => pgKeyExpr(def, k)).join(", ")}) ${op} (${marks.join(", ")})`);
    };
    if (from) bound(from, ">");
    if (to) bound(to, "<=");
    return (await c.query(`DELETE FROM ${this.#qualified(table)} WHERE ${conditions.join(" AND ")}`, params)).rowCount;
  }

  /** One statement for every tuple: each column's values go as an array, unnested into rows the table's rows are
   *  matched against by its key's index, so the delete is one round trip whether it names one row or tens of thousands. */
  async #deleteIn(
    c: PgConnection,
    entityId: number,
    accountId: string,
    table: string,
    columns: readonly string[],
    tuples: readonly KeyTuple[],
  ): Promise<number> {
    void entityId;
    const def = this.#def(table);
    if (def.scope !== "account") throw new Error(`deleteIn is for account tables, and ${table} isn't one.`);
    const types = columns.map((name) => {
      const col = def.columns.find((d) => d.name === name);
      if (!col) throw new Error(`deleteIn names a column ${table} doesn't have (${name}).`);
      return PG_TYPES[col.type];
    });
    if (!types.length) throw new Error(`deleteIn names no column of ${table}.`);
    if (!tuples.length) return 0;
    for (const t of tuples) if (t.length !== columns.length) throw new Error(`A tuple to delete from ${table} must have ${columns.length} values.`);
    const arrays = columns.map((_c, i) => textArray(tuples.map((t) => param(t[i]))));
    const unnested = types.map((type, i) => `$${i + 2}::${type}[]`).join(", ");
    const sql = `DELETE FROM ${this.#qualified(table)} WHERE account_id = $1 AND (${columns.map(q).join(", ")}) IN (SELECT * FROM unnest(${unnested}))`;
    return (await c.query(sql, [accountId, ...arrays])).rowCount;
  }

  async ensureTables(entityId: number, logical: readonly string[]): Promise<void> {
    void entityId;
    void logical;
  }

  /**
   * Inside a build, the entity's rows of those tables in keelson_next, so a resumed build can load the entity it was in
   * the middle of again. Outside one, the entity's rows of its entity tables in keelson, in one transaction, as SQLite
   * drops the entity's own tables: a removed entity's name, domains and known addresses would otherwise stay in the
   * operator's database for good. An account's rows go with removeAccount, keyed by the account; the rows of a table
   * that also holds rows for every entity (entity_id NULL) are never the entity's.
   */
  async dropTables(entityId: number, logical: readonly string[]): Promise<void> {
    const build = this.#build;
    if (!build) {
      const tables = entityId === 0 ? [] : logical.filter((t) => this.#def(t).scope === "entity");
      if (!tables.length) return;
      await this.#exclusive(async (c) => {
        await c.simple("BEGIN");
        try {
          for (const table of tables) await c.query(`DELETE FROM keelson.${q(table)} WHERE entity_id = $1`, [String(entityId)]);
          await c.simple("COMMIT");
        } catch (e) {
          if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
          throw e;
        }
      });
      return;
    }
    await this.#exclusive(async (c) => {
      for (const table of logical) {
        if (!build.tables.has(table)) continue;
        const def = this.#def(table);
        const name = `keelson_next.${q(table)}`;
        if (def.scope === "global") {
          if (entityId === 0) await c.query(`DELETE FROM ${name}`);
        } else if (def.alsoGlobal && entityId === 0) await c.query(`DELETE FROM ${name} WHERE entity_id IS NULL`);
        else await c.query(`DELETE FROM ${name} WHERE entity_id = $1`, [String(entityId)]);
      }
    });
  }

  async beginBuild(o: { full: boolean; groups: readonly TableGroup[]; generation: number }): Promise<void> {
    const tables = o.full ? [...TABLES] : TABLES.filter((t) => o.groups.includes(t.group));
    // A full build waits until the generation before last is gone.
    await this.#dropOld(true);
    await this.#exclusive(async (c) => {
      const state = await c.query("SELECT building FROM keelson_private.state WHERE id = 1");
      const next = await c.query("SELECT pg_catalog.to_regnamespace('keelson_next') IS NOT NULL");
      const resume = Number(state.rows[0]?.[0]) === o.generation && next.rows[0]?.[0] === true;
      await c.simple("BEGIN");
      try {
        if (!resume) {
          await c.query("DROP SCHEMA IF EXISTS keelson_next CASCADE");
          for (const t of ["accounts", "meta", "shapes", "units"])
            await c.query(`DELETE FROM keelson_private.${t} WHERE generation = $1`, [String(o.generation)]);
          await c.query("CREATE SCHEMA keelson_next");
          if (o.full) for (const sql of helperSql("keelson_next", this.#names)) await c.query(sql);
          for (const t of tables) {
            for (const sql of tableSql(t, shapeOf(t), "keelson_next", this.#names, { unlogged: this.#unlogged })) await c.query(sql);
            await c.query("INSERT INTO keelson_private.shapes (generation, table_name, hash, shape) VALUES ($1, $2, $3, $4)", [
              String(o.generation),
              t.name,
              shapeHash(t),
              shapeOf(t),
            ]);
          }
        }
        await c.query("UPDATE keelson_private.state SET building = $1 WHERE id = 1", [String(o.generation)]);
        await c.simple("COMMIT");
      } catch (e) {
        if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
        throw e;
      }
    });
    this.#build = { generation: o.generation, full: o.full, tables: new Set(tables.map((t) => t.name)) };
  }

  async finishBuild(meta: Record<string, string>): Promise<void> {
    const build = this.#build;
    if (!build) throw new Error("There is no build to finish.");
    const tables = TABLES.filter((t) => build.tables.has(t.name));
    // Indexes, one at a time, after the rows; then statistics; then the checks the engine will make after the swap.
    await this.#exclusive(async (c) => {
      for (const t of tables) {
        const existing = await c.query("SELECT indexname FROM pg_catalog.pg_indexes WHERE schemaname = 'keelson_next' AND tablename = $1 AND indexname <> $2", [
          t.name,
          `${t.name}__pk`,
        ]);
        const made = new Set(existing.rows.map((r) => String(r[0])));
        for (const sql of indexSql(t, shapeOf(t), "keelson_next")) {
          const name = /^CREATE INDEX "([^"]+)"/.exec(sql)?.[1];
          if (name && made.has(name)) continue;
          await c.query(sql);
        }
        await c.query(`ANALYZE keelson_next.${q(t.name)}`);
      }
      const check = await checkRelations(c, {
        names: this.#names,
        schema: "keelson_next",
        tables: tables.map((t) => ({ def: t, shape: shapeOf(t) })),
        unlogged: this.#unlogged,
      });
      if (check.problems.length) throw new Error(`The new SQL data failed its checks: ${check.problems.join(" ")}`);
      // A build's own marks (build:done:<entity>, build:rows:<table>, build:from) don't outlive it, as on SQLite.
      await c.query("DELETE FROM keelson_private.meta WHERE generation = $1 AND key LIKE 'build:%'", [String(build.generation)]);
      await this.#setMeta(c, build.generation, meta);
    });
    await this.#dropOld(true);
    for (;;) {
      const granted = await this.#hooks.window();
      try {
        await this.#exclusive((c) => (build.full ? this.#swapFull(c, build) : this.#swapPartial(c, build)));
        break;
      } catch (e) {
        if (!isLockFailure(e)) throw e;
        this.#hooks.log(`data postgres swap waited for locks; trying again in ${Math.round(this.#swapRetryMs / 1000)} s`);
      } finally {
        if (granted) this.#hooks.windowDone();
      }
      await sleep(this.#swapRetryMs);
    }
    this.#generation = build.generation;
    this.#build = null;
    this.#scheduleDrop();
  }

  async #swapFull(c: PgConnection, build: Build): Promise<void> {
    const g = String(build.generation);
    const reader = q(this.#names.reader);
    await c.simple("BEGIN");
    try {
      await c.simple("SET LOCAL lock_timeout = '5s'");
      await c.simple("ALTER SCHEMA keelson RENAME TO keelson_old");
      await c.simple("ALTER SCHEMA keelson_next RENAME TO keelson");
      await c.simple(`REVOKE USAGE ON SCHEMA keelson_old FROM ${reader}`);
      await c.simple(`GRANT USAGE ON SCHEMA keelson TO ${reader}`);
      await c.query("UPDATE keelson_private.state SET generation = $1, building = NULL, unlogged = $2 WHERE id = 1", [g, this.#unlogged ? "true" : "false"]);
      if (this.#stateUnlogged !== null && this.#stateUnlogged !== this.#unlogged) {
        await c.simple(`ALTER TABLE keelson_private.sentinel SET ${this.#unlogged ? "UNLOGGED" : "LOGGED"}`);
      }
      await c.simple("DELETE FROM keelson_private.sentinel");
      await c.query("INSERT INTO keelson_private.sentinel VALUES ($1)", [g]);
      for (const t of ["accounts", "meta", "shapes", "units"]) await c.query(`DELETE FROM keelson_private.${t} WHERE generation <> $1`, [g]);
      await c.simple("COMMIT");
      this.#stateUnlogged = this.#unlogged;
    } catch (e) {
      if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
      throw e;
    }
  }

  async #swapPartial(c: PgConnection, build: Build): Promise<void> {
    const g = String(build.generation);
    const was = this.#generation;
    if (was === null) throw new Error("A partial rebuild needs a current generation.");
    const old = String(was);
    await c.simple("BEGIN");
    try {
      await c.simple("SET LOCAL lock_timeout = '5s'");
      await c.simple("CREATE SCHEMA keelson_old");
      // What leaves keelson: each rebuilt table, and any table of the current generation the catalog no longer has.
      const current = await c.query("SELECT table_name FROM keelson_private.shapes WHERE generation = $1", [old]);
      const gone = current.rows.map((r) => String(r[0])).filter((name) => !TABLES.some((t) => t.name === name));
      const leaving = [...build.tables, ...gone];
      // Alias views over a leaving table go first: a view can't follow its table out of the schema.
      const views = await c.query(
        `SELECT DISTINCT v.relname FROM pg_catalog.pg_depend d
         JOIN pg_catalog.pg_rewrite w ON w.oid = d.objid JOIN pg_catalog.pg_class v ON v.oid = w.ev_class
         JOIN pg_catalog.pg_class t ON t.oid = d.refobjid
         WHERE d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass AND v.relnamespace = 'keelson'::pg_catalog.regnamespace
           AND t.relnamespace = 'keelson'::pg_catalog.regnamespace AND v.oid <> t.oid AND t.relname = ANY ($1::text[])`,
        [`{${leaving.map((n) => `"${n}"`).join(",")}}`],
      );
      for (const [view] of views.rows) await c.simple(`DROP VIEW keelson.${q(String(view))}`);
      for (const name of leaving) await c.simple(`ALTER TABLE IF EXISTS keelson.${q(name)} SET SCHEMA keelson_old`);
      for (const name of build.tables) await c.simple(`ALTER TABLE keelson_next.${q(name)} SET SCHEMA keelson`);
      const newViews = await c.query("SELECT relname FROM pg_catalog.pg_class WHERE relnamespace = 'keelson_next'::pg_catalog.regnamespace AND relkind = 'v'");
      for (const [view] of newViews.rows) await c.simple(`ALTER VIEW keelson_next.${q(String(view))} SET SCHEMA keelson`);
      await c.query("UPDATE keelson_private.state SET generation = $1, building = NULL WHERE id = 1", [g]);
      // The private rows the build wrote for the new generation win; the rest of the current generation's follow it.
      await c.query(
        "DELETE FROM keelson_private.accounts o WHERE o.generation = $1 AND EXISTS (SELECT 1 FROM keelson_private.accounts n WHERE n.generation = $2 AND n.account_id = o.account_id)",
        [old, g],
      );
      await c.query(
        "DELETE FROM keelson_private.units o WHERE o.generation = $1 AND EXISTS (SELECT 1 FROM keelson_private.units n WHERE n.generation = $2 AND n.account_id = o.account_id AND n.unit = o.unit)",
        [old, g],
      );
      await c.query(
        "DELETE FROM keelson_private.meta o WHERE o.generation = $1 AND EXISTS (SELECT 1 FROM keelson_private.meta n WHERE n.generation = $2 AND n.key = o.key)",
        [old, g],
      );
      await c.query("DELETE FROM keelson_private.shapes WHERE generation = $1 AND table_name = ANY ($2::text[])", [
        old,
        `{${leaving.map((n) => `"${n}"`).join(",")}}`,
      ]);
      for (const t of ["accounts", "units", "meta", "shapes"]) await c.query(`UPDATE keelson_private.${t} SET generation = $1 WHERE generation = $2`, [g, old]);
      for (const t of ["accounts", "units", "meta", "shapes"]) await c.query(`DELETE FROM keelson_private.${t} WHERE generation <> $1`, [g]);
      await c.query("UPDATE keelson_private.sentinel SET generation = $1", [g]);
      await c.simple("DROP SCHEMA keelson_next CASCADE");
      await c.simple("COMMIT");
    } catch (e) {
      if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
      throw e;
    }
  }

  /** Drops keelson_old; with `wait`, until it is gone. */
  async #dropOld(wait: boolean): Promise<void> {
    for (;;) {
      if (this.#closed) return;
      const gone = await this.#exclusive(async (c) => {
        const exists = await c.query("SELECT pg_catalog.to_regnamespace('keelson_old') IS NOT NULL");
        if (exists.rows[0]?.[0] !== true) return true;
        await c.simple("BEGIN");
        try {
          await c.simple("SET LOCAL lock_timeout = '2s'");
          await c.simple("DROP SCHEMA keelson_old CASCADE");
          await c.simple("COMMIT");
          return true;
        } catch (e) {
          if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
          if (isLockFailure(e)) return false;
          throw e;
        }
      });
      if (gone || !wait) return;
      await sleep(this.#dropRetryMs);
    }
  }

  /** keelson_old is dropped in the background, every 10 s, then every minute with a warning for admins. */
  #scheduleDrop(): void {
    if (this.#dropping) return;
    const since = Date.now();
    let warned = false;
    this.#dropping = (async () => {
      try {
        for (;;) {
          if (this.#closed) return;
          let gone = false;
          try {
            await this.#dropOld(false);
            gone = await this.#exclusive(async (c) => (await c.query("SELECT pg_catalog.to_regnamespace('keelson_old') IS NULL")).rows[0]?.[0] === true);
          } catch (e) {
            // Closed, or lost until open(): the next swap's drop takes keelson_old.
            if (this.#closed || this.#lost) return;
            this.#hooks.log(`data postgres keelson_old drop failed: ${e instanceof Error ? e.message : String(e)}`);
          }
          if (gone) return;
          const late = Date.now() - since > Math.max(DROP_PATIENCE_MS, this.#dropRetryMs * 36);
          if (late && !warned) {
            warned = true;
            this.#hooks.log(OLD_SCHEMA_WARNING);
          }
          await new Promise<void>((resolve) => {
            this.#dropTimer = setTimeout(resolve, late ? Math.max(60_000, this.#dropRetryMs) : this.#dropRetryMs);
            this.#dropTimer.unref();
          });
        }
      } finally {
        this.#dropping = null;
      }
    })();
  }

  async abandonBuild(): Promise<void> {
    const build = this.#build;
    this.#build = null;
    await this.#exclusive(async (c) => {
      const state = await c.query("SELECT building FROM keelson_private.state WHERE id = 1");
      const g = build?.generation ?? (state.rows[0]?.[0] === null ? null : Number(state.rows[0]?.[0]));
      await c.simple("BEGIN");
      try {
        await c.query("DROP SCHEMA IF EXISTS keelson_next CASCADE");
        if (g !== null && g !== this.#generation) {
          for (const t of ["accounts", "meta", "shapes", "units"]) await c.query(`DELETE FROM keelson_private.${t} WHERE generation = $1`, [String(g)]);
        }
        await c.query("UPDATE keelson_private.state SET building = NULL WHERE id = 1");
        await c.simple("COMMIT");
      } catch (e) {
        if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
        throw e;
      }
    });
  }

  async checkpoint(mode: "passive" | "restart"): Promise<void> {
    void mode;
  }

  async optimize(): Promise<void> {}

  sizes(): Promise<{ dataBytes: number; walBytes: number | null }> {
    return this.#exclusive(async (c) => {
      const r = await c.query(
        "SELECT coalesce(sum(pg_catalog.pg_total_relation_size(c.oid)), 0) FROM pg_catalog.pg_class c WHERE c.relnamespace = 'keelson'::pg_catalog.regnamespace AND c.relkind = 'r'",
      );
      return { dataBytes: Number(r.rows[0]?.[0] ?? 0), walBytes: null };
    });
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    if (this.#dropTimer) clearTimeout(this.#dropTimer);
    await this.#turn;
    this.#closed = true;
    const c = this.#conn;
    this.#conn = null;
    await c?.close();
  }
}
