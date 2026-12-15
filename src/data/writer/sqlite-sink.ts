// The writer's sink for the built-in SQLite store: one generation file that
// queries read, a full build's new file beside it, and a partial rebuild's new physical
// tables inside the current file. Logical tables resolve through __kd_x_tables per entity;
// every statement is Keelson's own, and every value is bound, never written into SQL.

import { closeSync, existsSync, mkdirSync, openSync, statfsSync, statSync } from "node:fs";
import { DatabaseSync, type SQLInputValue, type StatementSync } from "node:sqlite";
import { join } from "node:path";
import { TABLES as CATALOG, groupHash, shapeHash, shapeOf } from "../../shared/data/catalog.ts";
import type { TableDef, TableGroup } from "../../shared/data/types.ts";
import { indexDdl, ownColumns, physicalColumns, quoteName, tableDdl } from "../sqlite/ddl.ts";
import { ACCOUNTS, LAYOUT, META, newIndexName, newPhysicalName, PREFIX, SHAPES, TABLES, UNITS } from "../sqlite/names.ts";
import { BUILD_PRAGMAS, fileOf, INTERNAL_DDL, readCurrent, removeGeneration, WRITER_PRAGMAS } from "../sqlite/store.ts";
import type { Row } from "../project/types.ts";
import { sqliteValue } from "./cells.ts";
import type { AccountState, KeyTuple, Sink, SinkHooks, SinkState, SinkTx, SqlValue, Stmt } from "./sink.ts";

/** A catalog to build from: the real one, or a test's (its group hashes computed the same way). */
export interface SinkCatalog {
  tables: readonly TableDef[];
  groupHash(g: TableGroup): string;
}

/** Thrown when the disk that holds the store reaches the floor in the middle of a build. */
export class FloorReached extends Error {
  constructor() {
    super("The disk that holds Keelson's data is full.");
    this.name = "FloorReached";
  }
}

/** One open generation file. */
interface Gen {
  db: DatabaseSync;
  file: string;
  /** `${entityId}:${logical}` → physical. */
  mapping: Map<string, string>;
  accounts: Map<string, AccountState>;
}

const PREPARED_KEPT = 500;
const groupKey = (g: string): string => `group:${g}`;
const slot = (entityId: number, logical: string): string => `${entityId}:${logical}`;
/** Indexes of a full build's entity tables wait until its rows are in. */
interface Deferred {
  physical: string;
  indexes: readonly (readonly string[])[];
}

function bindable(v: SqlValue): SQLInputValue {
  if (typeof v === "boolean") return v ? 1 : 0;
  return v;
}

function freeBytes(dir: string): number {
  try {
    const s = statfsSync(dir);
    return Number(s.bavail) * Number(s.bsize);
  } catch {
    return Number.POSITIVE_INFINITY;
  }
}

function fileSize(path: string): number {
  try {
    return statSync(path).size;
  } catch {
    return 0;
  }
}

function readMeta(db: DatabaseSync): Record<string, string> {
  const meta: Record<string, string> = {};
  for (const r of db.prepare(`SELECT key, value FROM ${META}`).all() as { key: string; value: string }[]) meta[r.key] = r.value;
  return meta;
}

function readMapping(db: DatabaseSync): Map<string, string> {
  const mapping = new Map<string, string>();
  for (const r of db.prepare(`SELECT entity_id, logical, physical FROM ${TABLES}`).all() as { entity_id: number; logical: string; physical: string }[])
    mapping.set(slot(r.entity_id, r.logical), r.physical);
  return mapping;
}

function readAccounts(db: DatabaseSync): Map<string, AccountState> {
  const accounts = new Map<string, AccountState>();
  const rows = db.prepare(`SELECT * FROM ${ACCOUNTS}`).all() as {
    account_id: string;
    entity_id: number;
    platform: string;
    moving_from: number | null;
    scan_id: number | null;
    seq: number;
    projected_at: string;
    history_day: string | null;
    history_scan_id: number | null;
    history_filled: number;
  }[];
  for (const r of rows)
    accounts.set(r.account_id, {
      accountId: r.account_id,
      entityId: r.entity_id,
      platform: r.platform as AccountState["platform"],
      movingFrom: r.moving_from,
      scanId: r.scan_id,
      seq: r.seq,
      projectedAt: r.projected_at,
      historyDay: r.history_day,
      historyScanId: r.history_scan_id,
      historyFilled: r.history_filled === 1,
    });
  return accounts;
}

export function sqliteSink(o: { storeDir: string; tempDir: string; floorBytes: number; hooks: SinkHooks; catalog?: SinkCatalog }): Sink {
  const catalog: SinkCatalog = o.catalog ?? { tables: CATALOG, groupHash };
  const byName = new Map(catalog.tables.map((t) => [t.name, t]));
  // SQLite puts its temporary files where SQLITE_TMPDIR says, which the writer's environment sets to this folder.
  mkdirSync(o.tempDir, { recursive: true, mode: 0o700 });

  let current: Gen | null = null;
  /** A full build in progress, or one found at open() that can resume. */
  let full: (Gen & { generation: number; deferred: Map<string, Deferred> }) | null = null;
  /** A partial rebuild in progress: the groups, and each new physical table by slot. */
  let partial: { groups: Set<TableGroup>; pending: Map<string, string> } | null = null;
  let inTx = false;
  const prepared = new Map<string, StatementSync>();

  const target = (): Gen => {
    const g = full ?? current;
    if (!g) throw new Error("The data store has no generation open to write.");
    return g;
  };

  function prepare(db: DatabaseSync, sql: string): StatementSync {
    const key = `${db === full?.db ? "b" : "c"}\u0000${sql}`;
    let s = prepared.get(key);
    if (s) {
      prepared.delete(key);
      prepared.set(key, s);
      return s;
    }
    s = db.prepare(sql);
    prepared.set(key, s);
    if (prepared.size > PREPARED_KEPT) prepared.delete(prepared.keys().next().value as string);
    return s;
  }

  function physicalOf(g: Gen, entityId: number, logical: string): string | null {
    if (partial && g === current) {
      const pending = partial.pending.get(slot(entityId, logical));
      if (pending) return pending;
    }
    return g.mapping.get(slot(entityId, logical)) ?? null;
  }

  function tableDef(logical: string): TableDef {
    const t = byName.get(logical);
    if (!t) throw new Error(`The data store's catalog has no table ${logical}.`);
    return t;
  }

  /** {logical} → the entity's physical table, quoted. */
  function resolve(g: Gen, entityId: number | null, sql: string): string {
    return sql.replace(/\{([a-z0-9_]+)\}/g, (_m, logical: string) => {
      const physical = physicalOf(g, entityId ?? 0, logical);
      if (!physical) throw new Error(`The data store has no table ${logical} for this entity.`);
      return quoteName(physical);
    });
  }

  function insertRows(g: Gen, entityId: number, accountId: string | null, logical: string, rows: Iterable<Row>): number {
    const t = tableDef(logical);
    const physical = physicalOf(g, entityId, logical);
    if (!physical) throw new Error(`The data store has no table ${logical} for this entity.`);
    const everyEntity = entityId === 0 && t.scope === "entity" && !!t.alsoGlobal;
    const columns = physicalColumns(t, everyEntity);
    const own = ownColumns(t);
    // A stored copy of a renamed column takes the column's value when the row doesn't carry it.
    const sourceOf = new Map<string, string>();
    for (const c of t.columns) for (const old of c.renamedFrom ?? []) sourceOf.set(old, c.name);
    let platform: string | null = null;
    if (t.scope === "account") {
      if (!accountId) throw new Error(`Rows of ${logical} need their account.`);
      const placed = g.accounts.get(accountId);
      if (!placed) throw new Error(`The data store has no placement for an account whose ${logical} rows were written.`);
      platform = placed.platform;
    }
    const sql = `INSERT INTO ${quoteName(physical)} (${columns.map((c) => quoteName(c.name)).join(", ")}) VALUES (${columns.map(() => "?").join(", ")})`;
    const stmt = prepare(g.db, sql);
    let n = 0;
    const values: SQLInputValue[] = new Array(columns.length);
    for (const row of rows) {
      let i = 0;
      if (t.scope === "account") {
        values[i++] = accountId;
        values[i++] = platform;
      } else if (everyEntity) values[i++] = null;
      for (const c of own) {
        let cell = row[c.name];
        if (cell === undefined && sourceOf.has(c.name)) cell = row[sourceOf.get(c.name) as string];
        values[i++] = bindable(sqliteValue(cell ?? null, c, logical));
      }
      stmt.run(...values);
      n++;
    }
    return n;
  }

  /** In process a statement per row costs no round trip: one prepared statement, run per tuple, finds each by the key's index. */
  function deleteTuples(g: Gen, entityId: number, accountId: string, logical: string, columns: readonly string[], tuples: readonly KeyTuple[]): number {
    const t = tableDef(logical);
    if (t.scope !== "account") throw new Error(`deleteIn is for account tables, and ${logical} isn't one.`);
    if (!columns.length || columns.some((c) => !t.columns.some((d) => d.name === c))) throw new Error(`deleteIn names columns ${logical} doesn't have.`);
    const physical = physicalOf(g, entityId, logical);
    if (!physical || !tuples.length) return 0;
    const stmt = prepare(g.db, `DELETE FROM ${quoteName(physical)} WHERE account_id = ? AND ${columns.map((c) => `${quoteName(c)} = ?`).join(" AND ")}`);
    let n = 0;
    for (const tuple of tuples) {
      if (tuple.length !== columns.length) throw new Error(`A tuple to delete from ${logical} must have ${columns.length} values.`);
      n += Number(stmt.run(accountId, ...tuple.map(bindable)).changes);
    }
    return n;
  }

  function deleteRows(g: Gen, entityId: number, accountId: string, logical: string, from: KeyTuple | null, to: KeyTuple | null): number {
    const t = tableDef(logical);
    if (t.scope !== "account") throw new Error(`deleteRange is for account tables, and ${logical} isn't one.`);
    const physical = physicalOf(g, entityId, logical);
    if (!physical) return 0;
    const key = t.key.map(quoteName).join(", ");
    const where = ["account_id = ?"];
    const params: SQLInputValue[] = [accountId];
    if ((from || to) && !t.key.length) throw new Error(`${logical} has no key to delete a range of.`);
    if (from) {
      where.push(`(${key}) > (${from.map(() => "?").join(", ")})`);
      params.push(...from.map(bindable));
    }
    if (to) {
      where.push(`(${key}) <= (${to.map(() => "?").join(", ")})`);
      params.push(...to.map(bindable));
    }
    const result = prepare(g.db, `DELETE FROM ${quoteName(physical)} WHERE ${where.join(" AND ")}`).run(...params);
    return Number(result.changes);
  }

  function putAccountRow(g: Gen, a: AccountState): void {
    prepare(
      g.db,
      `INSERT INTO ${ACCOUNTS} (account_id, entity_id, platform, moving_from, scan_id, seq, projected_at, history_day, history_scan_id, history_filled)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (account_id) DO UPDATE SET entity_id = excluded.entity_id, platform = excluded.platform, moving_from = excluded.moving_from,
         scan_id = excluded.scan_id, seq = excluded.seq, projected_at = excluded.projected_at, history_day = excluded.history_day,
         history_scan_id = excluded.history_scan_id, history_filled = excluded.history_filled`,
    ).run(a.accountId, a.entityId, a.platform, a.movingFrom, a.scanId, a.seq, a.projectedAt, a.historyDay, a.historyScanId, a.historyFilled ? 1 : 0);
    g.accounts.set(a.accountId, { ...a });
  }

  function setMetaRows(g: Gen, values: Readonly<Record<string, string | null>>): void {
    const put = prepare(g.db, `INSERT INTO ${META} (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`);
    const del = prepare(g.db, `DELETE FROM ${META} WHERE key = ?`);
    for (const [k, v] of Object.entries(values)) {
      if (v === null) del.run(k);
      else put.run(k, v);
    }
  }

  function txOf(g: Gen): SinkTx {
    return {
      insert: async (entityId, accountId, table, rows) => insertRows(g, entityId, accountId, table, rows),
      deleteRange: async (entityId, accountId, table, from, to) => deleteRows(g, entityId, accountId, table, from, to),
      deleteIn: async (entityId, accountId, table, columns, tuples) => deleteTuples(g, entityId, accountId, table, columns, tuples),
      run: async (entityId, stmt, params) => Number(prepare(g.db, resolve(g, entityId, stmt.sqlite)).run(...params.map(bindable)).changes),
      runMany: async (entityId, stmt, lists) => {
        if (!lists.length) return 0;
        const prepared = prepare(g.db, resolve(g, entityId, stmt.sqlite));
        let n = 0;
        for (const params of lists) n += Number(prepared.run(...params.map(bindable)).changes);
        return n;
      },
      all: async <T>(entityId: number | null, stmt: Stmt, params: readonly SqlValue[]) =>
        prepare(g.db, resolve(g, entityId, stmt.sqlite)).all(...params.map(bindable)) as T[],
      putAccount: async (a) => putAccountRow(g, a),
      removeAccount: async (accountId) => {
        prepare(g.db, `DELETE FROM ${ACCOUNTS} WHERE account_id = ?`).run(accountId);
        prepare(g.db, `DELETE FROM ${UNITS} WHERE account_id = ?`).run(accountId);
        g.accounts.delete(accountId);
      },
      putUnits: async (accountId, stamps) => {
        const put = prepare(
          g.db,
          `INSERT INTO ${UNITS} (account_id, unit, stamp) VALUES (?, ?, ?) ON CONFLICT (account_id, unit) DO UPDATE SET stamp = excluded.stamp`,
        );
        const del = prepare(g.db, `DELETE FROM ${UNITS} WHERE account_id = ? AND unit = ?`);
        for (const [unit, stamp] of stamps) {
          if (stamp === null) del.run(accountId, unit);
          else put.run(accountId, unit, stamp);
        }
      },
      units: async (accountId) =>
        new Map(
          (prepare(g.db, `SELECT unit, stamp FROM ${UNITS} WHERE account_id = ?`).all(accountId) as { unit: string; stamp: string }[]).map((r) => [
            r.unit,
            r.stamp,
          ]),
        ),
      setMeta: async (values) => setMetaRows(g, values),
    };
  }

  async function inTransaction<T>(g: Gen, fn: (w: SinkTx) => Promise<T>): Promise<T> {
    if (inTx) throw new Error("The writer started a transaction inside another.");
    inTx = true;
    g.db.exec("BEGIN IMMEDIATE");
    try {
      const out = await fn(txOf(g));
      g.db.exec("COMMIT");
      return out;
    } catch (e) {
      try {
        g.db.exec("ROLLBACK");
      } catch {
        // Already rolled back by SQLite (a full disk, an interrupted statement).
      }
      // What the transaction changed in memory goes with it.
      g.mapping = readMapping(g.db);
      g.accounts = readAccounts(g.db);
      if (partial && g === current) for (const [k, physical] of [...partial.pending]) if (!tableExists(g.db, physical)) partial.pending.delete(k);
      throw e;
    } finally {
      inTx = false;
    }
  }

  function tableExists(db: DatabaseSync, physical: string): boolean {
    return !!db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?").get(physical);
  }

  function checkFloor(): void {
    if (freeBytes(o.storeDir) < o.floorBytes) throw new FloorReached();
  }

  /** Opens a generation file the queries read: the writer's settings, WAL. */
  function openLive(file: string): Gen {
    const db = new DatabaseSync(join(o.storeDir, file));
    try {
      db.exec(WRITER_PRAGMAS);
      return { db, file, mapping: readMapping(db), accounts: readAccounts(db) };
    } catch (e) {
      db.close();
      throw e;
    }
  }

  function makeTables(g: Gen, entityId: number, logical: readonly string[], deferIndexes: boolean): void {
    const mapping = prepare(g.db, `INSERT INTO ${TABLES} (entity_id, logical, physical, hash) VALUES (?, ?, ?, ?)`);
    const remap = prepare(g.db, `UPDATE ${TABLES} SET physical = ?, hash = ? WHERE entity_id = ? AND logical = ?`);
    const shape = prepare(g.db, `INSERT INTO ${SHAPES} (logical, hash, shape) VALUES (?, ?, ?) ON CONFLICT (logical, hash) DO NOTHING`);
    for (const name of logical) {
      const t = tableDef(name);
      if (t.scope === "global" && entityId !== 0) continue;
      const key = slot(entityId, name);
      const rebuilding = !!partial && g === current && partial.groups.has(t.group);
      if (rebuilding ? partial?.pending.has(key) : g.mapping.has(key)) {
        // Already there: in a full build, this is the second call that makes the deferred indexes.
        const deferred = full?.deferred.get(key);
        if (deferred && g === full) {
          for (const index of deferred.indexes) g.db.exec(indexDdl(deferred.physical, index, newIndexName()));
          full?.deferred.delete(key);
        }
        continue;
      }
      const physical = newPhysicalName();
      g.db.exec(tableDdl(t, physical, entityId === 0));
      if (deferIndexes && t.indexes.length) full?.deferred.set(key, { physical, indexes: t.indexes });
      else for (const index of t.indexes) g.db.exec(indexDdl(physical, index, newIndexName()));
      shape.run(t.name, shapeHash(t), shapeOf(t));
      if (rebuilding) partial?.pending.set(key, physical);
      else if (g.mapping.has(key)) {
        remap.run(physical, shapeHash(t), entityId, name);
        g.mapping.set(key, physical);
      } else {
        mapping.run(entityId, name, physical, shapeHash(t));
        g.mapping.set(key, physical);
      }
    }
  }

  function dropMapped(g: Gen, entityId: number, logical: readonly string[]): void {
    const unmap = prepare(g.db, `DELETE FROM ${TABLES} WHERE entity_id = ? AND logical = ?`);
    for (const name of logical) {
      const key = slot(entityId, name);
      const pending = partial && g === current ? partial.pending.get(key) : undefined;
      if (pending) {
        g.db.exec(`DROP TABLE IF EXISTS ${quoteName(pending)}`);
        partial?.pending.delete(key);
      }
      const physical = g.mapping.get(key);
      if (!physical) continue;
      g.db.exec(`DROP TABLE IF EXISTS ${quoteName(physical)}`);
      unmap.run(entityId, name);
      g.mapping.delete(key);
      full?.deferred.delete(key);
    }
  }

  const sink: Sink = {
    backend: "sqlite",

    async open(): Promise<SinkState> {
      const cur = readCurrent(o.storeDir);
      let generation: number | null = null;
      let meta: Record<string, string> = {};
      let accounts = new Map<string, AccountState>();
      if (cur?.file && existsSync(join(o.storeDir, cur.file))) {
        let g: Gen | null = null;
        try {
          g = openLive(cur.file);
          meta = readMeta(g.db);
          if (meta.layout === String(LAYOUT) && meta.built_at && meta.generation !== undefined) {
            current = g;
            generation = Number(meta.generation);
            accounts = new Map([...g.accounts].map(([k, v]) => [k, { ...v }]));
          } else g.db.close();
        } catch {
          // A damaged file: a full build replaces it. Its connection goes, so the host can delete the file.
          if (g && current !== g) g.db.close();
          meta = {};
        }
      }
      // The generation's number is known from current.json even when its file can't be read, so a build never reuses it.
      if (generation === null && cur) meta = { ...meta, generation: String(Math.max(cur.generation, Number(meta.generation ?? 0) || 0)) };

      let building: SinkState["building"] = null;
      const buildFile = cur?.building ?? null;
      if (buildFile && existsSync(join(o.storeDir, buildFile))) {
        const number = Number(/\d+/.exec(buildFile)?.[0]);
        let db: DatabaseSync | null = null;
        try {
          db = new DatabaseSync(join(o.storeDir, buildFile));
          db.exec(BUILD_PRAGMAS);
          const m = readMeta(db);
          const groups = new Set(catalog.tables.map((t) => t.group));
          const matches = m.layout === String(LAYOUT) && Number(m.generation) === number && [...groups].every((g) => m[groupKey(g)] === catalog.groupHash(g));
          if (matches) {
            full = { db, file: buildFile, mapping: readMapping(db), accounts: readAccounts(db), generation: number, deferred: new Map() };
            building = {
              generation: number,
              done: Object.keys(m)
                .filter((k) => k.startsWith("build:done:"))
                .map((k) => Number(k.slice("build:done:".length))),
            };
          } else {
            db.close();
            db = null;
            removeGeneration(o.storeDir, buildFile);
          }
        } catch {
          db?.close();
          removeGeneration(o.storeDir, buildFile);
        }
      }
      return { generation, building, meta, accounts };
    },

    tx: async <T>(fn: (w: SinkTx) => Promise<T>) => inTransaction(target(), fn),

    async all<T>(entityId: number | null, stmt: Stmt, params: readonly SqlValue[]): Promise<T[]> {
      const g = target();
      return prepare(g.db, resolve(g, entityId, stmt.sqlite)).all(...params.map(bindable)) as T[];
    },

    async ensureTables(entityId, logical) {
      const g = target();
      await inTransaction(g, async () => makeTables(g, entityId, logical, !!full && g === full && entityId !== 0));
    },

    async dropTables(entityId, logical) {
      const g = target();
      await inTransaction(g, async () => dropMapped(g, entityId, logical));
    },

    async beginBuild(b) {
      if (b.full) {
        if (full && full.generation === b.generation) {
          // Resuming: synchronous = OFF doesn't survive a power cut, so the file is checked first.
          const ok = (full.db.prepare("PRAGMA quick_check").get() as Record<string, unknown> | undefined)?.quick_check === "ok";
          if (ok) return;
          full.db.close();
          removeGeneration(o.storeDir, full.file);
          full = null;
        } else if (full) {
          full.db.close();
          removeGeneration(o.storeDir, full.file);
          full = null;
        }
        const file = fileOf(b.generation);
        if (current && current.file === file) throw new Error("A build can't write over the generation queries read.");
        removeGeneration(o.storeDir, file);
        checkFloor();
        // Made first with its mode, so the journal takes it too.
        closeSync(openSync(join(o.storeDir, file), "wx", 0o600));
        const db = new DatabaseSync(join(o.storeDir, file));
        try {
          db.exec(BUILD_PRAGMAS);
          db.exec(INTERNAL_DDL);
          const put = db.prepare(`INSERT INTO ${META} (key, value) VALUES (?, ?)`);
          put.run("layout", String(LAYOUT));
          put.run("generation", String(b.generation));
          for (const g of new Set(catalog.tables.map((t) => t.group))) put.run(groupKey(g), catalog.groupHash(g));
        } catch (e) {
          db.close();
          removeGeneration(o.storeDir, file);
          throw e;
        }
        full = { db, file, mapping: new Map(), accounts: new Map(), generation: b.generation, deferred: new Map() };
        o.hooks.building(file);
        return;
      }
      if (!current) throw new Error("A partial rebuild needs a generation to rebuild.");
      partial = { groups: new Set(b.groups), pending: new Map() };
    },

    async finishBuild(meta) {
      if (full) {
        const g = full;
        checkFloor();
        for (const d of g.deferred.values()) for (const index of d.indexes) g.db.exec(indexDdl(d.physical, index, newIndexName()));
        g.deferred.clear();
        // Tables of logical names the catalog no longer has don't go into the new generation.
        for (const key of [...g.mapping.keys()]) {
          const [entity, logical] = [Number(key.slice(0, key.indexOf(":"))), key.slice(key.indexOf(":") + 1)];
          if (!byName.has(logical)) await inTransaction(g, async () => dropMapped(g, entity, [logical]));
        }
        checkFloor();
        g.db.exec("PRAGMA analysis_limit = 1000; ANALYZE;");
        await inTransaction(g, async (w) => {
          // A build's own marks (build:done:<entity>, build:rows:<table>) don't outlive it.
          const done = Object.keys(readMeta(g.db)).filter((k) => k.startsWith("build:"));
          const { built_at: builtAt, ...rest } = meta;
          await w.setMeta({ ...rest, ...Object.fromEntries(done.map((k) => [k, null])), generation: String(g.generation), layout: String(LAYOUT) });
          // Written last: a generation without built_at is incomplete.
          await w.setMeta({ built_at: builtAt ?? new Date().toISOString() });
        });
        g.db.close();
        full = null;
        current?.db.close();
        current = null;
        prepared.clear();
        current = openLive(g.file);
        return;
      }
      if (partial && current) {
        const g = current;
        const p = partial;
        checkFloor();
        for (const physical of p.pending.values()) g.db.exec(`PRAGMA analysis_limit = 1000; ANALYZE ${quoteName(physical)};`);
        await inTransaction(g, async (w) => {
          const remap = g.db.prepare(`UPDATE ${TABLES} SET physical = ?, hash = ? WHERE entity_id = ? AND logical = ?`);
          const add = g.db.prepare(`INSERT INTO ${TABLES} (entity_id, logical, physical, hash) VALUES (?, ?, ?, ?)`);
          for (const [key, physical] of p.pending) {
            const entityId = Number(key.slice(0, key.indexOf(":")));
            const logical = key.slice(key.indexOf(":") + 1);
            const t = tableDef(logical);
            if (g.mapping.has(key)) remap.run(physical, shapeHash(t), entityId, logical);
            else add.run(entityId, logical, physical, shapeHash(t));
          }
          // Mapping rows of the rebuilt groups that weren't made again, or of names the catalog no longer has, go:
          // their tables are dropped with the other old tables (optimize).
          const unmap = g.db.prepare(`DELETE FROM ${TABLES} WHERE entity_id = ? AND logical = ?`);
          for (const key of g.mapping.keys()) {
            if (p.pending.has(key)) continue;
            const logical = key.slice(key.indexOf(":") + 1);
            const t = byName.get(logical);
            if (!t || p.groups.has(t.group)) unmap.run(Number(key.slice(0, key.indexOf(":"))), logical);
          }
          g.db.exec(`DELETE FROM ${SHAPES} WHERE (logical, hash) NOT IN (SELECT logical, hash FROM ${TABLES})`);
          const { built_at: builtAt, ...rest } = meta;
          await w.setMeta(rest);
          await w.setMeta({ built_at: builtAt ?? new Date().toISOString() });
        });
        partial = null;
        g.mapping = readMapping(g.db);
        return;
      }
      throw new Error("No build is in progress.");
    },

    async abandonBuild() {
      if (full) {
        full.db.close();
        removeGeneration(o.storeDir, full.file);
        full = null;
        prepared.clear();
      }
      if (partial && current) {
        const g = current;
        for (const physical of partial.pending.values()) g.db.exec(`DROP TABLE IF EXISTS ${quoteName(physical)}`);
        partial = null;
      }
    },

    async checkpoint(mode) {
      if (!current || full) return;
      if (mode === "passive") {
        current.db.exec("PRAGMA wal_checkpoint(PASSIVE)");
        return;
      }
      if (!(await o.hooks.window())) return;
      try {
        current.db.exec("PRAGMA busy_timeout = 50");
        current.db.exec("PRAGMA wal_checkpoint(RESTART)");
      } finally {
        current.db.exec("PRAGMA busy_timeout = 5000");
        o.hooks.windowDone();
      }
    },

    async optimize() {
      if (!current || full || partial) return;
      const g = current;
      g.db.exec("PRAGMA optimize = 0x10002");
      // Physical tables no mapping row names: a partial rebuild's old tables, or what a stop left behind.
      const mapped = new Set(g.mapping.values());
      const orphans = (
        g.db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND substr(name, 1, ?) = ?").all(PREFIX.length + 2, `${PREFIX}t_`) as {
          name: string;
        }[]
      )
        .map((r) => r.name)
        .filter((name) => !mapped.has(name));
      for (let i = 0; i < orphans.length; i += 50) {
        const part = orphans.slice(i, i + 50);
        await inTransaction(g, async () => {
          for (const name of part) g.db.exec(`DROP TABLE IF EXISTS ${quoteName(name)}`);
        });
      }
      // Space given back, in steps, while the free list holds more than a quarter of the file.
      for (let step = 0; step < 10_000; step++) {
        const pages = (g.db.prepare("PRAGMA page_count").get() as { page_count: number }).page_count;
        const free = (g.db.prepare("PRAGMA freelist_count").get() as { freelist_count: number }).freelist_count;
        if (!pages || free <= pages / 4) break;
        g.db.exec("PRAGMA incremental_vacuum(2048)");
        const after = (g.db.prepare("PRAGMA freelist_count").get() as { freelist_count: number }).freelist_count;
        if (after >= free) break;
        await new Promise((r) => setImmediate(r));
      }
    },

    async sizes() {
      const dataBytes = (current ? fileSize(join(o.storeDir, current.file)) : 0) + (full ? fileSize(join(o.storeDir, full.file)) : 0);
      const walBytes = current ? fileSize(join(o.storeDir, `${current.file}-wal`)) : null;
      return { dataBytes, walBytes };
    },

    async close() {
      prepared.clear();
      // A full build's file stays: the next start resumes it.
      full?.db.close();
      full = null;
      partial = null;
      current?.db.close();
      current = null;
    },
  };
  return sink;
}
