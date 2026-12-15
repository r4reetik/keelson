// A SQLite generation written by hand, in the layout the writer makes (the internal
// tables named in src/data/sqlite/names.ts): an empty template of each table, one physical
// table per entity and table, and each table's shape as Shape JSON. Its three tables take
// the catalog's place (a global, an entity and an account table, the last as wide as a
// catalog table may be), so the query engine's tests (test/data-sqlite.test.ts,
// test/data-helpers.test.ts, test/data-changes.test.ts) need neither the catalog nor the
// writer.
//
// It writes with node:sqlite directly and works out shapes, hashes and DDL itself, rather
// than calling the catalog's functions and the writer's DDL, so those tests exercise the
// engine alone.

import { closeSync, mkdirSync, openSync, rmSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import type { Cell, Row } from "../../src/data/project/types.ts";
import { ACCOUNTS, LAYOUT, META, SHAPES, TABLES, UNITS, newIndexName, newPhysicalName } from "../../src/data/sqlite/names.ts";
import { PROJECTOR_VERSIONS, type ColumnDef, type LogicalType, type Shape, type TableDef, type TableGroup } from "../../src/shared/data/types.ts";
import type { ProviderId } from "../../src/shared/providers.ts";
import { SEVERITIES } from "../../src/shared/severity.ts";

/** Every logical type, in the order the padding columns take them. */
const TYPES: readonly LogicalType[] = ["text", "integer", "real", "boolean", "timestamp", "date", "json", "cidr", "inet"];

/** The most columns a catalog table may have, standard columns and stored copies included. */
const WIDEST = 199;

const col = (name: string, type: LogicalType, nullable: boolean, extra: Partial<ColumnDef> = {}): ColumnDef => ({
  name,
  type,
  nullable,
  description: nullable ? `The fixture's ${name}. NULL: unknown.` : `The fixture's ${name}.`,
  source: "code:test/helpers/data-fixture.ts",
  ...extra,
});

const FINDINGS_COLUMNS: readonly ColumnDef[] = [
  col("fingerprint", "text", false, { role: "fingerprint" }),
  col("scan_id", "integer", false),
  col("check_id", "text", false, { role: "check" }),
  col("severity", "text", false, { role: "severity", values: SEVERITIES }),
  col("category", "text", false),
  col("location", "text", true),
  col("resource", "text", false),
  col("title", "text", false),
  col("is_open", "boolean", false),
  col("first_seen", "timestamp", true),
  col("due", "date", true),
  col("evidence", "json", true),
  col("owner", "text", true, { pii: true, nullMeans: "none" }),
  col("score", "real", true),
  col("address", "inet", true),
  col("network", "cidr", true),
];

/** One global, one entity and one account table; the account table is as wide as the widest catalog table is allowed. */
export const FIXTURE_TABLES: readonly TableDef[] = [
  {
    name: "checks",
    group: "reference",
    scope: "global",
    description: "The fixture's checks: one row per check, the same in every scope.",
    columns: [
      col("check_id", "text", false, { role: "check" }),
      col("platform", "text", false, { role: "platform" }),
      col("category", "text", false),
      col("severity", "text", false, { role: "severity", values: SEVERITIES }),
      col("title", "text", false),
      col("disabled", "boolean", false),
      col("attack_path", "boolean", true),
      col("spans", "json", true, { role: "spans" }),
    ],
    key: ["check_id"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "entity_domains",
    group: "core",
    scope: "entity",
    description: "The fixture's domains: one row per domain an entity owns.",
    columns: [col("domain", "text", false)],
    key: ["domain"],
    indexes: [],
    narrow: true,
    platforms: "all",
  },
  {
    name: "findings",
    group: "findings",
    scope: "account",
    description: "The fixture's findings: one row per finding in an account's latest scan, padded to the widest table allowed.",
    columns: [
      ...FINDINGS_COLUMNS,
      // The account table's three standard columns count too.
      ...Array.from({ length: WIDEST - 3 - FINDINGS_COLUMNS.length }, (_, i) => col(`extra_${String(i + 1).padStart(3, "0")}`, TYPES[i % TYPES.length], true)),
    ],
    key: ["fingerprint"],
    indexes: [["check_id"], ["severity", "is_open"]],
    platforms: "all",
  },
];

/** The standard columns columnsOf(t) in src/shared/data/catalog.ts puts first. The fixture's tables have no stored copies under old names. */
function standardColumns(t: TableDef): Shape["columns"] {
  if (t.scope === "account")
    return [
      { name: "account_id", type: "text", nullable: false },
      { name: "entity_id", type: "integer", nullable: false },
      { name: "platform", type: "text", nullable: false },
    ];
  return t.scope === "entity" ? [{ name: "entity_id", type: "integer", nullable: !!t.alsoGlobal }] : [];
}

/** shapeOf(t): the Shape, with its keys in the order types.ts gives them. */
function shapeOf(t: TableDef): string {
  const shape: Shape = {
    name: t.name,
    scope: t.scope,
    alsoGlobal: !!t.alsoGlobal,
    columns: [...standardColumns(t), ...t.columns.map((c) => ({ name: c.name, type: c.type, nullable: c.nullable }))],
    key: t.scope === "account" ? ["account_id", ...t.key] : t.scope === "entity" && !t.alsoGlobal ? ["entity_id", ...t.key] : [...t.key],
    indexes: t.indexes.map((i) => [...i]),
    narrow: !!t.narrow,
  };
  return JSON.stringify(shape);
}

/** FNV-1a 64 of the text's UTF-8 bytes, as 16 hex characters. */
function fnv(text: string): string {
  let h = 0xcbf29ce484222325n;
  for (const byte of new TextEncoder().encode(text)) h = ((h ^ BigInt(byte)) * 0x100000001b3n) & 0xffffffffffffffffn;
  return h.toString(16).padStart(16, "0");
}

const SQLITE_TYPE: Record<LogicalType, string> = {
  text: "TEXT",
  integer: "INTEGER",
  real: "REAL",
  boolean: "INTEGER",
  timestamp: "TEXT",
  date: "TEXT",
  json: "TEXT",
  cidr: "TEXT",
  inet: "TEXT",
};

/** The physical table's DDL on SQLite: account_id and platform first for an account table, entity_id never stored. */
function tableDdl(t: TableDef, physical: string): string {
  const columns = [
    ...(t.scope === "account" ? ["account_id TEXT NOT NULL", "platform TEXT NOT NULL"] : []),
    ...t.columns.map((c) => `${c.name} ${SQLITE_TYPE[c.type]}${c.nullable ? "" : " NOT NULL"}${c.type === "boolean" ? ` CHECK (${c.name} IN (0, 1))` : ""}`),
  ];
  const key = t.scope === "account" ? ["account_id", ...t.key] : [...t.key];
  if (key.length) columns.push(`PRIMARY KEY (${key.join(", ")})`);
  return `CREATE TABLE "${physical}" (${columns.join(", ")}) STRICT${t.narrow ? ", WITHOUT ROWID" : ""}`;
}

/** A Cell as SQLite stores it (as sqliteValue in src/data/writer/cells.ts does): booleans 1 or 0, json as its text. Never names the value. */
function stored(cell: Cell | undefined, c: ColumnDef, table: string): SQLInputValue {
  const wrong = () => new Error(`${table}.${c.name} is a ${c.type} column, and the fixture row gives it something else.`);
  if (cell === null || cell === undefined) {
    if (!c.nullable) throw new Error(`${table}.${c.name} can't be NULL, and the fixture row leaves it out.`);
    return null;
  }
  switch (c.type) {
    case "boolean":
      if (typeof cell !== "boolean") throw wrong();
      return cell ? 1 : 0;
    case "integer":
      if (typeof cell === "bigint" || (typeof cell === "number" && Number.isInteger(cell))) return cell;
      throw wrong();
    case "real":
      if (typeof cell !== "number") throw wrong();
      return cell;
    case "json":
      return JSON.stringify(cell);
    default:
      if (typeof cell !== "string") throw wrong();
      return cell;
  }
}

/** Writes a generation in the writer's layout with node:sqlite directly (internal tables, templates, one physical table per
 *  entity and table, shapes as Shape JSON), so the query engine's tests need neither the catalog nor the writer.
 *
 *  Rows are by table name. An account table's rows carry `account_id`, which places them in their account's entity; an
 *  entity table's carry `entity_id`. Either may also carry the other standard columns, which must then agree. An entity
 *  has the account tables when it has an account, and its entity tables always. The file is `store-<generation>.db` in
 *  `dir` (made if missing), mode 0600, in WAL mode, with `built_at` written last; a write that fails leaves no file. */
export function writeFixtureGeneration(
  dir: string,
  o: {
    generation: number;
    entities: readonly { entityId: number; accounts: readonly { accountId: string; platform: ProviderId }[] }[];
    rows: Readonly<Record<string, readonly Row[]>>; // by table name; account tables' rows carry account_id
  },
): { file: string; physical: ReadonlyMap<string, string> } {
  for (const name of Object.keys(o.rows)) if (!FIXTURE_TABLES.some((t) => t.name === name)) throw new Error(`The fixture has no table "${name}".`);
  const placed = new Map<string, { entityId: number; platform: ProviderId }>();
  for (const e of o.entities) {
    if (!Number.isInteger(e.entityId) || e.entityId < 1) throw new Error("An entity's ID is a positive integer: 0 holds the templates.");
    for (const a of e.accounts) {
      if (placed.has(a.accountId)) throw new Error(`Account ${a.accountId} is in two entities.`);
      placed.set(a.accountId, { entityId: e.entityId, platform: a.platform });
    }
  }

  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = join(dir, `store-${o.generation}.db`);
  // Made first with its mode, so SQLite's -wal and -shm files take it too. Generations never share a file name.
  closeSync(openSync(file, "wx", 0o600));
  const db = new DatabaseSync(file);
  const physical = new Map<string, string>();
  try {
    db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = OFF;");
    db.exec("BEGIN IMMEDIATE");
    db.exec(`CREATE TABLE ${META} (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;
      CREATE TABLE ${SHAPES} (logical TEXT NOT NULL, hash TEXT NOT NULL, shape TEXT NOT NULL, PRIMARY KEY (logical, hash)) STRICT, WITHOUT ROWID;
      CREATE TABLE ${TABLES} (entity_id INTEGER NOT NULL, logical TEXT NOT NULL, physical TEXT NOT NULL UNIQUE, hash TEXT NOT NULL, PRIMARY KEY (entity_id, logical)) STRICT;
      CREATE TABLE ${ACCOUNTS} (account_id TEXT PRIMARY KEY, entity_id INTEGER NOT NULL, platform TEXT NOT NULL, moving_from INTEGER, scan_id INTEGER, seq INTEGER NOT NULL, projected_at TEXT NOT NULL, history_day TEXT, history_scan_id INTEGER, history_filled INTEGER NOT NULL DEFAULT 0) STRICT;
      CREATE TABLE ${UNITS} (account_id TEXT NOT NULL, unit TEXT NOT NULL, stamp TEXT NOT NULL, PRIMARY KEY (account_id, unit)) STRICT, WITHOUT ROWID;`);
    const meta = db.prepare(`INSERT INTO ${META} (key, value) VALUES (?, ?)`);
    const mapping = db.prepare(`INSERT INTO ${TABLES} (entity_id, logical, physical, hash) VALUES (?, ?, ?, ?)`);
    const hashes = new Map<string, string>();
    for (const t of FIXTURE_TABLES) {
      const shape = shapeOf(t);
      hashes.set(t.name, fnv(shape));
      db.prepare(`INSERT INTO ${SHAPES} (logical, hash, shape) VALUES (?, ?, ?)`).run(t.name, fnv(shape), shape);
    }
    const make = (t: TableDef, entityId: number): string => {
      const name = newPhysicalName();
      db.exec(tableDdl(t, name));
      for (const index of t.indexes) db.exec(`CREATE INDEX "${newIndexName()}" ON "${name}" (${index.join(", ")})`);
      mapping.run(entityId, t.name, name, hashes.get(t.name)!);
      physical.set(`${entityId}:${t.name}`, name);
      return name;
    };
    // Entity 0: the global tables, and an empty template of every account and entity table.
    for (const t of FIXTURE_TABLES) make(t, 0);
    for (const e of o.entities) {
      const platforms = new Set(e.accounts.map((a) => a.platform));
      for (const t of FIXTURE_TABLES) {
        const needed =
          t.scope === "entity" || (t.scope === "account" && (t.platforms === "all" ? platforms.size > 0 : t.platforms.some((p) => platforms.has(p))));
        if (needed) make(t, e.entityId);
      }
    }

    const now = new Date().toISOString();
    const account = db.prepare(`INSERT INTO ${ACCOUNTS} (account_id, entity_id, platform, seq, projected_at) VALUES (?, ?, ?, 1, ?)`);
    for (const [accountId, a] of placed) account.run(accountId, a.entityId, a.platform, now);

    for (const t of FIXTURE_TABLES) {
      const rows = o.rows[t.name] ?? [];
      const names = [...(t.scope === "account" ? ["account_id", "platform"] : []), ...t.columns.map((c) => c.name)];
      const known = new Set([...names, ...standardColumns(t).map((c) => c.name)]);
      for (const row of rows) {
        const unknown = Object.keys(row).find((k) => !known.has(k));
        if (unknown) throw new Error(`The fixture's ${t.name} has no column "${unknown}".`);
        let entityId = 0;
        const values: SQLInputValue[] = [];
        if (t.scope === "account") {
          const a = placed.get(String(row.account_id));
          if (!a) throw new Error(`A ${t.name} row names an account no entity holds.`);
          if ((row.entity_id ?? a.entityId) !== a.entityId || (row.platform ?? a.platform) !== a.platform)
            throw new Error(`A ${t.name} row's entity or platform isn't its account's.`);
          entityId = a.entityId;
          values.push(String(row.account_id), a.platform);
        } else if (t.scope === "entity") {
          entityId = Number(row.entity_id);
          if (!o.entities.some((e) => e.entityId === entityId)) throw new Error(`A ${t.name} row names an entity the fixture doesn't have.`);
        }
        for (const c of t.columns) values.push(stored(row[c.name], c, t.name));
        const target = physical.get(`${entityId}:${t.name}`);
        if (!target) throw new Error(`Entity ${entityId} has no ${t.name} table: it has no account on the table's platforms.`);
        db.prepare(`INSERT INTO "${target}" (${names.join(", ")}) VALUES (${names.map(() => "?").join(", ")})`).run(...values);
      }
    }

    meta.run("layout", String(LAYOUT));
    meta.run("generation", String(o.generation));
    const groups = [...new Set(FIXTURE_TABLES.map((t) => t.group))] as TableGroup[];
    for (const g of groups)
      meta.run(`group:${g}`, fnv([...FIXTURE_TABLES.filter((t) => t.group === g).map((t) => hashes.get(t.name)!), String(PROJECTOR_VERSIONS[g])].join("\n")));
    meta.run("today", now.slice(0, 10));
    for (const t of FIXTURE_TABLES) meta.run(`rows:${t.name}`, String((o.rows[t.name] ?? []).length));
    // Last: a generation without it is incomplete.
    meta.run("built_at", now);
    db.exec("COMMIT");
  } catch (e) {
    // A generation is written whole or not at all, so the same number can be written again.
    if (db.isTransaction) db.exec("ROLLBACK");
    db.close();
    for (const f of [file, `${file}-wal`, `${file}-shm`]) rmSync(f, { force: true });
    throw e;
  }
  db.close();
  return { file, physical };
}
