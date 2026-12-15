// The catalog of Keelson's SQL data: every table and column people can query,
// put together from the table files in ./tables, with the standard columns, the shapes
// generations are built from, the names kept from earlier releases, and how tables join.
// Portable, so the server, the writer, the query processes and the web read one catalog.

import { PROVIDERS } from "../providers.ts";
import { CODE_TABLES } from "./tables/code.ts";
import { CORE_TABLES } from "./tables/core.ts";
import { EXPOSURE_TABLES } from "./tables/exposure.ts";
import { FINDINGS_TABLES } from "./tables/findings.ts";
import { IMAGE_TABLES } from "./tables/images.ts";
import { INVENTORY_TABLES } from "./tables/inventory.ts";
import { NETWORK_TABLES } from "./tables/network.ts";
import { REFERENCE_TABLES } from "./tables/reference.ts";
import { type ColumnDef, type JoinDef, PROJECTOR_VERSIONS, type Shape, type TableDef, type TableGroup } from "./types.ts";

export const TABLES: readonly TableDef[] = [
  ...CORE_TABLES,
  ...FINDINGS_TABLES,
  ...REFERENCE_TABLES,
  ...INVENTORY_TABLES,
  ...CODE_TABLES,
  ...IMAGE_TABLES,
  ...NETWORK_TABLES,
  ...EXPOSURE_TABLES,
];

/** Names removed for good, "table" or "table.column": what each became (null when nothing did) and the version that removed it. */
export const REMOVED: Readonly<Record<string, { became: string | null; version: string }>> = {};

/**
 * The release line each name kept under `renamedFrom` was renamed in, "table" or "table.column" by its old name, so a
 * saved item that still uses it can say since when (MSG.usesRenamed). Every `renamedFrom` has an entry here, and
 * the entry moves to REMOVED with the name (test/data-catalog.test.ts).
 */
export const RENAMED_IN: Readonly<Record<string, string>> = {};

// The standard columns: every account table starts with account_id, entity_id and platform; every entity table
// with entity_id, which is NULL for the rows of an alsoGlobal table that are for every entity.

const ACCOUNT_COLUMNS: readonly ColumnDef[] = [
  {
    name: "account_id",
    type: "text",
    nullable: false,
    description: "The account's ID in Keelson, as scope keys name it (a:<id>). Join accounts.account_id.",
    source: "ctl:accounts.id",
    role: "account",
  },
  {
    name: "entity_id",
    type: "integer",
    nullable: false,
    description: "The entity that holds the account now, as scope keys name it (e:<id>).",
    source: "ctl:accounts.entity_id",
    role: "entity",
  },
  {
    name: "platform",
    type: "text",
    nullable: false,
    description: "The account's platform; internet is Sonar. Join platforms.platform.",
    source: "ctl:accounts.provider",
    values: PROVIDERS,
    role: "platform",
  },
];

const ENTITY_COLUMN: ColumnDef = {
  name: "entity_id",
  type: "integer",
  nullable: false,
  description: "The entity, as scope keys name it (e:<id>).",
  source: "ctl:entities.id",
  role: "entity",
};

const SHARED_ENTITY_COLUMN: ColumnDef = {
  name: "entity_id",
  type: "integer",
  nullable: true,
  description: "The entity the entry is for. NULL: every entity.",
  source: "ctl:known_addresses.entity_id",
  role: "entity",
  nullMeans: "none",
};

/** The standard columns columnsOf() puts first. */
export function standardColumns(t: TableDef): readonly ColumnDef[] {
  if (t.scope === "account") return ACCOUNT_COLUMNS;
  if (t.scope === "entity") return [t.alsoGlobal ? SHARED_ENTITY_COLUMN : ENTITY_COLUMN];
  return [];
}

/** A stored copy of a renamed column under its old name, which the writer fills with the same value until the next release line. */
function storedCopy(c: ColumnDef, old: string): ColumnDef {
  const { joins: _joins, renamedFrom: _renamed, ...rest } = c;
  return { ...rest, name: old, description: `Renamed to ${c.name}. ${c.description}` };
}

const columnCache = new WeakMap<TableDef, readonly ColumnDef[]>();

/** The standard columns, then the table's own, then stored copies under old names. */
export function columnsOf(t: TableDef): readonly ColumnDef[] {
  let columns = columnCache.get(t);
  if (!columns) {
    columns = [...standardColumns(t), ...t.columns, ...t.columns.flatMap((c) => (c.renamedFrom ?? []).map((old) => storedCopy(c, old)))];
    columnCache.set(t, columns);
  }
  return columns;
}

/** The key with its standard column first: account_id, or entity_id for an entity table that isn't alsoGlobal. */
export function keyOf(t: TableDef): string[] {
  if (t.scope === "account") return ["account_id", ...t.key];
  if (t.scope === "entity" && !t.alsoGlobal) return ["entity_id", ...t.key];
  return [...t.key];
}

/** The physical shape (Shape, in types.ts) as JSON. Descriptions and sources are left out. */
export function shapeOf(t: TableDef): string {
  const shape: Shape = {
    name: t.name,
    scope: t.scope,
    alsoGlobal: !!t.alsoGlobal,
    columns: columnsOf(t).map((c) => ({ name: c.name, type: c.type, nullable: c.nullable })),
    key: keyOf(t),
    indexes: t.indexes.map((i) => [...i]),
    narrow: !!t.narrow,
  };
  return JSON.stringify(shape);
}

/** FNV-1a 64 of the text's UTF-8 bytes, as 16 hex characters. */
export function fnv1a64(text: string): string {
  let h = 0xcbf29ce484222325n;
  for (const byte of new TextEncoder().encode(text)) h = ((h ^ BigInt(byte)) * 0x100000001b3n) & 0xffffffffffffffffn;
  return h.toString(16).padStart(16, "0");
}

const hashCache = new WeakMap<TableDef, string>();

/** FNV-1a 64 of shapeOf(t), as 16 hex characters. Pure JavaScript, since src/shared can't use node:crypto. It only detects change. */
export function shapeHash(t: TableDef): string {
  let hash = hashCache.get(t);
  if (!hash) {
    hash = fnv1a64(shapeOf(t));
    hashCache.set(t, hash);
  }
  return hash;
}

/** FNV-1a 64 of the group's tables' shape hashes, in catalog order, and PROJECTOR_VERSIONS[group]. */
export function groupHash(g: TableGroup): string {
  return fnv1a64([...TABLES.filter((t) => t.group === g).map(shapeHash), String(PROJECTOR_VERSIONS[g])].join("\n"));
}

// Reserved words, lowercase. SQLite's are the keywords it refuses as a plain table or column name somewhere a catalog
// name is used (its other keywords, such as trigger, match, action and groups, work unquoted); PostgreSQL's are its
// reserved keywords, with those that can only be a function or type name (pg_get_keywords(), categories R and T).
// test/data-catalog.test.ts checks SQLite's against node:sqlite.

const SQLITE_RESERVED = [
  "add all alter and as autoincrement between case cast check collate commit constraint create current_date current_time current_timestamp",
  "default deferrable delete distinct drop else escape except exists foreign from group having if in index insert intersect into is isnull",
  "join limit not nothing notnull null on or order primary raise references returning select set table then to transaction union unique update",
  "using values when where",
]
  .join(" ")
  .split(" ");

const POSTGRES_RESERVED = [
  "all analyse analyze and any array as asc asymmetric authorization binary both case cast check collate collation column concurrently",
  "constraint create cross current_catalog current_date current_role current_schema current_time current_timestamp current_user default",
  "deferrable desc distinct do else end except false fetch for foreign freeze from full grant group having ilike in initially inner intersect",
  "into is isnull join lateral leading left like limit localtime localtimestamp natural not notnull null offset on only or order outer",
  "overlaps placing primary references returning right select session_user similar some symmetric system_user table tablesample then to",
  "trailing true union unique user using variadic verbose when where window with",
]
  .join(" ")
  .split(" ");

/** Reserved words of SQLite and PostgreSQL, lowercase. */
export const RESERVED: ReadonlySet<string> = new Set([...SQLITE_RESERVED, ...POSTGRES_RESERVED].sort());

/** Every ColumnDef.joins, flattened. */
export const JOINS: readonly { from: string; column: string; to: JoinDef }[] = TABLES.flatMap((t) =>
  t.columns.flatMap((c) => (c.joins ?? []).map((to) => ({ from: t.name, column: c.name, to }))),
);

/**
 * A catalog's names, worked out from its tables: what TABLE_BY_NAME and aliasesOf() answer, and what the name checks of
 * sql-text.ts read. Exported so tests can build one with renames and removals, which the catalog doesn't
 * have yet.
 */
export interface CatalogNames {
  tables: readonly TableDef[];
  /** Tables by name, old names included. */
  byName: ReadonlyMap<string, TableDef>;
  aliases: { tables: Record<string, string>; columns: Record<string, Record<string, string>>; removed: readonly string[] };
  removed: Readonly<Record<string, { became: string | null; version: string }>>;
  renamedIn: Readonly<Record<string, string>>;
}

export function catalogNames(
  tables: readonly TableDef[],
  removed: Readonly<Record<string, { became: string | null; version: string }>> = REMOVED,
  renamedIn: Readonly<Record<string, string>> = RENAMED_IN,
): CatalogNames {
  const byName = new Map<string, TableDef>();
  const aliasTables: Record<string, string> = {};
  const aliasColumns: Record<string, Record<string, string>> = {};
  for (const t of tables) byName.set(t.name, t);
  for (const t of tables) {
    for (const old of t.renamedFrom ?? []) {
      byName.set(old, t);
      aliasTables[old] = t.name;
    }
    for (const c of t.columns)
      for (const old of c.renamedFrom ?? []) {
        aliasColumns[t.name] ??= {};
        aliasColumns[t.name][old] = c.name;
      }
  }
  return { tables, byName, aliases: { tables: aliasTables, columns: aliasColumns, removed: Object.keys(removed) }, removed, renamedIn };
}

/** The catalog's own names. */
export const NAMES: CatalogNames = catalogNames(TABLES);

/** Every table by name, old names kept as aliases included. */
export const TABLE_BY_NAME: ReadonlyMap<string, TableDef> = NAMES.byName;

/** Old names still answered, and names removed for good with the release that removed them. */
export function aliasesOf(): { tables: Record<string, string>; columns: Record<string, Record<string, string>>; removed: readonly string[] } {
  return {
    tables: { ...NAMES.aliases.tables },
    columns: Object.fromEntries(Object.entries(NAMES.aliases.columns).map(([t, c]) => [t, { ...c }])),
    removed: [...NAMES.aliases.removed],
  };
}

/** Levenshtein distance, stopping early once it passes `limit`. */
function distance(a: string, b: string, limit: number): number {
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    let best = i;
    for (let j = 1; j <= b.length; j++) {
      current[j] = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      best = Math.min(best, current[j]);
    }
    if (best > limit) return limit + 1;
    previous = current;
  }
  return previous[b.length];
}

/** As suggestTable, over a given catalog's names. */
export function suggestTableIn(name: string, names: CatalogNames): string | null {
  const wanted = name.toLowerCase();
  let best: string | null = null;
  let bestDistance = 3;
  for (const candidate of names.byName.keys()) {
    const d = distance(wanted, candidate, 2);
    if (d > 0 && d < bestDistance) {
      best = candidate;
      bestDistance = d;
    }
  }
  return best;
}

/** The catalog table or alias closest to a name the user wrote, for "Did you mean …?": within two edits, else null. */
export function suggestTable(name: string): string | null {
  return suggestTableIn(name, NAMES);
}
