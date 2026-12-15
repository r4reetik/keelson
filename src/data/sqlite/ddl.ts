// The SQLite DDL of the data store's physical tables, from a table's definition in the
// catalog: which columns each physical table stores, in what order, with which key, and
// which logical tables an entity has. Every name is quoted, and every physical name comes
// from names.ts, so nothing here says which entity, account or logical table a table holds.

import { columnsOf, standardColumns } from "../../shared/data/catalog.ts";
import type { ColumnDef, LogicalType, TableDef } from "../../shared/data/types.ts";
import type { ProviderId } from "../../shared/providers.ts";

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

/** A name as SQL writes it: double quotes, with any quote doubled. */
export function quoteName(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

/** The every-entity table of an alsoGlobal table (entity 0) stores entity_id, NULL in each row. */
const SHARED_ENTITY_ID: ColumnDef = { name: "entity_id", type: "integer", nullable: true, description: "", source: "" };
const ACCOUNT_ID: ColumnDef = { name: "account_id", type: "text", nullable: false, description: "", source: "" };
const PLATFORM: ColumnDef = { name: "platform", type: "text", nullable: false, description: "", source: "" };

/** The columns a table's own rows carry: columnsOf() without the standard ones (own columns, then stored copies). */
export function ownColumns(t: TableDef): readonly ColumnDef[] {
  const standard = new Set(standardColumns(t).map((c) => c.name));
  return columnsOf(t).filter((c) => !standard.has(c.name));
}

/** The columns of a physical table in order. Account tables: account_id, platform, then their own columns; entity_id is
 *  never stored, since each physical table holds one entity. An alsoGlobal table's every-entity table (everyEntity)
 *  starts with entity_id, NULL in every row. */
export function physicalColumns(t: TableDef, everyEntity = false): readonly ColumnDef[] {
  if (t.scope === "account") return [ACCOUNT_ID, PLATFORM, ...ownColumns(t)];
  if (everyEntity && t.alsoGlobal) return [SHARED_ENTITY_ID, ...ownColumns(t)];
  return ownColumns(t);
}

/** The key of a physical table: account_id first for an account table, the table's own key otherwise. */
export function physicalKey(t: TableDef): readonly string[] {
  return t.scope === "account" ? ["account_id", ...t.key] : t.key;
}

function columnDdl(c: ColumnDef): string {
  const name = quoteName(c.name);
  return `${name} ${SQLITE_TYPE[c.type]}${c.nullable ? "" : " NOT NULL"}${c.type === "boolean" ? ` CHECK (${name} IN (0, 1))` : ""}`;
}

/** CREATE TABLE for one physical table: STRICT, WITHOUT ROWID when narrow, booleans checked, NOT NULL from the catalog. */
export function tableDdl(t: TableDef, physical: string, everyEntity = false): string {
  const parts = physicalColumns(t, everyEntity).map(columnDdl);
  const key = physicalKey(t);
  if (key.length) parts.push(`PRIMARY KEY (${key.map(quoteName).join(", ")})`);
  // WITHOUT ROWID needs a primary key: a narrow table without one (none in the catalog) keeps its rowid.
  return `CREATE TABLE ${quoteName(physical)} (${parts.join(", ")}) STRICT${t.narrow && key.length ? ", WITHOUT ROWID" : ""}`;
}

/** A secondary index, without account_id first. */
export function indexDdl(physical: string, index: readonly string[], name: string): string {
  return `CREATE INDEX ${quoteName(name)} ON ${quoteName(physical)} (${index.map(quoteName).join(", ")})`;
}

/** Whether an account table applies to a platform. */
export function appliesTo(t: TableDef, platform: ProviderId): boolean {
  return t.platforms === "all" || t.platforms.includes(platform);
}

/** The logical tables an entity has: its entity tables always, and the account tables of the platforms its
 *  accounts are on. Global tables live at entity 0 only. */
export function entityTables(catalog: readonly TableDef[], platforms: ReadonlySet<ProviderId>): TableDef[] {
  return catalog.filter((t) => t.scope === "entity" || (t.scope === "account" && [...platforms].some((p) => appliesTo(t, p))));
}
