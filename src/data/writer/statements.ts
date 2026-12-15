// The writer's own SQL: the triage path, relabelling, the daily refresh, scores, moves
// and the statements it builds per table, each with a SQLite and a PostgreSQL text. In a
// statement, {table} names a logical table, which the sink resolves to its physical table
// (one entity's on SQLite, keelson.<table> on PostgreSQL). Statements on account tables
// always filter by account_id. Every text here is Keelson's own, never a user's.

import { columnsOf } from "../../shared/data/catalog.ts";
import type { LogicalType, TableDef } from "../../shared/data/types.ts";
import { ownColumns, quoteName } from "../sqlite/ddl.ts";
import { ACCOUNTS, META, TABLES } from "../sqlite/names.ts";
import type { Stmt } from "./sink.ts";

/** One template for both backends: each `?` is a parameter, optionally followed by a PostgreSQL cast (`?::date`), which
 *  SQLite drops and PostgreSQL numbers ($1, $2…). Only for statements whose texts differ in nothing else. */
export function both(template: string): Stmt {
  let n = 0;
  return {
    sqlite: template.replace(/\?(::[a-z0-9_]+)?/g, "?"),
    postgres: template.replace(/\?(::[a-z0-9_]+)?/g, (_m, cast: string | undefined) => `$${++n}${cast ?? ""}`),
  };
}

/** `?, ?, ?` and `$k, $k+1, …` for an IN list of n values whose first is parameter number `first` on PostgreSQL. */
function marks(n: number, first: number): { sqlite: string; postgres: string } {
  return {
    sqlite: Array.from({ length: n }, () => "?").join(", "),
    postgres: Array.from({ length: n }, (_v, i) => `$${first + i}`).join(", "),
  };
}

// ── The daily refresh ─────────────────────────────────────────────────────────────

/** Params: account, today. */
export const OVERDUE = both("UPDATE {findings} SET overdue = TRUE WHERE account_id = ? AND NOT overdue AND NOT settled AND due < ?::date");
/** An accepted risk past its date reads as open again. Params: today, account, today. */
export const ACCEPT_EXPIRED = both(
  "UPDATE {findings} SET status = 'open', settled = FALSE, is_open = TRUE, overdue = (due IS NOT NULL AND due < ?::date) WHERE account_id = ? AND status = 'accepted' AND triage_status = 'accepted' AND accept_until < ?::date",
);
/** An image nothing pulled in the last 30 days is stored. Params: account, the time 30 days ago. */
export const IMAGES_STORED = both("UPDATE {images} SET use = 'stored' WHERE account_id = ? AND use = 'pulled' AND pulled_at < ?::timestamptz");
/** The history window, kept as a rebuild of the same scans makes it. Params: account, the window's first day. */
export const ACCOUNT_DAYS_BEFORE = both("DELETE FROM {account_days} WHERE account_id = ? AND day < ?::date");
export const FINDING_DAILY_BEFORE = both("DELETE FROM {finding_daily} WHERE account_id = ? AND day < ?::date");
/** The scan that stood for a day. Params: account, day. */
export const DAY_SCAN = both("SELECT scan_id FROM {account_days} WHERE account_id = ? AND day = ?::date");
/** The scan that stood for each day from one day to another, and whether the day was carried. Params: account, from, to. */
export const DAY_SCANS: Stmt = {
  sqlite: "SELECT day, scan_id, CASE WHEN carried THEN 1 ELSE 0 END AS carried FROM {account_days} WHERE account_id = ? AND day >= ? AND day <= ? ORDER BY day",
  postgres:
    "SELECT day::text AS day, scan_id, CASE WHEN carried THEN 1 ELSE 0 END AS carried FROM {account_days} WHERE account_id = $1 AND day >= $2::date AND day <= $3::date ORDER BY day",
};
/** Spans that ended before the window's first day. One that ended on that day stays: a rebuild seeds the day with what
 *  the scan before it held and ends the span there. Params: account, first. */
export const SPANS_RESOLVED_BEFORE = both("DELETE FROM {finding_spans} WHERE account_id = ? AND resolved_day IS NOT NULL AND resolved_day < ?::date");
/** A span from before the window whose finding also has one that starts on its first day: the clamp below would give
 *  the two one key. Params: account, first, account, first. */
export const SPANS_CLASH = both(
  "DELETE FROM {finding_spans} WHERE account_id = ? AND first_day < ?::date AND fingerprint IN (SELECT fingerprint FROM {finding_spans} WHERE account_id = ? AND first_day = ?::date)",
);
/** A span that began before the window begins on its first day, with the scan that stood for the day before it, as a
 *  rebuild seeds it (that scan unknown: the span keeps its own). Params: first, scan, account, first. */
export const SPANS_CLAMP = both(
  "UPDATE {finding_spans} SET first_day = ?::date, first_scan_id = COALESCE(?::bigint, first_scan_id) WHERE account_id = ? AND first_day < ?::date",
);
/** The settings table's today. Params: today. */
export const SETTINGS_TODAY = both("UPDATE {settings} SET today = ?::date");

// ── slaDays ───────────────────────────────────────────────────────────────────────

/** due for one severity: due_date, else first_seen plus the days (NULL days: none). Params: days, days, account, severity. */
export const DUE_FOR_SEVERITY: Stmt = {
  sqlite:
    "UPDATE {findings} SET due = CASE WHEN due_date IS NOT NULL THEN due_date WHEN ? IS NULL OR first_seen IS NULL THEN NULL ELSE date(first_seen, '+' || ? || ' days') END WHERE account_id = ? AND severity = ?",
  postgres:
    "UPDATE {findings} SET due = CASE WHEN due_date IS NOT NULL THEN due_date WHEN $1::int IS NULL OR first_seen IS NULL THEN NULL ELSE ((first_seen AT TIME ZONE 'UTC') + make_interval(days => $2::int))::date END WHERE account_id = $3 AND severity = $4",
};
/** Only the rows whose overdue changes are written, so the transaction counts what it changes. Params: today, account, today. */
export const OVERDUE_ALL = both(
  "UPDATE {findings} SET overdue = (NOT settled AND due IS NOT NULL AND due < ?::date) WHERE account_id = ? AND overdue <> (NOT settled AND due IS NOT NULL AND due < ?::date)",
);
/** The sla_days rows as stored. */
export const SLA_ROWS = both("SELECT severity, days FROM {sla_days}");
/** Params: none. */
export const SETTINGS_ROW = both("SELECT retention_days FROM {settings}");

// ── Triage ────────────────────────────────────────────────────────────────────────

/** Params: triage_status, status, settled, is_open, owner, note, due_date, accept_until, triaged_at, triaged_by, due,
 *  overdue, account, fingerprint. */
export const FINDING_TRIAGE = both(
  "UPDATE {findings} SET triage_status = ?, status = ?, settled = ?::boolean, is_open = ?::boolean, owner = ?, note = ?, due_date = ?::date, accept_until = ?::date, triaged_at = ?::timestamptz, triaged_by = ?, due = ?::date, overdue = ?::boolean WHERE account_id = ? AND fingerprint = ?",
);
/** Params: triage_status, owner, triaged_at, triaged_by, account, fingerprint. */
export const RESOLVED_TRIAGE = both(
  "UPDATE {resolved_findings} SET triage_status = ?, owner = ?, triaged_at = ?::timestamptz, triaged_by = ? WHERE account_id = ? AND fingerprint = ?",
);
/** What a score needs: the findings grouped. Params: account. */
export const SCORE_GROUPS = both(
  "SELECT reported_by, category, severity, settled, COUNT(*) AS n FROM {findings} WHERE account_id = ? GROUP BY reported_by, category, severity, settled",
);
/** Params: account. */
export const ACCOUNT_CATEGORIES = both("SELECT category, weight, evaluated, failing_weight, score FROM {account_categories} WHERE account_id = ?");
/** Params: score, account. */
export const ACCOUNT_SCORE = both("UPDATE {accounts} SET score = ?::float8 WHERE account_id = ?");
/** Params: failing_weight, score, account, category. */
export const CATEGORY_SCORE = both("UPDATE {account_categories} SET failing_weight = ?::float8, score = ?::float8 WHERE account_id = ? AND category = ?");
/** Params: account. */
export const ACCOUNT_SCORE_NOW = both("SELECT score FROM {accounts} WHERE account_id = ?");

/** The findings rows the triage path recomputes. Params: account, then the fingerprints. */
export function findingsTriageRows(n: number): Stmt {
  const m = marks(n, 2);
  const sql = (list: string, a: string) =>
    `SELECT fingerprint, severity, first_seen, triage_status, status, settled, owner, note, due_date, accept_until, triaged_at, triaged_by, due, overdue FROM {findings} WHERE account_id = ${a} AND fingerprint IN (${list})`;
  return { sqlite: sql(m.sqlite, "?"), postgres: sql(m.postgres, "$1") };
}

/** resolved_findings rows of some fingerprints. Params: account, then the fingerprints. */
export function resolvedTriageRows(n: number): Stmt {
  const m = marks(n, 2);
  const sql = (list: string, a: string) =>
    `SELECT fingerprint, triage_status, owner, triaged_at, triaged_by FROM {resolved_findings} WHERE account_id = ${a} AND fingerprint IN (${list})`;
  return { sqlite: sql(m.sqlite, "?"), postgres: sql(m.postgres, "$1") };
}

// ── Projection ────────────────────────────────────────────────────────────────────

/** The findings columns resolved_findings keeps, as the data store held them. Params: account. */
export const OLD_FINDINGS = both("SELECT fingerprint, check_id, severity, category, location, resource, title FROM {findings} WHERE account_id = ?");
/** Params: account. */
export const RESOLVED_ROWS = both("SELECT fingerprint, last_scan_id FROM {resolved_findings} WHERE account_id = ?");
/** Params: account. */
export const SCAN_ROWS = both("SELECT scan_id, latest FROM {scans} WHERE account_id = ?");
/** Params: latest (boolean), account, scan. */
export const SCAN_LATEST = both("UPDATE {scans} SET latest = ?::boolean WHERE account_id = ? AND scan_id = ?");
/** After a prune: resolved findings whose last scan is gone. Params: account, account. */
export const RESOLVED_ORPHANS = both(
  "DELETE FROM {resolved_findings} WHERE account_id = ? AND last_scan_id NOT IN (SELECT scan_id FROM {scans} WHERE account_id = ?)",
);
/** After a prune: events of fingerprints in neither findings nor resolved_findings. Params: account ×3. */
export const EVENT_ORPHANS = both(
  "DELETE FROM {triage_events} WHERE account_id = ? AND fingerprint NOT IN (SELECT fingerprint FROM {findings} WHERE account_id = ?) AND fingerprint NOT IN (SELECT fingerprint FROM {resolved_findings} WHERE account_id = ?)",
);
/** The fingerprints an account holds in findings and resolved_findings. Params: account, account. */
export const HELD_FINGERPRINTS = both(
  "SELECT fingerprint FROM {findings} WHERE account_id = ? UNION SELECT fingerprint FROM {resolved_findings} WHERE account_id = ?",
);
/** image_key and use of an account's images, as stored. Params: account. */
export const IMAGE_USES = both("SELECT image_key, use FROM {images} WHERE account_id = ?");
/** The day's findings of the projected scan, for history. Params: account. */
export const DAY_FINDINGS = both("SELECT fingerprint, check_id, severity, category FROM {findings} WHERE account_id = ?");
/** An account's open spans. Params: account. */
export const OPEN_SPANS = both(
  "SELECT fingerprint, check_id, severity, category, first_day, first_scan_id, last_scan_id, resolved_day, resolved_scan_id FROM {finding_spans} WHERE account_id = ? AND resolved_day IS NULL",
);
/** Spans that started or ended on a day. Params: account, day, day. */
export const SPANS_OF_DAY = both(
  "SELECT fingerprint, check_id, severity, category, first_day, first_scan_id, last_scan_id, resolved_day, resolved_scan_id FROM {finding_spans} WHERE account_id = ? AND (first_day = ?::date OR resolved_day = ?::date)",
);
/** A day's rows. Params: account, day. */
export const DELETE_ACCOUNT_DAY = both("DELETE FROM {account_days} WHERE account_id = ? AND day = ?::date");
export const DELETE_FINDING_DAILY = both("DELETE FROM {finding_daily} WHERE account_id = ? AND day = ?::date");
/** The finding_daily rows of a day, to carry. Params: account, day. */
export const DAILY_OF_DAY = both(
  "SELECT day, check_id, severity, category, open_findings, opened, resolved FROM {finding_daily} WHERE account_id = ? AND day = ?::date",
);
/** An account's table_status rows, before its last step writes them again. Params: account. */
export const DELETE_TABLE_STATUS = both("DELETE FROM {table_status} WHERE account_id = ?");

// ── Accounts ──────────────────────────────────────────────────────────────────────

/** Params: name, alias, display_name, scheduled, position, account. */
export const ACCOUNT_FIELDS = both(
  "UPDATE {accounts} SET name = ?, alias = ?, display_name = ?, scheduled = ?::boolean, position = ?::bigint WHERE account_id = ?",
);
/** Params: account. */
export const ACCOUNT_ROW = both("SELECT name, alias, display_name, scheduled, position FROM {accounts} WHERE account_id = ?");

// ── Entity and global tables ──────────────────────────────────────────────────────

/** Every row of one entity's entity table. SQLite: the entity's own physical table; PostgreSQL: by entity_id. Params: entity. */
export const DELETE_ENTITY_ROWS: Stmt = { sqlite: "DELETE FROM {table} WHERE ? IS NOT NULL", postgres: "DELETE FROM {table} WHERE entity_id = $1" };
/** The rows for every entity of an alsoGlobal table (entity 0 on SQLite, NULL entity_id on PostgreSQL). Params: none. */
export const DELETE_EVERY_ENTITY_ROWS: Stmt = { sqlite: "DELETE FROM {table}", postgres: "DELETE FROM {table} WHERE entity_id IS NULL" };
/** Every row of a global table. Params: none. */
export const DELETE_GLOBAL_ROWS = both("DELETE FROM {table}");
/**
 * PostgreSQL only: an alsoGlobal table's rows for these entries (its first key column, the entry's ID), whatever their
 * entity_id. Its key is unique across the one table, so an entry that moved between entities, or to or from every
 * entity, leaves its old row before its new one is written, even when the change for its old place comes later.
 * SQLite keeps each entity's rows in a table of their own, so the writer never sends it there. Params: the IDs.
 */
export function deleteEntries(t: TableDef, n: number): Stmt {
  const m = marks(n, 1);
  const k = quoteName(t.key[0]);
  return { sqlite: `DELETE FROM {${t.name}} WHERE ${k} IN (${m.sqlite})`, postgres: `DELETE FROM {${t.name}} WHERE ${k} IN (${m.postgres})` };
}

/** A statement for one logical table: {table} becomes {<name>}. */
export function forTable(stmt: Stmt, table: string): Stmt {
  return { sqlite: stmt.sqlite.replaceAll("{table}", `{${table}}`), postgres: stmt.postgres.replaceAll("{table}", `{${table}}`) };
}

// ── Statements built per table ────────────────────────────────────────────────────

/** A key column as PostgreSQL compares it in the writer's order: text in code point order (COLLATE "C"), addresses and
 *  ranges by their canonical text (src/shared/cidr.ts's), the same order SQLite's BINARY collation gives and the text
 *  the PostgreSQL client returns for the column (canonicalAddress in src/data/postgres/types.ts), so a key read back
 *  compares equal to its row. PostgreSQL's own text is that for a cidr's cast to text and an inet's abbrev() (its cast
 *  always adds the netmask, "10.0.0.1/32"), except for an IPv4-compatible IPv6 address, which it writes dotted
 *  (pgAddressText). */
export function pgKeyExpr(t: TableDef, name: string): string {
  return pgKeyOf(keyType(t, name), quoteName(name));
}

/** A key column's logical type. */
export function keyType(t: TableDef, name: string): LogicalType {
  return columnsOf(t).find((c) => c.name === name)?.type ?? "text";
}

/** Any expression of a key column's type (the column, or a bound such as `$3::inet`) in the writer's order, as
 *  pgKeyExpr says, so both sides of a bound compare in the order every step of the writer cuts keys in. */
export function pgKeyOf(type: LogicalType, expr: string): string {
  if (type === "integer" || type === "real" || type === "boolean") return expr;
  if (type === "date" || type === "timestamp") return expr;
  if (type === "inet" || type === "cidr") return `(${pgAddressText(type, expr)}) COLLATE "C"`;
  return `${expr} COLLATE "C"`;
}

/** An inet or cidr expression's canonical text in SQL. PostgreSQL writes an IPv6 address whose first 96 bits are zero
 *  and whose seventh group isn't dotted ("::0.10.0.11"), where the canonical form is two hex groups ("::a:b"): such an
 *  address is below 2^32, so its value less '::' is a bigint whose two halves are those groups. Every other address
 *  PostgreSQL writes as src/shared/cidr.ts does. A prefix follows as in PostgreSQL's own text: always for a cidr, for
 *  an inet only when it isn't /128. */
export function pgAddressText(type: "inet" | "cidr", expr: string): string {
  const own = type === "inet" ? `abbrev(${expr})` : `(${expr})::text`;
  const value = `((${expr}) - '::'::inet)`;
  const prefix = type === "inet" ? `CASE WHEN masklen(${expr}) = 128 THEN '' ELSE '/' || masklen(${expr}) END` : `'/' || masklen(${expr})`;
  return `CASE WHEN host(${expr}) ~ '^::[0-9]+[.]' THEN '::' || to_hex(${value} >> 16) || ':' || to_hex(${value} & 65535) || ${prefix} ELSE ${own} END`;
}

const built = new Map<string, Stmt>();
function cached(key: string, make: () => Stmt): Stmt {
  let s = built.get(key);
  if (!s) {
    s = make();
    built.set(key, s);
  }
  return s;
}

/** How many rows an account holds in a table. Params: account. */
export function countRows(t: TableDef): Stmt {
  return cached(`count:${t.name}`, () => both(`SELECT COUNT(*) AS n FROM {${t.name}} WHERE account_id = ?`));
}

/** The key of the row `offset` rows after a key (or from the start), in key order: the end of a step.
 *  Params: account, [unit value], [the key after which to count], offset. Returns one row of the key's columns. */
export function keyAt(t: TableDef, o: { after: boolean; unit: string | null }): Stmt {
  return cached(`keyAt:${t.name}:${o.after}:${o.unit}`, () => {
    const key = t.key;
    const sqliteKey = key.map(quoteName).join(", ");
    const pgKey = key.map((k) => pgKeyExpr(t, k)).join(", ");
    let n = 1;
    const sqliteWhere = ["account_id = ?"];
    const pgWhere = [`account_id = $${n++}`];
    if (o.unit) {
      sqliteWhere.push(`${quoteName(o.unit)} = ?`);
      pgWhere.push(`${quoteName(o.unit)} = $${n++}`);
    }
    if (o.after) {
      sqliteWhere.push(`(${sqliteKey}) > (${key.map(() => "?").join(", ")})`);
      pgWhere.push(`(${pgKey}) > (${key.map(() => `$${n++}`).join(", ")})`);
    }
    return {
      sqlite: `SELECT ${sqliteKey} FROM {${t.name}} WHERE ${sqliteWhere.join(" AND ")} ORDER BY ${sqliteKey} LIMIT 1 OFFSET ?`,
      postgres: `SELECT ${key.map(quoteName).join(", ")} FROM {${t.name}} WHERE ${pgWhere.join(" AND ")} ORDER BY ${pgKey} LIMIT 1 OFFSET $${n}`,
    };
  });
}

/** Deletes one unit's rows of a table, or those up to a key (a unit over the cap goes in steps). Params: account, unit
 *  value, [the last key to delete]. */
export function deleteUnit(t: TableDef, unitColumn: string, upTo: boolean): Stmt {
  return cached(`deleteUnit:${t.name}:${upTo}`, () => {
    const key = t.key;
    const base = (a: string, u: string) => `DELETE FROM {${t.name}} WHERE account_id = ${a} AND ${quoteName(unitColumn)} = ${u}`;
    if (!upTo) return { sqlite: base("?", "?"), postgres: base("$1", "$2") };
    return {
      sqlite: `${base("?", "?")} AND (${key.map(quoteName).join(", ")}) <= (${key.map(() => "?").join(", ")})`,
      postgres: `${base("$1", "$2")} AND (${key.map((k) => pgKeyExpr(t, k)).join(", ")}) <= (${key.map((_k, i) => `$${i + 3}`).join(", ")})`,
    };
  });
}

/** An account's rows of a table in key order, after a key (or from the start), at most `limit`, with every stored
 *  column but account_id and platform: what a move copies on SQLite. Params: account, [key], limit. */
export function rowsAfter(t: TableDef, after: boolean): Stmt {
  return cached(`rowsAfter:${t.name}:${after}`, () => {
    const columns = ownColumns(t)
      .map((c) => quoteName(c.name))
      .join(", ");
    const sqliteKey = t.key.map(quoteName).join(", ");
    const pgKey = t.key.map((k) => pgKeyExpr(t, k)).join(", ");
    const sqliteAfter = after ? ` AND (${sqliteKey}) > (${t.key.map(() => "?").join(", ")})` : "";
    const pgAfter = after ? ` AND (${pgKey}) > (${t.key.map((_k, i) => `$${i + 2}`).join(", ")})` : "";
    const limit = after ? t.key.length + 2 : 2;
    return {
      sqlite: `SELECT ${columns} FROM {${t.name}} WHERE account_id = ?${sqliteAfter} ORDER BY ${sqliteKey || "rowid"} LIMIT ?`,
      postgres: `SELECT ${columns} FROM {${t.name}} WHERE account_id = $1${pgAfter} ORDER BY ${pgKey || "ctid"} LIMIT $${limit}`,
    };
  });
}

/** PostgreSQL's move of an account's rows to another entity: 50,000 rows a statement, by ctid. SQLite copies
 *  rows between the entities' physical tables instead. Params: account, new entity, old entity. */
export function moveRowsPg(t: TableDef): Stmt {
  return cached(`move:${t.name}`, () => ({
    sqlite: `SELECT 0 WHERE ? IS NULL AND ? IS NULL AND ? IS NULL`,
    postgres: `UPDATE {${t.name}} SET entity_id = $2 WHERE ctid = ANY (ARRAY(SELECT ctid FROM {${t.name}} WHERE account_id = $1 AND entity_id = $3 LIMIT 50000))`,
  }));
}

/** The ranges of an account's range table with their labels and how many rows hold each, so a
 *  relabelling counts the rows it changes. Params: account. */
export function rangeLabels(t: TableDef): Stmt {
  return cached(`ranges:${t.name}`, () => both(`SELECT cidr, labels, whole, COUNT(*) AS n FROM {${t.name}} WHERE account_id = ? GROUP BY cidr, labels, whole`));
}

/**
 * A statement on an account's rows limited to a key range: after one key and up to another, either open. The range's
 * key values are its last parameters, the lower key's first. The statement must end with its WHERE clause.
 */
export function ranged(stmt: Stmt, t: TableDef, r: { lower: boolean; upper: boolean }): Stmt {
  if (!r.lower && !r.upper) return stmt;
  return cached(`ranged:${t.name}:${r.lower}:${r.upper}:${stmt.sqlite}`, () => {
    let n = Math.max(0, ...[...stmt.postgres.matchAll(/\$(\d+)/g)].map((m) => Number(m[1])));
    const sqliteKey = t.key.map(quoteName).join(", ");
    const pgKey = t.key.map((k) => pgKeyExpr(t, k)).join(", ");
    let sqlite = stmt.sqlite;
    let postgres = stmt.postgres;
    for (const [on, op] of [
      [r.lower, ">"],
      [r.upper, "<="],
    ] as const) {
      if (!on) continue;
      sqlite += ` AND (${sqliteKey}) ${op} (${t.key.map(() => "?").join(", ")})`;
      postgres += ` AND (${pgKey}) ${op} (${t.key.map(() => `$${++n}`).join(", ")})`;
    }
    return { sqlite, postgres };
  });
}

/** Params: labels, whole, account, cidr. */
export function updateRange(t: TableDef): Stmt {
  return cached(`range:${t.name}`, () => both(`UPDATE {${t.name}} SET labels = ?::jsonb, whole = ?::boolean WHERE account_id = ? AND cidr = ?::cidr`));
}

/** The labels of every range of the parent rows that hold one of some ranges. Params: account,
 *  account, then the ranges. Returns the parent's key columns and labels. */
export function parentRanges(t: TableDef, parentKey: readonly string[], n: number): Stmt {
  const keys = parentKey.map(quoteName).join(", ");
  const m = marks(n, 3);
  const sql = (a: string, b: string, list: string, cast: string) =>
    `SELECT ${keys}, labels FROM {${t.name}} WHERE account_id = ${a} AND (${keys}) IN (SELECT ${keys} FROM {${t.name}} WHERE account_id = ${b} AND cidr${cast} IN (${list}))`;
  return { sqlite: sql("?", "?", m.sqlite, ""), postgres: sql("$1", "$2", m.postgres, "::text") };
}

/** A parent row's lets_in. Params: lets_in, account, then its key's values. */
export function updateLetsIn(t: TableDef, parentKey: readonly string[]): Stmt {
  return cached(`letsIn:${t.name}`, () =>
    both(`UPDATE {${t.name}} SET lets_in = ?::jsonb WHERE account_id = ? AND ${parentKey.map((k) => `${quoteName(k)} = ?`).join(" AND ")}`),
  );
}

/** Columns of rows by key: an entity pass's columns (images.use) and Sonar's labels. Params: account. */
export function selectColumns(t: TableDef, columns: readonly string[]): Stmt {
  const list = [...t.key, ...columns].map(quoteName).join(", ");
  return cached(`select:${t.name}:${columns.join(",")}`, () => both(`SELECT ${list} FROM {${t.name}} WHERE account_id = ?`));
}

/** Sets columns of one row by key. Params: the columns' values (with their casts), account, the key's values. */
export function updateColumns(t: TableDef, columns: readonly string[]): Stmt {
  return cached(`update:${t.name}:${columns.join(",")}`, () => {
    const types = new Map(columnsOf(t).map((c) => [c.name, c.type]));
    const cast = (name: string): string => {
      const type = types.get(name);
      if (type === "json") return "::jsonb";
      if (type === "boolean") return "::boolean";
      if (type === "date") return "::date";
      if (type === "timestamp") return "::timestamptz";
      if (type === "cidr") return "::cidr";
      if (type === "inet") return "::inet";
      return "";
    };
    return both(
      `UPDATE {${t.name}} SET ${columns.map((c) => `${quoteName(c)} = ?${cast(c)}`).join(", ")} WHERE account_id = ? AND ${t.key
        .map((k) => `${quoteName(k)} = ?${cast(k)}`)
        .join(" AND ")}`,
    );
  });
}

// ── Writer-maintained tables ──────────────────────────────────────────────────────

/** One scan's rows, when the control store pruned it. Params: account, scan. */
export const DELETE_SCAN = both("DELETE FROM {scans} WHERE account_id = ? AND scan_id = ?");
export const DELETE_SCAN_CATEGORIES = both("DELETE FROM {scan_categories} WHERE account_id = ? AND scan_id = ?");
/** A skipped entity pass leaves its tables as they were and says so. Params: reason, account, table. */
export const STATUS_PARTIAL = both("UPDATE {table_status} SET state = 'partial', reason = ? WHERE account_id = ? AND table_name = ?");
/** An account's table_status rows, as the writer reports them at start. Params: account. */
export const TABLE_STATUS_ROWS = both("SELECT table_name, state, reason FROM {table_status} WHERE account_id = ?");

/** How many rows one unit holds in a table. Params: account, unit value. */
export function countUnit(t: TableDef, unitColumn: string): Stmt {
  return cached(`countUnit:${t.name}`, () => both(`SELECT COUNT(*) AS n FROM {${t.name}} WHERE account_id = ? AND ${quoteName(unitColumn)} = ?`));
}
/** History filled: its tables read. Params: account, table, the reason it had. */
export const STATUS_READ = both("UPDATE {table_status} SET state = 'read', reason = NULL WHERE account_id = ? AND table_name = ? AND reason = ?");
/** The generation a PostgreSQL build writes its private rows under while it is built: its meta and placement are kept
 * by generation in keelson_private, not in tables of the build's own as on SQLite. */
const PG_BUILDING = "(SELECT building FROM keelson_private.state WHERE id = 1)";
/** The placement a full build's file holds, when the build resumes. The build is the sink's target then. */
export const BUILD_ACCOUNTS: Stmt = {
  sqlite: `SELECT * FROM ${ACCOUNTS}`,
  postgres: `SELECT account_id, entity_id, platform, moving_from, scan_id, seq,
                    to_char(projected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS projected_at, history_day::text AS history_day,
                    history_scan_id, history_filled
             FROM keelson_private.accounts WHERE generation = ${PG_BUILDING}`,
};
/** The entities a resumed build's file already holds. */
export const BUILD_DONE: Stmt = {
  sqlite: `SELECT key FROM ${META} WHERE key LIKE 'build:done:%'`,
  postgres: `SELECT key FROM keelson_private.meta WHERE generation = ${PG_BUILDING} AND key LIKE 'build:done:%'`,
};
/** The rows each finished entity of a resumed build wrote, by logical table (build:rows:<table>). */
export const BUILD_ROWS: Stmt = {
  sqlite: `SELECT key, value FROM ${META} WHERE key LIKE 'build:rows:%'`,
  postgres: `SELECT key, value FROM keelson_private.meta WHERE generation = ${PG_BUILDING} AND key LIKE 'build:rows:%'`,
};
/** What a full build began from (build:from): the control store's versions it stamps, read again when it resumes. */
export const BUILD_FROM: Stmt = {
  sqlite: `SELECT value FROM ${META} WHERE key = 'build:from'`,
  postgres: `SELECT value FROM keelson_private.meta WHERE generation = ${PG_BUILDING} AND key = 'build:from'`,
};
/** One table's status row, before a partial rebuild writes it again. Params: account, table. */
export const DELETE_TABLE_STATUS_OF = both("DELETE FROM {table_status} WHERE account_id = ? AND table_name = ?");
/** Every entity the store holds tables or rows of, with or without accounts. */
export const STORED_ENTITIES: Stmt = {
  sqlite: `SELECT DISTINCT entity_id FROM ${TABLES} WHERE entity_id <> 0`,
  postgres: "SELECT DISTINCT entity_id FROM {entities} WHERE entity_id IS NOT NULL",
};
