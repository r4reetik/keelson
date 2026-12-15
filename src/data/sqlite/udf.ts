// The portable helpers (src/shared/data/helpers.ts) on SQLite: deterministic functions
// registered on each query process's connection, answering as PostgreSQL's do (one table
// of cases runs through both, test/helpers/helper-cases.ts). Integers and booleans come
// back as SQLite integers (0 and 1 for booleans), dates as YYYY-MM-DD text, and NULL for
// what PostgreSQL would read as NULL. The two that read today's date read the job's clock, which only
// tests set (QueryJob.clock).

import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { contains, parseCidr } from "../../shared/cidr.ts";
import { HELPERS } from "../../shared/data/helpers.ts";

type Arg = SQLOutputValue;
const DAY_MS = 86_400_000;

const RANKS: ReadonlyMap<string, bigint> = new Map([
  ["critical", 5n],
  ["high", 4n],
  ["medium", 3n],
  ["low", 2n],
  ["info", 1n],
]);

/** A value read as text, the way SQLite would: numbers in decimal, blobs as UTF-8. */
function textOf(v: Arg): string | null {
  if (v === null) return null;
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "bigint") return String(v);
  return new TextDecoder().decode(v);
}

/** A stored timestamp or date as an instant. Timestamps are stored with their zone (Date#toISOString); one written
 *  without a zone is read as UTC, as the data store's every time is. */
function instant(v: Arg): number | null {
  const text = textOf(v)?.trim();
  if (!text) return null;
  const at = Date.parse(/^\d{4}-\d{2}-\d{2}T[\d:.]+$/.test(text) ? `${text}Z` : text);
  return Number.isNaN(at) ? null : at;
}

/** The UTC date of an instant, YYYY-MM-DD. */
const dayOf = (at: number): string => new Date(at).toISOString().slice(0, 10);
/** Midnight UTC of an instant's date. */
const midnight = (at: number): number => Math.floor(at / DAY_MS) * DAY_MS;
const bool = (b: boolean | null): bigint | null => (b === null ? null : b ? 1n : 0n);

/** A JSON array's items, or null when the text isn't JSON or isn't an array. */
function arrayOf(v: Arg): unknown[] | null {
  const text = textOf(v);
  if (text === null) return null;
  try {
    const value: unknown = JSON.parse(text);
    return Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

/** a <= b, a > b, AND: SQL's three values, comparing dates as the text they are stored as. */
const le = (a: Arg, b: Arg): boolean | null => (a === null || b === null ? null : (textOf(a) ?? "") <= (textOf(b) ?? ""));
const gt = (a: Arg, b: Arg): boolean | null => (a === null || b === null ? null : (textOf(a) ?? "") > (textOf(b) ?? ""));
const and = (a: boolean | null, b: boolean | null): boolean | null => (a === false || b === false ? false : a === null || b === null ? null : true);

/** Each helper by name, once, whatever its PostgreSQL overloads (has_item and range_contains take text and typed values). */
function implementations(now: () => number): Record<string, (...args: Arg[]) => SQLOutputValue> {
  return {
    severity_rank: (severity) => (typeof severity === "string" ? (RANKS.get(severity) ?? 0n) : 0n),
    utc_day: (ts) => {
      const at = instant(ts);
      return at === null ? null : dayOf(at);
    },
    utc_week: (ts) => {
      const at = instant(ts);
      if (at === null) return null;
      // getUTCDay counts from Sunday; the ISO week starts on Monday.
      const back = (new Date(at).getUTCDay() + 6) % 7;
      return dayOf(midnight(at) - back * DAY_MS);
    },
    utc_month: (ts) => {
      const at = instant(ts);
      return at === null ? null : `${dayOf(at).slice(0, -3)}-01`;
    },
    utc_today: () => dayOf(now()),
    days_ago: (n) => {
      if (n === null) return null;
      const days = Number(typeof n === "string" ? n.trim() : n);
      if (!Number.isFinite(days)) return null;
      return dayOf(midnight(now()) - Math.trunc(days) * DAY_MS);
    },
    days_between: (a, b) => {
      const from = instant(a);
      const to = instant(b);
      return from === null || to === null ? null : BigInt(Math.round((midnight(to) - midnight(from)) / DAY_MS));
    },
    open_on: (first, resolved, d) => bool(and(le(first, d), resolved === null ? true : gt(resolved, d))),
    has_item: (array, value) => {
      if (array === null || value === null) return null;
      const items = arrayOf(array);
      if (!items) return null;
      const wanted = (textOf(value) ?? "").toLowerCase();
      return bool(items.some((item) => typeof item === "string" && item.toLowerCase() === wanted));
    },
    json_count: (array) => {
      const items = arrayOf(array);
      return items ? BigInt(items.length) : null;
    },
    range_contains: (outer, inner) => {
      const o = textOf(outer);
      const i = textOf(inner);
      const a = o === null ? null : parseCidr(o);
      const b = i === null ? null : parseCidr(i);
      return a && b ? bool(contains(a, b)) : null;
    },
  };
}

/**
 * Registers every helper on a connection. `now` gives the instant today's date is read from: the job's clock, else the
 * real one, read once when the job starts so one query sees one day.
 */
export function registerHelpers(db: DatabaseSync, now: () => number): void {
  const impl = implementations(now);
  for (const name of new Set(HELPERS.map((h) => h.name))) {
    const fn = impl[name];
    if (!fn) throw new Error(`The SQLite helpers have no ${name}.`);
    db.function(name, { deterministic: true }, fn);
  }
}
