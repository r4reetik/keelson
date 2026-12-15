// One table of inputs and outputs for every portable SQL helper, run through
// both backends: SQLite's registered functions by test/data-helpers.test.ts and
// PostgreSQL's by test/postgres-backend.test.ts, so the two can't answer differently.
// Values are ASCII and written the way the data store stores them (timestamps as
// Date#toISOString, dates as YYYY-MM-DD, JSON as its text). A case with a clock reads
// today's date, which only SQLite's job clock can set, so it runs on SQLite only.

import { HELPERS } from "../../src/shared/data/helpers.ts";
import type { DataBackend, LogicalType } from "../../src/shared/data/types.ts";

export type CaseValue = string | number | null;

export interface HelperCase {
  helper: string;
  /** Each argument with the logical type it has in the data store: PostgreSQL gets it cast to that type's own. */
  args: readonly { type: LogicalType; value: CaseValue }[];
  /** Dates as YYYY-MM-DD, integers as numbers, booleans as true and false (SQLite's 0 and 1 after caseValue). */
  expected: string | number | boolean | null;
  /** The ISO time the date helpers read (QueryJob.clock). SQLite only: PostgreSQL reads its own clock. */
  clock?: string;
}

const text = (value: string | null) => ({ type: "text" as const, value });
const ts = (value: string | null) => ({ type: "timestamp" as const, value });
const date = (value: string | null) => ({ type: "date" as const, value });
const json = (value: string | null) => ({ type: "json" as const, value });
const int = (value: number | null) => ({ type: "integer" as const, value });
const cidr = (value: string | null) => ({ type: "cidr" as const, value });
const inet = (value: string | null) => ({ type: "inet" as const, value });

const one = (helper: string, args: HelperCase["args"], expected: HelperCase["expected"], clock?: string): HelperCase => ({
  helper,
  args,
  expected,
  ...(clock ? { clock } : {}),
});

export const HELPER_CASES: readonly HelperCase[] = [
  // severity_rank: exact lowercase names; anything else, NULL included, is 0.
  one("severity_rank", [text("critical")], 5),
  one("severity_rank", [text("high")], 4),
  one("severity_rank", [text("medium")], 3),
  one("severity_rank", [text("low")], 2),
  one("severity_rank", [text("info")], 1),
  one("severity_rank", [text("unknown")], 0),
  one("severity_rank", [text("Critical")], 0),
  one("severity_rank", [text("")], 0),
  one("severity_rank", [text(null)], 0),

  // utc_day, utc_week (Monday), utc_month.
  one("utc_day", [ts("2026-03-04T23:59:59.999Z")], "2026-03-04"),
  one("utc_day", [ts("2026-03-05T00:00:00.000Z")], "2026-03-05"),
  one("utc_day", [ts("2028-02-29T12:00:00.000Z")], "2028-02-29"),
  one("utc_day", [ts("2026-03-04")], "2026-03-04"),
  one("utc_day", [ts(null)], null),
  one("utc_week", [ts("2026-03-04T10:00:00.000Z")], "2026-03-02"),
  one("utc_week", [ts("2026-03-08T23:59:59.000Z")], "2026-03-02"),
  one("utc_week", [ts("2026-03-09T00:00:00.000Z")], "2026-03-09"),
  one("utc_week", [ts("2026-01-01T12:00:00.000Z")], "2025-12-29"),
  one("utc_week", [ts(null)], null),
  one("utc_month", [ts("2026-03-31T23:59:59.999Z")], "2026-03-01"),
  one("utc_month", [ts("2026-12-01T00:00:00.000Z")], "2026-12-01"),
  one("utc_month", [ts(null)], null),

  // utc_today and days_ago read the clock.
  one("utc_today", [], "2026-03-04", "2026-03-04T23:59:59.999Z"),
  one("utc_today", [], "2026-03-05", "2026-03-05T00:00:00.000Z"),
  one("days_ago", [int(30)], "2026-02-02", "2026-03-04T12:00:00.000Z"),
  one("days_ago", [int(0)], "2026-03-04", "2026-03-04T12:00:00.000Z"),
  one("days_ago", [int(-1)], "2026-03-05", "2026-03-04T12:00:00.000Z"),
  one("days_ago", [int(365)], "2025-03-01", "2026-03-01T00:00:00.000Z"),
  one("days_ago", [int(null)], null),

  // days_between: b's UTC date minus a's.
  one("days_between", [ts("2026-03-01T23:59:00.000Z"), ts("2026-03-02T00:01:00.000Z")], 1),
  one("days_between", [ts("2026-03-02T00:01:00.000Z"), ts("2026-03-01T23:59:00.000Z")], -1),
  one("days_between", [ts("2026-03-01T00:00:00.000Z"), ts("2026-03-01T23:59:59.999Z")], 0),
  one("days_between", [ts("2026-02-01T00:00:00.000Z"), ts("2026-03-01T00:00:00.000Z")], 28),
  one("days_between", [ts("2028-02-28T00:00:00.000Z"), ts("2028-03-01T00:00:00.000Z")], 2),
  one("days_between", [ts("2026-01-01"), ts("2026-12-31")], 364),
  one("days_between", [ts(null), ts("2026-03-01T00:00:00.000Z")], null),
  one("days_between", [ts("2026-03-01T00:00:00.000Z"), ts(null)], null),

  // open_on, with SQL's three values.
  one("open_on", [date("2026-03-01"), date(null), date("2026-03-01")], true),
  one("open_on", [date("2026-03-01"), date(null), date("2026-02-28")], false),
  one("open_on", [date("2026-03-01"), date("2026-03-05"), date("2026-03-04")], true),
  one("open_on", [date("2026-03-01"), date("2026-03-05"), date("2026-03-05")], false),
  one("open_on", [date("2026-03-01"), date("2026-03-05"), date("2026-03-06")], false),
  one("open_on", [date(null), date(null), date("2026-03-01")], null),
  one("open_on", [date(null), date("2026-03-01"), date("2026-03-02")], false),
  one("open_on", [date("2026-03-01"), date(null), date(null)], null),

  // has_item: whole strings, without case; numbers and nested arrays aren't strings.
  one("has_item", [json('["Internet","Cloudflare"]'), text("internet")], true),
  one("has_item", [json('["Internet"]'), text("INTERNET")], true),
  one("has_item", [json('["Internet"]'), text("Unknown")], false),
  one("has_item", [json('["Head office"]'), text("head")], false),
  one("has_item", [json("[]"), text("x")], false),
  one("has_item", [json('[1,"1"]'), text("1")], true),
  one("has_item", [json("[1]"), text("1")], false),
  one("has_item", [json("[null]"), text("null")], false),
  one("has_item", [json('[["x"]]'), text("x")], false),
  one("has_item", [json(null), text("x")], null),
  one("has_item", [json('["a"]'), text(null)], null),
  one("has_item", [json('{"a":"x"}'), text("x")], null),
  one("has_item", [json('"x"'), text("x")], null),
  one("has_item", [text('["aws","gcp"]'), text("GCP")], true),
  one("has_item", [text("not json"), text("x")], null),
  one("has_item", [text('{"a":1}'), text("a")], null),

  // json_count: arrays only.
  one("json_count", [json("[]")], 0),
  one("json_count", [json('["a","b",3]')], 3),
  one("json_count", [json("[[1,2]]")], 1),
  one("json_count", [json('{"a":1}')], null),
  one("json_count", [json('"a"')], null),
  one("json_count", [json(null)], null),

  // range_contains: IPv4 and IPv6, never across; text that isn't an address or range is NULL.
  one("range_contains", [cidr("10.0.0.0/8"), inet("10.1.2.3")], true),
  one("range_contains", [cidr("10.0.0.0/8"), inet("11.0.0.1")], false),
  one("range_contains", [cidr("10.0.0.0/8"), cidr("10.1.0.0/16")], true),
  one("range_contains", [cidr("10.1.0.0/16"), cidr("10.0.0.0/8")], false),
  one("range_contains", [cidr("10.0.0.0/8"), cidr("10.0.0.0/8")], true),
  one("range_contains", [cidr("0.0.0.0/0"), inet("203.0.113.7")], true),
  one("range_contains", [cidr("0.0.0.0/0"), inet("2001:db8::1")], false),
  one("range_contains", [cidr("::/0"), inet("203.0.113.7")], false),
  one("range_contains", [cidr("2001:db8::/32"), inet("2001:db8:1::5")], true),
  one("range_contains", [inet("203.0.113.7"), inet("203.0.113.7")], true),
  one("range_contains", [inet("10.1.2.3/8"), inet("10.200.0.1")], true),
  one("range_contains", [cidr(null), inet("10.0.0.1")], null),
  one("range_contains", [text("10.0.0.0/8"), text("10.0.0.1")], true),
  one("range_contains", [text(" 10.0.0.0/8 "), text("10.0.0.1")], true),
  one("range_contains", [text("::ffff:0:0/96"), text("::ffff:192.0.2.1")], true),
  one("range_contains", [text("not an address"), text("10.0.0.1")], null),
  one("range_contains", [text("10.0.0.0/8"), text("")], null),
  one("range_contains", [text("10.0.0.0/8"), text("example.com")], null),
  one("range_contains", [text("10.0.0.0/33"), text("10.0.0.1")], null),
  // As src/shared/cidr.ts reads them, which PostgreSQL's own inet input doesn't quite.
  one("range_contains", [text("10.0.0.0/8\t"), text("\n10.0.0.1")], true),
  one("range_contains", [text("10/8"), text("10.0.0.1")], null),
  one("range_contains", [text("10.0.0.0/0008"), text("10.0.0.1")], null),
];

const PG_TYPE: Record<LogicalType, string> = {
  text: "text",
  integer: "bigint",
  real: "double precision",
  boolean: "boolean",
  timestamp: "timestamptz",
  date: "date",
  json: "jsonb",
  cidr: "cidr",
  inet: "inet",
};

const literal = (v: CaseValue): string => (v === null ? "NULL" : typeof v === "number" ? String(v) : `'${v.replaceAll("'", "''")}'`);

/**
 * The statement that runs a case, with its values written in: on SQLite as the data store stores them, on PostgreSQL
 * each cast to its logical type's own (so a text value calls the text overload). It names the helper unqualified, as
 * user SQL does: the query roles' search_path is keelson.
 */
export function caseSql(c: HelperCase, backend: DataBackend): string {
  const args = c.args.map((a) => (backend === "postgres" ? `CAST(${literal(a.value)} AS ${PG_TYPE[a.type]})` : literal(a.value)));
  return `SELECT ${c.helper}(${args.join(", ")}) AS answer`;
}

/** The helper's return type. */
export function returnsOf(c: HelperCase): LogicalType {
  const def = HELPERS.find((h) => h.name === c.helper);
  if (!def) throw new Error(`No helper ${c.helper}.`);
  return def.returns;
}

/** What a backend answered, as a case states it: integers (bigint on SQLite) as numbers, SQLite's 0 and 1 as booleans. */
export function caseValue(value: unknown, returns: LogicalType): string | number | boolean | null {
  if (value === null || value === undefined) return null;
  if (returns === "boolean") return typeof value === "boolean" ? value : Number(value) === 1;
  if (typeof value === "bigint") return Number(value);
  if (typeof value === "number" || typeof value === "string" || typeof value === "boolean") return value;
  return String(value);
}
