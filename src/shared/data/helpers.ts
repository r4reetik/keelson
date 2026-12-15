// The portable SQL helpers: functions that read the same on SQLite, where each query
// process registers them on its connection, and on PostgreSQL, where they are made in the
// helpers schema from their definitions here. Listed in the schema browser with their
// signatures and descriptions.
//
// One entry per PostgreSQL function: range_contains and has_item have two each, for
// typed values and for text, so SQLite registers a name once whatever its entries. Every
// PostgreSQL body qualifies its names with pg_catalog. (operators as OPERATOR(pg_catalog.…))
// and has no SET clause, so the planner can inline the SQL ones; the two text overloads are
// plpgsql and answer NULL for text that isn't what they read, rather than an error.

import type { HelperDef } from "./types.ts";

/** "CREATE OR REPLACE FUNCTION keelson.<name>(<types>) RETURNS <type> LANGUAGE … AS $$<body>$$". */
function define(o: { name: string; types: string[]; returns: string; language?: "sql" | "plpgsql"; stable?: boolean; body: string }): string {
  return [
    `CREATE OR REPLACE FUNCTION keelson.${o.name}(${o.types.map((t) => `pg_catalog.${t}`).join(", ")}) RETURNS pg_catalog.${o.returns}`,
    `LANGUAGE ${o.language ?? "sql"} ${o.stable ? "STABLE" : "IMMUTABLE"} PARALLEL SAFE`,
    `AS $$${o.body}$$`,
  ].join("\n");
}

/** A timestamp's UTC date. */
const utcDate = (ts: string) => `CAST(pg_catalog.timezone('UTC', ${ts}) AS pg_catalog.date)`;
/** A timestamp truncated to a unit of its UTC time, as a date. */
const utcTrunc = (unit: string, ts: string) => `CAST(pg_catalog.date_trunc('${unit}', pg_catalog.timezone('UTC', ${ts})) AS pg_catalog.date)`;
/** An array holds a string, compared without case: the elements are jsonb, the value text. */
const holdsString = (array: string, value: string) =>
  `EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements(${array}) AS e(v) WHERE pg_catalog.jsonb_typeof(e.v) OPERATOR(pg_catalog.=) 'string' AND pg_catalog.lower(e.v OPERATOR(pg_catalog.#>>) CAST('{}' AS pg_catalog.text[])) OPERATOR(pg_catalog.=) pg_catalog.lower(${value}))`;

// What SQLite's range_contains reads (src/shared/cidr.ts), so the text overload answers as it does: whitespace around
// the text and before the slash is dropped, an IPv4 address has four parts of up to three digits, and a prefix up to
// three digits. PostgreSQL's own inet input also takes "10/8", "10.0/16" and "1.2.3.4/0032", which cidr.ts doesn't.
/** The text with whitespace around it and before its slash taken out. */
const addressText = (v: string) => `pg_catalog.regexp_replace(pg_catalog.regexp_replace(${v}, '^\\s+|\\s+$', '', 'g'), '\\s+/', '/')`;
/** The text is shaped as cidr.ts reads an address or range. */
const looksLikeAddress = (v: string) => `${v} OPERATOR(pg_catalog.~) '^([0-9]{1,3}(\\.[0-9]{1,3}){3}|[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*)(/[0-9]{1,3})?$'`;

const RANKS: [string, number][] = [
  ["critical", 5],
  ["high", 4],
  ["medium", 3],
  ["low", 2],
  ["info", 1],
];

/**
 * How a helper reads in the schema browser: its name and typed arguments. Unique per entry, unlike the name, since
 * range_contains and has_item have two entries each; the browser keys its rows by it.
 */
export function helperSignature(h: HelperDef): string {
  return `${h.name}(${h.args.map((a) => `${a.name} ${a.type}`).join(", ")})`;
}

export const HELPERS: readonly HelperDef[] = [
  {
    name: "severity_rank",
    args: [{ name: "severity", type: "text" }],
    returns: "integer",
    description: "critical 5, high 4, medium 3, low 2, info 1, anything else (NULL included) 0. For sorting: ORDER BY severity_rank(severity) DESC.",
    postgres: define({
      name: "severity_rank",
      types: ["text"],
      returns: "int8",
      body: `SELECT CAST(CASE ${RANKS.map(([s, n]) => `WHEN $1 OPERATOR(pg_catalog.=) '${s}' THEN ${n}`).join(" ")} ELSE 0 END AS pg_catalog.int8)`,
    }),
  },
  {
    name: "utc_day",
    args: [{ name: "ts", type: "timestamp" }],
    returns: "date",
    description: "The UTC date of a timestamp, YYYY-MM-DD. NULL when it is NULL.",
    postgres: define({ name: "utc_day", types: ["timestamptz"], returns: "date", body: `SELECT ${utcDate("$1")}` }),
  },
  {
    name: "utc_week",
    args: [{ name: "ts", type: "timestamp" }],
    returns: "date",
    description: "The Monday of the ISO week a timestamp is in, in UTC. NULL when it is NULL.",
    postgres: define({ name: "utc_week", types: ["timestamptz"], returns: "date", body: `SELECT ${utcTrunc("week", "$1")}` }),
  },
  {
    name: "utc_month",
    args: [{ name: "ts", type: "timestamp" }],
    returns: "date",
    description: "The first day of the month a timestamp is in, in UTC: YYYY-MM-01. NULL when it is NULL.",
    postgres: define({ name: "utc_month", types: ["timestamptz"], returns: "date", body: `SELECT ${utcTrunc("month", "$1")}` }),
  },
  {
    name: "utc_today",
    args: [],
    returns: "date",
    description: "Today, in UTC.",
    postgres: define({ name: "utc_today", types: [], returns: "date", stable: true, body: `SELECT ${utcDate("pg_catalog.now()")}` }),
  },
  {
    name: "days_ago",
    args: [{ name: "n", type: "integer" }],
    returns: "date",
    description: "Today minus n days, in UTC: WHERE day >= days_ago(30). NULL when n is NULL.",
    postgres: define({
      name: "days_ago",
      types: ["int8"],
      returns: "date",
      stable: true,
      body: `SELECT ${utcDate("pg_catalog.now()")} OPERATOR(pg_catalog.-) CAST($1 AS pg_catalog.int4)`,
    }),
  },
  {
    name: "days_between",
    args: [
      { name: "a", type: "timestamp" },
      { name: "b", type: "timestamp" },
    ],
    returns: "integer",
    description: "Whole UTC days from a to b: b's UTC date minus a's, negative when b is earlier. NULL if either is NULL.",
    postgres: define({
      name: "days_between",
      types: ["timestamptz", "timestamptz"],
      returns: "int8",
      body: `SELECT CAST(${utcDate("$2")} OPERATOR(pg_catalog.-) ${utcDate("$1")} AS pg_catalog.int8)`,
    }),
  },
  {
    name: "open_on",
    args: [
      { name: "first_day", type: "date" },
      { name: "resolved_day", type: "date" },
      { name: "d", type: "date" },
    ],
    returns: "boolean",
    description: "A span was open on day d: first_day <= d AND (resolved_day IS NULL OR resolved_day > d), with SQL's NULLs.",
    postgres: define({
      name: "open_on",
      types: ["date", "date", "date"],
      returns: "bool",
      body: "SELECT $1 OPERATOR(pg_catalog.<=) $3 AND ($2 IS NULL OR $2 OPERATOR(pg_catalog.>) $3)",
    }),
  },
  {
    name: "has_item",
    args: [
      { name: "json_array", type: "json" },
      { name: "value", type: "text" },
    ],
    returns: "boolean",
    description:
      "The JSON array holds the string value, compared without case. For lets_in, labels, spans and tags. NULL when either is NULL, or when the JSON isn't an array.",
    postgres: define({
      name: "has_item",
      types: ["jsonb", "text"],
      returns: "bool",
      body: `SELECT CASE WHEN $1 IS NULL OR $2 IS NULL THEN NULL WHEN pg_catalog.jsonb_typeof($1) OPERATOR(pg_catalog.<>) 'array' THEN NULL ELSE ${holdsString("$1", "$2")} END`,
    }),
  },
  {
    name: "has_item",
    args: [
      { name: "json_array", type: "text" },
      { name: "value", type: "text" },
    ],
    returns: "boolean",
    description: "As has_item, for JSON written as text. NULL when the text isn't a JSON array.",
    postgres: define({
      name: "has_item",
      types: ["text", "text"],
      returns: "bool",
      language: "plpgsql",
      body: [
        "",
        "DECLARE",
        "  j pg_catalog.jsonb;",
        "BEGIN",
        "  IF $1 IS NULL OR $2 IS NULL OR NOT pg_catalog.pg_input_is_valid($1, 'pg_catalog.jsonb') THEN",
        "    RETURN NULL;",
        "  END IF;",
        "  j := CAST($1 AS pg_catalog.jsonb);",
        "  IF pg_catalog.jsonb_typeof(j) OPERATOR(pg_catalog.<>) 'array' THEN",
        "    RETURN NULL;",
        "  END IF;",
        `  RETURN ${holdsString("j", "$2")};`,
        "END",
        "",
      ].join("\n"),
    }),
  },
  {
    name: "json_count",
    args: [{ name: "json_array", type: "json" }],
    returns: "integer",
    description: "How many items the JSON array holds. NULL when it is NULL or isn't an array.",
    postgres: define({
      name: "json_count",
      types: ["jsonb"],
      returns: "int8",
      body: "SELECT CASE WHEN pg_catalog.jsonb_typeof($1) OPERATOR(pg_catalog.=) 'array' THEN CAST(pg_catalog.jsonb_array_length($1) AS pg_catalog.int8) END",
    }),
  },
  {
    name: "range_contains",
    args: [
      { name: "outer", type: "inet" },
      { name: "inner", type: "inet" },
    ],
    returns: "boolean",
    description:
      "The range outer holds the address or range inner, IPv4 and IPv6, never one across the other: range_contains(k.cidr, r.cidr). NULL when either is NULL.",
    postgres: define({ name: "range_contains", types: ["inet", "inet"], returns: "bool", body: "SELECT $1 OPERATOR(pg_catalog.>>=) $2" }),
  },
  {
    name: "range_contains",
    args: [
      { name: "outer", type: "text" },
      { name: "inner", type: "text" },
    ],
    returns: "boolean",
    description: "As range_contains, for addresses and ranges written as text: range_contains(CAST(p.ip AS text), t.value). NULL when either isn't one.",
    postgres: define({
      name: "range_contains",
      types: ["text", "text"],
      returns: "bool",
      language: "plpgsql",
      body: [
        "",
        "DECLARE",
        `  o pg_catalog.text := ${addressText("$1")};`,
        `  i pg_catalog.text := ${addressText("$2")};`,
        "BEGIN",
        `  IF o IS NULL OR i IS NULL OR NOT ${looksLikeAddress("o")} OR NOT ${looksLikeAddress("i")}`,
        "     OR NOT pg_catalog.pg_input_is_valid(o, 'pg_catalog.inet') OR NOT pg_catalog.pg_input_is_valid(i, 'pg_catalog.inet') THEN",
        "    RETURN NULL;",
        "  END IF;",
        "  RETURN CAST(o AS pg_catalog.inet) OPERATOR(pg_catalog.>>=) CAST(i AS pg_catalog.inet);",
        "END",
        "",
      ].join("\n"),
    }),
  },
];
