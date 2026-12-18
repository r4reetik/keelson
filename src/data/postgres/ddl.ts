// Every statement that makes Keelson's PostgreSQL data store: the database's
// privileges, the five schemas, the data store's own state, the scope grants with the
// functions that read them, and each logical table with its row-level security, policy,
// column grants, alias views and indexes, generated from the catalog and a generation's
// shapes. One place writes them, so the engine, the writer and checkRelations (checks.ts)
// can't disagree about what a table looks like.

import { HELPERS } from "../../shared/data/helpers.ts";
import type { LogicalType, Shape, TableDef } from "../../shared/data/types.ts";
import { quoteIdent } from "./client.ts";
import type { PgConfig } from "./url.ts";

/** The version of this layout; a store made by another drops its schemas' contents and is built again. */
export const PG_LAYOUT = 2;
export const SCHEMAS = ["keelson", "keelson_api", "keelson_private", "keelson_next", "keelson_old"] as const;

export interface PgNames {
  owner: string;
  database: string;
  reader: string;
  query(i: number): string;
}

export function pgNames(owner: PgConfig, prefix: string): PgNames {
  return {
    owner: owner.user,
    database: owner.database,
    reader: `${prefix}_reader`,
    query: (i: number) => `${prefix}_query_${i}`,
  };
}

/** How each logical type is stored. */
export const PG_TYPES: Readonly<Record<LogicalType, string>> = {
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

/** The same types as format_type() prints them, for checkRelations. */
export const PG_FORMATTED: Readonly<Record<LogicalType, string>> = {
  text: "text",
  integer: "bigint",
  real: "double precision",
  boolean: "boolean",
  timestamp: "timestamp with time zone",
  date: "date",
  json: "jsonb",
  cidr: "cidr",
  inet: "inet",
};

const q = quoteIdent;

/** Every text column's collation: byte order, as SQLite's BINARY (checkRelations refuses any other). */
export const TEXT_COLLATION = '"C"';

/** The grant lookup every scope function makes: this token, this backend, not expired. */
const GRANT_MATCH = `token_hash = sha256(convert_to(current_setting('keelson.scope', true), 'UTF8'))
        AND g.backend_pid = pg_backend_pid() AND g.expires_at > now()`;

/** The functions in keelson_private the reader may execute: the policies call them (checkRoles allows these alone). */
export const SCOPE_FUNCTIONS = ["scope_accounts", "scope_entities", "scope_accounts_fold", "scope_entities_fold", "scope_hash_fold", "scope_hash"] as const;

/** Database privileges, schemas, private tables, scope functions, enter and scope_state, helpers in "keelson". Idempotent. */
export function baseSql(n: PgNames, o: { unlogged: boolean }): string[] {
  const reader = q(n.reader);
  return [
    `REVOKE ALL ON DATABASE ${q(n.database)} FROM PUBLIC`,
    `GRANT CONNECT ON DATABASE ${q(n.database)} TO ${reader}`,
    "REVOKE ALL ON SCHEMA public FROM PUBLIC",
    "CREATE SCHEMA IF NOT EXISTS keelson",
    "CREATE SCHEMA IF NOT EXISTS keelson_api",
    "CREATE SCHEMA IF NOT EXISTS keelson_private",
    "REVOKE ALL ON SCHEMA keelson_private FROM PUBLIC",
    `GRANT USAGE ON SCHEMA keelson, keelson_api TO ${reader}`,
    "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC",
    `CREATE TABLE IF NOT EXISTS keelson_private.state (
  id integer PRIMARY KEY CHECK (id = 1),
  layout integer NOT NULL,
  generation bigint,
  building bigint,
  unlogged boolean NOT NULL)`,
    `INSERT INTO keelson_private.state VALUES (1, ${PG_LAYOUT}, NULL, NULL, ${o.unlogged ? "true" : "false"}) ON CONFLICT (id) DO NOTHING`,
    `CREATE TABLE IF NOT EXISTS keelson_private.meta (generation bigint NOT NULL, key text NOT NULL, value text NOT NULL,
  PRIMARY KEY (generation, key))`,
    `CREATE TABLE IF NOT EXISTS keelson_private.shapes (generation bigint NOT NULL, table_name text NOT NULL, hash text NOT NULL,
  shape text NOT NULL, PRIMARY KEY (generation, table_name))`,
    `CREATE TABLE IF NOT EXISTS keelson_private.accounts (generation bigint NOT NULL, account_id text NOT NULL,
  entity_id bigint NOT NULL, platform text NOT NULL, moving_from bigint, scan_id bigint, seq bigint NOT NULL,
  projected_at timestamptz NOT NULL, history_day date, history_scan_id bigint, history_filled boolean NOT NULL DEFAULT false,
  PRIMARY KEY (generation, account_id))`,
    `CREATE TABLE IF NOT EXISTS keelson_private.units (generation bigint NOT NULL, account_id text NOT NULL, unit text NOT NULL,
  stamp text NOT NULL, PRIMARY KEY (generation, account_id, unit))`,
    `CREATE UNLOGGED TABLE IF NOT EXISTS keelson_private.scope_grants (
  token_hash bytea PRIMARY KEY,
  backend_pid integer NOT NULL,
  accounts text[] NOT NULL,
  entities bigint[] NOT NULL,
  expires_at timestamptz NOT NULL)`,
    `CREATE ${o.unlogged ? "UNLOGGED " : ""}TABLE IF NOT EXISTS keelson_private.sentinel (generation bigint NOT NULL)`,
    // A fresh copy of each list: the stored array is out of line once a scope has a few hundred accounts, and a value that
    // points at it is fetched again wherever it is read. scope_state() doesn't call these; they stay for a query that
    // wants the scope's lists at run time.
    `CREATE OR REPLACE FUNCTION keelson_private.scope_accounts() RETURNS text[]
  LANGUAGE sql STABLE SECURITY DEFINER PARALLEL RESTRICTED SET search_path = pg_catalog, pg_temp
AS $$ SELECT pg_catalog.array_cat(g.accounts, '{}'::text[]) FROM keelson_private.scope_grants g
      WHERE g.${GRANT_MATCH} $$`,
    `CREATE OR REPLACE FUNCTION keelson_private.scope_entities() RETURNS bigint[]
  LANGUAGE sql STABLE SECURITY DEFINER PARALLEL RESTRICTED SET search_path = pg_catalog, pg_temp
AS $$ SELECT pg_catalog.array_cat(g.entities, '{}'::bigint[]) FROM keelson_private.scope_grants g
      WHERE g.${GRANT_MATCH} $$`,
    // The policies' own functions (see the policies below). The three _fold functions are labelled IMMUTABLE though they
    // read a setting and a table, so the planner calls them once, while it plans the query, and puts the scope's own
    // lists into the plan as constants. scope_hash() is the same grant's hash read when the query runs, for the guard.
    // SECURITY DEFINER and SET keep each from being inlined into the query, which would run it again for every row.
    ...(
      [
        ["scope_accounts_fold", "text[]", "IMMUTABLE", "g.accounts"],
        ["scope_entities_fold", "bigint[]", "IMMUTABLE", "g.entities"],
        ["scope_hash_fold", "bytea", "IMMUTABLE", "g.token_hash"],
        ["scope_hash", "bytea", "STABLE", "g.token_hash"],
      ] as const
    ).map(
      ([name, type, volatility, value]) => `CREATE OR REPLACE FUNCTION keelson_private.${name}() RETURNS ${type}
  LANGUAGE sql ${volatility} SECURITY DEFINER PARALLEL RESTRICTED SET search_path = pg_catalog, pg_temp
AS $$ SELECT ${value} FROM keelson_private.scope_grants g
      WHERE g.${GRANT_MATCH} $$`,
    ),
    `CREATE OR REPLACE FUNCTION keelson_api.enter(token text, timeout_ms integer) RETURNS void
  LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT set_config('keelson.scope', token, true), set_config('statement_timeout', timeout_ms::text, true) $$`,
    `CREATE OR REPLACE FUNCTION keelson_api.scope_state() RETURNS TABLE (generation bigint, intact boolean, accounts jsonb)
  LANGUAGE sql STABLE SECURITY DEFINER PARALLEL RESTRICTED SET search_path = pg_catalog, pg_temp
AS $$
  WITH g AS (
    SELECT gr.accounts AS acc, gr.entities AS ent FROM keelson_private.scope_grants gr
    WHERE gr.token_hash = sha256(convert_to(current_setting('keelson.scope', true), 'UTF8'))
      AND gr.backend_pid = pg_backend_pid() AND gr.expires_at > now()),
  s AS (SELECT st.generation FROM keelson_private.state st WHERE st.id = 1)
  SELECT s.generation,
         EXISTS (SELECT 1 FROM keelson_private.sentinel x WHERE x.generation = s.generation),
         coalesce((SELECT jsonb_agg(jsonb_build_array(a.account_id, a.entity_id, a.moving_from, a.scan_id, a.seq,
                                     to_char(a.projected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY a.account_id)
                   FROM keelson_private.accounts a
                   WHERE a.generation = s.generation
                     AND (a.account_id = ANY (g.acc) OR a.entity_id = ANY (g.ent) OR a.moving_from = ANY (g.ent))), '[]'::jsonb)
  FROM g, s $$`,
    `REVOKE ALL ON FUNCTION ${SCOPE_FUNCTIONS.map((f) => `keelson_private.${f}()`).join(", ")},
  keelson_api.enter(text, integer), keelson_api.scope_state() FROM PUBLIC`,
    `GRANT EXECUTE ON FUNCTION ${SCOPE_FUNCTIONS.map((f) => `keelson_private.${f}()`).join(", ")},
  keelson_api.enter(text, integer), keelson_api.scope_state() TO ${reader}`,
    ...helperSql("keelson", n),
  ];
}

/** A shape stored as JSON (shapeOf). */
export function parseShape(shape: string): Shape {
  return JSON.parse(shape) as Shape;
}

// The scope is folded into the plan. scope_accounts_fold() and scope_entities_fold() are IMMUTABLE, so the planner calls
// them once, while it plans the query, and each becomes a constant array of the scope's own accounts and entities. Read at
// run time instead (a scalar subquery, an InitPlan), the list was a parameter the planner knew nothing of: it took it for
// ten accounts, scanned whole tables for a view of one account, compared each row with every account in turn (PostgreSQL
// hashes "= ANY" only over a constant array), and fetched the stored array again for every row, so a count over 10
// million image components in All accounts passed the time limit. As constants, "= ANY" is hashed (9 elements or more,
// PostgreSQL 14 and later), the planner estimates from the real accounts, and a small view reads the account index.
//
// Labelling a function that reads a table IMMUTABLE is only safe while no plan outlives the transaction that read its
// grant: the runner sends each job's query as a cursor, planned in that job's transaction after keelson_api.enter(),
// with no named statement, and runs DISCARD ALL after every job; users can't PREPARE or EXPLAIN. A plan made before
// enter(), or for a token this backend has no grant for, folds NULL and sees no row. GUARD makes a plan reused under any
// other grant see no row either: scope_hash_fold() is folded with the lists, and scope_hash() reads the grant when the
// query runs, once (a boolean InitPlan). Dropping GUARD, to save its small cost per row, would let a reused plan answer
// with the scope it was made for: never drop it. Written as "fold() = (SELECT hash())" it costs more per row and gives
// the planner a selectivity of 0.005; this form is evaluated once and estimated at 0.5.
const ACCOUNTS_IN_SCOPE = "account_id = ANY (keelson_private.scope_accounts_fold())";
const ENTITIES_IN_SCOPE = "entity_id = ANY (keelson_private.scope_entities_fold())";
const GUARD = "(SELECT keelson_private.scope_hash() = keelson_private.scope_hash_fold())";
const ACCOUNT_POLICY = `${ACCOUNTS_IN_SCOPE} AND ${ENTITIES_IN_SCOPE} AND ${GUARD}`;
const ENTITY_POLICY = `${ENTITIES_IN_SCOPE} AND ${GUARD}`;
const SHARED_POLICY = `(entity_id IS NULL OR ${ENTITIES_IN_SCOPE}) AND ${GUARD}`;

/** The policy's USING expression as written, or null for a global table. */
function policyUsing(t: Pick<TableDef, "scope" | "alsoGlobal">): string | null {
  if (t.scope === "account") return ACCOUNT_POLICY;
  if (t.scope === "entity") return t.alsoGlobal ? SHARED_POLICY : ENTITY_POLICY;
  return null;
}

/** One logical table in a schema: table, RLS, policy, column grants, alias views. No secondary indexes. */
export function tableSql(t: TableDef, shape: string, schema: "keelson" | "keelson_next", n: PgNames, o: { unlogged: boolean }): string[] {
  const s = parseShape(shape);
  const name = `${schema}.${q(t.name)}`;
  // Text compares byte by byte, as SQLite's BINARY does, whatever the database's locale: the writer cuts a table's rows
  // into key ranges in that order, and both backends sort users' rows the same way.
  const columns = s.columns.map(
    (c) => `  ${q(c.name)} ${PG_TYPES[c.type]}${c.type === "text" ? ` COLLATE ${TEXT_COLLATION}` : ""}${c.nullable ? "" : " NOT NULL"}`,
  );
  const key = `  CONSTRAINT ${q(`${t.name}__pk`)} PRIMARY KEY (${s.key.map(q).join(", ")})`;
  const options =
    t.scope === "account"
      ? "\n  WITH (autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.02,\n        autovacuum_vacuum_insert_scale_factor = 0.05)"
      : "";
  const out = [`CREATE ${o.unlogged ? "UNLOGGED " : ""}TABLE ${name} (\n${[...columns, key].join(",\n")})${options}`];
  const using = policyUsing(t);
  if (using) {
    // Never FORCE: the owner writes without policies.
    out.push(`ALTER TABLE ${name} ENABLE ROW LEVEL SECURITY`);
    out.push(`CREATE POLICY in_scope ON ${name} AS PERMISSIVE FOR SELECT TO ${q(n.reader)}\n  USING (${using})`);
  }
  const all = s.columns.map((c) => q(c.name)).join(", ");
  out.push(`GRANT SELECT (${all}) ON ${name} TO ${q(n.reader)}`);
  for (const old of t.renamedFrom ?? []) {
    out.push(`CREATE VIEW ${schema}.${q(old)} WITH (security_invoker = true) AS SELECT ${all} FROM ${name}`);
    out.push(`GRANT SELECT ON ${schema}.${q(old)} TO ${q(n.reader)}`);
  }
  return out;
}

/** Each secondary index's columns, in order: every one starts with the table's scope column. */
export function indexColumns(t: Pick<TableDef, "scope" | "alsoGlobal">, shape: string): string[][] {
  const s = parseShape(shape);
  if (t.scope === "account") return s.indexes.map((i) => ["account_id", ...i]);
  if (t.scope === "entity" && t.alsoGlobal) return [["entity_id"], ...s.indexes.map((i) => ["entity_id", ...i])];
  if (t.scope === "entity") return s.indexes.map((i) => ["entity_id", ...i]);
  return s.indexes.map((i) => [...i]);
}

export function indexSql(t: TableDef, shape: string, schema: "keelson" | "keelson_next"): string[] {
  return indexColumns(t, shape).map((cols, i) => `CREATE INDEX ${q(`${t.name}__${i + 1}`)} ON ${schema}.${q(t.name)} (${cols.map(q).join(", ")})`);
}

/** A helper's signature, "keelson.name(pg_catalog.text, …)", from its definition's first line. */
function signatureOf(definition: string): string {
  const m = /^CREATE OR REPLACE FUNCTION (keelson\.[a-z_0-9]+\([^)]*\))/.exec(definition);
  if (!m) throw new Error(`A helper's definition doesn't start with "CREATE OR REPLACE FUNCTION keelson.<name>(…)": ${definition.slice(0, 60)}`);
  return m[1];
}

export function helperSql(schema: "keelson" | "keelson_next", n: PgNames): string[] {
  const inSchema = (text: string) => (schema === "keelson" ? text : text.replace(/^keelson\./, `${schema}.`));
  return HELPERS.flatMap((h) => {
    const signature = inSchema(signatureOf(h.postgres));
    return [
      h.postgres.replace(/^CREATE OR REPLACE FUNCTION keelson\./, `CREATE OR REPLACE FUNCTION ${schema}.`),
      `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC`,
      `GRANT EXECUTE ON FUNCTION ${signature} TO ${q(n.reader)}`,
    ];
  });
}

/** The USING expression exactly as pg_get_expr prints it (read on PostgreSQL 16; CI's job on the newest version Keelson supports checks it there);
 *  null for a global table. Used by checkRelations. */
export function policyText(t: TableDef): string | null {
  const accounts = "(account_id = ANY (keelson_private.scope_accounts_fold()))";
  const entities = "(entity_id = ANY (keelson_private.scope_entities_fold()))";
  const guard = "( SELECT (keelson_private.scope_hash() = keelson_private.scope_hash_fold()))";
  if (t.scope === "account") return `(${accounts} AND ${entities} AND ${guard})`;
  if (t.scope === "entity" && t.alsoGlobal) return `(((entity_id IS NULL) OR ${entities}) AND ${guard})`;
  if (t.scope === "entity") return `(${entities} AND ${guard})`;
  return null;
}
