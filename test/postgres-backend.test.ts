// The PostgreSQL backend (src/data/postgres/): the deny-list and the DDL's text on their own, then, on
// a real server through pgSandbox, the catalog's DDL and the writer's builds, the helpers,
// the owner's and roles' checks, the self-test hardened and not, scope grants, the cursor,
// what one query role can see of another, the limits, and queries through builds and swaps.
// The tests that need a server run only when KEELSON_TEST_POSTGRES_URL is set.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { join } from "node:path";
import { after, before, describe, mock, test } from "node:test";
import { checkOwner, checkRelations, checkRoles, hardeningSql, PROBES, selfTest } from "../src/data/postgres/checks.ts";
import { PgConnection } from "../src/data/postgres/client.ts";
import { baseSql, indexSql, pgNames, policyText, tableSql } from "../src/data/postgres/ddl.ts";
import {
  DENIED_CALL_PREFIXES,
  DENIED_INFORMATION_SCHEMA,
  DENIED_NAMES,
  DENIED_PREFIXES,
  DENIED_SUFFIXES,
  deniedIdentifier,
} from "../src/data/postgres/denylist.ts";
import { ensureRoles, operatorSql } from "../src/data/postgres/roles.ts";
import { NOT_HARDENED, PostgresEngine } from "../src/data/postgres/runner.ts";
import { DataUnavailable, QueryError } from "../src/data/errors.ts";
import type { DataConfig, EngineEnd, EngineResult, QueryJob, QueryScope } from "../src/data/types.ts";
import { PgSinkLost, pgSink } from "../src/data/writer/pg-sink.ts";
import type { Sink, SinkHooks } from "../src/data/writer/sink.ts";
import * as S from "../src/data/writer/statements.ts";
import type { Row } from "../src/data/project/types.ts";
import { TABLES, TABLE_BY_NAME, columnsOf, shapeOf, standardColumns } from "../src/shared/data/catalog.ts";
import type { QueryColumn, QueryTrailer } from "../src/shared/data/api.ts";
import { MSG } from "../src/shared/data/messages.ts";
import { namedTables, toPositional, tokenize } from "../src/shared/data/sql-text.ts";
import type { QueryParamValue } from "../src/shared/data/api.ts";
import type { TableDef } from "../src/shared/data/types.ts";
import { HELPER_CASES, caseSql, caseValue, returnsOf } from "./helpers/helper-cases.ts";
import { PG_SKIP, type PgTarget, pgSandbox, superConnection } from "./helpers/postgres.ts";
import { makeApp } from "./helpers/app.ts";
import { unpaced } from "./helpers/mock-repo.ts";
import { OTHER_LTD_MARKERS, installMocks, seedTwoEntities } from "../dev/mock/seed.ts";
import { dataConfig as planeConfig } from "../src/data/config.ts";
import { DataPlane } from "../src/data/plane.ts";
import type { SessionUser } from "../src/shared/api.ts";
import type { Repo } from "../src/store/repo.ts";

const MIB = 1024 * 1024;
const def = (name: string): TableDef => TABLE_BY_NAME.get(name) as TableDef;
const denied = (sql: string) => deniedIdentifier(tokenize(sql));

// ── Without a server ────────────────────────────────────────────────────────────────

describe("the identifier deny-list", () => {
  test("refuses every prefix, name and call prefix, without case", () => {
    for (const p of DENIED_PREFIXES) {
      assert.equal(denied(`SELECT ${p}x FROM findings`)?.name, `${p}x`, p);
      assert.equal(denied(`SELECT * FROM pg_catalog.${p.toUpperCase()}X`)?.name, `${p}x`, p);
    }
    for (const x of DENIED_SUFFIXES) {
      assert.equal(denied(`SELECT has_x${x}(1)`)?.name, `has_x${x}`, x);
      assert.equal(denied(`SELECT 1 AS "X${x.toUpperCase()}"`)?.name, `x${x}`, x);
    }
    for (const name of DENIED_NAMES) {
      assert.deepEqual(denied(`SELECT a FROM ${name}`), { name, position: 14 }, name);
      assert.equal(denied(`SELECT a FROM "${name}"`)?.name, name, name);
    }
    for (const p of DENIED_CALL_PREFIXES) {
      assert.equal(denied(`SELECT ${p}x(1)`)?.name, `${p}x`, p);
      assert.equal(denied(`SELECT ${p}x /* a comment */ (1)`)?.name, `${p}x`, p);
      assert.equal(denied(`SELECT 1 AS ${p}x`), null, `${p} as a column alias`);
      // Attribute notation calls a function of one argument without a "(" after its name.
      assert.equal(denied(`SELECT (q.x).${p}x FROM q`)?.name, `${p}x`, p);
      assert.equal(denied(`SELECT (q.x) . /* a comment */ ${p}x FROM q`)?.name, `${p}x`, p);
    }
  });

  test("refuses the control file's counters and catalog rows' transaction IDs", () => {
    assert.equal(denied("SELECT next_xid FROM pg_control_checkpoint()")?.name, "pg_control_checkpoint");
    assert.equal(denied("SELECT xmin::text FROM pg_namespace")?.name, "xmin");
    assert.equal(denied('SELECT n."xmax" FROM pg_type n')?.name, "xmax");
  });

  test("refuses TABLESAMPLE, whose seeds tell a row's block as ctid would", () => {
    assert.equal(denied("SELECT count(*) FROM findings TABLESAMPLE SYSTEM (50) REPEATABLE (3) WHERE fingerprint = :f")?.name, "tablesample");
    assert.equal(denied("SELECT count(*) FROM findings f TableSample BERNOULLI (10)")?.name, "tablesample");
    assert.equal(denied("SELECT count(*) FROM findings /* x */ tablesample/* y */system(1)")?.name, "tablesample");
  });

  test("refuses every way to an object ID, whose counter also counts every entity's large values", () => {
    // The gap between a table's ID and its first index's counts the values stored out of line between them, all entities'.
    for (const [text, name] of [
      ["SELECT 'findings__1'::regclass::oid::bigint - 'findings__pk'::regclass::oid::bigint AS gap", "regclass"],
      ["SELECT CAST(CAST('findings' AS pg_catalog.\"regclass\") AS bigint)", "regclass"],
      ["SELECT to_regclass('findings')", "to_regclass"],
      ["SELECT pg_typeof(f)::int FROM findings f", "pg_typeof"],
      ["SELECT pg_relation_filenode('findings')", "pg_relation_filenode"],
      ["SELECT relid::int FROM pg_partition_tree('findings')", "pg_partition_tree"],
      ["SELECT attrelid::int FROM pg_attribute", "pg_attribute"],
      ["SELECT t FROM pg_catalog.pg_type t", "pg_type"],
      ["SELECT n.* FROM pg_namespace n", "pg_namespace"],
      ["SELECT objid FROM pg_depend", "pg_depend"],
      ["SELECT max(g) FROM generate_series(1, 9) g WHERE has_any_column_privilege(g, 'SELECT') IS NOT NULL", "has_any_column_privilege"],
      ["SELECT g FROM generate_series(1, 9) g WHERE format_type(g, NULL) = 'findings'", "format_type"],
      // PostgreSQL 17 added it, so a server of 16 doesn't list it among the functions that take an ID.
      ["SELECT g FROM generate_series(1, 9000) g WHERE pg_basetype(g) IS NOT NULL", "pg_basetype"],
      ["SELECT pg_filenode_relation(0, g) FROM generate_series(1, 9) g", "pg_filenode_relation"],
      ["SELECT pg_identify_object(1259, g, 0) FROM generate_series(1, 9) g", "pg_identify_object"],
      ["SELECT row_security_active(g) FROM generate_series(1, 9) g", "row_security_active"],
      ["SELECT currval(g) FROM generate_series(1, 9) g", "currval"],
      ["SELECT array_in('{1}', g, -1) FROM generate_series(1, 9) g", "array_in"],
      ["SELECT pg_table_is_visible(g) FROM generate_series(1, 9) g", "pg_table_is_visible"],
      ["SELECT column_name FROM information_schema._pg_foreign_servers", "_pg_foreign_servers"],
      // The same IDs through an array of a reg… type cast to oid[], an aclitem's hash, and a type's name given as text.
      ["SELECT (('{findings__1}'::_regclass)::_oid)[1]::text::bigint AS id", "_regclass"],
      ["SELECT ('{keelson_private,keelson}'::pg_catalog._regnamespace)::_oid::text", "_regnamespace"],
      ["SELECT CAST('{\"keelson_api.enter(text,integer)\"}' AS _regprocedure)::text", "_regprocedure"],
      ["SELECT ('{1}'::_int8)::_oid", "_oid"],
      // PostgreSQL 19 added the eight-byte ID type; its cast from oid is refused by its name.
      ["SELECT '1'::oid8", "oid8"],
      ["SELECT '{1}'::_oid8", "_oid8"],
      ["SELECT oid8(1)", "oid8"],
      ["SELECT ('{1}'::_int8)::_oidvector", "_oidvector"],
      ["SELECT '{1}'::_xid", "_xid"],
      ["SELECT '{1}'::_xid8", "_xid8"],
      ["SELECT hash_aclitem((current_user || '=/' || current_user)::aclitem) / 2", "hash_aclitem"],
      ["SELECT hash_aclitem_extended('x=/x', 0)", "hash_aclitem_extended"],
      ["SELECT hash_record(ROW(CAST('x=/x' AS aclitem)))", "aclitem"],
      ["SELECT '{x=/x}'::_aclitem", "_aclitem"],
      ["SELECT aclcontains('{}', 'x=/x')", "aclcontains"],
      ["SELECT pg_input_is_valid('keelson_next.findings', 'regclass')", "pg_input_is_valid"],
      ["SELECT message FROM pg_input_error_info('keelson_next.findings', 'regclass')", "pg_input_error_info"],
    ] as const) {
      assert.equal(denied(text)?.name, name, text);
    }
  });

  test("refuses information_schema's views that write an object ID into text, only when qualified by it", () => {
    // A function's specific_name is <name>_<oid>, and a NOT NULL constraint's name holds its schema's and table's IDs.
    for (const name of DENIED_INFORMATION_SCHEMA) {
      assert.deepEqual(denied(`SELECT * FROM information_schema.${name}`), { name, position: 33 }, name);
      assert.equal(denied(`SELECT * FROM "information_schema" /* x */ . "${name}"`)?.name, name, name);
      assert.equal(denied(`SELECT * FROM keelson.INFORMATION_SCHEMA . ${name.toUpperCase()} t`)?.name, name, name);
      assert.equal(denied(`SELECT 1 AS ${name}, f.${name} FROM findings f`), null, `${name} as a column`);
    }
    assert.equal(denied("SELECT specific_name FROM information_schema.routines WHERE routine_schema = 'keelson'")?.name, "routines");
    assert.equal(denied("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'keelson'"), null);
    assert.equal(denied("SELECT table_name FROM information_schema.tables"), null);
  });

  test("refuses calls that make a value of up to 1 GB from a few characters, as repeat and lpad", () => {
    assert.equal(denied("SELECT length(format('%1000000000s', 'x'))")?.name, "format");
    assert.equal(denied("SELECT format ('%*s', 1000000000, 'x')")?.name, "format");
    assert.equal(denied("SELECT array_fill('x'::text, ARRAY[100000000])")?.name, "array_fill");
    assert.equal(denied("SELECT 1 AS format, title AS array_fill FROM findings"), null);
  });

  test("checks each part of a dotted name, quoted names, and U& before a string or a quoted name", () => {
    assert.deepEqual(denied("SELECT 1 FROM pg_catalog.pg_class"), { name: "pg_class", position: 25 });
    assert.deepEqual(denied('SELECT 1 FROM "keelson_private".scope_grants'), { name: "keelson_private", position: 14 });
    assert.deepEqual(denied('SELECT * FROM U&"pg\\0063lass"'), { name: "U&", position: 14 });
    assert.deepEqual(denied("SELECT u&'x'"), { name: "U&", position: 7 });
    assert.equal(denied("SELECT u & 'x'"), null);
    assert.equal(denied("SELECT count(*) AS lo_count, severity_rank(severity) FROM findings"), null);
    assert.equal(denied("SELECT 'pg_class' AS a -- pg_sleep\n"), null);
  });
});

describe("the engine without a server", () => {
  test("a pause's own lapse never ends a later pause", async () => {
    mock.timers.enable({ apis: ["setTimeout", "Date"] });
    const engine = new PostgresEngine({
      config: { ...dataConfig({ owner: { user: "o", database: "d" }, prefix: "p" } as unknown as PgTarget) },
      log: () => {},
    });
    try {
      await engine.pause(1);
      engine.resume();
      await engine.pause(60_000);
      // The first pause would have lapsed here.
      mock.timers.tick(31_000);
      assert.notEqual(engine.stats().pausedUntil, null);
      // The second lapses on its own.
      mock.timers.tick(60_000);
      assert.equal(engine.stats().pausedUntil, null);
    } finally {
      mock.timers.reset();
      await engine.close();
    }
  });
});

describe("the DDL's text", () => {
  const n = pgNames({ user: "keelson_owner", database: "keelson" } as never, "keelson_keelson");

  test("names roles from the prefix", () => {
    assert.equal(n.reader, "keelson_keelson_reader");
    assert.equal(n.query(3), "keelson_keelson_query_3");
  });

  test("an account table: unlogged when asked, row-level security, the policy, column grants, indexes led by account_id", () => {
    const findings = def("findings");
    const sql = tableSql(findings, shapeOf(findings), "keelson_next", n, { unlogged: true });
    assert.match(sql[0], /^CREATE UNLOGGED TABLE keelson_next\."findings" \(/);
    assert.match(sql[0], /CONSTRAINT "findings__pk" PRIMARY KEY \("account_id", "fingerprint"\)/);
    assert.match(sql[0], /autovacuum_vacuum_scale_factor = 0\.02/);
    // Text in byte order, as SQLite's BINARY; other types have no collation.
    assert.match(sql[0], /"fingerprint" text COLLATE "C" NOT NULL/);
    assert.match(sql[0], /"entity_id" bigint NOT NULL/);
    assert.equal(sql[1], 'ALTER TABLE keelson_next."findings" ENABLE ROW LEVEL SECURITY');
    assert.match(sql[2], /AS PERMISSIVE FOR SELECT TO "keelson_keelson_reader"/);
    assert.ok(sql[3].startsWith('GRANT SELECT ("account_id", "entity_id", "platform", "fingerprint"'));
    assert.ok(!sql.some((s) => /FORCE/.test(s)));
    assert.equal(tableSql(findings, shapeOf(findings), "keelson", n, { unlogged: false })[0].startsWith('CREATE TABLE keelson."findings"'), true);
    assert.deepEqual(indexSql(findings, shapeOf(findings), "keelson")[0], 'CREATE INDEX "findings__1" ON keelson."findings" ("account_id", "check_id")');
  });

  test("an entity table shared with every entity, and a global table", () => {
    const tags = def("known_address_tags");
    assert.deepEqual(indexSql(tags, shapeOf(tags), "keelson"), [
      'CREATE INDEX "known_address_tags__1" ON keelson."known_address_tags" ("entity_id")',
      'CREATE INDEX "known_address_tags__2" ON keelson."known_address_tags" ("entity_id", "tag")',
    ]);
    const checks = def("checks");
    const sql = tableSql(checks, shapeOf(checks), "keelson", n, { unlogged: true });
    assert.ok(!sql.some((s) => /ROW LEVEL SECURITY|POLICY/.test(s)));
    assert.ok(!/autovacuum/.test(sql[0]));
  });

  test("policy texts as pg_get_expr prints them", () => {
    const guard = "( SELECT (keelson_private.scope_hash() = keelson_private.scope_hash_fold()))";
    assert.equal(
      policyText(def("findings")),
      `((account_id = ANY (keelson_private.scope_accounts_fold())) AND (entity_id = ANY (keelson_private.scope_entities_fold())) AND ${guard})`,
    );
    assert.equal(policyText(def("entities")), `((entity_id = ANY (keelson_private.scope_entities_fold())) AND ${guard})`);
    assert.equal(policyText(def("known_addresses")), `(((entity_id IS NULL) OR (entity_id = ANY (keelson_private.scope_entities_fold()))) AND ${guard})`);
    assert.equal(policyText(def("checks")), null);
    // The policy as written is the one tableSql makes: the folded lists and the guard, in that order.
    const made = tableSql(def("findings"), shapeOf(def("findings")), "keelson", n, { unlogged: false });
    assert.ok(
      made.some((s) =>
        s.endsWith(
          "USING (account_id = ANY (keelson_private.scope_accounts_fold()) AND entity_id = ANY (keelson_private.scope_entities_fold()) AND (SELECT keelson_private.scope_hash() = keelson_private.scope_hash_fold()))",
        ),
      ),
    );
  });

  test("the operator's SQL and the hardening script name this instance", () => {
    assert.equal(
      operatorSql({ owner: "keelson_owner", database: "keelson" }),
      "CREATE ROLE keelson_owner LOGIN CREATEROLE PASSWORD '<owner password>';   -- with password_encryption = 'scram-sha-256', the default since 14\nCREATE DATABASE keelson OWNER keelson_owner;",
    );
    assert.match(operatorSql({ owner: "Odd Owner", database: "user" }), /CREATE ROLE "Odd Owner" .*\nCREATE DATABASE "user" OWNER "Odd Owner";/);
    const script = hardeningSql({ names: n, connections: 2, tempMb: 512 });
    assert.match(script, /^-- Keelson: .* Run in the database keelson\.\n/);
    assert.match(script, /ALTER ROLE keelson_keelson_query_2 SET temp_file_limit = '512MB';/);
    assert.ok(!/keelson_keelson_query_3/.test(script));
    assert.match(script, /ALTER ROLE keelson_owner IN DATABASE keelson SET log_parameter_max_length_on_error = 0;/);
  });
});

// ── On a real server ────────────────────────────────────────────────────────────────

function dataConfig(t: PgTarget, over: Partial<DataConfig> = {}): DataConfig {
  return {
    backend: "postgres",
    storeDir: null,
    owner: t.owner,
    rolePrefix: t.prefix,
    unlogged: true,
    timeoutMs: 5000,
    exportTimeoutMs: 10_000,
    rows: 1000,
    resultBytes: 16 * MIB,
    exportRows: 200_000,
    exportBytes: 256 * MIB,
    connections: 2,
    tempQuotaBytes: 2048 * MIB,
    diskFloorBytes: 0,
    budget: { totalMb: 8192, writerMemoryMb: 512, queryMemoryMb: 512, queryProcesses: 1, lazy: false },
    ...over,
  };
}

const E1 = { entityId: 1, accounts: ["aws-1", "cf-1"] };
const E2 = { entityId: 2, accounts: ["cf-2"] };
const PLATFORM: Record<string, "aws" | "cloudflare"> = { "aws-1": "aws", "cf-1": "cloudflare", "cf-2": "cloudflare" };
const MARKER = "other-entity-marker";

function scopeOf(entities: { entityId: number; accounts: string[] }[], accounts?: string[]): QueryScope {
  const all = entities.flatMap((e) => e.accounts).sort();
  const mine = accounts ?? all;
  return { key: "test", entities, accounts: mine, narrowed: mine.length < all.length, signature: "" };
}

let jobs = 0;
function job(
  sql: string,
  scope: QueryScope,
  o: { params?: Record<string, QueryParamValue>; limit?: number; maxBytes?: number; timeoutMs?: number; plan?: boolean; exportFile?: string } = {},
): QueryJob {
  const p = toPositional(sql, "postgres");
  return {
    id: ++jobs,
    sql,
    positional: p.text,
    params: p.order.map((name) => o.params?.[name] ?? null),
    tables: namedTables(sql),
    scope,
    limit: o.limit ?? 1000,
    maxBytes: o.maxBytes ?? 16 * MIB,
    timeoutMs: o.timeoutMs ?? 5000,
    plan: o.plan ?? false,
    exportFile: o.exportFile ?? null,
    clock: null,
  };
}

async function collect(r: EngineResult): Promise<{ columns: QueryColumn[]; rows: unknown[][]; end: EngineEnd; chunks: string[] }> {
  const chunks: string[] = [];
  for await (const chunk of r.rows) chunks.push(Buffer.from(chunk).toString("utf8"));
  const rows = JSON.parse(`[${chunks.join("")}]`) as unknown[][];
  return { columns: r.head.columns, rows, end: await r.end, chunks };
}

async function sql(engine: PostgresEngine, text: string, scope: QueryScope, o: Parameters<typeof job>[2] = {}) {
  return collect(await engine.run(job(text, scope, o), new AbortController().signal));
}

/** The error a query answers with, whether before its head (thrown) or after (end.error). */
async function failure(
  engine: PostgresEngine,
  text: string,
  scope: QueryScope,
  o: Parameters<typeof job>[2] = {},
): Promise<{ message: string; position: number | null; thrown: unknown }> {
  try {
    const r = await sql(engine, text, scope, o);
    assert.ok(r.end.error, `expected ${text} to fail`);
    return { message: r.end.error.message, position: r.end.error.position, thrown: null };
  } catch (e) {
    if (e instanceof QueryError) return { message: e.message, position: e.position, thrown: e };
    if (e instanceof DataUnavailable) return { message: e.message, position: null, thrown: e };
    throw e;
  }
}

/** A row of a table's own columns: values by type, made unique by i, then the given ones. */
function rowOf(t: TableDef, i: number, over: Record<string, unknown> = {}): Row {
  const row: Record<string, unknown> = {};
  for (const c of columnsOf(t).slice(standardColumns(t).length)) {
    const values: Record<string, unknown> = {
      text: `${c.name}-${i}`,
      integer: i,
      real: i + 0.5,
      boolean: i % 2 === 0,
      timestamp: "2026-01-02T03:04:05.000Z",
      date: "2026-01-02",
      json: { i },
      cidr: "10.0.0.0/8",
      inet: "10.0.0.1",
    };
    row[c.name] = values[c.type];
  }
  return { ...row, ...over } as Row;
}

const hooks = (log: string[] = []): SinkHooks => ({
  window: async () => true,
  windowDone: () => {},
  pressure: () => {},
  building: () => {},
  log: (line) => log.push(line),
});

const GROUPS = [...new Set(TABLES.map((t) => t.group))];

/** Writes a generation's rows through the sink: two entities, three accounts, findings, a table status, checks and known
 *  addresses. `findings` sets each account's number of findings. */
async function load(sink: Sink, generation: number, o: { full?: boolean; findings?: Record<string, number>; extra?: string } = {}): Promise<void> {
  const full = o.full ?? true;
  const counts = o.findings ?? { "aws-1": 30, "cf-1": 20, "cf-2": 10 };
  await sink.beginBuild({ full, groups: full ? GROUPS : ["findings"], generation });
  await sink.tx(async (w) => {
    for (const [entity, accounts] of [
      [1, E1.accounts],
      [2, E2.accounts],
    ] as const) {
      for (const accountId of accounts) {
        await w.putAccount({
          accountId,
          entityId: entity,
          platform: PLATFORM[accountId],
          movingFrom: null,
          scanId: 7,
          seq: generation,
          projectedAt: "2026-02-03T04:05:06.789Z",
          historyDay: null,
          historyScanId: null,
          historyFilled: false,
        });
      }
    }
    for (const [accountId, count] of Object.entries(counts)) {
      const entity = accountId === "cf-2" ? 2 : 1;
      const rows = Array.from({ length: count }, (_, i) =>
        rowOf(def("findings"), i, {
          fingerprint: `${accountId}-${i}${o.extra ?? ""}`,
          title: entity === 2 ? `${MARKER} ${i}` : `finding ${i}`,
          check_id: i % 3 === 0 ? "C-1" : "C-2",
        }),
      );
      await w.insert(entity, accountId, "findings", rows);
    }
    if (full) {
      await w.insert(1, null, "entities", [rowOf(def("entities"), 1, { name: "Entity one" })]);
      await w.insert(2, null, "entities", [rowOf(def("entities"), 2, { name: MARKER })]);
      await w.insert(1, "cf-1", "table_status", [rowOf(def("table_status"), 1, { table_name: "findings", state: "partial", reason: "A test gap." })]);
      await w.insert(1, "aws-1", "table_status", [rowOf(def("table_status"), 2, { table_name: "findings", state: "read", reason: null })]);
      await w.insert(0, null, "checks", [rowOf(def("checks"), 1), rowOf(def("checks"), 2)]);
      await w.insert(0, null, "known_addresses", [rowOf(def("known_addresses"), 1)]);
      await w.insert(2, null, "known_addresses", [rowOf(def("known_addresses"), 2, { note: MARKER })]);
    }
    await w.setMeta({ [`build:done:1`]: "1" });
  });
  await sink.finishBuild({ layout: "1", [`rows:findings`]: String(Object.values(counts).reduce((a, b) => a + b, 0)) });
}

/** Waits until fn is true, or fails after ms. */
async function until(fn: () => Promise<boolean> | boolean, ms = 10_000, what = "condition"): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.fail(`timed out waiting for ${what}`);
}

/** A superuser session acting as a query role inside a transaction, entered with a token: the scope functions' own view. */
async function asQueryRole(c: PgConnection, role: string, token: string, text: string): Promise<unknown[][]> {
  await c.simple("BEGIN");
  try {
    await c.simple(`SET LOCAL ROLE "${role}"`);
    await c.query("SELECT keelson_api.enter($1, 5000)", [token]);
    return (await c.query(text)).rows;
  } finally {
    await c.simple("ROLLBACK");
  }
}

/** A token's hash as the grants hold it. */
const sha = (token: string) => `\\x${createHash("sha256").update(token).digest("hex")}`;

describe("on PostgreSQL", { skip: PG_SKIP }, () => {
  let t: PgTarget;
  let engine: PostgresEngine;
  let sink: Sink;
  const logs: string[] = [];
  const all = scopeOf([E1, E2]);
  const one = scopeOf([E1]);
  const two = scopeOf([E2]);
  const cf1 = scopeOf([E1], ["cf-1"]);
  /** While set, each query leaves a prepared statement on its connection before the connection is cleaned up for the next. */
  let prepareAfter = false;
  let prepared = 0;

  before(async () => {
    t = (await pgSandbox({ connections: 2 })) as PgTarget;
    engine = new PostgresEngine({
      config: dataConfig(t, { exportRows: 45 }),
      log: (line) => logs.push(line),
      testing: {
        denyList: false,
        beforeCleanUp: async (conn) => {
          if (!prepareAfter) return;
          await conn.simple(`PREPARE keelson_left_${++prepared} AS SELECT 1`);
          const seen = await conn.query("SELECT count(*) FROM pg_catalog.pg_prepared_statements");
          assert.equal(seen.rows[0][0], 1);
        },
      },
    });
    await engine.start();
    sink = pgSink({ owner: t.owner, rolePrefix: t.prefix, unlogged: true, hooks: hooks(logs), swapRetryMs: 200, dropRetryMs: 200 });
    const state = await sink.open();
    assert.equal(state.generation, null);
    await load(sink, 1, { findings: { "aws-1": 20_000, "cf-1": 50, "cf-2": 50 } });
    engine.reopen(1, null);
  });
  after(async () => {
    await engine?.close();
    await sink?.close();
    await t?.drop();
  });

  test("the catalog's tables pass checkRelations, and the roles pass checkRoles", async () => {
    const c = await PgConnection.connect(t.owner);
    try {
      const names = pgNames(t.owner, t.prefix);
      const check = await checkRelations(c, {
        names,
        schema: "keelson",
        tables: TABLES.map((d) => ({ def: d, shape: shapeOf(d) })),
        unlogged: true,
      });
      assert.deepEqual(check.problems, []);
      const roles = await checkRoles(c, { names, connections: 2, tempMb: 2048 });
      assert.deepEqual(roles.problems, []);
      assert.match(roles.warnings.join("\n"), /are missing temp_file_limit, log_min_error_statement/);
      // Each warning is logged too, once.
      for (const warning of roles.warnings) assert.equal(logs.filter((l) => l === `data postgres warning: ${warning}`).length, 1, warning);
      const owner = await checkOwner(c, { names, config: t.owner });
      assert.deepEqual(owner.problems, []);
      // A table of another persistence, a table nobody made, and a policy changed by hand are each refused.
      await c.simple("CREATE TABLE keelson.stray (a integer)");
      await c.simple("ALTER POLICY in_scope ON keelson.findings USING (true)");
      const bad = await checkRelations(c, { names, schema: "keelson", tables: TABLES.map((d) => ({ def: d, shape: shapeOf(d) })), unlogged: false });
      assert.ok(bad.problems.some((p) => /holds stray/.test(p)));
      assert.ok(bad.problems.some((p) => /findings must have exactly one policy/.test(p)));
      assert.ok(bad.problems.some((p) => /is unlogged/.test(p)));
      await c.simple("DROP TABLE keelson.stray");
      await c.simple(
        "ALTER POLICY in_scope ON keelson.findings USING (account_id = ANY (keelson_private.scope_accounts_fold()) AND entity_id = ANY (keelson_private.scope_entities_fold()) AND (SELECT keelson_private.scope_hash() = keelson_private.scope_hash_fold()))",
      );
    } finally {
      await c.close();
    }
  });

  test("every helper case answers as stated", async () => {
    for (const c of HELPER_CASES) {
      if (c.clock) continue;
      const r = await sql(engine, caseSql(c, "postgres"), all);
      assert.equal(r.end.error, null, `${caseSql(c, "postgres")}: ${r.end.error?.message}`);
      assert.deepEqual(caseValue(r.rows[0][0], returnsOf(c)), c.expected, caseSql(c, "postgres"));
    }
  });

  test("a scope sees its own rows only: accounts, entities, and rows for every entity", async () => {
    const count = async (text: string, scope: QueryScope) => (await sql(engine, text, scope)).rows[0][0];
    assert.equal(await count("SELECT count(*) FROM findings", one), 20_050);
    assert.equal(await count("SELECT count(*) FROM findings", two), 50);
    assert.equal(await count("SELECT count(*) FROM findings", cf1), 50);
    assert.equal(await count("SELECT count(*) FROM findings", all), 20_100);
    assert.equal(await count(`SELECT count(*) FROM findings WHERE title LIKE '%${MARKER}%'`, one), 0);
    assert.equal(await count("SELECT count(*) FROM entities", one), 1);
    assert.equal(await count("SELECT count(*) FROM known_addresses", one), 1);
    assert.equal(await count("SELECT count(*) FROM known_addresses", two), 2);
    assert.equal(await count("SELECT count(*) FROM checks", one), 2);
    // An empty scope sees nothing.
    assert.equal(await count("SELECT count(*) FROM findings", scopeOf([])), 0);
    const star = await sql(engine, "SELECT * FROM findings ORDER BY fingerprint LIMIT 1", one);
    assert.equal(star.columns.length, columnsOf(def("findings")).length);
    assert.ok(!JSON.stringify(await sql(engine, "SELECT * FROM findings", two, { limit: 1000 })).includes("Entity one"));
  });

  test("the head, the rows, the status and the projection", async () => {
    const r = await sql(
      engine,
      "SELECT fingerprint, count(*) AS n, true AS b, now() AS t FROM findings WHERE account_id = :a GROUP BY 1 ORDER BY 1 LIMIT 3",
      one,
      {
        params: { a: "cf-1" },
      },
    );
    assert.deepEqual(r.columns, [
      { name: "fingerprint", type: "text", origin: { table: "findings", column: "fingerprint" } },
      { name: "n", type: "integer", origin: null },
      { name: "b", type: "boolean", origin: null },
      { name: "t", type: "timestamp", origin: null },
    ]);
    assert.deepEqual(
      r.rows.map((row) => row.slice(0, 3)),
      [
        ["cf-1-0", 1, true],
        ["cf-1-1", 1, true],
        ["cf-1-10", 1, true],
      ],
    );
    assert.match(String(r.rows[0][3]), /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
    assert.equal(r.end.generation, 1);
    assert.deepEqual(r.end.read, ["findings"]);
    assert.deepEqual(r.end.status, [{ table: "findings", rows: [{ accountId: "cf-1", state: "partial", reason: "A test gap." }] }]);
    assert.deepEqual(r.end.projected, [
      { accountId: "aws-1", scanId: 7, seq: 1, projectedAt: "2026-02-03T04:05:06.789Z" },
      { accountId: "cf-1", scanId: 7, seq: 1, projectedAt: "2026-02-03T04:05:06.789Z" },
    ]);
    assert.equal(r.end.truncated, false);
  });

  test("row and byte limits truncate, and chunks join into whole rows", async () => {
    const rows = await sql(engine, "SELECT fingerprint FROM findings", two, { limit: 10 });
    assert.equal(rows.rows.length, 10);
    assert.equal(rows.end.truncated, "rows");
    const bytes = await sql(engine, "SELECT fingerprint, title FROM findings", one, { maxBytes: 2000 });
    assert.equal(bytes.end.truncated, "bytes");
    assert.ok(bytes.chunks.join("").length <= 2000);
    assert.ok(bytes.rows.length > 10);
    const many = await sql(engine, "SELECT fingerprint, repeat('x', 2000) AS pad FROM findings", one, { limit: 1000 });
    assert.ok(many.chunks.length > 1);
    for (const chunk of many.chunks.slice(1)) assert.ok(chunk.startsWith(","));
    for (const chunk of many.chunks) assert.ok(Buffer.byteLength(chunk) <= MIB);
  });

  test("a result's job ends only once its rows are read; one nobody reads is dropped at its time limit or when its reader leaves", async () => {
    const text = "SELECT fingerprint, repeat('x', 2000) AS pad FROM findings";
    const late = Symbol("late");
    const unread = await engine.run(job(text, one, { limit: 300 }), new AbortController().signal);
    // PostgreSQL is done in well under this, but the rows wait unread, so the job (and its gate slot) holds.
    assert.equal(await Promise.race([unread.end, new Promise((resolve) => setTimeout(() => resolve(late), 1000))]), late);
    const read = await collect(unread);
    assert.equal(read.end.error, null);
    assert.equal(read.rows.length, 300);

    const timeouts = engine.stats().killed.timeout;
    const stalled = await engine.run(job(text, one, { limit: 300, timeoutMs: 2000 }), new AbortController().signal);
    const end = await stalled.end;
    assert.equal(end.error?.message, MSG.timeout(2));
    assert.equal(engine.stats().killed.timeout, timeouts + 1);
    // What the reader didn't take is gone: its rows end at once.
    let left = 0;
    for await (const chunk of stalled.rows) left += chunk.byteLength;
    assert.equal(left, 0);

    const ac = new AbortController();
    const gone = await engine.run(job(text, one, { limit: 300, timeoutMs: 60_000 }), ac.signal);
    setTimeout(() => ac.abort(), 200);
    assert.equal((await gone.end).error?.message, MSG.failed);
  });

  test("random()'s seed doesn't outlive a job on its connection", async () => {
    const su = await superConnection(t.database);
    let expected: unknown;
    try {
      await su.query("SELECT setseed(0.5)");
      expected = (await su.query("SELECT random()")).rows[0][0];
    } finally {
      await su.close();
    }
    for (let i = 0; i < 3; i++) {
      const seeded = await sql(engine, "SELECT setseed(0.5) AS s, pg_backend_pid() AS p", one);
      const next = await sql(engine, "SELECT random() AS r, pg_backend_pid() AS p", one);
      // Jobs one after another take the first free connection, so the second runs where the first set the seed.
      assert.equal(next.rows[0][1], seeded.rows[0][1]);
      assert.notEqual(next.rows[0][0], expected);
    }
  });

  test("the cursor refuses anything but one query; parameters bind inside DECLARE", async () => {
    for (const text of ["EXPLAIN SELECT 1", "SELECT 1; SELECT 2", "SET work_mem = '1GB'", "DELETE FROM findings"]) {
      await assert.rejects(engine.run(job(text, one), new AbortController().signal), QueryError, text);
    }
    const r = await sql(engine, "SELECT :v::text AS v, :n + 1 AS n, :b AS b", one, { params: { v: "it's", n: 41, b: true } });
    assert.deepEqual(r.rows, [["it's", 42, "true"]]);
    await assert.rejects(engine.run(job("SELECT 1", one, { plan: true }), new AbortController().signal), { message: MSG.plan });
  });

  test("errors keep PostgreSQL's words and point into the SQL as written, after non-ASCII text too", async () => {
    const a = await failure(engine, "SELECT nosuch FROM findings", one);
    assert.deepEqual([a.message, a.position], ['column "nosuch" does not exist', 7]);
    const text = "SELECT 'é😀' AS x, :p AS y, nosuch FROM findings";
    const b = await failure(engine, text, one, { params: { p: "v" } });
    assert.equal(b.position, text.indexOf("nosuch"));
    const c = await failure(engine, "SELECT * FROM findingz", one);
    assert.equal(c.message, MSG.noTable("findingz", "findings"));
    assert.equal(c.position, 14);
    const d = await failure(engine, "SELECT keelson.nosuch_fn(1)", one);
    assert.equal(d.message, MSG.noFunction("nosuch_fn"));
    const e = await failure(engine, "SELECT xmin FROM findings", one);
    assert.equal(e.message, MSG.cantRead);
    const f = await failure(engine, "SELECT ctid FROM findings", one);
    assert.equal(f.message, MSG.cantRead);
    const g = await failure(engine, "SELECT 1/0 AS x FROM findings", one);
    assert.equal(g.message, "division by zero");
  });

  test("a statement over the time limit gives the timeout", async () => {
    const r = await failure(engine, "SELECT count(*) FROM generate_series(1, 500000000)", one, { timeoutMs: 1000 });
    assert.equal(r.message, MSG.timeout(1));
  });

  test("a statement that changes a reported setting is refused and its connection closed", async () => {
    let pid: unknown = null;
    try {
      const r = await sql(engine, "SELECT pg_backend_pid() AS pid, set_config('TimeZone', 'Asia/Tokyo', false)", one);
      pid = r.rows[0]?.[0] ?? null;
      assert.equal(r.end.error?.message, MSG.setting);
    } catch (e) {
      assert.ok(e instanceof QueryError);
      assert.equal(e.message, MSG.setting);
    }
    if (pid !== null) {
      const su = await superConnection(t.database);
      try {
        await until(
          async () => (await su.query("SELECT count(*) FROM pg_stat_activity WHERE pid = $1", [String(pid)])).rows[0][0] === 0,
          5000,
          "the connection to close",
        );
      } finally {
        await su.close();
      }
    }
    const after = await sql(engine, "SELECT current_setting('TimeZone') AS tz", one);
    assert.notEqual(after.rows[0][0], "Asia/Tokyo");
  });

  test("ROLLBACK, then DISCARD ALL and a new seed: an advisory lock or a session setting one query took is gone for the next", async () => {
    const r = await sql(engine, "SELECT pg_backend_pid() AS pid, pg_advisory_lock(4242), set_config('work_mem', '1MB', false)", one);
    const pid = String(r.rows[0][0]);
    const su = await superConnection(t.database);
    try {
      await until(
        async () => {
          const s = await su.query("SELECT query, state FROM pg_stat_activity WHERE pid = $1", [pid]);
          // The clean-up's last statement is the new seed, after DISCARD ALL.
          return String(s.rows[0]?.[0]).startsWith("SELECT pg_catalog.setseed(") && s.rows[0]?.[1] === "idle";
        },
        5000,
        "the clean-up",
      );
      const locks = await su.query("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = $1", [pid]);
      assert.equal(locks.rows[0][0], 0);
    } finally {
      await su.close();
    }
    for (let i = 0; i < 4; i++) {
      const s = await sql(engine, "SELECT current_setting('work_mem')", one);
      assert.equal(s.rows[0][0], "32MB");
    }
  });

  test("DISCARD ALL: a prepared statement left on a query's connection is gone for the next", async () => {
    prepareAfter = true;
    const pids: unknown[] = [];
    try {
      // Two slots and six queries: some connection serves two in a row.
      for (let i = 0; i < 6; i++) {
        const r = await sql(engine, "SELECT pg_backend_pid() AS pid, (SELECT count(*) FROM pg_catalog.pg_prepared_statements) AS n", one);
        assert.equal(r.rows[0][1], 0);
        pids.push(r.rows[0][0]);
      }
    } finally {
      prepareAfter = false;
    }
    assert.ok(prepared >= 5, `the hook left ${prepared} statements`);
    assert.ok(new Set(pids).size < pids.length);
  });

  test("between query roles: no statement text in pg_stat_activity, and no cancelling another's query", async () => {
    const long = sql(engine, "SELECT 'marker-long' AS m, count(*) FROM generate_series(1, 60000000)", one, { timeoutMs: 60_000 });
    const su = await superConnection(t.database);
    let pid = "";
    try {
      await until(
        async () => {
          // The cursor's query runs in its FETCH, which is the statement the server shows.
          const s = await su.query(
            "SELECT pid FROM pg_stat_activity WHERE query LIKE 'FETCH FORWARD%' AND state = 'active' AND application_name = 'keelson-query'",
          );
          pid = s.rows.length ? String(s.rows[0][0]) : "";
          return pid !== "";
        },
        10_000,
        "the long query",
      );
    } finally {
      await su.close();
    }
    const seen = await sql(engine, `SELECT query, usename FROM pg_stat_activity WHERE pid = ${pid}`, one);
    assert.equal(seen.rows.length, 1);
    assert.ok(!String(seen.rows[0][0]).includes("marker-long"));
    const cancel = await failure(engine, `SELECT pg_cancel_backend(${pid})`, one);
    assert.equal(cancel.message, MSG.cantRead);
    const done = await long;
    assert.equal(done.end.error, null);
    assert.equal(done.rows[0][0], "marker-long");
  });

  test("grants: another backend's, another session's token, and an expired one each see no rows", async () => {
    const role = pgNames(t.owner, t.prefix).query(1);
    const a = await superConnection(t.database);
    const b = await superConnection(t.database);
    try {
      const grant = async (token: string, pid: number, expires: string) =>
        a.query(`INSERT INTO keelson_private.scope_grants VALUES ($1::bytea, $2::integer, '{"cf-1"}', '{1}', now() + $3::interval)`, [
          sha(token),
          String(pid),
          expires,
        ]);
      await grant("token-a", a.pid, "1 minute");
      await grant("token-wrong-pid", b.pid + 100000, "1 minute");
      await grant("token-expired", a.pid, "-1 second");
      assert.deepEqual(await asQueryRole(a, role, "token-a", "SELECT count(*) FROM keelson.findings"), [[50]]);
      assert.deepEqual(await asQueryRole(b, role, "token-a", "SELECT count(*) FROM keelson.findings"), [[0]]);
      assert.deepEqual(await asQueryRole(a, role, "token-wrong-pid", "SELECT count(*) FROM keelson.findings"), [[0]]);
      assert.deepEqual(await asQueryRole(a, role, "token-expired", "SELECT count(*) FROM keelson.findings"), [[0]]);
      assert.deepEqual(await asQueryRole(a, role, "a guess", "SELECT count(*) FROM keelson.findings"), [[0]]);
      // The scope is folded into the plan when the query is planned: its accounts and entities are constant arrays, so
      // the planner estimates from the real accounts and a view of one small account reads the account index by itself
      // (cf-1 holds 50 of 20,100 findings), with the list as the index condition. Only the guard reads the grant when the
      // query runs, once, in an InitPlan; no scope function is called for each row.
      await a.simple("BEGIN");
      await a.simple(`SET LOCAL ROLE "${role}"`);
      await a.query("SELECT keelson_api.enter($1, 5000)", ["token-a"]);
      const plan = (await a.query("EXPLAIN SELECT count(*) FROM keelson.findings")).rows.map((r) => String(r[0])).join("\n");
      const verbose = (await a.query("EXPLAIN (VERBOSE) SELECT count(*) FROM keelson.findings")).rows.map((r) => String(r[0])).join("\n");
      await a.simple("ROLLBACK");
      assert.match(plan, /Index (Only )?Scan|Bitmap Index Scan/, plan);
      assert.match(plan, /findings__/);
      assert.match(plan, /Index Cond: \(account_id = ANY \('\{cf-1\}'::text\[\]\)\)/, plan);
      assert.match(plan, /InitPlan/);
      // The guard: the grant's hash read when the query runs, against the one folded when it was planned.
      assert.match(verbose, /Output: \(keelson_private\.scope_hash\(\) = '\\x[0-9a-f]{64}'::bytea\)/, verbose);
      for (const line of plan.split("\n").filter((l) => /Filter:|Cond:/.test(l))) assert.doesNotMatch(line, /ANY \((\$\d+|\(InitPlan)/, line);
      for (const line of plan.split("\n").filter((l) => /Filter:|Cond:/.test(l))) assert.doesNotMatch(line, /scope_[a-z_]+\(\)/, line);
      for (const token of ["token-a", "token-wrong-pid", "token-expired"])
        await a.query("DELETE FROM keelson_private.scope_grants WHERE token_hash = $1::bytea", [sha(token)]);
    } finally {
      await a.close();
      await b.close();
    }
  });

  test("the scope folded into a plan: All accounts is a hashed constant list, and a plan reused under another grant sees no row", async () => {
    const role = pgNames(t.owner, t.prefix).query(1);
    const a = await superConnection(t.database);
    try {
      // Every account and entity of the store, plus accounts nobody holds, so the list is long enough to be hashed
      // (PostgreSQL 14 and later hash "= ANY" over a constant array of 9 elements or more).
      const many = ["aws-1", "cf-1", "cf-2", ...Array.from({ length: 20 }, (_, i) => `none-${i}`)];
      const grant = (token: string, accounts: string[], entities: number[]) =>
        a.query("INSERT INTO keelson_private.scope_grants VALUES ($1::bytea, $2::integer, $3::text[], $4::bigint[], now() + interval '1 minute')", [
          sha(token),
          String(a.pid),
          `{${accounts.join(",")}}`,
          `{${entities.join(",")}}`,
        ]);
      await grant("token-all", many, [1, 2]);
      await grant("token-two", ["cf-2"], [2]);
      // A full scan over many accounts compares each row with the scope's list as a constant, never with a parameter.
      await a.simple("BEGIN");
      await a.simple(`SET LOCAL ROLE "${role}"`);
      await a.query("SELECT keelson_api.enter($1, 5000)", ["token-all"]);
      await a.simple("SET LOCAL enable_indexscan = off");
      await a.simple("SET LOCAL enable_bitmapscan = off");
      const scan = (await a.query("EXPLAIN SELECT count(*) FROM keelson.findings")).rows.map((r) => String(r[0])).join("\n");
      await a.simple("ROLLBACK");
      assert.match(scan, /Seq Scan on findings/, scan);
      const filter = scan.split("\n").find((l) => /Filter:/.test(l)) ?? "";
      const list = /account_id = ANY \('\{([^}]*)\}'::text\[\]\)/.exec(filter);
      assert.ok(list, filter);
      assert.equal(list[1].split(",").length, many.length);
      assert.doesNotMatch(filter, /ANY \((\$\d+|\(InitPlan)/, filter);
      assert.doesNotMatch(filter, /scope_[a-z_]+\(\)/, filter);
      // On one connection, one scope after another: each transaction folds its own grant.
      const count = (token: string) => asQueryRole(a, role, token, "SELECT count(*) FROM keelson.findings");
      assert.deepEqual(await count("token-all"), [[20_100]]);
      assert.deepEqual(await count("token-two"), [[50]]);
      assert.deepEqual(await count("token-all"), [[20_100]]);
      // A plan made under one grant and run under another: the lists folded into it are the first grant's, and the guard
      // makes it see no row. Keelson never keeps a plan past its job; this is what happens if something ever does.
      const run = async (token: string, text: string) => {
        await a.simple("BEGIN");
        try {
          await a.simple(`SET LOCAL ROLE "${role}"`);
          await a.simple("SET LOCAL plan_cache_mode = force_generic_plan");
          await a.query("SELECT keelson_api.enter($1, 5000)", [token]);
          return (await a.query(text)).rows;
        } finally {
          await a.simple("ROLLBACK");
        }
      };
      assert.deepEqual(await run("token-all", "PREPARE keelson_reused AS SELECT count(*) FROM keelson.findings"), []);
      assert.deepEqual(await run("token-all", "EXECUTE keelson_reused"), [[20_100]]);
      assert.deepEqual(await run("token-two", "EXECUTE keelson_reused"), [[0]]);
      assert.deepEqual(await run("token-two", "EXECUTE keelson_reused"), [[0]]);
      // A plan made before the grant is entered folds no scope at all, and sees no row once the grant is entered.
      await a.simple("BEGIN");
      try {
        await a.simple(`SET LOCAL ROLE "${role}"`);
        await a.simple("SET LOCAL plan_cache_mode = force_generic_plan");
        await a.simple("PREPARE keelson_early AS SELECT count(*) FROM keelson.findings");
        assert.deepEqual((await a.query("EXECUTE keelson_early")).rows, [[0]]);
        await a.query("SELECT keelson_api.enter($1, 5000)", ["token-all"]);
        assert.deepEqual((await a.query("EXECUTE keelson_early")).rows, [[0]]);
      } finally {
        await a.simple("ROLLBACK");
      }
      await a.simple("DEALLOCATE ALL");
      // Prepared again under the second grant, the same statement answers for it.
      assert.deepEqual(await run("token-two", "PREPARE keelson_again AS SELECT count(*) FROM keelson.findings"), []);
      assert.deepEqual(await run("token-two", "EXECUTE keelson_again"), [[50]]);
      await a.simple("DEALLOCATE ALL");
      for (const token of ["token-all", "token-two"]) await a.query("DELETE FROM keelson_private.scope_grants WHERE token_hash = $1::bytea", [sha(token)]);
    } finally {
      await a.close();
    }
  });

  test("no SQL widens the folded scope: a narrowed set, a join to another account, OR true, and the scope's functions", async () => {
    const count = async (text: string, scope: QueryScope) => (await sql(engine, text, scope)).rows[0][0];
    // aws-1 and cf-2 but not cf-1, which sorts between them, across two entities.
    const ends = scopeOf([E1, E2], ["aws-1", "cf-2"]);
    assert.equal(await count("SELECT count(*) FROM findings", ends), 20_050);
    assert.equal(await count("SELECT count(*) FROM findings WHERE account_id = 'cf-1'", ends), 0);
    assert.equal(await count("SELECT count(DISTINCT account_id) FROM findings", ends), 2);
    // Two entities' scope sees exactly their rows, and one entity none of the other's.
    assert.equal(await count("SELECT count(*) FROM findings", all), 20_100);
    assert.equal(await count("SELECT count(*) FROM findings WHERE entity_id <> 2", two), 0);
    // A self-join to an account outside the scope, and a condition that is always true, add nothing.
    assert.equal(await count("SELECT count(*) FROM findings a JOIN findings b ON b.account_id = 'cf-2' AND b.fingerprint = a.fingerprint", one), 0);
    assert.equal(await count("SELECT count(*) FROM findings b WHERE b.account_id = 'cf-2'", one), 0);
    assert.equal(await count("SELECT count(*) FROM findings WHERE account_id = 'cf-2' OR true", one), 20_050);
    assert.equal(await count("SELECT count(*) FROM findings WHERE account_id >= '' OR entity_id = 2 OR true", cf1), 50);
    // The scope's functions and grants are out of reach.
    for (const text of [
      "SELECT keelson_private.scope_accounts_fold()",
      "SELECT keelson_private.scope_hash()",
      "SELECT count(*) FROM keelson_private.scope_grants",
    ]) {
      const f = await failure(engine, text, one);
      assert.match(f.message, /permission denied|can't read that/i, `${text}: ${f.message}`);
    }
  });

  test("grants are deleted after each query", async () => {
    await sql(engine, "SELECT 1", one);
    const su = await superConnection(t.database);
    try {
      await until(async () => (await su.query("SELECT count(*) FROM keelson_private.scope_grants")).rows[0][0] === 0, 5000, "the grants to go");
    } finally {
      await su.close();
    }
  });

  test("an account being moved, or stored under another entity, makes the scope wait", async () => {
    const su = await superConnection(t.database);
    try {
      await su.query("UPDATE keelson_private.accounts SET moving_from = 2 WHERE account_id = 'cf-1'");
      await assert.rejects(sql(engine, "SELECT 1", one), (e: unknown) => e instanceof DataUnavailable && e.message === MSG.moving && e.outcome === "moving");
      await assert.rejects(sql(engine, "SELECT 1", two), { message: MSG.moving });
      await su.query("UPDATE keelson_private.accounts SET moving_from = NULL WHERE account_id = 'cf-1'");
      await assert.rejects(sql(engine, "SELECT 1", scopeOf([{ entityId: 2, accounts: ["cf-1", "cf-2"] }])), { message: MSG.moving });
      await assert.rejects(sql(engine, "SELECT 1", scopeOf([{ entityId: 1, accounts: ["cf-1"] }])), { message: MSG.moving });
      // A new account the data store hasn't placed yet is behind, not moving.
      const r = await sql(engine, "SELECT 1", scopeOf([{ entityId: 1, accounts: ["aws-1", "cf-1", "new-1"] }]));
      assert.equal(r.end.projected.length, 2);
    } finally {
      await su.close();
    }
  });

  test("an export writes a CSV with a BOM and a header, cut at the export row limit", async () => {
    const dir = await mkdtemp(join(tmpdir(), "keelson-pg-export-"));
    try {
      const file = join(dir, "out.csv");
      const out = await engine.exportCsv(
        job("SELECT fingerprint, '=1+1' AS f, true AS b FROM findings ORDER BY fingerprint", two, { exportFile: file, timeoutMs: 10_000, maxBytes: 256 * MIB }),
        new AbortController().signal,
      );
      assert.equal(out.file, file);
      assert.equal(out.end.truncated, "rows");
      assert.equal(out.end.rowCount, 45);
      const text = await readFile(file, "utf8");
      const lines = text.split("\r\n");
      assert.equal(lines[0], '\ufeff"fingerprint","f","b"');
      assert.equal(lines[1], `"cf-2-0","'=1+1","true"`);
      assert.equal(lines.length, 47);
      const small = await engine.exportCsv(
        job("SELECT fingerprint FROM findings LIMIT 10", cf1, { exportFile: file, maxBytes: 256 * MIB }),
        new AbortController().signal,
      );
      assert.equal(small.end.truncated, false);
      assert.equal(small.end.rowCount, 10);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("an export of wide rows fetches few at a time, so the main process never holds a batch of them", async () => {
    const dir = await mkdtemp(join(tmpdir(), "keelson-pg-export-"));
    const file = join(dir, "wide.csv");
    // What the process holds, not what it has yet to collect: measured after a full collection.
    setFlagsFromString("--expose-gc");
    const gc = runInNewContext("gc") as () => void;
    const used = () => {
      gc();
      const m = process.memoryUsage();
      return m.heapUsed + m.external + m.arrayBuffers;
    };
    let peak = 0;
    const sampler = setInterval(() => {
      peak = Math.max(peak, used());
    }, 10);
    try {
      const base = used();
      peak = base;
      // 45 rows (the export's row limit) of 4 MB each: 180 MB in all, which one fetch of 1,000 rows held at once.
      const out = await engine.exportCsv(
        job("SELECT g, format('%4000000s', g::text) AS q FROM generate_series(1, 60) g", one, { exportFile: file, timeoutMs: 60_000, maxBytes: 256 * MIB }),
        new AbortController().signal,
      );
      clearInterval(sampler);
      assert.equal(out.end.error, null);
      assert.equal(out.end.rowCount, 45);
      assert.equal(out.end.truncated, "rows");
      assert.ok(peak - base < 64 * MIB, `the export took ${Math.round((peak - base) / MIB)} MB`);
      const text = await readFile(file, "utf8");
      const lines = text.split("\r\n");
      assert.equal(lines.length, 47);
      assert.equal(lines[45].length, 4_000_000 + '"45",""'.length);
    } finally {
      clearInterval(sampler);
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("queries keep working through a full build and its swap; keelson_old is dropped once an export no longer holds it", async () => {
    const before = await sql(engine, "SELECT count(*) FROM findings", two);
    assert.equal(before.rows[0][0], 50);
    // An export of the current generation that holds its tables until the test lets it go: each row waits for a lock.
    const su = await superConnection(t.database);
    const dir = await mkdtemp(join(tmpdir(), "keelson-pg-export-"));
    await su.query("SELECT pg_advisory_lock(77)");
    const exporting = engine.exportCsv(
      // The query roles' lock_timeout (5 s) would end the wait, and the export with it, while a slow build still runs: the
      // qual, evaluated before each row's lock, turns it off for this transaction.
      job("SELECT fingerprint, pg_advisory_lock_shared(77)::text AS l FROM findings WHERE set_config('lock_timeout', '0', true) IS NOT NULL", two, {
        exportFile: join(dir, "held.csv"),
        // Long enough to outlast a build of 20,000 rows on a busy machine: a timeout would end the export and free keelson_old early.
        timeoutMs: 240_000,
        maxBytes: 256 * MIB,
      }),
      new AbortController().signal,
    );
    exporting.catch(() => {});
    await until(
      async () =>
        (
          await su.query("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'keelson-query' AND wait_event_type = 'Lock' AND datname = $1", [
            t.database,
          ])
        ).rows[0][0] === 1,
      10_000,
      "the export to wait",
    );
    let swapped = false;
    const building = (async () => {
      await load(sink, 2, { findings: { "aws-1": 20_000, "cf-1": 50, "cf-2": 70 }, extra: "-g2" });
      swapped = true;
    })();
    // Meanwhile, queries answer from generation 1.
    while (!swapped) {
      const r = await sql(engine, "SELECT count(*) FROM findings", two);
      if (!swapped) assert.ok(r.rows[0][0] === 50 || r.end.generation === 2);
      await new Promise((r) => setTimeout(r, 20));
    }
    await building;
    engine.reopen(2, null);
    const after = await sql(engine, "SELECT count(*) FROM findings", two);
    assert.equal(after.rows[0][0], 70);
    assert.equal(after.end.generation, 2);
    try {
      const old = async () => (await su.query("SELECT to_regnamespace('keelson_old') IS NOT NULL")).rows[0][0] === true;
      assert.equal(await old(), true);
      await new Promise((r) => setTimeout(r, 1500));
      assert.equal(await old(), true, "keelson_old is kept while an export holds it");
      await su.query("SELECT pg_advisory_unlock(77)");
      // The export read the generation it started on to its end.
      const done = await exporting;
      assert.deepEqual([done.end.error, done.end.rowCount, done.end.generation], [null, 45, 1]);
      await until(async () => !(await old()), 20_000, "keelson_old to be dropped");
      const gens = await su.query("SELECT DISTINCT generation FROM keelson_private.accounts UNION SELECT generation FROM keelson_private.sentinel");
      assert.deepEqual(gens.rows, [[2]]);
    } finally {
      await su.close().catch(() => {});
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("a partial rebuild swaps its tables in, keeps the others, and queries go on", async () => {
    let swapped = false;
    const building = (async () => {
      await load(sink, 3, { full: false, findings: { "aws-1": 5, "cf-1": 5, "cf-2": 5 }, extra: "-g3" });
      swapped = true;
    })();
    while (!swapped) {
      const r = await sql(engine, "SELECT count(*) FROM findings", two);
      assert.ok(r.end.error === null);
      await new Promise((r) => setTimeout(r, 20));
    }
    await building;
    engine.reopen(3, null);
    const r = await sql(engine, "SELECT count(*) FROM findings", two);
    assert.deepEqual([r.rows[0][0], r.end.generation], [5, 3]);
    assert.deepEqual(r.end.projected.length, 1);
    const kept = await sql(engine, "SELECT count(*) FROM entities", two);
    assert.equal(kept.rows[0][0], 1);
    const status = await sql(engine, "SELECT count(*) FROM findings", one);
    assert.equal(status.end.status.length, 1);
    const su = await superConnection(t.database);
    try {
      assert.deepEqual((await su.query("SELECT DISTINCT generation FROM keelson_private.shapes")).rows, [[3]]);
      assert.equal((await su.query("SELECT count(*) FROM keelson_private.shapes")).rows[0][0], TABLES.length);
      assert.equal((await su.query("SELECT to_regnamespace('keelson_next') IS NULL")).rows[0][0], true);
      await until(async () => (await su.query("SELECT to_regnamespace('keelson_old') IS NULL")).rows[0][0] === true, 20_000, "keelson_old to go");
    } finally {
      await su.close();
    }
    const c = await PgConnection.connect(t.owner);
    try {
      const check = await checkRelations(c, {
        names: pgNames(t.owner, t.prefix),
        schema: "keelson",
        tables: TABLES.map((d) => ({ def: d, shape: shapeOf(d) })),
        unlogged: true,
      });
      assert.deepEqual(check.problems, []);
    } finally {
      await c.close();
    }
  });

  test("an emptied sentinel (a crash of unlogged tables) makes queries wait and the writer build in full", async () => {
    const su = await superConnection(t.database);
    try {
      await su.query("DELETE FROM keelson_private.sentinel");
    } finally {
      await su.close();
    }
    await assert.rejects(sql(engine, "SELECT 1", one), { message: MSG.preparing });
    const state = await sink.open();
    assert.equal(state.generation, null);
    await load(sink, 4);
    engine.reopen(4, null);
    const r = await sql(engine, "SELECT count(*) FROM findings", two);
    assert.deepEqual([r.rows[0][0], r.end.generation], [10, 4]);
    assert.equal((await sink.open()).generation, 4);
    assert.equal((await sink.open()).accounts.size, 3);
  });

  test("the sink's other members: deleteRange, statements, units, meta and sizes", async () => {
    const sizes = await sink.sizes();
    assert.ok(sizes.dataBytes > 0);
    assert.equal(sizes.walBytes, null);
    const deleted = await sink.tx((w) => w.deleteRange(1, "cf-1", "findings", ["cf-1-4"], ["cf-1-6"]));
    assert.equal(deleted, 2);
    const left = await sink.all<{ n: number }>(1, { sqlite: "", postgres: "SELECT count(*) AS n FROM {findings} WHERE account_id = $1" }, ["cf-1"]);
    assert.deepEqual(left, [{ n: 18 }]);
    // By key, in one statement: rows that aren't there, another account's and quotes in a value delete nothing.
    const byKey = await sink.tx((w) =>
      w.deleteIn(1, "cf-1", "findings", ["fingerprint"], [["cf-1-1"], ["cf-1-2"], ["cf-1-4"], ['cf-1-"9\\'], ["cf-2-1"], ["cf-1-1"]]),
    );
    assert.equal(byKey, 3);
    const all = await sink.tx((w) => w.deleteRange(1, "cf-1", "findings", null, null));
    assert.equal(all, 15);
    await sink.tx(async (w) => {
      await w.putUnits(
        "cf-1",
        new Map([
          ["img:a", "s1"],
          ["img:b", "s2"],
        ]),
      );
      await w.putUnits("cf-1", new Map([["img:a", null]]));
      assert.deepEqual([...(await w.units("cf-1"))], [["img:b", "s2"]]);
      await w.setMeta({ k: "v", gone: null });
      assert.equal(await w.run(null, { sqlite: "", postgres: "UPDATE {checks} SET title = $1" }, ["T"]), 2);
    });
    assert.equal((await sink.open()).meta.k, "v");
    await assert.rejects(
      sink.tx((w) => w.insert(1, "nobody", "findings", [rowOf(def("findings"), 1)])),
      /hasn't placed/,
    );
  });

  test("a writer that reconnects to emptied tables stops writing until it opens the store again", async () => {
    const generation = (await sink.open()).generation;
    assert.ok(generation !== null);
    const su = await superConnection(t.database);
    try {
      // As a restart of the server would: the writer's connection ends, and the unlogged tables come back empty.
      const ended = await su.query(
        "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND application_name = 'keelson-writer') x",
        [t.database],
      );
      assert.equal(ended.rows[0][0], 1);
      await su.query("DELETE FROM keelson_private.sentinel");
    } finally {
      await su.close();
    }
    const write = () => sink.tx((w) => w.setMeta({ after: "lost" }));
    // The first call may meet the old connection's end; from the reconnect on, every call is refused.
    await assert.rejects(write());
    await assert.rejects(write(), PgSinkLost);
    await assert.rejects(write(), PgSinkLost);
    const state = await sink.open();
    assert.equal(state.generation, null);
    assert.equal(state.meta.after, undefined);
    await load(sink, 5);
    engine.reopen(5, null);
    const r = await sql(engine, "SELECT count(*) FROM findings", two);
    assert.deepEqual([r.rows[0][0], r.end.generation], [10, 5]);
  });
});

describe("on PostgreSQL, the owner and the roles", { skip: PG_SKIP }, () => {
  test("a role Keelson didn't make is never taken over, and checkRoles refuses a role with more than it should have", async () => {
    const t = (await pgSandbox()) as PgTarget;
    const su = await superConnection(t.database);
    try {
      const names = pgNames(t.owner, t.prefix);
      await su.simple(`CREATE ROLE "${names.reader}" NOLOGIN`);
      const c = await PgConnection.connect(t.owner);
      try {
        await assert.rejects(ensureRoles(c, { names, connections: 1, exportTimeoutMs: 1000 }), {
          message: `The PostgreSQL role ${names.reader} already exists and isn't Keelson's. Set KEELSON_POSTGRES_ROLE_PREFIX to another name.`,
        });
        await su.simple(`DROP ROLE "${names.reader}"`);
        const passwords = await ensureRoles(c, { names, connections: 3, exportTimeoutMs: 1000 });
        assert.equal(passwords.length, 3);
        assert.ok(passwords.every((p) => /^[A-Za-z0-9_-]{43}$/.test(p)));
        // Fewer connections: the roles beyond them can't sign in any more.
        await ensureRoles(c, { names, connections: 2, exportTimeoutMs: 1000 });
        const login = await su.query("SELECT rolcanlogin, rolpassword IS NULL FROM pg_authid WHERE rolname = $1", [names.query(3)]);
        assert.deepEqual(login.rows, [[false, true]]);
        const verifier = await su.query("SELECT rolpassword FROM pg_authid WHERE rolname = $1", [names.query(1)]);
        assert.match(String(verifier.rows[0][0]), /^SCRAM-SHA-256\$/);
        // The base takes TEMP and CREATE on the database from PUBLIC, as the engine runs it after ensureRoles.
        for (const statement of baseSql(names, { unlogged: true })) await c.query(statement);
        assert.deepEqual((await checkRoles(c, { names, connections: 2, tempMb: 64 })).problems, []);
        await su.simple(`ALTER ROLE "${names.query(2)}" CREATEDB`);
        await su.simple(`GRANT pg_read_all_stats TO "${names.query(1)}"`);
        const bad = await checkRoles(c, { names, connections: 2, tempMb: 64 });
        assert.ok(bad.problems.some((p) => p.includes(`${names.query(2)} has CREATEDB`)));
        assert.ok(bad.problems.some((p) => p.includes(`${names.query(1)} must be a member of ${names.reader} alone`)));
        assert.ok(bad.problems.some((p) => p.includes("pg_read_all_stats")));
      } finally {
        await c.close();
      }
    } finally {
      await su.close();
      await t.drop();
    }
  });

  test("checkOwner refuses an owner without CREATEROLE or the database, and a database with an extension", async () => {
    const t = (await pgSandbox()) as PgTarget;
    const su = await superConnection(t.database);
    try {
      const names = pgNames(t.owner, t.prefix);
      await su.simple(`ALTER ROLE "${names.owner}" NOCREATEROLE`);
      const c = await PgConnection.connect(t.owner);
      try {
        const r = await checkOwner(c, { names, config: t.owner });
        assert.deepEqual(r.problems, [
          `Keelson's PostgreSQL role ${names.owner} needs CREATEROLE and must own the database ${names.database}. As an administrator, run: ALTER ROLE ${names.owner} CREATEROLE; ALTER DATABASE ${names.database} OWNER TO ${names.owner};`,
        ]);
        assert.deepEqual(r.warnings, []);
        const extension = await su.simple("CREATE EXTENSION IF NOT EXISTS pg_trgm").then(
          () => "pg_trgm",
          () =>
            su.simple('CREATE EXTENSION IF NOT EXISTS "uuid-ossp"').then(
              () => "uuid-ossp",
              () => null,
            ),
        );
        if (extension) {
          const e = await checkOwner(c, { names, config: t.owner });
          assert.ok(
            e.problems.includes(`The PostgreSQL database ${names.database} has the extension ${extension}. Give Keelson a database with no extensions.`),
          );
        }
      } finally {
        await c.close();
      }
      const asSuper = await superConnection(t.database);
      try {
        const r = await checkOwner(asSuper, { names: { ...names, owner: "postgres" }, config: { ...t.owner, sslmode: "require" } });
        assert.ok(r.warnings.includes("Keelson's PostgreSQL owner is a superuser. Give Keelson a role of its own with CREATEROLE."));
        assert.ok(r.warnings.includes("The connection to PostgreSQL is encrypted, but its certificate isn't checked. Use sslmode=verify-full."));
      } finally {
        await asSuper.close();
      }
    } finally {
      await su.close();
      await t.drop();
    }
  });

  test("a store of an older layout, with its old policies, is emptied at start and built again with today's", async () => {
    const t = (await pgSandbox()) as PgTarget;
    const lines: string[] = [];
    let engine = new PostgresEngine({ config: dataConfig(t), log: (l) => lines.push(l) });
    let sink = pgSink({ owner: t.owner, rolePrefix: t.prefix, unlogged: true, hooks: hooks(), swapRetryMs: 200, dropRetryMs: 200 });
    const policies = async () => {
      const c = await PgConnection.connect(t.owner);
      try {
        return (
          await c.query(
            "SELECT tablename::text, pg_catalog.pg_get_expr(p.polqual, p.polrelid) FROM pg_catalog.pg_policies x JOIN pg_catalog.pg_policy p ON p.polname = x.policyname AND p.polrelid = (x.schemaname || '.' || x.tablename)::regclass WHERE x.schemaname = 'keelson' ORDER BY 1",
          )
        ).rows.map((r) => [String(r[0]), String(r[1])]);
      } finally {
        await c.close();
      }
    };
    try {
      await engine.start();
      await sink.open();
      await load(sink, 1);
      engine.reopen(1, null);
      await engine.close();
      await sink.close();
      // As a store made before the scope was folded into plans: layout 1, and the policy read in a scalar subquery.
      const c = await PgConnection.connect(t.owner);
      try {
        await c.query("UPDATE keelson_private.state SET layout = 1 WHERE id = 1");
        await c.query(
          "ALTER POLICY in_scope ON keelson.findings USING (account_id = ANY ((SELECT keelson_private.scope_accounts())::text[]) AND entity_id = ANY ((SELECT keelson_private.scope_entities())::bigint[]))",
        );
      } finally {
        await c.close();
      }
      engine = new PostgresEngine({ config: dataConfig(t), log: (l) => lines.push(l) });
      await engine.start();
      assert.ok(lines.includes("data postgres layout 1 replaced by 2"), lines.join("\n"));
      assert.deepEqual(await policies(), []);
      sink = pgSink({ owner: t.owner, rolePrefix: t.prefix, unlogged: true, hooks: hooks(), swapRetryMs: 200, dropRetryMs: 200 });
      assert.equal((await sink.open()).generation, null);
      await load(sink, 2);
      engine.reopen(2, null);
      const found = await policies();
      assert.ok(found.length > 0);
      for (const [table, text] of found) assert.equal(text, policyText(def(table)), table);
      assert.equal((await sql(engine, "SELECT count(*) FROM findings", scopeOf([E2]))).rows[0][0], 10);
    } finally {
      await engine.close();
      await sink.close();
      await t.drop();
    }
  });

  test("a second Keelson on the same database is refused while the first holds the lock", async () => {
    const t = (await pgSandbox()) as PgTarget;
    const first = new PostgresEngine({ config: dataConfig(t), log: () => {} });
    const second = new PostgresEngine({ config: dataConfig(t), log: () => {} });
    try {
      await first.start();
      assert.equal(first.report().failed, null);
      const started = second.start();
      started.catch(() => {});
      await until(() => second.report().failed !== null, 10_000, "the second engine to fail");
      assert.equal(second.report().failed, `Another Keelson is using the PostgreSQL database ${t.database}. Give each Keelson a database of its own.`);
      await assert.rejects(second.run(job("SELECT 1", scopeOf([])), new AbortController().signal), { message: MSG.unreachable });
      await second.close();
      await assert.rejects(started, { message: MSG.stopping });
    } finally {
      await second.close();
      await first.close();
      await t.drop();
    }
  });

  test("close() while a start is under way leaves no connection and no lock behind", async () => {
    const t = (await pgSandbox()) as PgTarget;
    const su = await superConnection(t.database);
    try {
      const open = async () =>
        Number(
          (await su.query("SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND application_name IN ('keelson-owner', 'keelson-query')", [t.database]))
            .rows[0][0],
        );
      for (const delay of [0, 2, 5, 10, 20, 40, 80, 160]) {
        const engine = new PostgresEngine({ config: dataConfig(t), log: () => {} });
        let closing = false;
        const started = engine.start();
        const outcome = started.then(
          () => (closing ? "resolved after close() began" : "resolved"),
          (e: unknown) => (e instanceof Error ? e.message : String(e)),
        );
        await new Promise((r) => setTimeout(r, delay));
        closing = true;
        await engine.close();
        // A start either finished before close() or is stopped by it; it never finishes after.
        const how = await outcome;
        if (delay === 0) assert.equal(how, MSG.stopping);
        else assert.ok(how === MSG.stopping || how === "resolved", `closed after ${delay} ms: ${how}`);
        await until(async () => (await open()) === 0, 5000, `no connection left after ${delay} ms`).catch(async (e: unknown) => {
          const left = await su.query("SELECT application_name, state, query FROM pg_stat_activity WHERE datname = $1", [t.database]);
          throw new Error(`${e instanceof Error ? e.message : String(e)}: ${JSON.stringify(left.rows)}`);
        });
      }
      // The lock went with the control connection: another engine starts.
      const next = new PostgresEngine({ config: dataConfig(t), log: () => {} });
      try {
        await next.start();
        assert.equal(next.report().failed, null);
      } finally {
        await next.close();
      }
    } finally {
      await su.close();
      await t.drop();
    }
  });

  test("a role problem or a self-test that fails on a recheck refuses queries until a check passes", async () => {
    const t = (await pgSandbox()) as PgTarget;
    const engine = new PostgresEngine({ config: dataConfig(t), log: () => {}, testing: { denyList: false } });
    const sink = pgSink({ owner: t.owner, rolePrefix: t.prefix, unlogged: true, hooks: hooks(), dropRetryMs: 200 });
    const su = await superConnection(t.database);
    const names = pgNames(t.owner, t.prefix);
    try {
      await engine.start();
      await sink.open();
      await load(sink, 1);
      engine.reopen(1, null);
      const one = scopeOf([E1]);
      const titles = async () => (await sql(engine, "SELECT DISTINCT title FROM findings WHERE title LIKE 'other%'", one)).rows;
      assert.deepEqual(await titles(), []);
      // A query role that gained BYPASSRLS since start would read every entity's rows.
      await su.simple(`ALTER ROLE "${names.query(1)}" BYPASSRLS; ALTER ROLE "${names.query(2)}" BYPASSRLS`);
      await assert.rejects(engine.recheck(), /BYPASSRLS/);
      assert.match(engine.report().failed ?? "", new RegExp(`${names.query(1)} has BYPASSRLS`));
      assert.equal(engine.hardened, null);
      await assert.rejects(titles(), (e: unknown) => e instanceof DataUnavailable && e.message === MSG.unreachable);
      await assert.rejects(engine.exportCsv(job("SELECT 1", one, { exportFile: join(tmpdir(), "never.csv") }), new AbortController().signal), {
        message: MSG.unreachable,
      });
      await su.simple(`ALTER ROLE "${names.query(1)}" NOBYPASSRLS; ALTER ROLE "${names.query(2)}" NOBYPASSRLS`);
      await engine.recheck();
      assert.equal(engine.report().failed, null);
      assert.equal(engine.hardened, false);
      assert.deepEqual(await titles(), []);
      // The self-test can't read keelson.findings: refused too.
      await su.simple(`REVOKE USAGE ON SCHEMA keelson FROM "${names.reader}"`);
      await assert.rejects(engine.recheck(), /keelson/);
      assert.match(engine.report().failed ?? "", /keelson/);
      await assert.rejects(titles(), { message: MSG.unreachable });
      await su.simple(`GRANT USAGE ON SCHEMA keelson TO "${names.reader}"`);
      await engine.recheck();
      assert.deepEqual(await titles(), []);
    } finally {
      await su.close();
      await engine.close();
      await sink.close();
      await t.drop();
    }
  });

  test("text keys and ORDER BY are in byte order on a database whose locale sorts otherwise", async () => {
    const t = (await pgSandbox({ icu: true })) as PgTarget;
    const engine = new PostgresEngine({ config: dataConfig(t), log: () => {}, testing: { denyList: false } });
    const sink = pgSink({ owner: t.owner, rolePrefix: t.prefix, unlogged: true, hooks: hooks(), dropRetryMs: 200 });
    const su = await superConnection(t.database);
    try {
      // The database itself sorts "apple" before "Banana".
      assert.deepEqual((await su.query("SELECT 'apple' < 'Banana'")).rows, [[true]]);
      await engine.start();
      await sink.open();
      const findings = (keys: string[], title: string) => keys.map((k, i) => rowOf(def("findings"), i, { fingerprint: k, title }));
      await sink.beginBuild({ full: true, groups: GROUPS, generation: 1 });
      await sink.tx(async (w) => {
        await w.putAccount({
          accountId: "cf-1",
          entityId: 1,
          platform: "cloudflare",
          movingFrom: null,
          scanId: 1,
          seq: 1,
          projectedAt: "2026-02-03T04:05:06.789Z",
          historyDay: null,
          historyScanId: null,
          historyFilled: false,
        });
        await w.insert(1, "cf-1", "findings", findings(["Banana", "apple", "cherry"], "old"));
      });
      await sink.finishBuild({ layout: "1" });
      engine.reopen(1, null);
      // The writer replaces the rows in steps cut in byte order: (, apple], then (apple, ].
      const first = await sink.tx(async (w) => {
        const n = await w.deleteRange(1, "cf-1", "findings", null, ["apple"]);
        await w.insert(1, "cf-1", "findings", findings(["Banana", "apple"], "new"));
        return n;
      });
      assert.equal(first, 2);
      const second = await sink.tx(async (w) => {
        const n = await w.deleteRange(1, "cf-1", "findings", ["apple"], null);
        await w.insert(1, "cf-1", "findings", findings(["cherry"], "new"));
        return n;
      });
      assert.equal(second, 1);
      const r = await sql(engine, "SELECT fingerprint, title FROM findings ORDER BY fingerprint", scopeOf([{ entityId: 1, accounts: ["cf-1"] }]));
      assert.deepEqual(r.rows, [
        ["Banana", "new"],
        ["apple", "new"],
        ["cherry", "new"],
      ]);
      // Addresses and ranges are cut in the same text order, never PostgreSQL's own order of inet and cidr: in text
      // "100.0.0.1" comes before "20.0.0.1", and "10.0.0.0/8" after "1.0.0.0/8".
      const addresses = (ips: string[]) => ips.map((ip, i) => rowOf(def("public_addresses"), i, { ip }));
      await sink.tx((w) => w.insert(1, "cf-1", "public_addresses", addresses(["3.0.0.1", "9.0.0.1", "20.0.0.1", "100.0.0.1"])));
      const cut = await sink.tx((w) => w.deleteRange(1, "cf-1", "public_addresses", null, ["20.0.0.1"]));
      assert.equal(cut, 2);
      const kept = await sink.all<{ ip: string }>(
        1,
        { sqlite: "", postgres: "SELECT abbrev(ip) AS ip FROM {public_addresses} WHERE account_id = $1 ORDER BY 1" },
        ["cf-1"],
      );
      assert.deepEqual(
        kept.map((r) => r.ip),
        ["3.0.0.1", "9.0.0.1"],
      );
      assert.equal(await sink.tx((w) => w.deleteRange(1, "cf-1", "public_addresses", ["20.0.0.1"], null)), 2);
      // An IPv4-compatible IPv6 address is cut by its canonical text ("::a:b"), not PostgreSQL's ("::0.10.0.11"), and
      // reads back so: in canonical text "::1000:0" < "::2:0" < "::9:0" < "::a:b", in PostgreSQL's the other way round.
      await sink.tx((w) => w.insert(1, "cf-1", "public_addresses", addresses(["::a:b", "::9:0", "::2:0", "::1000:0"])));
      assert.equal(await sink.tx((w) => w.deleteRange(1, "cf-1", "public_addresses", null, ["::2:0"])), 2);
      const compatible = await sink.all<{ ip: string }>(1, { sqlite: "", postgres: "SELECT ip FROM {public_addresses} WHERE account_id = $1" }, ["cf-1"]);
      assert.deepEqual(compatible.map((r) => r.ip).sort(), ["::9:0", "::a:b"]);
      const step = await sink.all<{ ip: string }>(1, S.keyAt(def("public_addresses"), { after: false, unit: null }), ["cf-1", 0]);
      assert.deepEqual(
        step.map((r) => r.ip),
        ["::9:0"],
        "keyAt's first key is the first in canonical text",
      );
      assert.equal(await sink.tx((w) => w.deleteRange(1, "cf-1", "public_addresses", ["::2:0"], null)), 2);
      const ranges = (cidrs: string[]) => cidrs.map((cidr, i) => rowOf(def("lb_ranges"), i, { lb_key: "Global|lb", cidr }));
      await sink.tx((w) => w.insert(1, "cf-1", "lb_ranges", ranges(["1.0.0.0/8", "9.0.0.0/8", "10.0.0.0/8"])));
      assert.equal(await sink.tx((w) => w.deleteRange(1, "cf-1", "lb_ranges", ["Global|lb", "1.0.0.0/8"], ["Global|lb", "10.0.0.0/8"])), 1);
      const left = await sink.all<{ cidr: string }>(
        1,
        { sqlite: "", postgres: "SELECT cidr::text AS cidr FROM {lb_ranges} WHERE account_id = $1 ORDER BY 1" },
        ["cf-1"],
      );
      assert.deepEqual(
        left.map((r) => r.cidr),
        ["1.0.0.0/8", "9.0.0.0/8"],
      );
      // A text column of another collation is refused.
      const c = await PgConnection.connect(t.owner);
      try {
        const tables = TABLES.map((d) => ({ def: d, shape: shapeOf(d) }));
        const names = pgNames(t.owner, t.prefix);
        assert.deepEqual((await checkRelations(c, { names, schema: "keelson", tables, unlogged: true })).problems, []);
        await c.simple('ALTER TABLE keelson.findings ALTER COLUMN title TYPE text COLLATE "default"');
        const bad = await checkRelations(c, { names, schema: "keelson", tables, unlogged: true });
        assert.deepEqual(bad.problems, ["The column keelson.findings.title sorts by the collation default, not C."]);
      } finally {
        await c.close();
      }
    } finally {
      await su.close();
      await engine.close();
      await sink.close();
      await t.drop();
    }
  });

  test("a build being made answers what a resumed build reads of it, and keeps none of it once finished", async () => {
    const t = (await pgSandbox()) as PgTarget;
    const engine = new PostgresEngine({ config: dataConfig(t), log: () => {}, testing: { denyList: false } });
    const sink = pgSink({ owner: t.owner, rolePrefix: t.prefix, unlogged: true, hooks: hooks(), dropRetryMs: 200 });
    const su = await superConnection(t.database);
    try {
      await engine.start();
      await sink.open();
      await sink.beginBuild({ full: true, groups: GROUPS, generation: 3 });
      await sink.tx(async (w) => {
        await w.putAccount({
          accountId: "cf-1",
          entityId: 1,
          platform: "cloudflare",
          movingFrom: null,
          scanId: 4,
          seq: 2,
          projectedAt: "2026-02-03T04:05:06.789Z",
          historyDay: "2026-02-02",
          historyScanId: 3,
          historyFilled: true,
        });
        await w.setMeta({ "build:from": '{"triageMax":5}', "build:done:0": "1", "build:done:1": "1", "build:rows:findings": "12" });
      });
      // What #fullBuild reads when it resumes: the build's own meta and placement, by the generation being built.
      assert.deepEqual((await sink.all<{ key: string }>(null, S.BUILD_DONE, [])).map((r) => r.key).sort(), ["build:done:0", "build:done:1"]);
      assert.deepEqual(await sink.all(null, S.BUILD_ROWS, []), [{ key: "build:rows:findings", value: "12" }]);
      assert.deepEqual(await sink.all(null, S.BUILD_FROM, []), [{ value: '{"triageMax":5}' }]);
      const [placed] = await sink.all<Record<string, unknown>>(null, S.BUILD_ACCOUNTS, []);
      assert.equal(placed.account_id, "cf-1");
      assert.equal(String(placed.projected_at), "2026-02-03T04:05:06.789Z");
      assert.equal(String(placed.history_day), "2026-02-02");
      await sink.finishBuild({ layout: "1" });
      const kept = await su.query("SELECT key FROM keelson_private.meta WHERE key LIKE 'build:%'");
      assert.deepEqual(kept.rows, [], "a finished build keeps no resume marks");
    } finally {
      await su.close();
      await engine.close();
      await sink.close();
      await t.drop();
    }
  });
});

describe("on PostgreSQL, the self-test", { skip: PG_SKIP }, () => {
  test("the deny-list refuses every catalog that holds object IDs and every function that reads or looks one up", async () => {
    // Functions that take or return an ID and never look it up, or look it up only among objects PostgreSQL ships and
    // Keelson never makes (text search configurations, parsers and dictionaries): arithmetic and text on an ID the query
    // already has tells nothing new.
    const harmless = new Set([
      "int8",
      "max",
      "min",
      "hashoid",
      "hashoidextended",
      "hashoidvector",
      "hashoidvectorextended",
      "btoidcmp",
      "btoidvectorcmp",
      "oideq",
      "oidne",
      "oidlt",
      "oidle",
      "oidgt",
      "oidge",
      "oidlarger",
      "oidsmaller",
      "oidin",
      "oidout",
      "oidsend",
      // The same for the eight-byte ID (PostgreSQL 19 and later).
      "hashoid8",
      "hashoid8extended",
      "btoid8cmp",
      "oid8eq",
      "oid8ne",
      "oid8lt",
      "oid8le",
      "oid8gt",
      "oid8ge",
      "oid8larger",
      "oid8smaller",
      "oid8in",
      "oid8out",
      "oid8send",
      "nameconcatoid",
      "bit_in",
      "varbit_in",
      "bpcharin",
      "varcharin",
      "numeric_in",
      "interval_in",
      "time_in",
      "timetz_in",
      "timestamp_in",
      "timestamptz_in",
      "to_tsvector",
      "to_tsquery",
      "plainto_tsquery",
      "phraseto_tsquery",
      "websearch_to_tsquery",
      "json_to_tsvector",
      "jsonb_to_tsvector",
      "ts_headline",
      "ts_debug",
      "ts_lexize",
      "ts_parse",
      "ts_token_type",
      "get_current_ts_config",
    ]);
    // The ID types, aclitem (whose input turns a role's name into its ID), and every array of one of them: casting a name to
    // an array of a reg… type and that to oid[] reads the ID as the type itself would.
    const base = `ARRAY['oid', 'oidvector', 'regclass', 'regtype', 'regproc', 'regprocedure', 'regoper', 'regoperator',
      'regnamespace', 'regrole', 'regcollation', 'regconfig', 'regdictionary', 'aclitem', 'oid8']`;
    const su = await superConnection();
    try {
      const arrays = await su.query(
        `SELECT a.typname FROM pg_type a JOIN pg_type e ON e.oid = a.typelem AND a.typarray = 0
          WHERE a.typnamespace = 'pg_catalog'::regnamespace AND e.typname = ANY (${base}) ORDER BY 1`,
      );
      const arrayNames = arrays.rows.map(([name]) => String(name));
      assert.ok(arrayNames.includes("_oid") && arrayNames.includes("_regclass") && arrayNames.includes("_aclitem"), arrayNames.join());
      const ids = `ARRAY[${[...base.slice("ARRAY[".length, -1).split(","), ...arrayNames.map((n) => `'${n}'`)].join(",")}]`;
      const relations = await su.query(
        `SELECT DISTINCT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 JOIN pg_type t ON t.oid = a.atttypid
          WHERE n.nspname IN ('pg_catalog', 'information_schema') AND c.relkind IN ('r', 'v', 'm') AND t.typname = ANY (${ids})`,
      );
      const types = await su.query(`SELECT typname FROM pg_type WHERE typnamespace = 'pg_catalog'::regnamespace AND typname = ANY (${ids})`);
      const functions = await su.query(
        `SELECT DISTINCT p.proname FROM pg_proc p
          WHERE p.pronamespace IN ('pg_catalog'::regnamespace, 'information_schema'::regnamespace)
            AND has_function_privilege('public', p.oid, 'EXECUTE')
            AND NOT ('internal'::regtype = ANY (p.proargtypes::oid[]))
            AND EXISTS (SELECT 1 FROM pg_type t WHERE t.typname = ANY (${ids})
                         AND (t.oid = p.prorettype OR t.oid = ANY (p.proargtypes::oid[]) OR t.oid = ANY (coalesce(p.proallargtypes, '{}'))))`,
      );
      // information_schema's views that write an ID into a text column (nameconcatoid(), an oid cast to text), and every
      // view built on one of them: their columns are text, so the column types above don't show them.
      const textual = await su.query(
        `WITH RECURSIVE leak AS (
           SELECT c.oid, c.relname FROM pg_class c
            WHERE c.relnamespace = 'information_schema'::regnamespace AND c.relkind = 'v'
              AND pg_get_viewdef(c.oid) ~ 'nameconcatoid|\\moid\\)?::(text|character varying|information_schema\\.)'
           UNION
           SELECT v.oid, v.relname FROM leak l
             JOIN pg_depend d ON d.refobjid = l.oid AND d.classid = 'pg_rewrite'::regclass
             JOIN pg_rewrite w ON w.oid = d.objid JOIN pg_class v ON v.oid = w.ev_class
            WHERE v.oid <> l.oid AND v.relkind = 'v')
         SELECT DISTINCT 'information_schema.' || relname FROM leak`,
      );
      assert.ok(textual.rows.length >= 10, "information_schema's views answered");
      relations.rows.push(...textual.rows);
      // Functions that take a type's or a schema's name as text, which the deny-list can't see as a type (pg_input_error_info()
      // tells whether keelson_next.findings exists, so whether a build is running). pg_input_is_valid() names no argument,
      // and is refused by name below.
      const byName = await su.query(
        `SELECT DISTINCT p.proname FROM pg_proc p
          WHERE p.pronamespace = 'pg_catalog'::regnamespace AND has_function_privilege('public', p.oid, 'EXECUTE')
            AND EXISTS (SELECT 1 FROM unnest(p.proargnames, coalesce(p.proargmodes, array_fill('i'::"char", ARRAY[coalesce(cardinality(p.proargnames), 0)]))) a (n, m)
                         WHERE a.m IN ('i', 'b', 'v') AND a.n IN ('type_name', 'schema'))`,
      );
      assert.ok(
        byName.rows.some(([name]) => name === "pg_input_error_info"),
        "pg_input_error_info() names its type",
      );
      functions.rows.push(...byName.rows, ["pg_input_is_valid"]);
      assert.ok(relations.rows.length > 50 && functions.rows.length > 100, "the catalog answered");
      const open: string[] = [];
      for (const [name] of relations.rows) if (!denied(`SELECT * FROM ${name}`)) open.push(String(name));
      // oid8 arrived in PostgreSQL 19.
      const version = Number((await su.query("SHOW server_version_num")).rows[0]?.[0]);
      assert.equal(types.rows.length, 14 + (version >= 190000 ? 1 : 0) + arrayNames.length, "every ID type and its array answered");
      for (const [name] of types.rows) if (!denied(`SELECT CAST(1 AS ${name})`)) open.push(String(name));
      for (const [name] of functions.rows) if (!harmless.has(String(name)) && !denied(`SELECT ${name}(1)`)) open.push(`${name}()`);
      assert.deepEqual(open, []);
    } finally {
      await su.close();
    }
  });

  test("closes its connection when its first question fails", async () => {
    const t = (await pgSandbox()) as PgTarget;
    const su = await superConnection(t.database);
    try {
      const c = await PgConnection.connect(t.owner);
      // An aborted transaction refuses every statement, the first included.
      await c.simple("BEGIN").catch(() => {});
      await c.query("SELECT 1/0").catch(() => {});
      await assert.rejects(selfTest(c));
      await until(
        async () => (await su.query("SELECT count(*) FROM pg_stat_activity WHERE pid = $1", [String(c.pid)])).rows[0][0] === 0,
        5000,
        "the connection to close",
      );
    } finally {
      await su.close();
      await t.drop();
    }
  });

  test("not hardened: every probe leaks, limited users get no SQL, and recheck after the hardening script says hardened", async () => {
    const t = (await pgSandbox({ connections: 1 })) as PgTarget;
    const engine = new PostgresEngine({ config: dataConfig(t, { connections: 1, tempQuotaBytes: 64 * MIB }), log: () => {} });
    try {
      await engine.start();
      assert.equal(engine.hardened, false);
      const report = engine.report();
      assert.deepEqual(report.postgres?.leaks, [...PROBES]);
      assert.equal(report.postgres?.hardened, false);
      assert.ok(report.warnings.includes(NOT_HARDENED));
      const script = report.postgres?.hardeningSql ?? "";
      assert.equal(script, hardeningSql({ names: pgNames(t.owner, t.prefix), connections: 1, tempMb: 64 }));
      assert.ok(report.postgres?.checkedAt);
      assert.deepEqual(report.postgres?.roles, [`${t.prefix}_reader`, `${t.prefix}_query_1`]);
      const su = await superConnection(t.database);
      try {
        await su.simple(script);
      } finally {
        await su.close();
      }
      await engine.recheck();
      assert.equal(engine.hardened, true);
      const after = engine.report();
      assert.deepEqual(after.postgres?.leaks, []);
      assert.equal(after.postgres?.hardeningSql, null);
      assert.deepEqual(after.warnings, []);
      assert.equal(after.failed, null);
    } finally {
      await engine.close();
      await t.drop();
    }
  });

  test("hardened, with more query roles than the script gave settings: the warning comes with the script to run", async () => {
    const t = (await pgSandbox({ hardened: true, connections: 1, tempMb: 64 })) as PgTarget;
    const engine = new PostgresEngine({ config: dataConfig(t, { connections: 3, tempQuotaBytes: 64 * MIB }), log: () => {} });
    try {
      await engine.start();
      const report = engine.report();
      assert.equal(report.postgres?.hardened, true);
      const names = pgNames(t.owner, t.prefix);
      assert.deepEqual(
        report.warnings.map((w) => w.split(" are missing")[0]),
        [`PostgreSQL's settings for ${names.query(2)}`, `PostgreSQL's settings for ${names.query(3)}`],
      );
      const script = report.postgres?.hardeningSql ?? "";
      assert.equal(script, hardeningSql({ names, connections: 3, tempMb: 64 }));
      const su = await superConnection(t.database);
      try {
        await su.simple(script);
      } finally {
        await su.close();
      }
      await engine.recheck();
      assert.deepEqual(engine.report().warnings, []);
      assert.equal(engine.report().postgres?.hardeningSql, null);
    } finally {
      await engine.close();
      await t.drop();
    }
  });

  test("hardened: every probe is refused, temporary space is capped, the log keeps no statements, and the deny-list answers first", async () => {
    const t = (await pgSandbox({ hardened: true, connections: 1, tempMb: 1 })) as PgTarget;
    const engine = new PostgresEngine({ config: dataConfig(t, { connections: 1, tempQuotaBytes: 1 * MIB }), log: () => {} });
    const sink = pgSink({ owner: t.owner, rolePrefix: t.prefix, unlogged: false, hooks: hooks(), dropRetryMs: 200 });
    try {
      await engine.start();
      assert.equal(engine.hardened, true);
      assert.deepEqual(engine.report().postgres?.leaks, []);
      assert.deepEqual(engine.report().warnings, []);
      await sink.open();
      await load(sink, 1);
      engine.reopen(1, null);
      // The engine started with unlogged tables in mind and the writer builds logged ones: the sentinel follows the tables.
      const su = await superConnection(t.database);
      try {
        const persistence = await su.query("SELECT relname, relpersistence FROM pg_class WHERE relname IN ('findings', 'sentinel') ORDER BY relname");
        assert.deepEqual(persistence.rows, [
          ["findings", "p"],
          ["sentinel", "p"],
        ]);
      } finally {
        await su.close();
      }
      const scope = scopeOf([E1]);
      const big = await failure(engine, "SELECT g FROM generate_series(1, 3000000) g ORDER BY g DESC", scope, { limit: 1 });
      assert.equal(big.message, MSG.temp(1));
      const setting = await sql(engine, "SELECT current_setting('log_min_error_statement') AS v", scope).catch((e: unknown) => e);
      assert.ok(setting instanceof QueryError && setting.message === MSG.denied("current_setting"));
      await assert.rejects(engine.run(job("SELECT * FROM pg_stat_activity", scope), new AbortController().signal), {
        message: MSG.denied("pg_stat_activity"),
        position: 14,
      });
      // Transaction IDs and the control file's counters, which count every entity's writes, by any way of asking.
      for (const [text, name] of [
        ["SELECT xmin FROM findings", "xmin"],
        ["SELECT xmin::text, nspname FROM pg_namespace WHERE nspname = 'keelson'", "xmin"],
        // A row's block, from which seeds return it, as ctid would give; the hardening can't take the sampling methods away.
        ["SELECT count(*) FROM findings TABLESAMPLE SYSTEM (50) REPEATABLE (3)", "tablesample"],
        ["SELECT count(*) FROM findings TABLESAMPLE BERNOULLI (50) REPEATABLE (3)", "tablesample"],
        ["SELECT * FROM pg_control_checkpoint()", "pg_control_checkpoint"],
        ["SELECT (q.x).ts_stat FROM (SELECT 'SELECT to_tsvector(''simple'', relname::text) FROM pg_class'::text AS x) q", "ts_stat"],
        // Object IDs, whose counter counts every entity's values stored out of line, and a value of 1 GB from one call.
        ["SELECT 'findings__1'::regclass::oid::bigint - 'findings__pk'::regclass::oid::bigint AS gap", "regclass"],
        // The same gap through arrays of reg… types cast to oid[], a role's ID from an aclitem's hash, and a build's
        // tables looked up by name as text.
        ["SELECT (('{findings__1}'::_regclass)::_oid)[1]::text::bigint - (('{findings__pk}'::_regclass)::_oid)[1]::text::bigint AS gap", "_regclass"],
        ["SELECT ('{keelson_private,keelson_api,keelson}'::_regnamespace)::_oid::text", "_regnamespace"],
        ["SELECT hash_aclitem((current_user || '=/' || current_user)::aclitem) / 2", "hash_aclitem"],
        ["SELECT pg_input_is_valid('keelson_next.findings', 'regclass'), pg_input_is_valid('keelson.findings', 'regclass')", "pg_input_is_valid"],
        // Other sessions' locks, which pg_blocking_pids() would give.
        ["SELECT pg_isolation_test_session_is_blocked(pg_backend_pid(), '{}')", "pg_isolation_test_session_is_blocked"],
        ["SELECT pg_typeof(f)::int FROM findings f", "pg_typeof"],
        ["SELECT max(attrelid::int) FROM pg_attribute", "pg_attribute"],
        ["SELECT length(format('%1000000000s', 'x'))", "format"],
        // The same IDs written into text by information_schema: a function's specific_name and a NOT NULL constraint's name.
        ["SELECT specific_name FROM information_schema.routines WHERE routine_schema = 'keelson'", "routines"],
        ["SELECT specific_name FROM information_schema.parameters", "parameters"],
        ["SELECT constraint_name FROM information_schema.table_constraints WHERE table_schema = 'keelson'", "table_constraints"],
      ]) {
        await assert.rejects(engine.run(job(text, scope), new AbortController().signal), { message: MSG.denied(name) }, text);
      }
      const r = await sql(engine, "SELECT count(*) FROM findings", scope);
      assert.equal(r.rows[0][0], 50);
      // information_schema still lists Keelson's columns.
      const columns = await sql(engine, "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'keelson' AND table_name = 'findings'", scope);
      assert.equal(columns.rows[0][0], columnsOf(def("findings")).length);
      // As the query role would see it, outside the deny-list: the log settings the script gave it.
      const unguarded = new PostgresEngine({ config: dataConfig(t, { connections: 1, tempQuotaBytes: 1 * MIB }), log: () => {}, testing: { denyList: false } });
      await engine.close();
      try {
        await unguarded.start();
        unguarded.reopen(1, null);
        const shown = await sql(unguarded, "SELECT current_setting('log_min_error_statement') AS v, current_setting('log_statement') AS s", scope);
        assert.deepEqual(shown.rows, [["panic", "none"]]);
        const activity = await failure(unguarded, "SELECT count(*) FROM pg_stat_activity", scope);
        assert.equal(activity.message, MSG.cantRead);
        // Which sessions wait on whose locks, which the script takes away as it does pg_blocking_pids().
        const blocked = await failure(unguarded, "SELECT pg_isolation_test_session_is_blocked(pg_backend_pid(), '{}')", scope);
        assert.equal(blocked.message, MSG.cantRead);
        // The transaction counter, through the age of a transaction ID.
        const age = await failure(unguarded, "SELECT age(datfrozenxid) FROM pg_catalog.pg_database WHERE datname = current_database()", scope);
        assert.equal(age.message, MSG.cantRead);
        const ages = await sql(unguarded, "SELECT extract(year FROM age(timestamptz '2026-01-01', timestamptz '2025-01-01'))::integer AS a", scope);
        assert.deepEqual(ages.rows, [[1]]);
        // Hardened or not, information_schema writes the IDs of Keelson's helpers into text, which only the deny-list
        // keeps from the query roles: the writer makes them again on every full build.
        const ids = await sql(
          unguarded,
          "SELECT count(*) FROM information_schema.routines WHERE routine_schema = 'keelson' AND specific_name ~ '_[0-9]+$'",
          scope,
        );
        assert.ok(Number(ids.rows[0][0]) > 0, JSON.stringify(ids.rows));
        // The same counter, read straight: pg_database's transaction IDs and the control file are refused, the rest of
        // pg_database still answers, and a table's own row IDs need more than its columns' grants.
        for (const text of [
          "SELECT xmin FROM findings",
          "SELECT datfrozenxid FROM pg_catalog.pg_database WHERE datname = current_database()",
          "SELECT * FROM pg_catalog.pg_database WHERE datname = current_database()",
          "SELECT xmin::text FROM pg_catalog.pg_database WHERE datname = current_database()",
          "SELECT next_xid FROM pg_catalog.pg_control_checkpoint()",
          "SELECT * FROM pg_catalog.pg_control_system()",
        ]) {
          assert.equal((await failure(unguarded, text, scope)).message, MSG.cantRead, text);
        }
        const db = await sql(unguarded, "SELECT datname = current_database() FROM pg_catalog.pg_database WHERE datname = current_database()", scope);
        assert.deepEqual(db.rows, [[true]]);
      } finally {
        await unguarded.close();
      }
    } finally {
      await engine.close();
      await sink.close();
      await t.drop();
    }
  });
});

// ── Through the plane, with the writer that builds the store ──────────────────────────────────────────────────────

const PLANE_ADMIN: SessionUser = { id: 1, username: "admin", name: null, role: "admin", mustChangePassword: false, entities: null, hasPassword: true };

/** A query through the plane, as the route makes it: the rows as JSON and the trailer. */
async function planeSql(
  plane: DataPlane,
  repo: Repo,
  user: SessionUser,
  key: string,
  text: string,
): Promise<{ columns: string[]; rows: unknown[][]; trailer: QueryTrailer }> {
  const scope = repo.resolveScope(key, user.entities);
  assert.ok(scope, `${key} resolves`);
  const result = await plane.query({ user, gateKey: `u:${user.id}`, scope, sql: text, params: {}, limit: 1000, plan: false }, new AbortController().signal);
  let body = "";
  const dec = new TextDecoder();
  for await (const chunk of result.rows) body += dec.decode(chunk, { stream: true });
  const trailer = await result.trailer;
  assert.equal(trailer.error, null, `${text}: ${trailer.error?.message}`);
  assert.equal(trailer.backend, "postgres");
  return { columns: result.columns.map((c) => c.name), rows: JSON.parse(`[${body}]`) as unknown[][], trailer };
}

describe("on PostgreSQL, through the plane and the writer", { skip: PG_SKIP }, () => {
  test("the writer builds the store from scans, each entity's scope sees its own rows, and an emptied sentinel makes the next start build in full", async () => {
    const t = (await pgSandbox({ hardened: true, connections: 2 })) as PgTarget;
    const config: Partial<DataConfig> = { owner: t.owner, rolePrefix: t.prefix, connections: 2, unlogged: true };
    const app = makeApp({ data: { backend: "postgres", config } });
    let second: DataPlane | null = null;
    try {
      const restoreMocks = installMocks();
      const restorePacing = unpaced();
      try {
        await seedTwoEntities(app.repo, app.vault, app.scanner, { withOther: true });
      } finally {
        restorePacing();
        restoreMocks();
      }
      await app.idle(120_000);
      const postgres = app.data.status(PLANE_ADMIN, app.repo.resolveScope("all", null) as NonNullable<ReturnType<Repo["resolveScope"]>>).admin?.postgres;
      assert.deepEqual([postgres?.hardened, postgres?.leaks], [true, []]);

      const entities = app.repo.entities.list();
      const mock = entities.find((e) => e.name === "Mock Group");
      const other = entities.find((e) => e.name === OTHER_LTD_MARKERS.entity);
      assert.ok(mock && other);
      const accounts = app.repo.accounts.list();
      const count = async (key: string, text: string, user = PLANE_ADMIN) => Number((await planeSql(app.data, app.repo, user, key, text)).rows[0][0]);

      // Every account the control store holds, and their open findings as the control store has them.
      const listed = await planeSql(app.data, app.repo, PLANE_ADMIN, "all", "SELECT account_id FROM accounts ORDER BY account_id");
      assert.deepEqual(
        listed.rows.map((r) => r[0]),
        accounts.map((a) => a.id).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
      );
      const total = await count("all", "SELECT count(*) FROM findings");
      assert.ok(total > 0, "the scans' findings are in the store");
      const mine = await count(`e:${mock.id}`, "SELECT count(*) FROM findings");
      const theirs = await count(`e:${other.id}`, "SELECT count(*) FROM findings");
      assert.ok(mine > 0 && theirs > 0);
      assert.equal(mine + theirs, total);
      assert.equal(await count(`e:${mock.id}`, "SELECT count(*) FROM entities"), 1);

      // Mock Group's scope holds nothing of Other Ltd's, read as admin and as a user limited to Mock Group.
      const limited: SessionUser = { ...PLANE_ADMIN, id: 2, username: "viewer-limited", role: "viewer", entities: [mock.id] };
      for (const user of [PLANE_ADMIN, limited]) {
        const seen: string = JSON.stringify(
          await Promise.all(
            ["SELECT * FROM accounts", "SELECT * FROM entities", "SELECT * FROM findings ORDER BY fingerprint LIMIT 1000"].map((q: string) =>
              planeSql(app.data, app.repo, user, `e:${mock.id}`, q),
            ),
          ),
        );
        for (const marker of [OTHER_LTD_MARKERS.entity, OTHER_LTD_MARKERS.alias, OTHER_LTD_MARKERS.owner, OTHER_LTD_MARKERS.note]) {
          assert.ok(!seen.includes(marker), `${user.username} sees ${marker}`);
        }
      }
      assert.equal(await count(`e:${mock.id}`, "SELECT count(*) FROM findings", limited), mine);

      // The next start, after a crash emptied the unlogged tables: the writer builds in full, and the rows are back.
      await app.data.close();
      const su = await superConnection(t.database);
      try {
        await su.query("DELETE FROM keelson_private.sentinel");
      } finally {
        await su.close();
      }
      const defaults = planeConfig({}, app.dataDir).config;
      second = new DataPlane({
        repo: app.repo,
        controlPath: join(app.dataDir, "keelson.db"),
        config: { ...defaults, backend: "postgres", timeoutMs: 5000, budget: { ...defaults.budget, queryProcesses: 1 }, ...config },
        problems: [],
        log: () => {},
        tuning: { writerBackoffMs: 50, crashPauseMs: 50 },
      });
      second.start();
      await second.idle(120_000);
      assert.equal(Number((await planeSql(second, app.repo, PLANE_ADMIN, "all", "SELECT count(*) FROM findings")).rows[0][0]), total);
      assert.ok(
        second.status(PLANE_ADMIN, app.repo.resolveScope("all", null) as NonNullable<ReturnType<Repo["resolveScope"]>>).admin?.lastBuild,
        "a full build ran",
      );
    } finally {
      await second?.close();
      await app.cleanup();
      await t.drop();
    }
  });
});
