// SQLite's query engine (src/data/sqlite/): what user SQL may and may not do behind the
// authorizer and the views, SQLite's own limits, the guards that stop a runaway query,
// and the query processes themselves. Every refusal is tried twice: with the text check
// (as a query process runs it) and in-process with the text check skipped, so the
// authorizer alone is shown to hold. The guards and children run in real processes, on
// generations written by writeFixtureGeneration.

import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import {
  closeSync,
  existsSync,
  fstatSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { constants, DatabaseSync } from "node:sqlite";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";
import { pathToFileURL } from "node:url";
import { fileKey, ownTempBytes } from "../src/data/child/watchdog.ts";
import { FRAME_END, FRAME_ROWS, type FrameKind, type FromQuery, frameHeader, type ToQuery } from "../src/data/child/ipc.ts";
import { dataConfig } from "../src/data/config.ts";
import { DataUnavailable, QueryError } from "../src/data/errors.ts";
import { QueryGate } from "../src/data/gate.ts";
import { QUERY_ENTRY, WATCHDOG_ENTRY, WRITER_ENTRY } from "../src/data/paths.ts";
import { authorizerState, DENIED_FUNCTIONS, FUNCTIONS, makeAuthorizer, TABLE_FUNCTIONS } from "../src/data/sqlite/authorizer.ts";
import { ACCOUNTS, TABLES as MAPPINGS, META, SHAPES } from "../src/data/sqlite/names.ts";
import { QueryPool } from "../src/data/sqlite/pool.ts";
import { type JobSink, QueryRunner, type RunHooks } from "../src/data/sqlite/runner.ts";
import { jobViews } from "../src/data/sqlite/views.ts";
import type { DataConfig, EngineEnd, QueryJob, QueryScope, Tuning } from "../src/data/types.ts";
import type { QueryColumn, QueryParamValue } from "../src/shared/data/api.ts";
import { aliasesOf, columnsOf, shapeOf as catalogShapeOf, shapeHash, suggestTable, TABLE_BY_NAME, TABLES } from "../src/shared/data/catalog.ts";
import { MSG } from "../src/shared/data/messages.ts";
import type { Shape } from "../src/shared/data/types.ts";
import { namedTables, toPositional } from "../src/shared/data/sql-text.ts";
import { writeFixtureGeneration } from "./helpers/data-fixture.ts";

const MIB = 1024 * 1024;
const root = mkdtempSync(join(tmpdir(), "keelson-sqlite-"));
after(() => rmSync(root, { recursive: true, force: true }));

// ── The fixture: entity 1 with two accounts, entity 2 with one, whose rows carry a marker ──

const OTHER = "other-entity-marker";
const SEVERITY = ["critical", "high", "medium", "low"] as const;
const finding = (account: string, n: number, title = `finding ${n}`) => ({
  account_id: account,
  fingerprint: `${account}-${String(n).padStart(4, "0")}`,
  scan_id: 1,
  check_id: `C-${String((n % 40) + 1).padStart(2, "0")}`,
  severity: SEVERITY[n % 4],
  category: "network",
  resource: `r-${n}`,
  title,
  is_open: n % 3 !== 0,
});
const CHECKS = Array.from({ length: 40 }, (_, i) => ({
  check_id: `C-${String(i + 1).padStart(2, "0")}`,
  platform: "aws",
  category: "network",
  severity: SEVERITY[i % 4],
  title: `check ${i + 1}`,
  disabled: false,
}));
const OURS = [...Array.from({ length: 600 }, (_, i) => finding("a-1", i)), ...Array.from({ length: 400 }, (_, i) => finding("a-2", i))];
const THEIRS = Array.from({ length: 50 }, (_, i) => finding("b-1", i, `${OTHER} ${i}`));
const ENTITY_1 = {
  entityId: 1,
  accounts: [
    { accountId: "a-1", platform: "aws" as const },
    { accountId: "a-2", platform: "aws" as const },
  ],
};
const ENTITY_2 = { entityId: 2, accounts: [{ accountId: "b-1", platform: "gcp" as const }] };

const both = writeFixtureGeneration(join(root, "both"), {
  generation: 1,
  entities: [ENTITY_1, ENTITY_2],
  rows: {
    checks: CHECKS,
    findings: [...OURS, ...THEIRS],
    entity_domains: [
      { entity_id: 1, domain: "ours.example" },
      { entity_id: 2, domain: `${OTHER}.example` },
    ],
  },
});
const FILE = both.file;
const ownPhysical = both.physical.get("1:findings") ?? "";
const otherPhysical = both.physical.get("2:findings") ?? "";

const scopeOf = (key: string, entities: QueryScope["entities"], accounts?: readonly string[]): QueryScope => {
  const all = entities.flatMap((e) => e.accounts);
  return { key, entities, accounts: [...(accounts ?? all)].sort(), narrowed: accounts !== undefined, signature: key };
};
const E1 = scopeOf("e:1", [{ entityId: 1, accounts: ["a-1", "a-2"] }]);
const E2 = scopeOf("e:2", [{ entityId: 2, accounts: ["b-1"] }]);

let jobs = 0;
function job(sql: string, o: Partial<QueryJob> & { params?: QueryParamValue[] } = {}): QueryJob {
  return {
    id: ++jobs,
    sql,
    positional: toPositional(sql, "sqlite").text,
    params: [],
    tables: namedTables(sql),
    scope: E1,
    limit: 10_000,
    maxBytes: 16 * MIB,
    timeoutMs: 20_000,
    plan: false,
    exportFile: null,
    clock: null,
    ...o,
  };
}

// ── In-process runs ───────────────────────────────────────────────────────────────────

interface Answer {
  columns: QueryColumn[] | null;
  rows: unknown[][];
  failure: { message: string; unavailable?: string } | null;
  end: EngineEnd | null;
}

/** Runs a job on a runner in this process and collects everything it sent. */
async function inProcess(runner: QueryRunner, sql: string, o: Partial<QueryJob> = {}, hooks?: RunHooks & { onRows?(): void }): Promise<Answer> {
  let text = "";
  const answer: Answer = { columns: null, rows: [], failure: null, end: null };
  const sink: JobSink = {
    head(columns) {
      answer.columns = columns;
    },
    async rows(chunk) {
      hooks?.onRows?.();
      text += Buffer.from(chunk).toString("utf8");
    },
    failed(error, unavailable) {
      answer.failure = unavailable ? { message: error.message, unavailable } : { message: error.message };
    },
    async error() {},
    async end(end) {
      answer.end = end;
    },
  };
  await runner.run(job(sql, o), sink, hooks);
  answer.rows = JSON.parse(`[${text}]`) as unknown[][];
  return answer;
}

/** The message a refused statement gets, or null when it ran. */
async function refusal(runner: QueryRunner, sql: string, o: Partial<QueryJob> = {}): Promise<string | null> {
  const a = await inProcess(runner, sql, o);
  return a.failure?.message ?? a.end?.error?.message ?? null;
}

const checked = new QueryRunner({ file: FILE, tempDir: join(root, "run-checked"), widest: 199, trace: true });
const bare = new QueryRunner({ file: FILE, tempDir: join(root, "run-bare"), widest: 199, textCheck: false });
after(() => {
  checked.close();
  bare.close();
});
const RUNNERS = [
  ["with the text check", checked],
  ["with the text check skipped", bare],
] as const;

const meta = (file: string): unknown[] => {
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    return db.prepare(`SELECT key, value FROM ${META} ORDER BY key`).all();
  } finally {
    db.close();
  }
};

// ── Query processes ───────────────────────────────────────────────────────────────────

const pools: QueryPool[] = [];
after(async () => {
  await Promise.all(pools.map((p) => p.close()));
});

/** A pool of query processes on a generation, with its configuration changed by `change`. */
async function poolOn(
  file: string,
  change: (c: DataConfig) => void = () => {},
  tuning?: Tuning,
): Promise<{ pool: QueryPool; logs: string[]; tempDir: string }> {
  const { config } = dataConfig({}, null);
  config.budget = { ...config.budget, queryProcesses: 1, lazy: false, queryMemoryMb: 256 };
  change(config);
  const logs: string[] = [];
  const tempDir = mkdtempSync(join(root, "pool-"));
  const pool = new QueryPool({ config, tempDir, log: (line) => logs.push(line), tuning });
  pools.push(pool);
  await pool.start();
  pool.reopen(1, file);
  return { pool, logs, tempDir };
}

const never = new AbortController().signal;

/** Runs a job through a pool and reads every row. */
async function viaPool(pool: QueryPool, sql: string, o: Partial<QueryJob> = {}): Promise<{ columns: QueryColumn[]; rows: unknown[][]; end: EngineEnd }> {
  const result = await pool.run(job(sql, o), never);
  let text = "";
  for await (const chunk of result.rows) text += Buffer.from(chunk).toString("utf8");
  return { columns: result.head.columns, rows: JSON.parse(`[${text}]`) as unknown[][], end: await result.end };
}

/** The pool's processes, for the tests that kill one from outside. */
const processesOf = (pool: QueryPool): { proc: ChildProcess; dir: string; job: unknown }[] => [
  ...(pool as unknown as { children: Set<{ proc: ChildProcess; dir: string; job: unknown }> }).children,
];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Polls until ready() is true; fails after ms, saying what it waited for and, from `detail`, what it saw. */
async function until(what: string, ready: () => boolean, ms = 5000, detail?: () => string): Promise<void> {
  const start = Date.now();
  while (!ready()) {
    if (Date.now() - start > ms) throw new Error(`Timed out waiting for ${what}.${detail ? ` ${detail()}` : ""}`);
    await sleep(10);
  }
}

const SPIN = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT count(*) FROM r";

const shared = await poolOn(FILE, (c) => {
  c.budget.queryProcesses = 2;
});

// ── What user SQL may not do ──────────────────────────────────────────────────────────

describe("refusals", () => {
  const before = meta(FILE);
  const files = () => readdirSync(root).sort();
  const listed = files();

  const READ_ONLY = [
    `ATTACH '${join(root, "attached.db")}' AS x`,
    `VACUUM INTO '${join(root, "vacuumed.db")}'`,
    "CREATE TEMP TABLE t (a)",
    "CREATE TEMP VIEW v AS SELECT 1",
    "CREATE TEMP TRIGGER tr AFTER INSERT ON findings BEGIN SELECT 1; END",
    "INSERT INTO findings (fingerprint) VALUES ('x')",
    "UPDATE findings SET title = 'x'",
    "DELETE FROM findings",
    "REPLACE INTO findings (fingerprint) VALUES ('x')",
    "PRAGMA user_version",
    "PRAGMA query_only = 0",
    "BEGIN",
    "SAVEPOINT s",
    "ANALYZE",
    "REINDEX",
    "DETACH x",
    "EXPLAIN SELECT 1",
  ];
  const NO_TABLE = ["pragma_table_info", "pragma_function_list", "sqlite_schema", "sqlite_master", "sqlite_temp_schema", "sqlite_stat1", "dbstat"];
  const KD = [
    "SELECT * FROM __kd_x_meta",
    'SELECT count(*) FROM "__KD_X_TABLES"',
    `SELECT * FROM "${otherPhysical}"`,
    `SELECT count(*) FROM "${otherPhysical}"`,
    `SELECT title FROM main."${otherPhysical}"`,
    `SELECT * FROM "${ownPhysical}"`,
    `SELECT count(*) FROM main."${ownPhysical}"`,
    "SELECT * FROM __kd_t_zzzzzzzzzzzzzzzzzzzzzzzz",
    "SELECT count(*) FROM __kd_t_zzzzzzzzzzzzzzzzzzzzzzzz",
  ];
  const kdName = (sql: string) => (sql.match(/__kd_[A-Za-z0-9_]+/i)?.[0] ?? "").toLowerCase();

  for (const [how, runner] of RUNNERS) {
    test(`statements that would change something are refused ${how}, and make no file`, async () => {
      for (const sql of READ_ONLY) assert.equal(await refusal(runner, sql), MSG.readOnly, sql);
      assert.deepEqual(files(), listed);
    });

    test(`pragma functions and SQLite's own tables don't exist ${how}`, async () => {
      for (const name of NO_TABLE) {
        const sql = name.startsWith("pragma_") ? `SELECT * FROM ${name}('findings')` : `SELECT * FROM ${name}`;
        assert.equal(await refusal(runner, sql), MSG.noTable(name, suggestTable(name)), sql);
      }
    });

    test(`every __kd_ name gets the same no-table answer ${how}, whatever exists`, async () => {
      for (const sql of KD) {
        const message = await refusal(runner, sql);
        assert.equal(message, MSG.noTable(kdName(sql), null), sql);
        assert.doesNotMatch(message ?? "", /no such column|not authorized/);
      }
    });

    test(`after every refusal ${how}, the next query answers and the generation is unchanged`, async () => {
      for (const sql of [...READ_ONLY, ...KD]) {
        await refusal(runner, sql);
        const a = await inProcess(runner, "SELECT count(*) FROM findings");
        assert.deepEqual(a.rows, [[1000]], sql);
      }
      assert.deepEqual(meta(FILE), before);
    });
  }

  test("a __kd_ name in a string or a comment is refused by the text check; without it, it reads nothing", async () => {
    for (const sql of ["SELECT '__kd_e3' AS x", "SELECT 1 /* __kd_x_meta */"]) {
      assert.equal(await refusal(checked, sql), MSG.noTable(kdName(sql), null), sql);
      const a = await inProcess(bare, sql);
      assert.equal(a.failure, null);
      assert.equal(a.rows.length, 1);
    }
  });

  test("an own physical table named beside its view: the text check refuses it; without it, narrowing is passed but never the entity", async () => {
    const A1 = scopeOf("a:a-1", [{ entityId: 1, accounts: ["a-1", "a-2"] }], ["a-1"]);
    const beside = `SELECT (SELECT count(*) FROM findings), (SELECT count(*) FROM main."${ownPhysical}")`;
    const faked = `WITH findings AS (SELECT title FROM main."${ownPhysical}") SELECT count(*) FROM findings`;
    for (const sql of [beside, faked]) assert.equal(await refusal(checked, sql, { scope: A1 }), MSG.noTable(ownPhysical, null), sql);
    // The known limit (authorizer.ts): the authorizer alone can't tell these reads from the view's, so they read every
    // account of the entity...
    assert.deepEqual((await inProcess(bare, beside, { scope: A1 })).rows, [[600, 1000]]);
    assert.deepEqual((await inProcess(bare, faked, { scope: A1 })).rows, [[1000]]);
    // ...and never another entity's.
    for (const sql of [beside, faked].map((s) => s.replaceAll(ownPhysical, otherPhysical))) {
      assert.equal(await refusal(bare, sql, { scope: A1 }), MSG.noTable(otherPhysical, null), sql);
    }
  });

  test("a query process refuses the same statements with the same messages", async () => {
    for (const sql of [...READ_ONLY.slice(0, 3), "PRAGMA user_version", KD[0], KD[2], "SELECT * FROM sqlite_schema", "SELECT sqlite_version()"]) {
      const expected = await refusal(checked, sql);
      await assert.rejects(shared.pool.run(job(sql), never), (e) => e instanceof QueryError && e.message === expected, sql);
    }
    assert.deepEqual(files(), listed);
  });

  test("refused functions name themselves; random, randomblob and json_each run", async () => {
    for (const [, runner] of RUNNERS) {
      for (const name of ["load_extension", "sqlite_version", "changes", "last_insert_rowid", "fts3_tokenizer", "rtreecheck"]) {
        const args = name === "load_extension" || name === "fts3_tokenizer" || name === "rtreecheck" ? "'x'" : "";
        assert.equal(await refusal(runner, `SELECT ${name}(${args})`), MSG.noFunction(name), name);
      }
      const a = await inProcess(runner, "SELECT random() IS NOT NULL, length(randomblob(10)), (SELECT count(*) FROM json_each('[1,2,3]'))");
      assert.deepEqual(a.rows, [[1, 10, 3]]);
    }
  });

  test("SQLite's own limits answer with SQLite's messages", async () => {
    let nested = "SELECT 1";
    for (let i = 0; i < 120; i++) nested = `SELECT (${nested})`;
    const cases: [string, RegExp, QueryParamValue[]][] = [
      [`SELECT ${"(".repeat(5000)}1${")".repeat(5000)}`, /Recursion limit|parser stack overflow|too large/i, []],
      [nested, /Expression tree is too large \(maximum depth 1000\)/, []],
      [Array.from({ length: 51 }, (_, i) => `SELECT ${i}`).join(" UNION ALL "), /too many terms in compound SELECT/, []],
      [`SELECT 'a' LIKE '${"a".repeat(1001)}'`, /LIKE or GLOB pattern too complex/, []],
      [`SELECT ${Array.from({ length: 101 }, (_, i) => `:p${i}`).join(", ")}`, /too many SQL variables/, Array.from({ length: 101 }, () => 1)],
    ];
    for (const [, runner] of RUNNERS) {
      for (const [sql, message, params] of cases) assert.match((await refusal(runner, sql, { params })) ?? "ran", message, sql.slice(0, 40));
      // One under each limit runs.
      const fifty = await inProcess(runner, `SELECT count(*) FROM (${Array.from({ length: 50 }, (_, i) => `SELECT ${i}`).join(" UNION ALL ")})`);
      assert.deepEqual(fifty.rows, [[50]]);
      const pattern = await inProcess(runner, `SELECT 'a' LIKE '${"a".repeat(1000)}'`);
      assert.deepEqual(pattern.rows, [[0]]);
    }
  });

  test("a parameter is a value, never SQL", async () => {
    const evil = "'); DROP TABLE x; --";
    for (const [, runner] of RUNNERS) {
      const a = await inProcess(runner, "SELECT :v AS v", { params: [evil] });
      assert.deepEqual(a.rows, [[evil]]);
    }
  });

  test("every function SQLite offers is allowed or denied by name, and every module but json_each and json_tree is refused", async () => {
    const db = new DatabaseSync(":memory:");
    const functions = db.prepare("SELECT DISTINCT name FROM pragma_function_list").all() as { name: string }[];
    const modules = db.prepare("SELECT name FROM pragma_module_list").all() as { name: string }[];
    db.close();
    for (const { name } of functions) assert.ok(FUNCTIONS.has(name) || DENIED_FUNCTIONS.has(name), `${name} is in neither list`);
    for (const name of FUNCTIONS) assert.ok(!DENIED_FUNCTIONS.has(name), name);
    for (const { name } of modules) {
      if (TABLE_FUNCTIONS.has(name)) continue;
      const message = await refusal(bare, `SELECT * FROM "${name}"`);
      assert.match(message ?? "ran", /^There's no table /, name);
    }
  });

  test("a generation's schema holds only __kd_ tables and indexes", () => {
    const db = new DatabaseSync(FILE, { readOnly: true });
    const rows = db.prepare("SELECT type, name FROM sqlite_schema").all() as { type: string; name: string }[];
    db.close();
    assert.ok(rows.length > 10);
    for (const r of rows) {
      assert.ok(r.type === "table" || r.type === "index", `${r.type} ${r.name}`);
      assert.match(r.name, /^(__kd_|sqlite_autoindex___kd_)/);
    }
  });

  test("the widest table, with entity_id, fits the column limit", async () => {
    const a = await inProcess(checked, "SELECT * FROM findings ORDER BY fingerprint LIMIT 1");
    assert.equal(a.failure, null);
    assert.equal(a.columns?.length, 199);
    assert.equal(a.columns?.[1].name, "entity_id");
    assert.equal(a.rows[0][1], 1);
  });

  test("every catalog table, under its name and its old names, gets a view that SQLite accepts", () => {
    // The fixture stands in for the catalog's tables; this runs the views over the catalog itself, so a table or
    // column name the views' rules would pass over silently can't reach users as "no such table".
    const tables = new Map<string, Map<number, { physical: string; hash: string }>>();
    const shapes = new Map<string, Shape>();
    const db = new DatabaseSync(":memory:");
    try {
      TABLES.forEach((t, i) => {
        const shape = JSON.parse(catalogShapeOf(t)) as Shape;
        const hash = shapeHash(t);
        shapes.set(`${t.name}\n${hash}`, shape);
        const byEntity = new Map<number, { physical: string; hash: string }>();
        for (const entity of t.scope === "global" ? [0] : [0, 1]) {
          const physical = `__kd_cat_${i}_${entity}`;
          db.exec(`CREATE TABLE "${physical}" (${shape.columns.map((c) => `"${c.name}"`).join(", ")})`);
          byEntity.set(entity, { physical, hash });
        }
        tables.set(t.name, byEntity);
      });
      const scope: QueryScope = { key: "e:1", entities: [{ entityId: 1, accounts: ["a-1"] }], accounts: ["a-1"], narrowed: false, signature: "s" };
      const names = [...TABLES.map((t) => t.name), ...Object.keys(aliasesOf().tables)];
      const views = jobViews(names, scope, { tables, shapes });
      for (const name of names) {
        const logical = TABLE_BY_NAME.get(name);
        assert.ok(logical, name);
        assert.deepEqual(
          [...(views.views.get(name) ?? [])],
          columnsOf(logical).map((c) => c.name),
          name,
        );
      }
      for (const statement of views.statements) db.exec(statement);
      for (const name of names) assert.deepEqual(db.prepare(`SELECT * FROM "${name}" LIMIT 1`).all(), [], name);
    } finally {
      db.close();
    }
  });
});

// ── What user SQL may do ──────────────────────────────────────────────────────────────

describe("queries", () => {
  const open = OURS.filter((f) => f.is_open);
  const bySeverity = (rows: readonly { severity: string }[]) =>
    [...new Set(rows.map((r) => r.severity))].sort().map((s) => [s, rows.filter((r) => r.severity === s).length]);

  test("WHERE, GROUP BY, ORDER BY and CTEs over the views answer correctly", async () => {
    for (const [, runner] of RUNNERS) {
      const where = await inProcess(runner, "SELECT count(*) FROM findings WHERE is_open AND account_id = :a", { params: ["a-2"] });
      assert.deepEqual(where.rows, [[open.filter((f) => f.account_id === "a-2").length]]);
      const grouped = await inProcess(runner, "SELECT severity, count(*) FROM findings WHERE is_open GROUP BY severity ORDER BY severity");
      assert.deepEqual(grouped.rows, bySeverity(open));
      const cte = await inProcess(runner, "WITH f AS (SELECT * FROM findings WHERE is_open) SELECT severity, count(*) FROM f GROUP BY severity ORDER BY 1");
      assert.deepEqual(cte.rows, bySeverity(open));
      // A CTE named like a catalog table reads another.
      const named = await inProcess(runner, "WITH checks AS (SELECT check_id FROM findings WHERE severity = 'high') SELECT count(*) FROM checks");
      assert.deepEqual(named.rows, [[OURS.filter((f) => f.severity === "high").length]]);
      const joined = await inProcess(runner, "SELECT count(*) FROM findings f JOIN checks c USING (check_id) WHERE c.severity = f.severity");
      assert.deepEqual(joined.rows, [[OURS.filter((f) => CHECKS.find((c) => c.check_id === f.check_id)?.severity === f.severity).length]]);
    }
  });

  test("a scope sees its own entity's rows and the global tables; one runner alternates between two scopes", async () => {
    for (const [scope, count, marked] of [
      [E1, 1000, false],
      [E2, 50, true],
      [E1, 1000, false],
      [E2, 50, true],
    ] as const) {
      const a = await inProcess(checked, "SELECT title FROM findings", { scope });
      assert.equal(a.rows.length, count);
      assert.ok(a.rows.every((r) => String(r[0]).includes(OTHER) === marked));
      const domains = await inProcess(checked, "SELECT domain FROM entity_domains", { scope });
      assert.equal(domains.rows.length, 1);
      assert.equal(String(domains.rows[0][0]).includes(OTHER), marked);
      assert.deepEqual((await inProcess(checked, "SELECT count(*) FROM checks", { scope })).rows, [[40]]);
    }
  });

  test("a narrowed scope reads only its accounts", async () => {
    const scope = scopeOf("a:a-1", [{ entityId: 1, accounts: ["a-1", "a-2"] }], ["a-1"]);
    const a = await inProcess(checked, "SELECT DISTINCT account_id FROM findings", { scope });
    assert.deepEqual(a.rows, [["a-1"]]);
    assert.deepEqual(
      a.end?.projected.map((p) => p.accountId),
      ["a-1"],
    );
  });

  test("the same scope gives the same answer with and without another entity in the file", async () => {
    const alone = writeFixtureGeneration(join(root, "alone"), {
      generation: 1,
      entities: [ENTITY_1],
      rows: { checks: CHECKS, findings: OURS, entity_domains: [{ entity_id: 1, domain: "ours.example" }] },
    });
    const runner = new QueryRunner({ file: alone.file, tempDir: join(root, "run-alone"), widest: 199 });
    try {
      for (const sql of [
        "SELECT * FROM findings ORDER BY fingerprint",
        "SELECT count(*) FROM findings",
        "SELECT * FROM entity_domains",
        "SELECT * FROM checks ORDER BY check_id",
        "SELECT * FROM table_status",
        "SELECT * FROM nope",
      ]) {
        const a = await inProcess(checked, sql);
        const b = await inProcess(runner, sql);
        assert.deepEqual(b.rows, a.rows, sql);
        assert.deepEqual(b.columns, a.columns, sql);
        assert.deepEqual(b.failure, a.failure, sql);
        assert.deepEqual(b.end?.status, a.end?.status, sql);
      }
    } finally {
      runner.close();
    }
  });

  test("a closure of 500 entities counts correctly, and one of 501 is refused", async () => {
    const entities = Array.from({ length: 500 }, (_, i) => ({ entityId: i + 1, accounts: [{ accountId: `e-${i + 1}`, platform: "aws" as const }] }));
    const big = writeFixtureGeneration(join(root, "big"), {
      generation: 1,
      entities,
      rows: { findings: entities.map((e) => finding(e.accounts[0].accountId, e.entityId)) },
    });
    const runner = new QueryRunner({ file: big.file, tempDir: join(root, "run-big"), widest: 199 });
    try {
      const closure = entities.map((e) => ({ entityId: e.entityId, accounts: [e.accounts[0].accountId] }));
      const scope = scopeOf("all", closure);
      assert.deepEqual((await inProcess(runner, "SELECT count(*) FROM findings", { scope })).rows, [[500]]);
      assert.deepEqual((await inProcess(runner, "SELECT count(DISTINCT entity_id) FROM findings", { scope })).rows, [[500]]);
      const over = scopeOf("all", [...closure, { entityId: 501, accounts: ["e-501"] }]);
      const refused = await inProcess(runner, "SELECT count(*) FROM findings", { scope: over });
      assert.equal(refused.failure?.message, MSG.closure);
      // In a query process too.
      await assert.rejects(
        shared.pool.run(job("SELECT count(*) FROM findings", { scope: over }), never),
        (e) => e instanceof QueryError && e.message === MSG.closure,
      );
    } finally {
      runner.close();
    }
  });

  test("a closure of 500 entities reads a table with entries for every entity, whose view has one arm more", async () => {
    // known_addresses has each entity's entries and, under entity 0, the entries for every entity: 501 arms for 500 entities.
    const entities = Array.from({ length: 500 }, (_, i) => ({ entityId: i + 1, accounts: [{ accountId: `k-${i + 1}`, platform: "aws" as const }] }));
    const big = writeFixtureGeneration(join(root, "big-global"), { generation: 1, entities, rows: {} });
    const table = TABLE_BY_NAME.get("known_addresses");
    assert.ok(table?.alsoGlobal);
    const shape = JSON.parse(catalogShapeOf(table)) as Shape;
    const hash = shapeHash(table);
    const stored = shape.columns.filter((c) => c.name !== "entity_id");
    const db = new DatabaseSync(big.file);
    try {
      db.exec("BEGIN");
      db.prepare(`INSERT INTO ${SHAPES} (logical, hash, shape) VALUES (?, ?, ?)`).run(table.name, hash, JSON.stringify(shape));
      const mapping = db.prepare(`INSERT INTO ${MAPPINGS} (entity_id, logical, physical, hash) VALUES (?, ?, ?, ?)`);
      for (const entityId of [0, ...entities.map((e) => e.entityId)]) {
        const physical = `__kd_ka_${entityId}`;
        db.exec(`CREATE TABLE "${physical}" (${stored.map((c) => `"${c.name}"`).join(", ")})`);
        db.prepare(`INSERT INTO "${physical}" (${stored.map((c) => `"${c.name}"`).join(", ")}) VALUES (${stored.map(() => "?").join(", ")})`).run(
          ...stored.map((c) => (c.type === "json" ? "[]" : c.type === "integer" || c.type === "boolean" ? 0 : `${c.name}-${entityId}`)),
        );
        mapping.run(entityId, table.name, physical, hash);
      }
      db.exec("COMMIT");
    } finally {
      db.close();
    }
    const runner = new QueryRunner({ file: big.file, tempDir: join(root, "run-big-global"), widest: 199 });
    try {
      const scope = scopeOf(
        "all",
        entities.map((e) => ({ entityId: e.entityId, accounts: [e.accounts[0].accountId] })),
      );
      const a = await inProcess(runner, "SELECT count(*), count(entity_id), count(DISTINCT entity_id) FROM known_addresses", { scope });
      assert.equal(a.failure, null);
      assert.deepEqual(a.rows, [[501, 500, 500]]);
    } finally {
      runner.close();
    }
  });

  test("a move under way, or an account the scope doesn't list, answers that the data is applying a change", async () => {
    const moving = writeFixtureGeneration(join(root, "moving"), { generation: 1, entities: [ENTITY_1, ENTITY_2], rows: {} });
    const db = new DatabaseSync(moving.file);
    db.exec(`UPDATE ${ACCOUNTS} SET moving_from = 2 WHERE account_id = 'a-2'`);
    db.close();
    const runner = new QueryRunner({ file: moving.file, tempDir: join(root, "run-moving"), widest: 199 });
    try {
      for (const scope of [E1, E2]) {
        const a = await inProcess(runner, "SELECT count(*) FROM findings", { scope });
        assert.deepEqual(a.failure, { message: MSG.moving, unavailable: "moving" });
      }
    } finally {
      runner.close();
    }
    // The file says a-2 is entity 1's; a scope that doesn't list it is out of date.
    const stale = scopeOf("e:1", [{ entityId: 1, accounts: ["a-1"] }]);
    assert.deepEqual((await inProcess(checked, "SELECT 1", { scope: stale })).failure, { message: MSG.moving, unavailable: "moving" });
    await assert.rejects(
      shared.pool.run(job("SELECT 1", { scope: stale }), never),
      (e) => e instanceof DataUnavailable && e.message === MSG.moving && e.outcome === "moving",
    );
  });

  test("a job leaves the generation's schema loaded, so the next job doesn't read it again", async () => {
    // Rolling back a transaction that made the job's views makes SQLite forget every schema of the connection, so with
    // a thousand entities' tables each query read the generation's schema again (about half a second on SQLite).
    const wide = writeFixtureGeneration(join(root, "wide"), { generation: 1, entities: [ENTITY_1], rows: { checks: CHECKS, findings: OURS } });
    const db = new DatabaseSync(wide.file);
    db.exec("BEGIN");
    for (let i = 0; i < 6_000; i++) db.exec(`CREATE TABLE "__kd_wide_${i}" (a INTEGER, b TEXT, c TEXT, d TEXT, PRIMARY KEY (a, b)) WITHOUT ROWID`);
    db.exec("COMMIT");
    db.close();
    // What reading the schema costs: a fresh connection's first statement.
    const parse = (): number => {
      const fresh = new DatabaseSync(wide.file, { readOnly: true });
      try {
        const start = performance.now();
        fresh.prepare(`SELECT count(*) FROM ${META}`).get();
        return performance.now() - start;
      } finally {
        fresh.close();
      }
    };
    const reading = Math.min(parse(), parse());
    const runner = new QueryRunner({ file: wide.file, tempDir: join(root, "run-wide"), widest: 199 });
    try {
      assert.deepEqual((await inProcess(runner, "SELECT count(*) FROM findings")).rows, [[OURS.length]]);
      const times: number[] = [];
      for (const sql of ["SELECT count(*) FROM findings", "SELECT * FROM nope", "SELECT count(*) FROM checks", "SELECT count(*) FROM findings"]) {
        const start = performance.now();
        const a = await inProcess(runner, sql);
        times.push(performance.now() - start);
        if (sql.includes("nope")) assert.ok(a.failure, "an unknown table is refused");
        else assert.equal(a.failure, null);
      }
      assert.deepEqual((await inProcess(runner, "SELECT count(*) FROM findings")).rows, [[OURS.length]], "the views of every job are gone");
      const median = [...times].sort((x, y) => x - y)[Math.floor(times.length / 2)];
      assert.ok(median < reading / 4, `a job took ${median.toFixed(1)} ms, and reading the schema takes ${reading.toFixed(1)} ms`);
    } finally {
      runner.close();
    }
  });

  test("Show plan names the catalog's tables and indexes, never physical names", async () => {
    const a = await inProcess(checked, "SELECT title FROM findings WHERE check_id = 'C-01'", { plan: true });
    assert.equal(a.failure, null);
    assert.ok(a.end?.plan?.length, "a plan");
    for (const line of a.end?.plan ?? []) assert.doesNotMatch(line, /__kd_|\bmain\.|\btemp\./, line);
    assert.ok(a.end?.plan?.some((line) => /findings/.test(line)));
  });

  test("a statement the text check accepts runs, and shows its plan, however long its characters are in bytes", async () => {
    // SQLite's limit counts UTF-8 bytes and Show plan adds its prefix; the text check counts characters.
    for (const fill of ["x", "é", "語", "😀"]) {
      const head = "SELECT title FROM findings /*";
      const room = 100_000 - head.length - 2;
      const sql = `${head}${fill.repeat(Math.floor(room / fill.length))}${"x".repeat(room % fill.length)}*/`;
      assert.equal(sql.length, 100_000);
      for (const plan of [false, true]) {
        const a = await inProcess(checked, sql, { plan });
        assert.equal(a.failure, null, `${fill}, plan ${plan}: ${a.failure?.message}`);
        assert.equal(a.end?.error ?? null, null);
        if (plan) assert.ok(a.end?.plan?.length, "a plan");
      }
    }
    assert.ok(await refusal(checked, `SELECT 1 /*${"x".repeat(100_000)}*/`), "one character more is refused by the text check");
  });

  test("a failure after rows had started ends the result with the error, and the rows sent are counted", async () => {
    const sql =
      "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 200000) SELECT n, CASE WHEN n < 150000 THEN n ELSE json_extract('{' || n, '$') END FROM r";
    const caps = { limit: 1_000_000, maxBytes: 64 * MIB };
    for (const [, runner] of RUNNERS) {
      const a = await inProcess(runner, sql, caps);
      assert.equal(a.failure, null);
      assert.ok(a.end?.error, "an error in the end");
      assert.equal(a.end?.rowCount, a.rows.length);
      assert.equal(a.rows.length, 149_999);
    }
    const result = await shared.pool.run(job(sql, caps), never);
    let rows = 0;
    for await (const chunk of result.rows) rows += JSON.parse(`[${Buffer.from(chunk).toString("utf8").replace(/^,/, "")}]`).length;
    const end = await result.end;
    assert.ok(end.error, "an error in the end");
    assert.equal(end.rowCount, rows);
  });

  test("a query process answers rows, an export writes its file, and both carry the end", async () => {
    const a = await viaPool(shared.pool, "SELECT fingerprint, is_open FROM findings ORDER BY fingerprint LIMIT 3");
    assert.deepEqual(
      a.rows,
      OURS.slice(0, 3).map((f) => [f.fingerprint, f.is_open]),
    );
    assert.deepEqual(
      a.columns.map((c) => c.name),
      ["fingerprint", "is_open"],
    );
    assert.equal(a.end.rowCount, 3);
    assert.equal(a.end.generation, 1);
    assert.deepEqual(
      a.end.projected.map((p) => p.accountId),
      ["a-1", "a-2"],
    );
    assert.ok(a.end.projected.every((p) => typeof p.projectedAt === "string" && p.seq === 1));
    assert.deepEqual(a.end.read, ["findings"]);

    const exportFile = join(root, "export.csv");
    const out = await shared.pool.exportCsv(job("SELECT fingerprint, title FROM findings ORDER BY fingerprint", { exportFile, limit: 10 }), never);
    assert.equal(out.file, exportFile);
    assert.equal(out.end.rowCount, 10);
    assert.equal(out.end.truncated, "rows");
    const csv = readFileSync(exportFile, "utf8");
    assert.equal(csv.split(/\r?\n/)[0], `${String.fromCharCode(0xfeff)}"fingerprint","title"`);
    assert.equal(csv.trim().split(/\r?\n/).length, 11);
  });
});

// ── The authorizer ────────────────────────────────────────────────────────────────────

describe("the authorizer", () => {
  test("in closed mode every callback is denied and recorded", () => {
    const state = authorizerState();
    const authorize = makeAuthorizer(state);
    const codes = [
      constants.SQLITE_SELECT,
      constants.SQLITE_READ,
      constants.SQLITE_FUNCTION,
      constants.SQLITE_PRAGMA,
      constants.SQLITE_ATTACH,
      constants.SQLITE_INSERT,
    ];
    for (const code of codes) assert.equal(authorize(code, "findings", "title", "main", null), constants.SQLITE_DENY);
    assert.deepEqual(
      state.denied,
      codes.map((code) => ({ kind: "closed", code })),
    );
    state.mode = "trusted";
    assert.equal(authorize(constants.SQLITE_PRAGMA, "query_only", "1", null, null), constants.SQLITE_OK);
  });

  test("between jobs the connection is closed", async () => {
    await inProcess(checked, "SELECT 1");
    assert.equal(checked.mode, "closed");
    await inProcess(checked, "SELECT nope FROM findings");
    assert.equal(checked.mode, "closed");
  });

  test("views are made only for the tables the text names", async () => {
    const trace = checked.trace ?? [];
    const made = async (sql: string): Promise<string[]> => {
      const from = trace.length;
      await inProcess(checked, sql);
      return trace
        .slice(from)
        .filter((t) => t.code === constants.SQLITE_CREATE_TEMP_VIEW)
        .map((t) => t.table ?? "")
        .sort();
    };
    assert.deepEqual(await made("SELECT count(*) FROM findings"), ["findings"]);
    assert.deepEqual(await made("SELECT * FROM checks"), ["checks"]);
    assert.deepEqual(await made("SELECT 1"), []);
    assert.deepEqual(await made("SELECT * FROM findings JOIN checks USING (check_id)"), ["checks", "findings"]);
  });

  test("a schema change between prepare and step is read under the user's policy, which lives until the statement ends", async () => {
    const trace = checked.trace ?? [];
    let mark = 0;
    let last = 0;
    const modes = new Set<string>();
    const a = await inProcess(
      checked,
      "SELECT title FROM findings ORDER BY fingerprint",
      {},
      {
        afterPrepare() {
          mark = trace.length;
          modes.add(checked.mode);
          // The writer adds an entity's tables to the live generation.
          const writer = new DatabaseSync(FILE);
          try {
            writer.exec("CREATE TABLE __kd_t_r1bextraentitytable (a INTEGER) STRICT");
          } finally {
            writer.close();
          }
        },
        onRows() {
          modes.add(checked.mode);
          last = trace.length;
        },
      },
    );
    assert.equal(a.failure, null);
    assert.equal(a.rows.length, 1000);
    assert.deepEqual([...modes], ["user"]);
    // The job's read transaction keeps the writer's change out of its snapshot, so SQLite usually has nothing to
    // re-prepare; whatever it re-prepares while the statement lives is judged in user mode.
    assert.ok(last >= mark);
    for (const t of trace.slice(mark, last)) assert.equal(t.mode, "user");
    // The next job reads the grown schema, under the same rules.
    assert.deepEqual((await inProcess(checked, "SELECT count(*) FROM findings")).rows, [[1000]]);
    assert.equal(await refusal(checked, "SELECT * FROM __kd_t_r1bextraentitytable"), MSG.noTable("__kd_t_r1bextraentitytable", null));
  });
});

// ── Runaways ──────────────────────────────────────────────────────────────────────────

describe("runaways", () => {
  test("a recursive CTE and a six-way cross join end with the timeout message, and a new process serves the next query", async () => {
    const { pool } = await poolOn(FILE);
    for (const sql of [SPIN, "SELECT count(*) FROM checks a, checks b, checks c, checks d, checks e, checks f"]) {
      const start = Date.now();
      await assert.rejects(
        pool.run(job(sql, { timeoutMs: 2000 }), never),
        (e) => e instanceof QueryError && e.message === MSG.timeout(2) && e.outcome === "timeout",
      );
      // It should end within about a second of its 2 s limit; the bound is wider, since other work shares the machine.
      assert.ok(Date.now() - start < 6000, `${Date.now() - start} ms`);
      assert.deepEqual((await viaPool(pool, "SELECT count(*) FROM findings")).rows, [[1000]]);
    }
    assert.equal(pool.stats().killed.timeout, 2);
  });

  test("a query over its memory is stopped with the memory message", async () => {
    const { pool, logs } = await poolOn(FILE, (c) => {
      c.budget.queryMemoryMb = 1;
    });
    await assert.rejects(pool.run(job(SPIN), never), (e) => e instanceof QueryError && e.message === MSG.memory(1) && e.outcome === "memory");
    assert.ok(logs.some((l) => l.includes("reason=memory")));
    assert.equal(pool.stats().killed.memory, 1);
  });

  test("a query over its temporary quota is stopped with the temp message", async () => {
    const { pool } = await poolOn(FILE, (c) => {
      c.tempQuotaBytes = 8 * MIB;
    });
    const sort =
      "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 2000000) SELECT n, hex(randomblob(60)) AS x FROM r ORDER BY x LIMIT 1 OFFSET 1999990";
    await assert.rejects(
      pool.run(job(sort, { timeoutMs: 60_000 }), never),
      (e) => e instanceof QueryError && e.message === MSG.temp(8) && e.outcome === "temp",
    );
  });

  test("the temporary quota counts the query's own files, never what other writers put on the disk", async () => {
    const { pool } = await poolOn(FILE, (c) => {
      c.tempQuotaBytes = 8 * MIB;
    });
    const count = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 20000000) SELECT count(*) FROM r";
    const run = viaPool(pool, count, { timeoutMs: 120_000 });
    await until("the job to start", () => pool.stats().busy === 1);
    // Another writer on the same disk, outside the query's folder: a scan's Trivy, an export, the store.
    const other = join(root, "other-writer.bin");
    const chunk = Buffer.alloc(4 * MIB, 1);
    for (let i = 0; i < 16; i++) writeFileSync(other, chunk, { flag: i === 0 ? "w" : "a" });
    await sleep(600);
    rmSync(other, { force: true });
    const answer = await run;
    assert.deepEqual(answer.rows, [[20000000]]);
  });

  test("ownTempBytes counts the files the process holds without a name, and not the ones it saw with one", () => {
    const dir = mkdtempSync(join(root, "own-"));
    const keep = new Set<string>();
    const before = ownTempBytes(dir, keep) ?? 0;
    const named = join(root, "named.bin");
    writeFileSync(named, Buffer.alloc(MIB, 1));
    const held = openSync(named, "r");
    // The named file is seen with its name first, as a generation is.
    ownTempBytes(dir, keep);
    unlinkSync(named);
    // SQLite deletes its temporary files as it opens them.
    const temp = join(dir, "etilqs_fixture");
    const tempFd = openSync(temp, "w+");
    unlinkSync(temp);
    try {
      writeSync(tempFd, Buffer.alloc(2 * MIB, 1));
      const used = (ownTempBytes(dir, keep) ?? 0) - before;
      assert.ok(used >= 2 * MIB && used < 3 * MIB, `${used} bytes`);
      // A file left with a name in the query's own folder counts too.
      writeFileSync(join(dir, "left.bin"), Buffer.alloc(MIB, 1));
      assert.ok((ownTempBytes(dir, keep) ?? 0) - before >= 3 * MIB);
    } finally {
      closeSync(held);
      closeSync(tempFd);
    }
  });

  test("ownTempBytes forgets a named file once it is closed, so a file that takes its inode later is counted", () => {
    const dir = mkdtempSync(join(root, "own-"));
    const keep = new Set<string>();
    const before = ownTempBytes(dir, keep) ?? 0;
    // An export: written with a name while the query process holds it, then closed and deleted by the parent.
    const exported = join(root, "export.csv");
    writeFileSync(exported, "");
    const held = openSync(exported, "r+");
    ownTempBytes(dir, keep);
    const key = fileKey(fstatSync(held));
    assert.ok(keep.has(key), "the open export is kept while it is held");
    closeSync(held);
    ownTempBytes(dir, keep);
    assert.ok(!keep.has(key), "a closed file's key is dropped at the next pass");
    // The same inode, now without a name and written to, as a SQLite temporary file that took the freed inode
    // (ext4 and XFS hand a freed inode out again; APFS doesn't, so the same file stands in for it).
    const again = openSync(exported, "r+");
    unlinkSync(exported);
    try {
      writeSync(again, Buffer.alloc(8 * MIB, 1));
      const used = (ownTempBytes(dir, keep) ?? 0) - before;
      assert.ok(used >= 8 * MIB, `${used} bytes`);
    } finally {
      closeSync(again);
    }
  });

  test("ownTempBytes never counts the generation's own files, even once deleted", () => {
    const dir = mkdtempSync(join(root, "own-"));
    const file = join(root, "generation.db");
    writeFileSync(file, Buffer.alloc(2 * MIB, 1));
    const fd = openSync(file, "r");
    const generation = new Set([fileKey(statSync(file))]);
    const keep = new Set<string>();
    try {
      unlinkSync(file);
      assert.ok((ownTempBytes(dir, keep, generation) ?? 0) < 2 * MIB);
      assert.ok((ownTempBytes(dir, keep, generation) ?? 0) < 2 * MIB);
    } finally {
      closeSync(fd);
    }
  });

  test("a disk below its floor stops the query: the disk is full", async () => {
    const { pool } = await poolOn(FILE, (c) => {
      c.diskFloorBytes = 1e18;
    });
    await assert.rejects(pool.run(job(SPIN), never), (e) => e instanceof DataUnavailable && e.message === MSG.diskFull && e.outcome === "disk");
  });

  test("the row and byte caps truncate", async () => {
    const rows = await viaPool(shared.pool, "SELECT fingerprint FROM findings", { limit: 10 });
    assert.equal(rows.rows.length, 10);
    assert.equal(rows.end.truncated, "rows");
    assert.equal(rows.end.rowCount, 10);
    const bytes = await viaPool(shared.pool, "SELECT hex(randomblob(51200)) FROM findings", { maxBytes: MIB });
    assert.equal(bytes.end.truncated, "bytes");
    assert.ok(bytes.rows.length > 0 && bytes.rows.length < 11, `${bytes.rows.length} rows`);
    assert.equal(bytes.end.rowCount, bytes.rows.length);
  });

  test("a result read slowly holds the query back", async () => {
    const sql = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 500) SELECT n, hex(randomblob(50000)) FROM r";
    const result = await shared.pool.run(job(sql, { maxBytes: 64 * MIB, timeoutMs: 60_000 }), never);
    let settled = false;
    void result.end.then(() => {
      settled = true;
    });
    const iterator = result.rows[Symbol.asyncIterator]();
    const first = await iterator.next();
    assert.ok(!first.done);
    let bytes = first.value?.length ?? 0;
    await sleep(500);
    assert.equal(settled, false, "the query went on while its rows weren't read");
    for (let next = await iterator.next(); !next.done; next = await iterator.next()) bytes += next.value.length;
    const end = await result.end;
    assert.equal(end.rowCount, 500);
    assert.ok(bytes > 50_000_000);
  });

  test("leaving the rows early stops the query, and the process is replaced", async () => {
    const { pool } = await poolOn(FILE);
    const sql = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 500) SELECT n, hex(randomblob(50000)) FROM r";
    const result = await pool.run(job(sql, { maxBytes: 64 * MIB }), never);
    for await (const _ of result.rows) break;
    await assert.rejects(result.end);
    assert.deepEqual((await viaPool(pool, "SELECT count(*) FROM checks")).rows, [[40]]);
  });

  test("a request that goes away stops its query", async () => {
    const { pool } = await poolOn(FILE);
    const gone = new AbortController();
    const run = pool.run(job(SPIN), gone.signal);
    await until("the job to start", () => pool.stats().busy === 1);
    gone.abort(new Error("left"));
    await assert.rejects(run, /left/);
    assert.equal(pool.stats().killed.cancel, 1);
    assert.deepEqual((await viaPool(pool, "SELECT count(*) FROM checks")).rows, [[40]]);
  });
});

// ── The result pipe and the head, in either order ─────────────────────────────────────

/** A pool whose one process is a stand-in: the test writes its result pipe and sends its messages, so the order in which
 *  the head (IPC) and the frames (fd 4) arrive is the test's to choose. */
async function standIn(): Promise<{ pool: QueryPool; sent: ToQuery[]; pipe: PassThrough; head(columns?: QueryColumn[]): void }> {
  const { config } = dataConfig({}, null);
  // Lazy, so the pool starts no real process while the stand-in is idle.
  config.budget = { ...config.budget, queryProcesses: 1, lazy: true, queryMemoryMb: 256 };
  const pool = new QueryPool({ config, tempDir: mkdtempSync(join(root, "pool-")), log: () => {} });
  pools.push(pool);
  await pool.start();
  pool.reopen(1, FILE);
  const sent: ToQuery[] = [];
  const pipe = new PassThrough();
  const proc = Object.assign(new EventEmitter(), {
    send: (m: ToQuery) => sent.push(m) > 0,
    kill: () => true,
    ref() {},
    unref() {},
    stdio: [],
  });
  const child = {
    n: 0,
    proc,
    dir: mkdtempSync(join(root, "stand-in-")),
    generation: 1,
    started: true,
    job: null as { id: number } | null,
    scope: null,
    lastUsed: 0,
    kill: null,
    reason: "",
    output: { heapExhausted: () => false },
    idle: null,
    buffered: [],
    bufferedBytes: 0,
    pipe,
    closed: Promise.resolve(),
  };
  const internals = pool as unknown as { children: Set<unknown>; frames(c: unknown, b: Buffer): void; message(c: unknown, m: FromQuery): void };
  internals.children.add(child);
  pipe.on("data", (b: Buffer) => internals.frames(child, b));
  return {
    pool,
    sent,
    pipe,
    head: (columns = [{ name: "n", type: "integer", origin: null }] as QueryColumn[]) => {
      const job = sent.findLast((m) => m.t === "run");
      if (job?.t === "run") internals.message(child, { t: "head", id: job.job.id, columns });
    },
  };
}

const frameOf = (kind: FrameKind, payload: string): Buffer => Buffer.concat([frameHeader(kind, Buffer.byteLength(payload)), Buffer.from(payload)]);
const endFrame = (rowCount: number): Buffer =>
  frameOf(
    FRAME_END,
    JSON.stringify({
      truncated: false,
      rowCount,
      elapsedMs: 1,
      generation: 1,
      projected: [],
      read: [],
      status: [],
      plan: null,
      error: null,
    } satisfies EngineEnd),
  );

describe("the result pipe", () => {
  test("an end frame that overtakes the head: run() resolves when the head comes, with every row and the end", { timeout: 30_000 }, async () => {
    const s = await standIn();
    let settled = false;
    const run = s.pool.run(job("SELECT 1"), never).finally(() => {
      settled = true;
    });
    await until("the job to be sent", () => s.sent.some((m) => m.t === "run"));
    s.pipe.write(Buffer.concat([frameOf(FRAME_ROWS, "[1]"), endFrame(1)]));
    await sleep(50);
    assert.equal(settled, false);
    // The process stays the job's until its head arrives: nothing else is sent to it.
    assert.equal(s.pool.stats().busy, 1);
    const next = s.pool.run(job("SELECT 2"), never);
    await sleep(20);
    assert.equal(s.sent.filter((m) => m.t === "run").length, 1);
    s.head();
    const result = await run;
    let text = "";
    for await (const c of result.rows) text += Buffer.from(c).toString("utf8");
    assert.equal(text, "[1]");
    assert.equal((await result.end).rowCount, 1);
    // Then the next job is the process's.
    await until("the next job to be sent", () => s.sent.filter((m) => m.t === "run").length === 2);
    s.pipe.write(endFrame(0));
    s.head();
    assert.equal((await (await next).end).rowCount, 0);
    assert.equal(s.pool.stats().served, 2);
  });

  test("a head that never comes after the end: the time limit still ends the job, and so does a request that goes away", { timeout: 30_000 }, async () => {
    const s = await standIn();
    const late = s.pool.run(job("SELECT 1", { timeoutMs: 300 }), never);
    await until("the job to be sent", () => s.sent.some((m) => m.t === "run"));
    s.pipe.write(endFrame(0));
    await assert.rejects(late, (e) => e instanceof QueryError && e.message === MSG.timeout(1) && e.outcome === "timeout");

    const t = await standIn();
    const gone = new AbortController();
    const left = t.pool.run(job("SELECT 1"), gone.signal);
    await until("the job to be sent", () => t.sent.some((m) => m.t === "run"));
    t.pipe.write(endFrame(0));
    await sleep(20);
    gone.abort(new Error("left"));
    await assert.rejects(left, /left/);
  });

  test("a result read slowly never has more than one unacknowledged chunk, however small its frames", { timeout: 30_000 }, async () => {
    const s = await standIn();
    const run = s.pool.run(job("SELECT n"), never);
    await until("the job to be sent", () => s.sent.some((m) => m.t === "run"));
    s.head();
    const result = await run;
    // Twenty small frames and the end, in one write: one `data` event holds them all.
    const frames = Array.from({ length: 20 }, (_, i) => frameOf(FRAME_ROWS, `${i ? "," : ""}[${i}]`));
    s.pipe.write(Buffer.concat([...frames, endFrame(20)]));
    const waiting = () =>
      (s.pool as unknown as { children: Set<{ job: { chunks: unknown[] } | null }> }).children.values().next().value?.job?.chunks.length ?? 0;
    let settled = false;
    void result.end.then(() => {
      settled = true;
    });
    const iterator = result.rows[Symbol.asyncIterator]();
    let text = "";
    for (let i = 0; i < 20; i++) {
      await sleep(5);
      assert.ok(waiting() <= 1, `${waiting()} chunks wait`);
      // The end is read once the last rows frame is: it isn't a chunk, and the last chunk is still served before it.
      assert.equal(settled, i === 19, `chunk ${i}`);
      const next = await iterator.next();
      assert.ok(!next.done);
      text += Buffer.from(next.value).toString("utf8");
    }
    assert.ok((await iterator.next()).done);
    assert.equal((await result.end).rowCount, 20);
    assert.deepEqual(
      JSON.parse(`[${text}]`),
      Array.from({ length: 20 }, (_, i) => [i]),
    );
  });

  test("a head too large for one IPC write, overtaken by its rows and end on the pipe, still settles every time", { timeout: 30_000 }, async () => {
    const { pool } = await poolOn(FILE, (c) => {
      c.budget.queryProcesses = 2;
      // The head is about 20 MB, held in several copies on its way out. The memory guard reads the process's RSS, which
      // on a busy machine (garbage collected late) passed 256 MB now and then; this test is about the pipe, not memory.
      c.budget.queryMemoryMb = 1024;
    });
    const sql = `SELECT ${Array(199).fill("x.*").join(",")} FROM (SELECT 1 AS "${"a".repeat(98_000)}") x`;
    const outcomes = await Promise.all(
      Array.from({ length: 8 }, async () => {
        // Before the fix neither the time limit nor an abort settled such a run, so the test gives up on its own.
        const read = (async () => {
          const r = await pool.run(job(sql, { timeoutMs: 10_000 }), never);
          for await (const _ of r.rows);
          return (await r.end).rowCount;
        })().catch((e: unknown) => (e instanceof Error ? e.message : String(e)));
        let timer: NodeJS.Timeout | undefined;
        const hung = new Promise<string>((r) => {
          timer = setTimeout(() => r("hung"), 15_000);
        });
        try {
          return await Promise.race([read, hung]);
        } finally {
          clearTimeout(timer);
        }
      }),
    );
    assert.deepEqual(outcomes, Array(8).fill(1));
    assert.equal(pool.stats().busy, 0);
  });
});

// ── The processes ─────────────────────────────────────────────────────────────────────

describe("query processes", () => {
  test("the files paths.ts names exist", () => {
    for (const entry of [QUERY_ENTRY, WATCHDOG_ENTRY, WRITER_ENTRY]) assert.ok(existsSync(entry), entry);
  });

  test("a query process whose parent is killed is gone within 2 s", async () => {
    const tempDir = mkdtempSync(join(root, "orphan-"));
    // The parent starts a query process, writes its pid, and stays until it is killed. It writes the pid as text:
    // console.log would print the number in colour whenever FORCE_COLOR is set, as node --test sets it for every
    // file when run in a colour terminal, and the pid would never be read.
    const code = `
      import { forkChild } from ${JSON.stringify(pathToFileURL(join(import.meta.dirname, "../src/data/child/fork.ts")).href)};
      const child = forkChild(${JSON.stringify(QUERY_ENTRY)}, { heapMb: 64, tempDir: ${JSON.stringify(tempDir)}, resultPipe: true });
      child.on("spawn", () => process.stdout.write(\`\${child.pid}\\n\`));
      setInterval(() => {}, 1000);
    `;
    const parent = spawn(process.execPath, ["--input-type=module", "-e", code], { stdio: ["ignore", "pipe", "inherit"] });
    const alive = (pid: number) => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    let pid: number | null = null;
    // The parent and its query process go whatever happens here: either left running would hold this file open.
    try {
      let out = "";
      parent.stdout.setEncoding("utf8");
      parent.stdout.on("data", (chunk: string) => {
        out += chunk;
      });
      let ended: string | null = null;
      parent.once("exit", (exitCode, signal) => {
        ended = `exited (${exitCode ?? signal})`;
      });
      parent.once("error", (e: NodeJS.ErrnoException) => {
        ended = `couldn't be started (${e.code ?? e.message})`;
      });
      await until(
        "the parent to start its query process",
        () => /^\d+\n/.test(out) || ended !== null,
        10_000,
        () => `It wrote ${JSON.stringify(out)}.`,
      );
      const written = /^(\d+)\n/.exec(out);
      assert.ok(written, `The parent ${ended} before starting a query process.`);
      const child = Number(written[1]);
      pid = child;
      // Give its watchdog time to start.
      await sleep(300);
      assert.ok(alive(child), "the query process runs");
      parent.kill("SIGKILL");
      const killed = Date.now();
      await until("the orphan to exit", () => !alive(child), 2500);
      assert.ok(Date.now() - killed <= 2500);
    } finally {
      parent.kill("SIGKILL");
      if (pid !== null && alive(pid)) process.kill(pid, "SIGKILL");
    }
  });

  test("a process killed mid-query answers crashed or out of memory, pauses the engine with a doubling pause, and quarantines the statement", async () => {
    const { pool, logs } = await poolOn(FILE, () => {}, { crashPauseMs: 400 });
    const slow = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < :max) SELECT count(*) FROM r";
    // The quarantine is by statement and sender, the gate key the job runs under.
    const gate = new QueryGate({ slots: 2, queue: 16, perKeyWaiting: 8, perKeyRunning: 2, waitMs: 30_000 });
    const as = <T>(key: string, work: () => Promise<T>): Promise<T> => gate.run(key, "query", never, work);
    const killMidQuery = async (signal: NodeJS.Signals): Promise<unknown> => {
      await until("an idle process", () => processesOf(pool).length === 1 && pool.stats().busy === 0 && pool.stats().pausedUntil === null, 10_000);
      const run = as("u:1", () => pool.run(job(slow, { params: [1e12], timeoutMs: 60_000 }), never)).then(
        () => null,
        (e: unknown) => e,
      );
      await until("the job to start", () => pool.stats().busy === 1);
      await sleep(100);
      processesOf(pool)[0].proc.kill(signal);
      return run;
    };

    const first = await killMidQuery("SIGTERM");
    assert.ok(first instanceof QueryError && first.message === MSG.crashed && first.outcome === "crash", String(first));
    const paused = Date.parse(pool.stats().pausedUntil ?? "") - Date.now();
    assert.ok(paused > 0 && paused <= 400, `${paused} ms`);
    await assert.rejects(pool.run(job("SELECT 1"), never), (e) => e instanceof DataUnavailable && e.message === MSG.restarting && (e.retryAfter ?? 0) >= 1);

    await sleep(450);
    const second = await killMidQuery("SIGKILL");
    assert.ok(second instanceof QueryError && second.message === MSG.oom, String(second));
    const doubled = Date.parse(pool.stats().pausedUntil ?? "") - Date.now();
    assert.ok(doubled > 500 && doubled <= 800, `${doubled} ms`);
    assert.ok(logs.some((l) => l.includes("reason=crash")));
    assert.ok(logs.some((l) => l.includes("reason=oom")));
    assert.equal(pool.stats().killed.crash, 2);

    await sleep(850);
    // The same statement, from the same sender, took two processes down: quarantined() says so for that sender only,
    // and run() refuses it too.
    assert.equal(pool.quarantined("u:1", slow), true);
    assert.equal(pool.quarantined("u:2", slow), false);
    assert.equal(pool.quarantined("u:1", "SELECT 1"), false);
    await assert.rejects(
      as("u:1", () => pool.run(job(slow, { params: [10] }), never)),
      (e) => e instanceof QueryError && e.message === MSG.quarantined && e.outcome === "quarantined",
    );
    // Someone else's is still run, and so is one sent outside the gate: without a key there is no sender to quarantine
    // for, and a shared one would refuse the statement for everyone.
    const read = async (): Promise<string> => {
      const r = await pool.run(job(slow, { params: [10] }), never);
      let text = "";
      for await (const c of r.rows) text += Buffer.from(c).toString("utf8");
      return text;
    };
    assert.equal(await as("u:2", read), "[10]");
    assert.equal(await read(), "[10]");
  });

  test("a statement whose process dies outside the gate is never quarantined", async () => {
    const { pool } = await poolOn(FILE, () => {}, { crashPauseMs: 10 });
    for (let i = 0; i < 2; i++) {
      await until("an idle process", () => processesOf(pool).length === 1 && pool.stats().busy === 0 && pool.stats().pausedUntil === null, 10_000);
      const run = pool.run(job(SPIN, { timeoutMs: 60_000 }), never).then(
        () => null,
        (e: unknown) => e,
      );
      await until("the job to start", () => pool.stats().busy === 1);
      await sleep(50);
      processesOf(pool)[0].proc.kill("SIGTERM");
      assert.ok((await run) instanceof QueryError);
    }
    assert.equal(pool.quarantined("", SPIN), false);
    await until("the pause to end", () => pool.stats().pausedUntil === null, 10_000);
    await until("an idle process", () => processesOf(pool).length === 1 && pool.stats().busy === 0, 10_000);
    await assert.rejects(pool.run(job(SPIN, { timeoutMs: 300 }), never), (e) => e instanceof QueryError && e.outcome === "timeout");
  });

  test("a removed temporary folder is made again before the next job", async () => {
    const { pool, logs } = await poolOn(FILE);
    await viaPool(pool, "SELECT 1");
    const [child] = processesOf(pool);
    rmSync(child.dir, { recursive: true, force: true });
    assert.ok(!existsSync(child.dir));
    const sort =
      "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 300000) SELECT n FROM r ORDER BY hex(randomblob(60)) LIMIT 1 OFFSET 299999";
    // This has failed a few times in full runs on a busy machine ("The query stopped unexpectedly") and never on its own:
    // the pool's log says how the process ended, so a failure names its cause.
    const sorted = await viaPool(pool, sort, { timeoutMs: 60_000 }).catch((e: unknown) => {
      throw new Error(`${e instanceof Error ? e.message : String(e)} Pool log: ${logs.join(" | ") || "(empty)"}`);
    });
    assert.equal(sorted.rows.length, 1);
    assert.ok(existsSync(child.dir));
  });

  test("a process that stops on an error of its own names the error in the pool's log", async () => {
    const { pool, logs } = await poolOn(FILE);
    await viaPool(pool, "SELECT 1");
    const [child] = processesOf(pool);
    // A message without a job makes the process throw outside SQLite, which it reports before exiting.
    child.proc.send({ t: "run" });
    await until("the exit to be logged", () => logs.some((l) => l.startsWith("data child exit kind=query")), 10_000);
    assert.ok(
      logs.some((l) => /^data child exit kind=query code=1 signal=none reason=crash error=TypeError$/.test(l)),
      logs.join(" | "),
    );
  });

  test("before a generation is open the engine is preparing; after close it is stopping", async () => {
    const { config } = dataConfig({}, null);
    config.budget = { ...config.budget, queryProcesses: 1, lazy: true };
    const pool = new QueryPool({ config, tempDir: mkdtempSync(join(root, "pool-")), log: () => {} });
    await pool.start();
    await assert.rejects(pool.run(job("SELECT 1"), never), (e) => e instanceof DataUnavailable && e.message === MSG.preparing);
    pool.reopen(1, FILE);
    assert.deepEqual((await viaPool(pool, "SELECT 1")).rows, [[1]]);
    await pool.close();
    await assert.rejects(pool.run(job("SELECT 1"), never), (e) => e instanceof DataUnavailable && e.message === MSG.stopping);
    assert.equal(pool.stats().processes, 0);
  });

  test("a file the processes can't open fails the engine after three starts", async () => {
    const { pool } = await poolOn(join(root, "missing.db"));
    await assert.rejects(pool.run(job("SELECT 1"), never), (e) => e instanceof DataUnavailable && e.message === MSG.unreachable);
    assert.ok(pool.report().failed);
    // A new generation clears it.
    pool.reopen(2, FILE);
    assert.deepEqual((await viaPool(pool, "SELECT 1")).rows, [[1]]);
  });
});
