// The built-in starters and docs/data.md's examples: every widget's SQL and
// every example is portable, names only catalog tables, columns and helpers, selects every
// column it sorts by and counts "open" with is_open; every widget is a valid dashboard of
// its kind. On the full mock, on each backend, every one runs, gives a result its widget
// can draw, and gives the same rows on SQLite and PostgreSQL.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { BACKENDS, type DataApp, fullMockApp, normalise, rows } from "./helpers/data.ts";
import { STARTERS, starterOf } from "../src/shared/data/starters.ts";
import { columnTypes, sqlProblem, validateDashboard, widgetShape } from "../src/shared/data/dashboard.ts";
import { columnsOf, keyOf, TABLE_BY_NAME, TABLES } from "../src/shared/data/catalog.ts";
import { HELPERS } from "../src/shared/data/helpers.ts";
import { namedTables, staleNames } from "../src/shared/data/sql-text.ts";
import type { LogicalType } from "../src/shared/data/types.ts";
import type { QueryParamValue, QueryResult } from "../src/shared/data/api.ts";
import { DATA_DOC_EXAMPLES } from "../scripts/data-doc.ts";

/** Every SQL the starters and the docs hold, by a name that says where it is. */
const QUERIES: { name: string; sql: string; params: Record<string, QueryParamValue> }[] = [
  ...STARTERS.flatMap((s) => s.definition.widgets.filter((w) => w.sql).map((w) => ({ name: `builtin:${s.slug}/${w.id}`, sql: w.sql!, params: {} }))),
  ...DATA_DOC_EXAMPLES.map((e) => ({ name: `docs: ${e.title}`, sql: e.sql, params: e.params })),
];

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

/** An empty SQLite database of every catalog table, with each helper as a function that takes its arguments. */
function catalogDatabase(): DatabaseSync {
  const db = new DatabaseSync(":memory:");
  for (const t of TABLES) {
    const columns = columnsOf(t).map((c) => `${c.name} ${SQLITE_TYPE[c.type]}`);
    db.exec(`CREATE TABLE ${t.name} (${columns.join(", ")}, PRIMARY KEY (${keyOf(t).join(", ")}))`);
  }
  for (const name of new Set(HELPERS.map((h) => h.name))) {
    const args = HELPERS.find((h) => h.name === name)!.args.length;
    const takes = [() => null, (_a: unknown) => null, (_a: unknown, _b: unknown) => null, (_a: unknown, _b: unknown, _c: unknown) => null][args];
    db.function(name, { deterministic: true }, takes);
  }
  return db;
}

/** The items of a query's last ORDER BY, without ASC, DESC and NULLS FIRST or LAST; empty without one. */
function orderItems(sql: string): string[] {
  const at = sql.search(/\bORDER BY\b(?![\s\S]*\bORDER BY\b)/i);
  if (at < 0) return [];
  const tail = sql
    .slice(at + "ORDER BY".length)
    .replace(/\bLIMIT\b[\s\S]*$/i, "")
    .trim();
  // Commas inside parentheses aren't between items.
  const items: string[] = [];
  let depth = 0;
  let current = "";
  for (const ch of tail) {
    if (ch === "(") depth++;
    if (ch === ")") depth--;
    if (ch === "," && depth === 0) {
      items.push(current);
      current = "";
    } else current += ch;
  }
  items.push(current);
  return items.map((i) =>
    i
      .replace(/\bNULLS\s+(FIRST|LAST)\b/i, "")
      .replace(/\b(ASC|DESC)\b/i, "")
      .trim(),
  );
}

describe("the starters and the docs' examples, as text", () => {
  test("every starter is a valid dashboard, with a unique slug that starterOf finds", () => {
    assert.ok(STARTERS.length > 0);
    assert.equal(new Set(STARTERS.map((s) => s.slug)).size, STARTERS.length);
    for (const s of STARTERS) {
      const checked = validateDashboard(s.definition);
      assert.ok(checked.ok, `${s.slug}: ${checked.ok ? "" : `${checked.message} at ${checked.path}`}`);
      assert.deepEqual(checked.value, s.definition, `${s.slug} is stored as validateDashboard would keep it`);
      assert.equal(starterOf(`builtin:${s.slug}`), s);
      assert.ok(s.title && s.description, s.slug);
    }
    assert.equal(starterOf("builtin:nope"), null);
  });

  test("every starter fills its rows, and opens with a row of numbers that each say what they count", () => {
    for (const s of STARTERS) {
      const ws = s.definition.widgets;
      const rows = Math.max(...ws.map((w) => w.y + w.h));
      for (let y = 0; y < rows; y++)
        for (let x = 0; x < 12; x++)
          assert.equal(
            ws.filter((w) => x >= w.x && x < w.x + w.w && y >= w.y && y < w.y + w.h).length,
            1,
            `${s.slug}: a hole or an overlap at column ${x}, row ${y}`,
          );
      // Entities side by side is the one that compares, and starts with its chart.
      if (s.slug === "entities") continue;
      const first = ws.filter((w) => w.y === 0);
      assert.ok(first.length >= 3 && first.every((w) => w.kind === "number" && w.h === 2), `${s.slug} opens with numbers`);
      for (const w of first) assert.match(w.sql ?? "", /\bAS note\b/, `${s.slug}/${w.id} has a line under its number`);
    }
  });

  test("every query is portable, names only current catalog tables, and counts open findings with is_open", () => {
    for (const q of QUERIES) {
      assert.equal(sqlProblem(q.sql), null, q.name);
      assert.deepEqual(staleNames(q.sql), [], q.name);
      const tables = namedTables(q.sql);
      assert.ok(tables.length > 0, `${q.name} names no catalog table`);
      for (const t of tables) assert.ok(TABLE_BY_NAME.has(t), `${q.name}: ${t}`);
      assert.doesNotMatch(q.sql, /\bstatus\s*(=|IN\s*\()\s*'open'/i, `${q.name} counts open findings by status, not is_open`);
    }
  });

  test("every query names only catalog columns and helpers, and selects every column it sorts by", () => {
    const db = catalogDatabase();
    try {
      for (const q of QUERIES) {
        let statement: ReturnType<DatabaseSync["prepare"]>;
        try {
          statement = db.prepare(q.sql);
        } catch (e) {
          assert.fail(`${q.name}: ${(e as Error).message}`);
        }
        // A column is selected by its own name, or under an alias (w.name AS workload).
        const selected = statement.columns().flatMap((c) => [c.name, ...(c.column ? [c.column] : [])]);
        for (const item of orderItems(q.sql)) {
          const name = /^(?:[a-z_][a-z0-9_]*\.)?([a-z_][a-z0-9_]*)$/i.exec(item)?.[1];
          assert.ok(name !== undefined, `${q.name} sorts by an expression, ${item}: select it and sort by its name`);
          assert.ok(selected.includes(name), `${q.name} sorts by ${item}, which it doesn't select`);
        }
      }
    } finally {
      db.close();
    }
  });
});

/** What each backend answered for each query, normalised, to compare once both have run. */
const answers = new Map<string, Map<string, unknown>>();

for (const backend of BACKENDS) {
  describe(`the starters and the docs' examples on ${backend.name}`, { skip: backend.skip }, () => {
    let app: DataApp;
    const mine = new Map<string, unknown>();
    answers.set(backend.name, mine);

    test("run on the full mock, each giving a result its widget can draw", { timeout: 900_000 }, async () => {
      app = await fullMockApp({ backend: await backend.target() });
      try {
        let drawn = 0;
        for (const s of STARTERS)
          for (const w of s.definition.widgets) {
            if (!w.sql) continue;
            const name = `builtin:${s.slug}/${w.id}`;
            const result: QueryResult = await rows(app, w.sql, "all");
            assert.equal(result.error, null, name);
            assert.equal(result.truncated, false, `${name} was cut`);
            for (const c of result.columns)
              if (c.origin)
                assert.ok(
                  TABLE_BY_NAME.get(c.origin.table) && columnsOf(TABLE_BY_NAME.get(c.origin.table)!).some((d) => d.name === c.origin!.column),
                  `${name}: ${c.name} comes from ${c.origin.table}.${c.origin.column}, which isn't in the catalog`,
                );
            if (result.rows.length > 0 && w.kind !== "text") {
              const shape = widgetShape(w.kind, result.columns, columnTypes(result.columns, result.rows, w.options?.types), w.options);
              assert.ok(!("problem" in shape), `${name}: ${"problem" in shape ? shape.problem : ""}`);
              drawn++;
            }
            mine.set(name, normalise(result));
          }
        assert.ok(drawn > 0, "no starter widget had rows to draw on the full mock");
        for (const e of DATA_DOC_EXAMPLES) {
          const result = await rows(app, e.sql, "all", e.params);
          assert.equal(result.error, null, e.title);
          mine.set(`docs: ${e.title}`, normalise(result));
        }
        // The example of internet-reached resources keeps each thing its own row: two things of one name, kind and
        // place in different accounts were once grouped into one, with their findings added together.
        const reached = DATA_DOC_EXAMPLES.find((e) => e.title === "Cloud resources the internet reaches, with their open findings");
        assert.ok(reached, "the internet-reached resources example is in the docs");
        const byName = (result: QueryResult) =>
          result.rows.map((row) => Object.fromEntries(result.columns.map((c, i) => [c.name, row[i]])) as Record<string, unknown>);
        const reachedRows = byName(await rows(app, reached.sql, "all"));
        assert.ok(reachedRows.length > 0, "the full mock has internet-reached resources with open findings");
        const keys = reachedRows.map((r) => `${r.account_id}/${r.thing_key}`);
        assert.equal(new Set(keys).size, keys.length, "one row per thing");
        const perThing = await rows(
          app,
          [
            "SELECT t.account_id, t.thing_key, count(*) AS n FROM thing_reach t",
            "JOIN resource_findings rf ON rf.account_id = t.account_id AND rf.resource_key = t.resource_key",
            "JOIN findings f ON f.account_id = rf.account_id AND f.fingerprint = rf.fingerprint",
            "WHERE t.verdict = 'internet' AND f.is_open AND f.severity <> 'info'",
            "GROUP BY t.account_id, t.thing_key",
          ].join("\n"),
          "all",
        );
        const counts = new Map(byName(perThing).map((r) => [`${r.account_id}/${r.thing_key}`, Number(r.n)]));
        for (const r of reachedRows) assert.equal(Number(r.open_findings), counts.get(`${r.account_id}/${r.thing_key}`), `${r.thing}'s findings`);
        // A view of one entity runs them too.
        const entity = `e:${app.mockGroup}`;
        for (const q of QUERIES) assert.equal((await rows(app, q.sql, entity, q.params)).error, null, `${q.name} in ${entity}`);
      } finally {
        await app.cleanup();
      }
    });
  });
}

test("each starter widget and example gives the same rows on SQLite and PostgreSQL", { skip: BACKENDS.find((b) => b.skip)?.skip }, () => {
  const sqlite = answers.get("SQLite")!;
  const postgres = answers.get("PostgreSQL")!;
  assert.ok(sqlite.size > 0 && postgres.size > 0, "both backends ran");
  // `tables` (and the notes made from it) differ by design: SQLite lists what was read, PostgreSQL what the statement
  // names (docs/data.md, "SQLite and PostgreSQL"), so a column alias such as `AS findings` names the findings table there. The rows must agree.
  const rowsOf = (answer: unknown) => {
    const { tables: _tables, notes: _notes, ...rest } = answer as Record<string, unknown>;
    return rest;
  };
  for (const [name, answer] of sqlite) assert.deepEqual(rowsOf(postgres.get(name)), rowsOf(answer), name);
});
