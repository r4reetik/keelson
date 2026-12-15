// The portable helpers on SQLite: every case of test/helpers/helper-cases.ts
// runs through the functions a query process registers, behind its authorizer, with the
// job's clock where a case sets one. PostgreSQL runs the same cases in
// test/postgres-backend.test.ts, so the two backends can't answer differently.

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { QueryRunner } from "../src/data/sqlite/runner.ts";
import { FUNCTIONS } from "../src/data/sqlite/authorizer.ts";
import type { QueryJob } from "../src/data/types.ts";
import { HELPERS } from "../src/shared/data/helpers.ts";
import { namedTables, toPositional } from "../src/shared/data/sql-text.ts";
import { caseSql, caseValue, HELPER_CASES, returnsOf } from "./helpers/helper-cases.ts";
import { writeFixtureGeneration } from "./helpers/data-fixture.ts";

const dir = mkdtempSync(join(tmpdir(), "keelson-helpers-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const { file } = writeFixtureGeneration(dir, { generation: 1, entities: [{ entityId: 1, accounts: [{ accountId: "a-1", platform: "aws" }] }], rows: {} });
const runner = new QueryRunner({ file, tempDir: join(dir, "tmp"), widest: 199 });
after(() => runner.close());

/** One value from a statement run as a job, or the job's error message. */
async function answer(sql: string, clock: string | null): Promise<unknown> {
  const job: QueryJob = {
    id: 1,
    sql,
    positional: toPositional(sql, "sqlite").text,
    params: [],
    tables: namedTables(sql),
    scope: { key: "e:1", entities: [{ entityId: 1, accounts: ["a-1"] }], accounts: ["a-1"], narrowed: false, signature: "s" },
    limit: 10,
    maxBytes: 1_000_000,
    timeoutMs: 5000,
    plan: false,
    exportFile: null,
    clock,
  };
  let text = "";
  let failure: string | null = null;
  await runner.run(job, {
    head() {},
    async rows(chunk) {
      text += Buffer.from(chunk).toString("utf8");
    },
    failed(e) {
      failure = e.message;
    },
    async error(e) {
      failure = e.message;
    },
    async end() {},
  });
  if (failure !== null) throw new Error(failure);
  const rows = JSON.parse(`[${text}]`) as unknown[][];
  assert.equal(rows.length, 1);
  return rows[0][0];
}

describe("SQLite helpers", () => {
  test("every helper is registered and on the function allowlist", () => {
    for (const h of HELPERS) assert.ok(FUNCTIONS.has(h.name), h.name);
  });

  for (const c of HELPER_CASES) {
    const sql = caseSql(c, "sqlite");
    test(`${sql}${c.clock ? ` at ${c.clock}` : ""}`, async () => {
      const value = await answer(sql, c.clock ?? null);
      assert.deepEqual(caseValue(value, returnsOf(c)), c.expected);
    });
  }

  test("the date helpers read the real clock when the job sets none", async () => {
    const today = new Date().toISOString().slice(0, 10);
    const got = await answer("SELECT utc_today()", null);
    // A run across midnight UTC may see the next day.
    assert.ok(got === today || got === new Date(Date.now() + 5000).toISOString().slice(0, 10), String(got));
  });

  test("helpers are found by their names in any case, as SQL names are", async () => {
    assert.equal(await answer("SELECT SEVERITY_RANK('high')", null), 4);
  });
});
