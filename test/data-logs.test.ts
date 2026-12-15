// Errors and logs: every request that reaches the plane writes exactly one line of the
// shape LINE reads (written in src/data/plane.ts), and nothing else of it (no SQL,
// parameter, value, error message, scope ID or account ID); a body validateQuery
// refuses writes none; a refused query never reaches the server's error logging with
// its stack; each refusal gives the same MSG sentence on both backends; and each
// outcome a test can cause is the one written (ok, query, timeout, temp, cancelled,
// busy, moving, unavailable, and memory on SQLite). Every MSG entry is used somewhere
// in src/, so none is a sentence nobody can be shown.

import { after, before, describe, mock, test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { BACKENDS, dataApp, type DataApp, otherMarkers, query, twoEntityApp } from "./helpers/data.ts";
import { OTHER_LTD_MARKERS } from "../dev/mock/seed.ts";
import { MSG } from "../src/shared/data/messages.ts";
import { suggestTable } from "../src/shared/data/catalog.ts";
import { dataConfig } from "../src/data/config.ts";

const LINE =
  /^data (query|export) user=#(\d+) scope=(all|e|a|s) backend=(sqlite|postgres) ms=\d+ rows=(\d+) truncated=(no|rows|bytes) outcome=(ok|query|timeout|memory|temp|disk|cancelled|pressure|crash|quarantined|busy|moving|unavailable)$/;

/** A query that never ends on its own, on either backend: it stops at the time limit or when its request goes away. */
const RUNAWAY = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT count(*) AS n FROM r";

/**
 * A query that needs far more temporary space than a megabyte on either backend: the distinct pairs of five million rows,
 * which SQLite keeps in a temporary b-tree and PostgreSQL sorts or hashes past work_mem. Every value fits PostgreSQL's
 * 32-bit integer, so it is stopped for its space, never for an overflow.
 */
const SPILLS =
  "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5000000) SELECT count(*) AS n FROM (SELECT DISTINCT n * 7 % 1000003 AS x, n AS y FROM r) t";

/** The plane's `data query` and `data export` lines logged from index `from` on. */
const requestLines = (logs: string[], from: number): string[] => logs.slice(from).filter((l) => /^data (query|export) /.test(l));

/** One logged line, read into its fields; fails when it isn't of LINE's shape. */
function fields(line: string) {
  const m = LINE.exec(line);
  assert.ok(m, `not a line of the plane's log shape: ${line}`);
  return { kind: m[1], user: Number(m[2]), scope: m[3], backend: m[4], rows: Number(m[5]), truncated: m[6], outcome: m[7] };
}

/** Waits until the plane has logged `count` request lines since `from` (a stopped query logs once it has stopped). */
async function linesAfter(logs: string[], from: number, count = 1, ms = 15_000): Promise<string[]> {
  const until = Date.now() + ms;
  while (requestLines(logs, from).length < count && Date.now() < until) await new Promise((r) => setTimeout(r, 25));
  return requestLines(logs, from);
}

/** Every .ts file under a folder. */
function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sourceFiles(path) : path.endsWith(".ts") ? [path] : [];
  });
}

test("every entry of MSG is used somewhere in src/", () => {
  const text = sourceFiles("src")
    .filter((f) => !f.endsWith(join("shared", "data", "messages.ts")))
    .map((f) => readFileSync(f, "utf8"))
    .join("\n");
  const unused = Object.keys(MSG).filter((k) => !new RegExp(`\\bMSG\\.${k}\\b`).test(text));
  assert.deepEqual(unused, []);
});

for (const backend of BACKENDS) {
  describe(`errors and logs on ${backend.name}`, { skip: backend.skip }, () => {
    let app: DataApp;
    let admin: number;
    /** Account IDs, hostnames and emails from the mock data, and the parameter values the tests send. */
    let markers: string[];
    const PARAM_MARKER = "zqparamvalue7f3kzq";

    before(async () => {
      app = await twoEntityApp({ backend: await backend.target() });
      admin = app.repo.users.byUsername("admin")!.id;
      const names = new Set<string>([...otherMarkers(app), ...app.mockAccounts, ...app.otherAccounts, OTHER_LTD_MARKERS.owner, PARAM_MARKER]);
      for (const id of [...app.mockAccounts, ...app.otherAccounts]) {
        const snap = app.repo.scans.latest(id)?.snap;
        for (const z of snap?.zones ?? []) names.add(z.name);
      }
      markers = [...names].filter((m) => m.length >= 6);
    });
    after(async () => {
      await app?.cleanup();
    });

    const markersIn = (text: string) => markers.filter((m) => text.includes(m));

    test("each query and export logs exactly one line of LINE's fields, whatever its SQL, parameters, results and errors carry", async () => {
      const otherZone = app.repo.scans.latest(app.otherAccounts[0])?.snap?.zones?.[0]?.name ?? OTHER_LTD_MARKERS.entity;
      const two = [...app.mockAccounts.slice(0, 2)].sort().join(",");
      const cases: { request: Record<string, unknown>; scope: string; outcome: string }[] = [
        // A hostname in the SQL and in the rows.
        { request: { sql: `SELECT name FROM cloudflare_zones WHERE name = '${otherZone}'`, scope: "all" }, scope: "all", outcome: "ok" },
        // An email and a value in the parameters.
        {
          request: {
            sql: "SELECT count(*) AS n FROM findings WHERE owner = :owner OR note = :note",
            params: { owner: OTHER_LTD_MARKERS.owner, note: PARAM_MARKER },
            scope: "all",
          },
          scope: "all",
          outcome: "ok",
        },
        // An account ID in the SQL, the rows and the scope key.
        {
          request: { sql: `SELECT account_id FROM accounts WHERE account_id = '${app.mockAccounts[0]}'`, scope: `a:${app.mockAccounts[0]}` },
          scope: "a",
          outcome: "ok",
        },
        { request: { sql: "SELECT account_id FROM accounts", scope: `s:${two}` }, scope: "s", outcome: "ok" },
        { request: { sql: "SELECT count(*) AS n FROM findings", scope: `e:${app.mockGroup}@aws` }, scope: "e", outcome: "ok" },
        // An error that names what the SQL named.
        { request: { sql: `SELECT * FROM zq_${PARAM_MARKER}`, scope: `e:${app.mockGroup}` }, scope: "e", outcome: "query" },
      ];
      for (const c of cases) {
        const from = app.logs.length;
        const r = await query(app, c.request as never);
        const lines = await linesAfter(app.logs, from);
        assert.equal(lines.length, 1, `${c.request.sql}: ${lines.join(" | ")}`);
        const f = fields(lines[0]);
        assert.deepEqual(
          { kind: f.kind, user: f.user, scope: f.scope, backend: f.backend, outcome: f.outcome },
          { kind: "query", user: admin, scope: c.scope, backend: app.backend, outcome: c.outcome },
          String(c.request.sql),
        );
        if (c.outcome === "ok") {
          assert.equal(r.status, 200, r.raw.slice(0, 300));
          assert.equal(f.rows, r.body.rows.length);
          assert.equal(f.truncated, r.body.truncated === false ? "no" : r.body.truncated);
        } else assert.equal(r.status, 400);
      }

      const from = app.logs.length;
      const res = await app.call("/api/data/export", {
        method: "POST",
        body: JSON.stringify({ sql: "SELECT account_id, name FROM accounts WHERE name <> :x", params: { x: PARAM_MARKER }, scope: "all" }),
      });
      assert.equal(res.status, 200);
      await res.text();
      const lines = await linesAfter(app.logs, from);
      assert.equal(lines.length, 1);
      assert.deepEqual((({ kind, scope, outcome }) => ({ kind, scope, outcome }))(fields(lines[0])), { kind: "export", scope: "all", outcome: "ok" });
    });

    test("a body validateQuery refuses never reaches the plane, and isn't logged", async () => {
      const bodies: Record<string, unknown>[] = [
        { sql: "", scope: "all" },
        { sql: "DELETE FROM checks", scope: "all" },
        { sql: "SELECT 1; SELECT 2", scope: "all" },
        { sql: "SELECT ?", scope: "all" },
        { sql: "SELECT :missing AS x", scope: "all" },
        { sql: "SELECT 1", scope: "all", limit: -1 },
        { sql: 42, scope: "all" },
      ];
      for (const body of bodies) {
        const from = app.logs.length;
        const r = await query(app, body as never);
        assert.equal(r.status, 400, JSON.stringify(body));
        await new Promise((r) => setTimeout(r, 50));
        assert.deepEqual(requestLines(app.logs, from), [], JSON.stringify(body));
      }
    });

    test("each refusal gives its MSG sentence, the same on either backend, and none reaches the server's stack logging", async () => {
      const written: string[] = [];
      const spy = mock.method(process.stderr, "write", (chunk: unknown) => {
        written.push(String(chunk));
        return true;
      });
      try {
        const cases: [string, string][] = [
          // A missing table, and ones each backend refuses: the same sentence as missing.
          ["SELECT * FROM no_such_table", MSG.noTable("no_such_table", suggestTable("no_such_table"))],
          ["SELECT * FROM sqlite_master", MSG.noTable("sqlite_master", suggestTable("sqlite_master"))],
          ["SELECT * FROM fidnings", MSG.noTable("fidnings", suggestTable("fidnings"))],
          // A function that doesn't exist, and one SQLite refuses.
          ["SELECT no_such_function(1) AS x", MSG.noFunction("no_such_function")],
          ["SELECT load_extension('x') AS x", MSG.noFunction("load_extension")],
          // A write, a second statement and a parameter that isn't :name.
          ["DELETE FROM checks", MSG.readOnly],
          ["PRAGMA table_info(checks)", MSG.readOnly],
          ["SELECT 1 AS x; SELECT 2 AS y", MSG.oneStatement],
          ["SELECT $1 AS x", MSG.params],
          ["SELECT ? AS x", MSG.params],
        ];
        for (const [sql, message] of cases) {
          const r = await query(app, { sql, scope: `e:${app.mockGroup}` });
          assert.equal(r.status, 400, sql);
          assert.equal(r.body.code, "query", sql);
          assert.equal(r.body.error, message, sql);
        }
        // The time limit, which the tests set to 5 s.
        const from = app.logs.length;
        const r = await query(app, { sql: RUNAWAY, scope: `e:${app.mockGroup}` });
        assert.equal(r.status, 400);
        assert.equal(r.body.error, MSG.timeout(5));
        assert.equal(fields((await linesAfter(app.logs, from))[0]).outcome, "timeout");
        // Failures on the other data routes.
        assert.equal((await app.call("/api/data/export", { method: "POST", body: JSON.stringify({ sql: "SELECT * FROM nope", scope: "all" }) })).status, 400);
        assert.equal((await app.call("/api/data/schema?scope=e:999")).status, 404);
        assert.equal((await app.call("/api/data/coverage?scope=a:nope")).status, 404);
      } finally {
        spy.mock.restore();
      }
      const stacks = written.filter((w) => /\berror:|\n\s+at /.test(w));
      assert.deepEqual(stacks, [], "a data route's failure reached the server's error logging");
    });

    test("a query whose request goes away logs cancelled", async () => {
      const from = app.logs.length;
      const abort = new AbortController();
      const running = query(app, { sql: RUNAWAY, scope: `e:${app.mockGroup}` }, { signal: abort.signal }).catch(() => null);
      await new Promise((r) => setTimeout(r, 500));
      abort.abort();
      await running;
      const lines = await linesAfter(app.logs, from);
      assert.equal(lines.length, 1);
      assert.equal(fields(lines[0]).outcome, "cancelled");
    });

    test("one user's queries past their share of the queue log busy", async () => {
      // One slot (the tests' query processes) gives a user one running and eight waiting: twelve can't all fit, on any
      // number of PostgreSQL connections the tests use either.
      const from = app.logs.length;
      const aborts = Array.from({ length: 12 }, () => new AbortController());
      const busy: { status: number; body: any }[] = [];
      const answers = aborts.map((a) =>
        query(app, { sql: RUNAWAY, scope: `e:${app.mockGroup}` }, { signal: a.signal }).then(
          (r) => {
            if (r.status === 429) busy.push(r);
          },
          () => null,
        ),
      );
      const until = Date.now() + 10_000;
      while (!busy.length && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
      for (const a of aborts) a.abort();
      await Promise.all(answers);
      assert.ok(busy.length > 0, "no request was refused as busy");
      assert.equal(busy[0].body.error, MSG.busy);
      const outcomes = (await linesAfter(app.logs, from, 12)).map((l) => fields(l).outcome);
      assert.equal(outcomes.filter((o) => o === "busy").length, busy.length);
      assert.ok(
        outcomes.every((o) => o === "busy" || o === "cancelled"),
        outcomes.join(", "),
      );
    });

    test("a query on an entity an account is moving out of logs moving", async () => {
      const account = app.repo.accounts.get(app.mockAccounts.find((id) => app.repo.accounts.get(id)?.provider === "vercel") ?? app.mockAccounts[0])!;
      app.data.test.hold("move");
      try {
        app.repo.accounts.setEntity(account.id, app.otherLtd!);
        const until = Date.now() + 30_000;
        let line: string | null = null;
        while (Date.now() < until && !line) {
          const from = app.logs.length;
          const r = await query(app, { sql: "SELECT count(*) AS n FROM findings", scope: `e:${app.mockGroup}` });
          if (r.status === 503) {
            assert.equal(r.body.code, "data");
            assert.equal(r.body.error, MSG.moving);
            line = (await linesAfter(app.logs, from))[0];
          } else await new Promise((r) => setTimeout(r, 100));
        }
        assert.ok(line, "the move was never seen half-way");
        assert.equal(fields(line).outcome, "moving");
      } finally {
        app.data.test.hold(null);
        await app.idle(120_000);
        app.repo.accounts.setEntity(account.id, app.mockGroup);
        await app.idle(120_000);
      }
    });

    test("a query before the SQL data is ready logs unavailable", async (t) => {
      // Asked at once, before the new plane's writer has even started: its first build can't be done yet, though on an
      // empty store it can be quick, so a plane that is ready already is said, not asserted.
      const fresh = dataApp(await backend.target());
      try {
        const from = fresh.logs.length;
        const r = await query(fresh, { sql: "SELECT count(*) AS n FROM checks", scope: "all" });
        if (r.status === 200) return t.skip("the new plane finished its first build before the query reached it");
        assert.equal(r.status, 503);
        assert.equal(r.body.code, "data");
        assert.equal(r.body.error, MSG.preparing);
        const lines = await linesAfter(fresh.logs, from);
        assert.equal(lines.length, 1);
        assert.equal(fields(lines[0]).outcome, "unavailable");
      } finally {
        await fresh.cleanup();
      }
    });

    test("a query past its temporary space logs temp, with MSG.temp", async () => {
      // A megabyte of temporary space: on SQLite the query process's own guard, on PostgreSQL the hardened query
      // roles' temp_file_limit.
      const small = dataApp(await backend.target({ hardened: true, tempMb: 1 }), { config: { tempQuotaBytes: 1024 * 1024, timeoutMs: 120_000 } });
      try {
        await small.idle(180_000);
        const from = small.logs.length;
        const r = await query(small, { sql: SPILLS, scope: "all" });
        assert.equal(r.status, 400, r.raw.slice(0, 300));
        assert.equal(r.body.code, "query");
        assert.equal(r.body.error, MSG.temp(1));
        assert.equal(fields((await linesAfter(small.logs, from))[0]).outcome, "temp");
      } finally {
        await small.cleanup();
      }
    });

    if (backend.name === "SQLite")
      test("a query past its memory logs memory, with MSG.memory", async () => {
        // 32 MB, less than any Node.js process holds, so the query process's guard stops the query at its first look.
        const defaults = dataConfig({}, null).config;
        const small = dataApp(null, { config: { budget: { ...defaults.budget, queryProcesses: 1, queryMemoryMb: 32 }, timeoutMs: 30_000 } });
        try {
          await small.idle(180_000);
          const from = small.logs.length;
          const r = await query(small, { sql: RUNAWAY, scope: "all" });
          assert.equal(r.status, 400, r.raw.slice(0, 300));
          assert.equal(r.body.code, "query");
          assert.equal(r.body.error, MSG.memory(32));
          assert.equal(fields((await linesAfter(small.logs, from))[0]).outcome, "memory");
        } finally {
          await small.cleanup();
        }
      });

    test("nothing the plane logged holds an account ID, a hostname, an email or a parameter value", () => {
      assert.ok(app.logs.length > 0);
      assert.deepEqual(markersIn(app.logs.join("\n")), []);
    });
  });
}
