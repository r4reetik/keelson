// The SQL data and saved-item routes (src/server/routes/data.ts and saved.ts): every
// route's guards (sign-in, a new password first, JSON bodies, other sites, 1 MB), scope
// keys a limited user can't see answering exactly as unknown ones, SQL turned off while
// saved items still work, and a PostgreSQL that hasn't passed its self-test keeping SQL
// from limited users. A scripted plane then checks what the routes themselves do with
// each answer a plane can give: the result's order and status, refusals before the
// plane, error statuses and Retry-After, the client going away, the CSV download and
// its cleanup, and the bulk triage lookup.

import { after, before, describe, mock, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, existsSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeApp, type TestApp } from "./helpers/app.ts";
import { pgSandbox, PG_SKIP, type PgTarget } from "./helpers/postgres.ts";
import { scriptedApp, sql, type Caller } from "./helpers/data.ts";
import { installMockCloudflare } from "../dev/mock/cloudflare.ts";
import { seedAccount } from "../dev/mock/accounts.ts";
import { Busy, DataUnavailable, QueryError } from "../src/data/errors.ts";
import type { PlaneRequest } from "../src/data/types.ts";
import type { DataStatus, QueryResult, QueryTrailer } from "../src/shared/data/api.ts";
import { MSG } from "../src/shared/data/messages.ts";

const read = async (res: Response): Promise<any> => res.json();
const DATA_ROUTE = /^\/api\/data\/|^\/api\/findings\/triage$/;
const SAVED_ROUTE = /^\/api\/(queries|dashboards)(\/|$)/;

/** Every data and saved-item route the app registered, with a path to call it by. */
function routesOf(app: TestApp["app"]): { method: string; path: string; call: string; scoped: boolean }[] {
  const seen = new Set<string>();
  const out: { method: string; path: string; call: string; scoped: boolean }[] = [];
  for (const r of app.routes) {
    if (r.method === "ALL" || !(DATA_ROUTE.test(r.path) || SAVED_ROUTE.test(r.path))) continue;
    const key = `${r.method} ${r.path}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ method: r.method, path: r.path, call: r.path.replace(":id", "1"), scoped: DATA_ROUTE.test(r.path) });
  }
  return out;
}

const send = (as: Caller, route: { method: string; call: string }, o: { scope?: string; body?: unknown; headers?: Record<string, string> } = {}) => {
  const get = route.method === "GET";
  const path = get && o.scope ? `${route.call}${route.call.includes("?") ? "&" : "?"}scope=${encodeURIComponent(o.scope)}` : route.call;
  const body = get ? undefined : JSON.stringify(o.body ?? { sql: "SELECT 1", ...(o.scope ? { scope: o.scope } : {}) });
  return as.call(path, { method: route.method, ...(body === undefined ? {} : { body }), ...(o.headers ? { headers: o.headers } : {}) });
};

describe("guards on every data and saved-item route", () => {
  let app: TestApp;
  let other: number;
  before(() => {
    app = makeApp({ configured: true });
    other = app.repo.entities.create("Other Ltd").id;
  });
  after(() => app.cleanup());

  test("the walk finds every data and saved-item route", () => {
    const listed = routesOf(app.app).map((r) => `${r.method} ${r.path}`);
    for (const r of [
      "GET /api/data/schema",
      "GET /api/data/coverage",
      "POST /api/data/query",
      "POST /api/data/export",
      "GET /api/data/status",
      "POST /api/data/rebuild",
      "POST /api/data/check",
      "GET /api/findings/triage",
      "GET /api/queries",
      "POST /api/queries",
      "PUT /api/queries/:id/sharing",
      "POST /api/dashboards/import",
      "GET /api/dashboards/:id/export",
    ])
      assert.ok(listed.includes(r), r);
  });

  test("nobody signed in gets 401, and someone with a one-time password 403 code password", async () => {
    const fresh = app.repo.users.create({ username: "fresh", name: null, role: "admin", passwordHash: "", mustChangePassword: true, createdBy: null });
    const cookie = `keelson_session=${app.auth.startSession(fresh.id)}`;
    for (const route of routesOf(app.app)) {
      const anon = await send({ call: (p, i = {}) => app.call(p, { ...i, anonymous: true }), json: app.json }, route);
      assert.equal(anon.status, 401, `${route.method} ${route.path}`);
      assert.equal((await read(anon)).code, "auth");
      const res = await send({ call: (p, i = {}) => app.call(p, { ...i, headers: { ...(i.headers as object), cookie } }), json: app.json }, route);
      assert.equal(res.status, 403, `${route.method} ${route.path}`);
      assert.equal((await read(res)).code, "password");
    }
  });

  test("a change must be JSON, from this site, and at most 1 MB", async () => {
    for (const route of routesOf(app.app).filter((r) => r.method !== "GET")) {
      const label = `${route.method} ${route.path}`;
      assert.equal((await send(app, route, { headers: { "content-type": "text/plain" } })).status, 415, label);
      assert.equal((await send(app, route, { headers: { origin: "https://elsewhere.example" } })).status, 403, label);
      assert.equal((await send(app, route, { headers: { "sec-fetch-site": "cross-site" } })).status, 403, label);
      const big = await send(app, route, { body: { sql: `SELECT '${"x".repeat(1_000_001)}'` } });
      assert.equal(big.status, 413, label);
    }
  });

  test("a limited user's scope keys for another entity answer exactly as unknown ones", async () => {
    const mockEntity = app.repo.accounts.list()[0].entityId;
    const limited = app.limitedAs("analyst", [mockEntity]);
    for (const route of routesOf(app.app).filter((r) => r.scoped)) {
      const hidden = await send(limited, route, { scope: `e:${other}` });
      const unknown = await send(limited, route, { scope: "e:999" });
      assert.equal(hidden.status, 404, `${route.method} ${route.path}`);
      assert.equal(unknown.status, 404);
      const [a, b] = [await read(hidden), await read(unknown)];
      assert.deepEqual(a, b, `${route.method} ${route.path}: the same body`);
      assert.equal(a.code, "scope");
    }
  });

  test("with SQL off, every data route but status answers 503 MSG.off, and saved items still work", async () => {
    for (const route of routesOf(app.app).filter((r) => r.scoped)) {
      const res = await send(app, route, route.path === "/api/data/rebuild" || route.path === "/api/data/check" ? { body: {} } : {});
      if (route.path === "/api/data/status") {
        assert.equal(res.status, 200);
        assert.deepEqual(await read(res), {
          backend: "off",
          state: "off",
          sql: false,
          generation: null,
          builtAt: null,
          updatedAt: null,
          behind: [],
          progress: null,
        });
        continue;
      }
      assert.equal(res.status, 503, `${route.method} ${route.path}`);
      assert.deepEqual(await read(res), { error: MSG.off, code: "data" });
    }
    const created = await app.call("/api/queries", {
      method: "POST",
      body: JSON.stringify({ title: "Ready for later", sql: "SELECT count(*) AS n FROM findings" }),
    });
    assert.equal(created.status, 201);
    const q = await read(created);
    assert.equal(
      (await app.call(`/api/queries/${q.id}`, { method: "PUT", body: JSON.stringify({ title: "Renamed", sql: q.sql, updatedAt: q.updatedAt }) })).status,
      200,
    );
    assert.equal(
      (await app.call(`/api/queries/${q.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "instance", entityId: null }) })).status,
      200,
    );
    const board = await app.call("/api/dashboards", {
      method: "POST",
      body: JSON.stringify({ title: "Board", definition: { format: 1, params: [], widgets: [] } }),
    });
    assert.equal(board.status, 201);
    assert.equal((await app.call(`/api/dashboards/${(await read(board)).id}/export`)).status, 200);
    assert.equal((await app.call(`/api/queries/${q.id}`, { method: "DELETE", body: "{}" })).status, 200);
  });
});

describe("a PostgreSQL that hasn't passed its self-test", { skip: PG_SKIP }, () => {
  let pg: PgTarget | null = null;
  let app: TestApp & { data: NonNullable<TestApp["data"]> };
  before(async () => {
    pg = await pgSandbox({ hardened: false });
    if (!pg) throw new Error("KEELSON_TEST_POSTGRES_URL is set, but no sandbox was made.");
    app = makeApp({ configured: true, data: { backend: "postgres", config: { owner: pg.owner, rolePrefix: pg.prefix } } });
    await app.idle(120_000);
  });
  after(async () => {
    await app?.cleanup();
    await pg?.drop();
  });

  test("keeps SQL from limited users on every data route but status, and lets unlimited users query", async () => {
    const entity = app.repo.accounts.list()[0].entityId;
    const limited = app.limitedAs("analyst", [entity]);
    for (const route of routesOf(app.app).filter((r) => r.scoped && r.path !== "/api/data/rebuild" && r.path !== "/api/data/check")) {
      const res = await send(limited, route, { scope: `e:${entity}` });
      if (route.path === "/api/data/status") {
        assert.equal(res.status, 200);
        assert.equal((await read(res)).sql, false);
        continue;
      }
      assert.deepEqual([res.status, await read(res)], [403, { error: MSG.limited, code: "role" }], `${route.method} ${route.path}`);
    }
    const session = await limited.json("/api/session");
    assert.deepEqual([session.sql, session.sqlReason], [false, "limited"]);
    const r = await sql(app, "SELECT count(*) AS n FROM checks", "all");
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.ok(r.body.rows[0][0] > 0);
  });
});

// ── What the routes do with a plane's answers ─────────────────────────────────────

const TRAILER: QueryTrailer = {
  truncated: false,
  elapsedMs: 3,
  backend: "sqlite",
  tables: [{ table: "findings", scope: "account", applies: 1, read: 1, partial: 0, unknown: 0 }],
  notes: [],
  freshness: { state: "ready", generation: 4, version: "4:12", asOf: "2026-12-01T00:00:00.000Z", behind: [], frozenAt: null },
  plan: null,
  error: null,
};
const enc = new TextEncoder();
async function* chunks(parts: string[], wait?: AbortSignal): AsyncGenerator<Uint8Array> {
  for (const p of parts) yield enc.encode(p);
  if (wait) await new Promise<void>((resolve) => (wait.aborted ? resolve() : wait.addEventListener("abort", () => resolve(), { once: true })));
}
const STATUS: DataStatus = { backend: "sqlite", state: "ready", sql: true, generation: 4, builtAt: null, updatedAt: null, behind: [], progress: null };

/** A plane that records what it was asked and answers as `o` says. */
function scripted(
  o: {
    sqlFor?: boolean;
    backend?: "sqlite" | "postgres";
    query?: (req: PlaneRequest, signal: AbortSignal) => Promise<unknown> | unknown;
    exportCsv?: (req: PlaneRequest, signal: AbortSignal) => Promise<unknown>;
    /** The plane's own configuration, which the routes read the row limit and backend from. */
    config?: { backend: "sqlite" | "postgres"; rows: number };
  } = {},
) {
  const calls = { query: [] as PlaneRequest[], signals: [] as AbortSignal[], exports: [] as PlaneRequest[], rebuild: 0, recheck: 0, scopes: [] as string[] };
  const plane = {
    ...(o.config ? { config: o.config } : {}),
    sqlFor: () => o.sqlFor ?? true,
    status: () => ({ ...STATUS, backend: o.backend ?? "sqlite" }),
    schema: (scope: { key: string }) => {
      calls.scopes.push(scope.key);
      return { backend: "sqlite", tables: [], helpers: [{ name: "days_ago", signature: "days_ago(n)", returns: "date", description: "A date n days ago." }] };
    },
    coverage: (scope: { key: string }) => {
      calls.scopes.push(scope.key);
      return { tables: [], notes: [] };
    },
    query: async (req: PlaneRequest, signal: AbortSignal) => {
      calls.query.push(req);
      calls.signals.push(signal);
      if (o.query) return o.query(req, signal);
      return { columns: [{ name: "n", type: "integer", origin: null }], rows: chunks(["[1]", ",[2]"]), trailer: Promise.resolve(TRAILER) };
    },
    exportCsv: async (req: PlaneRequest, signal: AbortSignal) => {
      calls.exports.push(req);
      calls.signals.push(signal);
      if (!o.exportCsv) throw new Error("no export scripted");
      return o.exportCsv(req, signal);
    },
    rebuild: () => {
      calls.rebuild++;
    },
    recheck: async () => {
      calls.recheck++;
    },
  };
  return { plane, calls };
}

/** What the server wrote to stderr while fn ran (errors, and stacks onError logs). */
async function stderrOf(fn: () => Promise<void>): Promise<string> {
  let text = "";
  const spy = mock.method(process.stderr, "write", (chunk: string | Uint8Array) => {
    text += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString();
    return true;
  });
  try {
    await fn();
  } finally {
    spy.mock.restore();
  }
  return text;
}

describe("what the query route does with a plane's answers", () => {
  test("a result is written in QueryResult's key order, with the rows as the plane gives them", async () => {
    const { plane } = scripted();
    const app = scriptedApp(plane);
    const res = await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT n FROM t", scope: "all" }) });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "application/json; charset=utf-8");
    assert.equal(res.headers.get("cache-control"), "no-store");
    const body = (await read(res)) as QueryResult;
    assert.deepEqual(Object.keys(body), ["columns", "rows", "truncated", "elapsedMs", "backend", "tables", "notes", "freshness", "plan", "error"]);
    assert.deepEqual(body, { columns: [{ name: "n", type: "integer", origin: null }], rows: [[1], [2]], ...TRAILER });
  });

  test("the plane gets the user, the gate key, the resolved scope and the checked request", async () => {
    const { plane, calls } = scripted();
    const app = scriptedApp(plane);
    const entity = app.repo.entities.create("Acme").id;
    const analyst = app.limitedAs("analyst", [entity]);
    await analyst.call("/api/data/query", {
      method: "POST",
      body: JSON.stringify({ sql: "SELECT :a AS a, :b AS b", params: { a: "x", b: 2 }, scope: `e:${entity}`, limit: 50, plan: true }),
    });
    await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
    const [first, second] = calls.query;
    assert.equal(first.user.id, analyst.id);
    assert.equal(first.gateKey, `u:${analyst.id}`);
    assert.equal(first.scope.key, `e:${entity}`);
    assert.deepEqual([first.sql, first.params, first.limit, first.plan], ["SELECT :a AS a, :b AS b", { a: "x", b: 2 }, 50, true]);
    assert.deepEqual([second.scope.key, second.limit, second.plan, second.params], ["all", 1000, false, {}]);
    // Without sign-in the proxy user is 0, so the gate shares slots by address instead.
    const open = scriptedApp(scripted().plane, { insecureNoAuth: true });
    const s = scripted();
    const noAuth = scriptedApp(s.plane, { insecureNoAuth: true });
    await noAuth.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
    assert.match(s.calls.query[0].gateKey, /^a:/);
    open.cleanup();
  });

  test("a body validateQuery refuses never reaches the plane", async () => {
    const { plane, calls } = scripted();
    const app = scriptedApp(plane);
    const refusals: [unknown, string, number?][] = [
      [{}, MSG.empty],
      [{ sql: "   " }, MSG.empty],
      [{ sql: "  DELETE FROM findings" }, MSG.readOnly, 2],
      [{ sql: "SELECT 1; SELECT 2" }, MSG.oneStatement, 10],
      [{ sql: "SELECT :sev" }, "Give a value for :sev."],
      [{ sql: "SELECT 1", params: { sev: "high" } }, "The query doesn't use :sev. Remove its value."],
      [{ sql: "SELECT :v", params: { v: "a\u0000b" } }, MSG.nul],
      [{ sql: "SELECT :v", params: { v: "x".repeat(10_001) } }, "The value of :v is too long: values are up to 10,000 characters."],
      [{ sql: "SELECT :v", params: { v: { nested: true } } }, "The value of :v must be text, a number, true, false or empty."],
      [{ sql: "SELECT 1", params: { "Bad-Name": 1 } }, MSG.params],
      [{ sql: "SELECT 1", limit: 0 }, "Ask for 1 to 10,000 rows: KEELSON_QUERY_ROWS sets the most a query returns."],
      [{ sql: "SELECT 1", limit: 10_001 }, "Ask for 1 to 10,000 rows: KEELSON_QUERY_ROWS sets the most a query returns."],
      [{ sql: "SELECT 1", limit: 2.5 }, "Ask for 1 to 10,000 rows: KEELSON_QUERY_ROWS sets the most a query returns."],
      [{ sql: "SELECT 1", plan: "yes" }, "Show plan is either on or off."],
      [{ sql: "SELECT * FROM __kd_meta" }, MSG.noTable("__kd_meta", null), 14],
    ];
    for (const [body, error, position] of refusals) {
      const res = await app.call("/api/data/query", { method: "POST", body: JSON.stringify(body) });
      assert.equal(res.status, 400, JSON.stringify(body).slice(0, 60));
      assert.deepEqual(await read(res), { error, code: "query", ...(position === undefined ? {} : { position }) });
    }
    assert.equal(calls.query.length, 0);
    // Show plan is SQLite's only.
    const pg = scripted({ backend: "postgres" });
    const onPg = scriptedApp(pg.plane);
    const planned = await onPg.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1", plan: true }) });
    assert.deepEqual([planned.status, await read(planned)], [400, { error: MSG.plan, code: "query" }]);
    assert.equal(pg.calls.query.length, 0);
  });

  test("a failure before the result answers its own status, never a stack in the log", async () => {
    const cases: [unknown, number, Record<string, unknown>, string | null][] = [
      [new QueryError(MSG.noTable("orders", "findings"), 14), 400, { error: MSG.noTable("orders", "findings"), code: "query", position: 14 }, null],
      [new QueryError(MSG.timeout(5), null, "timeout"), 400, { error: MSG.timeout(5), code: "query" }, null],
      [new DataUnavailable(MSG.preparing, 30), 503, { error: MSG.preparing, code: "data" }, "30"],
      [new DataUnavailable(MSG.moving, null, "moving"), 503, { error: MSG.moving, code: "data" }, null],
      [new Busy(MSG.busy), 429, { error: MSG.busy, code: "busy" }, "5"],
      [new Error("owner@other-ltd.example leaked"), 500, { error: "Internal error" }, null],
    ];
    for (const [thrown, statusCode, body, retryAfter] of cases) {
      const app = scriptedApp(
        scripted({
          query: () => {
            throw thrown;
          },
        }).plane,
      );
      let res: Response | null = null;
      const logged = await stderrOf(async () => {
        res = await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
      });
      const r = res as unknown as Response;
      assert.equal(r.status, statusCode);
      assert.deepEqual(await read(r), body);
      assert.equal(r.headers.get("retry-after"), retryAfter);
      assert.doesNotMatch(logged, /\n\s+at /, "no stack");
      assert.doesNotMatch(logged, /other-ltd/, "no message text");
      if (statusCode === 500) assert.match(logged, /data query failed: Error/);
      else assert.equal(logged, "");
      app.cleanup();
    }
  });

  test("a failure within the first megabyte gets its own status; after it, 200 with the error and the rows so far", async () => {
    const early = scriptedApp(
      scripted({
        query: () => ({
          columns: [{ name: "n", type: "integer", origin: null }],
          rows: chunks(["[1]"]),
          trailer: Promise.resolve({ ...TRAILER, error: { message: MSG.memory(256), position: null } }),
        }),
      }).plane,
    );
    const a = await early.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
    assert.deepEqual([a.status, await read(a)], [400, { error: MSG.memory(256), code: "query" }]);

    const big = `["${"x".repeat(1_100_000)}"]`;
    const late = scriptedApp(
      scripted({
        query: () => ({
          columns: [{ name: "s", type: "text", origin: null }],
          rows: chunks([big, ',["after"]']),
          trailer: Promise.resolve({ ...TRAILER, truncated: false, error: { message: MSG.timeout(5), position: null } }),
        }),
      }).plane,
    );
    const b = await late.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
    assert.equal(b.status, 200);
    const body = (await read(b)) as QueryResult;
    assert.equal(body.rows.length, 2);
    assert.equal(body.rows[1][0], "after");
    assert.deepEqual(body.error, { message: MSG.timeout(5), position: null });
  });

  test("a failure that isn't the query's own, held within the first megabyte, is 503 code data", async () => {
    for (const message of [MSG.diskFull, MSG.unreachable, MSG.moving, MSG.restarting]) {
      const app = scriptedApp(
        scripted({
          query: () => ({
            columns: [{ name: "n", type: "integer", origin: null }],
            rows: chunks(["[1]"]),
            trailer: Promise.resolve({ ...TRAILER, error: { message, position: null } }),
          }),
        }).plane,
      );
      const r = await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
      assert.deepEqual([r.status, await read(r)], [503, { error: message, code: "data" }], message);
      app.cleanup();
    }
  });

  test("a query's row limit and backend are the plane's own, not the environment's", async () => {
    const { plane, calls } = scripted({ config: { backend: "postgres", rows: 50 } });
    const app = scriptedApp(plane);
    const over = await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1", limit: 51 }) });
    assert.deepEqual([over.status, (await read(over)).error], [400, MSG.rows(50)]);
    const most = await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1", limit: 50 }) });
    assert.equal(most.status, 200);
    await most.text();
    // With no limit, the default is held to the plane's most.
    const plain = await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
    await plain.text();
    assert.deepEqual(
      calls.query.map((q) => q.limit),
      [50, 50],
    );
    // Show plan is refused as the plane's backend (PostgreSQL) refuses it.
    const plan = await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1", plan: true }) });
    assert.deepEqual([plan.status, (await read(plan)).error], [400, MSG.plan]);
  });

  test("the routes' own refusals are MSG's sentences", async () => {
    const app = scriptedApp(scripted().plane);
    const refusal = async (path: string, body: unknown) => (await read(await app.call(path, { method: "POST", body: JSON.stringify(body) }))).error;
    const q = (body: Record<string, unknown>) => refusal("/api/data/query", { sql: "SELECT :a AS a", params: { a: 1 }, ...body });
    assert.equal(await q({ params: [1] }), MSG.paramsObject);
    assert.equal(await q({ params: Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`p${i}`, 1])) }), MSG.tooManyParams(50));
    assert.equal(await q({ params: { a: "x".repeat(10_001) } }), MSG.paramTooLong("a", 10_000));
    assert.equal(await q({ params: { a: { x: 1 } } }), MSG.paramType("a"));
    assert.equal(await q({ params: {} }), MSG.paramMissing("a"));
    assert.equal(await q({ params: { a: 1, b: 2 } }), MSG.paramUnused("b"));
    assert.equal(await q({ plan: "yes" }), MSG.planFlag);
    assert.equal(await q({ limit: 0 }), MSG.rows(10_000));
    assert.equal(await refusal("/api/data/export", { sql: "SELECT 1", filename: "x".repeat(121) }), MSG.filename(120));
    const many = Array.from({ length: 201 }, (_, i) => `fp=${i.toString(16).padStart(20, "0")}`).join("&");
    assert.deepEqual(await read(await app.call(`/api/findings/triage?${many}`)), { error: MSG.triageMax(200), code: "query" });
  });

  test("a client that goes away stops its query", async () => {
    let seen: AbortSignal | null = null;
    const app = scriptedApp(
      scripted({
        query: (_req, signal) => {
          seen = signal;
          return {
            columns: [{ name: "s", type: "text", origin: null }],
            rows: chunks([`["${"y".repeat(1_100_000)}"]`], signal),
            trailer: new Promise(() => {}),
          };
        },
      }).plane,
    );
    const res = await app.call("/api/data/query", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
    assert.equal(res.status, 200);
    const reader = res.body!.getReader();
    await reader.read();
    assert.equal((seen as AbortSignal | null)?.aborted, false);
    await reader.cancel();
    assert.equal((seen as AbortSignal | null)?.aborted, true);
  });

  test("a user sqlFor refuses gets 403 code role on every data route but status", async () => {
    const { plane, calls } = scripted({ sqlFor: false });
    const app = scriptedApp(plane);
    for (const route of routesOf(app.app).filter((r) => r.scoped)) {
      const res = await send(
        app,
        route,
        route.method === "GET" ? {} : { body: route.path.endsWith("query") || route.path.endsWith("export") ? { sql: "SELECT 1" } : {} },
      );
      if (route.path === "/api/data/status") {
        assert.equal(res.status, 200);
        continue;
      }
      assert.deepEqual([res.status, await read(res)], [403, { error: MSG.limited, code: "role" }], `${route.method} ${route.path}`);
    }
    assert.deepEqual([calls.query.length, calls.exports.length, calls.rebuild], [0, 0, 0]);
  });
});

describe("the other data routes", () => {
  let dir: string;
  before(() => {
    dir = mkdtempSync(join(tmpdir(), "keelson-export-test-"));
  });
  after(() => rmSync(dir, { recursive: true, force: true }));

  const exporting = (first: false | "rows" | "bytes", text: string) => {
    let n = 0;
    let truncated = first;
    const cleaned = { count: 0 };
    const s = scripted({
      exportCsv: async () => {
        const file = join(dir, `export-${n++}.csv`);
        writeFileSync(file, text);
        return {
          file,
          truncated,
          rowCount: 1,
          cleanup: async () => {
            cleaned.count++;
            rmSync(file, { force: true });
          },
        };
      },
    });
    return {
      ...s,
      cleaned,
      file: () => join(dir, `export-${n - 1}.csv`),
      /** What the next exports say about being cut. */
      cut: (next: false | "rows" | "bytes") => {
        truncated = next;
      },
    };
  };

  test("an export is sent as a CSV attachment with its length and whether it was cut, then deleted", async () => {
    const csv = "\ufeffa,b\r\n1,2\r\n";
    const e = exporting("rows", csv);
    const app = scriptedApp(e.plane);
    const res = await app.call("/api/data/export", {
      method: "POST",
      body: JSON.stringify({ sql: "SELECT 1 AS a, 2 AS b", filename: "My report/2026!", limit: 5, plan: true }),
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "text/csv; charset=utf-8");
    assert.equal(res.headers.get("content-disposition"), 'attachment; filename="My-report-2026.csv"');
    assert.equal(res.headers.get("content-length"), String(Buffer.byteLength(csv)));
    assert.equal(res.headers.get("x-keelson-truncated"), "rows");
    assert.equal(res.headers.get("x-keelson-rows"), "1", "and how many rows it holds, since the web can't know the operator's limit");
    assert.equal(Buffer.from(await res.arrayBuffer()).toString("utf8"), csv);
    assert.equal(e.cleaned.count, 1);
    assert.equal(existsSync(e.file()), false);
    assert.equal(e.calls.exports[0].plan, false, "an export is never a plan");

    e.cut(false);
    const plain = await app.call("/api/data/export", { method: "POST", body: JSON.stringify({ sql: "SELECT 1", filename: "///" }) });
    assert.equal(plain.headers.get("content-disposition"), `attachment; filename="keelson-query-${new Date().toISOString().slice(0, 10)}.csv"`);
    assert.equal(plain.headers.get("x-keelson-truncated"), "false");
    await plain.arrayBuffer();
    const long = await app.call("/api/data/export", { method: "POST", body: JSON.stringify({ sql: "SELECT 1", filename: "f".repeat(121) }) });
    assert.equal(long.status, 400);
  });

  test("an export's file is deleted when the client goes away before reading it", async () => {
    const e = exporting(false, "a\r\n".repeat(100_000));
    const app = scriptedApp(e.plane);
    const res = await app.call("/api/data/export", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
    await res.body!.cancel();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(e.cleaned.count, 1);
    assert.equal(existsSync(e.file()), false);
  });

  test("an export the plane refuses answers like a query", async () => {
    const app = scriptedApp(
      scripted({
        exportCsv: async () => {
          throw new Busy(MSG.busy);
        },
      }).plane,
    );
    const res = await app.call("/api/data/export", { method: "POST", body: JSON.stringify({ sql: "SELECT 1" }) });
    assert.deepEqual([res.status, res.headers.get("retry-after"), await read(res)], [429, "5", { error: MSG.busy, code: "busy" }]);
  });

  test("schema, coverage and status come from the plane for the request's scope", async () => {
    const { plane, calls } = scripted();
    const app = scriptedApp(plane);
    const entity = app.repo.entities.create("Acme").id;
    const schema = await app.json(`/api/data/schema?scope=e:${entity}`);
    assert.equal(schema.helpers[0].name, "days_ago");
    assert.deepEqual(await app.json("/api/data/coverage"), { tables: [], notes: [] });
    assert.deepEqual(calls.scopes, [`e:${entity}`, "all"]);
    assert.deepEqual(await app.json("/api/data/status"), STATUS);
  });

  test("rebuild and check are an admin's, answer 202 at once, and reach the plane", async () => {
    const { plane, calls } = scripted();
    const app = scriptedApp(plane);
    assert.deepEqual([(await app.call("/api/data/rebuild", { method: "POST", body: "{}" })).status, calls.rebuild], [202, 1]);
    const check = await app.call("/api/data/check", { method: "POST", body: "{}" });
    assert.deepEqual([check.status, await read(check)], [202, { ok: true }]);
    assert.equal(calls.recheck, 1);
    for (const role of ["viewer", "analyst", "manager"] as const) {
      const res = await app.as(role).call("/api/data/rebuild", { method: "POST", body: "{}" });
      assert.equal(res.status, 403);
      assert.equal((await read(res)).code, "role");
    }
    assert.equal(calls.rebuild, 1);
  });

  test("findings/triage gives the current fields of findings in the view, and nothing else", async () => {
    const { plane } = scripted();
    const app = scriptedApp(plane);
    const restore = installMockCloudflare();
    try {
      seedAccount(app.repo, app.vault);
      await app.scanner.start("setup").done;
    } finally {
      restore();
    }
    const account = app.repo.accounts.list()[0];
    const scan = app.repo.scans.latest(account.id)!;
    const fps = app.repo.findings
      .forScan(scan.id, app.repo.settings.get().slaDays)
      .map((f) => f.fingerprint)
      .sort();
    assert.ok(fps.length >= 2);
    app.repo.findings.setTriage([fps[0]], { owner: "sam@example.com", status: "accepted" }, "admin");
    const q = (list: string[], scope = "all") => `/api/findings/triage?scope=${scope}&${list.map((fp) => `fp=${fp}`).join("&")}`;
    const got = await app.json(q([fps[0], fps[1], "not-a-fingerprint", "0".repeat(20)]));
    assert.deepEqual(got.findings.map((f: { fingerprint: string }) => f.fingerprint).sort(), [fps[0], fps[1]]);
    const triaged = got.findings.find((f: { fingerprint: string }) => f.fingerprint === fps[0]);
    assert.equal(triaged.triage?.owner, "sam@example.com");
    assert.equal(triaged.status, "accepted");
    // Another entity's view holds none of them, and says nothing about them either.
    const elsewhere = app.repo.entities.create("Elsewhere").id;
    const limited = app.limitedAs("viewer", [elsewhere]);
    assert.deepEqual(await limited.json(q([fps[0]])), { findings: [] });
    const many = await app.call(q(Array.from({ length: 201 }, (_, i) => i.toString(16).padStart(20, "0"))));
    assert.equal(many.status, 400);
  });
});
