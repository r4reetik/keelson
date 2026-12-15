// Apps with the SQL data layer and scanned mock data, for the tests that need the whole
// data plane running: two entities (Mock Group, and Other Ltd with its markers) or the mock
// dev server's whole world, on SQLite or a PostgreSQL sandbox; a query as a given user;
// the strings only Other Ltd's data holds, to search answers for; and the normalisation
// that makes two runs of the same scans comparable. Also an app over a scripted plane,
// for testing what the routes do with each answer a plane can give.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after } from "node:test";
import { type DataOptions, makeApp, PASSWORD, type TestApp } from "./app.ts";
import { unpaced } from "./mock-repo.ts";
import { pgSandbox, PG_SKIP, type PgTarget } from "./postgres.ts";
import { installMocks, OTHER_LTD_MARKERS, seedFullMock, seedTwoEntities } from "../../dev/mock/seed.ts";
import { Store } from "../../src/store/db.ts";
import { Repo } from "../../src/store/repo.ts";
import { Scanner } from "../../src/scanner.ts";
import { createApp } from "../../src/server/app.ts";
import { Auth } from "../../src/server/security.ts";
import { hashPasswordSync } from "../../src/server/passwords.ts";
import { TokenVault } from "../../src/config.ts";
import { dataConfig } from "../../src/data/config.ts";
import type { DataPlane } from "../../src/data/plane.ts";
import type { DataConfig, Tuning } from "../../src/data/types.ts";
import type { QueryParamValue, QueryRequest, QueryResult } from "../../src/shared/data/api.ts";
import type { Role } from "../../src/shared/roles.ts";

/** A backend the tests that need the whole data plane run on: SQLite always, PostgreSQL when KEELSON_TEST_POSTGRES_URL names a server. */
export interface Backend {
  name: "SQLite" | "PostgreSQL";
  skip: string | false;
  /**
   * null for SQLite; a new sandbox for PostgreSQL, hardened unless asked otherwise, dropped when the file's tests end.
   * `tempMb` is the query roles' temp_file_limit in a hardened sandbox (KEELSON_QUERY_TEMP_MB), asked of pgSandbox.
   */
  target(o?: { hardened?: boolean; tempMb?: number }): Promise<PgTarget | null>;
}
export const BACKENDS: readonly Backend[] = [
  { name: "SQLite", skip: false, target: async () => null },
  {
    name: "PostgreSQL",
    skip: PG_SKIP,
    target: async (o = {}) => {
      const options = { hardened: o.hardened ?? true, ...(o.tempMb === undefined ? {} : { tempMb: o.tempMb }) };
      const t = await pgSandbox(options);
      if (!t) throw new Error("KEELSON_TEST_POSTGRES_URL is set, but no PostgreSQL sandbox could be made.");
      sandboxes.add(t);
      return t;
    },
  },
];

/** The apps over each sandbox, closed before the sandbox's database is dropped. */
const sandboxes = new Set<PgTarget>();
const appsOn = new Map<PgTarget, (() => Promise<void>)[]>();
after(async () => {
  for (const t of [...sandboxes]) {
    for (const cleanup of appsOn.get(t) ?? []) await cleanup();
    await t.drop();
    sandboxes.delete(t);
  }
});
const closeBeforeDrop = (backend: PgTarget | null, cleanup: () => Promise<void>): void => {
  if (!backend) return;
  appsOn.set(backend, [...(appsOn.get(backend) ?? []), cleanup]);
};

/** What a test signs in as: an app's own call and json, or those of `as(role)` and `limitedAs(…)`. */
export type Caller = Pick<TestApp, "call" | "json">;

export interface DataApp extends TestApp {
  data: DataPlane;
  backend: "sqlite" | "postgres";
  /** Mock Group's entity ID, and Other Ltd's (null when it wasn't seeded). */
  mockGroup: number;
  otherLtd: number | null;
  /** Each entity's account IDs, sorted. */
  mockAccounts: string[];
  otherAccounts: string[];
}

/** The plane's settings for a backend: SQLite, or the sandbox's owner and role prefix. */
const dataFor = (backend: PgTarget | null, o: { config?: Partial<DataConfig>; tuning?: Tuning } = {}): DataOptions => ({
  backend: backend ? "postgres" : "sqlite",
  log: true,
  config: { ...(backend ? { owner: backend.owner, rolePrefix: backend.prefix } : {}), ...o.config },
  ...(o.tuning ? { tuning: o.tuning } : {}),
});

/**
 * An app with a plane on this backend and nothing seeded, its lines logged; over a sandbox, closed before the sandbox's
 * database is dropped. For tests that seed their own world, or need settings of their own.
 */
export function dataApp(
  backend: PgTarget | null,
  o: { config?: Partial<DataConfig>; tuning?: Tuning; configured?: boolean } = {},
): TestApp & { data: DataPlane } {
  const app = makeApp({ configured: o.configured ?? false, data: dataFor(backend, o) });
  closeBeforeDrop(backend, app.cleanup);
  return app;
}

/** Runs a seeding, or a later scan, with the mocks installed and Sonar's waits off, as scannedMock does. */
export async function seeding(fn: () => Promise<void>): Promise<void> {
  const restore = installMocks();
  const restorePacing = unpaced();
  try {
    await fn();
  } finally {
    restorePacing();
    restore();
  }
}

function withEntities(app: TestApp & { data: DataPlane }, backend: PgTarget | null): DataApp {
  const entities = app.repo.entities.list();
  const mock = entities.find((e) => e.name === "Mock Group");
  if (!mock) throw new Error("The seeding made no Mock Group entity.");
  const other = entities.find((e) => e.name === OTHER_LTD_MARKERS.entity) ?? null;
  const idsOf = (entityId: number | undefined) =>
    app.repo.accounts
      .list()
      .filter((a) => a.entityId === entityId)
      .map((a) => a.id)
      .sort();
  return Object.assign(app, {
    backend: backend ? ("postgres" as const) : ("sqlite" as const),
    mockGroup: mock.id,
    otherLtd: other?.id ?? null,
    mockAccounts: idsOf(mock.id),
    otherAccounts: other ? idsOf(other.id) : [],
  });
}

// makeApp closes the planes of both apps below when the file's tests end (an `after` made inside a `before` hook would
// run as soon as the hook ends).

/**
 * Mock Group (Cloudflare, Vercel, AWS, GitHub and Sonar) and, unless `withOther` is false, Other Ltd (a Cloudflare
 * account and a Gitea instance, with OTHER_LTD_MARKERS), scanned, with the plane caught up. `otherInAll: false` keeps
 * Other Ltd out of All accounts. Cleaned up when the file's tests end.
 */
export async function twoEntityApp(o: { withOther?: boolean; otherInAll?: boolean; backend?: PgTarget | null } = {}): Promise<DataApp> {
  const backend = o.backend ?? null;
  const app = dataApp(backend);
  await seeding(() => seedTwoEntities(app.repo, app.vault, app.scanner, { withOther: o.withOther ?? true }));
  if (o.otherInAll === false) {
    const other = app.repo.entities.list().find((e) => e.name === OTHER_LTD_MARKERS.entity);
    if (other) app.repo.entities.update(other.id, { ...other, includeInAll: false });
  }
  await app.idle(180_000);
  return withEntities(app, backend);
}

/**
 * The mock dev server's world (seedFullMock), with the plane caught up. Its past is written straight to the tables,
 * which tells the plane nothing, so the plane's changes are held while it is seeded and sent once it is done (seed.ts).
 */
export async function fullMockApp(o: { backend?: PgTarget | null } = {}): Promise<DataApp> {
  const backend = o.backend ?? null;
  const app = dataApp(backend);
  await app.idle(180_000);
  app.data.test.pause(true);
  try {
    await seeding(() => seedFullMock(app.repo, app.vault, app.scanner));
  } finally {
    app.data.test.pause(false);
  }
  await app.idle(300_000);
  return withEntities(app, backend);
}

/**
 * Asks for a full build (POST /api/data/rebuild) and waits until a new generation is ready. A build reads everything the
 * control store holds at once, so a test that seeded rows no change tells the plane about (cache entries, a snapshot's
 * field) knows the plane has read them.
 */
export async function rebuilt(app: TestApp & { data: DataPlane }, ms = 600_000): Promise<void> {
  await app.idle(ms);
  const before = (await app.json("/api/data/status?scope=all")).generation as number | null;
  const res = await app.call("/api/data/rebuild", { method: "POST", body: "{}" });
  if (res.status !== 202) throw new Error(`POST /api/data/rebuild answered ${res.status}`);
  const until = Date.now() + ms;
  for (;;) {
    const s = await app.json("/api/data/status?scope=all");
    if (s.state === "ready" && s.generation !== null && (before === null || s.generation > before)) break;
    if (Date.now() > until) throw new Error(`The rebuild didn't finish within ${ms} ms (state ${s.state}).`);
    await new Promise((r) => setTimeout(r, 50));
  }
  await app.idle(ms);
}

/** POST /api/data/query as `as`. */
export async function sql(as: Caller, text: string, scope: string, params?: Record<string, QueryParamValue>): Promise<{ status: number; body: any }> {
  const { status, body } = await query(as, { sql: text, scope, ...(params ? { params } : {}) });
  return { status, body };
}

/** POST /api/data/query as `as` with any body, keeping the answer's text too (to search it for markers). */
export async function query(
  as: Caller,
  request: QueryRequest,
  init: { signal?: AbortSignal } = {},
): Promise<{ status: number; body: any; raw: string; headers: Headers }> {
  const res = await as.call("/api/data/query", { method: "POST", body: JSON.stringify(request), ...init });
  const raw = await res.text();
  let body: any = raw;
  try {
    body = JSON.parse(raw);
  } catch {
    // Left as text: the test shows what came instead of JSON.
  }
  return { status: res.status, body, raw, headers: res.headers };
}

/** A query's rows when it ran, or a failure that names the query and what came back. */
export async function rows(as: Caller, text: string, scope: string, params?: Record<string, QueryParamValue>): Promise<QueryResult> {
  const r = await query(as, { sql: text, scope, limit: MAX_ROWS, ...(params ? { params } : {}) });
  if (r.status !== 200 || r.body?.error) throw new Error(`${text} in ${scope} answered ${r.status}: ${r.raw.slice(0, 500)}`);
  return r.body as QueryResult;
}

/** KEELSON_QUERY_ROWS' default: the most a query may return, so a test reads a whole small table at once. */
export const MAX_ROWS = dataConfig({}, null).config.rows;

/** A GET as `as`, with the scope in the address. */
export const scoped = (path: string, scope: string): string => `${path}${path.includes("?") ? "&" : "?"}scope=${encodeURIComponent(scope)}`;

/**
 * Strings only Other Ltd's data holds: its entity name, account IDs, names and alias, zone and repository names, its
 * known address tag, triage owner and note. A string Mock Group's own accounts, scans or findings also hold is left out,
 * since finding it in Mock Group's answers proves nothing.
 */
export function otherMarkers(app: DataApp): string[] {
  const { repo } = app;
  const found = new Set<string>(Object.values(OTHER_LTD_MARKERS));
  for (const id of app.otherAccounts) {
    const a = repo.accounts.get(id);
    if (!a) continue;
    found.add(a.id);
    if (a.name) found.add(a.name);
    if (a.alias) found.add(a.alias);
    const snap = repo.scans.latest(a.id)?.snap;
    for (const z of snap?.zones ?? []) found.add(z.name);
    for (const r of snap?.repos ?? []) found.add(r.name);
  }
  const mine = JSON.stringify(
    app.mockAccounts.map((id) => {
      const scan = repo.scans.latest(id);
      return { account: repo.accounts.get(id), snap: scan?.snap ?? null, findings: scan ? repo.findings.forScan(scan.id, repo.settings.get().slaDays) : [] };
    }),
  );
  return [...found].filter((m) => m.length >= 4 && !mine.includes(m)).sort();
}

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
/** A time written inside a longer text (a JSON column's, or a sentence's): a scan's own clock writes some. */
const ISO_TIME_IN = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})/g;

/** JSON with its keys sorted and its arrays in one order: the order of what a scan read first isn't the same in two runs. */
function canonicalJson(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonicalJson).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  if (v && typeof v === "object")
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, canonicalJson((v as Record<string, unknown>)[k])]),
    );
  return v;
}

/** A text value as it compares between runs: times replaced, and JSON in one order. */
function canonicalText(v: string): string {
  if (ISO_TIME.test(v)) return "<time>";
  const timeless = v.replace(ISO_TIME_IN, "<time>");
  if (timeless.startsWith("{") || timeless.startsWith("[")) {
    try {
      return JSON.stringify(canonicalJson(JSON.parse(timeless)));
    } catch {
      // Not JSON after all.
    }
  }
  return timeless;
}
/** Instance-wide counters: their values depend on what else the instance holds, so they are ranked within the account. */
const COUNTER: { kind: string; test: RegExp }[] = [
  { kind: "scan", test: /(^|_)scan_id$/ },
  { kind: "address", test: /^address_id$/ },
  { kind: "event", test: /^event_id$/ },
];

/**
 * Columns whose values depend on what the process did before, not on the scans: a scan's API calls, since GitHub's
 * installation tokens are cached per process, so a second seeding in one process asks for one token fewer.
 */
const PROCESS_DEPENDENT = new Set(["api_calls"]);

/**
 * What differs between two runs of the same scans replaced: timestamps, elapsed times, generations and data
 * versions, a scan's API calls, and the scan, address and event IDs, by rank within each account (or entity). Rows are sorted, numbers
 * that aren't whole are rounded and booleans are 1 and 0, so the two backends' answers compare too.
 */
export function normalise(result: QueryResult): unknown {
  const names = result.columns.map((c) => c.name);
  const accountAt = names.indexOf("account_id");
  const groupAt = accountAt >= 0 ? accountAt : names.indexOf("entity_id");
  const kinds = names.map((n) => COUNTER.find((k) => k.test.test(n))?.kind ?? null);
  // Each group's counters of a kind, ranked together: a span's first and last scan keep their order.
  const values = new Map<string, Set<number>>();
  for (const row of result.rows)
    row.forEach((v, i) => {
      const kind = kinds[i];
      if (kind && typeof v === "number") {
        const key = `${kind}|${groupAt >= 0 ? String(row[groupAt]) : ""}`;
        if (!values.has(key)) values.set(key, new Set());
        values.get(key)!.add(v);
      }
    });
  const rank = new Map<string, Map<number, number>>();
  for (const [key, set] of values) rank.set(key, new Map([...set].sort((a, b) => a - b).map((v, i) => [v, i + 1])));
  const cell = (row: QueryResult["rows"][number], v: unknown, i: number): unknown => {
    if (PROCESS_DEPENDENT.has(names[i]) && v !== null) return "<process>";
    const kind = kinds[i];
    if (kind && typeof v === "number") return `#${rank.get(`${kind}|${groupAt >= 0 ? String(row[groupAt]) : ""}`)?.get(v)}`;
    if (typeof v === "string") return canonicalText(v);
    if (typeof v === "boolean") return v ? 1 : 0;
    if (typeof v === "number" && !Number.isInteger(v)) return Math.round(v * 1e9) / 1e9;
    return v;
  };
  const rows = result.rows.map((row) => row.map((v, i) => cell(row, v, i))).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  const byJson = <T>(list: T[]): T[] => [...list].sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  return {
    columns: names,
    rows,
    truncated: result.truncated,
    tables: byJson(result.tables ?? []),
    notes: byJson(result.notes ?? []),
    behind: result.freshness?.behind ?? [],
    error: result.error?.message ?? null,
  };
}

/** Scripted apps still open, closed when the file's tests end (registered here, at the top level, as makeApp's are). */
const scripted = new Set<() => void>();
after(() => {
  for (const cleanup of [...scripted]) cleanup();
});

/** The pieces of DataPlane the routes call, for a scripted plane. */
export type ScriptedPlane = Partial<Record<keyof DataPlane, unknown>>;

/**
 * An app whose data plane is `plane`, an object that answers as a test scripts it, so the routes' own work (statuses,
 * streaming, headers, cleanup) is tested whatever the real plane does. Signed in as `role` (default admin).
 */
export function scriptedApp(plane: ScriptedPlane | null, o: { insecureNoAuth?: boolean } = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), "keelson-scripted-"));
  const repo = new Repo(new Store(":memory:"));
  const vault = new TokenVault(dataDir);
  const scanner = new Scanner(repo, vault, () => {});
  const auth = new Auth({ insecureNoAuth: o.insecureNoAuth ?? false, loopback: true, trustProxy: false, allowedHosts: [] }, repo.users);
  const app = createApp({ repo, scanner, auth, vault, webDir: null, version: "test", data: plane as unknown as DataPlane | null });
  const hash = hashPasswordSync(PASSWORD);
  /** A session cookie for a user (made the first time), named after their role and limit unless named. */
  const sessionFor = (role: Role, o: { entities?: number[] | null; mustChangePassword?: boolean; username?: string } = {}) => {
    const entities = o.entities ?? null;
    const username = o.username ?? `${role}${entities ? `-${entities.join("-")}` : ""}${o.mustChangePassword ? "-new" : ""}`;
    const u =
      repo.users.byUsername(username) ??
      repo.users.create({ username, name: null, role, passwordHash: hash, mustChangePassword: o.mustChangePassword ?? false, createdBy: null, entities });
    return { cookie: `keelson_session=${auth.startSession(u.id)}`, id: u.id };
  };
  const callerFor = (cookie: string | null): Caller => {
    const call = (path: string, init: RequestInit & { host?: string } = {}) =>
      app.request(path, {
        ...init,
        headers: {
          host: init.host || "127.0.0.1:4317",
          ...(init.body ? { "content-type": "application/json" } : {}),
          ...(cookie ? { cookie } : {}),
          ...(init.headers || {}),
        },
      });
    const json = async (path: string, method = "GET", body?: unknown) =>
      (await call(path, { method, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) })).json() as Promise<any>;
    return { call, json } as Caller;
  };
  const cleanup = () => {
    if (!scripted.delete(cleanup)) return;
    scanner.close();
    repo.store.close();
    rmSync(dataDir, { recursive: true, force: true });
  };
  scripted.add(cleanup);
  return {
    cleanup,
    app,
    repo,
    vault,
    scanner,
    auth,
    ...callerFor(o.insecureNoAuth ? null : sessionFor("admin").cookie),
    /** Nobody signed in. */
    anonymous: callerFor(null),
    as: (role: Role, opts: { mustChangePassword?: boolean } = {}) => callerFor(sessionFor(role, opts).cookie),
    limitedAs: (role: Role, entities: number[]) => {
      const s = sessionFor(role, { entities });
      return { ...callerFor(s.cookie), id: s.id };
    },
  };
}
