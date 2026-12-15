// The reach and attack paths tables, run on the mock's scanned accounts: every thing on
// an entity's map has the verdict, sentence, sources and bypass "How it is reached"
// gives it, attack_paths and attack_path_ways_in are the Attack paths page's paths, and
// the joins land on the rows they name. Then through the writer: settling a path's ways
// in removes the path, an accepted risk past its date brings it back when the writer's
// clock passes the date, and what neither table reads (an account's name, another check's
// triage, an unchanged pass) runs neither projector and writes nothing.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { FromWriter } from "../src/data/child/ipc.ts";
import { projectors as exposure } from "../src/data/project/exposure.ts";
import { projectors as images } from "../src/data/project/images.ts";
import { HISTORY, PROJECTORS } from "../src/data/project/index.ts";
import { projectors as inventory } from "../src/data/project/inventory.ts";
import type { AccountInput, EntityInput, EntityProjector, ProjectorSet, Row, TableOutput } from "../src/data/project/types.ts";
import { ensureStoreDir, readCurrent, removeUnnamed, writeCurrent } from "../src/data/sqlite/store.ts";
import { ControlReader } from "../src/data/writer/control.ts";
import type { Sink, SinkTx } from "../src/data/writer/sink.ts";
import { sqliteSink } from "../src/data/writer/sqlite-sink.ts";
import { Writer } from "../src/data/writer/writer.ts";
import { entityAttackPaths } from "../src/server/attack-paths.ts";
import { entityMap, entityMapOf, entityView } from "../src/server/entity-map.ts";
import { FOOTHOLD_CHECKS, footholdStrength, impactOf } from "../src/shared/attack.ts";
import { columnsOf, TABLES } from "../src/shared/data/catalog.ts";
import { sortLabels } from "../src/shared/known-addresses.ts";
import { reachOf, reachSummary, routesOf } from "../src/shared/reach.ts";
import { DAY_MS, isoDate } from "../src/shared/time.ts";
import type { Change } from "../src/store/changes.ts";
import { type Account, type Entity, Repo } from "../src/store/repo.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let mock: Awaited<ReturnType<typeof scannedMock>>;
let repo: Repo;

before(async () => {
  mock = await scannedMock({ entities: "full" });
  repo = mock.repo;
});
after(() => mock?.cleanup());

const entityNamed = (name: string): Entity => {
  const e = repo.entities.list().find((x) => x.name === name);
  assert.ok(e, `the mock has ${name}`);
  return e;
};

/** What the writer gives an entity pass, with each account's latest done scan. */
function entityInput(entity: Entity, today = isoDate()): EntityInput {
  const accounts = repo.accounts.list().filter((a) => a.entityId === entity.id);
  const scans = new Map(
    accounts.flatMap((a) => {
      const s = repo.scans.latest(a.id);
      return s ? [[a.id, s] as const] : [];
    }),
  );
  return { repo, entity, accounts, scans, book: repo.addresses.book(entity.id), settings: repo.settings.get(), today, now: Date.now() };
}

/** Every output of one entity projector set, by table and account. */
function project(set: ProjectorSet, input: EntityInput): Map<string, Map<string, TableOutput & { rows: Row[] }>> {
  const out = new Map<string, Map<string, TableOutput & { rows: Row[] }>>();
  for (const p of set.entity ?? [])
    for (const o of p.project(input)) {
      const byAccount = out.get(o.table) ?? new Map();
      byAccount.set(o.accountId, { ...o, rows: [...o.rows] });
      out.set(o.table, byAccount);
    }
  return out;
}

/** One table's rows over every account, each with its account. */
const rowsOf = (out: ReturnType<typeof project>, table: string): (Row & { account_id: string })[] =>
  [...(out.get(table) ?? new Map()).entries()].flatMap(([accountId, o]) => o.rows.map((r: Row) => ({ ...r, account_id: accountId })));

/** An account table of an account projector set, for joins. */
function accountRows(set: ProjectorSet, account: Account, table: string): Row[] {
  const entity = repo.entities.list().find((e) => e.id === account.entityId)!;
  const settings = repo.settings.get();
  const scan = repo.scans.latest(account.id);
  const input: AccountInput = {
    repo,
    account,
    entity,
    entityAccounts: repo.accounts.list().filter((a) => a.entityId === entity.id),
    scan,
    findings: scan ? repo.findings.forScan(scan.id, settings.slaDays) : [],
    previous: null,
    previousUse: new Map(),
    book: repo.addresses.book(entity.id),
    settings,
    today: isoDate(),
    now: Date.now(),
  };
  for (const p of set.account ?? []) for (const o of p.project(input)) if (o.table === table) return [...o.rows];
  return [];
}

describe("thing_reach", () => {
  test("every thing on every entity's map has the verdict, sentence, sources and bypass the reach dialog gives it", () => {
    let things = 0;
    const verdicts = new Set<string>();
    let bypassed = 0;
    for (const entity of repo.entities.list()) {
      const m = entityMap(repo, entity.id, null);
      assert.ok(m);
      const { view, graph } = entityView(repo, m);
      const got = new Map(rowsOf(project(exposure, entityInput(entity)), "thing_reach").map((r) => [r.thing_key as string, r]));
      const sonar = repo.accounts.list().find((a) => a.entityId === entity.id && a.provider === "internet")?.id ?? null;
      for (const n of view.nodes) {
        const owner = n.accountId ?? (n.column === "names" ? sonar : null);
        const row = got.get(n.id);
        if (!owner) {
          assert.equal(row, undefined, `${n.id} has no account and no row`);
          continue;
        }
        assert.ok(row, `${n.id} has a row`);
        assert.equal(row.account_id, owner, `${n.id} is in its account`);
        const page = reachOf(graph, n.id)!;
        assert.equal(row.verdict, page.verdict, n.id);
        assert.equal(row.summary, page.summary, n.id);
        // Who the route diagram draws as sources, and whether any line of it skips something.
        const routes = routesOf(graph, n.id);
        const sources = sortLabels(routes.nodes.filter((x) => x.role === "source").map((x) => x.source!));
        assert.deepEqual(row.sources, sources, `${n.id}'s sources`);
        assert.equal(
          row.bypass,
          routes.edges.some((e) => e.style === "skips"),
          `${n.id}'s bypass`,
        );
        assert.deepEqual(reachSummary(graph, n.id), { verdict: row.verdict, summary: row.summary, sources: row.sources, bypass: row.bypass });
        verdicts.add(String(row.verdict));
        if (row.bypass) bypassed++;
        things++;
      }
      assert.equal(got.size, view.nodes.filter((n) => n.accountId ?? (n.column === "names" ? sonar : null)).length, "no row for a thing the map doesn't hold");
    }
    assert.ok(things > 20, `the mock's maps hold ${things} things`);
    assert.deepEqual([...verdicts].sort(), ["internal", "internet", "none", "restricted"], "the mock has every verdict");
    assert.ok(bypassed > 0, "some way skips something on the mock");
  });

  test("i-0batch0000000001 is internet-facing by its row, and nothing outside reaches it", () => {
    const aws = repo.accounts.list().find((a) => a.provider === "aws")!;
    const resource = accountRows(inventory, aws, "resources").find((r) => r.resource_id === "i-0batch0000000001");
    assert.ok(resource, "the mock has batch-1");
    assert.equal(resource.internet_facing, true);
    const entity = repo.entities.list().find((e) => e.id === aws.entityId)!;
    const reach = rowsOf(project(exposure, entityInput(entity)), "thing_reach").find(
      (r) => r.account_id === aws.id && r.resource_key === resource.resource_key,
    );
    assert.ok(reach, "its thing names its resource row");
    assert.equal(reach.verdict, "internal");
  });

  test("its keys land on the rows of the tables they join", () => {
    let joined = { resource: 0, workload: 0, ip: 0, project: 0, repository: 0, hostname: 0 };
    for (const entity of repo.entities.list()) {
      const reach = rowsOf(project(exposure, entityInput(entity)), "thing_reach");
      const accounts = repo.accounts.list().filter((a) => a.entityId === entity.id);
      const has = (table: string, column: string, set: ProjectorSet, accountId: string, value: unknown) =>
        accountRows(set, accounts.find((a) => a.id === accountId)!, table).some((r) => r[column] === value);
      const hostnames = new Set(accounts.flatMap((a) => accountRows(PROJECTORS, a, "dns_records").map((r) => r.hostname)));
      for (const r of reach) {
        if (r.resource_key !== null) assert.ok(has("resources", "resource_key", inventory, r.account_id, r.resource_key), `${r.thing_key}: ${r.resource_key}`);
        if (r.workload_key !== null) assert.ok(has("workloads", "workload_key", images, r.account_id, r.workload_key), `${r.thing_key}: ${r.workload_key}`);
        if (r.ip !== null) joined.ip++;
        if (r.project_id !== null) assert.ok(has("vercel_projects", "project_id", inventory, r.account_id, r.project_id), `${r.thing_key}: ${r.project_id}`);
        if (r.repository !== null) assert.ok(has("repositories", "name", inventory, r.account_id, r.repository), `${r.thing_key}: ${r.repository}`);
        if (r.hostname !== null && hostnames.has(r.hostname)) joined.hostname++;
        joined = {
          ...joined,
          resource: joined.resource + Number(r.resource_key !== null),
          workload: joined.workload + Number(r.workload_key !== null),
          project: joined.project + Number(r.project_id !== null),
          repository: joined.repository + Number(r.repository !== null),
        };
      }
    }
    for (const [what, n] of Object.entries(joined)) assert.ok(n > 0, `some thing names its ${what}`);
  });

  test("no row is on a Google Workspace account: the map draws no person", () => {
    const workspace = repo.accounts.list().filter((a) => a.provider === "googleworkspace");
    assert.ok(workspace.length > 0, "the mock has Google Workspace");
    for (const a of workspace) {
      const entity = repo.entities.list().find((e) => e.id === a.entityId)!;
      const out = project(exposure, entityInput(entity));
      for (const table of ["thing_reach", "attack_paths", "attack_path_ways_in"]) assert.deepEqual(out.get(table)?.get(a.id)?.rows, [], table);
    }
  });
});

describe("attack_paths and attack_path_ways_in", () => {
  test("are the Attack paths page's paths, with their ways in", () => {
    let paths = 0;
    let ways = 0;
    for (const entity of repo.entities.list()) {
      const m = entityMap(repo, entity.id, null)!;
      const page = entityAttackPaths(repo, m, entity);
      const out = project(exposure, entityInput(entity));
      const got = rowsOf(out, "attack_paths");
      const gotWays = rowsOf(out, "attack_path_ways_in");
      assert.equal(got.length, page.length, entity.name);
      const reach = new Set(rowsOf(out, "thing_reach").map((r) => `${r.account_id}|${r.thing_key}`));
      for (const p of page) {
        const row = got.find((r) => r.thing_key === p.key);
        assert.ok(row, `${p.key} has a row`);
        assert.equal(row.account_id, p.accountId);
        assert.ok(reach.has(`${row.account_id}|${row.thing_key}`), "its thing is in thing_reach, in the same account");
        assert.equal(row.rating, p.rating);
        assert.equal(row.confidence, p.confidence);
        assert.equal(row.title, p.title);
        assert.equal(row.why, p.why);
        assert.equal(row.from_internet, p.open);
        assert.deepEqual(row.sources, p.sources);
        assert.equal(row.route, p.route);
        assert.equal(row.impact, impactOf(p));
        assert.deepEqual(row.platforms, p.platforms);
        assert.deepEqual(
          (row.steps as { name: string; role: string; ways_in: string[] }[]).map((s) => [s.role, s.name, s.ways_in]),
          p.steps.map((s) => [s.role, s.name, [...new Set(s.footholds.flatMap((sf) => sf.of.map((at) => p.footholds[at].fingerprint)))]]),
        );
        const mine = gotWays.filter((w) => w.account_id === p.accountId && w.thing_key === p.key);
        assert.deepEqual(
          mine.map((w) => w.fingerprint),
          [...new Set(p.footholds.map((f) => f.fingerprint))],
        );
        for (const w of mine) {
          const f = p.footholds.find((x) => x.fingerprint === w.fingerprint)!;
          assert.equal(w.check_id, f.checkId);
          assert.equal(w.way_in, FOOTHOLD_CHECKS[f.checkId]);
          assert.equal(w.severity, f.severity);
          assert.equal(w.confidence, f.confidence);
          assert.equal(w.on_step, f.on);
          assert.equal(w.sure, footholdStrength(f) === 2);
          assert.equal(w.exploit_vuln_id, f.exploit?.id ?? null);
          assert.deepEqual(w.public_exploits, f.exploit ? f.exploit.exploits : null);
          // The finding is in some account of the entity.
          assert.ok(repo.store.get("SELECT 1 AS one FROM findings WHERE fingerprint = ?", w.fingerprint as string), `${w.fingerprint} is a finding`);
        }
        ways += mine.length;
      }
      paths += page.length;
    }
    assert.ok(paths > 0 && ways > 0, `the mock has ${paths} paths with ${ways} ways in`);
  });

  test("a way in triaged as a false positive ends its path, on the day the projector is given", () => {
    const entity = entityNamed("Mock Group");
    const first = rowsOf(project(exposure, entityInput(entity)), "attack_path_ways_in");
    const thing = first[0];
    assert.ok(thing, "Mock Group has a way in");
    const fps = first.filter((w) => w.account_id === thing.account_id && w.thing_key === thing.thing_key).map((w) => String(w.fingerprint));
    const tomorrow = isoDate(Date.now() + DAY_MS);
    try {
      repo.findings.setTriage(fps, { status: "accepted", acceptUntil: tomorrow }, "fictional-admin");
      const gone = (today: string) =>
        !rowsOf(project(exposure, entityInput(entity, today)), "attack_paths").some(
          (r) => r.account_id === thing.account_id && r.thing_key === thing.thing_key,
        );
      assert.ok(gone(isoDate()), "accepted today, the path is gone");
      assert.ok(!gone(isoDate(Date.now() + 2 * DAY_MS)), "past its date, the accepted risk is open again and so is the path");
    } finally {
      repo.findings.setTriage(fps, { status: "open", acceptUntil: null }, "fictional-admin");
    }
  });
});

describe("personal data in attack paths", () => {
  test("a database user an identity can sign in as is named only in columns marked personal data", () => {
    // The mock's roles reach no database: one AWS scan is copied, a database user given to every identity, under a new
    // scan ID so the map is made again.
    const aws = repo.accounts.list().find((a) => a.provider === "aws")!;
    const entity = repo.entities.list().find((e) => e.id === aws.entityId)!;
    const input = entityInput(entity);
    const scan = input.scans.get(aws.id)!;
    const snap = structuredClone(scan.snap);
    const NAME = "fictional.person";
    let given = 0;
    for (const r of snap.resources?.rows ?? [])
      if (r.identity) {
        r.identity = { ...r.identity, admin: false, escalates: false, data: [{ kind: "databases", all: false, names: [NAME], more: 0 }] };
        given++;
      }
    assert.ok(given > 0, "some row has an identity");
    const scans = new Map(input.scans);
    scans.set(aws.id, { ...scan, id: scan.id + 1_000_000, snap });
    const out = project(exposure, { ...input, scans });
    let named = 0;
    for (const [table, byAccount] of out) {
      const def = TABLES.find((t) => t.name === table)!;
      for (const o of byAccount.values())
        for (const row of o.rows)
          for (const c of columnsOf(def)) {
            if (!JSON.stringify(row[c.name] ?? null).includes(NAME)) continue;
            named++;
            assert.ok(c.pii, `${table}.${c.name} names a database user and is marked personal data`);
          }
    }
    assert.ok(named > 0, "a path names the database user");
  });
});

// ── Through the writer ────────────────────────────────────────────────────────────────

describe("through the writer", () => {
  /** Runs of each exposure projector, by its first table. */
  const runs = new Map<string, number>();
  /** Rows the writer inserted or deleted in the exposure tables. */
  let written = 0;
  const EXPOSURE = new Set(["thing_reach", "attack_paths", "attack_path_ways_in"]);
  const counted = (p: EntityProjector): EntityProjector => ({
    ...p,
    *project(input) {
      runs.set(p.tables[0], (runs.get(p.tables[0]) ?? 0) + 1);
      yield* p.project(input);
    },
  });
  const projectors: Required<ProjectorSet> = {
    ...PROJECTORS,
    entity: PROJECTORS.entity.map((p) => (p.tables.some((t) => EXPOSURE.has(t)) ? counted(p) : p)),
  };
  const isExposure = (table: string) => [...EXPOSURE].some((t) => table === t || table.includes(t));
  const countingSink = (inner: Sink): Sink => ({
    ...inner,
    open: () => inner.open(),
    all: (e, s, p) => inner.all(e, s, p),
    ensureTables: (e, l) => inner.ensureTables(e, l),
    dropTables: (e, l) => inner.dropTables(e, l),
    beginBuild: (b) => inner.beginBuild(b),
    finishBuild: (m) => inner.finishBuild(m),
    abandonBuild: () => inner.abandonBuild(),
    checkpoint: (m) => inner.checkpoint(m),
    optimize: () => inner.optimize(),
    sizes: () => inner.sizes(),
    close: () => inner.close(),
    tx: <T>(fn: (w: SinkTx) => Promise<T>) =>
      inner.tx((w) =>
        fn({
          ...w,
          insert: async (e, a, t, list) => {
            const n = await w.insert(e, a, t, [...list]);
            if (isExposure(t)) written += n;
            return n;
          },
          deleteRange: async (e, a, t, from, to) => {
            const n = await w.deleteRange(e, a, t, from, to);
            if (isExposure(t)) written += n;
            return n;
          },
          run: (e, s, p) => w.run(e, s, p),
          all: (e, s, p) => w.all(e, s, p),
          putAccount: (a) => w.putAccount(a),
          removeAccount: (a) => w.removeAccount(a),
          putUnits: (a, s) => w.putUnits(a, s),
          units: (a) => w.units(a),
          setMeta: (v) => w.setMeta(v),
        }),
      ),
  });

  let writer: Writer;
  let sink: Sink;
  let control: ControlReader;
  let storeDir: string;
  let n = 0;
  let off: () => void;
  const sent: FromWriter[] = [];
  let entity: Entity;

  before(async () => {
    entity = entityNamed("Mock Group");
    storeDir = join(mock.dataDir, "datastore");
    ensureStoreDir(storeDir);
    control = new ControlReader(join(mock.dataDir, "keelson.db"));
    sink = countingSink(
      sqliteSink({
        storeDir,
        tempDir: join(mock.dataDir, "tmp"),
        floorBytes: 0,
        hooks: {
          window: async () => true,
          windowDone: () => {},
          pressure: () => {},
          building: (file) => writeCurrent(storeDir, { generation: 0, file: readCurrent(storeDir)?.file ?? "", building: file }),
          log: () => {},
        },
      }),
    );
    const migrations = repo.store.get<{ n: number }>("SELECT COUNT(*) AS n FROM schema_migrations")?.n ?? 0;
    writer = new Writer({
      sink,
      control,
      migrations,
      send: (m) => {
        sent.push(m);
        if (m.t === "generation" && m.file) {
          const next = { generation: m.generation, file: m.file, building: null };
          writeCurrent(storeDir, next);
          removeUnnamed(storeDir, next);
        }
      },
      diskDir: storeDir,
      floorBytes: 0,
      projectors,
      history: HISTORY,
      timing: { entityDelayMs: 20, reconcileMs: 3_600_000, metricsMs: 3_600_000, dayCheckMs: 20, floorWaitMs: 20 },
    });
    off = repo.changes.on((c: Change) => writer.receive({ t: "change", n: ++n, change: c }));
    await writer.start();
    await idle();
    // The build's hashes are forgotten: one pass after it, so the tests below start from a pass that ran.
    repo.addresses.setPublished([{ id: "github-hooks", ranges: ["192.0.2.0/24"] }], []);
    await idle();
  });
  after(async () => {
    off?.();
    await writer?.stop();
    await sink?.close();
    control?.close();
  });

  async function idle(timeoutMs = 120_000): Promise<void> {
    const end = Date.now() + timeoutMs;
    let quiet = 0;
    while (Date.now() < end) {
      const s = writer.state;
      if (s.state === "failed") throw new Error("The writer failed.");
      if (s.state === "ready" && !s.running && s.pending === 0 && s.applied === n) {
        if (++quiet >= 3) return;
      } else quiet = 0;
      await sleep(5);
    }
    throw new Error(`The writer didn't settle: ${JSON.stringify(writer.state)}`);
  }

  /** A logical table's rows for the entity, read as a query process reads them. */
  function stored(table: string, where = "", ...params: string[]): Record<string, unknown>[] {
    const file = readCurrent(storeDir)?.file;
    assert.ok(file);
    const db = new DatabaseSync(join(storeDir, file), { readOnly: true });
    try {
      const t = db.prepare("SELECT physical FROM __kd_x_tables WHERE entity_id = ? AND logical = ?").get(entity.id, table) as { physical: string } | undefined;
      if (!t) return [];
      return db.prepare(`SELECT * FROM "${t.physical}" ${where}`).all(...params) as Record<string, unknown>[];
    } finally {
      db.close();
    }
  }

  const snapshot = () => ({ runs: Object.fromEntries(runs), written });
  const ranSince = (before: ReturnType<typeof snapshot>) => Object.fromEntries([...runs].map(([t, k]) => [t, k - (before.runs[t] ?? 0)]));

  test("the store holds every thing and path the projectors give", () => {
    const want = project(exposure, entityInput(entity));
    assert.equal(stored("thing_reach").length, rowsOf(want, "thing_reach").length);
    assert.equal(stored("attack_paths").length, rowsOf(want, "attack_paths").length);
    assert.ok(stored("attack_paths").length > 0);
  });

  test("an unchanged pass runs neither projector and writes nothing", async () => {
    const before = snapshot();
    repo.addresses.setPublished(
      [
        { id: "github-hooks", ranges: ["192.0.2.0/24"] },
        { id: "stripe-webhooks", ranges: ["198.51.100.0/28"] },
      ],
      [],
    );
    await idle();
    const ran = snapshot();
    assert.ok(ran.runs.thing_reach > (before.runs.thing_reach ?? 0), "a change of the vendors' lists runs thing_reach");
    // The same lists again: nothing either projector reads changed.
    repo.addresses.setPublished(
      [
        { id: "github-hooks", ranges: ["192.0.2.0/24"] },
        { id: "stripe-webhooks", ranges: ["198.51.100.0/28"] },
      ],
      [],
    );
    assert.equal(snapshot().runs.thing_reach, ran.runs.thing_reach, "the same lists tell the writer nothing");
    // A pass queued with nothing it reads changed.
    writer.receive({
      t: "change",
      n: ++n,
      change: {
        kind: "published",
        lists: [
          { id: "github-hooks", ranges: ["192.0.2.0/24"] },
          { id: "stripe-webhooks", ranges: ["198.51.100.0/28"] },
        ],
      },
    });
    await idle();
    assert.deepEqual(ranSince(ran), { thing_reach: 0, attack_paths: 0 });
    assert.equal(written, ran.written);
  });

  test("an account rename runs neither projector and writes nothing", async () => {
    const aws = repo.accounts.list().find((a) => a.entityId === entity.id && a.provider === "aws")!;
    const before = snapshot();
    repo.accounts.update(aws.id, { alias: "Fictional renamed" });
    await idle();
    assert.deepEqual(ranSince(before), { thing_reach: 0, attack_paths: 0 });
    assert.equal(written, before.written);
    repo.accounts.update(aws.id, { alias: null });
    await idle();
  });

  test("triage of a check that is no way in runs neither projector", async () => {
    const other = repo.store.get<{ fingerprint: string; check_id: string }>(
      `SELECT f.fingerprint, f.check_id FROM findings f JOIN scans s ON s.id = f.scan_id JOIN accounts a ON a.id = s.account_id
       WHERE a.entity_id = ? AND f.check_id NOT IN (${Object.keys(FOOTHOLD_CHECKS)
         .map(() => "?")
         .join(",")}) LIMIT 1`,
      entity.id,
      ...Object.keys(FOOTHOLD_CHECKS),
    );
    assert.ok(other, "Mock Group has a finding that is no way in");
    const before = snapshot();
    repo.findings.setTriage([other.fingerprint], { owner: "Fictional Owner" }, "fictional-admin");
    await idle();
    assert.deepEqual(ranSince(before), { thing_reach: 0, attack_paths: 0 });
    assert.equal(written, before.written);
  });

  test("settling a path's ways in removes it; an accepted risk brings it back once the writer's clock passes its date", async () => {
    const path = stored("attack_paths")[0];
    assert.ok(path);
    const where = "WHERE account_id = ? AND thing_key = ?";
    const keyOf = [String(path.account_id), String(path.thing_key)];
    const fps = stored("attack_path_ways_in", where, ...keyOf).map((w) => String(w.fingerprint));
    assert.ok(fps.length > 0);

    const before = snapshot();
    repo.findings.setTriage(fps, { status: "false_positive" }, "fictional-admin");
    await idle();
    assert.equal(ranSince(before).thing_reach, 0, "thing_reach reads no triage");
    assert.equal(ranSince(before).attack_paths, 1);
    assert.deepEqual(stored("attack_paths", where, ...keyOf), [], "a false positive is no way in");
    assert.deepEqual(stored("attack_path_ways_in", where, ...keyOf), []);

    const tomorrow = isoDate(Date.now() + DAY_MS);
    repo.findings.setTriage(fps, { status: "accepted", acceptUntil: tomorrow }, "fictional-admin");
    await idle();
    assert.deepEqual(stored("attack_paths", where, ...keyOf), [], "an accepted risk is no way in until its date");

    writer.receive({ t: "clock", now: new Date(Date.parse(`${isoDate(Date.now() + 2 * DAY_MS)}T00:00:01.000Z`)).toISOString() });
    const end = Date.now() + 60_000;
    while (stored("attack_paths", where, ...keyOf).length === 0) {
      assert.ok(Date.now() < end, "the path came back when the day passed the accepted risk's date");
      await sleep(20);
    }
    await idle();
    assert.equal(stored("attack_path_ways_in", where, ...keyOf).length, fps.length);
  });
});

describe("the map is made once per set of scans", () => {
  test("a Repo over the same store finds the structure its pages, or the writer's last pass, made", () => {
    const entity = entityNamed("Mock Group");
    const first = entityMap(repo, entity.id, null)!;
    const again = new Repo(repo.store);
    const second = entityMap(again, entity.id, null)!;
    assert.equal(second.structure, first.structure, "kept by the store, not the Repo");
    // The writer's view of the store: each account's latest pinned to the scan its pass was given.
    const input = entityInput(entity);
    const scope = again.resolveScope(`e:${entity.id}`, null)!;
    const scans = scope.accounts.flatMap((a) => {
      const scan = input.scans.get(a.id);
      return scan ? [{ account: a, entity, scan }] : [];
    });
    assert.equal(entityMapOf(again, scope, scans).structure, first.structure);
  });
});
