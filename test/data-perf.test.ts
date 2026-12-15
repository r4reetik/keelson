// The writer against its time and size targets, the ones the tests below name. The smoke profile runs in
// `npm run check` with five times the slack: 2 accounts, 20,000 findings and 50 images of
// 500 components, built, rescanned, triaged and refreshed. The large profile (300 accounts
// in 30 entities, 600,000 findings, 2,000 images of 1,000 components) runs only with
// KEELSON_TEST_PERF=1. A full build of the mock, every platform, is measured too, and the
// reach and attack paths pass over an entity of 2,000 public servers, first and after a
// triage change, which must reuse the entity's map rather than make it again, also after every
// other entity's pass when there are more entities than the pages keep maps of. The
// writer runs the real projectors and history over the real catalog, so what is measured
// is what Keelson does: projection, batching, replacement in key ranges, units, history,
// triage and the refresh.

import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, describe, test } from "node:test";
import { fingerprint } from "../src/core/engine.ts";
import { IMAGE_FORMAT } from "../src/core/images.ts";
import type { Result } from "../src/core/types.ts";
import type { FromWriter } from "../src/data/child/ipc.ts";
import { entityScope, withScans } from "../src/data/project/entity.ts";
import { projectors as exposure } from "../src/data/project/exposure.ts";
import { HISTORY, PROJECTORS } from "../src/data/project/index.ts";
import type { EntityInput, EntityProjector } from "../src/data/project/types.ts";
import { ensureStoreDir, readCurrent, removeUnnamed, writeCurrent } from "../src/data/sqlite/store.ts";
import { ControlReader } from "../src/data/writer/control.ts";
import type { Sink } from "../src/data/writer/sink.ts";
import { sqliteSink } from "../src/data/writer/sqlite-sink.ts";
import { Writer } from "../src/data/writer/writer.ts";
import { entityMapOf, KEPT_FOR_WRITER } from "../src/server/entity-map.ts";
import { latestScans } from "../src/server/scope.ts";
import type { ImageEntry, ImageScan } from "../src/shared/images.ts";
import { DAY_MS, isoDate } from "../src/shared/time.ts";
import type { Change } from "../src/store/changes.ts";
import { PROVIDERS } from "../src/shared/providers.ts";
import { Store } from "../src/store/db.ts";
import { Repo } from "../src/store/repo.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

const ROOT = mkdtempSync(join(tmpdir(), "keelson-writer-perf-"));
after(() => rmSync(ROOT, { recursive: true, force: true }));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const CATEGORY = "Identity & access";
const LARGE = process.env.KEELSON_TEST_PERF === "1";
/** The smoke profile's slack over the writer's targets. */
const SLACK = 5;

// ── Images in the shapes a scan stores them ─────────────────────────────────────────

/** An image the scan lists and read, with `n` packages in its stored result. */
function imageEntry(img: { key: string; n: number }, pulledAt: string): ImageEntry {
  const [ref, digest] = img.key.slice("img:".length).split("@");
  const at = ref.indexOf("/");
  const none = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  return {
    key: img.key,
    registry: ref.slice(0, at),
    repository: ref.slice(at + 1),
    region: "us-east-1",
    digest,
    tags: ["latest"],
    pushedAt: pulledAt,
    pulledAt,
    public: false,
    own: true,
    why: ["pulled lately"],
    summary: {
      os: null,
      eol: false,
      created: null,
      size: null,
      packages: img.n,
      vulns: none,
      fixable: none,
      exploited: [],
      secrets: 0,
      source: null,
      revision: null,
      scannedAt: pulledAt,
    },
    error: null,
  };
}

function imageResult(img: { key: string; n: number }, pulledAt: string): ImageScan {
  const entry = imageEntry(img, pulledAt);
  return {
    format: IMAGE_FORMAT,
    registry: entry.registry,
    repository: entry.repository,
    digest: entry.digest,
    os: null,
    architecture: null,
    created: null,
    size: null,
    user: null,
    source: null,
    revision: null,
    packages: Array.from({ length: img.n }, (_v, i) => ({
      name: `fictional-pkg-${i}`,
      version: `1.${i % 9}.0`,
      type: "npm",
      layer: "app" as const,
      path: null,
      purl: null,
      licenses: [],
    })),
    vulns: [],
    secrets: [],
    scannedAt: pulledAt,
    dbUpdated: null,
    trivy: null,
    platform: null,
    layers: [],
    baseLayers: null,
    baseName: null,
    runtimes: [],
  };
}

// ── A world and a writer ────────────────────────────────────────────────────────────

let worlds = 0;
function world() {
  const dir = join(ROOT, `w${++worlds}`);
  const storeDir = join(dir, "datastore");
  ensureStoreDir(storeDir);
  const path = join(dir, "keelson.db");
  const repo = new Repo(new Store(path));
  return { dir, storeDir, path, repo };
}
type World = ReturnType<typeof world>;

/** A done scan of `count` findings: the first `kept` named as `keptPrefix`'s were (the same fingerprints), the rest new. */
function seedScan(w: World, accountId: string, count: number, prefix: string, imageList: { key: string; n: number }[] = [], kept = 0, keptPrefix = ""): void {
  const { id } = w.repo.scans.create(accountId, "manual");
  const pulledAt = new Date().toISOString();
  for (const img of imageList) w.repo.cache.put(accountId, img.key, imageResult(img, pulledAt));
  const results: Result[] = Array.from({ length: count }, (_v, i) => {
    const r: Result = {
      checkId: `AID-00${(i % 5) + 1}`,
      source: "custom",
      category: CATEGORY,
      title: "A finding made up for the writer's performance test",
      zone: "Global",
      resource: i < kept ? `${keptPrefix}-${i}` : `${prefix}-${i}`,
      pass: false,
      severity: (["critical", "high", "medium", "low"] as const)[i % 4],
      detail: "",
      evidence: null,
      link: null,
    };
    r.fingerprint = fingerprint(accountId, r);
    return r;
  });
  w.repo.scans.complete(id, {
    findings: results,
    score: null,
    counts: {},
    categories: { [CATEGORY]: { total: 100, evaluated: 5 } },
    snapshot: {
      coverage: [],
      ...(imageList.length
        ? { images: { images: imageList.map((i) => imageEntry(i, pulledAt)), repositories: imageList.length, waiting: 0, trivy: null, dbUpdated: null } }
        : {}),
    } as never,
    calls: 1,
  });
}

async function startWriter(w: World) {
  const sent: FromWriter[] = [];
  const control = new ControlReader(w.path);
  let walPeak = 0;
  const sink: Sink = sqliteSink({
    storeDir: w.storeDir,
    tempDir: join(w.dir, "tmp"),
    floorBytes: 0,
    hooks: {
      window: async () => true,
      windowDone: () => {},
      pressure: () => {},
      building: (file) => writeCurrent(w.storeDir, { generation: 0, file: readCurrent(w.storeDir)?.file ?? "", building: file }),
      log: () => {},
    },
  });
  const migrations = w.repo.store.get<{ n: number }>("SELECT COUNT(*) AS n FROM schema_migrations")?.n ?? 0;
  const writer = new Writer({
    sink,
    control,
    migrations,
    send: (m) => {
      sent.push(m);
      if (m.t === "generation" && m.file) {
        const next = { generation: m.generation, file: m.file, building: null };
        writeCurrent(w.storeDir, next);
        removeUnnamed(w.storeDir, next);
      }
    },
    diskDir: w.storeDir,
    floorBytes: 0,
    projectors: PROJECTORS,
    history: HISTORY,
    timing: { entityDelayMs: 20, reconcileMs: 3_600_000, metricsMs: 3_600_000, dayCheckMs: 3_600_000, floorWaitMs: 20 },
  });
  let n = 0;
  const off = w.repo.changes.on((c: Change) => writer.receive({ t: "change", n: ++n, change: c }));
  const wal = () => {
    const file = readCurrent(w.storeDir)?.file;
    if (!file) return;
    try {
      walPeak = Math.max(walPeak, statSync(join(w.storeDir, `${file}-wal`)).size);
    } catch {
      // No WAL yet.
    }
  };
  const idle = async (timeoutMs: number) => {
    const end = Date.now() + timeoutMs;
    let quiet = 0;
    while (Date.now() < end) {
      wal();
      const s = writer.state;
      if (s.state === "failed") throw new Error("The writer failed.");
      if (s.state === "ready" && !s.running && s.pending === 0 && s.applied === n) {
        if (++quiet >= 3) return;
      } else quiet = 0;
      await sleep(5);
    }
    throw new Error(`The writer didn't settle: ${JSON.stringify(writer.state)}`);
  };
  /** Until the account's `projected` message after `from` messages. */
  const projected = async (accountId: string, from: number, timeoutMs: number) => {
    const end = Date.now() + timeoutMs;
    while (!sent.slice(from).some((m) => m.t === "projected" && m.accounts.some((a) => a.accountId === accountId))) {
      wal();
      assert.ok(Date.now() < end, "the account was projected in time");
      await sleep(2);
    }
  };
  await writer.start();
  return {
    writer,
    sent,
    idle,
    projected,
    walPeak: () => walPeak,
    async stop() {
      off();
      await writer.stop();
      await sink.close();
      control.close();
    },
  };
}

/** How many of an account's findings the store says are in progress, read as a query process reads it. */
function inProgress(w: World, entityId: number, accountId: string): number {
  const file = readCurrent(w.storeDir)?.file;
  if (!file) return 0;
  const db = new DatabaseSync(join(w.storeDir, file), { readOnly: true });
  try {
    const t = db.prepare("SELECT physical FROM __kd_x_tables WHERE entity_id = ? AND logical = 'findings'").get(entityId) as { physical: string } | undefined;
    if (!t) return 0;
    return (db.prepare(`SELECT COUNT(*) AS n FROM "${t.physical}" WHERE account_id = ? AND status = 'in_progress'`).get(accountId) as { n: number }).n;
  } finally {
    db.close();
  }
}

// ── The profiles ────────────────────────────────────────────────────────────────────

describe("a full build of the mock", () => {
  test("every platform's accounts, built in under 5 s (with the smoke profile's slack)", async (t) => {
    const mock = await scannedMock({ entities: "full" });
    try {
      const storeDir = join(mock.dataDir, "datastore");
      ensureStoreDir(storeDir);
      const w: World = { dir: mock.dataDir, storeDir, path: join(mock.dataDir, "keelson.db"), repo: mock.repo };
      const started = Date.now();
      const h = await startWriter(w);
      await h.idle(5_000 * SLACK);
      const ms = Date.now() - started;
      t.diagnostic(`measured: the build took ${ms} ms (target ${5_000 * SLACK} ms)`);
      assert.ok(ms < 5_000 * SLACK, `the build took ${ms} ms`);
      const projected = new Set(h.sent.flatMap((m) => (m.t === "projected" ? m.accounts.map((a) => a.accountId) : [])));
      const accounts = mock.repo.accounts.list();
      assert.ok(accounts.length > 0);
      for (const a of accounts) assert.ok(projected.has(a.id), `${a.provider} account ${a.id} was projected`);
      assert.deepEqual(new Set(accounts.map((a) => a.provider)), new Set(PROVIDERS), "the mock has every platform");
      await h.stop();
    } finally {
      mock.cleanup();
    }
  });
});

describe("the writer's targets (smoke)", () => {
  const w = world();
  const entity = w.repo.entities.create("Fictional Perf");
  for (const id of ["910000000001", "910000000002"])
    w.repo.accounts.add({ id, name: `Fictional ${id}`, entityId: entity.id, tokenId: "token", tokenKind: null, provider: "aws" });
  const imageList = Array.from({ length: 50 }, (_v, i) => ({ key: `img:registry.example/fictional/app-${i}@sha256:${String(i).padStart(4, "0")}`, n: 500 }));
  seedScan(w, "910000000001", 10_000, "a", imageList);
  seedScan(w, "910000000002", 10_000, "b");
  let h: Awaited<ReturnType<typeof startWriter>>;

  test("a full build is under 5 s (with the smoke profile's slack)", async (t) => {
    const started = Date.now();
    h = await startWriter(w);
    await h.idle(5_000 * SLACK);
    const ms = Date.now() - started;
    t.diagnostic(`measured: the build took ${ms} ms (target ${5_000 * SLACK} ms)`);
    assert.ok(ms < 5_000 * SLACK, `the build took ${ms} ms`);
    const built = h.sent.find((m) => m.t === "built");
    assert.ok(built && built.t === "built" && built.rows >= 20_000 + 50 * 500, "the build wrote every finding and component");
  });

  test("a scan to projected, with no changed units, is under 5 s and the WAL under 200 MB", async (t) => {
    // Half the findings change; the images are the same, so no unit is written again.
    const from = h.sent.length;
    const started = Date.now();
    seedScan(w, "910000000001", 10_000, "c", imageList, 5_000, "a");
    await h.projected("910000000001", from, 5_000 * SLACK);
    const ms = Date.now() - started;
    assert.ok(ms < 5_000 * SLACK, `the scan took ${ms} ms to reach projected`);
    await h.idle(5_000 * SLACK);
    t.diagnostic(`measured: the scan reached projected in ${ms} ms (target ${5_000 * SLACK} ms), the WAL peaked at ${h.walPeak()} bytes`);
    assert.ok(h.walPeak() < 200 * 1024 * 1024 * SLACK, `the WAL reached ${h.walPeak()} bytes`);
  });

  test("triage of 100 fingerprints reaches projected in under 200 ms on an idle writer", async (t) => {
    const latest = w.repo.scans.latest("910000000001");
    assert.ok(latest);
    const fps = w.repo.scans
      .fingerprints(latest.id)
      .slice(0, 100)
      .map((f) => f.fingerprint);
    const started = Date.now();
    w.repo.findings.setTriage(fps, { status: "in_progress", owner: "Fictional Owner" }, "fictional-admin");
    await h.idle(200 * SLACK);
    const ms = Date.now() - started;
    t.diagnostic(`measured: triage took ${ms} ms (target ${200 * SLACK} ms)`);
    assert.ok(ms < 200 * SLACK, `triage took ${ms} ms`);
  });

  test("triage of 100 fingerprints behind a running item reaches the store in under 2.5 s", async (t) => {
    const other = w.repo.scans.latest("910000000002");
    assert.ok(other);
    const fps = w.repo.scans
      .fingerprints(other.id)
      .slice(0, 100)
      .map((f) => f.fingerprint);
    // Every finding of the first account changes: a projection of many transactions starts.
    const from = h.sent.length;
    seedScan(w, "910000000001", 10_000, "d", imageList);
    const end = Date.now() + 5_000 * SLACK;
    while (!h.sent.slice(from).some((m) => m.t === "working" && m.work?.kind === "account" && m.work.accountId === "910000000001")) {
      assert.ok(Date.now() < end, "the projection starts");
      await sleep(1);
    }
    const started = Date.now();
    w.repo.findings.setTriage(fps, { status: "in_progress", owner: "Fictional Owner" }, "fictional-admin");
    let ms = 0;
    for (;;) {
      if (inProgress(w, entity.id, "910000000002") >= 100) {
        ms = Date.now() - started;
        break;
      }
      assert.ok(Date.now() - started < 2_500 * SLACK, "the triage reached the store");
      await sleep(2);
    }
    t.diagnostic(`measured: triage behind a running item took ${ms} ms (target ${2_500 * SLACK} ms)`);
    assert.ok(ms < 2_500 * SLACK, `triage behind a running item took ${ms} ms`);
    await h.idle(10_000 * SLACK);
  });

  test("the daily refresh is under 10 s", async (t) => {
    const started = Date.now();
    h.writer.receive({ t: "clock", now: new Date(Date.now() + 3 * DAY_MS).toISOString() });
    h.writer.receive({ t: "refresh" });
    await sleep(1);
    await h.idle(10_000 * SLACK);
    const ms = Date.now() - started;
    t.diagnostic(`measured: the refresh took ${ms} ms (target ${10_000 * SLACK} ms)`);
    assert.ok(ms < 10_000 * SLACK, `the refresh took ${ms} ms`);
    await h.stop();
  });
});

describe("the writer's targets (large)", { skip: LARGE ? false : "set KEELSON_TEST_PERF=1 to run the large profile" }, () => {
  test("300 accounts in 30 entities: a full build under 20 minutes, under 15 GB, RSS under 1.5 GB", { timeout: 3_600_000 }, async (t) => {
    const w = world();
    for (let e = 0; e < 30; e++) {
      const entity = w.repo.entities.create(`Fictional ${e}`);
      for (let a = 0; a < 10; a++) {
        const id = `92${String(e).padStart(3, "0")}${String(a).padStart(7, "0")}`;
        w.repo.accounts.add({ id, name: `Fictional ${id}`, entityId: entity.id, tokenId: "token", tokenKind: null, provider: "aws" });
        // 2,000 findings each (600,000 in all); 2,000 images of 1,000 components across the accounts, one with 8,000 findings.
        const imageList = Array.from({ length: 7 }, (_v, i) => ({ key: `img:registry.example/fictional/${id}-${i}@sha256:${i}`, n: 1_000 }));
        seedScan(w, id, e === 0 && a === 0 ? 8_000 : 2_000, id, imageList);
      }
    }
    let rss = 0;
    const timer = setInterval(() => {
      rss = Math.max(rss, process.memoryUsage().rss);
    }, 250);
    const started = Date.now();
    const h = await startWriter(w);
    await h.idle(20 * 60_000);
    clearInterval(timer);
    const ms = Date.now() - started;
    const file = readCurrent(w.storeDir)?.file as string;
    const bytes = statSync(join(w.storeDir, file)).size;
    t.diagnostic(
      `measured: the build took ${ms} ms (target 1,200,000 ms), the generation is ${bytes} bytes, RSS peaked at ${rss} bytes, the WAL at ${h.walPeak()} bytes`,
    );
    assert.ok(ms < 20 * 60_000, `the build took ${ms} ms`);
    assert.ok(bytes < 15 * 1024 ** 3, `the generation is ${bytes} bytes`);
    assert.ok(rss < 1.5 * 1024 ** 3, `the test process reached ${rss} bytes`);
    assert.ok(h.walPeak() < 1024 ** 3, `the WAL reached ${h.walPeak()} bytes`);
    // A day's incremental work: every account scanned again with a tenth of its findings changed.
    const day = Date.now();
    for (const a of w.repo.accounts.list()) seedScan(w, a.id, 2_000, `${a.id}-next`, [], 1_800, a.id);
    await h.idle(3 * 60_000);
    t.diagnostic(`measured: a day's work took ${Date.now() - day} ms (target 180,000 ms)`);
    assert.ok(Date.now() - day < 3 * 60_000, `a day's work took ${Date.now() - day} ms`);
    await h.stop();
  });
});

// ── Reach and attack paths ──────────────────────────────────────────────────────────

/**
 * A done AWS scan whose map is large: `n` EC2 instances, each with a public address its rules open to anyone, a role, a
 * name in Route 53 that points at it, a vulnerability finding that is a way in and one that isn't.
 */
function seedMapScan(w: World, accountId: string, n: number): void {
  const { id } = w.repo.scans.create(accountId, "manual");
  const ip = (i: number) => `44.${(i >> 8) & 255}.${i & 255}.10`;
  const rows = Array.from({ length: n }, (_v, i) => ({
    kind: "EC2 instance",
    group: "Compute" as const,
    id: `i-${i.toString(16).padStart(17, "0")}`,
    name: `app-${i}`,
    region: "us-east-1",
    exposure: `Public address ${ip(i)}`,
    facts: [],
    link: null,
    findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    ranges: ["0.0.0.0/0"],
    identity: { kind: "IAM role", name: `role-${i % 20}`, admin: i % 3 === 0, escalates: false, limit: null, data: [] },
    byId: true as const,
  }));
  const finding = (checkId: string, resource: string): Result => {
    const r: Result = {
      checkId,
      source: "custom",
      category: CATEGORY,
      title: "A finding made up for the writer's performance test",
      zone: "us-east-1",
      resource,
      pass: false,
      severity: "high",
      detail: "",
      evidence: null,
      link: null,
    };
    r.fingerprint = fingerprint(accountId, r);
    return r;
  };
  w.repo.scans.complete(id, {
    findings: rows.flatMap((r) => [finding("AEC-017", r.id), finding("AID-001", r.name)]),
    score: null,
    counts: {},
    categories: { [CATEGORY]: { total: 100, evaluated: 5 } },
    snapshot: {
      coverage: [],
      resources: { rows, regions: [], emptyRegions: 0, skippedRegions: [] },
      links: {
        route53Zones: ["example.com"],
        route53Dns: rows.map((r, i) => ({ host: `${r.name}.example.com`, zone: "example.com", type: "A", target: ip(i), proxied: false })),
      },
    } as never,
    calls: 1,
  });
}

describe("the reach and attack paths pass (smoke)", () => {
  const w = world();
  const entity = w.repo.entities.create("Fictional Map");
  const ID = "930000000001";
  w.repo.accounts.add({ id: ID, name: "Fictional map", entityId: entity.id, tokenId: "token", tokenKind: null, provider: "aws" });
  const N = 2_000;
  seedMapScan(w, ID, N);
  const [thingReach, attackPaths] = exposure.entity!;
  const inputOf = (repo: Repo): EntityInput => {
    const accounts = repo.accounts.list().filter((a) => a.entityId === entity.id);
    const scans = new Map(accounts.map((a) => [a.id, repo.scans.latest(a.id)!] as const));
    return { repo, entity, accounts, scans, book: repo.addresses.book(entity.id), settings: repo.settings.get(), today: isoDate(), now: Date.now() };
  };
  const run = (p: EntityProjector, input: EntityInput) => {
    let n = 0;
    for (const o of p.project(input)) n += [...o.rows].length;
    return n;
  };
  const mapOf = (repo: Repo) => {
    const input = inputOf(repo);
    const view = withScans(repo, input.scans);
    const scope = entityScope(entity, input.accounts);
    return entityMapOf(view, scope, latestScans(view, scope)).structure;
  };

  test(`a pass over ${N} servers with names and ways in is under 5 s, and a triage-only pass reuses the map and is under 1 s (with the smoke profile's slack)`, (t) => {
    const started = Date.now();
    const things = run(thingReach, inputOf(w.repo));
    const paths = run(attackPaths, inputOf(w.repo));
    const first = Date.now() - started;
    assert.ok(things >= 2 * N, `every server and every name has a row (${things})`);
    assert.ok(paths > N / 3, `the servers whose roles are administrators have paths (${paths} rows)`);
    assert.ok(first < 5_000 * SLACK, `the first pass took ${first} ms`);
    const structure = mapOf(w.repo);

    // A way in triaged, read through a new Repo over the same store, as the writer's next batch reads it.
    const fp = w.repo.store.get<{ fingerprint: string }>("SELECT fingerprint FROM findings WHERE check_id = 'AEC-017' LIMIT 1")!.fingerprint;
    w.repo.findings.setTriage([fp], { status: "false_positive" }, "fictional-admin");
    const again = new Repo(w.repo.store);
    const rerun = Date.now();
    const after = run(attackPaths, inputOf(again));
    const ms = Date.now() - rerun;
    assert.equal(mapOf(again), structure, "the map is the one the first pass made");
    assert.ok(after < paths, "the triaged way in is gone");
    t.diagnostic(`measured: the first pass took ${first} ms (target ${5_000 * SLACK} ms), the triage-only pass ${ms} ms (target ${1_000 * SLACK} ms)`);
    assert.ok(ms < 1_000 * SLACK, `the triage-only pass took ${ms} ms`);
  });
});

describe("the reach and attack paths pass over more entities than the pages keep (smoke)", () => {
  const w = world();
  // Pages keep eight entities' maps; the writer goes over every entity before a triage change reruns one.
  const entities = Array.from({ length: 12 }, (_v, e) => {
    const entity = w.repo.entities.create(`Fictional Map ${e}`);
    const id = `9400000000${String(e).padStart(2, "0")}`;
    w.repo.accounts.add({ id, name: `Fictional map ${e}`, entityId: entity.id, tokenId: "token", tokenKind: null, provider: "aws" });
    seedMapScan(w, id, 20);
    return { entity, id };
  });
  const [thingReach, attackPaths] = exposure.entity!;
  const inputOf = (repo: Repo, entity: (typeof entities)[number]["entity"]): EntityInput => {
    const accounts = repo.accounts.list().filter((a) => a.entityId === entity.id);
    const scans = new Map(accounts.map((a) => [a.id, repo.scans.latest(a.id)!] as const));
    return { repo, entity, accounts, scans, book: repo.addresses.book(entity.id), settings: repo.settings.get(), today: isoDate(), now: Date.now() };
  };
  const run = (p: EntityProjector, input: EntityInput) => {
    let n = 0;
    for (const o of p.project(input)) n += [...o.rows].length;
    return n;
  };
  test("a triage-only pass over the first entity reuses the map its pass made, after every other entity's pass", () => {
    const first = entities[0];
    const paths = run(attackPaths, inputOf(w.repo, first.entity));
    // The map the writer's pass made, as the projector reads it (its own Repo over the store, its own cap).
    const made = exposureMap(w.repo, first.entity);
    for (const { entity } of entities.slice(1)) {
      run(thingReach, inputOf(new Repo(w.repo.store), entity));
      run(attackPaths, inputOf(new Repo(w.repo.store), entity));
    }
    const fp = w.repo.store.get<{ fingerprint: string }>(
      "SELECT f.fingerprint FROM findings f JOIN scans s ON s.id = f.scan_id WHERE f.check_id = 'AEC-017' AND s.account_id = ? AND f.resource = ? LIMIT 1",
      first.id,
      // The first instance's role is an administrator, so it has a path.
      `i-${"0".repeat(17)}`,
    )!.fingerprint;
    w.repo.findings.setTriage([fp], { status: "false_positive" }, "fictional-admin");
    const again = new Repo(w.repo.store);
    const after = run(attackPaths, inputOf(again, first.entity));
    assert.ok(after < paths, "the triaged way in is gone");
    assert.equal(exposureMap(again, first.entity), made, "the map is the one the first pass made");
  });

  /** The entity's map as the exposure projectors find it. */
  function exposureMap(repo: Repo, entity: (typeof entities)[number]["entity"]) {
    const input = inputOf(repo, entity);
    const view = withScans(repo, input.scans);
    const scope = entityScope(entity, input.accounts);
    return entityMapOf(view, scope, latestScans(view, scope), input.now, KEPT_FOR_WRITER).structure;
  }
});
