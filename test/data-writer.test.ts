// The writer (src/data/writer/): changes in the control store reach the SQL data without a rescan
// (triage, a rename, an alias, a move, a removal, slaDays, a check override, an address),
// the reconcile catches what was missed while it was down, the daily refresh, a full build
// killed half-way resumes from the next entity, no transaction writes more than 50,000
// rows, an upgrade that changes one group rebuilds only that group, and a full rebuild
// writes a new file and leaves the old one to be removed. The writer runs the real
// projectors over the real catalog, from a control store with made-up scans, and the
// tests read the store the way a query process does: read-only, by the mapping of logical
// to physical tables.

import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, describe, test } from "node:test";
import { fingerprint } from "../src/core/engine.ts";
import type { Result } from "../src/core/types.ts";
import type { FromWriter, ToWriter, WorkRef } from "../src/data/child/ipc.ts";
import { HISTORY, PROJECTORS as REAL } from "../src/data/project/index.ts";
import { imageKeyOf } from "../src/data/project/images.ts";
import type { AccountProjector, EntityInput, EntityProjector, ProjectorSet } from "../src/data/project/types.ts";
import { ensureStoreDir, readCurrent, removeUnnamed, writeCurrent } from "../src/data/sqlite/store.ts";
import { ControlReader } from "../src/data/writer/control.ts";
import { pgSink } from "../src/data/writer/pg-sink.ts";
import type { Sink, SinkHooks, SinkTx, Stmt } from "../src/data/writer/sink.ts";
import { sqliteSink } from "../src/data/writer/sqlite-sink.ts";
import { ACCOUNT_DAYS_BEFORE, pgKeyExpr } from "../src/data/writer/statements.ts";
import { TX_ROWS, Writer, type WriterCatalog } from "../src/data/writer/writer.ts";
import { PgConnection } from "../src/data/postgres/client.ts";
import { baseSql, pgNames } from "../src/data/postgres/ddl.ts";
import { ensureRoles } from "../src/data/postgres/roles.ts";
import { PG_SKIP, type PgTarget, pgSandbox } from "./helpers/postgres.ts";
import { parsePgUrl } from "../src/data/postgres/url.ts";
import { IMAGE_FORMAT } from "../src/core/images.ts";
import { groupHash, TABLES } from "../src/shared/data/catalog.ts";
import type { TableDef } from "../src/shared/data/types.ts";
import type { ImageEntry, ImageScan } from "../src/shared/images.ts";
import { PROVIDER_INFO, type ProviderId } from "../src/shared/providers.ts";
import type { PublishedList } from "../src/shared/public-ranges.ts";
import type { Severity } from "../src/shared/severity.ts";
import { DAY_MS, isoDate } from "../src/shared/time.ts";
import type { Change } from "../src/store/changes.ts";
import { Store } from "../src/store/db.ts";
import { Repo } from "../src/store/repo.ts";

const ROOT = mkdtempSync(join(tmpdir(), "keelson-writer-test-"));
after(() => rmSync(ROOT, { recursive: true, force: true }));

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const CATEGORY = "Identity & access";
const OTHER_CATEGORY = "Secrets";

// ── The control store ───────────────────────────────────────────────────────────────

interface World {
  dir: string;
  path: string;
  storeDir: string;
  tempDir: string;
  repo: Repo;
  /** Where the repository's changes go: the harness running, or nowhere while the writer is down. */
  forward: ((c: Change) => void) | null;
}

let worlds = 0;
function makeWorld(): World {
  const dir = join(ROOT, `w${++worlds}`);
  const path = join(dir, "keelson.db");
  ensureStoreDir(join(dir, "datastore"));
  const repo = new Repo(new Store(path));
  const w: World = { dir, path, storeDir: join(dir, "datastore"), tempDir: join(dir, "tmp"), repo, forward: null };
  repo.changes.on((c) => w.forward?.(c));
  return w;
}

interface Planned {
  checkId: string;
  severity: Severity;
  resource: string;
  category?: string;
  admits?: string[];
}

function result(accountId: string, f: Planned): Result {
  const r: Result = {
    checkId: f.checkId,
    source: "custom",
    category: f.category ?? CATEGORY,
    title: `Fictional check ${f.checkId}`,
    zone: "Global",
    resource: f.resource,
    pass: false,
    severity: f.severity,
    detail: "A finding made up for the writer's tests.",
    evidence: f.admits ? ({ admits: f.admits } as Result["evidence"]) : null,
    link: null,
  };
  r.fingerprint = fingerprint(accountId, r);
  return r;
}

interface PlannedImage {
  /** Its stored result's key in the account's cache ("img:<registry>/<repository>@<digest>"). */
  key: string;
  pulledAt: string;
  /** How many packages its stored result holds. */
  components: number;
}

/** An image the scan lists, read: its stored result is in the cache, so it is a unit of its own. */
function imageEntry(img: PlannedImage): ImageEntry {
  const [ref, digest] = img.key.slice("img:".length).split("@");
  const at = ref.indexOf("/");
  return {
    key: img.key,
    registry: ref.slice(0, at),
    repository: ref.slice(at + 1),
    region: "us-east-1",
    digest,
    tags: ["latest"],
    pushedAt: img.pulledAt,
    pulledAt: img.pulledAt,
    public: false,
    own: true,
    why: ["pulled lately"],
    summary: {
      os: null,
      eol: false,
      created: null,
      size: null,
      packages: img.components,
      vulns: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
      fixable: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
      exploited: [],
      secrets: 0,
      source: null,
      revision: null,
      scannedAt: img.pulledAt,
    },
    error: null,
  };
}

function imageResult(img: PlannedImage): ImageScan {
  const entry = imageEntry(img);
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
    packages: Array.from({ length: img.components }, (_v, i) => ({
      name: `fictional-pkg-${i}`,
      version: `1.${i % 7}.0`,
      type: "npm",
      layer: "app" as const,
      path: null,
      purl: null,
      licenses: [],
    })),
    vulns: [],
    secrets: [],
    scannedAt: img.pulledAt,
    dbUpdated: null,
    trivy: null,
    platform: null,
    layers: [],
    baseLayers: null,
    baseName: null,
    runtimes: [],
  };
}

/**
 * A done scan of the account with these findings, and these images listed and read. `waiting` is how many images the
 * scan had no time for; `cached` leaves the stored results as an earlier scan wrote them, as a scan that read no image again does.
 */
function scan(
  w: World,
  accountId: string,
  findings: Planned[],
  o: { images?: PlannedImage[]; waiting?: number; cached?: boolean; categories?: Record<string, { total: number; evaluated: number }> } = {},
): number {
  const { id } = w.repo.scans.create(accountId, "manual");
  if (!o.cached) for (const img of o.images ?? []) w.repo.cache.put(accountId, img.key, imageResult(img));
  const images = o.images ? { images: o.images.map(imageEntry), repositories: 1, waiting: o.waiting ?? 0, trivy: null, dbUpdated: null } : undefined;
  w.repo.scans.complete(id, {
    findings: findings.map((f) => result(accountId, f)),
    score: null,
    counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    categories: { [CATEGORY]: { total: 40, evaluated: 4 }, [OTHER_CATEGORY]: { total: 20, evaluated: 2 }, ...o.categories },
    snapshot: { coverage: [], ...(images ? { images } : {}) } as never,
    calls: 1,
  });
  return id;
}

/** An account's finding_spans as tuples, on either backend: check, first day, first scan, last scan, resolved day,
 *  resolved scan. */
async function spanRows(h: Harness, entityId: number, accountId: string): Promise<unknown[][]> {
  const cols = "check_id, first_scan_id, last_scan_id, resolved_scan_id";
  const read: Stmt = {
    sqlite: `SELECT ${cols}, first_day, resolved_day FROM {finding_spans} WHERE account_id = ? ORDER BY check_id, first_day`,
    postgres: `SELECT ${cols}, first_day::text AS first_day, resolved_day::text AS resolved_day FROM {finding_spans} WHERE account_id = $1 ORDER BY check_id, first_day`,
  };
  const n = (v: unknown) => (v === null || v === undefined ? null : Number(v));
  return (await h.sink.all<Record<string, unknown>>(entityId, read, [accountId])).map((r) => [
    r.check_id,
    r.first_day,
    n(r.first_scan_id),
    n(r.last_scan_id),
    r.resolved_day ?? null,
    n(r.resolved_scan_id),
  ]);
}

/** An account's history on either backend: account_days as [day, scan, carried], finding_daily as [day, check, open,
 *  opened, resolved], and finding_spans as spanRows reads them. */
async function historyRows(h: Harness, entityId: number, accountId: string): Promise<{ days: unknown[][]; daily: unknown[][]; spans: unknown[][] }> {
  const days: Stmt = {
    sqlite: "SELECT day, scan_id, carried FROM {account_days} WHERE account_id = ? ORDER BY day",
    postgres: "SELECT day::text AS day, scan_id, carried FROM {account_days} WHERE account_id = $1 ORDER BY day",
  };
  const daily: Stmt = {
    sqlite: "SELECT day, check_id, open_findings, opened, resolved FROM {finding_daily} WHERE account_id = ? ORDER BY day, check_id",
    postgres:
      'SELECT day::text AS day, check_id, open_findings, opened, resolved FROM {finding_daily} WHERE account_id = $1 ORDER BY day, check_id COLLATE "C"',
  };
  const flag = (v: unknown) => (v === true || Number(v) === 1 ? 1 : 0);
  return {
    days: (await h.sink.all<Record<string, unknown>>(entityId, days, [accountId])).map((r) => [r.day, Number(r.scan_id), flag(r.carried)]),
    daily: (await h.sink.all<Record<string, unknown>>(entityId, daily, [accountId])).map((r) => [
      r.day,
      r.check_id,
      Number(r.open_findings),
      Number(r.opened),
      Number(r.resolved),
    ]),
    spans: await spanRows(h, entityId, accountId),
  };
}

/** Sets a scan's start and finish to one time. */
function finishAt(w: World, id: number, at: number): void {
  const t = new Date(at).toISOString();
  w.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", t, t, id);
}

function addAccount(w: World, id: string, entityId: number, provider: ProviderId = "aws"): void {
  w.repo.accounts.add({ id, name: `Fictional ${id}`, entityId, tokenId: "token", tokenKind: null, provider });
}

// ── The real projectors, with two hooks of the tests' own ───────────────────────────

/** How often each account's own tables were projected, to tell a resumed build from one that started again. */
const projectedCount = new Map<string, number>();

/** While true, the findings projector fails, as a projector with a bug would. */
let findingsFail = false;

/** The real account projectors: the one that writes `accounts` counts its runs, the one that writes `findings` can fail. */
const account: AccountProjector[] = REAL.account.map((p) => {
  if (p.tables.includes("accounts"))
    return {
      ...p,
      project(input) {
        projectedCount.set(input.account.id, (projectedCount.get(input.account.id) ?? 0) + 1);
        return p.project(input);
      },
    };
  if (p.tables.includes("findings"))
    return {
      ...p,
      project(input) {
        if (findingsFail) throw new Error("A fictional projector failure.");
        return p.project(input);
      },
    };
  return p;
});

const PROJECTORS: Required<ProjectorSet> = { ...REAL, account };

// ── The writer, in this process ─────────────────────────────────────────────────────

/** The logical table a delete statement of the writer's own names ("DELETE FROM {finding_spans} …"), or null. */
const deletesFrom = (s: Stmt): string | null => /^DELETE FROM \{([a-z_]+)\}/.exec(s.sqlite)?.[1] ?? null;
/** The logical table an update statement of the writer's own names ("UPDATE {findings} SET …"), or null. */
const updatesOf = (s: Stmt): string | null => /^UPDATE \{([a-z_]+)\}/.exec(s.sqlite)?.[1] ?? null;

/** A sink that counts the rows each transaction writes, inserted and deleted and changed, and the delete and update
 *  statements it sends by table (`deletes`, `updates`; a runMany counts once): on PostgreSQL each is a round trip.
 *  `onDelete` is told of each deleteIn, after it ran, with how many tuples it named. */
function counted(
  inner: Sink,
  record: (rows: number) => void,
  deletes: Map<string, number> = new Map(),
  updates: Map<string, number> = new Map(),
  onDelete?: (table: string, tuples: number) => void,
): Sink {
  const sent = (table: string | null) => {
    if (table) deletes.set(table, (deletes.get(table) ?? 0) + 1);
  };
  const changed = (table: string | null) => {
    if (table) updates.set(table, (updates.get(table) ?? 0) + 1);
  };
  return {
    ...inner,
    backend: inner.backend,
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
      inner.tx(async (w) => {
        let rows = 0;
        const counting: SinkTx = {
          ...w,
          insert: async (e, a, t, list) => {
            const n = await w.insert(e, a, t, [...list]);
            rows += n;
            return n;
          },
          deleteRange: async (e, a, t, from, to) => {
            sent(t);
            const n = await w.deleteRange(e, a, t, from, to);
            rows += n;
            return n;
          },
          deleteIn: async (e, a, t, columns, tuples) => {
            sent(t);
            const n = await w.deleteIn(e, a, t, columns, tuples);
            rows += n;
            onDelete?.(t, tuples.length);
            return n;
          },
          run: async (e, s, p) => {
            sent(deletesFrom(s));
            changed(updatesOf(s));
            const n = await w.run(e, s, p);
            rows += n;
            return n;
          },
          runMany: async (e, s, lists) => {
            sent(deletesFrom(s));
            changed(updatesOf(s));
            const n = await w.runMany(e, s, lists);
            rows += n;
            return n;
          },
          all: (e, s, p) => w.all(e, s, p),
          putAccount: (a) => w.putAccount(a),
          removeAccount: (a) => w.removeAccount(a),
          putUnits: (a, s) => w.putUnits(a, s),
          units: (a) => w.units(a),
          setMeta: (v) => w.setMeta(v),
        };
        const out = await fn(counting);
        record(rows);
        return out;
      }),
  };
}

interface HarnessOptions {
  catalog?: WriterCatalog;
  onSend?: (m: FromWriter, h: Harness) => void;
  projectors?: Required<ProjectorSet>;
  skip?: WorkRef[];
  freeBytes?: () => number | null;
  timing?: Partial<{ entityDelayMs: number; buildRetryMs: number; dayCheckMs: number }>;
  /** Write to this PostgreSQL sandbox instead of a SQLite store. */
  pg?: PgTarget;
  /** Told of each deleteIn the writer sent, after it ran. */
  onDelete?: (table: string, tuples: number, h: Harness) => void;
  /** The writer's clock from its start, as a "clock" message sets it: its first reconcile then reads that day. */
  now?: number;
}

class Harness {
  readonly w: World;
  readonly sent: FromWriter[] = [];
  writer!: Writer;
  sink!: Sink;
  control!: ControlReader;
  n = 0;
  biggestTx = 0;
  /** The delete statements the writer sent, by logical table. */
  readonly deletes = new Map<string, number>();
  /** The update statements the writer sent, by logical table. */
  readonly updates = new Map<string, number>();
  readonly catalog: WriterCatalog | undefined;
  readonly onSend: ((m: FromWriter, h: Harness) => void) | undefined;
  readonly o: HarnessOptions;

  constructor(w: World, o: HarnessOptions = {}) {
    this.w = w;
    this.catalog = o.catalog;
    this.onSend = o.onSend;
    this.o = o;
  }

  /** Starts a writer as WriterHost would, playing the host's part with current.json. */
  async start(): Promise<this> {
    const { storeDir } = this.w;
    this.control = new ControlReader(this.w.path);
    const hooks: SinkHooks = {
      window: async () => true,
      windowDone: () => {},
      pressure: () => {},
      building: (file) => {
        const cur = readCurrent(storeDir);
        writeCurrent(storeDir, { generation: cur?.generation ?? 0, file: cur?.file ?? "", building: file });
      },
      log: () => {},
    };
    const pg = this.o.pg;
    if (pg) {
      // The roles and the base Keelson makes at its first start (runner.ts), which the sink's grants and state name.
      const own = await PgConnection.connect(pg.owner, { applicationName: "keelson-test" });
      try {
        const names = pgNames(pg.owner, pg.prefix);
        await ensureRoles(own, { names, connections: 1, exportTimeoutMs: 60_000 });
        for (const sql of baseSql(names, { unlogged: true })) await own.query(sql);
      } finally {
        await own.close();
      }
    }
    const inner = pg
      ? pgSink({ owner: pg.owner, rolePrefix: pg.prefix, unlogged: true, hooks })
      : sqliteSink({ storeDir, tempDir: this.w.tempDir, floorBytes: 0, hooks, catalog: this.catalog });
    this.sink = counted(
      inner,
      (rows) => {
        this.biggestTx = Math.max(this.biggestTx, rows);
      },
      this.deletes,
      this.updates,
      (table, tuples) => this.o.onDelete?.(table, tuples, this),
    );
    const migrations = this.w.repo.store.get<{ n: number }>("SELECT COUNT(*) AS n FROM schema_migrations")?.n ?? 0;
    this.writer = new Writer({
      sink: this.sink,
      control: this.control,
      migrations,
      send: (m) => {
        this.sent.push(m);
        if (m.t === "generation" && m.file) {
          const next = { generation: m.generation, file: m.file, building: null };
          writeCurrent(storeDir, next);
          removeUnnamed(storeDir, next);
        }
        this.onSend?.(m, this);
      },
      diskDir: storeDir,
      floorBytes: 0,
      catalog: this.catalog,
      projectors: this.o.projectors ?? PROJECTORS,
      history: HISTORY,
      skip: this.o.skip,
      freeBytes: this.o.freeBytes,
      timing: { entityDelayMs: 20, reconcileMs: 3_600_000, metricsMs: 3_600_000, dayCheckMs: 3_600_000, floorWaitMs: 20, ...this.o.timing },
    });
    this.w.forward = (c) => this.change(c);
    if (this.o.now !== undefined) this.writer.receive({ t: "clock", now: new Date(this.o.now).toISOString() });
    await this.writer.start();
    return this;
  }

  change(c: Change): void {
    this.writer.receive({ t: "change", n: ++this.n, change: c });
  }

  send(m: ToWriter): void {
    this.writer.receive(m);
  }

  /** Until the writer has applied every change and has nothing queued or running. */
  async idle(timeoutMs = 60_000): Promise<void> {
    const end = Date.now() + timeoutMs;
    let quiet = 0;
    while (Date.now() < end) {
      const s = this.writer.state;
      if (s.state === "failed") throw new Error(`The writer failed: ${JSON.stringify(this.sent.filter((m) => m.t === "log" || m.t === "status").slice(-6))}`);
      if (s.state === "ready" && !s.running && s.pending === 0 && s.applied === this.n) {
        if (++quiet >= 3) return;
      } else quiet = 0;
      await sleep(5);
    }
    throw new Error(`The writer didn't settle: ${JSON.stringify(this.writer.state)}`);
  }

  async stop(): Promise<void> {
    this.w.forward = null;
    await this.writer.stop();
    await this.sink.close();
    this.control.close();
  }
}

// ── Reading the store as a query process would ──────────────────────────────────────

function openStore(storeDir: string): DatabaseSync {
  const cur = readCurrent(storeDir);
  assert.ok(cur?.file, "current.json names a generation");
  return new DatabaseSync(join(storeDir, cur.file), { readOnly: true });
}

function physical(db: DatabaseSync, entityId: number, logical: string): string | null {
  return (
    (db.prepare("SELECT physical FROM __kd_x_tables WHERE entity_id = ? AND logical = ?").get(entityId, logical) as { physical: string } | undefined)
      ?.physical ?? null
  );
}

function rows<T = Record<string, unknown>>(storeDir: string, entityId: number, logical: string, where = "", ...params: (string | number)[]): T[] {
  const db = openStore(storeDir);
  try {
    const table = physical(db, entityId, logical);
    if (!table) return [];
    return db.prepare(`SELECT * FROM "${table}" ${where}`).all(...params) as T[];
  } finally {
    db.close();
  }
}

function placement(storeDir: string): Record<string, unknown>[] {
  const db = openStore(storeDir);
  try {
    return db.prepare("SELECT * FROM __kd_x_accounts ORDER BY account_id").all() as Record<string, unknown>[];
  } finally {
    db.close();
  }
}

function meta(storeDir: string): Record<string, string> {
  const db = openStore(storeDir);
  try {
    return Object.fromEntries((db.prepare("SELECT key, value FROM __kd_x_meta").all() as { key: string; value: string }[]).map((r) => [r.key, r.value]));
  } finally {
    db.close();
  }
}

const fp = (accountId: string, f: Planned) => result(accountId, f).fingerprint as string;

// ── The tests ───────────────────────────────────────────────────────────────────────

describe("changes reach the data store without a rescan", () => {
  const w = makeWorld();
  const acme = w.repo.entities.create("Fictional Acme");
  const other = w.repo.entities.create("Fictional Other");
  addAccount(w, "111100001111", acme.id);
  addAccount(w, "222200002222", other.id);
  const critical: Planned = { checkId: "AID-001", severity: "critical", resource: "fictional-role" };
  const high: Planned = { checkId: "AID-003", severity: "high", resource: "fictional-group", admits: ["203.0.113.0/24"] };
  scan(w, "111100001111", [critical, high]);
  scan(w, "222200002222", [{ checkId: "AID-001", severity: "low", resource: "fictional-bucket" }]);
  let h: Harness;

  test("the first build holds every account, its findings and the writer's own tables", async () => {
    h = await new Harness(w).start();
    await h.idle();
    assert.equal(readCurrent(w.storeDir)?.file, "store-1.db");
    const found = rows<{ fingerprint: string; status: string }>(w.storeDir, acme.id, "findings");
    assert.deepEqual(found.map((r) => r.fingerprint).sort(), [fp("111100001111", critical), fp("111100001111", high)].sort());
    assert.equal(rows(w.storeDir, other.id, "findings").length, 1);
    assert.equal(rows(w.storeDir, acme.id, "scans").length, 1);
    assert.equal(rows<{ latest: number }>(w.storeDir, acme.id, "scans")[0].latest, 1);
    const status = rows<{ table_name: string; state: string; reason: string | null }>(w.storeDir, acme.id, "table_status");
    assert.equal(status.find((r) => r.table_name === "findings")?.state, "read");
    const generation = h.sent.find((m) => m.t === "generation");
    assert.deepEqual(generation, { t: "generation", generation: 1, file: "store-1.db" });
    const projected = h.sent.filter((m): m is Extract<FromWriter, { t: "projected" }> => m.t === "projected").flatMap((m) => m.accounts);
    assert.ok(
      projected.every((p) => typeof p.projectedAt === "string" && p.projectedAt.length > 0),
      "every projected message carries projectedAt",
    );
    // History is filled in the background, then reads as read.
    assert.ok(rows(w.storeDir, acme.id, "account_days").length >= 1);
    assert.equal(placement(w.storeDir).find((a) => a.account_id === "111100001111")?.history_filled, 1);
  });

  test("triage changes the finding's status, appends its events and recomputes the score", async () => {
    const before = rows<{ score: number | null }>(w.storeDir, acme.id, "accounts")[0].score;
    w.repo.findings.setTriage([fp("111100001111", critical)], { status: "false_positive", owner: "Fictional Owner" }, "fictional-admin");
    await h.idle();
    const row = rows<Record<string, unknown>>(w.storeDir, acme.id, "findings", "WHERE fingerprint = ?", fp("111100001111", critical))[0];
    assert.equal(row.status, "false_positive");
    assert.equal(row.settled, 1);
    assert.equal(row.is_open, 0);
    assert.equal(row.owner, "Fictional Owner");
    assert.equal(row.triaged_by, "fictional-admin");
    const events = rows<{ field: string; new_value: string }>(w.storeDir, acme.id, "triage_events");
    assert.deepEqual(events.map((e) => e.field).sort(), ["owner", "status"]);
    const after = rows<{ score: number | null }>(w.storeDir, acme.id, "accounts")[0].score;
    assert.equal(typeof after, "number");
    assert.notEqual(after, before);
    assert.equal(meta(w.storeDir).triage_watermark, String(w.repo.store.get<{ m: number }>("SELECT MAX(id) AS m FROM triage_events")?.m));
  });

  test("a failed scan adds its row to scans and leaves the projected scan's rows", async () => {
    const before = placement(w.storeDir).find((a) => a.account_id === "111100001111");
    const { id } = w.repo.scans.create("111100001111", "manual");
    w.repo.scans.fail(id, "A fictional failure.", 0);
    await h.idle();
    const scans = rows<{ scan_id: number; status: string; latest: number }>(w.storeDir, acme.id, "scans", "ORDER BY scan_id");
    assert.deepEqual(
      scans.map((r) => [r.status, r.latest]),
      [
        ["done", 1],
        ["failed", 0],
      ],
    );
    const now = placement(w.storeDir).find((a) => a.account_id === "111100001111");
    assert.equal(now?.seq, before?.seq, "nothing was projected again");
    assert.equal(rows(w.storeDir, acme.id, "findings").length, 2);
  });

  test("a rename and an alias reach the accounts table", async () => {
    w.repo.accounts.update("111100001111", { name: "Fictional Renamed" });
    await h.idle();
    assert.equal(rows<{ name: string }>(w.storeDir, acme.id, "accounts")[0].name, "Fictional Renamed");
    w.repo.accounts.update("111100001111", { alias: "Fictional Alias" });
    await h.idle();
    const row = rows<{ alias: string; display_name: string }>(w.storeDir, acme.id, "accounts")[0];
    assert.equal(row.alias, "Fictional Alias");
    assert.equal(row.display_name, "Fictional Alias");
  });

  test("a slaDays change recomputes due dates", async () => {
    const settings = w.repo.settings.get();
    w.repo.settings.save({ ...settings, slaDays: { ...settings.slaDays, high: 3 } });
    await h.idle();
    const row = rows<{ due: string; first_seen: string }>(w.storeDir, acme.id, "findings", "WHERE fingerprint = ?", fp("111100001111", high))[0];
    assert.equal(row.due, isoDate(Date.parse(row.first_seen) + 3 * DAY_MS));
    assert.equal(rows<{ days: number }>(w.storeDir, 0, "sla_days", "WHERE severity = 'high'")[0].days, 3);
  });

  test("a check override reaches the checks table", async () => {
    w.repo.settings.setOverride("AID-003", true, null);
    await h.idle();
    assert.equal(rows<{ disabled: number }>(w.storeDir, 0, "checks", "WHERE check_id = 'AID-003'")[0].disabled, 1);
    w.repo.settings.setOverride("AID-001", false, "low");
    await h.idle();
    assert.equal(rows<{ effective_severity: string }>(w.storeDir, 0, "checks", "WHERE check_id = 'AID-001'")[0].effective_severity, "low");
  });

  test("an address change relabels the ranges a finding lets in", async () => {
    const before = rows<{ lets_in: string }>(w.storeDir, acme.id, "findings", "WHERE fingerprint = ?", fp("111100001111", high))[0];
    assert.deepEqual(JSON.parse(before.lets_in), ["Unknown"]);
    w.repo.addresses.put({ cidr: "203.0.113.0/24", entityId: acme.id, tags: ["Fictional VPN"], note: null }, "fictional-admin");
    await h.idle();
    const range = rows<{ labels: string; whole: number }>(w.storeDir, acme.id, "finding_ranges")[0];
    assert.deepEqual(JSON.parse(range.labels), ["Fictional VPN"]);
    assert.equal(range.whole, 1);
    const after = rows<{ lets_in: string }>(w.storeDir, acme.id, "findings", "WHERE fingerprint = ?", fp("111100001111", high))[0];
    assert.deepEqual(JSON.parse(after.lets_in), ["Fictional VPN"]);
    assert.equal(rows(w.storeDir, acme.id, "known_addresses").length, 1);
    assert.equal(rows(w.storeDir, other.id, "known_addresses").length, 0, "another entity's addresses stay its own");
  });

  test("a move copies history first, then projects the account into its new entity", async () => {
    h.send({ t: "hold", at: "move" });
    w.repo.accounts.setEntity("111100001111", other.id);
    try {
      // Held after step 2, which copies a table a key range at a time: the scans and the triage events reach the new
      // entity, and its findings wait for step 4.
      const end = Date.now() + 20_000;
      while (
        rows(w.storeDir, other.id, "scans", "WHERE account_id = ?", "111100001111").length === 0 ||
        rows(w.storeDir, other.id, "triage_events", "WHERE account_id = ?", "111100001111").length < 2
      ) {
        assert.ok(Date.now() < end, "the move reaches its hold");
        await sleep(5);
      }
      await sleep(50);
      assert.equal(placement(w.storeDir).find((a) => a.account_id === "111100001111")?.moving_from, acme.id);
      assert.equal(rows(w.storeDir, other.id, "triage_events", "WHERE account_id = ?", "111100001111").length, 2);
      assert.equal(rows(w.storeDir, other.id, "findings", "WHERE account_id = ?", "111100001111").length, 0, "held before the account is projected");
    } finally {
      h.send({ t: "hold", at: null });
    }
    await h.idle();
    const moved = placement(w.storeDir).find((a) => a.account_id === "111100001111");
    assert.equal(moved?.entity_id, other.id);
    assert.equal(moved?.moving_from, null);
    assert.equal(rows(w.storeDir, other.id, "findings", "WHERE account_id = ?", "111100001111").length, 2);
    assert.equal(rows(w.storeDir, acme.id, "findings").length, 0);
    const db = openStore(w.storeDir);
    try {
      assert.equal(physical(db, acme.id, "findings"), null, "the old entity drops tables it no longer needs");
    } finally {
      db.close();
    }
    const placed = h.sent.filter((m): m is Extract<FromWriter, { t: "placement" }> => m.t === "placement").flatMap((m) => m.accounts);
    assert.ok(
      placed.some((p) => p.accountId === "111100001111" && p.movingFrom === acme.id),
      "the host heard of the move while it ran",
    );
  });

  test("a removal deletes the account's rows and its placement", async () => {
    w.repo.accounts.remove("222200002222");
    await h.idle();
    assert.equal(
      placement(w.storeDir).some((a) => a.account_id === "222200002222"),
      false,
    );
    assert.equal(rows(w.storeDir, other.id, "findings", "WHERE account_id = ?", "222200002222").length, 0);
    assert.equal(rows(w.storeDir, other.id, "scans", "WHERE account_id = ?", "222200002222").length, 0);
    await h.stop();
  });
});

// A statement per finding was a round trip per finding on PostgreSQL: seconds for a bulk triage, with the writer waiting.
// The rescore after a triage wrote NULL for a category computeScore doesn't list, where the projector scores it.
test("a triage rescores a category Keelson no longer lists as the projector scores it", async () => {
  const w = makeWorld();
  const acme = w.repo.entities.create("Fictional Acme");
  const ACCOUNT = "333300001212";
  addAccount(w, ACCOUNT, acme.id);
  const f: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
  scan(w, ACCOUNT, [f], { categories: { "Fictional legacy category": { total: 10, evaluated: 4 } } });
  const h = await new Harness(w).start();
  try {
    await h.idle();
    const legacy = () =>
      rows<{ weight: number; score: number | null }>(w.storeDir, acme.id, "account_categories", "WHERE category = ?", "Fictional legacy category")[0];
    assert.equal(legacy().score, 100, "built");
    w.repo.findings.setTriage([fp(ACCOUNT, f)], { status: "in_progress" }, "fictional-admin");
    await h.idle();
    assert.equal(legacy().score, 100, "after a triage, as a full projection scores it");
    h.send({ t: "rebuild" });
    await h.idle();
    assert.equal(legacy().score, 100, "rebuilt");
  } finally {
    await h.stop();
  }
});

describe("a bulk triage changes its findings in a few statements, on both backends", () => {
  const N = 2_000;
  const ACCOUNT = "333300007777";
  async function run(pg?: PgTarget): Promise<void> {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, ACCOUNT, acme.id);
    const many = Array.from({ length: N }, (_v, i): Planned => ({ checkId: "AID-001", severity: "low", resource: `fictional-role-${i}` }));
    scan(w, ACCOUNT, many);
    const h = await new Harness(w, { pg }).start();
    try {
      await h.idle();
      h.updates.clear();
      w.repo.findings.setTriage(
        many.map((f) => fp(ACCOUNT, f)),
        { status: "false_positive", owner: "Fictional Owner" },
        "fictional-admin",
      );
      await h.idle();
      const sent = h.updates.get("findings") ?? 0;
      assert.ok(sent <= 2, `the triage of ${N} findings sent ${sent} updates`);
      const count: Stmt = {
        sqlite: "SELECT COUNT(*) AS n FROM {findings} WHERE account_id = ? AND status = 'false_positive' AND owner = 'Fictional Owner'",
        postgres: "SELECT COUNT(*) AS n FROM {findings} WHERE account_id = $1 AND status = 'false_positive' AND owner = 'Fictional Owner'",
      };
      const [{ n }] = await h.sink.all<{ n: unknown }>(acme.id, count, [ACCOUNT]);
      assert.equal(Number(n), N, "every finding has its new status and owner");
    } finally {
      await h.stop();
    }
  }

  test("on SQLite", async () => {
    await run();
  });

  test("on PostgreSQL", { skip: PG_SKIP }, async () => {
    const t = (await pgSandbox()) as PgTarget;
    try {
      await run(t);
    } finally {
      await t.drop();
    }
  });
});

// A due date stored before the routes refused days that don't exist failed PostgreSQL's cast, and with it every other
// finding's triage in the same item; a full projection rolled it over to March.
describe("a triage date that doesn't exist is none in the data store, and doesn't stop the others", () => {
  const ACCOUNT = "333300009999";
  const a: Planned = { checkId: "AID-001", severity: "low", resource: "fictional-role-a" };
  const b: Planned = { checkId: "AID-001", severity: "low", resource: "fictional-role-b" };
  async function run(pg?: PgTarget): Promise<void> {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, ACCOUNT, acme.id);
    scan(w, ACCOUNT, [a, b]);
    const h = await new Harness(w, { pg }).start();
    try {
      await h.idle();
      // Both changes reach the writer as one item.
      w.forward = null;
      w.repo.findings.setTriage([fp(ACCOUNT, a)], { dueDate: "2026-02-30" }, "fictional-admin");
      w.repo.findings.setTriage([fp(ACCOUNT, b)], { owner: "Fictional Owner", status: "in_progress" }, "fictional-admin");
      w.forward = (c) => h.change(c);
      h.change({ kind: "triage", fingerprints: [fp(ACCOUNT, a), fp(ACCOUNT, b)] });
      await h.idle();
      const read: Stmt = {
        sqlite: "SELECT fingerprint, owner, status, due_date FROM {findings} WHERE account_id = ? ORDER BY fingerprint",
        postgres: "SELECT fingerprint, owner, status, due_date::text AS due_date FROM {findings} WHERE account_id = $1 ORDER BY fingerprint",
      };
      const got = async () =>
        new Map((await h.sink.all<Record<string, unknown>>(acme.id, read, [ACCOUNT])).map((r) => [r.fingerprint, [r.owner, r.status, r.due_date]]));
      const after = await got();
      assert.deepEqual(after.get(fp(ACCOUNT, b)), ["Fictional Owner", "in_progress", null], "the other finding's triage is applied");
      assert.equal(after.get(fp(ACCOUNT, a))?.[2], null, "a day that doesn't exist is no due date");
      h.send({ t: "rebuild" });
      await h.idle();
      assert.deepEqual(await got(), after, "a full projection says the same");
    } finally {
      await h.stop();
    }
  }

  test("on SQLite", async () => {
    await run();
  });

  test("on PostgreSQL", { skip: PG_SKIP }, async () => {
    const t = (await pgSandbox()) as PgTarget;
    try {
      await run(t);
    } finally {
      await t.drop();
    }
  });
});

describe("the reconcile and the daily refresh", () => {
  const w = makeWorld();
  const acme = w.repo.entities.create("Fictional Acme");
  addAccount(w, "333300003333", acme.id);
  const medium: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
  const stale = new Date(Date.now() - 40 * DAY_MS).toISOString();
  const fresh = new Date().toISOString();
  scan(w, "333300003333", [medium], {
    images: [
      { key: "img:registry.example/fictional/old@sha256:aa", pulledAt: stale, components: 3 },
      { key: "img:registry.example/fictional/new@sha256:bb", pulledAt: fresh, components: 2 },
    ],
  });

  test("a change made while the writer was down is caught when it starts", async () => {
    let h = await new Harness(w).start();
    await h.idle();
    assert.equal(rows(w.storeDir, acme.id, "image_components").length, 5);
    await h.stop();
    // Down: neither the triage nor the new scan is told to any writer.
    w.repo.findings.setTriage([fp("333300003333", medium)], { status: "in_progress" }, "fictional-admin");
    const second = scan(w, "333300003333", [medium, { checkId: "AID-003", severity: "low", resource: "fictional-key" }]);
    h = await new Harness(w).start();
    await h.idle();
    assert.equal(rows<{ status: string }>(w.storeDir, acme.id, "findings", "WHERE fingerprint = ?", fp("333300003333", medium))[0].status, "in_progress");
    assert.equal(rows(w.storeDir, acme.id, "findings").length, 2);
    assert.equal(placement(w.storeDir)[0].scan_id, second);
    assert.equal(rows(w.storeDir, acme.id, "image_components").length, 0, "the new scan names no images, so their rows go");
    await h.stop();
  });

  // The reconcile retriaged the first 5,000 events' findings, and the events' append then moved the watermark past all.
  test("more triage than one step of events, made while the writer was down, reaches every finding when it starts", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    const ACCOUNT = "333300006666";
    addAccount(w, ACCOUNT, acme.id);
    const N = 6_000;
    const many = Array.from({ length: N }, (_v, i): Planned => ({ checkId: "AID-001", severity: "low", resource: `fictional-bucket-${i}` }));
    scan(w, ACCOUNT, many);
    let h = await new Harness(w).start();
    await h.idle();
    await h.stop();
    w.repo.findings.setTriage(
      many.map((f) => fp(ACCOUNT, f)),
      { status: "false_positive" },
      "fictional-admin",
    );
    h = await new Harness(w).start();
    await h.idle();
    assert.equal(rows(w.storeDir, acme.id, "triage_events").length, N);
    assert.equal(rows(w.storeDir, acme.id, "findings", "WHERE status = ?", "false_positive").length, N, "every triaged finding, not the first 5,000");
    await h.stop();
  });

  test("the daily refresh, with the clock past midnight, recomputes pulled, due and overdue", async () => {
    const third = scan(w, "333300003333", [medium], {
      images: [
        { key: "img:registry.example/fictional/old@sha256:aa", pulledAt: stale, components: 3 },
        { key: "img:registry.example/fictional/new@sha256:bb", pulledAt: fresh, components: 2 },
      ],
    });
    const h = await new Harness(w).start();
    await h.idle();
    assert.equal(placement(w.storeDir)[0].scan_id, third);
    const imageUse = (key: string) => rows<{ use: string }>(w.storeDir, acme.id, "images", "WHERE image_key = ?", imageKeyOf(key))[0]?.use;
    const old = "img:registry.example/fictional/old@sha256:aa";
    const recent = "img:registry.example/fictional/new@sha256:bb";
    // Pulled 40 days ago is only stored; pulled today is pulled, until the clock says otherwise.
    assert.equal(imageUse(old), "stored");
    assert.equal(imageUse(recent), "pulled");
    const finding = rows<{ due: string; overdue: number }>(w.storeDir, acme.id, "findings", "WHERE fingerprint = ?", fp("333300003333", medium))[0];
    assert.equal(finding.overdue, 0);
    const later = Date.parse(`${finding.due}T00:00:00Z`) + 2 * DAY_MS;
    h.send({ t: "clock", now: new Date(later).toISOString() });
    h.send({ t: "refresh" });
    await h.idle();
    assert.equal(imageUse(old), "stored");
    assert.equal(imageUse(recent), "stored", "past the due date (90 days for medium), an image pulled on the scan's day is only stored");
    assert.equal(rows<{ overdue: number }>(w.storeDir, acme.id, "findings", "WHERE fingerprint = ?", fp("333300003333", medium))[0].overdue, 1);
    assert.equal(meta(w.storeDir).today, isoDate(later));
    assert.equal(rows<{ today: string }>(w.storeDir, 0, "settings")[0].today, isoDate(later));
    const days = rows<{ day: string; carried: number }>(w.storeDir, acme.id, "account_days", "ORDER BY day");
    assert.equal(days[days.length - 1].day, isoDate(later), "the days since are carried");
    assert.equal(days[days.length - 1].carried, 1);
    await h.stop();
  });

  // The refresh pruned the days before the window and then carried from them: every day came out empty. Then the
  // window's first day was seeded from the scan applied last, which the control store had often pruned: every span ended
  // on it, and the days after held nothing open.
  test("after a gap longer than the window, history goes on from the window's first day, as a rebuild makes it", async () => {
    const medium: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
    const low: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-key" };
    for (const via of ["refresh", "scan", "pruned"] as const) {
      const w = makeWorld();
      w.repo.settings.save({ ...w.repo.settings.get(), retentionDays: 7 });
      const acme = w.repo.entities.create("Fictional Acme");
      const ACCOUNT = "333300007777";
      addAccount(w, ACCOUNT, acme.id);
      const old = scan(w, ACCOUNT, [medium]);
      const h = await new Harness(w).start();
      await h.idle();
      const later = Date.now() + 2 * DAY_MS;
      h.send({ t: "clock", now: new Date(later).toISOString() });
      h.send({ t: "refresh" });
      await h.idle();
      // Stopped for twelve days, longer than the seven-day window.
      const gap = Date.now() + 14 * DAY_MS;
      const today = isoDate(gap);
      const { first } = HISTORY.historyWindow(today, 7);
      h.send({ t: "clock", now: new Date(gap).toISOString() });
      if (via === "refresh") h.send({ t: "refresh" });
      else {
        // A scan that finishes on the writer's day, before any refresh: its history is applied across the gap.
        w.forward = null;
        const id = scan(w, ACCOUNT, [medium, low]);
        const at = new Date(gap).toISOString();
        w.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", at, at, id);
        // As the control store's prune does after a scan, past retention: only the latest is kept.
        if (via === "pruned") w.repo.store.run("DELETE FROM scans WHERE id = ?", old);
        w.forward = (c) => h.change(c);
        h.change({ kind: "scan", accountId: ACCOUNT });
      }
      await h.idle();
      const history = async () => ({
        days: rows<{ day: string }>(w.storeDir, acme.id, "account_days", "ORDER BY day").map((r) => r.day),
        daily: rows<{ day: string; check_id: string; open_findings: number; opened: number; resolved: number }>(
          w.storeDir,
          acme.id,
          "finding_daily",
          "ORDER BY day, check_id",
        ).map((r) => [r.day, r.check_id, Number(r.open_findings), Number(r.opened), Number(r.resolved)]),
        spans: await spanRows(h, acme.id, ACCOUNT),
      });
      const got = await history();
      if (via === "refresh") {
        assert.equal(got.days[0], first, "no day before the window is written");
        assert.equal(got.days[got.days.length - 1], today);
        assert.deepEqual(
          got.daily.map(([day]) => day),
          got.days,
          "every day of the window holds the open finding",
        );
        assert.ok(got.daily.every(([, , open]) => open === 1));
      } else if (via === "pruned") {
        // No kept scan stood before the window: the history starts at the first kept scan, and nothing was resolved.
        assert.deepEqual(got.days, [today]);
        assert.ok(
          got.daily.every(([, , , , resolved]) => resolved === 0),
          JSON.stringify(got.daily),
        );
        assert.ok(
          got.spans.every((sp) => sp[4] === null),
          JSON.stringify(got.spans),
        );
      } else {
        // The days from before the gap wait for the next refresh to prune them; none in the gap is written.
        assert.ok(
          got.days.every((d) => d >= first || d <= isoDate(later)),
          `no day of the gap is written: ${got.days.join(", ")}`,
        );
        assert.deepEqual(
          got.daily.filter(([day]) => day === today).map(([, check, open]) => [check, open]),
          [
            ["AID-001", 1],
            ["AID-003", 1],
          ],
        );
        assert.deepEqual(
          got.daily.filter(([day]) => day === first).map(([, check, open]) => [check, open]),
          [["AID-001", 1]],
        );
      }
      h.send({ t: "rebuild" });
      await h.idle();
      const rebuilt = await history();
      // A refresh would prune what the scan left before the window; the window itself is what a rebuild makes.
      assert.deepEqual(
        { days: got.days.filter((d) => d >= first), daily: got.daily.filter(([day]) => (day as string) >= first), spans: got.spans },
        rebuilt,
        via,
      );
      await h.stop();
    }
  });

  // The refresh deleted a span that ended on the window's first day, and clamped one from before the window to that day
  // with the scan it started with, where a rebuild seeds both from the scan that stood the day before.
  describe("the daily refresh moves the window as a rebuild of the same scans makes it, spans included", () => {
    async function run(pg?: PgTarget): Promise<void> {
      const x: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
      const y: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-key" };
      for (const offset of [7, 8]) {
        const w = makeWorld();
        w.repo.settings.save({ ...w.repo.settings.get(), retentionDays: 7 });
        const acme = w.repo.entities.create("Fictional Acme");
        const ACCOUNT = "333300009999";
        addAccount(w, ACCOUNT, acme.id);
        const start = Date.parse(`${isoDate(Date.now())}T12:00:00.000Z`);
        const first = scan(w, ACCOUNT, [x, y]);
        w.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", new Date(start).toISOString(), new Date(start).toISOString(), first);
        const h = await new Harness(w, { pg }).start();
        h.send({ t: "clock", now: new Date(start).toISOString() });
        await h.idle();
        // The next day's scan no longer holds x: its span ends that day.
        const next = start + DAY_MS;
        h.send({ t: "clock", now: new Date(next).toISOString() });
        w.forward = null;
        const second = scan(w, ACCOUNT, [y]);
        w.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", new Date(next).toISOString(), new Date(next).toISOString(), second);
        w.forward = (c) => h.change(c);
        h.change({ kind: "scan", accountId: ACCOUNT });
        await h.idle();
        // Day by day up to the day the window starts past the first scan's day.
        for (let d = 2; d <= offset; d++) {
          h.send({ t: "clock", now: new Date(start + d * DAY_MS).toISOString() });
          h.send({ t: "refresh" });
          await h.idle();
        }
        try {
          const got = await spanRows(h, acme.id, ACCOUNT);
          h.send({ t: "rebuild" });
          await h.idle();
          const rebuilt = await spanRows(h, acme.id, ACCOUNT);
          assert.deepEqual(got, rebuilt, `${offset} days on`);
          if (offset === 7)
            assert.ok(
              got.some((sp) => sp[0] === "AID-001"),
              "a span that ended on the window's first day stays",
            );
          else
            assert.ok(
              got.every((sp) => sp[2] === second),
              "a span from before the window starts with the scan that stood the day before it",
            );
        } finally {
          await h.stop();
        }
      }
    }

    test("on SQLite", async () => {
      await run();
    });

    test("on PostgreSQL", { skip: PG_SKIP }, async () => {
      const t = (await pgSandbox()) as PgTarget;
      try {
        await run(t);
      } finally {
        await t.drop();
      }
    });
  });

  // With retentionDays of 90 or less the window is as long as retention, and the prune after each scan deleted the scan
  // that stood the day before the window. The refresh had already clamped spans to it, while a rebuild had nothing to
  // seed from: it counted every open finding as opened on the window's first day and started the spans with the first
  // day's own scan.
  describe("the scans a rebuild of the window reads are kept by the prune after each scan", () => {
    async function run(pg?: PgTarget): Promise<void> {
      const x: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
      const y: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-key" };
      const w = makeWorld();
      w.repo.settings.save({ ...w.repo.settings.get(), retentionDays: 7 });
      const acme = w.repo.entities.create("Fictional Acme");
      const ACCOUNT = "333300001010";
      addAccount(w, ACCOUNT, acme.id);
      const start = Date.parse(`${isoDate(Date.now())}T00:00:00.000Z`);
      const scanned = (d: number, findings: Planned[], h?: Harness) => {
        const at = start + d * DAY_MS + 12 * 3_600_000;
        h?.send({ t: "clock", now: new Date(at).toISOString() });
        w.forward = null;
        const id = scan(w, ACCOUNT, findings);
        finishAt(w, id, at);
        // As the scanner does after every scan.
        w.repo.scans.prune(ACCOUNT, 7, at + 60_000);
        if (h) {
          w.forward = (c) => h.change(c);
          h.change({ kind: "scan", accountId: ACCOUNT });
        }
        return id;
      };
      const ids = [scanned(0, [y])];
      const h = await new Harness(w, { pg, now: start + 12 * 3_600_000 }).start();
      try {
        await h.idle();
        for (let d = 1; d <= 10; d++) {
          h.send({ t: "clock", now: new Date(start + d * DAY_MS + 3_600_000).toISOString() });
          h.send({ t: "refresh" });
          await h.idle();
          ids.push(scanned(d, d === 1 ? [y, x] : [x], h));
          await h.idle();
        }
        const kept = new Set(w.repo.store.all<{ id: number }>("SELECT id FROM scans WHERE account_id = ?", ACCOUNT).map((r) => r.id));
        const got = await historyRows(h, acme.id, ACCOUNT);
        for (const sp of got.spans) assert.ok(kept.has(sp[2] as number), `a span's first scan is still kept: ${JSON.stringify(sp)}`);
        // The window is days 4 to 10: x's span starts on its first day with day 3's scan, which stood the day before.
        assert.equal(got.days[0][0], isoDate(start + 4 * DAY_MS));
        assert.deepEqual(got.spans.find((sp) => sp[0] === "AID-001")?.slice(1, 3), [isoDate(start + 4 * DAY_MS), ids[3]]);
        h.send({ t: "rebuild" });
        await h.idle();
        assert.deepEqual(got, await historyRows(h, acme.id, ACCOUNT));
      } finally {
        await h.stop();
      }
    }

    test("on SQLite", async () => {
      await run();
    });

    test("on PostgreSQL", { skip: PG_SKIP }, async () => {
      const t = (await pgSandbox()) as PgTarget;
      try {
        await run(t);
      } finally {
        await t.drop();
      }
    });
  });

  // The refresh deleted the days before the window in a transaction of its own and clamped the spans after it: a stop in
  // between found no row for the day before the window, so the spans kept the scan they started with.
  describe("a stop in the refresh's move of the window leaves it to the next refresh, which makes it as a rebuild does", () => {
    async function run(pg?: PgTarget): Promise<void> {
      const x: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
      const y: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-key" };
      const atDays = (s: Stmt) => s === ACCOUNT_DAYS_BEFORE;
      const atClamp = (s: Stmt) => /^UPDATE \{finding_spans\} SET first_day = /.test(s.sqlite);
      for (const [name, at] of [
        ["after the days go", atDays],
        ["after the spans are clamped", atClamp],
      ] as const) {
        const w = makeWorld();
        w.repo.settings.save({ ...w.repo.settings.get(), retentionDays: 7 });
        const acme = w.repo.entities.create("Fictional Acme");
        const ACCOUNT = "333300001111";
        addAccount(w, ACCOUNT, acme.id);
        const start = Date.parse(`${isoDate(Date.now())}T12:00:00.000Z`);
        finishAt(w, scan(w, ACCOUNT, [x, y]), start);
        let h = await new Harness(w, { pg, now: start }).start();
        await h.idle();
        w.forward = null;
        const second = scan(w, ACCOUNT, [y]);
        finishAt(w, second, start + DAY_MS);
        h.send({ t: "clock", now: new Date(start + DAY_MS).toISOString() });
        w.forward = (c) => h.change(c);
        h.change({ kind: "scan", accountId: ACCOUNT });
        await h.idle();
        for (let d = 2; d <= 7; d++) {
          h.send({ t: "clock", now: new Date(start + d * DAY_MS).toISOString() });
          h.send({ t: "refresh" });
          await h.idle();
        }
        // The eighth day's refresh moves the window past the first scan's day, and stops in the middle.
        const day8 = start + 8 * DAY_MS;
        let stopping: Promise<void> | null = null;
        const tx = h.sink.tx.bind(h.sink);
        h.sink.tx = async (fn) => {
          let hit = false;
          const out = await tx((tw) =>
            fn({
              ...tw,
              run: (e, st, p) => {
                if (at(st)) hit = true;
                return tw.run(e, st, p);
              },
            }),
          );
          if (hit && !stopping) stopping = h.writer.stop();
          return out;
        };
        h.send({ t: "clock", now: new Date(day8).toISOString() });
        h.send({ t: "refresh" });
        const end = Date.now() + 30_000;
        while (!stopping && Date.now() < end) await sleep(5);
        assert.ok(stopping, `the refresh reached the stop ${name}`);
        await stopping;
        await h.sink.close();
        h.control.close();
        h = await new Harness(w, { pg, now: day8 }).start();
        try {
          await h.idle();
          const got = await historyRows(h, acme.id, ACCOUNT);
          assert.ok(
            got.spans.every((sp) => sp[2] === second),
            `${name}: a span from before the window starts with the scan that stood the day before it: ${JSON.stringify(got.spans)}`,
          );
          h.send({ t: "rebuild" });
          await h.idle();
          assert.deepEqual(got, await historyRows(h, acme.id, ACCOUNT), name);
        } finally {
          await h.stop();
        }
      }
    }

    test("on SQLite", async () => {
      await run();
    });

    test("on PostgreSQL", { skip: PG_SKIP }, async () => {
      const t = (await pgSandbox()) as PgTarget;
      try {
        await run(t);
      } finally {
        await t.drop();
      }
    });
  });

  // The midnight refresh runs ahead of a projection, so a scan that finished just before midnight was projected after
  // the next day was carried with the scan before it. The scan's day was then skipped, and the next carried from the
  // old scan's rows: its findings never reached the history.
  describe("a scan projected after the refresh carried the day after it reaches the history, as a rebuild makes it", () => {
    async function run(pg?: PgTarget): Promise<void> {
      const x: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
      const y: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-key" };
      const w = makeWorld();
      const acme = w.repo.entities.create("Fictional Acme");
      const ACCOUNT = "333300001212";
      addAccount(w, ACCOUNT, acme.id);
      const noon = Date.parse(`${isoDate(Date.now())}T12:00:00.000Z`);
      const firstScan = scan(w, ACCOUNT, [x]);
      finishAt(w, firstScan, noon - DAY_MS);
      const h = await new Harness(w, { pg, now: noon }).start();
      try {
        await h.idle();
        // A second scan of the day: the late one replaces it as the day's scan.
        w.forward = null;
        finishAt(w, scan(w, ACCOUNT, [x, y]), noon);
        w.forward = (c) => h.change(c);
        h.change({ kind: "scan", accountId: ACCOUNT });
        await h.idle();
        w.forward = null;
        const late = scan(w, ACCOUNT, [y]);
        finishAt(w, late, noon + 12 * 3_600_000 - 60_000);
        h.send({ t: "clock", now: new Date(noon + 12 * 3_600_000 + 60_000).toISOString() });
        h.send({ t: "refresh" });
        await h.idle();
        w.forward = (c) => h.change(c);
        h.change({ kind: "scan", accountId: ACCOUNT });
        await h.idle();
        const got = await historyRows(h, acme.id, ACCOUNT);
        const today = isoDate(noon);
        assert.deepEqual(
          got.days.filter((d) => d[0] === today),
          [[today, late, 0]],
          "the late scan stands for its day",
        );
        h.send({ t: "rebuild" });
        await h.idle();
        assert.deepEqual(got, await historyRows(h, acme.id, ACCOUNT));
      } finally {
        await h.stop();
      }
    }

    test("on SQLite", async () => {
      await run();
    });

    test("on PostgreSQL", { skip: PG_SKIP }, async () => {
      const t = (await pgSandbox()) as PgTarget;
      try {
        await run(t);
      } finally {
        await t.drop();
      }
    });
  });

  test("a stop while the refresh carries days leaves the day to the next refresh", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    const ACCOUNT = "333300008888";
    addAccount(w, ACCOUNT, acme.id);
    scan(w, ACCOUNT, [{ checkId: "AID-001", severity: "medium", resource: "fictional-volume" }]);
    const h = await new Harness(w).start();
    await h.idle();
    const before = meta(w.storeDir).today;
    // Stopped right after the first carried day commits.
    let stopping: Promise<void> | null = null;
    const tx = h.sink.tx.bind(h.sink);
    h.sink.tx = async (fn) => {
      let carried = false;
      const out = await tx((w) => fn({ ...w, insert: (e, a, t, list) => ((carried ||= t === "account_days"), w.insert(e, a, t, list)) }));
      if (carried && !stopping) stopping = h.writer.stop();
      return out;
    };
    const later = Date.now() + 5 * DAY_MS;
    h.send({ t: "clock", now: new Date(later).toISOString() });
    h.send({ t: "refresh" });
    const end = Date.now() + 30_000;
    while (!stopping && Date.now() < end) await sleep(5);
    assert.ok(stopping, "the refresh carried a day");
    await stopping;
    await h.sink.close();
    h.control.close();
    assert.equal(meta(w.storeDir).today, before, "the day isn't said to be done");
    assert.ok(!h.sent.some((m) => m.t === "log" && /history carry failed/.test(JSON.stringify(m))), "a stop isn't logged as a failure");
  });
});

describe("the history fill-in", () => {
  const medium: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
  const low: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-key" };

  test("a day a scan finished on is never carried, and fill-in opens what it applies as the scan's arrival would", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    // The account's first scan is today: nothing stood before it, so its findings opened today.
    addAccount(w, "333300004444", acme.id);
    scan(w, "333300004444", [medium]);
    // This one's history starts before the window: the window's first day is seeded from that scan, and a scan that
    // also finished on the first day opens only what it adds.
    addAccount(w, "333300005555", acme.id);
    const today = isoDate(Date.now());
    const { first } = HISTORY.historyWindow(today, w.repo.settings.get().retentionDays);
    const finish = (id: number, at: string) => w.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", at, at, id);
    const before = scan(w, "333300005555", [medium]);
    finish(before, new Date(Date.parse(`${first}T12:00:00.000Z`) - 5 * DAY_MS).toISOString());
    const onFirst = scan(w, "333300005555", [medium, low]);
    finish(onFirst, `${first}T12:00:00.000Z`);
    scan(w, "333300005555", [medium, low]);

    const h = await new Harness(w).start();
    await h.idle();
    const day = (account: string, d: string) =>
      rows<{ scan_id: number; carried: number }>(w.storeDir, acme.id, "account_days", "WHERE account_id = ? AND day = ?", account, d)[0];
    const opened = (account: string, d: string) =>
      rows<{ check_id: string; open_findings: number; opened: number }>(
        w.storeDir,
        acme.id,
        "finding_daily",
        "WHERE account_id = ? AND day = ? ORDER BY check_id",
        account,
        d,
      ).map((r) => [r.check_id, Number(r.open_findings), Number(r.opened)]);

    assert.equal(day("333300004444", today).carried, 0, "a scan finished today");
    assert.deepEqual(opened("333300004444", today), [["AID-001", 1, 1]]);

    assert.equal(day("333300005555", first).scan_id, onFirst);
    assert.equal(day("333300005555", first).carried, 0, "the first day's own scan stands for it, after the seed");
    assert.deepEqual(opened("333300005555", first), [
      ["AID-001", 1, 0],
      ["AID-003", 1, 1],
    ]);
    const span = rows<{ first_day: string; first_scan_id: number }>(
      w.storeDir,
      acme.id,
      "finding_spans",
      "WHERE fingerprint = ?",
      fp("333300005555", medium),
    )[0];
    assert.deepEqual([span.first_day, span.first_scan_id], [first, before], "what the seed held starts on the first day, with the seed's scan");
    await h.stop();
  });

  // A statement per span was a round trip per span on PostgreSQL: millions on a large first build, deleting nothing.
  describe("a day's spans are deleted in a few statements, however many there are, and both backends write the same spans", () => {
    const N = 3_000;
    const ACCOUNT = "777700007777";
    const SPANS: Stmt = {
      sqlite:
        "SELECT fingerprint, first_day, resolved_day, check_id, first_scan_id, last_scan_id, resolved_scan_id FROM {finding_spans} WHERE account_id = ? ORDER BY fingerprint, first_day",
      postgres:
        'SELECT fingerprint, first_day::text AS first_day, resolved_day::text AS resolved_day, check_id, first_scan_id, last_scan_id, resolved_scan_id FROM {finding_spans} WHERE account_id = $1 ORDER BY fingerprint COLLATE "C", first_day',
    };
    const many = (prefix: string, n: number) =>
      Array.from({ length: n }, (_v, i): Planned => ({ checkId: i % 2 ? "AID-001" : "AID-003", severity: "low", resource: `${prefix}-${i}` }));
    const results = new Map<string, string[]>();

    async function run(pg?: PgTarget): Promise<void> {
      const w = makeWorld();
      const acme = w.repo.entities.create("Fictional Acme");
      addAccount(w, ACCOUNT, acme.id);
      // Yesterday's scan, then today's.
      const yesterday = new Date(Date.now() - DAY_MS).toISOString();
      const id = scan(w, ACCOUNT, many("first", N));
      w.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", yesterday, yesterday, id);
      const h = await new Harness(w, { pg }).start();
      await h.idle();
      // A first build: nothing of the account is in the store yet, so no span can be there to delete.
      const first = h.deletes.get("finding_spans") ?? 0;
      assert.ok(first <= 2, `the first build sent ${first} deletes for ${N} spans`);
      // Today's scan: half the findings stay, half are new, so half the spans end and half start.
      h.deletes.clear();
      scan(w, ACCOUNT, [...many("first", N / 2), ...many("second", N / 2)]);
      h.change({ kind: "scan", accountId: ACCOUNT });
      await h.idle();
      const again = h.deletes.get("finding_spans") ?? 0;
      assert.ok(again <= 2 + Math.ceil(N / 25_000), `today's scan sent ${again} deletes for ${N / 2} spans that ended and ${N / 2} that started`);
      const spans = await h.sink.all<Record<string, unknown>>(acme.id, SPANS, [ACCOUNT]);
      await h.stop();
      assert.equal(spans.length, N + N / 2, "yesterday's spans, and today's new ones");
      assert.equal(spans.filter((r) => r.resolved_day !== null).length, N / 2, "half of yesterday's ended today");
      results.set(
        pg ? "postgres" : "sqlite",
        spans.map((r) =>
          JSON.stringify(
            [r.fingerprint, r.first_day, r.resolved_day, r.check_id, r.first_scan_id, r.last_scan_id, r.resolved_scan_id].map((v) =>
              v === null ? null : String(v),
            ),
          ),
        ),
      );
    }

    test("on SQLite", async () => {
      await run();
    });

    test("on PostgreSQL, the same spans as on SQLite", { skip: PG_SKIP }, async () => {
      const t = (await pgSandbox()) as PgTarget;
      try {
        await run(t);
      } finally {
        await t.drop();
      }
      const sqlite = results.get("sqlite");
      if (sqlite) assert.deepEqual([...(results.get("postgres") ?? [])].sort(), [...sqlite].sort());
    });
  });

  // A day too large for one transaction deleted the spans it would replace in transactions of their own, so a stop
  // between them lost those spans for good: applying the day again couldn't find them.
  test("a day too large for one transaction, stopped between its transactions, ends with the spans of a run that wasn't", async () => {
    const N = 25_500;
    const ACCOUNT = "777700008888";
    const many = Array.from({ length: N }, (_v, i): Planned => ({ checkId: "AID-001", severity: "low", resource: `fictional-object-${i}` }));
    const kept: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-kept" };
    /** Yesterday every finding; today one, so every span ends today. */
    function world(): { w: World; entityId: number } {
      const w = makeWorld();
      const acme = w.repo.entities.create("Fictional Acme");
      addAccount(w, ACCOUNT, acme.id);
      const yesterday = new Date(Date.now() - DAY_MS).toISOString();
      const id = scan(w, ACCOUNT, [...many, kept]);
      w.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", yesterday, yesterday, id);
      scan(w, ACCOUNT, [kept]);
      return { w, entityId: acme.id };
    }
    const history = (w: World, entityId: number) => ({
      spans: rows<Record<string, unknown>>(w.storeDir, entityId, "finding_spans", "ORDER BY fingerprint, first_day").map((r) =>
        JSON.stringify([r.fingerprint, r.first_day, r.resolved_day, r.first_scan_id, r.last_scan_id, r.resolved_scan_id]),
      ),
      daily: rows<Record<string, unknown>>(w.storeDir, entityId, "finding_daily", "ORDER BY day, check_id").map((r) =>
        JSON.stringify([r.day, r.check_id, r.open_findings, r.opened, r.resolved]),
      ),
    });

    const whole = world();
    const h0 = await new Harness(whole.w).start();
    await h0.idle(180_000);
    await h0.stop();
    const expected = history(whole.w, whole.entityId);
    assert.equal(expected.spans.length, N + 1);

    const cut = world();
    let stopping: Promise<void> | null = null;
    const h1 = await new Harness(cut.w, {
      // Stopped right after the first transaction of today's spans: the item ends there.
      onDelete: (table, tuples, h) => {
        if (table === "finding_spans" && tuples > 0 && !stopping) stopping = h.writer.stop();
      },
    }).start();
    const end = Date.now() + 180_000;
    while (!stopping) {
      assert.ok(Date.now() < end, "the writer reaches today's spans");
      await sleep(5);
    }
    await h1.stop();
    assert.notEqual(placement(cut.w.storeDir)[0].history_filled, 1, "the stop came before the history was filled");
    const h2 = await new Harness(cut.w).start();
    await h2.idle(180_000);
    await h2.stop();
    const got = history(cut.w, cut.entityId);
    assert.equal(got.spans.length, expected.spans.length, "no span is lost");
    assert.deepEqual(got.spans, expected.spans);
    assert.deepEqual(got.daily, expected.daily);
  });

  // A stop during a scan's day of history was taken for a failure: the account's history was reset and filled again.
  test("a stop while a scan's day of history is written keeps the account's history filled", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    const ACCOUNT = "777700009999";
    addAccount(w, ACCOUNT, acme.id);
    const medium: Planned = { checkId: "AID-001", severity: "medium", resource: "fictional-volume" };
    const low: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-key" };
    scan(w, ACCOUNT, [medium]);
    let armed = false;
    let stopping: Promise<void> | null = null;
    const h1 = await new Harness(w, {
      onDelete: (table, tuples, h) => {
        if (armed && table === "finding_spans" && tuples > 0 && !stopping) stopping = h.writer.stop();
      },
    }).start();
    await h1.idle();
    assert.equal(placement(w.storeDir)[0].history_filled, 1);
    armed = true;
    const second = scan(w, ACCOUNT, [low]);
    h1.change({ kind: "scan", accountId: ACCOUNT });
    const end = Date.now() + 20_000;
    while (!stopping) {
      assert.ok(Date.now() < end, "the projection reaches the scan's day of history");
      await sleep(5);
    }
    await h1.stop();
    assert.equal(placement(w.storeDir)[0].history_filled, 1, "the history stays filled");
    const logs = h1.sent.filter((m) => m.t === "log").map((m) => JSON.stringify(m));
    assert.ok(!logs.some((l) => l.includes("data history failed")), "a stop isn't logged as a failure");
    const h2 = await new Harness(w).start();
    await h2.idle();
    await h2.stop();
    const after = placement(w.storeDir)[0];
    assert.equal(after.scan_id, second);
    assert.equal(after.history_filled, 1);
    assert.deepEqual(
      rows<{ fingerprint: string; resolved_day: string | null }>(w.storeDir, acme.id, "finding_spans", "WHERE resolved_day IS NULL").map((r) => r.fingerprint),
      [fp(ACCOUNT, low)],
    );
  });
});

describe("builds", () => {
  test("a full build killed half-way resumes from the next entity", async () => {
    const w = makeWorld();
    const ids: string[] = [];
    for (let e = 0; e < 3; e++) {
      const entity = w.repo.entities.create(`Fictional ${e}`);
      for (let a = 0; a < 2; a++) {
        const id = `4${e}${a}0000000000`.slice(0, 12);
        ids.push(id);
        addAccount(w, id, entity.id);
        scan(w, id, [{ checkId: "AID-001", severity: "high", resource: `fictional-${e}-${a}` }]);
      }
    }
    projectedCount.clear();
    const entities = w.repo.entities.list();
    let stopped: Promise<void> | null = null;
    const first = new Harness(w, {
      onSend: (m, h) => {
        // Stopped while the second entity's accounts are being projected: the first entity is done, the second isn't.
        if (!stopped && m.t === "working" && m.work?.kind === "account" && m.work.accountId === ids[2]) stopped = h.writer.stop();
      },
    });
    await first.start();
    const end = Date.now() + 20_000;
    while (!stopped) {
      assert.ok(Date.now() < end, "the build reaches the second entity");
      await sleep(5);
    }
    await stopped;
    await first.sink.close();
    first.control.close();
    first.w.forward = null;
    const cur = readCurrent(w.storeDir);
    assert.equal(cur?.file, "", "no generation was finished");
    assert.equal(cur?.building, "store-1.db");
    const before = new Map(projectedCount);
    assert.equal(before.get(ids[0]), 1);

    const second = await new Harness(w).start();
    await second.idle();
    assert.equal(readCurrent(w.storeDir)?.file, "store-1.db");
    assert.equal(projectedCount.get(ids[0]), 1, "the first entity wasn't projected again");
    assert.equal(projectedCount.get(ids[1]), 1);
    assert.equal(projectedCount.get(ids[4]), 1, "the third entity was built once, by the resumed build");
    for (const e of entities) assert.equal(rows(w.storeDir, e.id, "findings").length, 2, `entity ${e.name} has its findings`);
    assert.equal(placement(w.storeDir).length, 6);
    assert.equal(meta(w.storeDir)["build:done:1"], undefined, "a finished build keeps no resume marks");
    await second.stop();
  });

  test("a resumed build is stamped with what its finished part read, so triage made while it was stopped reaches that part", async () => {
    const w = makeWorld();
    const ids: string[] = [];
    const planned: Planned[] = [];
    for (let e = 0; e < 2; e++) {
      const entity = w.repo.entities.create(`Fictional ${e}`);
      for (let a = 0; a < 2; a++) {
        const id = `6${e}${a}0000000000`.slice(0, 12);
        ids.push(id);
        addAccount(w, id, entity.id);
        const f: Planned = { checkId: "AID-001", severity: "high", resource: `fictional-${e}-${a}` };
        planned.push(f);
        scan(w, id, [f]);
      }
    }
    const first0 = w.repo.entities.list()[0];
    let stopped: Promise<void> | null = null;
    const first = new Harness(w, {
      onSend: (m, h) => {
        // Stopped while the second entity is being projected: the first entity is done with the triage as it was.
        if (!stopped && m.t === "working" && m.work?.kind === "account" && m.work.accountId === ids[2]) stopped = h.writer.stop();
      },
    });
    await first.start();
    const end = Date.now() + 20_000;
    while (!stopped) {
      assert.ok(Date.now() < end, "the build reaches the second entity");
      await sleep(5);
    }
    await stopped;
    await first.sink.close();
    first.control.close();
    first.w.forward = null;
    assert.equal(readCurrent(w.storeDir)?.building, "store-1.db");
    // While no writer runs, as across a restart: a finding of the finished entity is triaged.
    const target = fp(ids[0], planned[0]);
    w.repo.findings.setTriage([target], { status: "false_positive", note: "A fictional note." }, "fictional-admin");

    const second = await new Harness(w).start();
    await second.idle();
    assert.equal(readCurrent(w.storeDir)?.file, "store-1.db");
    const row = rows<Record<string, unknown>>(w.storeDir, first0.id, "findings", "WHERE fingerprint = ?", target)[0];
    assert.equal(row.status, "false_positive", "the triage reached the entity the first run finished");
    assert.equal(row.note, "A fictional note.");
    assert.equal(rows(w.storeDir, first0.id, "triage_events", "WHERE fingerprint = ?", target).length, 2, "its events are there");
    assert.equal(meta(w.storeDir).triage_watermark, String(w.repo.store.get<{ m: number }>("SELECT MAX(id) AS m FROM triage_events")?.m));
    assert.equal(meta(w.storeDir)["build:from"], undefined, "a finished build keeps no resume marks");
    await second.stop();
  });

  test("no writer transaction writes more than 50,000 rows", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "555500005555", acme.id);
    const many = (prefix: string) => Array.from({ length: 60_000 }, (_v, i): Planned => ({ checkId: "AID-001", severity: "low", resource: `${prefix}-${i}` }));
    scan(w, "555500005555", many("first"));
    const h = await new Harness(w).start();
    await h.idle();
    assert.equal(rows(w.storeDir, acme.id, "findings").length, 60_000);
    // Every finding replaced: 60,000 rows out, 60,000 in, 60,000 resolved.
    scan(w, "555500005555", many("second"));
    // Messages (a stop, triage) are read between transactions: the event loop is never held for a whole item.
    let last = Date.now();
    let gap = 0;
    const ticks = setInterval(() => {
      gap = Math.max(gap, Date.now() - last);
      last = Date.now();
    }, 5);
    const started = Date.now();
    h.change({ kind: "scan", accountId: "555500005555" });
    await h.idle(120_000);
    clearInterval(ticks);
    const took = Date.now() - started;
    // Relative to the item, so a busy machine slows both alike: one transaction is a small part of the item.
    assert.ok(gap < took / 2, `the event loop was held for ${gap} ms of the item's ${took} ms`);
    assert.equal(rows(w.storeDir, acme.id, "findings").length, 60_000);
    assert.equal(rows(w.storeDir, acme.id, "resolved_findings").length, 60_000);
    assert.ok(h.biggestTx > 20_000, `the test wrote big transactions (${h.biggestTx})`);
    assert.ok(h.biggestTx <= TX_ROWS, `the biggest transaction wrote ${h.biggestTx} rows`);
    // A slaDays change and the daily refresh change every finding: in key ranges, each within the limit too.
    h.biggestTx = 0;
    const settings = w.repo.settings.get();
    w.repo.settings.save({ ...settings, slaDays: { ...settings.slaDays, low: 1 } });
    await h.idle(120_000);
    assert.ok(h.biggestTx > 20_000, `slaDays changed many findings at once (${h.biggestTx})`);
    assert.ok(h.biggestTx <= TX_ROWS, `slaDays wrote ${h.biggestTx} rows in one transaction`);
    h.biggestTx = 0;
    h.send({ t: "clock", now: new Date(Date.now() + 5 * DAY_MS).toISOString() });
    h.send({ t: "refresh" });
    await h.idle(120_000);
    assert.equal(rows(w.storeDir, acme.id, "findings", "WHERE overdue = 1").length, 60_000, "every finding is overdue");
    assert.ok(h.biggestTx <= TX_ROWS, `the refresh wrote ${h.biggestTx} rows in one transaction`);
    await h.stop();
  });

  test("an upgrade that changes one group's shape rebuilds only that group", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "666600006666", acme.id);
    scan(w, "666600006666", [{ checkId: "AID-001", severity: "high", resource: "fictional-role" }]);
    const h1 = await new Harness(w).start();
    await h1.idle();
    const mapping = () => {
      const db = openStore(w.storeDir);
      try {
        return new Map(
          (db.prepare("SELECT entity_id, logical, physical FROM __kd_x_tables").all() as { entity_id: number; logical: string; physical: string }[]).map(
            (r) => [`${r.entity_id}:${r.logical}`, r.physical],
          ),
        );
      } finally {
        db.close();
      }
    };
    const before = mapping();
    await h1.stop();

    // The next version adds a column to findings: the findings group's shape changes, nothing else's.
    const tables: TableDef[] = TABLES.map((t) =>
      t.name === "findings"
        ? {
            ...t,
            columns: [
              ...t.columns,
              { name: "fictional_extra", type: "text", nullable: true, description: "A column a later version adds. NULL: unknown.", source: "code:test" },
            ],
          }
        : t,
    );
    const catalog: WriterCatalog = { tables, groupHash: (g) => (g === "findings" ? `${groupHash(g)}-next` : groupHash(g)) };
    let seenDuring: { physical: string | null; columns: string[] } | null = null;
    const h2 = new Harness(w, {
      catalog,
      onSend: (m) => {
        // While the rebuild runs, queries still read the old table, in the old shape.
        if (!seenDuring && m.t === "working" && m.work?.kind === "account") {
          const db = openStore(w.storeDir);
          try {
            const table = physical(db, acme.id, "findings");
            const columns = table ? (db.prepare(`PRAGMA table_info("${table}")`).all() as { name: string }[]).map((c) => c.name) : [];
            seenDuring = { physical: table, columns };
          } finally {
            db.close();
          }
        }
      },
    });
    await h2.start();
    await h2.idle();
    const during = seenDuring as { physical: string | null; columns: string[] } | null;
    assert.ok(during, "the rebuild projected the account");
    assert.equal(during.physical, before.get(`${acme.id}:findings`));
    assert.ok(!during.columns.includes("fictional_extra"));
    const now = mapping();
    for (const [slot, table] of before) {
      const logical = slot.slice(slot.indexOf(":") + 1);
      const group = TABLES.find((t) => t.name === logical)?.group;
      if (group === "findings") assert.notEqual(now.get(slot), table, `${slot} was rebuilt`);
      else assert.equal(now.get(slot), table, `${slot} was left as it was`);
    }
    const db = openStore(w.storeDir);
    try {
      const table = physical(db, acme.id, "findings") as string;
      const columns = (db.prepare(`PRAGMA table_info("${table}")`).all() as { name: string }[]).map((c) => c.name);
      assert.ok(columns.includes("fictional_extra"));
      assert.equal((db.prepare(`SELECT COUNT(*) AS n FROM "${table}"`).get() as { n: number }).n, 1);
    } finally {
      db.close();
    }
    assert.equal(readCurrent(w.storeDir)?.file, "store-1.db", "a partial rebuild stays in the same file");
    assert.equal(meta(w.storeDir)["group:findings"], `${groupHash("findings")}-next`);
    const switched = h2.sent.findIndex((m) => m.t === "generation");
    assert.ok(switched >= 0);
    assert.ok(
      h2.sent.slice(switched).some((m) => m.t === "projected" && m.accounts.some((a) => a.accountId === "666600006666")),
      "the host hears the rebuilt tables' state once they are switched in",
    );
    const status = rows<{ table_name: string; state: string }>(w.storeDir, acme.id, "table_status", "WHERE table_name = 'findings'");
    assert.equal(status.length, 1, "the rebuilt table has one status row");
    assert.equal(status[0].state, "read");
    await h2.stop();
  });

  test("a full rebuild writes a new generation's file and the old one is removed", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "777700007777", acme.id);
    scan(w, "777700007777", [{ checkId: "AID-001", severity: "high", resource: "fictional-role" }]);
    const h = await new Harness(w).start();
    await h.idle();
    assert.deepEqual(
      readdirSync(w.storeDir).filter((f) => f.endsWith(".db")),
      ["store-1.db"],
    );
    h.send({ t: "rebuild" });
    const end = Date.now() + 20_000;
    while (!h.sent.some((m) => m.t === "generation" && m.generation === 2)) {
      assert.ok(Date.now() < end, "the rebuild finishes");
      await sleep(5);
    }
    await h.idle();
    assert.deepEqual(
      h.sent.filter((m) => m.t === "generation"),
      [
        { t: "generation", generation: 1, file: "store-1.db" },
        { t: "generation", generation: 2, file: "store-2.db" },
      ],
    );
    assert.deepEqual(
      readdirSync(w.storeDir).filter((f) => f.endsWith(".db")),
      ["store-2.db"],
    );
    assert.equal(rows(w.storeDir, acme.id, "findings").length, 1);
    assert.ok(h.sent.some((m) => m.t === "built" && m.rows > 0));
    await h.stop();
  });
});

describe("the writer's edge cases: a stop mid-move, a failing projector, a start, missing room, bad text and removals", () => {
  test("a move a stop cut short goes on when the writer starts again", async () => {
    const w = makeWorld();
    const a = w.repo.entities.create("Fictional From");
    const b = w.repo.entities.create("Fictional To");
    addAccount(w, "121200001212", a.id);
    const one: Planned = { checkId: "AID-001", severity: "high", resource: "fictional-role" };
    scan(w, "121200001212", [one, { checkId: "AID-003", severity: "low", resource: "fictional-key" }]);
    const h1 = await new Harness(w).start();
    await h1.idle();
    h1.send({ t: "hold", at: "move" });
    w.repo.accounts.setEntity("121200001212", b.id);
    const end = Date.now() + 20_000;
    while (rows(w.storeDir, b.id, "scans", "WHERE account_id = ?", "121200001212").length === 0) {
      assert.ok(Date.now() < end, "the move reaches its hold");
      await sleep(5);
    }
    // Stopped at the hold: the store says the account is moving, half of it in each entity.
    await h1.stop();
    assert.equal(placement(w.storeDir).find((r) => r.account_id === "121200001212")?.moving_from, a.id);

    const h2 = await new Harness(w).start();
    await h2.idle();
    const moved = placement(w.storeDir).find((r) => r.account_id === "121200001212");
    assert.equal(moved?.entity_id, b.id);
    assert.equal(moved?.moving_from, null, "the move finished");
    assert.equal(rows(w.storeDir, b.id, "findings", "WHERE account_id = ?", "121200001212").length, 2);
    assert.equal(rows(w.storeDir, a.id, "findings").length, 0);
    await h2.stop();
  });

  test("a findings projector that fails resolves nothing, and the next scan marks nothing new", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "131300001313", acme.id);
    const list: Planned[] = [
      { checkId: "AID-001", severity: "high", resource: "fictional-role" },
      { checkId: "AID-003", severity: "low", resource: "fictional-key" },
    ];
    scan(w, "131300001313", list);
    const h = await new Harness(w).start();
    await h.idle();
    assert.equal(rows(w.storeDir, acme.id, "findings").length, 2);
    try {
      findingsFail = true;
      scan(w, "131300001313", list);
      h.change({ kind: "scan", accountId: "131300001313" });
      await h.idle();
      assert.equal(rows(w.storeDir, acme.id, "findings").length, 0, "the failed projector's table is left empty");
      assert.equal(rows(w.storeDir, acme.id, "resolved_findings").length, 0, "no finding reads as resolved");
    } finally {
      findingsFail = false;
    }
    scan(w, "131300001313", list);
    h.change({ kind: "scan", accountId: "131300001313" });
    await h.idle();
    const now = rows<{ is_new: number }>(w.storeDir, acme.id, "findings");
    assert.equal(now.length, 2);
    assert.deepEqual(
      now.map((r) => r.is_new),
      [0, 0],
      "findings the previous scan had aren't new",
    );
    assert.equal(rows(w.storeDir, acme.id, "resolved_findings").length, 0);
    await h.stop();
  });

  test("a start runs every entity's pass once", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "141400001414", acme.id);
    scan(w, "141400001414", [{ checkId: "AID-001", severity: "high", resource: "fictional-role" }]);
    const h1 = await new Harness(w).start();
    await h1.idle();
    await h1.stop();
    const h2 = await new Harness(w).start();
    const projected = h2.sent.filter((m): m is Extract<FromWriter, { t: "projected" }> => m.t === "projected").flatMap((m) => m.accounts);
    assert.equal(projected[0]?.entityPending, true, "the account says its entity's pass is to come");
    await h2.idle();
    assert.ok(
      h2.sent.some((m) => m.t === "working" && m.work?.kind === "entity" && m.work.entityId === acme.id),
      "the entity's pass ran",
    );
    const last = h2.sent.filter((m): m is Extract<FromWriter, { t: "projected" }> => m.t === "projected").at(-1);
    assert.equal(last?.accounts.find((p) => p.accountId === "141400001414")?.entityPending, false);
    await h2.stop();
  });

  test("a skipped entity pass that has nothing to keep says its tables are unknown, in the store and to the host", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "151500001515", acme.id);
    scan(w, "151500001515", [{ checkId: "AID-001", severity: "high", resource: "fictional-role" }]);
    // image_builders is the entity pass's: who builds an image is only known inside the entity.
    assert.ok(PROJECTORS.entity.some((p) => p.tables.includes("image_builders")));
    const h = await new Harness(w, { skip: [{ kind: "entity", entityId: acme.id }] }).start();
    await h.idle();
    // A start has joined nothing yet, so the table is empty, and empty is unknown, not partial.
    const stored = rows<{ table_name: string; state: string }>(w.storeDir, acme.id, "table_status", "WHERE table_name = 'image_builders'");
    assert.equal(stored[0]?.state, "unknown");
    const told = h.sent
      .filter((m): m is Extract<FromWriter, { t: "projected" }> => m.t === "projected")
      .flatMap((m) => m.accounts)
      .filter((p) => p.accountId === "151500001515")
      .at(-1);
    assert.equal(told?.tables.find((t) => t.table === "image_builders")?.state, "unknown");
    await h.stop();
  });

  test("a scan whose images were all read before keeps the image tables' partial status", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "161600001616", acme.id);
    const image: PlannedImage = {
      key: "img:111122223333.dkr.ecr.us-east-1.amazonaws.com/fictional@sha256:16",
      pulledAt: "2026-12-01T00:00:00.000Z",
      components: 3,
    };
    scan(w, "161600001616", [], { images: [image], waiting: 2 });
    const h = await new Harness(w).start();
    await h.idle();
    const status = () =>
      Object.fromEntries(
        rows<{ table_name: string; state: string; reason: string | null }>(w.storeDir, acme.id, "table_status", "WHERE table_name LIKE 'image_%'").map((r) => [
          r.table_name,
          `${r.state}: ${r.reason}`,
        ]),
      );
    const first = status();
    for (const table of ["image_runtimes", "image_components", "image_vulnerabilities", "image_secrets"])
      assert.equal(first[table], "partial: 2 images not read yet, 0 couldn't be read", `${table} after the first scan`);
    // The next scan lists the same image, read before: its unit isn't projected again, and its tables still say what is missing.
    scan(w, "161600001616", [], { images: [image], waiting: 2, cached: true });
    h.change({ kind: "scan", accountId: "161600001616" });
    await h.idle();
    assert.deepEqual(status(), first);
    assert.equal(rows(w.storeDir, acme.id, "image_components").length, 3, "the unit's rows stay");
    await h.stop();
  });

  test("a rebuild without room waits with a message that says how much, and starts once there is room", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "161600001616", acme.id);
    scan(w, "161600001616", [{ checkId: "AID-001", severity: "high", resource: "fictional-role" }]);
    let free: number | null = null;
    const h = await new Harness(w, { freeBytes: () => free, timing: { buildRetryMs: 100 } }).start();
    await h.idle();
    free = 1024;
    h.send({ t: "rebuild" });
    const end = Date.now() + 20_000;
    while (!h.sent.some((m) => m.t === "status" && m.message?.includes("needs about"))) {
      assert.ok(Date.now() < end, "the writer says the rebuild waits for space");
      await sleep(5);
    }
    const waiting = h.sent.filter((m) => m.t === "status").at(-1) as Extract<FromWriter, { t: "status" }>;
    assert.match(waiting.message ?? "", /^Rebuilding the SQL data needs about \d+\.\d GB free on .+; 0\.0 GB are free\.$/);
    assert.equal(waiting.state, "ready", "the old generation keeps answering");
    assert.equal(h.sent.filter((m) => m.t === "generation").length, 1);
    free = null;
    while (!h.sent.some((m) => m.t === "generation" && m.generation === 2)) {
      assert.ok(Date.now() < end, "the rebuild is tried again");
      await sleep(5);
    }
    await h.idle();
    assert.ok(
      h.sent.some((m) => m.t === "status" && m.progress?.unit === "rows" && m.progress.done > 0),
      "a rebuild counts its progress in rows",
    );
    await h.stop();
  });

  test("U+0000 in a triage note is dropped before it reaches the store", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "171700001717", acme.id);
    const one: Planned = { checkId: "AID-001", severity: "high", resource: "fictional-role" };
    scan(w, "171700001717", [one]);
    const h = await new Harness(w).start();
    await h.idle();
    w.repo.findings.setTriage([fp("171700001717", one)], { status: "in_progress", note: "fictional\u0000note" }, "fictional-admin");
    await h.idle();
    assert.equal(rows<{ note: string }>(w.storeDir, acme.id, "findings")[0].note, "fictionalnote");
    const events = rows<{ field: string; new_value: string }>(w.storeDir, acme.id, "triage_events");
    assert.ok(events.length > 0);
    assert.ok(
      events.every((e) => !String(e.new_value ?? "").includes("\u0000")),
      "no event holds U+0000",
    );
    await h.stop();
  });

  test("removing an entity without accounts drops its tables", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    const empty = w.repo.entities.create("Fictional Empty");
    addAccount(w, "181800001818", acme.id);
    scan(w, "181800001818", [{ checkId: "AID-001", severity: "high", resource: "fictional-role" }]);
    const h = await new Harness(w).start();
    await h.idle();
    const tables = () => {
      const db = openStore(w.storeDir);
      try {
        return (db.prepare("SELECT COUNT(*) AS n FROM __kd_x_tables WHERE entity_id = ?").get(empty.id) as { n: number }).n;
      } finally {
        db.close();
      }
    };
    assert.ok(tables() > 0, "the empty entity has its own tables");
    w.repo.entities.delete(empty.id);
    await h.idle();
    assert.equal(tables(), 0);
    await h.stop();
  });

  // PostgreSQL's dropTables did nothing outside a build: the removed entity's rows stayed in the operator's database.
  test("removing an entity without accounts deletes its rows on PostgreSQL", { skip: PG_SKIP }, async () => {
    const t = (await pgSandbox()) as PgTarget;
    try {
      const w = makeWorld();
      const acme = w.repo.entities.create("Fictional Acme", { orgDomains: ["acme.example"] });
      const empty = w.repo.entities.create("Fictional Empty", { orgDomains: ["empty.example"] });
      addAccount(w, "181800001919", acme.id);
      scan(w, "181800001919", [{ checkId: "AID-001", severity: "high", resource: "fictional-role" }]);
      w.repo.addresses.put({ cidr: "198.51.100.0/24", entityId: empty.id, tags: ["Fictional office"], note: "Fictional note" }, "fictional-admin");
      w.repo.addresses.put({ cidr: "203.0.113.0/24", entityId: acme.id, tags: ["Fictional VPN"], note: null }, "fictional-admin");
      w.repo.addresses.put({ cidr: "192.0.2.0/24", entityId: null, tags: ["Fictional shared"], note: null }, "fictional-admin");
      const h = await new Harness(w, { pg: t }).start();
      try {
        await h.idle();
        const TABLES = ["entities", "entity_domains", "known_addresses", "known_address_tags"];
        const held = async (entityId: number | null) => {
          const out: number[] = [];
          for (const table of TABLES) {
            const where = entityId === null ? "entity_id IS NULL" : `entity_id = ${entityId}`;
            const [{ n }] = await h.sink.all<{ n: unknown }>(null, { sqlite: "", postgres: `SELECT COUNT(*) AS n FROM {${table}} WHERE ${where}` }, []);
            out.push(Number(n));
          }
          return out;
        };
        assert.ok(
          (await held(empty.id)).every((n) => n > 0),
          "the empty entity has rows in each table",
        );
        const acmeBefore = await held(acme.id);
        const everyBefore = await held(null);
        w.repo.entities.delete(empty.id);
        await h.idle();
        assert.deepEqual(await held(empty.id), [0, 0, 0, 0], "the removed entity's rows are gone");
        assert.deepEqual(await held(acme.id), acmeBefore, "another entity's rows stay");
        assert.deepEqual(await held(null), everyBefore, "the rows for every entity stay");
      } finally {
        await h.stop();
      }
    } finally {
      await t.drop();
    }
  });

  test("a store file that can't be read leaves no connection open", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "191900001919", acme.id);
    const h = await new Harness(w).start();
    await h.idle();
    await h.stop();
    // Damaged: the generation's meta table is gone, so the file opens but can't be read.
    const file = join(w.storeDir, "store-1.db");
    const db = new DatabaseSync(file);
    db.exec("DROP TABLE __kd_x_meta");
    db.close();
    const sink = sqliteSink({ storeDir: w.storeDir, tempDir: w.tempDir, floorBytes: 0, hooks: QUIET_HOOKS });
    const state = await sink.open();
    assert.equal(state.generation, null, "a damaged file is no generation");
    await sink.close();
    assert.equal(existsSync(`${file}-wal`), false, "the damaged file's connection was closed");
  });
});

const QUIET_HOOKS: SinkHooks = { window: async () => true, windowDone: () => {}, pressure: () => {}, building: () => {}, log: () => {} };

describe("entity passes follow triage, addresses, the day and the settings", () => {
  const w = makeWorld();
  const acme = w.repo.entities.create("Fictional Acme");
  const other = w.repo.entities.create("Fictional Other");
  const AWS_ID = "515100005151";
  const ALIBABA_ID = "5151000051515151";
  const OTHER_ID = "616100006161";
  addAccount(w, AWS_ID, acme.id);
  addAccount(w, ALIBABA_ID, acme.id, "alibaba");
  addAccount(w, OTHER_ID, other.id);
  const watched: Planned = { checkId: "AID-001", severity: "high", resource: "fictional-role" };
  const unwatched: Planned = { checkId: "AID-003", severity: "low", resource: "fictional-key" };
  scan(w, AWS_ID, [watched, unwatched]);
  scan(w, ALIBABA_ID, [{ checkId: "LID-002", severity: "medium", resource: "fictional-user" }]);
  scan(w, OTHER_ID, [{ checkId: "AID-001", severity: "high", resource: "fictional-other-role" }]);

  const STATUS = "A fictional partial status";
  /** Runs of each test projector, by its table and entity. */
  const runs = new Map<string, number>();
  const ran = (table: string, entityId: number) => runs.get(`${table}@${entityId}`) ?? 0;
  let throwing = false;
  /** While true, the projector that joins the entity's accounts throws. */
  let joinThrows = false;

  const fictionalTable = (name: string, more: Partial<TableDef> = {}): TableDef => ({
    name,
    group: "findings",
    scope: "account",
    description: "A table of the writer's tests.",
    columns: [{ name: "thing", type: "text", nullable: false, description: "A made-up value.", source: "code:test" }],
    key: ["thing"],
    indexes: [],
    platforms: "all",
    entityPass: true,
    ...more,
  });
  const FICTIONAL: TableDef[] = [
    fictionalTable("fictional_triage"),
    fictionalTable("fictional_addresses"),
    fictionalTable("fictional_day"),
    fictionalTable("fictional_status"),
    fictionalTable("fictional_throws"),
    fictionalTable("fictional_filled", { platforms: ["aws", "alibaba"], filledBy: ["aws"] }),
    fictionalTable("fictional_settings"),
    fictionalTable("fictional_joined"),
  ];
  const catalog: WriterCatalog = { tables: [...TABLES, ...FICTIONAL], groupHash };

  /** A projector of one fictional table: a row per account, naming how often it ran. */
  const fictional = (table: string, alsoReads?: EntityProjector["alsoReads"], more: { status?: boolean; throws?: boolean } = {}): EntityProjector => ({
    tables: [table],
    alsoReads,
    *project({ entity, accounts }: EntityInput) {
      const n = ran(table, entity.id) + 1;
      runs.set(`${table}@${entity.id}`, n);
      if (more.throws && throwing) throw new Error("A fictional entity projector failure.");
      for (const a of accounts)
        yield {
          accountId: a.id,
          table,
          rows: [{ thing: `run ${n}` }],
          ...(more.status && a.provider === "aws" ? { status: { state: "partial" as const, reason: STATUS } } : {}),
        };
    },
  });
  const projectors: Required<ProjectorSet> = {
    ...PROJECTORS,
    entity: [
      ...PROJECTORS.entity,
      fictional("fictional_triage", { triage: (checkId) => checkId === "AID-001" }),
      fictional("fictional_addresses", { addresses: true }),
      fictional("fictional_day", { day: true }),
      fictional("fictional_status", undefined, { status: true }),
      fictional("fictional_throws", { triage: true }, { throws: true }),
      fictional("fictional_filled"),
      fictional("fictional_settings", { settings: true }),
      {
        // A row per account naming every account of the entity, as a join across accounts does.
        tables: ["fictional_joined"],
        *project({ accounts }: EntityInput) {
          if (joinThrows) throw new Error("A fictional entity projector failure.");
          const all = accounts
            .map((a) => a.id)
            .sort()
            .join(",");
          for (const a of accounts) yield { accountId: a.id, table: "fictional_joined", rows: [{ thing: `joined ${all}` }] };
        },
      },
    ],
  };
  const tables = ["fictional_triage", "fictional_addresses", "fictional_day", "fictional_status", "fictional_throws"];
  /** Every test projector's runs for an entity, by table. */
  const counts = (entityId: number) => Object.fromEntries(tables.map((t) => [t, ran(t, entityId)]));
  /** The runs since `before`, by table. */
  const since = (before: Record<string, number>, entityId: number) => Object.fromEntries(tables.map((t) => [t, ran(t, entityId) - before[t]]));
  const status = (accountId: string, entityId: number, table: string) => {
    const row = rows<{ state: string; reason: string | null }>(
      w.storeDir,
      entityId,
      "table_status",
      "WHERE account_id = ? AND table_name = ?",
      accountId,
      table,
    )[0];
    return row && { state: row.state, reason: row.reason };
  };
  let h: Harness;

  test("a start runs each projector once, and a pass whose inputs didn't change runs none", async () => {
    h = await new Harness(w, { catalog, projectors, timing: { entityDelayMs: 20, dayCheckMs: 20 } }).start();
    await h.idle();
    assert.equal(ran("fictional_triage", acme.id), 1, "the build's pass");
    // A build's hashes are forgotten, so the first pass after it runs every projector.
    h.change({ kind: "published", lists: [] });
    await h.idle();
    assert.equal(ran("fictional_triage", acme.id), 2);
    const settled = counts(acme.id);
    const passes = () => h.sent.filter((m) => m.t === "working" && m.work?.kind === "entity" && m.work.entityId === acme.id).length;
    const before = passes();
    // The same lists again: the addresses version is the same, so the pass this queues runs nothing.
    h.change({ kind: "published", lists: [] });
    await h.idle();
    assert.ok(passes() > before, "the entity's pass was queued again");
    assert.deepEqual(since(settled, acme.id), { fictional_triage: 0, fictional_addresses: 0, fictional_day: 0, fictional_status: 0, fictional_throws: 0 });
  });

  test("a projector that reads a check's triage runs when a finding of that check is triaged, not for another check", async () => {
    const before = counts(acme.id);
    const otherBefore = counts(other.id);
    w.repo.findings.setTriage([fp(AWS_ID, watched)], { status: "accepted", acceptUntil: "2099-01-01" }, "fictional-admin");
    await h.idle();
    assert.equal(since(before, acme.id).fictional_triage, 1);
    assert.equal(since(before, acme.id).fictional_addresses, 0, "a projector that doesn't read triage isn't run");
    assert.deepEqual(since(otherBefore, other.id), { fictional_triage: 0, fictional_addresses: 0, fictional_day: 0, fictional_status: 0, fictional_throws: 0 });
    assert.equal(
      rows<{ thing: string }>(w.storeDir, acme.id, "fictional_triage", "WHERE account_id = ?", AWS_ID)[0].thing,
      `run ${ran("fictional_triage", acme.id)}`,
    );

    const next = counts(acme.id);
    w.repo.findings.setTriage([fp(AWS_ID, unwatched)], { owner: "Fictional Owner" }, "fictional-admin");
    await h.idle();
    assert.equal(since(next, acme.id).fictional_triage, 0, "the triage of another check changes nothing it reads");
    assert.equal(since(next, acme.id).fictional_throws, 1, "a projector that reads every check's triage runs");
  });

  test("a projector that reads addresses runs when its entity's known addresses or the vendors' lists change", async () => {
    const before = counts(acme.id);
    const otherBefore = counts(other.id);
    w.repo.addresses.put({ cidr: "198.51.100.0/24", entityId: acme.id, tags: ["Fictional office"], note: null }, "fictional-admin");
    await h.idle();
    assert.deepEqual(since(before, acme.id), { fictional_triage: 0, fictional_addresses: 1, fictional_day: 0, fictional_status: 0, fictional_throws: 0 });
    assert.equal(since(otherBefore, other.id).fictional_addresses, 0, "another entity's entries change nothing here");

    const lists: PublishedList[] = [{ id: "github-hooks", ranges: ["192.0.2.0/24"] }];
    w.repo.addresses.setPublished(lists, []);
    await h.idle();
    assert.equal(since(before, acme.id).fictional_addresses, 2);
    assert.equal(since(otherBefore, other.id).fictional_addresses, 1, "the vendors' lists are every entity's");
    // The same ranges in a new array tell the writer nothing.
    const sent = h.n;
    w.repo.addresses.setPublished([{ id: "github-hooks", ranges: ["192.0.2.0/24"] }], []);
    assert.equal(h.n, sent);
  });

  test("a projector that reads the day runs when the writer's clock passes midnight", async () => {
    const before = counts(acme.id);
    const tomorrow = Date.parse(`${isoDate(Date.now() + DAY_MS)}T00:00:01.000Z`);
    h.send({ t: "clock", now: new Date(tomorrow).toISOString() });
    const end = Date.now() + 20_000;
    while (meta(w.storeDir).today !== isoDate(tomorrow)) {
      assert.ok(Date.now() < end, "the daily refresh runs");
      await sleep(10);
    }
    await h.idle();
    assert.deepEqual(since(before, acme.id), { fictional_triage: 0, fictional_addresses: 0, fictional_day: 1, fictional_status: 0, fictional_throws: 0 });
    // The clock stays on that day for the tests below: going back would be another change of day.
  });

  test("an account rename queues no entity pass", async () => {
    const before = counts(acme.id);
    const passes = h.sent.filter((m) => m.t === "working" && m.work?.kind === "entity").length;
    w.repo.accounts.update(AWS_ID, { name: "Fictional Renamed" });
    await h.idle();
    assert.equal(rows<{ name: string }>(w.storeDir, acme.id, "accounts", "WHERE account_id = ?", AWS_ID)[0].name, "Fictional Renamed");
    assert.equal(h.sent.filter((m) => m.t === "working" && m.work?.kind === "entity").length, passes);
    assert.deepEqual(since(before, acme.id), { fictional_triage: 0, fictional_addresses: 0, fictional_day: 0, fictional_status: 0, fictional_throws: 0 });
  });

  test("an entity output's status reaches table_status and what the host is told; no status is read", async () => {
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_status"), { state: "partial", reason: STATUS });
    assert.deepEqual(status(ALIBABA_ID, acme.id, "fictional_status"), { state: "read", reason: null });
    const told = h.sent
      .filter((m): m is Extract<FromWriter, { t: "projected" }> => m.t === "projected")
      .flatMap((m) => m.accounts)
      .filter((p) => p.accountId === AWS_ID)
      .at(-1);
    assert.deepEqual(
      told?.tables.find((t) => t.table === "fictional_status"),
      { table: "fictional_status", state: "partial", reason: STATUS },
    );
    // The account's next scan is projected with what the last pass said, and the pass after it says it again.
    scan(w, AWS_ID, [watched, unwatched]);
    await h.idle();
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_status"), { state: "partial", reason: STATUS });
  });

  test("a projector that throws keeps its rows, is partial, and runs again on the next trigger", async () => {
    const before = rows<{ thing: string }>(w.storeDir, acme.id, "fictional_throws", "WHERE account_id = ?", AWS_ID);
    assert.equal(before.length, 1);
    const n = ran("fictional_throws", acme.id);
    throwing = true;
    try {
      w.repo.findings.setTriage([fp(AWS_ID, unwatched)], { note: "A fictional note." }, "fictional-admin");
      await h.idle();
      assert.equal(ran("fictional_throws", acme.id), n + 1);
    } finally {
      throwing = false;
    }
    assert.deepEqual(rows(w.storeDir, acme.id, "fictional_throws", "WHERE account_id = ?", AWS_ID), before, "its rows stay as they were");
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_throws"), { state: "partial", reason: "Keelson couldn't join this entity's accounts" });
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_triage")?.state, "read", "the projectors beside it are written as they were");
    // Nothing it reads changed, but its last run didn't count: the next pass of the entity runs it again.
    w.repo.addresses.put({ cidr: "203.0.113.0/24", entityId: acme.id, tags: ["Fictional branch"], note: null }, "fictional-admin");
    await h.idle();
    assert.equal(ran("fictional_throws", acme.id), n + 2);
    assert.deepEqual(rows<{ thing: string }>(w.storeDir, acme.id, "fictional_throws", "WHERE account_id = ?", AWS_ID)[0].thing, `run ${n + 2}`);
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_throws"), { state: "read", reason: null });
  });

  test("a table that declares filledBy is unknown on the platforms that don't fill it yet", async () => {
    assert.deepEqual(status(ALIBABA_ID, acme.id, "fictional_filled"), {
      state: "unknown",
      reason: `Keelson doesn't read this on ${PROVIDER_INFO.alibaba.label} yet`,
    });
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_filled"), { state: "read", reason: null });
  });

  test("a projector that reads the settings runs when slaDays change, and only it", async () => {
    const before = counts(acme.id);
    const n = ran("fictional_settings", acme.id);
    const otherN = ran("fictional_settings", other.id);
    const settings = w.repo.settings.get();
    w.repo.settings.save({ ...settings, slaDays: { ...settings.slaDays, high: settings.slaDays.high === 5 ? 6 : 5 } });
    await h.idle();
    assert.equal(ran("fictional_settings", acme.id), n + 1);
    assert.equal(ran("fictional_settings", other.id), otherN + 1, "the settings are every entity's");
    assert.deepEqual(since(before, acme.id), { fictional_triage: 0, fictional_addresses: 0, fictional_day: 0, fictional_status: 0, fictional_throws: 0 });
  });

  test("a move empties what the entity it left joined with it before that entity answers again", async () => {
    const joinedRows = (entityId: number, accountId: string) =>
      rows<{ thing: string }>(w.storeDir, entityId, "fictional_joined", "WHERE account_id = ?", accountId).map((r) => r.thing);
    const both = `joined ${[AWS_ID, ALIBABA_ID].sort().join(",")}`;
    assert.deepEqual(joinedRows(acme.id, AWS_ID), [both]);
    const from = h.sent.length;
    w.repo.accounts.setEntity(ALIBABA_ID, other.id);
    await h.idle();
    const sent = h.sent.slice(from);
    // The move ends when the placement no longer says the account is moving: from then on the old entity answers.
    const ended = sent.findIndex(
      (m) => m.t === "placement" && m.accounts.some((a) => a.accountId === ALIBABA_ID && a.entityId === other.id && a.movingFrom === null),
    );
    assert.ok(ended > 0, "the move ends");
    const before = sent
      .slice(0, ended)
      .filter((m): m is Extract<FromWriter, { t: "projected" }> => m.t === "projected")
      .flatMap((m) => m.accounts)
      .filter((p) => p.accountId === AWS_ID);
    assert.ok(before.length, "the account that stayed is told about before the move ends");
    assert.equal(before.at(-1)?.entityPending, true, "it is behind until its entity's pass runs");
    assert.deepEqual(
      before.at(-1)?.tables.find((t) => t.table === "fictional_joined"),
      { table: "fictional_joined", state: "unknown", reason: "Keelson couldn't join this entity's accounts" },
      "what it joined with the account that left is gone",
    );
    // The old entity's pass then joins what is left.
    assert.deepEqual(joinedRows(acme.id, AWS_ID), [`joined ${AWS_ID}`]);
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_joined"), { state: "read", reason: null });
    w.repo.accounts.setEntity(ALIBABA_ID, acme.id);
    await h.idle();
    assert.deepEqual(joinedRows(acme.id, AWS_ID), [both]);
  });

  test("a projector that throws after an account left the entity keeps nothing joined with it", async () => {
    const joinedRows = (entityId: number, accountId: string) =>
      rows<{ thing: string }>(w.storeDir, entityId, "fictional_joined", "WHERE account_id = ?", accountId).map((r) => r.thing);
    assert.deepEqual(joinedRows(acme.id, AWS_ID), [`joined ${[AWS_ID, ALIBABA_ID].sort().join(",")}`]);
    joinThrows = true;
    try {
      w.repo.accounts.setEntity(ALIBABA_ID, other.id);
      await h.idle();
      // The account that stayed had rows joined with the one that left: they go rather than show it to the old entity.
      assert.deepEqual(joinedRows(acme.id, AWS_ID), []);
      // Nothing of it is left, so it is unknown: partial would say some of it was read.
      assert.deepEqual(status(AWS_ID, acme.id, "fictional_joined"), { state: "unknown", reason: "Keelson couldn't join this entity's accounts" });
      assert.deepEqual(joinedRows(other.id, ALIBABA_ID), []);
      assert.deepEqual(joinedRows(other.id, OTHER_ID), [], "the entity it joined drops what it joined without it too");
    } finally {
      joinThrows = false;
    }
    w.repo.findings.setTriage([fp(AWS_ID, unwatched)], { note: "Another fictional note." }, "fictional-admin");
    await h.idle();
    // Nothing it reads names the triage, but the pass after a throw runs it again.
    assert.deepEqual(joinedRows(acme.id, AWS_ID), [`joined ${AWS_ID}`]);
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_joined"), { state: "read", reason: null });
    await h.stop();
  });

  test("a skipped entity pass keeps its rows only while they were joined over the same accounts", async () => {
    const joinedRows = (entityId: number, accountId: string) =>
      rows<{ thing: string }>(w.storeDir, entityId, "fictional_joined", "WHERE account_id = ?", accountId).map((r) => r.thing);
    h = await new Harness(w, { catalog, projectors, timing: { entityDelayMs: 20, dayCheckMs: 20 } }).start();
    await h.idle();
    const both = `joined ${[ALIBABA_ID, OTHER_ID].sort().join(",")}`;
    assert.deepEqual(joinedRows(other.id, OTHER_ID), [both]);
    h.send({ t: "skip", work: [{ kind: "entity", entityId: other.id }] });
    // Its accounts are the same: the rows stay, and say they are partial.
    h.change({ kind: "published", lists: [] });
    await h.idle();
    assert.deepEqual(joinedRows(other.id, OTHER_ID), [both]);
    assert.deepEqual(status(OTHER_ID, other.id, "fictional_joined"), { state: "partial", reason: "Keelson couldn't join this entity's accounts" });
    // An account leaves while the pass is skipped: what the account that stayed joined with it goes.
    w.repo.accounts.setEntity(ALIBABA_ID, acme.id);
    await h.idle();
    assert.deepEqual(joinedRows(other.id, OTHER_ID), []);
    assert.deepEqual(status(OTHER_ID, other.id, "fictional_joined"), { state: "unknown", reason: "Keelson couldn't join this entity's accounts" });
    await h.stop();
    // After a restart the writer doesn't know what the rows were joined over, so a skipped pass keeps none.
    h = await new Harness(w, { catalog, projectors, skip: [{ kind: "entity", entityId: acme.id }], timing: { entityDelayMs: 20, dayCheckMs: 20 } }).start();
    await h.idle();
    assert.deepEqual(joinedRows(acme.id, AWS_ID), []);
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_joined"), { state: "unknown", reason: "Keelson couldn't join this entity's accounts" });
    await h.stop();
  });

  test("a projector that throws in a rebuild leaves its new tables empty and unknown, never partial", async () => {
    const throwsRows = () => rows<{ thing: string }>(w.storeDir, acme.id, "fictional_throws", "WHERE account_id = ?", AWS_ID);
    const joinedRows = () => rows<{ thing: string }>(w.storeDir, acme.id, "fictional_joined", "WHERE account_id = ?", AWS_ID);
    h = await new Harness(w, { catalog, projectors, timing: { entityDelayMs: 20, dayCheckMs: 20 } }).start();
    await h.idle();
    // A pass of every entity, so each projector's last run was over the entity's accounts as they are now.
    h.change({ kind: "published", lists: [] });
    await h.idle();
    assert.equal(throwsRows().length, 1);
    assert.equal(joinedRows().length, 1);
    const rebuilt = async () => {
      const from = h.sent.length;
      h.send({ t: "rebuild" });
      const end = Date.now() + 20_000;
      while (!h.sent.slice(from).some((m) => m.t === "generation")) {
        assert.ok(Date.now() < end, "the rebuild finishes");
        await sleep(5);
      }
      await h.idle();
    };
    throwing = true;
    try {
      await rebuilt();
    } finally {
      throwing = false;
    }
    // The build wrote into new tables: nothing of the projector is in them, so partial would claim rows that aren't.
    assert.deepEqual(throwsRows(), []);
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_throws"), { state: "unknown", reason: "Keelson couldn't join this entity's accounts" });
    // A build's skipped pass is the same: its tables are new and empty.
    h.send({ t: "skip", work: [{ kind: "entity", entityId: acme.id }] });
    await rebuilt();
    assert.deepEqual(joinedRows(), []);
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_joined"), { state: "unknown", reason: "Keelson couldn't join this entity's accounts" });
    h.send({ t: "skip", work: [] });
    w.repo.addresses.put({ cidr: "192.0.2.128/25", entityId: acme.id, tags: ["Fictional lab"], note: null }, "fictional-admin");
    await h.idle();
    assert.equal(throwsRows().length, 1, "the next pass fills it");
    assert.deepEqual(status(AWS_ID, acme.id, "fictional_throws"), { state: "read", reason: null });
    await h.stop();
  });

  test("a projector that throws after an account was removed and added again keeps nothing of it as partial", async () => {
    const joinedRows = (accountId: string) =>
      rows<{ thing: string }>(w.storeDir, acme.id, "fictional_joined", "WHERE account_id = ?", accountId).map((r) => r.thing);
    let onPlacement: ((m: Extract<FromWriter, { t: "placement" }>) => void) | null = null;
    h = await new Harness(w, {
      catalog,
      projectors,
      timing: { entityDelayMs: 20, dayCheckMs: 20 },
      onSend: (m) => {
        if (m.t === "placement") onPlacement?.(m);
      },
    }).start();
    await h.idle();
    h.change({ kind: "published", lists: [] });
    await h.idle();
    const both = `joined ${[AWS_ID, ALIBABA_ID].sort().join(",")}`;
    assert.deepEqual(joinedRows(ALIBABA_ID), [both]);
    joinThrows = true;
    try {
      // The account comes back the moment the writer has placed its removal, before the entity's pass runs: the pass
      // then joins the same accounts as its last run, though the account's rows went with the removal.
      onPlacement = (m) => {
        if (m.accounts.some((a) => a.accountId === ALIBABA_ID)) return;
        onPlacement = null;
        addAccount(w, ALIBABA_ID, acme.id, "alibaba");
        scan(w, ALIBABA_ID, [{ checkId: "LID-002", severity: "medium", resource: "fictional-user" }]);
      };
      w.repo.accounts.remove(ALIBABA_ID);
      await h.idle();
      assert.equal(onPlacement, null, "the account was added again after its removal was placed");
      assert.deepEqual(joinedRows(ALIBABA_ID), []);
      assert.deepEqual(status(ALIBABA_ID, acme.id, "fictional_joined"), { state: "unknown", reason: "Keelson couldn't join this entity's accounts" });
      assert.deepEqual(joinedRows(AWS_ID), [], "what the account that stayed joined with it before goes too");
    } finally {
      joinThrows = false;
    }
    await h.stop();
  });
});

describe("PostgreSQL key order", () => {
  const url = process.env.KEELSON_TEST_POSTGRES_URL;
  test("an inet key read back compares equal to its row, so key ranges neither repeat nor skip rows", {
    skip: url ? false : "no KEELSON_TEST_POSTGRES_URL",
  }, async () => {
    const parsed = parsePgUrl(url as string, null);
    assert.ok("config" in parsed, "the test server's address parses");
    const conn = await PgConnection.connect(parsed.config);
    try {
      const t = TABLES.find((x) => x.key.some((k) => x.columns.find((c) => c.name === k)?.type === "inet"));
      assert.ok(t, "the catalog has a table keyed by an address");
      const column = t.key.find((k) => t.columns.find((c) => c.name === k)?.type === "inet") as string;
      const expr = pgKeyExpr(t, column).replaceAll(`"${column}"`, "a");
      await conn.query("CREATE TEMP TABLE keyed (a inet NOT NULL)");
      // IPv4-compatible addresses ("::a:b") PostgreSQL writes dotted ("::0.10.0.11"), which sorts elsewhere: the order and
      // the text read back are the canonical form's, which SQLite stores and #replace cuts its steps by.
      await conn.query(
        "INSERT INTO keyed VALUES ('10.0.0.2'), ('10.0.0.10'), ('192.0.2.1'), ('2001:db8::1'), ('10.0.0.0/24'), ('::a:b'), ('::1000:0'), ('::2:0/112'), ('::ffff:1.2.3.4')",
      );
      const ordered = (await conn.query(`SELECT a FROM keyed ORDER BY ${expr}`)).rows.map((r) => String(r[0]));
      assert.ok(ordered.includes("::a:b") && ordered.includes("::1000:0") && ordered.includes("::2:0/112"), "addresses read back in canonical form");
      assert.deepEqual(ordered, [...ordered].sort(), "the order is the code point order of the text PostgreSQL returns");
      for (const [k, key] of ordered.entries()) {
        const after = (await conn.query(`SELECT a FROM keyed WHERE (${expr}) > ($1) ORDER BY ${expr}`, [key])).rows.map((r) => String(r[0]));
        assert.deepEqual(after, ordered.slice(k + 1), `the rows after ${key} are the rest, without it`);
      }
    } finally {
      await conn.close();
    }
  });
});

describe("the writer process", () => {
  test("starts from init, builds, and stops on stop", async () => {
    const w = makeWorld();
    const acme = w.repo.entities.create("Fictional Acme");
    addAccount(w, "888800008888", acme.id);
    const migrations = w.repo.store.get<{ n: number }>("SELECT COUNT(*) AS n FROM schema_migrations")?.n ?? 0;
    const child = fork(join(import.meta.dirname, "../src/data/writer/main.ts"), [], {
      serialization: "advanced",
      stdio: ["ignore", "ignore", "ignore", "ipc"],
      env: { PATH: process.env.PATH, TZ: "UTC" },
    });
    const got: FromWriter[] = [];
    const exited = new Promise<number | null>((resolve) => child.on("exit", (code) => resolve(code)));
    // The writer waits for its next message until it is stopped: it goes whatever happens here.
    try {
      child.on("message", (m: FromWriter) => {
        got.push(m);
        if (m.t === "building") {
          writeCurrent(w.storeDir, { generation: 0, file: "", building: m.file });
        }
        if (m.t === "generation" && m.file) writeCurrent(w.storeDir, { generation: m.generation, file: m.file, building: null });
      });
      child.send({
        t: "init",
        controlPath: w.path,
        migrations,
        tempDir: w.tempDir,
        floorBytes: 0,
        skip: [],
        published: [],
        backend: "sqlite",
        storeDir: w.storeDir,
      } satisfies ToWriter);
      const end = Date.now() + 30_000;
      while (!got.some((m) => m.t === "status" && m.state === "ready")) {
        assert.ok(Date.now() < end, `the writer becomes ready (${JSON.stringify(got.filter((m) => m.t !== "metrics").slice(-3))})`);
        await sleep(20);
      }
      assert.ok(got.some((m) => m.t === "generation" && m.generation === 1));
      assert.ok(got.some((m) => m.t === "placement"));
      child.send({ t: "stop" } satisfies ToWriter);
      assert.equal(await exited, 0);
      assert.equal(
        got.some((m) => m.t === "fatal"),
        false,
      );
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    }
  });

  test("a start that fails says why and exits", async () => {
    const w = makeWorld();
    const child = fork(join(import.meta.dirname, "../src/data/writer/main.ts"), [], {
      serialization: "advanced",
      stdio: ["ignore", "ignore", "ignore", "ipc"],
      env: { PATH: process.env.PATH, TZ: "UTC" },
    });
    const got: FromWriter[] = [];
    const exited = new Promise<number | null>((resolve) => child.on("exit", (code) => resolve(code)));
    try {
      child.on("message", (m: FromWriter) => got.push(m));
      child.send({
        t: "init",
        controlPath: join(w.dir, "missing", "keelson.db"),
        migrations: 0,
        tempDir: w.tempDir,
        floorBytes: 0,
        skip: [],
        published: [],
        backend: "sqlite",
        storeDir: w.storeDir,
      } satisfies ToWriter);
      assert.equal(await exited, 1);
      assert.ok(
        got.some((m) => m.t === "fatal" && m.error.length > 0),
        "the host is told why",
      );
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    }
  });
});
