// The data plane's processes and what it answers from memory. Most tests here run the
// plane over a scripted writer, query engine and gate (DataPlaneOptions.parts), so the
// plane's own work can be driven into cases the real parts can't be made to reach on
// cue: a writer that crashes or runs out of memory on a chosen piece of work, one that
// hangs in a build and ignores `stop`, an engine whose close never ends or that fails to
// start. Covered that way: work that stops the writer twice is skipped; close() returns
// within 10 s whatever its parts do; the plane's refusals, log lines, trailers, status
// (progress counted over the view's own accounts), coverage and exports. A port in use
// closes the plane, and the mock dev server removes its folder on SIGTERM. The last
// describe runs the real writer and query processes, on a world large enough that a
// build takes seconds: close() during a runaway query and a build, a writer killed three
// times and restarted with backoff, and the plane, then a whole Keelson serving
// /api/data/…, killed outright, taking their processes with them.

import { describe, test, after } from "node:test";
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { TableState, WorkRef } from "../src/data/child/ipc.ts";
import { dataConfig } from "../src/data/config.ts";
import type { QueryEngine } from "../src/data/engine.ts";
import { DataUnavailable, QueryError } from "../src/data/errors.ts";
import type { GateOptions } from "../src/data/gate.ts";
import { countRows, DataPlane, type Gate, lateOutcome, scopeKind } from "../src/data/plane.ts";
import type { DataConfig, EngineEnd, EngineExport, EngineResult, PlaneRequest, QueryJob, Tuning } from "../src/data/types.ts";
import { freeSpace, onNetworkStorage, type StoreFiles, WriterHost } from "../src/data/writer/host.ts";
import { HttpError } from "../src/server/errors.ts";
import { chooseTempRoot, forgetTempRoot } from "../src/core/temp.ts";
import { start as startKeelson } from "../src/main.ts";
import type { SessionUser } from "../src/shared/api.ts";
import { MSG } from "../src/shared/data/messages.ts";
import type { ProviderId } from "../src/shared/providers.ts";
import { Store } from "../src/store/db.ts";
import { Repo, type Scope } from "../src/store/repo.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Polls until check() is true; fails after ms, saying what it waited for. */
async function until(what: string, check: () => boolean, ms = 10_000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) assert.fail(`Waited ${ms} ms for ${what}.`);
    await sleep(20);
  }
}

/** Whether a process is still there. */
function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

// ── A scripted writer ────────────────────────────────────────────────────────────────

const FAKE_WRITER = `// A scripted writer in place of Keelson's (src/data/writer/main.ts), made by test/data-process.test.ts: it speaks the
// writer's messages, reads the control store as the writer does, and behaves as plan.json says for each start.
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

const here = fileURLToPath(new URL(".", import.meta.url));
const plan = JSON.parse(readFileSync(join(here, "plan.json"), "utf8"));
const counter = join(here, "count");
const started = existsSync(counter) ? Number(readFileSync(counter, "utf8")) : 0;
writeFileSync(counter, String(started + 1));
const mode = plan.modes[Math.min(started, plan.modes.length - 1)];
appendFileSync(join(here, "starts.jsonl"), JSON.stringify({ pid: process.pid, at: Date.now(), mode, cwd: process.cwd() }) + "\\n");

let init = null;
let db = null;
let applied = 0;
let seq = 0;
let state = "ready";
const send = (m, then) => {
  try {
    process.send(m, then ?? (() => {}));
  } catch {
    // The channel is gone; the host restarts or has stopped.
  }
};
const status = (progress = null) => send({ t: "status", state, pending: 0, message: null, applied, progress });
function project(only = null) {
  db ??= new DatabaseSync(init.controlPath, { readOnly: true });
  const accounts = db.prepare("SELECT id, entity_id, provider FROM accounts ORDER BY id").all().filter((a) => !only || only.includes(a.id));
  if (!only)
    send({ t: "placement", accounts: accounts.map((a) => ({ accountId: a.id, entityId: a.entity_id, platform: a.provider, movingFrom: null })) });
  const latest = db.prepare("SELECT MAX(id) AS id FROM scans WHERE account_id = ? AND status = 'done'");
  send({
    t: "projected",
    accounts: accounts.map((a) => ({
      accountId: a.id,
      scanId: latest.get(a.id)?.id ?? null,
      seq: ++seq,
      projectedAt: new Date().toISOString(),
      entityPending: false,
      tables: plan.tables ?? [],
    })),
  });
}
process.on("disconnect", () => process.exit(0));
process.on("message", (m) => {
  switch (m.t) {
    case "init":
      init = m;
      appendFileSync(join(here, "inits.jsonl"), JSON.stringify({ pid: process.pid, skip: m.skip, tempDir: m.tempDir, storeDir: m.storeDir ?? null }) + "\\n");
      if (plan.metrics) send({ t: "metrics", ...plan.metrics });
      if (plan.placementDelayMs) {
        // Says it is ready before it says where it holds each account.
        status();
        setTimeout(() => {
          project();
          status();
        }, plan.placementDelayMs);
        return;
      }
      project();
      status();
      return;
    case "change":
      if (mode === "crash" || mode === "oom") {
        const work = plan.work ?? { kind: "account", accountId: m.change.accountId ?? "none" };
        send({ t: "working", work }, () => {
          if (mode === "oom") process.stderr.write("FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\\n");
          setTimeout(() => process.exit(mode === "oom" ? 134 : 3), 10);
        });
        return;
      }
      project();
      applied = m.n;
      status();
      return;
    case "rebuild":
      state = "rebuilding";
      status(plan.buildProgress ?? null);
      if (plan.buildProjects) project(plan.buildProjects);
      if (mode === "hang" || mode === "building") return;
      send({ t: "built", startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), ms: 5, rows: 10, bytes: 100 });
      state = "ready";
      status();
      return;
    case "stop":
      // A writer stuck in its build doesn't answer: the host kills it after 5 s.
      if (mode !== "hang") process.exit(0);
      return;
  }
});
if (mode === "hang") setInterval(() => {}, 1000);
`;

/** building: a build that never finishes, though the writer stops when asked; hang: one that ignores `stop` too. */
type Mode = "ready" | "crash" | "oom" | "hang" | "building";
interface Plan {
  modes: Mode[];
  tables?: TableState[];
  metrics?: Record<string, number | null>;
  /** The writer's own figures while it rebuilds, instance-wide. */
  buildProgress?: { done: number; total: number | null; unit: "rows" | "accounts" | "days" };
  /** The accounts it projects in the rebuild, before it stops there. */
  buildProjects?: string[];
  /** It says it is ready this long before it says where it holds each account. */
  placementDelayMs?: number;
  /** What a crash is charged to; else the account the change is about. */
  work?: WorkRef;
}

/** A folder holding the scripted writer and its plan; it records each start and each init there. */
function fakeWriter(plan: Plan) {
  const dir = mkdtempSync(join(tmpdir(), "keelson-test-writer-"));
  writeFileSync(join(dir, "writer.mjs"), FAKE_WRITER);
  writeFileSync(join(dir, "plan.json"), JSON.stringify(plan));
  const lines = (file: string) =>
    existsSync(join(dir, file))
      ? readFileSync(join(dir, file), "utf8")
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l))
      : [];
  return {
    dir,
    entry: join(dir, "writer.mjs"),
    starts: (): { pid: number; at: number; mode: Mode; cwd: string }[] => lines("starts.jsonl"),
    inits: (): { pid: number; skip: unknown[]; tempDir: string; storeDir: string | null }[] => lines("inits.jsonl"),
  };
}

// ── A scripted engine and gate ───────────────────────────────────────────────────────

const enc = new TextEncoder();

function endOf(job: QueryJob, over: Partial<EngineEnd> = {}): EngineEnd {
  return { truncated: false, rowCount: 1, elapsedMs: 1, generation: 1, projected: [], read: job.tables, status: [], plan: null, error: null, ...over };
}

/** Runs nothing: each job answers one row, or (runaway) a row and then nothing until it is stopped. */
class FakeEngine implements QueryEngine {
  readonly backend = "sqlite" as const;
  hardened: boolean | null = true;
  jobs: QueryJob[] = [];
  /** start() fails this many times, then takes startMs; startCalls and maxStarting count what the plane asked. */
  startFails = 0;
  startMs = 0;
  startCalls = 0;
  starting = 0;
  maxStarting = 0;
  closed = 0;
  /** Its close() never resolves, as an engine stuck on a process might. */
  closeHangs = false;
  runaway = false;
  /** A process per runaway query, standing in for a query process. */
  children: ChildProcess[] = [];
  end: (job: QueryJob) => EngineEnd = (job) => endOf(job);
  exportEnd: ((job: QueryJob) => EngineEnd) | null = null;
  #stops = new Set<() => void>();

  async start(): Promise<void> {
    this.startCalls++;
    this.starting++;
    this.maxStarting = Math.max(this.maxStarting, this.starting);
    try {
      if (this.startFails > 0) {
        this.startFails--;
        throw new Error("connection refused");
      }
      if (this.startMs) await sleep(this.startMs);
    } finally {
      this.starting--;
    }
  }

  async run(job: QueryJob, signal: AbortSignal): Promise<EngineResult> {
    this.jobs.push(job);
    if (!this.runaway) {
      const end = this.end(job);
      return {
        head: { columns: [{ name: "n", type: "integer", origin: null }] },
        rows: (async function* () {
          yield enc.encode("[1]");
        })(),
        end: Promise.resolve(end),
      };
    }
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
    this.children.push(child);
    let stop: () => void = () => {};
    const stopped = new Promise<void>((r) => {
      stop = r;
    });
    this.#stops.add(stop);
    signal.addEventListener("abort", stop, { once: true });
    void stopped.then(() => child.kill("SIGKILL"));
    return {
      head: { columns: [{ name: "n", type: "integer", origin: null }] },
      rows: (async function* () {
        yield enc.encode("[1]");
        await stopped;
      })(),
      end: stopped.then(() => {
        throw new DataUnavailable(MSG.stopping);
      }),
    };
  }

  async exportCsv(job: QueryJob, _signal: AbortSignal): Promise<EngineExport> {
    this.jobs.push(job);
    const file = job.exportFile as string;
    writeFileSync(file, "n\n1\n");
    return { file, end: (this.exportEnd ?? this.end)(job) };
  }

  reopen(): void {}
  async pause(): Promise<void> {}
  resume(): void {}
  stopLongest(): void {}
  stats() {
    return {
      processes: 1,
      busy: 0,
      served: this.jobs.length,
      p50Ms: null,
      p95Ms: null,
      killed: { timeout: 0, memory: 0, disk: 0, cancel: 0, crash: 0, pressure: 0 },
      pausedUntil: null,
    };
  }
  report() {
    return { failed: null, warnings: [], postgres: null };
  }
  async recheck(): Promise<void> {}
  close(): Promise<void> {
    this.closed++;
    for (const stop of this.#stops) stop();
    for (const c of this.children) c.kill("SIGKILL");
    return this.closeHangs ? new Promise<void>(() => {}) : Promise.resolve();
  }
}

/** Lets everything through until it is closed. */
class FakeGate implements Gate {
  readonly options: GateOptions;
  closed = false;
  running = 0;
  constructor(o: GateOptions) {
    this.options = o;
  }
  async run<T>(_key: string, _kind: "query" | "export", signal: AbortSignal, work: (signal: AbortSignal) => Promise<T>): Promise<T> {
    if (this.closed) throw new DataUnavailable(MSG.stopping);
    this.running++;
    try {
      return await work(signal);
    } finally {
      this.running--;
    }
  }
  close(): void {
    this.closed = true;
  }
  stats() {
    return { running: this.running, waiting: 0, refused: 0 };
  }
}

/** current.json and the generation files, which the real writer keeps: here nothing is on disk but the folder. */
const FILES: StoreFiles = {
  readCurrent: () => null,
  writeCurrent: () => {},
  removeUnnamed: () => {},
  ensureStoreDir: (dir) => mkdirSync(dir, { recursive: true }),
};

// ── A plane over a control store on disk ─────────────────────────────────────────────

const ADMIN: SessionUser = { id: 1, username: "admin", name: null, role: "admin", mustChangePassword: false, entities: null, hasPassword: true };
const VIEWER: SessionUser = { ...ADMIN, id: 2, username: "viewer", role: "viewer" };
const SCAN = { findings: [], score: 50, counts: {}, categories: {}, snapshot: {}, calls: 1 };

const open = new Set<() => Promise<void>>();
after(async () => {
  for (const cleanup of [...open]) await cleanup();
});

/** Acme holds a Cloudflare account and an AWS one; Beta a Vercel team. All fictional. */
function rig(
  o: {
    plan?: Plan;
    tuning?: Tuning;
    config?: Partial<DataConfig>;
    problems?: string[];
    parts?: boolean;
    files?: StoreFiles;
    engine?: (e: FakeEngine) => void;
  } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), "keelson-test-plane-"));
  const controlPath = join(dir, "keelson.db");
  const store = new Store(controlPath);
  const repo = new Repo(store);
  const acme = repo.entities.create("Acme Fictional");
  const beta = repo.entities.create("Beta Fictional");
  const add = (id: string, entityId: number, provider: ProviderId) =>
    repo.accounts.add({ id, name: `${id} name`, entityId, tokenId: `t-${id}`, tokenKind: null, provider });
  add("cf-acme", acme.id, "cloudflare");
  add("210987654321", acme.id, "aws");
  add("team_beta", beta.id, "vercel");
  const scan = (accountId: string) => {
    const { id } = repo.scans.create(accountId, "manual");
    repo.scans.complete(id, SCAN);
    return id;
  };
  const firstScan = scan("cf-acme");

  const writer = fakeWriter(o.plan ?? { modes: ["ready"] });
  const engine = new FakeEngine();
  o.engine?.(engine);
  let gate: FakeGate | null = null;
  const logs: { at: number; line: string }[] = [];
  const config: DataConfig = { ...dataConfig({}, dir).config, timeoutMs: 5000, ...o.config };
  const plane = new DataPlane({
    repo,
    controlPath,
    config,
    problems: o.problems ?? [],
    log: (line) => logs.push({ at: Date.now(), line }),
    tuning: o.tuning ?? { writerBackoffMs: 50, crashPauseMs: 50 },
    parts:
      o.parts === false
        ? undefined
        : {
            writerEntry: writer.entry,
            files: o.files ?? FILES,
            engine: () => engine,
            gate: (g) => {
              gate = new FakeGate(g);
              return gate;
            },
          },
  });
  const scope = (key: string): Scope => {
    const s = repo.resolveScope(key, null);
    assert.ok(s, `${key} resolves`);
    return s;
  };
  const request = (sql: string, key = "all", user: SessionUser = ADMIN): PlaneRequest => ({
    user,
    gateKey: `u:${user.id}`,
    scope: scope(key),
    sql,
    params: {},
    limit: 1000,
    plan: false,
  });
  let cleaned: Promise<void> | null = null;
  const cleanup = () => {
    cleaned ??= (async () => {
      open.delete(cleanup);
      await plane.close();
      for (const c of engine.children) c.kill("SIGKILL");
      store.close();
      rmSync(dir, { recursive: true, force: true });
      rmSync(writer.dir, { recursive: true, force: true });
    })();
    return cleaned;
  };
  open.add(cleanup);
  return {
    dir,
    repo,
    plane,
    engine,
    gate: () => gate,
    writer,
    logs,
    lines: () => logs.map((l) => l.line),
    acme,
    beta,
    firstScan,
    scan,
    scope,
    request,
    cleanup,
  };
}

async function drain(rows: AsyncIterable<Uint8Array>): Promise<string> {
  let text = "";
  const dec = new TextDecoder();
  for await (const chunk of rows) text += dec.decode(chunk);
  return text;
}

// ── Processes and shutdown ───────────────────────────────────────────────────────────

describe("the writer's process", () => {
  test("work that stops the writer twice is skipped, said to admins, and passed to the next writer", async () => {
    const r = rig({ plan: { modes: ["crash", "crash", "ready"] }, tuning: { writerBackoffMs: 100 } });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      r.scan("210987654321");
      await r.plane.idle(15_000);

      assert.equal(r.writer.starts().length, 3);
      const exits = r.lines().filter((l) => l.startsWith("data child exit kind=writer"));
      assert.deepEqual(exits, ["data child exit kind=writer code=3 signal=none reason=crash", "data child exit kind=writer code=3 signal=none reason=crash"]);
      const inits = r.writer.inits();
      assert.deepEqual(inits[1].skip, []);
      assert.deepEqual(inits[2].skip, [{ kind: "account", accountId: "210987654321" }]);
      const admin = r.plane.status(ADMIN, r.scope("all")).admin;
      assert.deepEqual(admin?.skipped, [{ account: "210987654321 name", reason: "Preparing the account 210987654321 name stopped the writer twice." }]);
      assert.match(admin?.writer.lastExit ?? "", /^The writer stopped unexpectedly at .+ \(exit code 3\)\.$/);
      assert.equal(admin?.writer.restarts, 2);
      // Only admins see it.
      assert.equal(r.plane.status(VIEWER, r.scope("all")).admin, undefined);

      // The account's next scan takes it off the list.
      r.scan("210987654321");
      await r.plane.idle(10_000);
      assert.deepEqual(r.plane.status(ADMIN, r.scope("all")).admin?.skipped, []);
    } finally {
      await r.cleanup();
    }
  });

  test("an entity pass or the global tables left out are tried again at what they are made from, not only at a restart", async () => {
    for (const [work, retry] of [
      // A scan of any of the entity's accounts.
      [{ kind: "entity", entityId: 1 }, (r: ReturnType<typeof rig>) => r.scan("210987654321")],
      // Any change that isn't a scan.
      [
        { kind: "global" },
        (r: ReturnType<typeof rig>) => r.repo.settings.save({ ...r.repo.settings.get(), slaDays: { ...r.repo.settings.get().slaDays, high: 9 } }),
      ],
      // An admin asking for a build.
      [{ kind: "build", entityId: null }, (r: ReturnType<typeof rig>) => r.plane.rebuild()],
    ] as const) {
      const r = rig({ plan: { modes: ["crash", "crash", "ready"], work }, tuning: { writerBackoffMs: 100 } });
      try {
        assert.equal(r.acme.id, 1);
        r.plane.start();
        await r.plane.idle(10_000);
        r.scan("team_beta");
        await r.plane.idle(15_000);
        assert.deepEqual(r.writer.inits()[2].skip, [work], work.kind);
        assert.equal(r.plane.status(ADMIN, r.scope("all")).admin?.skipped.length, 1, work.kind);
        retry(r);
        await r.plane.idle(10_000);
        assert.deepEqual(r.plane.status(ADMIN, r.scope("all")).admin?.skipped, [], `${work.kind} is tried again`);
      } finally {
        await r.cleanup();
      }
    }
  });

  test("a triage change doesn't take the global tables off the skip list", async () => {
    // Triage isn't what the global tables are made from: retrying them at every edit would cost two writer exits each.
    const r = rig({ plan: { modes: ["crash", "crash", "ready"], work: { kind: "global" } }, tuning: { writerBackoffMs: 100 } });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      r.scan("team_beta");
      await r.plane.idle(15_000);
      assert.deepEqual(r.writer.inits()[2].skip, [{ kind: "global" }]);
      r.repo.findings.setTriage(["fp-fictional"], { owner: "analyst" }, "analyst");
      await r.plane.idle(10_000);
      assert.equal(r.plane.status(ADMIN, r.scope("all")).admin?.skipped.length, 1, "the global tables stay skipped");
    } finally {
      await r.cleanup();
    }
  });

  test("a writer that runs out of memory says so, and its work is skipped as a memory problem", async () => {
    const r = rig({ plan: { modes: ["oom", "oom", "ready"] }, tuning: { writerBackoffMs: 100 } });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      r.scan("team_beta");
      await r.plane.idle(15_000);
      const exits = r.lines().filter((l) => l.startsWith("data child exit kind=writer"));
      assert.deepEqual(exits, [
        "data child exit kind=writer code=134 signal=none reason=memory",
        "data child exit kind=writer code=134 signal=none reason=memory",
      ]);
      const admin = r.plane.status(ADMIN, r.scope("all")).admin;
      assert.deepEqual(admin?.skipped, [
        {
          account: "team_beta name",
          reason: "Preparing the account team_beta name ran the writer out of memory twice. An admin can raise KEELSON_DATA_WRITER_MEMORY.",
        },
      ]);
    } finally {
      await r.cleanup();
    }
  });

  test("an old generation's file that can't be removed is logged, and Keelson keeps running", {
    skip: process.getuid?.() === 0 ? "root removes it anyway" : false,
  }, async () => {
    const dir = mkdtempSync(join(tmpdir(), "keelson-test-oldgen-"));
    const storeDir = join(dir, "datastore");
    mkdirSync(storeDir);
    const store = new Store(join(dir, "keelson.db"));
    const writer = fakeWriter({ modes: ["ready"] });
    const logs: string[] = [];
    const host = new WriterHost({
      config: { ...dataConfig({}, dir).config, exportTimeoutMs: 0 },
      controlPath: join(dir, "keelson.db"),
      repo: new Repo(store),
      log: (line) => logs.push(line),
      entry: writer.entry,
      files: FILES,
    });
    try {
      host.start({ tempDir: dir, storeDir, engine: null });
      writeFileSync(join(storeDir, "store-1.db"), "");
      host.handle({ t: "generation", generation: 1, file: join(storeDir, "store-1.db") });
      host.handle({ t: "generation", generation: 2, file: join(storeDir, "store-2.db") });
      // A folder Keelson can't write any more (a file made by another user, a read-only remount): the removal throws.
      chmodSync(storeDir, 0o555);
      await until("the removal to be tried", () => logs.includes("data old generation not removed (Error)"), 15_000);
      assert.ok(existsSync(join(storeDir, "store-1.db")));
      assert.equal(host.generation, 2);
    } finally {
      chmodSync(storeDir, 0o755);
      await host.stop();
      store.close();
      rmSync(dir, { recursive: true, force: true });
      rmSync(writer.dir, { recursive: true, force: true });
    }
  });
});

describe("shutdown", () => {
  test("close() returns within 10 s though the writer ignores stop and the engine's close never ends, leaves no process and removes the temporary folder", async () => {
    const r = rig({ plan: { modes: ["hang"] } });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const [writer] = r.writer.starts();
      const tempDir = r.writer.inits()[0].tempDir;
      assert.equal(writer.cwd, realpathSync(tempDir));
      assert.ok(existsSync(tempDir));
      assert.match(tempDir, /keelson-sql-/);

      r.engine.runaway = true;
      r.engine.closeHangs = true;
      const result = await r.plane.query(r.request("SELECT count(*) AS n FROM findings"), new AbortController().signal);
      const rows = drain(result.rows);
      r.plane.rebuild();
      await until("the build to start", () => r.plane.state === "rebuilding");
      assert.equal(r.engine.children.length, 1);
      const query = r.engine.children[0].pid as number;
      assert.ok(alive(query) && alive(writer.pid));

      const started = Date.now();
      await r.plane.close();
      const took = Date.now() - started;
      assert.ok(took < 10_000, `close() took ${took} ms`);

      assert.equal(r.plane.state, "stopping");
      assert.equal(r.gate()?.closed, true);
      assert.equal(r.engine.closed, 1);
      await until("the query's process to be gone", () => !alive(query), 2000);
      assert.ok(!alive(writer.pid), "the writer is gone");
      assert.ok(!existsSync(tempDir), "the temporary folder is removed");
      // The writer ignored `stop`, so the host killed it.
      assert.ok(r.lines().includes("data child exit kind=writer code=none signal=SIGKILL reason=stop"));

      // The runaway query ends, its trailer saying why, and its log line written once, counting the row it had sent.
      await rows;
      const trailer = await result.trailer;
      assert.equal(trailer.error?.message, MSG.stopping);
      const lines = r.lines().filter((l) => l.startsWith("data query"));
      assert.equal(lines.length, 1);
      assert.match(lines[0], /^data query user=#1 scope=all backend=sqlite ms=\d+ rows=1 truncated=no outcome=unavailable$/);

      // Once stopping, queries are refused and idle() says why at once.
      await assert.rejects(r.plane.query(r.request("SELECT 1"), new AbortController().signal), (e: unknown) => {
        assert.ok(e instanceof DataUnavailable);
        assert.equal(e.message, MSG.stopping);
        return true;
      });
      await assert.rejects(r.plane.idle(5000), /the plane is stopping/);
      // close() again is the same promise.
      await r.plane.close();
    } finally {
      await r.cleanup();
    }
  });

  test("a port in use closes the plane: its temporary folder is gone", async () => {
    const blocker = createServer();
    await new Promise<void>((r) => blocker.listen(0, "127.0.0.1", r));
    const port = (blocker.address() as { port: number }).port;
    const dataDir = mkdtempSync(join(tmpdir(), "keelson-test-port-"));
    try {
      await assert.rejects(
        startKeelson({
          host: "127.0.0.1",
          port,
          dataDir,
          insecureNoAuth: false,
          trustProxy: false,
          allowedHosts: [],
          schedule: false,
          updateCheck: false,
          databaseCheck: false,
        }),
        new RegExp(`Port ${port} is already in use`),
      );
      // The plane made its folder in the data folder's tmp/ as it started; closing it removes the folder. Without the
      // close on this path the folder would stay, whatever state the plane was in.
      const tmp = join(dataDir, "tmp");
      await sleep(3000);
      const left = existsSync(tmp) ? readdirSync(tmp).filter((n) => n.startsWith("keelson-sql-")) : [];
      assert.deepEqual(left, []);
    } finally {
      forgetTempRoot();
      blocker.close();
      rmSync(dataDir, { recursive: true, force: true });
    }
  });

  test("the mock dev server removes its temporary folder on SIGTERM, and leaves no process of its data layer", async () => {
    const root = mkdtempSync(join(tmpdir(), "keelson-test-mockterm-"));
    const port = await freePort();
    const vars: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) if (!k.startsWith("KEELSON_")) vars[k] = v;
    const main = spawn(process.execPath, [join(ROOT, "dev/mock/server.ts")], {
      env: { ...vars, KEELSON_PORT: String(port), KEELSON_TEMP_DIR: root },
      stdio: "ignore",
    });
    const exited = new Promise<void>((r) => main.once("exit", () => r()));
    try {
      const serving = async () => {
        try {
          await fetch(`http://127.0.0.1:${port}/api/data/status`);
          return true;
        } catch {
          return false;
        }
      };
      const end = Date.now() + 60_000;
      while (!(await serving())) {
        assert.ok(Date.now() < end, "the mock server serves");
        await sleep(100);
      }
      const made = readdirSync(root).filter((n) => n.startsWith("keelson-mock-"));
      assert.equal(made.length, 1, "the mock's folder is in the temporary root");
      const children = await childrenOf(main.pid as number);
      main.kill("SIGTERM");
      let gone = false;
      await Promise.race([exited.then(() => (gone = true)), sleep(15_000)]);
      assert.ok(gone, "the mock server exits");
      assert.ok(!existsSync(join(root, made[0])), "its folder is removed");
      // The data layer's folder goes too. (Scans the signal cut short may leave their own scanners' folders.)
      assert.deepEqual(
        readdirSync(root).filter((n) => n.startsWith("keelson-mock-") || n.startsWith("keelson-sql-")),
        [],
      );
      await until("its children to be gone", () => children.every((pid) => !alive(pid)), 2000);
    } finally {
      main.kill("SIGKILL");
      rmSync(root, { recursive: true, force: true });
    }
  });
});

// ── The plane's answers ──────────────────────────────────────────────────────────────

describe("the plane", () => {
  test("a plane with a configuration problem is failed: nothing starts, queries are refused, admins see why", async () => {
    const r = rig({ problems: ["KEELSON_QUERY_ROWS must be a whole number from 1 to 100000."] });
    try {
      r.plane.start();
      assert.equal(r.plane.state, "failed");
      assert.deepEqual(r.lines(), ["data plane failed reason=config problems=1"]);
      const status = r.plane.status(ADMIN, r.scope("all"));
      assert.equal(status.state, "failed");
      assert.equal(status.admin?.message, "KEELSON_QUERY_ROWS must be a whole number from 1 to 100000.");
      assert.equal(r.plane.status(VIEWER, r.scope("all")).admin, undefined);
      await assert.rejects(r.plane.query(r.request("SELECT 1"), new AbortController().signal), (e: unknown) => {
        assert.ok(e instanceof DataUnavailable);
        assert.equal(e.message, MSG.unreachable);
        return true;
      });
      await assert.rejects(r.plane.idle(5000), /the plane is failed: KEELSON_QUERY_ROWS/);
      assert.equal(r.writer.starts().length, 0);
      assert.match(r.lines()[1], /^data query user=#1 scope=all backend=sqlite ms=\d+ rows=0 truncated=no outcome=unavailable$/);
    } finally {
      await r.cleanup();
    }
  });

  test("off: no process, every query refused with MSG.off", async () => {
    const r = rig({ config: { backend: "off" } });
    try {
      r.plane.start();
      assert.equal(r.plane.state, "off");
      assert.equal(r.plane.status(ADMIN, r.scope("all")).backend, "off");
      await assert.rejects(r.plane.query(r.request("SELECT 1"), new AbortController().signal), new DataUnavailable(MSG.off));
      assert.equal(r.writer.starts().length, 0);
      assert.match(r.lines().join("\n"), /^data query user=#1 scope=all backend=sqlite ms=\d+ rows=0 truncated=no outcome=unavailable$/);
    } finally {
      await r.cleanup();
    }
  });

  test("a part that can't start fails the plane with its message for admins and its class in the log; a check starts it once", async () => {
    const r = rig({
      engine: (e) => {
        e.startFails = 1;
        e.startMs = 100;
      },
    });
    try {
      r.plane.start();
      await until("the plane to fail", () => r.plane.state === "failed", 10_000);
      assert.ok(r.lines().includes("data plane failed reason=start error=Error"));
      // The log has the class only; admins read the message.
      assert.ok(!r.lines().some((l) => l.includes("connection refused")));
      assert.equal(r.plane.status(ADMIN, r.scope("all")).admin?.message, "Keelson's SQL data couldn't start: connection refused");
      assert.equal(r.plane.status(VIEWER, r.scope("all")).admin, undefined);
      await assert.rejects(r.plane.idle(5000), /the plane is failed: Keelson's SQL data couldn't start: connection refused/);
      assert.equal(r.writer.starts().length, 0, "no writer without an engine");

      // Two admins asking at once (or a double click) start the engine once, not three times at once.
      await Promise.all([r.plane.recheck(), r.plane.recheck(), r.plane.recheck()]);
      assert.equal(r.engine.startCalls, 2);
      assert.equal(r.engine.maxStarting, 1);
      await r.plane.idle(10_000);
      assert.equal(r.plane.state, "ready");
      assert.equal(r.plane.status(ADMIN, r.scope("all")).admin?.message, null);
      assert.equal(r.writer.starts().length, 1);
    } finally {
      await r.cleanup();
    }
  });

  test("the gate is sized from the budget", async () => {
    const defaults = dataConfig({}, null).config;
    const s = rig({ config: { budget: { ...defaults.budget, queryProcesses: 3 } } });
    try {
      s.plane.start();
      await s.plane.idle(10_000);
      assert.deepEqual(s.gate()?.options, { slots: 3, queue: 24, perKeyWaiting: 8, perKeyRunning: 2, waitMs: 30_000 });
    } finally {
      await s.cleanup();
    }
  });

  test("a query: its job, its log line and its trailer's tables, notes and freshness", async () => {
    const tables: TableState[] = [{ table: "findings", state: "read", reason: null }];
    const r = rig({ plan: { modes: ["ready"], tables } });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const acmeKey = `e:${r.acme.id}`;
      r.engine.end = (job) =>
        endOf(job, {
          rowCount: 1,
          generation: 4,
          read: ["findings", "aws_regions", "surface_domains", "checks"],
          projected: [
            { accountId: "cf-acme", scanId: r.firstScan, seq: 7, projectedAt: "2026-12-01T10:00:00.000Z" },
            { accountId: "210987654321", scanId: null, seq: 9, projectedAt: "2026-12-02T10:00:00.000Z" },
          ],
          status: [
            {
              table: "findings",
              rows: [
                { accountId: "cf-acme", state: "unknown", reason: "The token can't read zones." },
                { accountId: "210987654321", state: "unknown", reason: "The token can't read zones." },
              ],
            },
            { table: "aws_regions", rows: [{ accountId: "210987654321", state: "partial", reason: "Two regions refused." }] },
          ],
        });
      const result = await r.plane.query(
        { ...r.request("SELECT count(*) AS n FROM findings WHERE severity = :sev", acmeKey), params: { sev: "high" }, limit: 5_000_000 },
        new AbortController().signal,
      );
      assert.deepEqual(result.columns, [{ name: "n", type: "integer", origin: null }]);
      assert.equal(await drain(result.rows), "[1]");
      const trailer = await result.trailer;

      const job = r.engine.jobs[0];
      assert.equal(job.positional, "SELECT count(*) AS n FROM findings WHERE severity = ?");
      assert.deepEqual(job.params, ["high"]);
      assert.deepEqual(job.tables, ["findings"]);
      assert.equal(job.limit, dataConfig({}, r.dir).config.rows);
      assert.equal(job.exportFile, null);
      assert.equal(job.scope.key, acmeKey);
      assert.deepEqual(job.scope.accounts, ["210987654321", "cf-acme"]);

      assert.deepEqual(trailer.tables, [
        { table: "findings", scope: "account", applies: 2, read: 0, partial: 0, unknown: 2 },
        { table: "aws_regions", scope: "account", applies: 1, read: 0, partial: 1, unknown: 0 },
        { table: "surface_domains", scope: "account", applies: 0, read: 0, partial: 0, unknown: 0 },
        { table: "checks", scope: "global", applies: null, read: 0, partial: 0, unknown: 0 },
      ]);
      assert.deepEqual(trailer.notes, [
        {
          kind: "unknown",
          table: "findings",
          text: "The token can't read zones.",
          accounts: [
            { id: "cf-acme", name: "cf-acme name", platform: "cloudflare" },
            { id: "210987654321", name: "210987654321 name", platform: "aws" },
          ],
          entities: [],
        },
        {
          kind: "partial",
          table: "aws_regions",
          text: "Two regions refused.",
          accounts: [{ id: "210987654321", name: "210987654321 name", platform: "aws" }],
          entities: [],
        },
        { kind: "sonar_off", table: "surface_domains", text: MSG.sonarOff, accounts: [], entities: [{ id: r.acme.id, name: "Acme Fictional" }] },
      ]);
      assert.equal(trailer.freshness.version, "4.9");
      assert.equal(trailer.freshness.generation, 4);
      assert.equal(trailer.freshness.asOf, "2026-12-02T10:00:00.000Z");
      assert.equal(trailer.freshness.state, "ready");
      assert.deepEqual(trailer.freshness.behind, []);
      assert.equal(trailer.backend, "sqlite");
      assert.equal(trailer.error, null);

      const line = r.lines().find((l) => l.startsWith("data query"));
      assert.match(line ?? "", /^data query user=#1 scope=e backend=sqlite ms=\d+ rows=1 truncated=no outcome=ok$/);
      // Metadata only: no SQL, value or account ID.
      for (const l of r.lines()) assert.ok(!/high|findings|cf-acme|210987654321/.test(l), l);
    } finally {
      await r.cleanup();
    }
  });

  test("a table that doesn't apply to the view says so; a view whose snapshot missed a scan is behind", async () => {
    const r = rig();
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const betaKey = `e:${r.beta.id}`;
      r.scan("team_beta");
      await r.plane.idle(10_000);
      // The engine's snapshot is older than the scan that just finished.
      r.engine.end = (job) =>
        endOf(job, { read: ["aws_regions"], projected: [{ accountId: "team_beta", scanId: null, seq: 3, projectedAt: "2026-12-01T00:00:00.000Z" }] });
      const result = await r.plane.query(r.request("SELECT * FROM aws_regions", betaKey), new AbortController().signal);
      await drain(result.rows);
      const trailer = await result.trailer;
      assert.deepEqual(trailer.notes, [{ kind: "not_applicable", table: "aws_regions", text: MSG.notApplicable, accounts: [], entities: [] }]);
      assert.equal(trailer.freshness.state, "behind");
      assert.deepEqual(trailer.freshness.behind, [{ id: "team_beta", name: "team_beta name" }]);
      assert.equal(scopeKind(betaKey), "e");
      assert.equal(scopeKind("s:a,b"), "s");
      assert.equal(scopeKind("a:x"), "a");
      assert.equal(scopeKind("all@aws"), "all");
    } finally {
      await r.cleanup();
    }
  });

  test("refusals before the engine: a text the checks refuse, a move under way, a full disk", async () => {
    const r = rig();
    try {
      // Before the writer has said anything, the plane is preparing.
      assert.equal(r.plane.state, "starting");
      await assert.rejects(r.plane.query(r.request("SELECT 1"), new AbortController().signal), (e: unknown) => {
        assert.ok(e instanceof DataUnavailable);
        assert.equal(e.message, MSG.preparing);
        assert.equal(e.retryAfter, 5);
        return true;
      });
      r.plane.start();
      await r.plane.idle(10_000);

      await assert.rejects(r.plane.query(r.request("DELETE FROM findings"), new AbortController().signal), (e: unknown) => {
        assert.ok(e instanceof QueryError);
        assert.equal(e.message, MSG.readOnly);
        return true;
      });

      // Changes held in Keelson: the writer still places the account in Acme after it moved to Beta.
      r.plane.test.pause(true);
      r.repo.accounts.setEntity("210987654321", r.beta.id);
      for (const key of [`e:${r.acme.id}`, `e:${r.beta.id}`, "all"]) {
        await assert.rejects(r.plane.query(r.request("SELECT 1", key), new AbortController().signal), (e: unknown) => {
          assert.ok(e instanceof DataUnavailable);
          assert.equal(e.message, MSG.moving);
          assert.equal(e.retryAfter, 1);
          assert.equal(e.outcome, "moving");
          return true;
        });
      }
      assert.ok(r.lines().some((l) => /outcome=moving$/.test(l)));
      r.plane.test.pause(false);
      await r.plane.idle(10_000);
      const ok = await r.plane.query(r.request("SELECT 1", `e:${r.beta.id}`), new AbortController().signal);
      await drain(ok.rows);
      await ok.trailer;
      assert.equal(r.engine.jobs.length, 1);
    } finally {
      await r.cleanup();
    }

    const full = rig({
      plan: {
        modes: ["ready"],
        metrics: { rssBytes: 1, heapUsedBytes: 1, heapLimitBytes: 2, dataBytes: 10, walBytes: 0, freeBytes: 1024 },
      },
    });
    try {
      full.plane.start();
      await full.plane.idle(10_000);
      await assert.rejects(full.plane.query(full.request("SELECT 1"), new AbortController().signal), (e: unknown) => {
        assert.ok(e instanceof DataUnavailable);
        assert.equal(e.message, MSG.diskFull);
        assert.equal(e.outcome, "disk");
        return true;
      });
      const admin = full.plane.status(ADMIN, full.scope("all")).admin;
      assert.ok(admin?.warnings.some((w) => /^The disk that holds the SQL data has 0\.0 GB free\. Queries and updates stop below 0\.5 GB\.$/.test(w)));
      assert.equal(admin?.freeBytes, 1024);
    } finally {
      await full.cleanup();
    }
  });

  test("exports: the file is in the plane's folder until cleanup, and removed whenever the export fails", async () => {
    const r = rig();
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const tempDir = r.writer.inits()[0].tempDir;
      const out = await r.plane.exportCsv(r.request("SELECT * FROM findings"), new AbortController().signal);
      assert.equal(dirname(out.file), tempDir);
      assert.match(out.file, /export-\d+-[0-9a-f]{12}\.csv$/);
      assert.equal(readFileSync(out.file, "utf8"), "n\n1\n");
      assert.equal(out.rowCount, 1);
      const job = r.engine.jobs[0];
      assert.equal(job.limit, dataConfig({}, r.dir).config.exportRows);
      assert.equal(job.timeoutMs, dataConfig({}, r.dir).config.exportTimeoutMs);
      await out.cleanup();
      assert.ok(!existsSync(out.file));
      assert.match(
        r.lines().find((l) => l.startsWith("data export")) ?? "",
        /^data export user=#1 scope=all backend=sqlite ms=\d+ rows=1 truncated=no outcome=ok$/,
      );

      // A failure after rows had started: the file goes, and the error is the query's.
      r.engine.exportEnd = (j) => endOf(j, { error: { message: MSG.timeout(5), position: null } });
      await assert.rejects(r.plane.exportCsv(r.request("SELECT * FROM findings"), new AbortController().signal), (e: unknown) => {
        assert.ok(e instanceof QueryError);
        assert.equal(e.message, MSG.timeout(5));
        return true;
      });
      assert.deepEqual(
        readdirSync(tempDir).filter((n) => n.startsWith("export-")),
        [],
      );
    } finally {
      await r.cleanup();
    }
  });

  test("coverage and schema come from memory, filtered to the view", async () => {
    const tables: TableState[] = [
      { table: "findings", state: "partial", reason: "Some zones were unreadable." },
      { table: "aws_regions", state: "read", reason: null },
    ];
    const r = rig({ plan: { modes: ["ready"], tables } });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const coverage = r.plane.coverage(r.scope(`e:${r.acme.id}`));
      const findings = coverage.tables.find((t) => t.table === "findings");
      assert.deepEqual(findings, { table: "findings", scope: "account", applies: 2, read: 0, partial: 2, unknown: 0 });
      assert.deepEqual(
        coverage.tables.find((t) => t.table === "aws_regions"),
        { table: "aws_regions", scope: "account", applies: 1, read: 1, partial: 0, unknown: 0 },
      );
      assert.ok(coverage.notes.some((n) => n.kind === "partial" && n.table === "findings" && n.accounts.length === 2));
      // Beta has no AWS account: the table isn't listed for it.
      assert.equal(
        r.plane.coverage(r.scope(`e:${r.beta.id}`)).tables.find((t) => t.table === "aws_regions"),
        undefined,
      );

      const schema = r.plane.schema(r.scope(`e:${r.beta.id}`));
      assert.equal(schema.backend, "sqlite");
      assert.equal(schema.tables.find((t) => t.name === "findings")?.accounts, 1);
      assert.equal(schema.tables.find((t) => t.name === "aws_regions")?.accounts, 0);
      assert.equal(schema.tables.find((t) => t.name === "checks")?.accounts, null);
      assert.ok(schema.helpers.length > 0);
      assert.ok(schema.tables.every((t) => t.columns.every((c) => c.arriving === false)));
    } finally {
      await r.cleanup();
    }
  });

  test("status: everyone's part and the admins' part", async () => {
    const r = rig();
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const viewer = r.plane.status(VIEWER, r.scope("all"));
      assert.equal(viewer.backend, "sqlite");
      assert.equal(viewer.state, "ready");
      assert.equal(viewer.sql, true);
      assert.ok(viewer.updatedAt);
      assert.equal(viewer.admin, undefined);
      const admin = r.plane.status(ADMIN, r.scope("all")).admin;
      assert.ok(admin);
      assert.match(admin.target, /^SQLite in /);
      assert.equal(admin.message, null);
      assert.equal(admin.writer.state, "running");
      assert.equal(admin.writer.restarts, 0);
      assert.equal(admin.pending, 0);
      assert.deepEqual(admin.skipped, []);
      assert.equal(admin.pool.running, 0);
      assert.equal(admin.postgres, null);
      assert.deepEqual(r.plane.freshness(r.scope("all")), { updatedAt: viewer.updatedAt, behind: 0 });

      // A rebuild: the state says so, and asking again while it runs does nothing.
      r.plane.rebuild();
      await r.plane.idle(10_000);
      assert.ok(r.plane.status(ADMIN, r.scope("all")).admin?.lastBuild);
    } finally {
      await r.cleanup();
    }
  });

  test("progress during a full build counts the view's own accounts; the writer's instance-wide figures are the admins' only", async () => {
    const r = rig({
      plan: { modes: ["building"], buildProgress: { done: 3, total: 412, unit: "accounts" }, buildProjects: ["cf-acme"] },
    });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      assert.equal(r.plane.status(ADMIN, r.scope("all")).progress, null, "no progress outside a build");
      r.plane.rebuild();
      await until("the rebuild to start", () => r.plane.state === "rebuilding");
      await until("its first account", () => r.plane.status(ADMIN, r.scope(`e:${r.acme.id}`)).progress?.done === 1);
      const limited: SessionUser = { ...VIEWER, id: 3, username: "beta-viewer", entities: [r.beta.id] };
      const beta = r.plane.status(limited, r.scope(`e:${r.beta.id}`));
      assert.equal(beta.state, "rebuilding");
      assert.deepEqual(beta.progress, { done: 0, total: 1 });
      assert.equal(beta.admin, undefined);
      // Its times are left out: a timestamp's milliseconds can read 412.
      assert.ok(!JSON.stringify({ ...beta, updatedAt: null, builtAt: null }).includes("412"), "nothing of the instance's size");
      assert.deepEqual(r.plane.status(ADMIN, r.scope(`e:${r.acme.id}`)).progress, { done: 1, total: 2 });
      assert.deepEqual(r.plane.status(ADMIN, r.scope("all")).progress, { done: 1, total: 3 });
      assert.deepEqual(r.plane.status(ADMIN, r.scope("all")).admin?.progress, { done: 3, total: 412 });
    } finally {
      await r.cleanup();
    }
  });

  test("Sonar's tables in a narrowed view of an entity Sonar watches say they don't apply", async () => {
    const r = rig();
    try {
      r.repo.accounts.add({ id: `ext_${r.acme.id}`, name: "Internet", entityId: r.acme.id, tokenId: "t-ext", tokenKind: null, provider: "internet" });
      r.plane.start();
      await r.plane.idle(10_000);
      r.engine.end = (job) => endOf(job, { read: ["surface_domains"], rowCount: 0 });
      const notesOf = async (key: string) => {
        const result = await r.plane.query(r.request("SELECT count(*) AS n FROM surface_domains", key), new AbortController().signal);
        await drain(result.rows);
        return (await result.trailer).notes;
      };
      assert.deepEqual(await notesOf("a:cf-acme"), [{ kind: "not_applicable", table: "surface_domains", text: MSG.notApplicable, accounts: [], entities: [] }]);
      assert.deepEqual(await notesOf(`e:${r.acme.id}@aws`), [
        { kind: "not_applicable", table: "surface_domains", text: MSG.notApplicable, accounts: [], entities: [] },
      ]);
      // The whole entity holds Sonar's account; Beta's view says Sonar doesn't watch it, and only that.
      assert.deepEqual(await notesOf(`e:${r.acme.id}`), []);
      assert.deepEqual(await notesOf(`e:${r.beta.id}`), [
        { kind: "sonar_off", table: "surface_domains", text: MSG.sonarOff, accounts: [], entities: [{ id: r.beta.id, name: "Beta Fictional" }] },
      ]);
    } finally {
      await r.cleanup();
    }
  });

  test("while the writer is down and waiting to restart, results and status say behind, though no scan waits", async () => {
    const r = rig({ tuning: { writerBackoffMs: 60_000, crashPauseMs: 50 } });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const run = async () => {
        // Beta's team has no scan, so nothing of the view waits.
        const result = await r.plane.query(r.request("SELECT 1", `e:${r.beta.id}`), new AbortController().signal);
        await drain(result.rows);
        return (await result.trailer).freshness;
      };
      assert.equal((await run()).state, "ready");
      process.kill(r.writer.starts()[0].pid, "SIGKILL");
      await until("the writer to wait for its restart", () => r.plane.status(ADMIN, r.scope("all")).admin?.writer.state === "restarting");
      const freshness = await run();
      assert.equal(freshness.state, "behind");
      assert.deepEqual(freshness.behind, []);
      assert.equal(r.plane.status(VIEWER, r.scope(`e:${r.beta.id}`)).state, "updating");
    } finally {
      await r.cleanup();
    }
  });

  test("a store's folder not made yet is judged by the folder it will be in; free space likewise", () => {
    const calls: string[] = [];
    const statfs = (dir: string) => {
      calls.push(dir);
      if (dir.endsWith("datastore")) throw Object.assign(new Error("missing"), { code: "ENOENT" });
      return { type: 0x6969, bavail: 10, bsize: 4096 };
    };
    assert.equal(onNetworkStorage("/srv/keelson/datastore", { platform: "linux", statfs }), true);
    assert.deepEqual(calls, ["/srv/keelson/datastore", "/srv/keelson"]);
    assert.equal(freeSpace("/srv/keelson/datastore", statfs), 40_960);
    assert.equal(onNetworkStorage("/srv/keelson/datastore", { platform: "darwin", statfs }), false);
    // Anything but a missing folder isn't walked past.
    const denied = () => {
      throw Object.assign(new Error("denied"), { code: "EACCES" });
    };
    assert.equal(onNetworkStorage("/srv/keelson/datastore", { platform: "linux", statfs: denied }), false);
    assert.equal(freeSpace("/srv/keelson/datastore", denied), null);
  });

  test("a check reads the disk again: a newer reading than the writer's lets queries run", async () => {
    const r = rig({
      plan: { modes: ["ready"], metrics: { rssBytes: 1, heapUsedBytes: 1, heapLimitBytes: 2, dataBytes: 10, walBytes: 0, freeBytes: 1024 } },
    });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      await assert.rejects(r.plane.query(r.request("SELECT 1"), new AbortController().signal), new DataUnavailable(MSG.diskFull, 60, "disk"));
      await r.plane.recheck();
      const free = r.plane.status(ADMIN, r.scope("all")).admin?.freeBytes ?? 0;
      assert.ok(free > 1024, `the disk's own reading (${free})`);
      const ok = await r.plane.query(r.request("SELECT 1"), new AbortController().signal);
      await drain(ok.rows);
      await ok.trailer;
    } finally {
      await r.cleanup();
    }
  });

  test("a guard that stops a query after its head is the log line's outcome, and an export's error carries it", async () => {
    assert.equal(lateOutcome(MSG.timeout(30)), "timeout");
    assert.equal(lateOutcome(MSG.timeout(1800)), "timeout");
    assert.equal(lateOutcome(MSG.memory(512)), "memory");
    assert.equal(lateOutcome(MSG.oom), "memory");
    assert.equal(lateOutcome(MSG.temp(2048)), "temp");
    assert.equal(lateOutcome(MSG.pressure), "pressure");
    assert.equal(lateOutcome(MSG.crashed), "crash");
    assert.equal(lateOutcome(MSG.quarantined), "quarantined");
    assert.equal(lateOutcome("division by zero"), "query");
    assert.equal(lateOutcome(MSG.timeout(30).replace("30", "thirty")), "query");

    const r = rig();
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      r.engine.end = (job) => endOf(job, { error: { message: MSG.timeout(5), position: null } });
      const result = await r.plane.query(r.request("SELECT 1"), new AbortController().signal);
      await drain(result.rows);
      assert.equal((await result.trailer).error?.message, MSG.timeout(5));
      assert.match(r.lines().find((l) => l.startsWith("data query")) ?? "", /outcome=timeout$/);

      r.engine.exportEnd = (job) => endOf(job, { error: { message: MSG.memory(512), position: null } });
      await assert.rejects(r.plane.exportCsv(r.request("SELECT 1"), new AbortController().signal), (e: unknown) => {
        assert.ok(e instanceof QueryError);
        assert.equal(e.outcome, "memory");
        return true;
      });
      assert.match(r.lines().find((l) => l.startsWith("data export")) ?? "", /outcome=memory$/);

      // Rows passed on are counted, a bracket inside a string not being a row.
      const counted = countRows(
        (async function* () {
          yield enc.encode('[1,"a [b] \\" ["]');
          yield enc.encode(',[2,[3]],[{"k":"]"}]');
        })(),
      );
      for await (const _ of counted.rows);
      assert.equal(counted.count(), 3);
    } finally {
      await r.cleanup();
    }
  });

  test("a generation from before a restart isn't read until the writer says where it holds each account", async () => {
    const files: StoreFiles = { ...FILES, readCurrent: () => ({ generation: 4, file: "store-4.db", building: null }) };
    const r = rig({ plan: { modes: ["ready"], placementDelayMs: 1500 }, files });
    try {
      r.plane.start();
      await until("the writer to say it is ready", () => r.writer.inits().length === 1);
      await sleep(300);
      assert.equal(r.plane.state, "starting");
      await assert.rejects(r.plane.query(r.request("SELECT 1", `e:${r.acme.id}`), new AbortController().signal), new DataUnavailable(MSG.preparing, 5));
      assert.equal(r.engine.jobs.length, 0);
      await r.plane.idle(10_000);
      const ok = await r.plane.query(r.request("SELECT 1", `e:${r.acme.id}`), new AbortController().signal);
      await drain(ok.rows);
      await ok.trailer;
      assert.equal(r.engine.jobs.length, 1);
    } finally {
      await r.cleanup();
    }
  });

  test("bound values are the request's own, and only what can be bound", async () => {
    const r = rig();
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const result = await r.plane.query(r.request("SELECT :constructor AS a, :__proto__ AS b, :tostring AS c"), new AbortController().signal);
      await drain(result.rows);
      await result.trailer;
      assert.deepEqual(r.engine.jobs[0].params, [null, null, null]);
      const odd = { ...r.request("SELECT :v AS v"), params: { v: { x: 1 } as unknown as string } };
      await assert.rejects(r.plane.query(odd, new AbortController().signal), (e: unknown) => {
        assert.ok(e instanceof QueryError);
        assert.equal(e.message, "The value of :v must be text, a number, true, false or null.");
        return true;
      });
      const infinite = { ...r.request("SELECT :v AS v"), params: { v: Number.POSITIVE_INFINITY } };
      await assert.rejects(r.plane.query(infinite, new AbortController().signal), QueryError);
      assert.equal(r.engine.jobs.length, 1);
    } finally {
      await r.cleanup();
    }
  });

  test("on a PostgreSQL that isn't hardened the plane itself refuses SQL to a user limited to some entities", async () => {
    const r = rig({
      config: { backend: "postgres" },
      engine: (e) => {
        e.hardened = false;
      },
    });
    try {
      r.plane.start();
      await r.plane.idle(10_000);
      const limited: SessionUser = { ...VIEWER, id: 3, username: "acme-viewer", entities: [r.acme.id] };
      assert.equal(r.plane.sqlFor(limited), false);
      for (const run of [
        () => r.plane.query(r.request("SELECT 1", `e:${r.acme.id}`, limited), new AbortController().signal),
        () => r.plane.exportCsv(r.request("SELECT 1", `e:${r.acme.id}`, limited), new AbortController().signal),
      ])
        await assert.rejects(run(), (e: unknown) => {
          assert.ok(e instanceof HttpError);
          assert.equal(e.status, 403);
          assert.equal(e.code, "role");
          assert.equal(e.message, MSG.limited);
          return true;
        });
      assert.equal(r.engine.jobs.length, 0);
      assert.ok(r.lines().some((l) => /^data query user=#3 scope=e backend=postgres ms=\d+ rows=0 truncated=no outcome=unavailable$/.test(l)));
      // Someone not limited still runs SQL.
      const ok = await r.plane.query(r.request("SELECT 1"), new AbortController().signal);
      await drain(ok.rows);
      await ok.trailer;
      assert.equal(r.engine.jobs.length, 1);
    } finally {
      await r.cleanup();
    }
  });

  test("test hooks need tuning", () => {
    const repo = new Repo(new Store(":memory:"));
    const plane = new DataPlane({ repo, controlPath: ":memory:", config: dataConfig({}, null).config, problems: [], log: () => {} });
    assert.throws(() => plane.test.pause(true), /DataPlane\.test is for tests/);
    assert.throws(() => plane.test.clock(null), /DataPlane\.test is for tests/);
    assert.equal(plane.state, "starting");
  });
});

// ── With the real processes ──────────────────────────────────────────────────────────

/** The processes whose parent is pid, with their command lines. */
async function childProcesses(pid: number): Promise<{ pid: number; command: string }[]> {
  const ps = spawn("ps", ["-A", "-o", "pid=,ppid=,command="], { stdio: ["ignore", "pipe", "ignore"] });
  let out = "";
  ps.stdout.setEncoding("utf8");
  ps.stdout.on("data", (c: string) => {
    out += c;
  });
  await new Promise((r) => ps.once("close", r));
  const found: { pid: number; command: string }[] = [];
  for (const line of out.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(.*)$/.exec(line);
    if (m && Number(m[2]) === pid) found.push({ pid: Number(m[1]), command: m[3] });
  }
  return found;
}

/** The data plane's own processes among this process's children: its writer and its query processes. */
async function planeChildren(): Promise<{ writer: number[]; query: number[] }> {
  const kids = await childProcesses(process.pid);
  return {
    writer: kids.filter((k) => k.command.includes("src/data/writer/main.ts")).map((k) => k.pid),
    query: kids.filter((k) => k.command.includes("src/data/sqlite/query-main.ts")).map((k) => k.pid),
  };
}

/** A query that never ends on its own: SQLite counts a recursion without end, in constant memory. */
const RUNAWAY = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT count(*) FROM r";
/** Findings in the large world: enough that a build of it takes seconds, so a test can act while one is under way. */
const LARGE = 200_000;

let template: Promise<string> | null = null;
let templateDir: string | null = null;
// Registered here, not where the template is made: an after() inside a test runs as soon as that test ends.
after(() => {
  if (templateDir) rmSync(templateDir, { recursive: true, force: true });
});
/** A control store, made once per run and copied per test: Acme's Cloudflare account with LARGE findings, Beta's Vercel team with none. */
function largeTemplate(): Promise<string> {
  template ??= (async () => {
    const dir = mkdtempSync(join(tmpdir(), "keelson-test-large-"));
    templateDir = dir;
    const path = join(dir, "keelson.db");
    const store = new Store(path);
    const repo = new Repo(store);
    const acme = repo.entities.create("Acme Fictional");
    const beta = repo.entities.create("Beta Fictional");
    repo.accounts.add({ id: "cf-acme", name: "cf-acme name", entityId: acme.id, tokenId: "t-cf-acme", tokenKind: null, provider: "cloudflare" });
    repo.accounts.add({ id: "team_beta", name: "team_beta name", entityId: beta.id, tokenId: "t-team_beta", tokenKind: null, provider: "vercel" });
    const { id } = repo.scans.create("cf-acme", "manual");
    const findings = Array.from({ length: LARGE }, (_, i) => ({
      checkId: "DNS-001",
      source: "custom" as const,
      category: "dns",
      title: "A fictional finding",
      zone: "acme.example",
      resource: `host-${i}.acme.example`,
      pass: false,
      severity: "low" as const,
      detail: "Fictional.",
      evidence: null,
      link: null,
      fingerprint: i.toString(16).padStart(20, "0"),
    }));
    repo.scans.complete(id, { ...SCAN, findings });
    store.close();
    return path;
  })();
  return template;
}

/** A data folder holding a copy of the large control store, or a small one; the plane on it runs every real part. */
async function realWorld(o: { large: boolean; tuning?: Tuning }) {
  const dir = mkdtempSync(join(tmpdir(), "keelson-test-real-"));
  const controlPath = join(dir, "keelson.db");
  if (o.large) copyFileSync(await largeTemplate(), controlPath);
  const store = new Store(controlPath);
  const repo = new Repo(store);
  if (!o.large) {
    const acme = repo.entities.create("Acme Fictional");
    repo.accounts.add({ id: "cf-acme", name: "cf-acme name", entityId: acme.id, tokenId: "t-cf-acme", tokenKind: null, provider: "cloudflare" });
  }
  const scan = (accountId: string) => {
    const { id } = repo.scans.create(accountId, "manual");
    repo.scans.complete(id, SCAN);
  };
  if (!o.large) scan("cf-acme");
  // The plane's temporary folder goes in this data folder's tmp/, as in the app, so a test sees it made and removed.
  chooseTempRoot(dir);
  const logs: { at: number; line: string }[] = [];
  const config: DataConfig = { ...dataConfig({}, dir).config, timeoutMs: 60_000 };
  const plane = new DataPlane({ repo, controlPath, config, problems: [], log: (line) => logs.push({ at: Date.now(), line }), tuning: o.tuning });
  const all = repo.resolveScope("all", null) as Scope;
  const request = (sql: string): PlaneRequest => ({ user: ADMIN, gateKey: "u:1", scope: all, sql, params: {}, limit: 1000, plan: false });
  const sqlFolders = () => {
    const tmp = join(dir, "tmp");
    return existsSync(tmp) ? readdirSync(tmp).filter((n) => n.startsWith("keelson-sql-")) : [];
  };
  let cleaned: Promise<void> | null = null;
  const cleanup = () => {
    cleaned ??= (async () => {
      open.delete(cleanup);
      await plane.close();
      forgetTempRoot();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    })();
    return cleaned;
  };
  open.add(cleanup);
  return { dir, plane, repo, all, logs, scan, request, sqlFolders, cleanup };
}

/** A free port on loopback. */
async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const port = (s.address() as { port: number }).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

/** The process IDs whose parent is pid. */
async function childrenOf(pid: number): Promise<number[]> {
  const ps = spawn("pgrep", ["-P", String(pid)], { stdio: ["ignore", "pipe", "ignore"] });
  let out = "";
  ps.stdout.setEncoding("utf8");
  ps.stdout.on("data", (c: string) => {
    out += c;
  });
  await new Promise((r) => ps.once("close", r));
  return out.split("\n").filter(Boolean).map(Number);
}

describe("the plane with the real writer and query processes", () => {
  test("close() with a runaway query and a build under way returns within 10 s, leaves no process and removes the temporary folder", async () => {
    const w = await realWorld({ large: true });
    try {
      w.plane.start();
      await w.plane.idle(180_000);
      assert.equal(w.plane.state, "ready");
      const folders = w.sqlFolders();
      assert.equal(folders.length, 1, "the plane's temporary folder is in the data folder's tmp/");

      const outcome = w.plane.query(w.request(RUNAWAY), new AbortController().signal).then(
        async (res) => {
          await drain(res.rows);
          return (await res.trailer).error?.message ?? "ok";
        },
        (e: unknown) => (e instanceof Error ? e.message : String(e)),
      );
      await until("the runaway query to run", () => (w.plane.status(ADMIN, w.all).admin?.pool.busy ?? 0) >= 1, 30_000);
      w.plane.rebuild();
      await until("the build to start", () => w.plane.state === "rebuilding", 30_000);
      const kids = await planeChildren();
      assert.equal(kids.writer.length, 1, "a writer runs");
      assert.ok(kids.query.length >= 1, "a query process runs");
      assert.equal(w.plane.state, "rebuilding", "the build is still under way");

      const started = Date.now();
      await w.plane.close();
      const took = Date.now() - started;
      assert.ok(took < 10_000, `close() took ${took} ms`);
      await until("the writer and query processes to be gone", () => [...kids.writer, ...kids.query].every((pid) => !alive(pid)), 2000);
      assert.deepEqual(await planeChildren(), { writer: [], query: [] });
      assert.deepEqual(w.sqlFolders(), [], "the temporary folder is removed");
      assert.equal(await outcome, MSG.stopping);
      assert.equal(w.logs.filter((l) => l.line.startsWith("data query")).length, 1, "the query's log line is written once");
    } finally {
      await w.cleanup();
    }
  });

  test("a writer killed three times is restarted with backoff, the plane says the account is behind meanwhile, and it catches up", async () => {
    const BASE = 200;
    const w = await realWorld({ large: false, tuning: { writerBackoffMs: BASE } });
    try {
      w.plane.start();
      await w.plane.idle(60_000);
      assert.equal(w.plane.state, "ready");
      const exitLines = () => w.logs.filter((l) => l.line.startsWith("data child exit kind=writer"));
      const pids: number[] = [];
      const exits: number[] = [];
      const restarted: number[] = [];
      for (let i = 0; i < 3; i++) {
        const { writer } = await planeChildren();
        assert.equal(writer.length, 1, "one writer runs");
        assert.ok(!pids.includes(writer[0]), "a new writer each time");
        pids.push(writer[0]);
        const before = exitLines().length;
        process.kill(writer[0], "SIGKILL");
        await until("the writer's exit to be logged", () => exitLines().length > before);
        exits.push(exitLines()[before].at);
        assert.match(exitLines()[before].line, /^data child exit kind=writer code=none signal=SIGKILL reason=memory$/);

        // A scan finishes while the writer is down: its account is behind until the next writer projects it.
        w.scan("cf-acme");
        const status = w.plane.status(ADMIN, w.all);
        assert.deepEqual(
          status.behind.map((b) => b.id),
          ["cf-acme"],
        );
        assert.equal(w.plane.freshness(w.all).behind, 1);
        const running = () => w.plane.status(ADMIN, w.all).admin?.writer.state === "running";
        assert.ok(!running(), "the writer waits out its backoff");
        assert.ok(status.admin?.warnings.includes("Updates to the SQL data are paused while its writer restarts."));
        assert.match(
          status.admin?.writer.lastExit ?? "",
          /^The writer ran out of memory at .+ An admin can raise KEELSON_DATA_WRITER_MEMORY \(now \d+ MB\)\.$/,
        );
        await until("the next writer to start", running, 30_000);
        restarted.push(Date.now());
        await w.plane.idle(30_000);
        assert.deepEqual(w.plane.status(ADMIN, w.all).behind, []);
        assert.equal(w.plane.status(ADMIN, w.all).state, "ready");
      }
      // The scans the dead writers never saw are in the data store.
      const res = await w.plane.query(w.request("SELECT count(*) AS n FROM scans"), new AbortController().signal);
      assert.equal(await drain(res.rows), "[4]");
      assert.equal((await res.trailer).error, null);

      const admin = w.plane.status(ADMIN, w.all).admin;
      assert.equal(admin?.writer.restarts, 3);
      assert.equal(admin?.writer.state, "running");
      // 200, 400 and 800 ms between an exit and the next start, at least.
      for (let i = 0; i < 3; i++) {
        const waited = restarted[i] - exits[i];
        assert.ok(waited >= BASE * 2 ** i * 0.9, `restart ${i + 1} came ${waited} ms after the exit, before its ${BASE * 2 ** i} ms backoff`);
      }
    } finally {
      await w.cleanup();
    }
  });

  test("Keelson's plane killed with SIGKILL during a runaway query and a build: its writer and query processes are gone within 2 s", async () => {
    const dir = mkdtempSync(join(tmpdir(), "keelson-test-killed-real-"));
    copyFileSync(await largeTemplate(), join(dir, "keelson.db"));
    const url = (path: string) => pathToFileURL(join(ROOT, path)).href;
    const driver = join(dir, "driver.mjs");
    writeFileSync(
      driver,
      `// Keelson's data plane with its real parts, for test/data-process.test.ts to kill.
import { join } from "node:path";
import { DataPlane } from ${JSON.stringify(url("src/data/plane.ts"))};
import { dataConfig } from ${JSON.stringify(url("src/data/config.ts"))};
import { chooseTempRoot } from ${JSON.stringify(url("src/core/temp.ts"))};
import { Store } from ${JSON.stringify(url("src/store/db.ts"))};
import { Repo } from ${JSON.stringify(url("src/store/repo.ts"))};
const dir = process.argv[2];
const controlPath = join(dir, "keelson.db");
chooseTempRoot(dir);
const repo = new Repo(new Store(controlPath));
const plane = new DataPlane({ repo, controlPath, config: { ...dataConfig({}, dir).config, timeoutMs: 60000 }, problems: [], log: () => {} });
const all = repo.resolveScope("all", null);
const admin = { id: 1, username: "admin", name: null, role: "admin", mustChangePassword: false, entities: null, hasPassword: true };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
plane.start();
await plane.idle(180000);
plane.query({ user: admin, gateKey: "u:1", scope: all, sql: ${JSON.stringify(RUNAWAY)}, params: {}, limit: 1000, plan: false }, new AbortController().signal).catch(() => {});
while ((plane.status(admin, all).admin?.pool.busy ?? 0) < 1) await sleep(10);
plane.rebuild();
while (plane.state !== "rebuilding") await sleep(5);
process.stdout.write("rebuilding\\n");
setInterval(() => {}, 1000);
`,
    );
    const main = spawn(process.execPath, [driver, dir], { stdio: ["ignore", "pipe", "inherit"] });
    let children: number[] = [];
    try {
      let out = "";
      main.stdout.setEncoding("utf8");
      main.stdout.on("data", (c: string) => {
        out += c;
      });
      await until("the driver's runaway query and build", () => out.includes("rebuilding"), 180_000);
      const kids = await childProcesses(main.pid as number);
      const writer = kids.filter((k) => k.command.includes("src/data/writer/main.ts"));
      const query = kids.filter((k) => k.command.includes("src/data/sqlite/query-main.ts"));
      assert.equal(writer.length, 1, "a writer runs");
      assert.ok(query.length >= 1, "a query process runs");
      children = [...writer, ...query].map((k) => k.pid);
      main.kill("SIGKILL");
      const killed = Date.now();
      await until("the children to go with Keelson", () => children.every((pid) => !alive(pid)), 2000);
      assert.ok(Date.now() - killed <= 2000);
    } finally {
      main.kill("SIGKILL");
      for (const pid of children) if (alive(pid)) process.kill(pid, "SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Keelson killed with SIGKILL during a runaway query and a build: its writer and query processes are gone within 2 s", async () => {
    // The full mock's accounts, so a build takes long enough to be under way when Keelson is killed.
    const seeded = await scannedMock({ entities: "full" });
    const dataDir = seeded.dataDir;
    const port = await freePort();
    const vars: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) if (!k.startsWith("KEELSON_")) vars[k] = v;
    const main = spawn(process.execPath, [join(ROOT, "src/bin.ts"), "--port", String(port), "--data-dir", dataDir, "--host", "127.0.0.1"], {
      env: { ...vars, KEELSON_AUTH: "none", KEELSON_UPDATE_CHECK: "off" },
      stdio: "ignore",
    });
    const base = `http://127.0.0.1:${port}`;
    try {
      const ready = async () => {
        try {
          const res = await fetch(`${base}/api/data/status`);
          return res.ok && ((await res.json()) as { state: string }).state === "ready";
        } catch {
          return false;
        }
      };
      const end = Date.now() + 120_000;
      while (!(await ready())) {
        assert.ok(Date.now() < end, "the data layer became ready");
        await sleep(200);
      }
      const runaway = fetch(`${base}/api/data/query`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: base },
        body: JSON.stringify({ scope: "all", sql: "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT count(*) FROM r" }),
      }).catch(() => null);
      await fetch(`${base}/api/data/rebuild`, { method: "POST", headers: { "content-type": "application/json", origin: base }, body: "{}" });
      // The build is seen under way, and is still when Keelson is killed.
      const rebuilding = async () => {
        const res = await fetch(`${base}/api/data/status`);
        return ((await res.json()) as { state: string }).state === "rebuilding";
      };
      const by = Date.now() + 10_000;
      while (!(await rebuilding())) {
        assert.ok(Date.now() < by, "the build started");
        await sleep(10);
      }
      const children = await childrenOf(main.pid as number);
      assert.ok(children.length >= 2, `a writer and a query process run (${children.length})`);
      assert.ok(await rebuilding(), "the build is still under way");
      main.kill("SIGKILL");
      await until("the children to go with Keelson", () => children.every((pid) => !alive(pid)), 2000);
      await runaway;
    } finally {
      main.kill("SIGKILL");
      seeded.cleanup();
    }
  });
});
