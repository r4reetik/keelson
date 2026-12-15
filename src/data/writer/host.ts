// The writer's host, on the main side. It forks the writer, sends it the control
// store's changes in order, restarts it with a backoff when it dies, and puts work that
// stopped it twice in a row on a skip list. It keeps in memory what the plane answers
// without SQL: the writer's state, the placement, each account's projected scan and table
// states, the latest done scans, the current work item, the metrics and the last build.
// On SQLite it also keeps current.json, which names the generation query processes open,
// and removes the files no generation names.

import type { ChildProcess } from "node:child_process";
import { rmSync, statfsSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import type { Change } from "../../store/changes.ts";
import { MIGRATIONS } from "../../store/db.ts";
import type { Repo } from "../../store/repo.ts";
import { drainOutput, forkChild } from "../child/fork.ts";
import type { FromWriter, PlacementRow, Projected, ToWriter, WorkRef, WriterState } from "../child/ipc.ts";
import type { QueryEngine } from "../engine.ts";
import { WRITER_ENTRY } from "../paths.ts";
import * as storeFiles from "../sqlite/store.ts";
import type { DataConfig, Tuning } from "../types.ts";

/** current.json and the generation files (src/data/sqlite/store.ts); tests give their own. */
export type StoreFiles = Pick<typeof storeFiles, "readCurrent" | "writeCurrent" | "removeUnnamed" | "ensureStoreDir">;

/** Linux's statfs f_type for NFS, SMB, CIFS and FUSE: SQLite's WAL needs locks and shared memory they don't reliably give. */
const NETWORK_TYPES: ReadonlySet<number> = new Set([0x6969, 0xfe534d42, 0xff534d42, 0x65735546]);

export const NETWORK_STORAGE = "The SQL data is on network storage. Set KEELSON_DATA_STORE_DIR to a local disk.";

type Statfs = (dir: string) => { type: number; bavail: number; bsize: number };

/** statfs of a folder, or of the nearest folder above it that exists: on a first start the store's folder isn't made yet,
 *  and the disk it will be on is its parent's. null when nothing on the way up can be read. */
function statfsNearest(dir: string, statfs: Statfs): ReturnType<Statfs> | null {
  let at = dir;
  for (;;) {
    try {
      return statfs(at);
    } catch (e) {
      const up = dirname(at);
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT" || up === at) return null;
      at = up;
    }
  }
}

/** Whether a folder is on network storage. Only Linux says, through statfs's type; anywhere else, or when nothing on the
 *  way up from the folder can be read, it isn't known to be. A folder not made yet is judged by the one it will be made in. */
export function onNetworkStorage(dir: string, o: { platform?: NodeJS.Platform; statfs?: Statfs } = {}): boolean {
  if ((o.platform ?? process.platform) !== "linux") return false;
  const fs = statfsNearest(dir, o.statfs ?? statfsSync);
  return !!fs && NETWORK_TYPES.has(fs.type >>> 0);
}

/** Free bytes on the disk that holds a folder (or will: see statfsNearest), for anyone but root; null when it can't be read. */
export function freeSpace(dir: string, statfs: Statfs = statfsSync): number | null {
  const fs = statfsNearest(dir, statfs);
  return fs ? Number(fs.bavail) * Number(fs.bsize) : null;
}

/** Two exits charged to one item put it here, with what stopped the writer. */
export interface Skipped {
  work: WorkRef;
  cause: "memory" | "crash";
}

/** What the writer said about its last build. */
export interface LastBuild {
  startedAt: string;
  finishedAt: string;
  ms: number;
  rows: number;
  bytes: number;
}

/** The writer's latest metrics, sent every 10 s. */
export type WriterMetrics = Omit<Extract<FromWriter, { t: "metrics" }>, "t">;

export interface WriterHostOptions {
  config: DataConfig;
  /** The control store's file, which the writer opens read-only. */
  controlPath: string;
  /** For the latest done scans, read once at start and again on every scan change. */
  repo: Repo;
  log: (line: string) => void;
  tuning?: Tuning;
  /** The writer's entry; tests give a fake writer. */
  entry?: string;
  files?: StoreFiles;
  /** Told after anything the plane reads has changed: a message, a change sent, an exit, a restart. */
  onChange?: () => void;
}

const BACKOFF_MAX_MS = 5 * 60_000;
/** A writer that ran this long starts its next backoff from the beginning again. */
const RESET_AFTER_MS = 10 * 60_000;
/** Changes waiting in the host are coalesced past this many: the writer's reconcile catches anything coalesced away. */
const COALESCE_AT = 500;
/** How long an exit waits for the writer's stderr to be read, so V8's "heap out of memory" line is seen. */
const OUTPUT_GRACE_MS = 300;

/** A stable key for a work item, to tell whether two exits were charged to the same one. */
export function workKey(w: WorkRef): string {
  switch (w.kind) {
    case "account":
      return `account\u0000${w.accountId}`;
    case "image":
    case "repository":
      return `${w.kind}\u0000${w.accountId}\u0000${w.unit}`;
    case "history":
      return `history\u0000${w.accountId}\u0000${w.day}`;
    case "entity":
      return `entity\u0000${w.entityId}`;
    case "global":
      return "global";
    case "build":
      return `build\u0000${w.entityId ?? ""}`;
  }
}

interface Numbered {
  n: number;
  change: Change;
}

/**
 * Fewer changes that ask the writer for the same work: one `accounts`, `settings`, `checks` and `published` (the last
 * lists), one `scan` per account,
 * one `addresses` with every entity named (null absorbs the rest) and one `triage` with every fingerprint. Each kept item
 * takes the place and number of the last one it stands for, so numbers still rise in the order they are sent and the
 * last number notified is still sent.
 */
export function coalesce(items: readonly Numbered[]): Numbered[] {
  const keyOf = (c: Change): string => (c.kind === "scan" ? `scan\u0000${c.accountId}` : c.kind);
  const last = new Map<string, number>();
  items.forEach((item, i) => last.set(keyOf(item.change), i));
  const fingerprints = new Set<string>();
  let entityIds: Set<number> | null = new Set<number>();
  for (const { change } of items) {
    if (change.kind === "triage") for (const f of change.fingerprints) fingerprints.add(f);
    if (change.kind === "addresses") {
      if (change.entityIds === null) entityIds = null;
      else if (entityIds) for (const id of change.entityIds) entityIds.add(id);
    }
  }
  const out: Numbered[] = [];
  items.forEach((item, i) => {
    if (last.get(keyOf(item.change)) !== i) return;
    if (item.change.kind === "triage") out.push({ n: item.n, change: { kind: "triage", fingerprints: [...fingerprints] } });
    else if (item.change.kind === "addresses")
      out.push({ n: item.n, change: { kind: "addresses", entityIds: entityIds ? [...entityIds].sort((a, b) => a - b) : null } });
    else out.push(item);
  });
  return out;
}

/** Waits for a promise, or ms, whichever comes first; true when the promise settled. The timer keeps the process alive meanwhile. */
function within(p: Promise<unknown>, ms: number): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    p.then(
      () => true,
      () => true,
    ),
    new Promise<boolean>((resolve) => {
      timer = setTimeout(() => resolve(false), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

// ── The safety net ────────────────────────────────────────────────────────────────────
// A main process that exits without closing the plane (an error, process.exit) still takes its children and the plane's
// temporary folder with it. A main process killed outright runs no handler: its children leave on their own, at the IPC
// channel's `disconnect` or through their watchdog thread.

const liveChildren = new Set<ChildProcess>();
const liveFolders = new Set<string>();
let netInstalled = false;

function installNet(): void {
  if (netInstalled) return;
  netInstalled = true;
  process.on("exit", () => {
    for (const child of liveChildren) {
      try {
        child.kill("SIGKILL");
      } catch {
        // Already gone.
      }
    }
    for (const dir of liveFolders) {
      try {
        rmSync(dir, { recursive: true, force: true });
      } catch {
        // Nothing more can be done while exiting.
      }
    }
  });
}

/** What a process exit sweeps up: the data layer's children and its temporary folder. */
export const exitSafetyNet = {
  child(c: ChildProcess): void {
    installNet();
    liveChildren.add(c);
  },
  forgetChild(c: ChildProcess): void {
    liveChildren.delete(c);
  },
  folder(dir: string): void {
    installNet();
    liveFolders.add(dir);
  },
  forgetFolder(dir: string): void {
    liveFolders.delete(dir);
  },
};

// ── The host ─────────────────────────────────────────────────────────────────────────

export class WriterHost {
  readonly #config: DataConfig;
  readonly #controlPath: string;
  readonly #repo: Repo;
  readonly #log: (line: string) => void;
  readonly #entry: string;
  readonly #files: StoreFiles;
  readonly #onChange: () => void;
  readonly #baseBackoff: number;

  #started = false;
  #stopping = false;
  #stopPromise: Promise<void> | null = null;
  #tempDir: string | null = null;
  #storeDir: string | null = null;
  #engine: QueryEngine | null = null;

  // What the writer said last; kept across its restarts, so a ready generation keeps answering queries meanwhile.
  #state: WriterState | null = null;
  #pending = 0;
  #message: string | null = null;
  #progress: Extract<FromWriter, { t: "status" }>["progress"] = null;
  #applied = 0;
  #placement: PlacementRow[] = [];
  readonly #projected = new Map<string, Projected>();
  #working: WorkRef | null = null;
  #metrics: WriterMetrics | null = null;
  /** When the last metrics arrived (Date.now()), to tell them from a newer reading of the disk. */
  #metricsAt = 0;
  /** Whether the writer has said where it holds each account at least once: until then a move can't be told. */
  #placementKnown = false;
  /** Whether the build under way is a full one, and the accounts the writer has projected in it. */
  #fullBuild = false;
  readonly #builtNow = new Set<string>();
  #lastBuild: LastBuild | null = null;
  #frozenAt: string | null = null;
  #generation: number | null = null;
  /** SQLite: the current generation's file name, as current.json names it. */
  #file: string | null = null;

  // Changes: numbered when notified, sent in that order, and kept until the writer says they are applied.
  #notified = 0;
  #queued: Numbered[] = [];
  #sent: Numbered[] = [];
  #paused = false;
  #rebuildRequested = false;
  /** Tests only: undefined until set, so a writer that was never told keeps its real clock. */
  #clock: string | null | undefined = undefined;
  #hold: "move" | null = null;

  readonly #latestDone = new Map<string, number>();
  readonly #behindSince = new Map<string, string>();
  readonly #startedAt = new Date().toISOString();

  // The child, its exits and restarts.
  #child: ChildProcess | null = null;
  #exited: Promise<void> | null = null;
  #spawnedAt = 0;
  #killedByHost = false;
  #fatal: string | null = null;
  #backoff: number;
  #restartTimer: NodeJS.Timeout | null = null;
  #pausedUntil: string | null = null;
  #restarts = 0;
  #lastExit: string | null = null;
  #charged: { key: string; work: WorkRef } | null = null;
  #skip: Skipped[] = [];
  #windowOpen = false;
  #windowTimer: NodeJS.Timeout | null = null;
  readonly #deletions = new Set<NodeJS.Timeout>();

  constructor(o: WriterHostOptions) {
    this.#config = o.config;
    this.#controlPath = o.controlPath;
    this.#repo = o.repo;
    this.#log = o.log;
    this.#entry = o.entry ?? WRITER_ENTRY;
    this.#files = o.files ?? storeFiles;
    this.#onChange = o.onChange ?? (() => {});
    this.#baseBackoff = o.tuning?.writerBackoffMs ?? 5000;
    this.#backoff = this.#baseBackoff;
    this.#paused = !!o.tuning?.pauseWriter;
    // Every account's latest done scan, in one statement; each scan change refreshes its account's.
    for (const row of this.#repo.store.all<{ account_id: string; id: number }>(
      "SELECT account_id, MAX(id) AS id FROM scans WHERE status = 'done' GROUP BY account_id",
    ))
      this.#latestDone.set(row.account_id, row.id);
  }

  // ── What the plane reads ──────────────────────────────────────────────────────────

  /** The writer's last reported state; null until it has said anything. */
  get writerState(): WriterState | null {
    return this.#state;
  }
  /** Whether a writer process is up. */
  get running(): boolean {
    return this.#child !== null;
  }
  /** Down and waiting to be started again. */
  get restarting(): boolean {
    return this.#restartTimer !== null;
  }
  get pending(): number {
    return this.#pending;
  }
  get message(): string | null {
    return this.#message;
  }
  get progress(): Extract<FromWriter, { t: "status" }>["progress"] {
    return this.#progress;
  }
  /** The highest change number whose work the writer has done. */
  get applied(): number {
    return this.#applied;
  }
  /** The number of the last change notified. */
  get notified(): number {
    return this.#notified;
  }
  /** Changes not yet sent: held by pause(), or waiting for a writer. */
  get queued(): number {
    return this.#queued.length;
  }
  get paused(): boolean {
    return this.#paused;
  }
  get rebuildRequested(): boolean {
    return this.#rebuildRequested;
  }
  get placement(): readonly PlacementRow[] {
    return this.#placement;
  }
  /** Whether a placement has arrived since the host started; kept across the writer's restarts. */
  get placementKnown(): boolean {
    return this.#placementKnown;
  }
  /** Whether a full build runs: a first build, a build after a layout change, or one an admin asked for. */
  get fullBuild(): boolean {
    return this.#fullBuild;
  }
  /** Whether the full build under way has projected an account yet. */
  projectedInBuild(accountId: string): boolean {
    return this.#fullBuild && this.#builtNow.has(accountId);
  }
  projectedOf(accountId: string): Projected | undefined {
    return this.#projected.get(accountId);
  }
  latestDone(accountId: string): number | null {
    return this.#latestDone.get(accountId) ?? null;
  }
  get working(): WorkRef | null {
    return this.#working;
  }
  get metrics(): WriterMetrics | null {
    return this.#metrics;
  }
  /** When the metrics arrived (Date.now()); 0 before any did. */
  get metricsAt(): number {
    return this.#metricsAt;
  }
  get lastBuild(): LastBuild | null {
    return this.#lastBuild;
  }
  /** While rebuilding: when the generation queries read froze. */
  get frozenAt(): string | null {
    return this.#frozenAt;
  }
  /** The current generation: current.json's at start on SQLite, then each one the writer switches to. */
  get generation(): number | null {
    return this.#generation;
  }
  get restarts(): number {
    return this.#restarts;
  }
  get lastExit(): string | null {
    return this.#lastExit;
  }
  get pausedUntil(): string | null {
    return this.#pausedUntil;
  }
  get skipped(): readonly Skipped[] {
    return this.#skip;
  }
  /** The writer's process ID, or null while it is down. */
  get pid(): number | null {
    return this.#child?.pid ?? null;
  }

  /** Whether an account's latest done scan isn't fully in the data store: not projected, another scan projected, or its entity pass pending. */
  isBehind(accountId: string): boolean {
    const p = this.#projected.get(accountId);
    // An account the writer hasn't placed yet has no rows: it is behind only once it has a done scan to show.
    if (!p) return this.latestDone(accountId) !== null;
    if (p.entityPending) return true;
    return p.scanId !== this.latestDone(accountId);
  }

  /** Since when an account has been behind: its first scan change not yet in the data store, else when the host started. */
  behindSince(accountId: string): string {
    return this.#behindSince.get(accountId) ?? this.#startedAt;
  }

  // ── Life cycle ───────────────────────────────────────────────────────────────────

  /**
   * SQLite: makes the store's folder, opens the generation current.json names, removes every file it doesn't name,
   * then forks the writer. PostgreSQL forks it at once: the plane calls this after the engine's first start.
   * Throws when the store's folder can't be made or read; the plane is then `failed`.
   */
  start(o: { tempDir: string; storeDir: string | null; engine: QueryEngine | null }): void {
    if (this.#started || this.#stopping) return;
    this.#started = true;
    this.#tempDir = o.tempDir;
    this.#storeDir = o.storeDir;
    this.#engine = o.engine;
    if (this.#config.backend === "sqlite" && o.storeDir) {
      this.#files.ensureStoreDir(o.storeDir);
      const current = this.#files.readCurrent(o.storeDir);
      if (current) {
        this.#generation = current.generation;
        this.#file = current.file;
        this.#engine?.reopen(current.generation, join(o.storeDir, current.file));
      }
      this.#files.removeUnnamed(o.storeDir, current);
    }
    this.#spawn();
  }

  /** Stops the writer: `stop`, then SIGKILL after 5 s. Idempotent. Changes that weren't applied are dropped with the host. */
  stop(): Promise<void> {
    this.#stopPromise ??= this.#doStop();
    return this.#stopPromise;
  }

  async #doStop(): Promise<void> {
    this.#stopping = true;
    if (this.#restartTimer) clearTimeout(this.#restartTimer);
    this.#restartTimer = null;
    this.#closeWindow();
    for (const t of this.#deletions) clearTimeout(t);
    this.#deletions.clear();
    const child = this.#child;
    const exited = this.#exited;
    if (!child || !exited) return;
    this.#send({ t: "stop" });
    if (await within(exited, 5000)) return;
    this.#killedByHost = true;
    try {
      child.kill("SIGKILL");
    } catch {
      // Gone already.
    }
    await within(exited, 1000);
  }

  // ── Changes ──────────────────────────────────────────────────────────────────────

  /** A change from the control store: numbered, then sent, or held while paused or while no writer is up. */
  notify(c: Change): void {
    if (this.#stopping) return;
    if (c.kind === "scan") this.#scanChanged(c.accountId);
    // Work without an account of its own is tried again at the next change of what it is made from: the global tables
    // at a change of accounts, settings, checks or addresses, an entity pass when accounts may have joined or left it.
    // Never at triage, which the global tables aren't made from: an analyst's every edit would cost two writer exits.
    // What an exit was charged to stays charged, so a change made between two exits doesn't keep an item off the list.
    else if (c.kind !== "triage") this.#retry((w) => w.kind === "global" || (c.kind === "accounts" && w.kind === "entity"), { charged: false });
    this.#queued.push({ n: ++this.#notified, change: c });
    if (this.#queued.length > COALESCE_AT) this.#queued = coalesce(this.#queued);
    this.#flush();
    this.#changed();
  }

  /** An admin asked for a full build. Sent again after a restart, until the writer starts one. */
  rebuild(): void {
    if (this.#stopping) return;
    // An admin asking for a build tries everything left out again: a skipped build step would fail it at once.
    this.#retry((w) => !("accountId" in w));
    this.#rebuildRequested = true;
    this.#send({ t: "rebuild" });
    this.#changed();
  }

  /** Tests only: hold changes in the host; false sends what was held, in order. */
  pause(on: boolean): void {
    this.#paused = on;
    this.#flush();
    this.#changed();
  }

  /** Tests only: stop the writer after the next move's step 2, or go on. Remembered across restarts. */
  hold(at: "move" | null): void {
    this.#hold = at;
    this.#send({ t: "hold", at });
  }

  /** Tests only: the writer's clock. Remembered across restarts. */
  clock(now: string | null): void {
    this.#clock = now;
    this.#send({ t: "clock", now });
  }

  /** Tests only: the daily refresh, now. */
  refresh(): void {
    this.#send({ t: "refresh" });
  }

  #scanChanged(accountId: string): void {
    const row = this.#repo.store.get<{ id: number | null }>("SELECT MAX(id) AS id FROM scans WHERE account_id = ? AND status = 'done'", accountId);
    if (row?.id == null) this.#latestDone.delete(accountId);
    else this.#latestDone.set(accountId, row.id);
    if (this.isBehind(accountId) && !this.#behindSince.has(accountId)) this.#behindSince.set(accountId, new Date().toISOString());
    // An item leaves the skip list at its account's next scan, and an entity pass at the next scan of any of its
    // accounts: never until Keelson restarts, which would keep the entity's joined tables as they were for good.
    const entityId = this.#repo.accounts.get(accountId)?.entityId ?? null;
    this.#retry((w) => ("accountId" in w && w.accountId === accountId) || (w.kind === "entity" && w.entityId === entityId));
  }

  /** Takes the items `again` picks off the skip list, and (unless `charged` is false) what an exit charged to one of
   *  them, and tells the writer. */
  #retry(again: (w: WorkRef) => boolean, o: { charged?: boolean } = {}): void {
    const kept = this.#skip.filter((s) => !again(s.work));
    if (kept.length !== this.#skip.length) {
      this.#skip = kept;
      this.#send({ t: "skip", work: kept.map((s) => s.work) });
    }
    if (o.charged !== false && this.#charged && again(this.#charged.work)) this.#charged = null;
  }

  #flush(): void {
    if (this.#paused || !this.#child?.connected) return;
    const sending = this.#queued;
    this.#queued = [];
    for (const item of sending) {
      this.#sent.push(item);
      this.#send({ t: "change", n: item.n, change: item.change });
    }
  }

  #send(msg: ToWriter): void {
    const child = this.#child;
    if (!child?.connected) return;
    try {
      // The callback keeps a failed send from becoming an `error` event: the exit that follows restarts the writer.
      child.send(msg, () => {});
    } catch {
      // The channel closed between the check and the send; the exit handler takes it from here.
    }
  }

  // ── Messages ─────────────────────────────────────────────────────────────────────

  /** A message from the writer. Public so tests can put the host in a state without a writer. */
  handle(msg: FromWriter): void {
    switch (msg.t) {
      case "status": {
        const was = this.#state;
        const building = msg.state === "building" || msg.state === "rebuilding";
        if (!building) this.#fullBuild = false;
        else if (was !== msg.state) {
          // A build without a generation is always full; a rebuild is full when an admin asked for it, else partial.
          this.#fullBuild = msg.state === "building" || this.#rebuildRequested;
          this.#builtNow.clear();
        }
        this.#state = msg.state;
        this.#pending = msg.pending;
        this.#message = msg.message;
        this.#progress = msg.progress;
        if (msg.applied > this.#applied) this.#applied = msg.applied;
        if (this.#sent.length) this.#sent = this.#sent.filter((s) => s.n > this.#applied);
        if (msg.state === "rebuilding") {
          if (was !== "rebuilding" || !this.#frozenAt) this.#frozenAt = new Date().toISOString();
        } else this.#frozenAt = null;
        if (msg.state === "building" || msg.state === "rebuilding") this.#rebuildRequested = false;
        break;
      }
      case "generation":
        this.#rebuildRequested = false;
        this.#switchTo(msg.generation, msg.file);
        break;
      case "building":
        // Only a full build writes a file of its own.
        if (this.#state === "building" || this.#state === "rebuilding") this.#fullBuild = true;
        this.#building(msg.file);
        break;
      case "placement":
        this.#placement = msg.accounts;
        this.#placementKnown = true;
        break;
      case "projected":
        for (const p of msg.accounts) {
          this.#projected.set(p.accountId, p);
          if (this.#fullBuild) this.#builtNow.add(p.accountId);
          if (!this.isBehind(p.accountId)) this.#behindSince.delete(p.accountId);
        }
        break;
      case "working":
        this.#working = msg.work;
        break;
      case "built":
        this.#rebuildRequested = false;
        this.#lastBuild = { startedAt: msg.startedAt, finishedAt: msg.finishedAt, ms: msg.ms, rows: msg.rows, bytes: msg.bytes };
        break;
      case "metrics": {
        const { t: _t, ...metrics } = msg;
        this.#metrics = metrics;
        this.#metricsAt = Date.now();
        break;
      }
      case "want-window":
        void this.#openWindow();
        break;
      case "window-done":
        this.#closeWindow();
        break;
      case "pressure":
        try {
          this.#engine?.stopLongest(msg.reason);
        } catch (e) {
          this.#log(`data pressure stop failed (${e instanceof Error ? e.name : typeof e})`);
        }
        break;
      case "log":
        // The writer's lines are metadata only; they are passed on as they are.
        this.#log(msg.message);
        break;
      case "fatal":
        this.#fatal = msg.error;
        break;
    }
    this.#refChannel();
    this.#changed();
  }

  /** A build finished: name the new generation in current.json, have the engine open it, and remove the old file once nothing reads it. */
  #switchTo(generation: number, file: string | null): void {
    const previous = this.#file;
    this.#generation = generation;
    const dir = this.#storeDir;
    if (this.#config.backend !== "sqlite" || !dir) {
      this.#reopen(generation, null);
      return;
    }
    const name = file ? basename(file) : this.#file;
    if (!name) {
      this.#reopen(generation, null);
      return;
    }
    try {
      const building = file ? null : (this.#files.readCurrent(dir)?.building ?? null);
      this.#files.writeCurrent(dir, { generation, file: name, building });
    } catch (e) {
      // Queries still move to the new file; the next start opens what current.json still names.
      this.#log(`data current.json not written (${e instanceof Error ? e.name : typeof e})`);
      this.#file = name;
      this.#reopen(generation, join(dir, name));
      return;
    }
    this.#file = name;
    // A partial rebuild keeps the file: the engine is told the new generation with the same file (see the interface notes).
    this.#reopen(generation, join(dir, name));
    if (previous && previous !== name) this.#removeLater(previous);
  }

  #reopen(generation: number, file: string | null): void {
    try {
      this.#engine?.reopen(generation, file);
    } catch (e) {
      this.#log(`data reopen failed (${e instanceof Error ? e.name : typeof e})`);
    }
  }

  /**
   * The old generation goes once every query process has reopened. The engine doesn't say when that is, so the
   * file stays for as long as the longest query may run (an export's time) and 5 s more; a start before then removes it.
   */
  #removeLater(name: string): void {
    const dir = this.#storeDir;
    if (!dir) return;
    const timer = setTimeout(() => {
      this.#deletions.delete(timer);
      try {
        const current = this.#files.readCurrent(dir);
        if (current && (current.file === name || current.building === name)) return;
      } catch {
        // An unreadable current.json names nothing; the file still isn't the generation in memory.
      }
      if (this.#file === name) return;
      try {
        for (const suffix of ["", "-wal", "-shm", "-journal"]) rmSync(join(dir, name + suffix), { force: true });
      } catch (e) {
        // A timer's throw would take Keelson down; the next start's removeUnnamed removes the file anyway.
        this.#log(`data old generation not removed (${e instanceof Error ? e.name : typeof e})`);
      }
    }, this.#config.exportTimeoutMs + 5000);
    timer.unref();
    this.#deletions.add(timer);
  }

  /** SQLite: a full build's file, named in current.json beside the current one; every other file goes. */
  #building(file: string): void {
    const dir = this.#storeDir;
    // A first build has no current file for current.json to name (see the interface notes): nothing is written or removed.
    if (this.#config.backend !== "sqlite" || !dir || this.#generation === null || !this.#file) return;
    const next = { generation: this.#generation, file: this.#file, building: basename(file) };
    try {
      this.#files.writeCurrent(dir, next);
      this.#files.removeUnnamed(dir, next);
    } catch (e) {
      this.#log(`data current.json not written (${e instanceof Error ? e.name : typeof e})`);
    }
  }

  /** Queries pause for the writer's long checkpoint (SQLite) or schema swap (PostgreSQL), 2 s at most, and resume within 5 s. */
  async #openWindow(): Promise<void> {
    if (this.#windowOpen) {
      this.#send({ t: "window", granted: true });
      return;
    }
    this.#windowOpen = true;
    let granted = true;
    try {
      await this.#engine?.pause(2000);
    } catch {
      granted = false;
    }
    if (!this.#windowOpen) return;
    this.#send({ t: "window", granted });
    if (!granted) {
      this.#closeWindow();
      return;
    }
    this.#windowTimer = setTimeout(() => this.#closeWindow(), 5000);
    this.#windowTimer.unref();
  }

  #closeWindow(): void {
    if (this.#windowTimer) clearTimeout(this.#windowTimer);
    this.#windowTimer = null;
    if (!this.#windowOpen) return;
    this.#windowOpen = false;
    try {
      this.#engine?.resume();
    } catch {
      // An engine that can't resume reports its own failure.
    }
  }

  // ── The child ────────────────────────────────────────────────────────────────────

  #spawn(): void {
    this.#restartTimer = null;
    this.#pausedUntil = null;
    this.#killedByHost = false;
    this.#fatal = null;
    const tempDir = this.#tempDir!;
    const child = forkChild(this.#entry, { heapMb: this.#config.budget.writerMemoryMb, tempDir, resultPipe: false });
    const output = drainOutput(child);
    this.#child = child;
    this.#spawnedAt = Date.now();
    exitSafetyNet.child(child);
    // Nothing of the child keeps Keelson's process alive on its own: its channel is held only while work is outstanding.
    child.unref();
    // fd 5 is beyond what Node's types list for stdio.
    const reasons = (child.stdio as unknown as unknown[])[5];
    for (const stream of [child.stdout, child.stderr, reasons]) {
      const s = stream as (NodeJS.ReadableStream & { unref?(): void; on(e: string, f: (...a: unknown[]) => void): unknown }) | null | undefined;
      if (!s) continue;
      if (stream === reasons) {
        // The writer's watchdog reports through IPC, not fd 5; anything written there is read and dropped.
        s.on("data", () => {});
        s.on("error", () => {});
      }
      s.unref?.();
    }
    let resolveExit: () => void = () => {};
    this.#exited = new Promise<void>((resolve) => {
      resolveExit = resolve;
    });
    let ended = false;
    const end = (code: number | null, signal: NodeJS.Signals | null): void => {
      if (ended) return;
      ended = true;
      resolveExit();
      let reported = false;
      const report = (): void => {
        if (reported) return;
        reported = true;
        this.#exitedWith(child, output.heapExhausted(), code, signal);
      };
      // stderr may still hold V8's last line: wait for the pipes to close, briefly.
      child.once("close", report);
      setTimeout(report, OUTPUT_GRACE_MS).unref();
    };
    child.once("exit", end);
    child.on("error", () => {
      // A child that couldn't be started never exits.
      if (child.pid === undefined) end(null, null);
    });
    child.on("message", (msg: FromWriter) => {
      if (this.#child === child) this.handle(msg);
    });

    // The vendors' lists as they are now, at every start and restart; a published change resent below ends on these too.
    const published = this.#repo.addresses.publishedLists();
    const init =
      this.#config.backend === "postgres"
        ? ({
            t: "init",
            controlPath: this.#controlPath,
            migrations: MIGRATIONS.length,
            tempDir,
            floorBytes: this.#config.diskFloorBytes,
            skip: this.#skip.map((s) => s.work),
            published,
            backend: "postgres",
            owner: this.#config.owner!,
            rolePrefix: this.#config.rolePrefix!,
            unlogged: this.#config.unlogged,
          } as const)
        : ({
            t: "init",
            controlPath: this.#controlPath,
            migrations: MIGRATIONS.length,
            tempDir,
            floorBytes: this.#config.diskFloorBytes,
            skip: this.#skip.map((s) => s.work),
            published,
            backend: "sqlite",
            storeDir: this.#storeDir ?? join(tempDir, "datastore"),
          } as const);
    this.#send(init);
    if (this.#clock !== undefined) this.#send({ t: "clock", now: this.#clock });
    if (this.#hold) this.#send({ t: "hold", at: this.#hold });
    if (this.#rebuildRequested) this.#send({ t: "rebuild" });
    // Changes the last writer had but hadn't applied, in their order, then what waited for this one.
    for (const item of this.#sent) this.#send({ t: "change", n: item.n, change: item.change });
    this.#flush();
    this.#refChannel();
    this.#changed();
  }

  #exitedWith(child: ChildProcess, heapExhausted: boolean, code: number | null, signal: NodeJS.Signals | null): void {
    exitSafetyNet.forgetChild(child);
    if (this.#child === child) this.#child = null;
    this.#closeWindow();
    const asked = this.#stopping || this.#killedByHost;
    const memory = !asked && (heapExhausted || signal === "SIGKILL");
    const reason = asked ? "stop" : memory ? "memory" : "crash";
    this.#log(`data child exit kind=writer code=${code ?? "none"} signal=${signal ?? "none"} reason=${reason}`);
    const fatal = this.#fatal;
    this.#fatal = null;
    if (this.#stopping) {
      this.#changed();
      return;
    }

    // The last item it announced takes the blame; two exits in a row on one item put it on the skip list.
    const work = this.#working;
    this.#working = null;
    if (work) {
      const key = workKey(work);
      if (this.#charged?.key === key) {
        if (!this.#skip.some((s) => workKey(s.work) === key)) this.#skip.push({ work, cause: memory ? "memory" : "crash" });
        this.#charged = null;
      } else this.#charged = { key, work };
    } else this.#charged = null;

    const at = new Date().toISOString();
    this.#lastExit = memory
      ? `The writer ran out of memory at ${at}. An admin can raise KEELSON_DATA_WRITER_MEMORY (now ${this.#config.budget.writerMemoryMb} MB).`
      : `The writer stopped unexpectedly at ${at} (${fatal ?? (code !== null ? `exit code ${code}` : signal ? `signal ${signal}` : "it couldn't start")}).`;

    // 5 s, doubling to 5 minutes, and from 5 s again after 10 minutes up.
    if (Date.now() - this.#spawnedAt >= RESET_AFTER_MS) this.#backoff = this.#baseBackoff;
    const delay = this.#backoff;
    this.#backoff = Math.min(this.#backoff * 2, BACKOFF_MAX_MS);
    this.#restarts++;
    this.#pausedUntil = new Date(Date.now() + delay).toISOString();
    this.#restartTimer = setTimeout(() => {
      if (this.#stopping) return;
      this.#spawn();
    }, delay);
    this.#restartTimer.unref();
    this.#changed();
  }

  /** The channel keeps Keelson's process alive only while the writer has work from it. */
  #refChannel(): void {
    const channel = this.#child?.channel as { ref?(): void; unref?(): void } | null | undefined;
    if (!channel) return;
    const busy =
      this.#stopping ||
      this.#sent.length > 0 ||
      this.#pending > 0 ||
      this.#state === "building" ||
      this.#state === "rebuilding" ||
      this.#rebuildRequested ||
      this.#windowOpen;
    if (busy) channel.ref?.();
    else channel.unref?.();
  }

  #changed(): void {
    this.#refChannel();
    try {
      this.#onChange();
    } catch (e) {
      this.#log(`data host listener failed (${e instanceof Error ? e.name : typeof e})`);
    }
  }
}
