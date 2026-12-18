// The writer's logic: a queue of work items taken one at a time, highest class
// first, each written through the sink in transactions of at most 50,000 rows, so messages
// are read between steps, a `stop` is handled within a step, and triage, account and
// address changes overtake queued scan work. Builds, partial rebuilds, account
// projections, units, moves, history, entity passes, the reconcile and the daily refresh
// all live here, written once for both sinks; src/data/writer/main.ts wires it to IPC.
// Nothing here writes the control store or contacts a platform.

import { createHash } from "node:crypto";
import { statfsSync } from "node:fs";
import { getHeapStatistics } from "node:v8";
import { computeScore, type ScoredFinding } from "../../core/engine.ts";
import type { CategoryTotals } from "../../core/types.ts";
import type { Coverage } from "../../shared/api.ts";
import { columnsOf, groupHash as catalogGroupHash, TABLES as CATALOG } from "../../shared/data/catalog.ts";
import type { TableDef, TableGroup } from "../../shared/data/types.ts";
import { sortLabels } from "../../shared/known-addresses.ts";
import { PROVIDER_INFO, type ProviderId } from "../../shared/providers.ts";
import { SEVERITY_WEIGHT, type Severity } from "../../shared/severity.ts";
import { DAY_MS, isoDate } from "../../shared/time.ts";
import { dueDate, effectiveStatus, isSettled, type SlaDays, type Triage } from "../../shared/triage.ts";
import type { Change } from "../../store/changes.ts";
import type { Account, Entity } from "../../store/repo.ts";
import type { DoneScan } from "../../store/scans.ts";
import type { FromWriter, PlacementRow, Projected, TableState, ToWriter, WorkRef, WriterState } from "../child/ipc.ts";
import { categoryScore, dateOf } from "../project/core.ts";
import { imageKeyOf } from "../project/images.ts";
import { HISTORY, PROJECTORS } from "../project/index.ts";
import type { DayFinding, EntityProjector, HistoryOps, ProjectorSet, Row, SpanRow, TableOutput, UnitProjector } from "../project/types.ts";
import { appliesTo, entityTables, ownColumns } from "../sqlite/ddl.ts";
import { fileOf } from "../sqlite/store.ts";
import { cellOf, cleanRow, sqliteValue } from "./cells.ts";
import type { ControlBatch, ControlReader } from "./control.ts";
import type { AccountState, KeyTuple, Sink, SinkTx, SqlValue, Stmt } from "./sink.ts";
import { FloorReached } from "./sqlite-sink.ts";
import * as S from "./statements.ts";

/** No transaction writes more rows than this, inserted plus deleted. */
export const TX_ROWS = 50_000;

/** The control store's versions a full build began from, kept in its file (build:from) for a run that resumes it. */
interface BuildFrom {
  triageMax: number;
  addressesVersion: string;
  checksHash: string;
  settingsHash: string;
  today: string;
  /** Each entity's own addresses' version, by entity ID. Absent in a build begun before they were kept: every one is taken as changed. */
  own?: Record<string, string>;
}

function buildFromOf(text: string | undefined): BuildFrom | null {
  if (!text) return null;
  try {
    const v = JSON.parse(text) as Partial<BuildFrom>;
    if (typeof v.triageMax !== "number" || typeof v.addressesVersion !== "string" || typeof v.checksHash !== "string") return null;
    if (typeof v.settingsHash !== "string" || typeof v.today !== "string") return null;
    return v as BuildFrom;
  } catch {
    return null;
  }
}
/** A replacement step deletes at most this many old rows and inserts at most this many new ones. */
const STEP_ROWS = 25_000;
/** Fingerprints per read or statement. */
const CHUNK = 500;
/** triage_events read per step. */
const EVENTS_PER_STEP = 5_000;
const MINUTE = 60_000;
/** Housekeeping: a WAL above the first size gets a RESTART checkpoint in a window, and above the second the plane is told
 *  of `pressure`, as it is when free space comes within NEAR_FLOOR_BYTES of the disk floor. */
const WAL_WINDOW_BYTES = 256 * 1024 * 1024;
const WAL_PRESSURE_BYTES = 2 * 1024 * 1024 * 1024;
const NEAR_FLOOR_BYTES = 1024 * 1024 * 1024;
const GIB = 1024 * 1024 * 1024;
/** A RESTART checkpoint is asked for at most this often, so a WAL that a reader holds doesn't ask the host after every transaction. */
const WINDOW_GAP_MS = 5_000;
/** Status messages while a build or the history fill-in moves on, at most this often. */
const PROGRESS_GAP_MS = 250;

/** The tables the writer keeps itself, beside what the projectors give. */
const HISTORY_TABLES = new Set(["account_days", "finding_spans", "finding_daily"]);
/** finding_spans' key, what the history deletes its spans by. */
const SPAN_KEY = ["fingerprint", "first_day"];
/** Every table the writer writes itself rather than a projector: test/data-projection.test.ts counts them as written. */
export const WRITER_TABLES: ReadonlySet<string> = new Set([
  "scans",
  "scan_categories",
  "resolved_findings",
  "triage_events",
  "table_status",
  ...HISTORY_TABLES,
]);
/** Tables whose rows don't depend on the entity: a move copies them. */
const MOVED_TABLES = ["scans", "scan_categories", "resolved_findings", "triage_events", "account_days", "finding_spans", "finding_daily"];
/** Range tables and the parent whose lets_in they make. */
const RANGE_TABLES: readonly { table: string; parent: string; key: readonly string[] }[] = [
  { table: "finding_ranges", parent: "findings", key: ["fingerprint"] },
  { table: "resource_ranges", parent: "resources", key: ["resource_key"] },
  { table: "address_ranges", parent: "public_addresses", key: ["ip"] },
  { table: "lb_ranges", parent: "load_balancers", key: ["lb_key"] },
  { table: "origin_ranges", parent: "origins", key: ["origin_kind", "name"] },
];
/** triage_events.field, from the control store's change keys. */
const EVENT_FIELD: Record<string, string> = { status: "status", owner: "owner", note: "note", dueDate: "due_date", acceptUntil: "accept_until" };

const REASON = {
  notScanned: "Not scanned yet",
  failed: "Keelson couldn't prepare this account's SQL data. Admins see why in Settings.",
  history: "Keelson is still reading this account's history",
  entityPass: "Keelson couldn't join this entity's accounts",
  notFilled: (platform: ProviderId) => `Keelson doesn't read this on ${PROVIDER_INFO[platform].label} yet`,
  units: (n: number, kind: "image" | "repository") =>
    kind === "image" ? `${n} ${n === 1 ? "image" : "images"} couldn't be prepared for SQL` : `${n} repositories' dependencies couldn't be prepared for SQL`,
  couldntRead: (labels: string[]) => `Couldn't read: ${labels.join(", ")}`,
  skippedChecks: (n: number) => `${n} ${n === 1 ? "check was" : "checks were"} skipped because data couldn't be read`,
};

/** The catalog a writer works from: the real one, or a test's. */
export interface WriterCatalog {
  tables: readonly TableDef[];
  groupHash(g: TableGroup): string;
}

export interface WriterOptions {
  sink: Sink;
  control: ControlReader;
  /** The control store's migration count the main process runs with. */
  migrations: number;
  send(m: FromWriter): void;
  skip?: readonly WorkRef[];
  /** The folder whose disk the floor guards (the store folder); null on PostgreSQL, whose disk isn't Keelson's. */
  diskDir: string | null;
  floorBytes: number;
  catalog?: WriterCatalog;
  projectors?: Required<ProjectorSet>;
  history?: HistoryOps;
  /** Tests only: shorter waits. */
  timing?: Partial<Timing>;
  /** Tests only: the free space of the store's disk, in place of statfs. */
  freeBytes?: () => number | null;
}

interface Timing {
  reconcileMs: number;
  entityDelayMs: number;
  metricsMs: number;
  floorWaitMs: number;
  dayCheckMs: number;
  /** A build that waits for space, or failed, is tried again after this. */
  buildRetryMs: number;
}
const TIMING: Timing = {
  reconcileMs: 10 * MINUTE,
  entityDelayMs: MINUTE,
  metricsMs: 10_000,
  floorWaitMs: MINUTE,
  dayCheckMs: MINUTE,
  buildRetryMs: 5 * MINUTE,
};

type Mode = { kind: "update"; force?: boolean } | { kind: "fresh" } | { kind: "groups"; groups: ReadonlySet<TableGroup> };

/** A projection in progress: its steps, the step about to run, and what its last step reports. */
interface Job {
  accountId: string;
  ref: WorkRef;
  steps: AsyncGenerator<WorkRef, void, void>;
}

/** What one account's projection learnt along the way, for its table_status. */
interface Notes {
  given: Map<string, { state: "partial" | "unknown"; reason: string }>;
  failed: Set<string>;
  skippedUnits: { image: number; repository: number };
  unitStates: Map<string, UnitState>;
}
interface UnitState {
  unknown: number;
  partial: number;
  units: number;
  unknownReason: string | null;
  partialReason: string | null;
}

const newNotes = (): Notes => ({ given: new Map(), failed: new Set(), skippedUnits: { image: 0, repository: 0 }, unitStates: new Map() });
const newUnitState = (): UnitState => ({ unknown: 0, partial: 0, units: 0, unknownReason: null, partialReason: null });

/** Counts one unit in its tables' notes, with what it says of each. */
function countUnit(notes: Notes, tables: readonly string[], outputs: readonly Pick<TableOutput, "table" | "status">[]): void {
  for (const o of outputs) {
    const entry = notes.unitStates.get(o.table) ?? newUnitState();
    if (o.status?.state === "unknown") {
      entry.unknown++;
      entry.unknownReason ??= o.status.reason;
    }
    if (o.status?.state === "partial") {
      entry.partial++;
      entry.partialReason ??= o.status.reason;
    }
    notes.unitStates.set(o.table, entry);
  }
  for (const t of tables) {
    const entry = notes.unitStates.get(t) ?? newUnitState();
    entry.units++;
    notes.unitStates.set(t, entry);
  }
}

/** Thrown between transactions once the writer is asked to stop: the item ends there, and the next start takes it up again. */
class Stopped extends Error {
  constructor() {
    super("The writer is stopping.");
    this.name = "Stopped";
  }
}

/** A build that can't start for lack of space: it waits and is tried again. */
class SpaceShort extends Error {
  readonly needBytes: number;
  readonly freeBytes: number;
  constructor(needBytes: number, freeBytes: number) {
    super("Not enough free space for a build.");
    this.name = "SpaceShort";
    this.needBytes = needBytes;
    this.freeBytes = freeBytes;
  }
}

const NUL = "\u0000";
/** A parameter as both backends can bind it: PostgreSQL's text can't hold U+0000. */
const cleanParam = (v: SqlValue): SqlValue => (typeof v === "string" && v.includes(NUL) ? v.replaceAll(NUL, "") : v);
const cleanParams = (params: readonly SqlValue[]): SqlValue[] => params.map(cleanParam);

/** A transaction whose statements' parameters are cleaned like rows. */
function cleanTx(w: SinkTx): SinkTx {
  return {
    insert: (e, a, t, rows) => w.insert(e, a, t, rows),
    deleteRange: (e, a, t, from, to) => w.deleteRange(e, a, t, from, to),
    deleteIn: (e, a, t, columns, tuples) => w.deleteIn(e, a, t, columns, tuples.map(cleanParams)),
    run: (e, stmt, params) => w.run(e, stmt, cleanParams(params)),
    runMany: (e, stmt, lists) => w.runMany(e, stmt, lists.map(cleanParams)),
    all: <T>(e: number | null, stmt: Stmt, params: readonly SqlValue[]) => w.all<T>(e, stmt, cleanParams(params)),
    putAccount: (a) => w.putAccount(a),
    removeAccount: (a) => w.removeAccount(a),
    putUnits: (a, stamps) => w.putUnits(a, stamps),
    units: (a) => w.units(a),
    setMeta: (values) => w.setMeta(values),
  };
}

const gb = (bytes: number): string => (bytes / GIB).toFixed(1);

/** One of a writer's transactions that is filled in as work arrives and committed before it would pass TX_ROWS. */
class TxBatch {
  readonly #sink: Sink;
  #ops: ((w: SinkTx) => Promise<unknown>)[] = [];
  #rows = 0;
  constructor(sink: Sink) {
    this.#sink = sink;
  }
  async add(rows: number, op: (w: SinkTx) => Promise<unknown>): Promise<void> {
    if (this.#rows + rows > TX_ROWS) await this.flush();
    this.#ops.push(op);
    this.#rows += rows;
  }
  async flush(): Promise<void> {
    if (!this.#ops.length) return;
    const ops = this.#ops;
    this.#ops = [];
    this.#rows = 0;
    await this.#sink.tx(async (w) => {
      for (const op of ops) await op(w);
    });
  }
}

/** Code point order for text (SQLite's BINARY and PostgreSQL's "C" collation): UTF-16 order differs only around surrogates. */
function compareText(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a.charCodeAt(i);
    const y = b.charCodeAt(i);
    if (x === y) continue;
    const fx = x >= 0xe000 ? x - 0x800 : x >= 0xd800 ? x + 0x2000 : x;
    const fy = y >= 0xe000 ? y - 0x800 : y >= 0xd800 ? y + 0x2000 : y;
    return fx - fy;
  }
  return a.length - b.length;
}

/** SQLite's order: NULL, then numbers, then text. */
function compareValue(a: SqlValue | undefined, b: SqlValue | undefined): number {
  if (a === b) return 0;
  if (a === null || a === undefined) return -1;
  if (b === null || b === undefined) return 1;
  const na = typeof a === "number" || typeof a === "bigint" || typeof a === "boolean";
  const nb = typeof b === "number" || typeof b === "bigint" || typeof b === "boolean";
  if (na && nb) {
    const x = typeof a === "boolean" ? Number(a) : a;
    const y = typeof b === "boolean" ? Number(b) : b;
    return x < y ? -1 : x > y ? 1 : 0;
  }
  if (na) return -1;
  if (nb) return 1;
  return compareText(String(a), String(b));
}

export function compareKeys(a: KeyTuple, b: KeyTuple): number {
  for (let i = 0; i < a.length; i++) {
    const c = compareValue(a[i], b[i]);
    if (c) return c;
  }
  return 0;
}

const sha = (text: string): string => createHash("sha256").update(text).digest("hex").slice(0, 32);
const refKey = (r: WorkRef): string => JSON.stringify(r);
const asNumber = (v: unknown): number => (typeof v === "bigint" ? Number(v) : Number(v ?? 0));
const truthy = (v: unknown): boolean => v === true || v === 1 || v === 1n || v === "t";
const errorClass = (e: unknown): string => (e instanceof Error ? e.name || "Error" : typeof e);
const nextDay = (day: string): string => isoDate(Date.parse(`${day}T00:00:00.000Z`) + DAY_MS);

/** The last of the scans that finished before `first`, the day the history window starts: what stood the day before it. */
function scanBefore(scans: readonly { id: number; finished_at: string }[], first: string): { id: number } | null {
  let best: { id: number; at: number } | null = null;
  for (const s of scans) {
    const at = Date.parse(s.finished_at);
    if (!Number.isFinite(at) || isoDate(at) >= first) continue;
    if (!best || at > best.at || (at === best.at && s.id > best.id)) best = { id: s.id, at };
  }
  return best && { id: best.id };
}

/** JSON text of a stored json cell, whichever way the backend returned it. */
function jsonOf(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string") {
    try {
      return JSON.stringify(JSON.parse(v));
    } catch {
      return v;
    }
  }
  return JSON.stringify(v);
}

/** The vendors' lists' part of an addresses version ("|lists:<version>"); null in a version stored before it had one. */
function listsPart(version: string): string | null {
  const at = version.indexOf("|lists:");
  return at < 0 ? null : version.slice(at);
}

/** The meta key that holds the version of an entity's own addresses its ranges were last labelled with. */
const ownKey = (entityId: number | string): string => `own:${entityId}`;

/** An entity projector's hash, by the tables it writes. */
const projectorKey = (p: EntityProjector): string => JSON.stringify([p.tables, Object.keys(p.columns ?? {})]);

/** Whether an entity projector reads the triage of this check. */
function readsTriage(p: EntityProjector, checkId: string): boolean {
  const t = p.alsoReads?.triage;
  return t === true || (typeof t === "function" && t(checkId));
}

type GivenStatus = TableOutput["status"] | null;

/** The worst of what a projector's outputs say of one table: unknown, then partial, then read (null). */
function worst(list: readonly (TableOutput["status"] | undefined)[]): GivenStatus {
  return list.find((x) => x?.state === "unknown") ?? list.find((x) => x?.state === "partial") ?? null;
}

export class Writer {
  readonly #o: WriterOptions;
  readonly #sink: Sink;
  readonly #control: ControlReader;
  readonly #catalog: WriterCatalog;
  readonly #byName: Map<string, TableDef>;
  readonly #projectors: Required<ProjectorSet>;
  readonly #history: HistoryOps;
  readonly #timing: Timing;

  #state: WriterState = "building";
  #message: string | null = null;
  #progress: { done: number; total: number | null; unit: "rows" | "accounts" | "days" } | null = null;
  #generation: number | null = null;
  #meta: Record<string, string> = {};
  #accounts = new Map<string, AccountState>();
  #tableStates = new Map<string, TableState[]>();
  #entityPending = new Set<string>();
  #skip = new Set<string>();
  #received = 0;
  #applied = 0;
  #now: number | null = null;

  // The queue, by class.
  #qAccounts = false;
  #qSettings = false;
  #qChecks = false;
  #qAddresses: Set<number> | null | undefined;
  /** An account's latest scan, or whose account it is, may have changed: the entities' own addresses are compared again. */
  #qOwn = false;
  #qTriage = new Set<string>();
  #heldTriage = new Set<string>();
  #qRefresh = false;
  #qRebuild = false;
  #qProjections = new Set<string>();
  /** Accounts projected again from the same scan: Sonar's, whose labels come with its rows. */
  #qForced = new Set<string>();
  #job: Job | null = null;
  /** Moves whose steps 2 to 6 are still to run, and the one running. */
  #qMoves = new Set<string>();
  #moveJob: Job | null = null;
  /** Entities a moving account went through and may still hold rows in, beside its moving_from (moved again mid-move). */
  #moveVia = new Map<string, number[]>();
  #qEntities = new Map<number, number>();
  /** In the order the fill-in takes them: an account goes on until it is filled. */
  #qHistory = new Set<string>();
  #qMaintenance = false;
  /**
   * Each entity's projectors as of their last run, by projectorKey: the hash ("" after a run that threw, so the next
   * pass runs it again) and the accounts its tables' rows were joined over. In memory, so a start runs every pass once.
   * Of the live generation only: a build's passes neither read nor change it. An entity's entry goes when an account
   * leaves or joins it, since that account's rows went or never were, whatever the accounts look like by the next pass.
   */
  #entityHashes = new Map<number, Map<string, { hash: string; joined: string }>>();
  /** What the entity projectors last said of each account's tables (null: read), which table_status follows. */
  #entityGiven = new Map<string, Map<string, GivenStatus>>();
  /** The build in progress, as steps. */
  #build: { steps: AsyncGenerator<WorkRef, void, void>; ref: WorkRef; full: boolean } | null = null;
  /** A partial rebuild's table_status for its tables, written after the switch. */
  #rebuiltStatus = new Map<string, { states: TableState[]; scanId: number | null; readAt: string | null; written: boolean }>();
  #retry: ReturnType<typeof setTimeout> | null = null;
  #buildKind: "full" | "partial" = "full";
  #buildGroups: readonly TableGroup[] = [];
  #lastWindow = 0;
  #lastProgress = 0;
  /** The history fill-in's progress in days. */
  #historyProgress: { done: number; total: number } | null = null;

  #stopping = false;
  #stopped: Promise<void> | null = null;
  #wake: (() => void) | null = null;
  #hold: "move" | null = null;
  #holdRelease: (() => void) | null = null;
  #timers: ReturnType<typeof setInterval>[] = [];
  #lastPressure = 0;
  #loop: Promise<void> | null = null;
  #running = false;

  constructor(o: WriterOptions) {
    this.#o = o;
    this.#sink = this.#guarded(o.sink);
    this.#control = o.control;
    this.#catalog = o.catalog ?? { tables: CATALOG, groupHash: catalogGroupHash };
    this.#byName = new Map(this.#catalog.tables.map((t) => [t.name, t]));
    this.#projectors = o.projectors ?? PROJECTORS;
    this.#history = o.history ?? HISTORY;
    this.#timing = { ...TIMING, ...o.timing };
    for (const r of o.skip ?? []) this.#skip.add(refKey(r));
  }

  // ── Lifecycle ───────────────────────────────────────────────────────────────────

  /** Opens the store, reports its state, and starts the queue. Returns once the loop runs. */
  async start(): Promise<void> {
    const migrations = this.#read((c) => c.migrations());
    if (migrations !== this.#o.migrations) {
      this.#state = "failed";
      this.#message = "The data store's writer and the control store disagree on the schema. Restart Keelson.";
      this.#status();
      return;
    }
    const opened = await this.#sink.open();
    this.#generation = opened.generation;
    this.#meta = { ...opened.meta };
    this.#accounts = new Map([...opened.accounts].map(([k, v]) => [k, { ...v }]));
    if (opened.generation !== null) {
      for (const st of this.#accounts.values()) this.#tableStates.set(st.accountId, await this.#readTableStates(st));
      // The hash of each entity's last pass was in memory: every pass runs once, and moves a stop cut short go on.
      const now = Date.now();
      for (const st of this.#accounts.values()) {
        if (st.movingFrom !== null) {
          this.#qMoves.add(st.accountId);
          continue;
        }
        this.#entityPending.add(st.accountId);
        if (!this.#qEntities.has(st.entityId)) this.#qEntities.set(st.entityId, now);
      }
      this.#placement();
      this.#send({ t: "projected", accounts: [...this.#accounts.values()].map((st) => this.#projected(st)) });
    }
    if (opened.building) {
      this.#beginFull(opened.building);
    } else if (opened.generation === null) {
      this.#beginFull(null);
    } else {
      const changed = this.#groups().filter((g) => this.#meta[`group:${g}`] !== this.#catalog.groupHash(g));
      this.#state = "ready";
      if (changed.length) this.#beginPartial(changed);
      else this.#reconcile();
    }
    this.#status();
    const unref = (t: ReturnType<typeof setInterval>) => {
      t.unref?.();
      this.#timers.push(t);
    };
    unref(setInterval(() => this.#reconcile(), this.#timing.reconcileMs));
    unref(setInterval(() => void this.#metrics(), this.#timing.metricsMs));
    unref(
      setInterval(() => {
        if (this.#generation !== null && this.#meta.today !== this.#today()) this.#enqueue(() => (this.#qRefresh = true));
      }, this.#timing.dayCheckMs),
    );
    this.#loop = this.#run();
  }

  /** Finishes or rolls back the current step, then stops; the sink and the control store are closed by the caller. */
  stop(): Promise<void> {
    if (this.#stopped) return this.#stopped;
    this.#stopping = true;
    for (const t of this.#timers) clearInterval(t);
    if (this.#retry) clearTimeout(this.#retry);
    this.#holdRelease?.();
    this.#wake?.();
    this.#stopped = (this.#loop ?? Promise.resolve()).catch(() => {});
    return this.#stopped;
  }

  /** A message from the host. */
  receive(m: ToWriter): void {
    switch (m.t) {
      case "change":
        this.#received = Math.max(this.#received, m.n);
        this.#enqueue(() => this.#change(m.change));
        return;
      case "skip":
        this.#skip = new Set(m.work.map(refKey));
        return;
      case "rebuild":
        this.#enqueue(() => (this.#qRebuild = true));
        return;
      case "clock":
        this.#now = m.now === null ? null : Date.parse(m.now);
        return;
      case "refresh":
        this.#enqueue(() => (this.#qRefresh = true));
        return;
      case "hold":
        this.#hold = m.at;
        if (m.at === null) this.#holdRelease?.();
        return;
      case "stop":
        void this.stop();
        return;
      default:
        return;
    }
  }

  /** What the writer reports (tests read it directly). */
  get state(): { state: WriterState; generation: number | null; applied: number; pending: number; running: boolean } {
    return { state: this.#state, generation: this.#generation, applied: this.#applied, pending: this.#pending(), running: this.#running };
  }

  // ── The queue ───────────────────────────────────────────────────────────────────

  #enqueue(fn: () => void): void {
    fn();
    this.#wake?.();
  }

  #change(c: Change): void {
    switch (c.kind) {
      case "scan":
        // An item leaves the skip list at the account's next scan: the host clears it; the writer projects again.
        this.#qProjections.add(c.accountId);
        // A scan can find that the entity's own addresses changed, which labels its other accounts' ranges too.
        this.#qOwn = true;
        return;
      case "triage":
        for (const fp of c.fingerprints) this.#qTriage.add(fp);
        return;
      case "accounts":
        this.#qAccounts = true;
        this.#qOwn = true;
        return;
      case "addresses":
        if (c.entityIds === null || this.#qAddresses === null) this.#qAddresses = null;
        else {
          this.#qAddresses ??= new Set();
          for (const id of c.entityIds) this.#qAddresses.add(id);
        }
        return;
      case "checks":
        this.#qChecks = true;
        return;
      case "settings":
        this.#qSettings = true;
        return;
      case "published":
        // The lists first, so every read from here on labels with them; then every entity is relabelled.
        this.#control.setPublished(c.lists);
        this.#qAddresses = null;
        return;
    }
  }

  #pending(): number {
    return (
      (this.#build ? 1 : 0) +
      (this.#qRebuild ? 1 : 0) +
      (this.#qAccounts ? 1 : 0) +
      (this.#qSettings ? 1 : 0) +
      (this.#qChecks ? 1 : 0) +
      (this.#qAddresses !== undefined ? 1 : 0) +
      (this.#qOwn ? 1 : 0) +
      (this.#qTriage.size ? 1 : 0) +
      (this.#qRefresh ? 1 : 0) +
      (this.#job ? 1 : 0) +
      (this.#moveJob ? 1 : 0) +
      this.#qMoves.size +
      this.#qProjections.size +
      this.#qEntities.size +
      this.#qHistory.size
    );
  }

  /** The next item: a build first, then class 1 to 5. null when there is nothing to do now. */
  #next(): { ref: WorkRef; run: () => Promise<void>; build?: boolean } | null {
    if (this.#build) {
      const b = this.#build;
      return {
        ref: b.ref,
        build: true,
        run: () =>
          this.#step(b, () => {
            if (this.#build === b) this.#build = null;
          }),
      };
    }
    if (this.#state === "failed" || this.#generation === null) return null;
    const global: WorkRef = { kind: "global" };
    if (this.#qRebuild) {
      this.#qRebuild = false;
      return { ref: { kind: "build", entityId: null }, run: async () => this.#beginFull(null) };
    }
    if (this.#qAccounts) {
      this.#qAccounts = false;
      return { ref: global, run: () => this.#applyAccounts() };
    }
    if (this.#qSettings || this.#qChecks) {
      const settings = this.#qSettings;
      this.#qSettings = false;
      this.#qChecks = false;
      return { ref: global, run: () => this.#applySettings(settings) };
    }
    if (this.#qAddresses !== undefined) {
      const ids = this.#qAddresses;
      this.#qAddresses = undefined;
      return { ref: global, run: () => this.#applyAddresses(ids) };
    }
    if (this.#qOwn) {
      this.#qOwn = false;
      return { ref: global, run: () => this.#applyOwn() };
    }
    if (this.#qTriage.size) {
      const fps = [...this.#qTriage];
      this.#qTriage.clear();
      return { ref: global, run: () => this.#applyTriage(fps) };
    }
    // A move's steps are part of its accounts item (class 1), one step at a time.
    if (this.#moveJob) {
      const j = this.#moveJob;
      return { ref: j.ref, run: () => this.#step(j, () => this.#endMove(j)) };
    }
    for (const accountId of this.#qMoves) {
      this.#qMoves.delete(accountId);
      const st = this.#accounts.get(accountId);
      if (!st || st.movingFrom === null) continue;
      const job: Job = { accountId, ref: { kind: "account", accountId }, steps: null as unknown as Job["steps"] };
      job.steps = this.#moveSteps(job);
      this.#moveJob = job;
      return { ref: job.ref, run: () => this.#step(job, () => this.#endMove(job)) };
    }
    if (this.#qRefresh) {
      this.#qRefresh = false;
      return { ref: global, run: () => this.#refresh() };
    }
    if (this.#job) {
      const j = this.#job;
      return { ref: j.ref, run: () => this.#step(j, () => this.#endJob(j)) };
    }
    for (const accountId of this.#qProjections) {
      this.#qProjections.delete(accountId);
      const st = this.#accounts.get(accountId);
      if (!st || st.movingFrom !== null) continue;
      const job: Job = { accountId, ref: { kind: "account", accountId }, steps: null as unknown as Job["steps"] };
      job.steps = this.#projection(job, { kind: "update", force: this.#qForced.delete(accountId) });
      this.#job = job;
      return { ref: job.ref, run: () => this.#step(job, () => this.#endJob(job)) };
    }
    const now = Date.now();
    for (const [entityId, queuedAt] of this.#qEntities) {
      const waiting = [...this.#accounts.values()].some((a) => a.entityId === entityId && this.#qProjections.has(a.accountId));
      if (waiting && now - queuedAt < this.#timing.entityDelayMs) continue;
      this.#qEntities.delete(entityId);
      return { ref: { kind: "entity", entityId }, run: async () => void (await this.#entityPass(entityId)) };
    }
    for (const accountId of this.#qHistory) {
      this.#qHistory.delete(accountId);
      const st = this.#accounts.get(accountId);
      if (!st) continue;
      const day = st.historyDay ? nextDay(st.historyDay) : "first";
      return { ref: { kind: "history", accountId, day }, run: () => this.#fillHistory(accountId) };
    }
    if (this.#qMaintenance) {
      this.#qMaintenance = false;
      return { ref: global, run: () => this.#sink.optimize() };
    }
    return null;
  }

  /** Runs one step of a stepped item: everything up to the generator's next yield. */
  async #step(item: { steps: AsyncGenerator<WorkRef, void, void>; ref: WorkRef }, done: () => void): Promise<void> {
    let r: IteratorResult<WorkRef, void>;
    try {
      r = await item.steps.next();
    } catch (e) {
      done();
      throw e;
    }
    if (r.done) done();
    else item.ref = r.value;
  }

  #endJob(j: Job): void {
    if (this.#job === j) this.#job = null;
    this.#releaseTriage();
  }

  #endMove(j: Job): void {
    if (this.#moveJob === j) this.#moveJob = null;
    this.#releaseTriage();
  }

  /** Triage held while an account's rows were replaced or moved runs now. */
  #releaseTriage(): void {
    if (this.#heldTriage.size) {
      for (const fp of this.#heldTriage) this.#qTriage.add(fp);
      this.#heldTriage.clear();
    }
  }

  async #run(): Promise<void> {
    while (!this.#stopping) {
      if (!(await this.#roomOnDisk())) continue;
      const item = this.#next();
      if (!item) {
        this.#settle();
        await new Promise<void>((resolve) => {
          this.#wake = resolve;
          const t = setTimeout(resolve, this.#timing.entityDelayMs);
          t.unref?.();
        });
        this.#wake = null;
        continue;
      }
      this.#send({ t: "working", work: item.ref });
      this.#running = true;
      try {
        await item.run();
      } catch (e) {
        if (e instanceof Stopped) {
          this.#running = false;
          break;
        }
        this.#log("error", `data writer item=${item.ref.kind} failed error=${errorClass(e)}`);
        if (item.build) await this.#buildFailed(e);
      }
      await this.#afterItem();
      this.#running = false;
      this.#settle();
      // Messages (stop, triage, moves) are read between items.
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
  }

  /** applied and the status, after each item. */
  #settle(): void {
    if (this.#pending() === 0) {
      if (this.#applied !== this.#received) this.#send({ t: "working", work: null });
      this.#applied = this.#received;
    }
    this.#status();
  }

  /** A full build writes its own file, which nobody reads; anything else, a partial rebuild too, writes the live WAL. */
  async #afterItem(): Promise<void> {
    if (this.#build?.full || this.#stopping) return;
    try {
      await this.#sink.checkpoint("passive");
    } catch (e) {
      this.#log("warn", `data writer checkpoint failed error=${errorClass(e)}`);
    }
    await this.#walCheck();
  }

  /** The WAL's size: above 256 MB a RESTART checkpoint in a window, above 2 GB `pressure`. */
  async #walCheck(): Promise<void> {
    try {
      const { walBytes } = await this.#sink.sizes();
      if (walBytes === null) return;
      if (walBytes > WAL_PRESSURE_BYTES) this.#pressure("wal");
      if (walBytes > WAL_WINDOW_BYTES && Date.now() - this.#lastWindow >= WINDOW_GAP_MS) {
        this.#lastWindow = Date.now();
        await this.#sink.checkpoint("restart");
      }
    } catch (e) {
      this.#log("warn", `data writer checkpoint failed error=${errorClass(e)}`);
    }
  }

  /**
   * After every transaction: messages are read (a stop, a hold, a window, triage), a stop ends the item, the
   * floor is checked (a build stops at it; anything else waits for room), and the WAL is kept in check.
   */
  async #afterTx(): Promise<void> {
    await new Promise<void>((resolve) => setImmediate(resolve));
    if (this.#stopping) throw new Stopped();
    const free = this.#freeBytes();
    if (free !== null) {
      if (free < this.#o.floorBytes + NEAR_FLOOR_BYTES) this.#pressure("disk");
      if (free < this.#o.floorBytes) {
        if (this.#build) throw new FloorReached();
        while (!(await this.#roomOnDisk())) if (this.#stopping) throw new Stopped();
      }
    }
    if (!this.#build?.full) await this.#walCheck();
  }

  /** The sink as the writer uses it: every transaction's parameters cleaned, and #afterTx after each. */
  #guarded(inner: Sink): Sink {
    return {
      get backend() {
        return inner.backend;
      },
      open: () => inner.open(),
      tx: async <T>(fn: (w: SinkTx) => Promise<T>): Promise<T> => {
        const out = await inner.tx((w) => fn(cleanTx(w)));
        await this.#afterTx();
        return out;
      },
      all: <T>(e: number | null, stmt: Stmt, params: readonly SqlValue[]) => inner.all<T>(e, stmt, cleanParams(params)),
      ensureTables: (e, logical) => inner.ensureTables(e, logical),
      dropTables: (e, logical) => inner.dropTables(e, logical),
      beginBuild: (b) => inner.beginBuild(b),
      finishBuild: (meta) => inner.finishBuild(meta),
      abandonBuild: () => inner.abandonBuild(),
      checkpoint: (mode) => inner.checkpoint(mode),
      optimize: () => inner.optimize(),
      sizes: () => inner.sizes(),
      close: () => inner.close(),
    };
  }

  /** The disk floor: below it nothing is written until there is room; near it, the plane is told. */
  async #roomOnDisk(): Promise<boolean> {
    const free = this.#freeBytes();
    if (free === null) return true;
    if (free < this.#o.floorBytes + NEAR_FLOOR_BYTES) this.#pressure("disk");
    if (free >= this.#o.floorBytes) {
      if (this.#message?.startsWith("The disk")) {
        this.#message = null;
        this.#status();
      }
      return true;
    }
    this.#message = `The disk that holds Keelson's SQL data has less than ${Math.round(this.#o.floorBytes / 1024 / 1024)} MB free. Updates wait until there is room.`;
    this.#status();
    await new Promise<void>((resolve) => {
      this.#wake = resolve;
      if (this.#stopping) resolve();
      const t = setTimeout(resolve, this.#timing.floorWaitMs);
      t.unref?.();
    });
    this.#wake = null;
    return false;
  }

  #freeBytes(): number | null {
    if (this.#o.freeBytes) return this.#o.freeBytes();
    if (!this.#o.diskDir) return null;
    try {
      const s = statfsSync(this.#o.diskDir);
      return Number(s.bavail) * Number(s.bsize);
    } catch {
      return null;
    }
  }

  #pressure(reason: "wal" | "disk"): void {
    const now = Date.now();
    if (now - this.#lastPressure < MINUTE) return;
    this.#lastPressure = now;
    this.#send({ t: "pressure", reason });
  }

  async #metrics(): Promise<void> {
    try {
      const { dataBytes, walBytes } = await this.#sink.sizes();
      const mem = process.memoryUsage();
      this.#send({
        t: "metrics",
        rssBytes: mem.rss,
        heapUsedBytes: mem.heapUsed,
        heapLimitBytes: getHeapStatistics().heap_size_limit,
        dataBytes,
        walBytes,
        freeBytes: this.#freeBytes() ?? 0,
      });
    } catch {
      // A metric missed is sent again in 10 s.
    }
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────────

  #send(m: FromWriter): void {
    this.#o.send(m);
  }

  #log(level: "info" | "warn" | "error", message: string): void {
    this.#send({ t: "log", level, message });
  }

  #status(): void {
    this.#send({
      t: "status",
      state: this.#state,
      pending: this.#pending(),
      message: this.#message,
      applied: this.#applied,
      progress: this.#progress,
    });
  }

  #placement(): void {
    this.#send({
      t: "placement",
      accounts: [...this.#accounts.values()].map(
        (a): PlacementRow => ({ accountId: a.accountId, entityId: a.entityId, platform: a.platform, movingFrom: a.movingFrom }),
      ),
    });
  }

  #projected(st: AccountState): Projected {
    return {
      accountId: st.accountId,
      scanId: st.scanId,
      seq: st.seq,
      projectedAt: st.projectedAt,
      entityPending: this.#entityPending.has(st.accountId),
      tables: this.#tableStates.get(st.accountId) ?? [],
    };
  }

  #clock(): number {
    return this.#now ?? Date.now();
  }

  #today(): string {
    return isoDate(this.#clock());
  }

  #read<T>(fn: (c: ControlBatch) => T): T {
    return this.#control.batch(fn);
  }

  #table(name: string): TableDef | undefined {
    return this.#byName.get(name);
  }

  #groups(): TableGroup[] {
    return [...new Set(this.#catalog.tables.map((t) => t.group))];
  }

  /** The account tables that apply to a platform. */
  #accountTables(platform: ProviderId): TableDef[] {
    return this.#catalog.tables.filter((t) => t.scope === "account" && appliesTo(t, platform));
  }

  /** Whether an account table exists for an account here (in the catalog, and applying to its platform). */
  #applies(name: string, platform: ProviderId): boolean {
    const t = this.#table(name);
    return !!t && t.scope === "account" && appliesTo(t, platform);
  }

  #entityNeeds(entityId: number): string[] {
    const platforms = new Set(
      [...this.#accounts.values()]
        .filter((a) => a.entityId === entityId || a.movingFrom === entityId || this.#moveVia.get(a.accountId)?.includes(entityId))
        .map((a) => a.platform),
    );
    return entityTables(this.#catalog.tables, platforms).map((t) => t.name);
  }

  /** Makes the tables an entity needs and drops those it doesn't any more. */
  async #fitTables(entityId: number): Promise<void> {
    const needs = this.#entityNeeds(entityId);
    await this.#sink.ensureTables(entityId, needs);
    const keep = new Set(needs);
    const drop = this.#catalog.tables.filter((t) => t.scope !== "global" && !keep.has(t.name)).map((t) => t.name);
    if (drop.length) await this.#sink.dropTables(entityId, drop);
  }

  /** The key of a row as the sink stores it, for sorting and step bounds. */
  #keyOf(t: TableDef, row: Row): SqlValue[] {
    const columns = columnsOf(t);
    return t.key.map((k) => {
      const c = columns.find((x) => x.name === k);
      if (!c) throw new Error(`${t.name} has no key column ${k}.`);
      return sqliteValue(row[k] ?? null, c, t.name);
    });
  }

  /** Rows cleaned, sorted by key, without duplicate keys (a projector's mistake is logged, not written twice). */
  #prepareRows(t: TableDef, rows: Iterable<Row>): { rows: Row[]; keys: SqlValue[][] } {
    if (!t.key.length) {
      const all = [...rows].map((r) => cleanRow(r, t));
      return { rows: all, keys: all.map(() => []) };
    }
    const items: { row: Row; key: SqlValue[] }[] = [];
    for (const r of rows) {
      const row = cleanRow(r, t);
      items.push({ row, key: this.#keyOf(t, row) });
    }
    items.sort((a, b) => compareKeys(a.key, b.key));
    const out: { row: Row; key: SqlValue[] }[] = [];
    for (const it of items) if (!out.length || compareKeys(out[out.length - 1].key, it.key) !== 0) out.push(it);
    if (out.length < items.length) this.#log("warn", `data writer table=${t.name} duplicates=${items.length - out.length}`);
    return { rows: out.map((x) => x.row), keys: out.map((x) => x.key) };
  }

  async #count(entityId: number, accountId: string, t: TableDef): Promise<number> {
    const r = await this.#sink.all<{ n: unknown }>(entityId, S.countRows(t), [accountId]);
    return asNumber(r[0]?.n);
  }

  /** The key of the `offset`-th row after a key (or from the start), or null when there are fewer rows. */
  async #keyAt(
    entityId: number,
    accountId: string,
    t: TableDef,
    after: KeyTuple | null,
    offset: number,
    unit?: { column: string; value: string },
  ): Promise<SqlValue[] | null> {
    const params: SqlValue[] = [accountId];
    if (unit) params.push(unit.value);
    if (after) params.push(...after);
    params.push(offset);
    const rows = await this.#sink.all<Record<string, unknown>>(entityId, S.keyAt(t, { after: !!after, unit: unit?.column ?? null }), params);
    if (!rows.length) return null;
    return t.key.map((k) => rows[0][k] as SqlValue);
  }

  /**
   * Replaces one account's rows of a table: delete the old and insert the new, in steps of at most 25,000 old and
   * 25,000 new rows, each step one transaction over one key range. A small table joins the batch's transaction.
   */
  async #replace(batch: TxBatch, entityId: number, accountId: string, t: TableDef, input: Iterable<Row>): Promise<number> {
    const { rows, keys } = this.#prepareRows(t, input);
    const old = await this.#count(entityId, accountId, t);
    if (old + rows.length <= TX_ROWS) {
      await batch.add(old + rows.length, async (w) => {
        if (old) await w.deleteRange(entityId, accountId, t.name, null, null);
        if (rows.length) await w.insert(entityId, accountId, t.name, rows);
      });
      return rows.length;
    }
    await batch.flush();
    if (!t.key.length) {
      await this.#clear(entityId, accountId, t);
      for (let i = 0; i < rows.length; i += TX_ROWS) {
        const part = rows.slice(i, i + TX_ROWS);
        await this.#sink.tx((w) => w.insert(entityId, accountId, t.name, part));
      }
      return rows.length;
    }
    let from: SqlValue[] | null = null;
    let i = 0;
    for (;;) {
      const chunkEnd = Math.min(i + STEP_ROWS, rows.length);
      const newBound = chunkEnd < rows.length ? keys[chunkEnd - 1] : null;
      const oldBound = await this.#keyAt(entityId, accountId, t, from, STEP_ROWS - 1);
      let to: SqlValue[] | null = newBound;
      if (oldBound && (!to || compareKeys(oldBound, to) < 0)) to = oldBound;
      let j = i;
      while (j < rows.length && (!to || compareKeys(keys[j], to) <= 0)) j++;
      const chunk = rows.slice(i, j);
      const lower: SqlValue[] | null = from;
      await this.#sink.tx(async (w) => {
        await w.deleteRange(entityId, accountId, t.name, lower, to);
        if (chunk.length) await w.insert(entityId, accountId, t.name, chunk);
      });
      i = j;
      if (!to) break;
      from = to;
    }
    return rows.length;
  }

  /** Deletes all of an account's rows of a table, in steps (a removal or a move). */
  async #clear(entityId: number, accountId: string, t: TableDef): Promise<void> {
    let from: SqlValue[] | null = null;
    for (;;) {
      const bound: SqlValue[] | null = t.key.length ? await this.#keyAt(entityId, accountId, t, from, TX_ROWS - 1) : null;
      const lower: SqlValue[] | null = from;
      await this.#sink.tx(async (w) => w.deleteRange(entityId, accountId, t.name, lower, bound));
      if (!bound) return;
      from = bound;
    }
  }

  // ── Builds ──────────────────────────────────────────────────────────────────────

  /** What a build makes stale goes: a projection or a move under way is taken up again after the switch. */
  #dropJobs(full: boolean): void {
    if (this.#job) {
      this.#qProjections.add(this.#job.accountId);
      this.#job = null;
    }
    if (this.#moveJob) {
      if (!full) this.#qMoves.add(this.#moveJob.accountId);
      this.#moveJob = null;
    }
    // A full build places every account from the control store: no move is left to finish.
    if (full) {
      this.#qMoves.clear();
      this.#moveVia.clear();
    }
    this.#releaseTriage();
  }

  #beginFull(resume: { generation: number; done: number[] } | null): void {
    this.#cancelRetry();
    this.#dropJobs(true);
    this.#state = this.#generation === null ? "building" : "rebuilding";
    this.#message = null;
    this.#buildKind = "full";
    this.#buildGroups = [];
    const steps = this.#fullBuild(resume);
    this.#build = { steps, ref: { kind: "build", entityId: null }, full: true };
    this.#wake?.();
  }

  #beginPartial(groups: TableGroup[]): void {
    this.#cancelRetry();
    this.#dropJobs(false);
    this.#state = "rebuilding";
    this.#message = null;
    this.#buildKind = "partial";
    const steps = this.#partialBuild(groups);
    this.#build = { steps, ref: { kind: "build", entityId: null }, full: false };
    this.#wake?.();
  }

  /** The groups whose shape differs from the generation's. */
  #changedGroups(): TableGroup[] {
    return this.#groups().filter((g) => this.#meta[`group:${g}`] !== this.#catalog.groupHash(g));
  }

  #cancelRetry(): void {
    if (this.#retry) clearTimeout(this.#retry);
    this.#retry = null;
  }

  /** A build that waits for space, or failed, is tried again in 5 minutes. */
  #retryLater(kind: "full" | "partial"): void {
    this.#cancelRetry();
    if (this.#stopping) return;
    const t = setTimeout(() => {
      this.#retry = null;
      if (this.#stopping || this.#build) return;
      this.#enqueue(() => {
        if (kind === "full" || this.#generation === null) return this.#beginFull(null);
        const changed = this.#changedGroups();
        if (changed.length) this.#beginPartial(changed);
        else {
          this.#message = null;
          this.#status();
        }
      });
    }, this.#timing.buildRetryMs);
    t.unref?.();
    this.#retry = t;
  }

  /** The free space a build needs: 1.2 × the generation (or the rebuilt groups' share of it, by rows) plus 2 GiB, or 5 GiB for a first build. */
  async #spaceNeeded(kind: "full" | "partial", groups: readonly TableGroup[]): Promise<number> {
    if (kind === "full" && this.#generation === null) return 5 * GIB;
    const { dataBytes } = await this.#sink.sizes().catch(() => ({ dataBytes: 0 }));
    if (kind === "full") return 1.2 * dataBytes + 2 * GIB;
    const rebuilt = new Set(this.#catalog.tables.filter((t) => groups.includes(t.group)).map((t) => t.name));
    let all = 0;
    let mine = 0;
    for (const [k, v] of Object.entries(this.#meta)) {
      if (!k.startsWith("rows:")) continue;
      const n = Number(v) || 0;
      all += n;
      if (rebuilt.has(k.slice("rows:".length))) mine += n;
    }
    const share = all > 0 ? mine / all : 1;
    return 1.2 * share * dataBytes + 2 * GIB;
  }

  async #checkSpace(kind: "full" | "partial", groups: readonly TableGroup[]): Promise<void> {
    const free = this.#freeBytes();
    if (free === null) return;
    const need = await this.#spaceNeeded(kind, groups);
    if (free < need) throw new SpaceShort(need, free);
  }

  #spaceMessage(need: number, free: number): string {
    return `Rebuilding the SQL data needs about ${gb(need)} GB free on ${this.#o.diskDir ?? "the data store's disk"}; ${gb(free)} GB are free.`;
  }

  async #buildFailed(e: unknown): Promise<void> {
    const kind = this.#buildKind;
    const groups = this.#buildGroups;
    this.#build = null;
    try {
      await this.#sink.abandonBuild();
    } catch {
      // The next build starts over.
    }
    this.#progress = null;
    this.#rebuiltStatus.clear();
    if (e instanceof BuildSkipped) {
      // A build step that stopped the writer twice fails the build until the host takes it off the skip list: an admin
      // asking for a rebuild, or a restart of Keelson.
      this.#state = this.#generation === null ? "failed" : "ready";
      this.#message =
        this.#generation === null
          ? `Keelson couldn't build its SQL data (${errorClass(e)}). Admins see why in the log.`
          : `Keelson couldn't rebuild its SQL data (${errorClass(e)}). It keeps answering from the previous build.`;
      return;
    }
    if (e instanceof SpaceShort) this.#message = this.#spaceMessage(e.needBytes, e.freeBytes);
    else if (e instanceof FloorReached) this.#message = this.#spaceMessage(await this.#spaceNeeded(kind, groups), this.#freeBytes() ?? 0);
    else if (this.#generation === null) this.#message = `Keelson couldn't build its SQL data (${errorClass(e)}). Admins see why in the log.`;
    else this.#message = `Keelson couldn't rebuild its SQL data (${errorClass(e)}). It keeps answering from the previous build.`;
    this.#state = this.#generation === null ? "failed" : "ready";
    this.#retryLater(kind);
    // Without a build the generation goes on: a reconcile catches up what queued meanwhile.
    if (this.#generation !== null) this.#reconcile();
  }

  #skipped(ref: WorkRef): boolean {
    return this.#skip.has(refKey(ref));
  }

  /** A build's progress: rows when the previous generation counted them, else accounts. */
  #reportBuild(counts: ReadonlyMap<string, number>, accounts: number, force = false): void {
    if (!this.#progress) return;
    const done = this.#progress.unit === "rows" ? [...counts.values()].reduce((a, b) => a + b, 0) : accounts;
    const total = this.#progress.total === null ? null : Math.max(this.#progress.total, done);
    this.#progress = { ...this.#progress, done, total };
    if (force || Date.now() - this.#lastProgress >= PROGRESS_GAP_MS) {
      this.#lastProgress = Date.now();
      this.#status();
    }
  }

  /** Accounts whose history isn't filled go to the fill-in, newest first. */
  #queueHistory(): void {
    if (!this.#table("account_days")) return;
    const waiting = [...this.#accounts.values()]
      .filter((st) => st.scanId !== null && !st.historyFilled && st.movingFrom === null && !this.#qHistory.has(st.accountId))
      .sort((a, b) => (b.scanId ?? 0) - (a.scanId ?? 0));
    for (const st of waiting) this.#qHistory.add(st.accountId);
  }

  /** A full build into a new generation, resumable by entity; the queue waits meanwhile. */
  async *#fullBuild(resume: { generation: number; done: number[] } | null): AsyncGenerator<WorkRef, void, void> {
    const startedAt = new Date();
    const generation = resume?.generation ?? Math.max(this.#generation ?? 0, Number(this.#meta.generation ?? 0) || 0) + 1;
    const done = new Set<number>(resume?.done ?? []);
    const previousRows = Object.entries(this.#meta)
      .filter(([k]) => k.startsWith("rows:"))
      .reduce((n, [, v]) => n + (Number(v) || 0), 0);
    const ctl = this.#read((c) => ({
      entities: c.entities(),
      accounts: c.accounts(),
      triageMax: c.triageMax(),
      addressesVersion: c.addressesVersion(),
      own: Object.fromEntries(c.entities().map((e) => [String(e.id), c.ownVersion(e.id)])),
      overrides: c.overrides(),
      settings: c.settings(),
    }));
    const counts = new Map<string, number>();
    let accountsDone = 0;
    this.#progress = previousRows ? { done: 0, total: previousRows, unit: "rows" } : { done: 0, total: ctl.accounts.length, unit: "accounts" };
    this.#status();
    const ref0: WorkRef = { kind: "build", entityId: null };
    yield ref0;
    if (this.#skipped(ref0)) throw new BuildSkipped();
    // A resumed build already holds its space; a new one needs room for all of it first.
    if (!resume) await this.#checkSpace("full", []);
    await this.#sink.beginBuild({ full: true, groups: this.#groups(), generation });
    // The build's own placement: what the new generation holds (a resumed file that failed its check starts empty).
    const live = this.#accounts;
    this.#accounts = resume ? await this.#buildAccounts() : new Map();
    if (resume) {
      const still = new Set((await this.#sink.all<{ key: string }>(null, S.BUILD_DONE, [])).map((r) => Number(r.key.slice("build:done:".length))));
      for (const id of [...done]) if (!still.has(id)) done.delete(id);
      // The rows the finished entities wrote, so the new generation's counts are whole.
      for (const r of await this.#sink.all<{ key: string; value: string }>(null, S.BUILD_ROWS, []))
        counts.set(r.key.slice("build:rows:".length), Number(r.value) || 0);
    }
    // What the generation is stamped with is what its oldest part was made from: the entities a stopped run finished
    // read the control store as it was then, so the reconcile after the switch must catch up from there, not from now.
    const now: BuildFrom = {
      triageMax: ctl.triageMax,
      addressesVersion: ctl.addressesVersion,
      checksHash: sha(JSON.stringify(ctl.overrides)),
      settingsHash: sha(JSON.stringify(ctl.settings)),
      today: this.#today(),
      own: ctl.own,
    };
    let from = now;
    if (done.size) {
      const kept = (await this.#sink.all<{ value: string }>(null, S.BUILD_FROM, []))[0]?.value;
      // Without it nothing is known of what the finished part read: every version is taken as changed.
      from = buildFromOf(kept) ?? { triageMax: 0, addressesVersion: "", checksHash: "", settingsHash: "", today: "" };
    } else await this.#sink.tx((w) => w.setMeta({ "build:from": JSON.stringify(now) }));
    try {
      if (!done.has(0)) {
        await this.#sink.ensureTables(
          0,
          this.#catalog.tables.map((t) => t.name),
        );
        await this.#writeGlobals({ global: true, entities: new Set(), tables: "all", counts });
        await this.#sink.tx((w) => w.setMeta({ "build:done:0": "1", ...this.#buildRows(counts) }));
        this.#reportBuild(counts, accountsDone);
      }
      const ordered = [...ctl.entities].sort((a, b) => a.position - b.position || a.id - b.id);
      for (const entity of ordered) {
        const accounts = ctl.accounts.filter((a) => a.entityId === entity.id).sort((a, b) => a.position - b.position);
        if (done.has(entity.id)) {
          accountsDone += accounts.length;
          this.#reportBuild(counts, accountsDone);
          continue;
        }
        const ref: WorkRef = { kind: "build", entityId: entity.id };
        yield ref;
        if (this.#skipped(ref)) throw new BuildSkipped();
        // A build stopped in the middle of this entity left part of it: it starts again from nothing.
        for (const a of [...this.#accounts.values()].filter((x) => x.entityId === entity.id)) {
          await this.#sink.tx((w) => w.removeAccount(a.accountId));
          this.#accounts.delete(a.accountId);
        }
        await this.#sink.dropTables(
          entity.id,
          this.#catalog.tables.filter((t) => t.scope !== "global").map((t) => t.name),
        );
        const now = new Date(this.#clock()).toISOString();
        for (const a of accounts)
          this.#accounts.set(a.id, {
            accountId: a.id,
            entityId: entity.id,
            platform: a.provider,
            movingFrom: null,
            scanId: null,
            seq: 0,
            projectedAt: now,
            historyDay: null,
            historyScanId: null,
            historyFilled: false,
          });
        await this.#sink.ensureTables(entity.id, this.#entityNeeds(entity.id));
        await this.#sink.tx(async (w) => {
          for (const a of accounts) await w.putAccount(this.#accounts.get(a.id) as AccountState);
        });
        await this.#writeGlobals({ global: false, entities: new Set([entity.id]), tables: "all", counts });
        for (const a of accounts) {
          const job: Job = { accountId: a.id, ref: { kind: "account", accountId: a.id }, steps: null as unknown as Job["steps"] };
          // Each step of the account is a step of the build, so messages are read between them.
          for await (const step of this.#projection(job, { kind: "fresh" }, counts)) {
            yield step;
            this.#reportBuild(counts, accountsDone);
          }
          accountsDone++;
          this.#reportBuild(counts, accountsDone);
        }
        yield { kind: "entity", entityId: entity.id };
        await this.#entityPass(entity.id, { counts });
        // Secondary indexes after the entity's rows are in.
        await this.#sink.ensureTables(entity.id, this.#entityNeeds(entity.id));
        await this.#sink.tx((w) => w.setMeta({ [`build:done:${entity.id}`]: "1", ...this.#buildRows(counts) }));
        this.#reportBuild(counts, accountsDone, true);
      }
      // Moves, removals and new accounts that arrived during the build go into the new generation.
      yield { kind: "build", entityId: null };
      await this.#applyAccounts({ building: true });
      const meta: Record<string, string> = {
        triage_watermark: String(from.triageMax),
        addresses_version: from.addressesVersion,
        checks_hash: from.checksHash,
        settings_hash: from.settingsHash,
        accounts_hash: this.#accountsHash(ctl.entities, ctl.accounts),
        today: from.today,
      };
      for (const [id, version] of Object.entries(from.own ?? {})) meta[ownKey(id)] = version;
      for (const g of this.#groups()) meta[`group:${g}`] = this.#catalog.groupHash(g);
      for (const [t, n] of counts) meta[`rows:${t}`] = String(n);
      meta.built_at = new Date().toISOString();
      await this.#sink.finishBuild(meta);
      this.#generation = generation;
      this.#meta = { ...meta, generation: String(generation) };
      this.#build = null;
      this.#state = "ready";
      this.#message = null;
      this.#progress = null;
      this.#send({ t: "generation", generation, file: this.#sink.backend === "sqlite" ? fileOf(generation) : null });
      const sizes = await this.#sink.sizes().catch(() => ({ dataBytes: 0, walBytes: null }));
      const finishedAt = new Date();
      const rows = [...counts.values()].reduce((a, b) => a + b, 0);
      this.#send({
        t: "built",
        startedAt: startedAt.toISOString(),
        finishedAt: finishedAt.toISOString(),
        ms: finishedAt.getTime() - startedAt.getTime(),
        rows,
        bytes: sizes.dataBytes,
      });
      this.#log("info", `data build rows=${rows} ms=${finishedAt.getTime() - startedAt.getTime()}`);
      this.#placement();
      this.#send({ t: "projected", accounts: [...this.#accounts.values()].map((st) => this.#projected(st)) });
      this.#queueHistory();
      this.#qMaintenance = true;
      this.#entityHashes.clear();
      this.#reconcile();
    } catch (e) {
      if (!this.#stopping) this.#accounts = live;
      throw e;
    } finally {
      if (this.#stopping && this.#generation !== generation) this.#accounts = live;
    }
  }

  /** build:rows:<table>, kept with each finished entity so a resumed build counts every row. */
  #buildRows(counts: ReadonlyMap<string, number>): Record<string, string> {
    return Object.fromEntries([...counts].map(([t, n]) => [`build:rows:${t}`, String(n)]));
  }

  /** The placement a resumed build's file holds: the build is the sink's target while it runs. */
  async #buildAccounts(): Promise<Map<string, AccountState>> {
    const rows = await this.#sink.all<Record<string, unknown>>(null, S.BUILD_ACCOUNTS, []);
    return new Map(
      rows.map((r): [string, AccountState] => [
        String(r.account_id),
        {
          accountId: String(r.account_id),
          entityId: asNumber(r.entity_id),
          platform: String(r.platform) as ProviderId,
          movingFrom: r.moving_from === null || r.moving_from === undefined ? null : asNumber(r.moving_from),
          scanId: r.scan_id === null || r.scan_id === undefined ? null : asNumber(r.scan_id),
          seq: asNumber(r.seq),
          projectedAt: String(r.projected_at),
          historyDay: r.history_day === null || r.history_day === undefined ? null : String(r.history_day).slice(0, 10),
          historyScanId: r.history_scan_id === null || r.history_scan_id === undefined ? null : asNumber(r.history_scan_id),
          historyFilled: truthy(r.history_filled),
        },
      ]),
    );
  }

  /** A partial rebuild: new physical tables for the changed groups, filled from each account's projected scan. */
  async *#partialBuild(groups: TableGroup[]): AsyncGenerator<WorkRef, void, void> {
    const startedAt = new Date();
    const set = new Set(groups);
    this.#buildGroups = groups;
    const generation = (this.#generation ?? 0) + 1;
    const names = this.#catalog.tables.filter((t) => set.has(t.group)).map((t) => t.name);
    const counts = new Map<string, number>();
    let accountsDone = 0;
    // Progress in the rebuilt tables' rows, as the generation counted them; accounts when it didn't.
    const previousRows = names.reduce((n, name) => n + (Number(this.#meta[`rows:${name}`]) || 0), 0);
    this.#progress = previousRows ? { done: 0, total: previousRows, unit: "rows" } : { done: 0, total: this.#accounts.size, unit: "accounts" };
    this.#rebuiltStatus.clear();
    const ref0: WorkRef = { kind: "build", entityId: null };
    yield ref0;
    if (this.#skipped(ref0)) throw new BuildSkipped();
    await this.#checkSpace("partial", groups);
    await this.#sink.beginBuild({ full: false, groups, generation });
    await this.#sink.ensureTables(0, names);
    await this.#writeGlobals({ global: true, entities: new Set(), tables: new Set(names), counts });
    const entities = [...new Set([...this.#accounts.values()].map((a) => a.entityId))];
    const allEntities = this.#read((c) => c.entities().map((e) => e.id));
    for (const entityId of new Set([...allEntities, ...entities])) {
      const ref: WorkRef = { kind: "build", entityId };
      yield ref;
      if (this.#skipped(ref)) throw new BuildSkipped();
      const needs = new Set(this.#entityNeeds(entityId));
      await this.#sink.ensureTables(
        entityId,
        names.filter((n) => needs.has(n)),
      );
      await this.#writeGlobals({ global: false, entities: new Set([entityId]), tables: new Set(names), counts });
      for (const st of [...this.#accounts.values()].filter((a) => a.entityId === entityId)) {
        const job: Job = { accountId: st.accountId, ref: { kind: "account", accountId: st.accountId }, steps: null as unknown as Job["steps"] };
        for await (const step of this.#projection(job, { kind: "groups", groups: set }, counts)) {
          yield step;
          this.#reportBuild(counts, accountsDone);
        }
        accountsDone++;
        this.#reportBuild(counts, accountsDone);
      }
      if (names.some((n) => this.#table(n)?.entityPass)) {
        yield { kind: "entity", entityId };
        await this.#entityPass(entityId, { counts, tables: new Set(names) });
      }
      this.#reportBuild(counts, accountsDone, true);
    }
    const meta: Record<string, string> = { generation: String(generation) };
    for (const g of groups) meta[`group:${g}`] = this.#catalog.groupHash(g);
    for (const name of names) meta[`rows:${name}`] = String(counts.get(name) ?? 0);
    meta.built_at = new Date().toISOString();
    await this.#sink.finishBuild(meta);
    this.#generation = generation;
    Object.assign(this.#meta, meta);
    this.#build = null;
    this.#state = "ready";
    this.#progress = null;
    this.#send({ t: "generation", generation, file: null });
    // The rebuilt tables' table_status, in the switched generation, and the host told.
    await this.#writeRebuiltStatus();
    const finishedAt = new Date();
    const total = [...counts.values()].reduce((a, b) => a + b, 0);
    const sizes = await this.#sink.sizes().catch(() => ({ dataBytes: 0, walBytes: null }));
    this.#send({
      t: "built",
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      ms: finishedAt.getTime() - startedAt.getTime(),
      rows: total,
      bytes: sizes.dataBytes,
    });
    this.#log("info", `data rebuild groups=${groups.length} rows=${total} ms=${finishedAt.getTime() - startedAt.getTime()}`);
    if (set.has("history")) {
      // The rebuilt history tables are empty: every account's history is read again in the background.
      await this.#sink.tx(async (w) => {
        for (const st of this.#accounts.values()) {
          st.historyDay = null;
          st.historyScanId = null;
          st.historyFilled = false;
          await w.putAccount(st);
        }
      });
      this.#queueHistory();
    }
    this.#qMaintenance = true;
    this.#entityHashes.clear();
    this.#reconcile();
  }

  /** After a partial rebuild's switch: each account's table_status rows for the rebuilt tables, then `projected`. */
  async #writeRebuiltStatus(): Promise<void> {
    const pending = [...this.#rebuiltStatus];
    this.#rebuiltStatus.clear();
    for (const [accountId, r] of pending) {
      const st = this.#accounts.get(accountId);
      if (!st) continue;
      const merged = [...(this.#tableStates.get(accountId) ?? []).filter((s) => !r.states.some((x) => x.table === s.table)), ...r.states];
      const keep = new Set(this.#accountTables(st.platform).map((t) => t.name));
      this.#tableStates.set(
        accountId,
        merged.filter((s) => keep.has(s.table)),
      );
      if (r.written || !this.#applies("table_status", st.platform)) continue;
      await this.#sink.tx(async (w) => {
        for (const s of r.states) await w.run(st.entityId, S.DELETE_TABLE_STATUS_OF, [accountId, s.table]);
        const rows: Row[] = r.states.map((s) => ({ table_name: s.table, state: s.state, reason: s.reason, scan_id: r.scanId, read_at: r.readAt }));
        if (rows.length)
          await w.insert(
            st.entityId,
            accountId,
            "table_status",
            rows.map((x) => cleanRow(x, this.#table("table_status") as TableDef)),
          );
      });
    }
    this.#send({ t: "projected", accounts: [...this.#accounts.values()].map((st) => this.#projected(st)) });
  }

  // ── Global and entity tables ────────────────────────────────────────────────────

  /**
   * Runs the global projectors and writes what they give: global tables, and entity tables, whose rows name their entity
   * in `entity_id` (null for the known addresses for every entity). Returns the rows written.
   */
  async #writeGlobals(o: {
    global: boolean;
    entities: ReadonlySet<number> | "every";
    tables: ReadonlySet<string> | "all";
    counts?: Map<string, number>;
  }): Promise<number> {
    const wanted = (name: string): boolean => o.tables === "all" || o.tables.has(name);
    const outputs = this.#read((c) => {
      const settings = c.settings();
      const overrides = c.overrides();
      const out: { table: string; rows: Row[] }[] = [];
      for (const p of this.#projectors.global) {
        if (!p.tables.some(wanted)) continue;
        for (const output of p.project({ repo: c.repo, settings, overrides, today: this.#today() }))
          if (wanted(output.table)) out.push({ table: output.table, rows: [...output.rows] });
      }
      return out;
    });
    const declared = new Set(this.#projectors.global.flatMap((p) => p.tables).filter(wanted));
    const byTable = new Map<string, Row[]>();
    for (const name of declared) byTable.set(name, []);
    for (const out of outputs) byTable.get(out.table)?.push(...out.rows);
    const entityIds = o.entities === "every" ? this.#read((c) => c.entities().map((e) => e.id)) : [...o.entities];
    let written = 0;
    const batch = new TxBatch(this.#sink);
    for (const [name, rows] of byTable) {
      const t = this.#table(name);
      if (!t) continue;
      if (t.scope === "global") {
        if (!o.global) continue;
        const prepared = this.#prepareRows(t, rows).rows;
        await batch.add(prepared.length + 1, (w) => w.run(0, S.forTable(S.DELETE_GLOBAL_ROWS, name), []));
        for (let i = 0; i < prepared.length; i += STEP_ROWS) {
          const part = prepared.slice(i, i + STEP_ROWS);
          await batch.add(part.length, (w) => w.insert(0, null, name, part));
        }
        written += prepared.length;
        o.counts?.set(name, (o.counts.get(name) ?? 0) + prepared.length);
        continue;
      }
      if (t.scope !== "entity") continue;
      const targets: (number | null)[] = [...entityIds];
      if (t.alsoGlobal && o.global) targets.push(null);
      for (const e of targets) {
        const mine = rows.filter((r) => (r.entity_id ?? null) === e);
        const prepared = t.key.length ? this.#prepareRows(t, mine).rows : mine.map((r) => cleanRow(r, t));
        const entityId = e ?? 0;
        const del = e === null ? S.DELETE_EVERY_ENTITY_ROWS : S.DELETE_ENTITY_ROWS;
        const moved = t.alsoGlobal && this.#sink.backend === "postgres" ? [...new Set(prepared.map((r) => r[t.key[0]] as SqlValue))] : [];
        await batch.add(prepared.length + 1, async (w) => {
          await w.run(entityId, S.forTable(del, name), e === null ? [] : [e]);
          for (let i = 0; i < moved.length; i += CHUNK) {
            const part = moved.slice(i, i + CHUNK);
            await w.run(entityId, S.deleteEntries(t, part.length), part);
          }
          if (prepared.length) await w.insert(entityId, null, name, prepared);
        });
        written += prepared.length;
        o.counts?.set(name, (o.counts.get(name) ?? 0) + prepared.length);
      }
    }
    await batch.flush();
    return written;
  }

  // ── Class 1: accounts, settings and checks, addresses, triage ───────────────────

  #accountsHash(entities: Entity[], accounts: Account[]): string {
    return sha(
      JSON.stringify([
        entities.map((e) => [
          e.id,
          e.name,
          e.includeInAll,
          e.orgDomains,
          e.position,
          !!e.notifications?.slackWebhookUrl,
          !!e.notifications?.webhookUrl,
          e.notifications?.minSeverity ?? null,
        ]),
        accounts.map((a) => [a.id, a.provider, a.name, a.alias, a.entityId, a.scheduled, a.position]),
      ]),
    );
  }

  /** Compares the control store's entities and accounts with the placement, and applies the difference. */
  async #applyAccounts(o: { building?: boolean } = {}): Promise<void> {
    const { entities, accounts } = this.#read((c) => ({ entities: c.entities(), accounts: c.accounts() }));
    const entityIds = new Set(entities.map((e) => e.id));
    const byId = new Map(accounts.map((a) => [a.id, a]));
    // Every entity the store holds tables or rows of: one without accounts too, so its removal drops them.
    const placedEntities = new Set([
      ...[...this.#accounts.values()].flatMap((a) => [a.entityId, ...(a.movingFrom === null ? [] : [a.movingFrom]), ...(this.#moveVia.get(a.accountId) ?? [])]),
      ...(await this.#storedEntities()),
    ]);
    const touched = new Set<number>();
    // Removed accounts, and accounts of removed entities.
    for (const st of [...this.#accounts.values()]) {
      const a = byId.get(st.accountId);
      if (a && entityIds.has(a.entityId)) continue;
      await this.#removeAccount(st, entityIds);
      touched.add(st.entityId);
    }
    // New accounts.
    const now = new Date(this.#clock()).toISOString();
    const added: AccountState[] = [];
    for (const a of accounts) {
      if (this.#accounts.has(a.id) || !entityIds.has(a.entityId)) continue;
      const st: AccountState = {
        accountId: a.id,
        entityId: a.entityId,
        platform: a.provider,
        movingFrom: null,
        scanId: null,
        seq: 0,
        projectedAt: now,
        historyDay: null,
        historyScanId: null,
        historyFilled: false,
      };
      this.#accounts.set(a.id, st);
      added.push(st);
      touched.add(a.entityId);
    }
    this.#forgetJoined(added.map((st) => st.entityId));
    for (const entityId of new Set(added.map((a) => a.entityId))) await this.#fitTables(entityId);
    if (added.length)
      await this.#sink.tx(async (w) => {
        for (const st of added) await w.putAccount(st);
      });
    // Entities' own tables: every entity's rows are rewritten (they are a handful); new and removed entities' tables.
    for (const id of placedEntities)
      if (!entityIds.has(id))
        await this.#sink.dropTables(
          id,
          this.#catalog.tables.filter((t) => t.scope !== "global").map((t) => t.name),
        );
    for (const e of entities) await this.#sink.ensureTables(e.id, this.#entityNeeds(e.id));
    const coreEntityTables = new Set(this.#catalog.tables.filter((t) => t.scope === "entity" && !t.alsoGlobal).map((t) => t.name));
    await this.#writeGlobals({ global: false, entities: "every", tables: coreEntityTables });
    const newEntities = entities.filter((e) => !placedEntities.has(e.id)).map((e) => e.id);
    if (newEntities.length) {
      const addressTables = new Set(this.#catalog.tables.filter((t) => t.scope === "entity" && t.alsoGlobal).map((t) => t.name));
      await this.#writeGlobals({ global: false, entities: new Set(newEntities), tables: addressTables });
    }
    // Fields of accounts that stay (a rename, an alias, the schedule, the order).
    if (this.#table("accounts")) {
      const batch = new TxBatch(this.#sink);
      for (const st of this.#accounts.values()) {
        const a = byId.get(st.accountId);
        if (!a || a.entityId !== st.entityId || st.movingFrom !== null) continue;
        const rows = await this.#sink.all<Record<string, unknown>>(st.entityId, S.ACCOUNT_ROW, [st.accountId]);
        if (!rows.length) continue;
        const r = rows[0];
        const display = a.alias || a.name || a.id;
        if (
          r.name === (a.name ?? a.id) &&
          (r.alias ?? null) === (a.alias ?? null) &&
          r.display_name === display &&
          truthy(r.scheduled) === a.scheduled &&
          asNumber(r.position) === a.position
        )
          continue;
        await batch.add(1, (w) => w.run(st.entityId, S.ACCOUNT_FIELDS, [a.name ?? a.id, a.alias ?? null, display, a.scheduled, a.position, st.accountId]));
      }
      await batch.flush();
    }
    // Moves: step 1 here; the rest are steps of their own (#moveSteps).
    for (const st of [...this.#accounts.values()]) {
      const a = byId.get(st.accountId);
      if (a && a.entityId !== st.entityId) await this.#moveStart(st, a.entityId, o.building);
    }
    this.#placement();
    if (!o.building) {
      for (const st of added) {
        this.#tableStates.set(st.accountId, this.#statuses(st, null, newNotes()));
        this.#qProjections.add(st.accountId);
      }
      for (const id of touched) if (entityIds.has(id)) this.#queueEntity(id);
      const meta = { accounts_hash: this.#accountsHash(entities, accounts) };
      await this.#sink.tx((w) => w.setMeta(meta));
      Object.assign(this.#meta, meta);
    }
  }

  async #removeAccount(st: AccountState, alive: ReadonlySet<number>): Promise<void> {
    if (this.#job?.accountId === st.accountId) this.#job = null;
    if (this.#moveJob?.accountId === st.accountId) this.#moveJob = null;
    this.#qProjections.delete(st.accountId);
    this.#qHistory.delete(st.accountId);
    this.#qMoves.delete(st.accountId);
    // A moving account's rows may be in the entities it came from as well.
    const holders = [st.entityId, ...(st.movingFrom === null ? [] : [st.movingFrom]), ...(this.#moveVia.get(st.accountId) ?? [])];
    for (const entityId of new Set(holders))
      if (alive.has(entityId)) for (const t of this.#accountTables(st.platform)) await this.#clear(entityId, st.accountId, t);
    this.#forgetJoined(holders);
    await this.#sink.tx((w) => w.removeAccount(st.accountId));
    this.#accounts.delete(st.accountId);
    this.#moveVia.delete(st.accountId);
    this.#tableStates.delete(st.accountId);
    this.#entityGiven.delete(st.accountId);
    this.#entityPending.delete(st.accountId);
    for (const entityId of new Set(holders)) if (alive.has(entityId)) await this.#fitTables(entityId);
  }

  /**
   * An account left or joined these entities: what their projectors last joined is forgotten, so a pass that can't run
   * one keeps none of its rows. Comparing the accounts alone isn't enough: one removed and added again (or moved there
   * and back) before the pass runs is joined over the same accounts, though its own rows went in between.
   */
  #forgetJoined(entityIds: Iterable<number>): void {
    for (const id of entityIds) this.#entityHashes.delete(id);
  }

  /** The entities the store holds tables of. */
  async #storedEntities(): Promise<number[]> {
    try {
      return (await this.#sink.all<{ entity_id: unknown }>(null, S.STORED_ENTITIES, [])).map((r) => asNumber(r.entity_id)).filter((id) => id > 0);
    } catch {
      return [];
    }
  }

  /** An entity's pass is queued once: a later projection doesn't push back its 60 s. */
  #queueEntity(entityId: number): void {
    if (!this.#qEntities.has(entityId)) this.#qEntities.set(entityId, Date.now());
  }

  /**
   * Moves an account between entities, step 1: the placement says B, moving from A, and B has the account's tables.
   * Steps 2 to 6 are #moveSteps, one step at a time; a build runs them at once.
   */
  async #moveStart(st: AccountState, to: number, building = false): Promise<void> {
    const from = st.entityId;
    if (this.#job?.accountId === st.accountId) this.#job = null;
    if (this.#moveJob?.accountId === st.accountId) this.#moveJob = null;
    this.#qProjections.delete(st.accountId);
    // Moved again before the last move finished: its rows may be in every entity it went through.
    const sources = [...(st.movingFrom === null ? [] : [st.movingFrom]), ...(this.#moveVia.get(st.accountId) ?? []), from].filter(
      (e, i, all) => e !== to && all.indexOf(e) === i,
    );
    this.#forgetJoined([to, ...sources]);
    st.entityId = to;
    st.movingFrom = sources[0] ?? from;
    if (sources.length > 1) this.#moveVia.set(st.accountId, sources.slice(1));
    else this.#moveVia.delete(st.accountId);
    await this.#sink.ensureTables(to, this.#entityNeeds(to));
    await this.#sink.tx((w) => w.putAccount(st));
    this.#placement();
    if (!building) {
      this.#qMoves.add(st.accountId);
      return;
    }
    const job: Job = { accountId: st.accountId, ref: { kind: "account", accountId: st.accountId }, steps: null as unknown as Job["steps"] };
    for await (const _step of this.#moveSteps(job, true)) {
      // A build doesn't stop between a move's steps.
    }
  }

  /**
   * A move's steps 2 to 6, from the placement alone, so a move a stop cut short goes on at the next start: rows that
   * left A are in B and nowhere else, since each copy deletes what it copied in the same transaction.
   */
  async *#moveSteps(job: Job, building = false): AsyncGenerator<WorkRef, void, void> {
    const accountId = job.accountId;
    const st0 = this.#accounts.get(accountId);
    if (!st0 || st0.movingFrom === null) return;
    const to = st0.entityId;
    const sources = [st0.movingFrom, ...(this.#moveVia.get(accountId) ?? [])].filter((e) => e !== to);
    const alive = new Set(this.#read((c) => c.entities().map((e) => e.id)));
    const here = (): AccountState | null => {
      const st = this.#accounts.get(accountId);
      return st && st.entityId === to && st.movingFrom !== null ? st : null;
    };
    // 2. Tables that don't depend on the entity are moved: copied to B and deleted from A, a key range a transaction.
    for (const from of sources) if (alive.has(from)) await this.#copyMoved(st0, from, to);
    if (this.#hold === "move") {
      await new Promise<void>((resolve) => {
        this.#holdRelease = resolve;
        if (this.#stopping || this.#hold === null) resolve();
      });
      this.#holdRelease = null;
      this.#hold = null;
      if (this.#stopping) throw new Stopped();
    }
    yield { kind: "account", accountId };
    if (!here()) return;
    // 3. The account's other rows leave A. Its units' stamps go first, so a stop in between leaves B to write every unit.
    const units = await this.#sink.tx((w) => w.units(accountId));
    if (units.size) await this.#sink.tx((w) => w.putUnits(accountId, new Map([...units.keys()].map((u) => [u, null]))));
    for (const from of sources) {
      if (!alive.has(from)) continue;
      for (const t of this.#accountTables(st0.platform)) if (!MOVED_TABLES.includes(t.name)) await this.#clear(from, accountId, t);
      // What A's other accounts were joined with goes too, while A's queries still answer "moving": once the move ends
      // they would otherwise name the account's hostnames and load balancers to A until A's pass runs. A build joins
      // every entity again at its end.
      if (!building) await this.#dropJoined(from);
    }
    // 4 and 5. Projected into B with B's book; its last step clears moving_from.
    yield* this.#projection(job, { kind: "update", force: true });
    const st = this.#accounts.get(accountId);
    if (!st || st.movingFrom !== null || st.entityId !== to) return;
    // 6. Both entities' passes; A drops what it doesn't need.
    this.#moveVia.delete(accountId);
    for (const from of sources) if (alive.has(from)) this.#queueEntity(from);
    this.#queueEntity(to);
    for (const from of sources) if (alive.has(from)) await this.#fitTables(from);
    this.#placement();
  }

  /**
   * Empties the entity projectors' tables of an entity's accounts, as a pass that can't keep them does: they were joined
   * with an account that left. They are unknown, and the accounts are behind, until the entity's next pass fills them.
   */
  async #dropJoined(entityId: number): Promise<void> {
    const accounts = [...this.#accounts.values()].filter((a) => a.entityId === entityId && a.movingFrom === null);
    const projectors = this.#projectors.entity;
    this.#entityHashes.delete(entityId);
    if (!projectors.length || !accounts.length) return;
    const givens = new Map<string, Map<string, GivenStatus>>();
    const batch = new TxBatch(this.#sink);
    for (const st of accounts) {
      const mine = new Map<string, GivenStatus>();
      for (const p of projectors)
        for (const name of p.tables) {
          if (!this.#applies(name, st.platform)) continue;
          await this.#replace(batch, entityId, st.accountId, this.#table(name) as TableDef, []);
          mine.set(name, { state: "unknown", reason: REASON.entityPass });
        }
      givens.set(st.accountId, mine);
      this.#entityPending.add(st.accountId);
    }
    await batch.flush();
    const scans = this.#read((c) => this.#scansOf(c, accounts));
    await this.#entityStatuses(accounts, givens, scans, {});
    this.#send({ t: "projected", accounts: accounts.map((st) => this.#projected(st)) });
    this.#queueEntity(entityId);
  }

  /** Moves an account's rows of the tables that don't depend on the entity from one entity's tables to another's. */
  async #copyMoved(st: AccountState, from: number, to: number): Promise<void> {
    for (const name of MOVED_TABLES) {
      const t = this.#table(name);
      if (!t || !appliesTo(t, st.platform)) continue;
      if (this.#sink.backend === "postgres") {
        for (;;) {
          const n = await this.#sink.tx((w) => w.run(null, S.moveRowsPg(t), [st.accountId, to, from]));
          if (!n) break;
        }
        continue;
      }
      const columns = ownColumns(t);
      let after: SqlValue[] | null = null;
      for (;;) {
        const params: SqlValue[] = [st.accountId, ...(after ?? []), STEP_ROWS];
        const rows: Record<string, unknown>[] = await this.#sink.all<Record<string, unknown>>(from, S.rowsAfter(t, !!after), params);
        if (!rows.length) break;
        const cells: Row[] = rows.map((r) => Object.fromEntries(columns.map((c) => [c.name, cellOf(r[c.name], c)])));
        const last: SqlValue[] = t.key.map((k): SqlValue => rows[rows.length - 1][k] as SqlValue);
        const lower: SqlValue[] | null = after;
        await this.#sink.tx(async (w) => {
          await w.insert(to, st.accountId, name, cells);
          await w.deleteRange(from, st.accountId, name, lower, last);
        });
        after = last;
        if (rows.length < STEP_ROWS) break;
      }
    }
  }

  async #applySettings(settingsChanged: boolean): Promise<void> {
    if (this.#skipped({ kind: "global" })) return;
    const before = settingsChanged && this.#table("sla_days") ? await this.#sink.all<{ severity: string; days: unknown }>(0, S.SLA_ROWS, []) : [];
    const ctl = this.#read((c) => ({ settings: c.settings(), overrides: c.overrides() }));
    await this.#writeGlobals({ global: true, entities: new Set(), tables: "all" });
    const meta = { checks_hash: sha(JSON.stringify(ctl.overrides)), settings_hash: sha(JSON.stringify(ctl.settings)) };
    await this.#sink.tx((w) => w.setMeta(meta));
    Object.assign(this.#meta, meta);
    // Projectors that read the settings: due dates and overdue follow slaDays.
    if (settingsChanged && this.#projectors.entity.some((p) => p.alsoReads?.settings))
      for (const entityId of new Set([...this.#accounts.values()].filter((a) => a.movingFrom === null).map((a) => a.entityId))) this.#queueEntity(entityId);
    if (!settingsChanged || !this.#table("findings")) return;
    const old = new Map(before.map((r) => [r.severity, r.days === null || r.days === undefined ? null : asNumber(r.days)]));
    const sla = ctl.settings.slaDays as Record<string, number | null>;
    const changed = Object.keys(sla).filter((sev) => (old.get(sev) ?? null) !== (sla[sev] ?? null) || !old.has(sev));
    if (!changed.length && before.length) return;
    const today = this.#today();
    const findings = this.#table("findings") as TableDef;
    const severities = changed.length ? changed : Object.keys(sla);
    for (const st of [...this.#accounts.values()]) {
      if (st.movingFrom !== null || !this.#applies("findings", st.platform)) continue;
      // Each finding's due is set once and its overdue once: a range of 25,000 findings is at most 50,000 rows.
      await this.#inRanges(st.entityId, st.accountId, findings, async (w, r) => {
        for (const sev of severities) {
          const days = sla[sev] ?? null;
          await w.run(st.entityId, S.ranged(S.DUE_FOR_SEVERITY, findings, r), [days, days, st.accountId, sev, ...r.params]);
        }
        await w.run(st.entityId, S.ranged(S.OVERDUE_ALL, findings, r), [today, st.accountId, today, ...r.params]);
      });
    }
  }

  /**
   * Runs set-based statements over an account's rows of a table: at once when it has at most 25,000 rows, else in key
   * ranges of 25,000, each its own transaction, so no transaction passes 50,000 rows however many statements touch a row.
   */
  async #inRanges(
    entityId: number,
    accountId: string,
    t: TableDef,
    run: (w: SinkTx, r: { lower: boolean; upper: boolean; params: SqlValue[] }) => Promise<unknown>,
  ): Promise<void> {
    const n = t.key.length ? await this.#count(entityId, accountId, t) : 0;
    if (n <= STEP_ROWS) {
      await this.#sink.tx((w) => run(w, { lower: false, upper: false, params: [] }));
      return;
    }
    let from: SqlValue[] | null = null;
    for (;;) {
      const bound = await this.#keyAt(entityId, accountId, t, from, STEP_ROWS - 1);
      const lower = from;
      await this.#sink.tx((w) => run(w, { lower: !!lower, upper: !!bound, params: [...(lower ?? []), ...(bound ?? [])] }));
      if (!bound) return;
      from = bound;
    }
  }

  /**
   * Known addresses of the entities named (null: every entity) are written again, and every range relabelled. When the
   * vendors' lists changed since the store's addresses version, their ranges (builtin_ranges) are written again too. The
   * entity passes of projectors that read addresses are queued.
   */
  async #applyAddresses(ids: Set<number> | null): Promise<void> {
    const addressTables = new Set(this.#catalog.tables.filter((t) => t.scope === "entity" && t.alsoGlobal).map((t) => t.name));
    const { allEntities, version } = this.#read((c) => ({ allEntities: c.entities().map((e) => e.id), version: c.addressesVersion() }));
    const named = ids === null ? new Set(allEntities) : new Set([...ids].filter((id) => allEntities.includes(id)));
    if (listsPart(version) !== listsPart(this.#meta.addresses_version ?? "")) {
      const builtIn = new Set(this.#projectors.global.flatMap((p) => p.tables).filter((name) => name === "builtin_ranges" && this.#table(name)));
      if (builtIn.size) await this.#writeGlobals({ global: true, entities: new Set(), tables: builtIn });
    }
    await this.#writeGlobals({ global: ids === null, entities: named, tables: addressTables });
    await this.#relabelled(named, { addresses_version: version });
  }

  /**
   * The entities whose own public addresses changed since their ranges were last labelled: a scan of one account finds a
   * new NAT gateway, and the ranges of every account of its entity read differently.
   */
  async #applyOwn(): Promise<void> {
    await this.#relabelled(new Set(this.#read((c) => this.#ownChanged(c))), {});
  }

  #ownChanged(c: ControlBatch): number[] {
    return c.entities().flatMap((e) => (c.ownVersion(e.id) === (this.#meta[ownKey(e.id)] ?? "") ? [] : [e.id]));
  }

  /** Relabels the entities' ranges, notes what they were labelled with, and queues the entity passes that read labels. */
  async #relabelled(named: ReadonlySet<number>, meta: Record<string, string>): Promise<void> {
    if (!named.size && !Object.keys(meta).length) return;
    Object.assign(meta, await this.#relabel(named));
    await this.#sink.tx((w) => w.setMeta(meta));
    Object.assign(this.#meta, meta);
    if (this.#projectors.entity.some((p) => p.alsoReads?.addresses))
      for (const entityId of named) if ([...this.#accounts.values()].some((a) => a.entityId === entityId)) this.#queueEntity(entityId);
  }

  /** Writes the labels of every stored range of these entities again where they changed. Returns the own-address versions it labelled with, by meta key. */
  async #relabel(named: ReadonlySet<number>): Promise<Record<string, string>> {
    const own: Record<string, string> = {};
    for (const entityId of named) {
      const { book, version } = this.#read((c) => ({ book: c.book(entityId), version: c.ownVersion(entityId) }));
      own[ownKey(entityId)] = version;
      for (const st of [...this.#accounts.values()].filter((a) => a.entityId === entityId && a.movingFrom === null)) {
        if (PROVIDER_INFO[st.platform].perEntity) {
          // Sonar's labels come with its rows: the account is projected again from its scan.
          this.#qProjections.add(st.accountId);
          this.#qForced.add(st.accountId);
          continue;
        }
        for (const r of RANGE_TABLES) {
          const t = this.#table(r.table);
          if (!t || !appliesTo(t, st.platform)) continue;
          const rows = await this.#sink.all<{ cidr: string; labels: unknown; whole: unknown; n: unknown }>(entityId, S.rangeLabels(t), [st.accountId]);
          // Rows per range: one update of a range changes every row that holds it, and the batch counts them all.
          const held = new Map<string, number>();
          for (const row of rows) held.set(String(row.cidr), (held.get(String(row.cidr)) ?? 0) + asNumber(row.n));
          const changed: { cidr: string; labels: string; whole: boolean; n: number }[] = [];
          const seen = new Set<string>();
          for (const row of rows) {
            const cidr = String(row.cidr);
            if (seen.has(cidr)) continue;
            const m = book.match(cidr);
            const labels = JSON.stringify(m?.labels ?? []);
            const whole = m?.whole ?? false;
            if (jsonOf(row.labels) !== labels || truthy(row.whole) !== whole) {
              seen.add(cidr);
              changed.push({ cidr, labels, whole, n: held.get(cidr) ?? 1 });
            }
          }
          if (!changed.length) continue;
          const batch = new TxBatch(this.#sink);
          for (const c of changed) {
            if (c.n > TX_ROWS) {
              // A range held by more rows than a transaction may write is relabelled by parent key ranges.
              await batch.flush();
              await this.#inRanges(entityId, st.accountId, t, (w, r) =>
                w.run(entityId, S.ranged(S.updateRange(t), t, r), [c.labels, c.whole, st.accountId, c.cidr, ...r.params]),
              );
              continue;
            }
            await batch.add(c.n, (w) => w.run(entityId, S.updateRange(t), [c.labels, c.whole, st.accountId, c.cidr]));
          }
          await batch.flush();
          const parent = this.#table(r.parent);
          if (!parent?.columns.some((c) => c.name === "lets_in") || !appliesTo(parent, st.platform)) continue;
          for (let i = 0; i < changed.length; i += CHUNK) {
            const part = changed.slice(i, i + CHUNK).map((c) => c.cidr);
            const ranges = await this.#sink.all<Record<string, unknown>>(entityId, S.parentRanges(t, r.key, part.length), [
              st.accountId,
              st.accountId,
              ...part,
            ]);
            const byParent = new Map<string, { key: SqlValue[]; labels: Set<string> }>();
            for (const row of ranges) {
              const key = r.key.map((k) => row[k] as SqlValue);
              const id = JSON.stringify(key.map((v) => (typeof v === "bigint" ? v.toString() : v)));
              let entry = byParent.get(id);
              if (!entry) byParent.set(id, (entry = { key, labels: new Set() }));
              for (const l of JSON.parse(jsonOf(row.labels)) as string[]) entry.labels.add(l);
            }
            // A runMany per step: on PostgreSQL a statement per parent row was a round trip per row.
            const updates: SqlValue[][] = [...byParent.values()].map((p) => [JSON.stringify(sortLabels(p.labels)), st.accountId, ...p.key]);
            const letsIn = new TxBatch(this.#sink);
            for (let j = 0; j < updates.length; j += STEP_ROWS) {
              const slice = updates.slice(j, j + STEP_ROWS);
              await letsIn.add(slice.length, (w) => w.runMany(entityId, S.updateLetsIn(parent, r.key), slice));
            }
            await letsIn.flush();
          }
        }
      }
    }
    return own;
  }

  /** Triage of the fingerprints named: findings and resolved findings recomputed, events appended, scores again. */
  async #applyTriage(fingerprints: string[]): Promise<void> {
    if (!this.#table("findings")) return;
    const owners = this.#read((c) => c.accountsOf(fingerprints));
    const byAccount = new Map<string, string[]>();
    for (const fp of fingerprints) {
      const accountId = owners.get(fp);
      if (!accountId) continue;
      const st = this.#accounts.get(accountId);
      if (!st) continue;
      if (this.#job?.accountId === accountId || st.movingFrom !== null) {
        this.#heldTriage.add(fp);
        continue;
      }
      const list = byAccount.get(accountId);
      if (list) list.push(fp);
      else byAccount.set(accountId, [fp]);
    }
    const today = this.#today();
    const sla = this.#read((c) => c.settings().slaDays);
    for (const [accountId, fps] of byAccount) {
      const st = this.#accounts.get(accountId) as AccountState;
      await this.#retriage(st, fps, sla, today);
    }
    const touched = await this.#appendEvents(owners);
    for (const accountId of new Set([...byAccount.keys(), ...touched])) {
      const st = this.#accounts.get(accountId);
      if (st) await this.#rescore(st);
    }
    // Entity passes whose projectors read the triage of these findings' checks: the hash tells whether anything changed.
    if (this.#projectors.entity.some((p) => p.alsoReads?.triage)) {
      const checks = this.#read((c) => c.checksOf(fingerprints));
      const entities = new Set<number>();
      for (const { accountId, checkId } of checks.values()) {
        const st = this.#accounts.get(accountId);
        if (st && this.#projectors.entity.some((p) => readsTriage(p, checkId))) entities.add(st.entityId);
      }
      for (const entityId of entities) this.#queueEntity(entityId);
    }
  }

  async #retriage(st: AccountState, fps: string[], sla: SlaDays, today: string): Promise<void> {
    const triage = this.#read((c) => c.triageOf(fps));
    // The rows are read a chunk at a time and changed a step at a time, a runMany each: on PostgreSQL a statement per
    // finding was a round trip per finding.
    const updates: SqlValue[][] = [];
    const resolvedUpdates: SqlValue[][] = [];
    const resolvedToo = this.#applies("resolved_findings", st.platform);
    for (let i = 0; i < fps.length; i += CHUNK) {
      const part = fps.slice(i, i + CHUNK);
      const rows = await this.#sink.all<Record<string, unknown>>(st.entityId, S.findingsTriageRows(part.length), [st.accountId, ...part]);
      for (const r of rows) {
        const fp = String(r.fingerprint);
        const t = triage.get(fp) ?? null;
        const v = triageValues(t, String(r.severity) as Severity, (r.first_seen as string | null) ?? null, sla, today);
        updates.push([
          v.triageStatus,
          v.status,
          v.settled,
          !v.settled,
          t?.owner ?? null,
          t?.note ?? null,
          // As the projector writes them: a day that doesn't exist is none, where PostgreSQL's cast would fail the whole item.
          dateOf(t?.dueDate),
          dateOf(t?.acceptUntil),
          t?.updatedAt ?? null,
          t?.updatedBy ?? null,
          v.due,
          v.overdue,
          st.accountId,
          fp,
        ]);
      }
      if (resolvedToo) {
        const resolved = await this.#sink.all<{ fingerprint: string }>(st.entityId, S.resolvedTriageRows(part.length), [st.accountId, ...part]);
        for (const r of resolved) {
          const t = triage.get(r.fingerprint) ?? null;
          resolvedUpdates.push([t?.status ?? null, t?.owner ?? null, t?.updatedAt ?? null, t?.updatedBy ?? null, st.accountId, r.fingerprint]);
        }
      }
    }
    const batch = new TxBatch(this.#sink);
    for (const [stmt, list] of [
      [S.FINDING_TRIAGE, updates],
      [S.RESOLVED_TRIAGE, resolvedUpdates],
    ] as const)
      for (let i = 0; i < list.length; i += STEP_ROWS) {
        const slice = list.slice(i, i + STEP_ROWS);
        await batch.add(slice.length, (w) => w.runMany(st.entityId, stmt, slice));
      }
    await batch.flush();
  }

  /** triage_events above the watermark, to the account that holds each fingerprint. */
  async #appendEvents(known: Map<string, string>): Promise<Set<string>> {
    const touched = new Set<string>();
    if (!this.#table("triage_events")) return touched;
    let watermark = Number(this.#meta.triage_watermark ?? 0) || 0;
    for (;;) {
      const events = this.#read((c) => c.triageEvents(watermark, EVENTS_PER_STEP));
      if (!events.length) break;
      const missing = [...new Set(events.map((e) => e.fingerprint))].filter((fp) => !known.has(fp));
      if (missing.length) for (const [fp, a] of this.#read((c) => c.accountsOf(missing))) known.set(fp, a);
      const byAccount = new Map<string, typeof events>();
      for (const e of events) {
        const accountId = known.get(e.fingerprint);
        const st = accountId ? this.#accounts.get(accountId) : undefined;
        if (!st || !accountId || st.movingFrom !== null) continue;
        const list = byAccount.get(accountId);
        if (list) list.push(e);
        else byAccount.set(accountId, [e]);
      }
      const last = events[events.length - 1].id;
      await this.#sink.tx(async (w) => {
        for (const [accountId, list] of byAccount) {
          const st = this.#accounts.get(accountId) as AccountState;
          await this.#writeEvents(w, st, list);
          touched.add(accountId);
        }
        await w.setMeta({ triage_watermark: String(last) });
      });
      watermark = last;
      this.#meta.triage_watermark = String(last);
      if (events.length < EVENTS_PER_STEP) break;
    }
    return touched;
  }

  async #writeEvents(
    w: SinkTx,
    st: AccountState,
    events: { id: number; fingerprint: string; at: string; by: string | null; changes: string }[],
  ): Promise<void> {
    if (!events.length) return;
    // The events' rows go before they are written again, so appends are idempotent.
    await w.deleteIn(
      st.entityId,
      st.accountId,
      "triage_events",
      ["event_id"],
      events.map((e) => [e.id]),
    );
    const rows: Row[] = [];
    for (const e of events) {
      let changes: Record<string, { from?: unknown; to?: unknown }> = {};
      try {
        changes = JSON.parse(e.changes) as typeof changes;
      } catch {
        continue;
      }
      for (const [k, v] of Object.entries(changes)) {
        const field = EVENT_FIELD[k];
        if (!field) continue;
        const text = (x: unknown): string | null => (x === null || x === undefined ? null : typeof x === "string" ? x : JSON.stringify(x));
        rows.push({
          event_id: e.id,
          fingerprint: e.fingerprint,
          happened_at: e.at,
          changed_by: e.by,
          field,
          old_value: text(v?.from),
          new_value: text(v?.to),
        });
      }
    }
    // A note or an owner is a person's text and may hold U+0000, which neither backend stores.
    const t = this.#table("triage_events") as TableDef;
    if (rows.length)
      await w.insert(
        st.entityId,
        st.accountId,
        "triage_events",
        rows.map((r) => cleanRow(r, t)),
      );
  }

  /** The account's score with current triage, as the Overview computes it. */
  async #rescore(st: AccountState): Promise<void> {
    if (!this.#applies("accounts", st.platform) || !this.#applies("account_categories", st.platform) || !this.#applies("findings", st.platform)) return;
    const groups = await this.#sink.all<{ reported_by: string; category: string; severity: string; settled: unknown; n: unknown }>(
      st.entityId,
      S.SCORE_GROUPS,
      [st.accountId],
    );
    const cats = await this.#sink.all<{ category: string; weight: unknown; evaluated: unknown; failing_weight: unknown; score: unknown }>(
      st.entityId,
      S.ACCOUNT_CATEGORIES,
      [st.accountId],
    );
    if (!cats.length) return;
    const totals: CategoryTotals = {};
    for (const c of cats) totals[c.category] = { total: Number(c.weight), evaluated: asNumber(c.evaluated) };
    const findings: ScoredFinding[] = [];
    const failing = new Map<string, number>();
    for (const g of groups) {
      const f: ScoredFinding = { source: g.reported_by, category: g.category, severity: g.severity as Severity, settled: truthy(g.settled) };
      const n = asNumber(g.n);
      for (let i = 0; i < n; i++) findings.push(f);
      if (f.source === "custom" && !f.settled) failing.set(f.category, (failing.get(f.category) ?? 0) + n * (SEVERITY_WEIGHT[f.severity] ?? 0));
    }
    const s = computeScore(totals, findings);
    await this.#sink.tx(async (w) => {
      await w.run(st.entityId, S.ACCOUNT_SCORE, [s.overall, st.accountId]);
      for (const c of cats) {
        const failingWeight = failing.get(c.category) ?? 0;
        await w.run(st.entityId, S.CATEGORY_SCORE, [
          failingWeight,
          categoryScore(s.byCategory[c.category], Number(c.weight), failingWeight),
          st.accountId,
          c.category,
        ]);
      }
    });
  }

  // ── Class 2: an account's projection ────────────────────────────────────────────

  /**
   * The steps of one account's projection. Each `yield` is an item boundary: the step after it runs when the loop next
   * picks this job. In a build (fresh) and a partial rebuild (groups) the target tables start empty.
   */
  async *#projection(job: Job, mode: Mode, counts?: Map<string, number>): AsyncGenerator<WorkRef, void, void> {
    const accountId = job.accountId;
    const placed = () => this.#accounts.get(accountId);
    const st0 = placed();
    if (!st0) return;
    const entityId = st0.entityId;
    const platform = st0.platform;
    const notes = newNotes();
    const inGroup = (name: string): boolean => {
      const t = this.#table(name);
      return !!t && (mode.kind !== "groups" || mode.groups.has(t.group));
    };
    const tally = (name: string, n: number) => counts?.set(name, (counts.get(name) ?? 0) + n);
    const stillHere = (): boolean => {
      const st = placed();
      return !!st && st.entityId === entityId && !this.#stopping;
    };

    // Step 1: the account's own tables.
    const accountRef: WorkRef = { kind: "account", accountId };
    job.ref = accountRef;
    const skipAccount = this.#skipped(accountRef);
    // A failed scan or a prune leaves the projected scan the latest: only the scans tables change.
    if (mode.kind === "update" && !mode.force && !skipAccount && st0.movingFrom === null && st0.scanId !== null) {
      const latest = this.#read((c) => c.latestScanIds().get(accountId) ?? null);
      if (latest === st0.scanId) {
        if (this.#applies("scans", platform)) await this.#syncScans(entityId, accountId, platform, tally);
        return;
      }
    }
    // The data store's findings stand for the projected scan only when its last projection wrote them where they are: not
    // after a move (they left A) or a projection whose findings failed or were skipped (they were left empty).
    const findingsState = this.#tableStates.get(accountId)?.find((s) => s.table === "findings")?.state;
    const oldValid = mode.kind === "update" && st0.movingFrom === null && findingsState !== "unknown";
    const oldFindings =
      oldValid && this.#applies("findings", platform)
        ? await this.#sink.all<{
            fingerprint: string;
            check_id: string;
            severity: string;
            category: string;
            location: string | null;
            resource: string;
            title: string;
          }>(entityId, S.OLD_FINDINGS, [accountId])
        : [];
    const held =
      mode.kind === "update" && this.#applies("resolved_findings", platform) && this.#applies("findings", platform)
        ? new Set((await this.#sink.all<{ fingerprint: string }>(entityId, S.HELD_FINGERPRINTS, [accountId, accountId])).map((r) => r.fingerprint))
        : new Set<string>();
    const previousUse = new Map<string, string>();
    if (this.#applies("images", platform) && (mode.kind === "update" || mode.kind === "groups"))
      for (const r of await this.#sink.all<{ image_key: string; use: string }>(entityId, S.IMAGE_USES, [accountId])) previousUse.set(r.image_key, r.use);

    const st = placed();
    if (!st) return;
    const read = this.#read((c) => {
      const account = c.accounts().find((a) => a.id === accountId) ?? null;
      const entity = c.entities().find((e) => e.id === entityId) ?? null;
      if (!account || !entity) return null;
      const entityAccounts = c.accounts().filter((a) => a.entityId === entityId);
      const scan = mode.kind === "groups" ? (st.scanId === null ? null : c.scan(accountId, st.scanId)) : c.latest(accountId);
      const settings = c.settings();
      const findings = scan ? c.findings(scan.id, settings.slaDays) : [];
      const previousId = scan ? c.previousDone(accountId, scan.id) : null;
      let previous: Set<string> | null = null;
      if (previousId !== null) {
        if (oldValid && previousId === st.scanId) previous = new Set(oldFindings.map((f) => f.fingerprint));
        else previous = new Set(c.fingerprints(previousId).map((f) => f.fingerprint));
      }
      const book = c.book(entityId);
      const outputs = new Map<string, { rows: Row[]; status?: TableOutput["status"] }>();
      if (!skipAccount)
        for (const p of this.#projectors.account) {
          const mine = p.tables.filter((name) => this.#applies(name, platform) && inGroup(name));
          if (!mine.length) continue;
          try {
            const got = new Map<string, { rows: Row[]; status?: TableOutput["status"] }>();
            for (const out of p.project({
              repo: c.repo,
              account,
              entity,
              entityAccounts,
              scan,
              findings,
              previous,
              previousUse,
              book,
              settings,
              today: this.#today(),
              now: this.#clock(),
            })) {
              if (!mine.includes(out.table)) continue;
              const entry = got.get(out.table) ?? { rows: [] };
              for (const r of out.rows) entry.rows.push(r);
              if (out.status) entry.status = out.status;
              got.set(out.table, entry);
            }
            for (const name of mine) outputs.set(name, got.get(name) ?? { rows: [] });
          } catch (e) {
            for (const name of mine) {
              notes.failed.add(name);
              outputs.set(name, { rows: [] });
            }
            this.#log("error", `data project account failed group=${p.group} error=${errorClass(e)}`);
          }
        }
      const resolved = scan && mode.kind !== "update" ? c.resolvedOf(accountId, scan.id) : null;
      // The scan's fingerprints, for step 2, when the findings projector gave none to trust (it failed, was skipped, or
      // said the list is unknown).
      const out = outputs.get("findings");
      const findingsOk = !!out && !skipAccount && !notes.failed.has("findings") && out.status?.state !== "unknown";
      const scanFps = findingsOk
        ? new Set(out.rows.map((r) => String(r.fingerprint)))
        : scan
          ? new Set(c.fingerprints(scan.id).map((f) => f.fingerprint))
          : new Set<string>();
      return { account, scan, settings, outputs, previousId, resolved, scanFps };
    });
    if (!read || !stillHere()) return;
    const { scan, outputs } = read;
    if (skipAccount) for (const t of this.#accountTables(platform)) if (!this.#writerTable(t.name) && inGroup(t.name)) outputs.set(t.name, { rows: [] });
    const batch = new TxBatch(this.#sink);
    const started = Date.now();
    let written = 0;
    for (const [name, out] of outputs) {
      const t = this.#table(name) as TableDef;
      if (out.status) notes.given.set(name, out.status);
      written += await this.#replace(batch, entityId, accountId, t, out.rows);
      tally(name, out.rows.length);
    }
    await batch.flush();

    // Step 2: resolved findings and the events of fingerprints new to the account.
    if (scan && this.#applies("resolved_findings", platform) && inGroup("resolved_findings")) {
      const newFps = read.scanFps;
      const missed = mode.kind === "update" && st.scanId !== null && read.previousId !== null && read.previousId !== st.scanId;
      // Without the old findings to compare, resolved_findings is made again from the control store.
      const remake = mode.kind === "update" && !oldValid;
      if (read.resolved || missed || remake) {
        const resolved = read.resolved ?? this.#read((c) => c.resolvedOf(accountId, scan.id));
        await this.#writeResolved(entityId, accountId, platform, resolved, true, tally);
      } else if (mode.kind === "update" && st.scanId !== null) {
        const left = oldFindings.filter((f) => !newFps.has(f.fingerprint));
        await this.#writeResolved(
          entityId,
          accountId,
          platform,
          left.map((f) => ({ ...f, zone: f.location, scan_id: st.scanId as number })),
          false,
          tally,
        );
        const wasOpen = new Set(oldFindings.map((f) => f.fingerprint));
        const back = [...newFps].filter((fp) => held.has(fp) && !wasOpen.has(fp));
        for (let i = 0; i < back.length; i += STEP_ROWS) {
          const part = back.slice(i, i + STEP_ROWS).map((fp) => [fp]);
          await this.#sink.tx((w) => w.deleteIn(entityId, accountId, "resolved_findings", ["fingerprint"], part));
        }
      }
      if (this.#applies("triage_events", platform) && inGroup("triage_events")) {
        const fresh = mode.kind !== "update" || read.resolved !== null || remake;
        const all = fresh
          ? new Set([
              ...newFps,
              ...(await this.#sink.all<{ fingerprint: string }>(entityId, S.HELD_FINGERPRINTS, [accountId, accountId])).map((r) => r.fingerprint),
            ])
          : new Set([...newFps].filter((fp) => !held.has(fp)));
        const fps = [...all];
        const watermark = Number(this.#meta.triage_watermark ?? Number.POSITIVE_INFINITY);
        const events = fps.length ? this.#read((c) => c.triageEventsOf(fps)).filter((e) => fresh || e.id <= watermark) : [];
        for (let i = 0; i < events.length; i += STEP_ROWS / 5) {
          const part = events.slice(i, i + STEP_ROWS / 5);
          await this.#sink.tx((w) => this.#writeEvents(w, placed() ?? st, part));
        }
        tally("triage_events", events.length);
      }
    }

    // Step 3: scans and their categories.
    if (this.#applies("scans", platform) && inGroup("scans")) await this.#syncScans(entityId, accountId, platform, tally);
    this.#log("info", `data project account=#${this.#position(accountId)} tables=${outputs.size} rows=${written} ms=${Date.now() - started}`);

    // Step 4: units, one item each.
    if (scan) {
      for (const p of this.#projectors.unit) {
        const mine = p.tables.filter((name) => this.#applies(name, platform));
        if (!mine.length) continue;
        const rewrite = mode.kind === "fresh" || (mode.kind === "groups" && mode.groups.has(p.group));
        if (mode.kind === "groups" && !rewrite) continue;
        const units = this.#read((_c) => {
          try {
            return p.units(scan);
          } catch {
            return [];
          }
        });
        const names = new Map(units.map((u) => [unitName(p.kind, u), u]));
        const stamps = this.#read((c) => this.#stamps(c, accountId, p.kind, [...names.values()]));
        const stored = await this.#sink.tx((w) => w.units(accountId));
        for (const [name, u] of names) {
          const ref: WorkRef = { kind: p.kind, accountId, unit: u };
          job.ref = ref;
          yield ref;
          if (!stillHere()) return;
          if (this.#skipped(ref)) {
            notes.skippedUnits[p.kind]++;
            await this.#deleteUnit(entityId, accountId, p, mine, unitValue(p.kind, name));
            await this.#sink.tx((w) => w.putUnits(accountId, new Map([[name, null]])));
            continue;
          }
          const stamp = stamps.get(u) ?? "";
          if (!rewrite && stored.get(name) === stamp) {
            // Its rows stay, and what the scan says of its tables still counts.
            const statuses = p.statuses?.(scan);
            if (statuses)
              countUnit(
                notes,
                mine,
                mine.map((table) => ({ table, status: statuses.get(table) ?? undefined })),
              );
            continue;
          }
          await this.#writeUnit(entityId, accountId, p, mine, u, name, stamp, scan, notes, rewrite && mode.kind === "groups", tally);
        }
        if (mode.kind !== "groups") {
          const gone = [...stored.keys()].filter((name) => unitKind(name) === p.kind && !names.has(name));
          for (const name of gone) {
            await this.#deleteUnit(entityId, accountId, p, mine, unitValue(p.kind, name));
            await this.#sink.tx((w) => w.putUnits(accountId, new Map([[name, null]])));
          }
        }
      }
    } else if (mode.kind === "update") {
      for (const p of this.#projectors.unit) {
        const mine = p.tables.filter((name) => this.#applies(name, platform));
        for (const name of mine) await this.#clear(entityId, accountId, this.#table(name) as TableDef);
      }
      const stored = await this.#sink.tx((w) => w.units(accountId));
      if (stored.size) await this.#sink.tx((w) => w.putUnits(accountId, new Map([...stored.keys()].map((u) => [u, null]))));
    }

    // Step 5: history, when it is filled; otherwise its fill-in goes on.
    const last: WorkRef = { kind: "account", accountId };
    job.ref = last;
    yield last;
    if (!stillHere()) return;
    const now = placed() as AccountState;
    if (scan && mode.kind === "update" && this.#table("account_days")) {
      if (now.historyFilled) {
        try {
          await this.#applyHistoryUpTo(now, scan.finished_at.slice(0, 10));
        } catch (e) {
          // A stop isn't a failure: the days applied so far are committed with history_day, and the next start applies
          // the rest. Resetting here would commit with the placement below and refill all of the account's history.
          if (e instanceof Stopped || e instanceof FloorReached) throw e;
          this.#log("error", `data history failed error=${errorClass(e)}`);
          now.historyFilled = false;
          now.historyDay = null;
          now.historyScanId = null;
          this.#qHistory.add(accountId);
        }
      } else this.#qHistory.add(accountId);
    }

    // Step 6: the last step.
    const computed = this.#statuses(now, scan, notes);
    // A partial rebuild says what it rebuilt and keeps the rest: its rows are written with the switch.
    const rebuilt = mode.kind === "groups" ? computed.filter((s) => inGroup(s.table)) : computed;
    const states =
      mode.kind === "groups"
        ? [...(this.#tableStates.get(accountId) ?? []).filter((s) => !inGroup(s.table) && this.#applies(s.table, platform)), ...rebuilt]
        : computed;
    const writeStatus = this.#applies("table_status", platform) && inGroup("table_status");
    const next: AccountState = {
      ...now,
      movingFrom: mode.kind === "update" ? null : now.movingFrom,
      scanId: mode.kind === "groups" ? now.scanId : (scan?.id ?? null),
      seq: mode.kind === "groups" ? now.seq : now.seq + 1,
      projectedAt: mode.kind === "groups" ? now.projectedAt : new Date(this.#clock()).toISOString(),
    };
    await this.#sink.tx(async (w) => {
      if (writeStatus) {
        await w.run(entityId, S.DELETE_TABLE_STATUS, [accountId]);
        const rows: Row[] = states.map((s) => ({
          table_name: s.table,
          state: s.state,
          reason: s.reason,
          scan_id: scan?.id ?? null,
          read_at: scan?.finished_at ?? null,
        }));
        if (rows.length)
          await w.insert(
            entityId,
            accountId,
            "table_status",
            rows.map((r) => cleanRow(r, this.#table("table_status") as TableDef)),
          );
      }
      await w.putAccount(next);
    });
    this.#accounts.set(accountId, next);
    if (mode.kind === "groups")
      this.#rebuiltStatus.set(accountId, { states: rebuilt, scanId: scan?.id ?? null, readAt: scan?.finished_at ?? null, written: writeStatus });
    else this.#tableStates.set(accountId, states);
    if (mode.kind === "update") {
      this.#entityPending.add(accountId);
      this.#queueEntity(entityId);
      this.#send({ t: "projected", accounts: [this.#projected(next)] });
      if (st0.movingFrom !== null) this.#placement();
    }
  }

  /** Whether the writer keeps a table itself rather than a projector. */
  #writerTable(name: string): boolean {
    return WRITER_TABLES.has(name);
  }

  #position(accountId: string): number {
    return [...this.#accounts.keys()].indexOf(accountId) + 1;
  }

  async #writeResolved(
    entityId: number,
    accountId: string,
    platform: ProviderId,
    rows: {
      fingerprint: string;
      scan_id: number;
      check_id: string;
      severity: string;
      category: string;
      zone: string | null;
      resource: string;
      title: string;
    }[],
    replaceAll: boolean,
    tally: (name: string, n: number) => void,
  ): Promise<void> {
    const t = this.#table("resolved_findings") as TableDef;
    const fps = rows.map((r) => r.fingerprint);
    const { history, triage } = this.#read((c) => ({ history: c.findingHistory(fps), triage: c.triageOf(fps) }));
    const out: Row[] = rows.map((r) => {
      const h = history.get(r.fingerprint);
      const tr = triage.get(r.fingerprint);
      return {
        fingerprint: r.fingerprint,
        last_scan_id: r.scan_id,
        check_id: r.check_id,
        severity: r.severity,
        category: r.category,
        location: r.zone,
        resource: r.resource,
        title: r.title,
        first_seen: h?.first_seen ?? null,
        last_seen: h?.last_seen ?? null,
        resolved_at: h?.resolved_at ?? null,
        triage_status: tr?.status ?? null,
        owner: tr?.owner ?? null,
        triaged_at: tr?.updatedAt ?? null,
        triaged_by: tr?.updatedBy ?? null,
      };
    });
    tally("resolved_findings", out.length);
    if (replaceAll) {
      const batch = new TxBatch(this.#sink);
      await this.#replace(batch, entityId, accountId, t, out);
      await batch.flush();
      return;
    }
    void platform;
    const { rows: prepared } = this.#prepareRows(t, out);
    for (let i = 0; i < prepared.length; i += STEP_ROWS) {
      const part = prepared.slice(i, i + STEP_ROWS);
      await this.#sink.tx(async (w) => {
        await w.deleteIn(
          entityId,
          accountId,
          "resolved_findings",
          ["fingerprint"],
          part.map((r) => [String(r.fingerprint)]),
        );
        await w.insert(entityId, accountId, "resolved_findings", part);
      });
    }
  }

  /** scans and scan_categories equal to the control store's kept scans. */
  async #syncScans(entityId: number, accountId: string, platform: ProviderId, tally: (name: string, n: number) => void): Promise<void> {
    const kept = this.#read((c) => c.keptScans(accountId));
    const latestDone = kept.filter((s) => s.status === "done").reduce<number | null>((m, s) => (m === null || s.id > m ? s.id : m), null);
    const stored = new Map(
      (await this.#sink.all<{ scan_id: unknown; latest: unknown }>(entityId, S.SCAN_ROWS, [accountId])).map((r) => [asNumber(r.scan_id), truthy(r.latest)]),
    );
    const keptIds = new Set(kept.map((s) => s.id));
    const withCategories = this.#applies("scan_categories", platform);
    const batch = new TxBatch(this.#sink);
    let pruned = false;
    for (const id of stored.keys()) {
      if (keptIds.has(id)) continue;
      pruned = true;
      await batch.add(2, async (w) => {
        await w.run(entityId, S.DELETE_SCAN, [accountId, id]);
        if (withCategories) await w.run(entityId, S.DELETE_SCAN_CATEGORIES, [accountId, id]);
      });
    }
    for (const s of kept) {
      const latest = s.id === latestDone;
      if (stored.has(s.id)) {
        if (stored.get(s.id) !== latest) await batch.add(1, (w) => w.run(entityId, S.SCAN_LATEST, [latest, accountId, s.id]));
        continue;
      }
      let counts: Record<string, number> | null = null;
      try {
        counts = s.status === "done" && s.counts ? (JSON.parse(s.counts) as Record<string, number>) : null;
      } catch {
        counts = null;
      }
      const row: Row = {
        scan_id: s.id,
        started_at: s.started_at,
        finished_at: s.finished_at,
        trigger: s.trigger,
        status: s.status,
        score: s.status === "done" ? s.score : null,
        critical: counts ? (counts.critical ?? 0) : null,
        high: counts ? (counts.high ?? 0) : null,
        medium: counts ? (counts.medium ?? 0) : null,
        low: counts ? (counts.low ?? 0) : null,
        info: counts ? (counts.info ?? 0) : null,
        api_calls: s.api_calls,
        error: s.error,
        latest,
      };
      let categories: Row[] = [];
      if (withCategories && s.status === "done" && s.category_totals) {
        try {
          const totals = JSON.parse(s.category_totals) as CategoryTotals;
          categories = Object.entries(totals).map(([category, v]) => ({ scan_id: s.id, category, weight: v.total, evaluated: v.evaluated }));
        } catch {
          categories = [];
        }
      }
      tally("scans", 1);
      tally("scan_categories", categories.length);
      await batch.add(1 + categories.length, async (w) => {
        await w.insert(entityId, accountId, "scans", [cleanRow(row, this.#table("scans") as TableDef)]);
        if (categories.length) {
          const t = this.#table("scan_categories") as TableDef;
          await w.insert(
            entityId,
            accountId,
            "scan_categories",
            categories.map((r) => cleanRow(r, t)),
          );
        }
      });
    }
    await batch.flush();
    if (pruned) {
      await this.#sink.tx(async (w) => {
        if (this.#applies("resolved_findings", platform)) await w.run(entityId, S.RESOLVED_ORPHANS, [accountId, accountId]);
        if (this.#applies("triage_events", platform) && this.#applies("resolved_findings", platform))
          await w.run(entityId, S.EVENT_ORPHANS, [accountId, accountId, accountId]);
      });
    }
  }

  /** Each unit's stamp: an image's cache entry's time, or the SHA-1 of a repository's dependencies blob. */
  #stamps(c: ControlBatch, accountId: string, kind: "image" | "repository", units: readonly string[]): Map<string, string> {
    const out = new Map<string, string>();
    if (kind === "image") {
      const stamps = c.imageStamps(accountId);
      for (const u of units) out.set(u, stamps.get(u.startsWith("img:") ? u : `img:${u}`) ?? "");
      return out;
    }
    for (const u of units) {
      const bytes = c.cacheBytes(accountId, `deps:${u}`);
      out.set(u, bytes ? createHash("sha1").update(bytes).digest("hex") : "");
    }
    return out;
  }

  async #deleteUnit(entityId: number, accountId: string, p: UnitProjector, tables: readonly string[], value: string): Promise<void> {
    const column = p.kind === "image" ? "image_key" : "repository";
    for (const name of tables) {
      const t = this.#table(name) as TableDef;
      if (!t.columns.some((c) => c.name === column)) continue;
      for (;;) {
        const bound = await this.#keyAt(entityId, accountId, t, null, TX_ROWS - 1, { column, value });
        await this.#sink.tx((w) => w.run(entityId, S.deleteUnit(t, column, !!bound), [accountId, value, ...(bound ?? [])]));
        if (!bound) break;
      }
    }
  }

  async #writeUnit(
    entityId: number,
    accountId: string,
    p: UnitProjector,
    tables: readonly string[],
    unit: string,
    name: string,
    stamp: string,
    scan: DoneScan,
    notes: Notes,
    keepStamp: boolean,
    tally: (name: string, n: number) => void,
  ): Promise<void> {
    const account = this.#read((c) => c.accounts().find((a) => a.id === accountId) ?? null);
    if (!account) return;
    let outputs: TableOutput[];
    try {
      outputs = this.#read((c) => {
        const out = p.project({ repo: c.repo, account, scan, unit, today: this.#today(), now: this.#clock() });
        return out.outputs.map((o) => ({ table: o.table, rows: [...o.rows], status: o.status }));
      });
    } catch (e) {
      // Its rows go and its stamp with them, so the next projection tries it again and the table says it is partial.
      this.#log("error", `data project ${p.kind} failed error=${errorClass(e)}`);
      notes.skippedUnits[p.kind]++;
      await this.#deleteUnit(entityId, accountId, p, tables, unitValue(p.kind, name));
      await this.#sink.tx((w) => w.putUnits(accountId, new Map([[name, null]])));
      return;
    }
    const column = p.kind === "image" ? "image_key" : "repository";
    const value = unitValue(p.kind, name);
    let old = 0;
    for (const t of tables) {
      const def = this.#table(t) as TableDef;
      if (def.columns.some((c) => c.name === column))
        old += asNumber((await this.#sink.all<{ n: unknown }>(entityId, S.countUnit(def, column), [accountId, value]))[0]?.n);
    }
    const prepared = new Map<string, Row[]>();
    for (const t of tables) prepared.set(t, []);
    for (const o of outputs) {
      const list = prepared.get(o.table);
      if (list) for (const r of o.rows) list.push(r);
    }
    countUnit(
      notes,
      tables,
      outputs.filter((o) => prepared.has(o.table)),
    );
    const rows = [...prepared].map(([t, list]) => ({ t, rows: this.#prepareRows(this.#table(t) as TableDef, list).rows }));
    const fresh = rows.reduce((n, r) => n + r.rows.length, 0);
    for (const r of rows) tally(r.t, r.rows.length);
    const stamps = new Map<string, string | null>([[name, stamp]]);
    if (old + fresh <= TX_ROWS) {
      await this.#sink.tx(async (w) => {
        for (const t of tables) {
          const def = this.#table(t) as TableDef;
          if (old && def.columns.some((c) => c.name === column)) await w.run(entityId, S.deleteUnit(def, column, false), [accountId, value]);
        }
        for (const r of rows) if (r.rows.length) await w.insert(entityId, accountId, r.t, r.rows);
        if (!keepStamp) await w.putUnits(accountId, stamps);
      });
      return;
    }
    // Over the cap: the unit's old rows go in key ranges, then its new rows in steps.
    if (old) await this.#deleteUnit(entityId, accountId, p, tables, value);
    for (const r of rows)
      for (let i = 0; i < r.rows.length; i += TX_ROWS) {
        const part = r.rows.slice(i, i + TX_ROWS);
        await this.#sink.tx((w) => w.insert(entityId, accountId, r.t, part));
      }
    if (!keepStamp) await this.#sink.tx((w) => w.putUnits(accountId, stamps));
  }

  /**
   * table_status for an account, first match wins: no scan; a table Keelson doesn't fill on the account's platform yet
   * (filledBy); the account skipped or its projector failed; what a projector (an entity projector's last pass, for its
   * tables) or every unit says is unknown; history not filled; units skipped; units some of which are unknown (packages
   * not read); a coverage source not ok; findings' skipped checks; then what a projector or a unit says is partial.
   */
  #statuses(st: AccountState, scan: DoneScan | null, notes: Notes): TableState[] {
    const coverage: Coverage[] = scan?.snap?.coverage ?? [];
    const skippedChecks = new Set(coverage.flatMap((c) => c.skippedChecks ?? []));
    const out: TableState[] = [];
    const accountSkipped = this.#skipped({ kind: "account", accountId: st.accountId });
    const entityGiven = this.#entityGiven.get(st.accountId);
    for (const t of this.#accountTables(st.platform)) {
      const s = (state: TableState["state"], reason: string | null): TableState => ({ table: t.name, state, reason });
      const given = notes.given.get(t.name) ?? entityGiven?.get(t.name) ?? undefined;
      const units = notes.unitStates.get(t.name);
      const skippedUnits = t.unit ? notes.skippedUnits[t.unit] : 0;
      const failing = [...new Set(coverage.filter((c) => !c.ok && c.key && t.coverage?.includes(c.key)).map((c) => c.label))];
      if (!scan) out.push(s("unknown", REASON.notScanned));
      else if (t.filledBy && !t.filledBy.includes(st.platform)) out.push(s("unknown", REASON.notFilled(st.platform)));
      else if (accountSkipped && !this.#writerTable(t.name)) out.push(s("unknown", REASON.failed));
      else if (notes.failed.has(t.name)) out.push(s("unknown", REASON.failed));
      else if (given?.state === "unknown") out.push(s("unknown", given.reason));
      else if (units && units.units > 0 && units.unknown === units.units) out.push(s("unknown", units.unknownReason));
      else if (HISTORY_TABLES.has(t.name) && !st.historyFilled) out.push(s("partial", REASON.history));
      else if (t.unit && skippedUnits > 0) out.push(s("partial", REASON.units(skippedUnits, t.unit)));
      else if (units && units.unknown > 0) out.push(s("partial", units.unknownReason));
      else if (failing.length) out.push(s("partial", REASON.couldntRead(failing)));
      else if (t.name === "findings" && skippedChecks.size) out.push(s("partial", REASON.skippedChecks(skippedChecks.size)));
      else if (given) out.push(s("partial", given.reason));
      else if (units && units.partial > 0) out.push(s("partial", units.partialReason));
      else out.push(s("read", null));
    }
    return out;
  }

  async #readTableStates(st: AccountState): Promise<TableState[]> {
    if (!this.#applies("table_status", st.platform)) return [];
    try {
      const rows = await this.#sink.all<{ table_name: string; state: TableState["state"]; reason: string | null }>(st.entityId, S.TABLE_STATUS_ROWS, [
        st.accountId,
      ]);
      return rows.map((r) => ({ table: r.table_name, state: r.state, reason: r.reason ?? null }));
    } catch {
      return [];
    }
  }

  // ── Class 3: entity passes ──────────────────────────────────────────────────────

  /**
   * Joins an entity's accounts: replaces the entity projectors' tables of each account. A projector runs when its hash
   * changed since its last run here (its accounts' scans and stamps, and what it alsoReads: the triage of its checks,
   * the addresses version, the day, the settings), or always in a build. One that throws keeps its tables' rows when
   * they were joined over the entity's accounts as they are now, says they are partial, and runs again at the next
   * trigger; when an account left or joined since (or the writer doesn't know), its tables are emptied instead, since
   * rows joined with an account that left would show another entity's data. A build's pass (`counts`) writes into new,
   * empty tables, so it keeps nothing, and leaves the live generation's hashes as they are. Returns the rows written.
   */
  async #entityPass(entityId: number, o: { counts?: Map<string, number>; tables?: ReadonlySet<string> } = {}): Promise<number> {
    // What the live generation's passes last joined says nothing of a build's new tables: there it is as if never run.
    const stored = o.counts ? undefined : this.#entityHashes.get(entityId);
    const keepHashes = (hashes: Map<string, { hash: string; joined: string }>) => {
      if (!o.counts) this.#entityHashes.set(entityId, hashes);
    };
    const accounts = [...this.#accounts.values()].filter((a) => a.entityId === entityId && a.movingFrom === null);
    const projectors = this.#projectors.entity;
    const done = (changed: ReadonlySet<string> = new Set()) => {
      const told = accounts.filter((a) => this.#entityPending.delete(a.accountId) || changed.has(a.accountId));
      if (told.length && !o.counts) this.#send({ t: "projected", accounts: told.map((a) => this.#projected(this.#accounts.get(a.accountId) ?? a)) });
    };
    if (!projectors.length || !accounts.length) {
      done();
      return 0;
    }
    const wanted = (name: string): boolean => !o.tables || o.tables.has(name);
    const tablesOf = (p: EntityProjector, st: AccountState): string[] => p.tables.filter((name) => wanted(name) && this.#applies(name, st.platform));
    const joined = JSON.stringify(accounts.map((a) => a.accountId).sort());
    if (this.#skipped({ kind: "entity", entityId })) {
      // Its tables stay as they were and say so, in the store and in what the host is told; but, as for a projector
      // that throws, only when they were joined over these very accounts. After a move or a removal (or a restart,
      // when the writer doesn't know) they may hold what an account that left showed, so they go.
      const givens = new Map<string, Map<string, GivenStatus>>();
      const hashes = new Map(stored ?? []);
      const batch = new TxBatch(this.#sink);
      let written = 0;
      for (const p of projectors) {
        const keep = hashes.get(projectorKey(p))?.joined === joined;
        for (const st of accounts)
          for (const name of tablesOf(p, st)) {
            if (!keep) written += await this.#replace(batch, entityId, st.accountId, this.#table(name) as TableDef, []);
            if (!givens.has(st.accountId)) givens.set(st.accountId, new Map());
            givens.get(st.accountId)?.set(name, { state: keep ? "partial" : "unknown", reason: REASON.entityPass });
          }
        if (keep) hashes.set(projectorKey(p), { hash: "", joined });
        else hashes.delete(projectorKey(p));
      }
      await batch.flush();
      keepHashes(hashes);
      const scans = this.#read((c) => this.#scansOf(c, accounts));
      done(await this.#entityStatuses(accounts, givens, scans, o));
      return written;
    }
    const stamps = new Map<string, string>();
    for (const st of accounts) stamps.set(st.accountId, JSON.stringify([...(await this.#sink.tx((w) => w.units(st.accountId)))].sort()));
    const base = JSON.stringify(accounts.map((a) => [a.accountId, a.scanId, stamps.get(a.accountId)]).sort());
    const today = this.#today();
    const read = this.#read((c) => {
      const entity = c.entities().find((e) => e.id === entityId);
      if (!entity) return null;
      const scanIds = accounts.flatMap((a) => (a.scanId === null ? [] : [a.scanId]));
      const triage = projectors.some((p) => p.alsoReads?.triage) ? [...c.triageStamps(scanIds)].sort(([a], [b]) => compareText(a, b)) : [];
      const addresses = projectors.some((p) => p.alsoReads?.addresses) ? `${c.addressesVersion()}|own:${c.ownVersion(entityId)}` : null;
      const settingsHash = projectors.some((p) => p.alsoReads?.settings) ? sha(JSON.stringify(c.settings())) : null;
      const hashes = projectors.map((p) =>
        sha(
          JSON.stringify([
            base,
            p.alsoReads?.triage ? triage.filter(([checkId]) => readsTriage(p, checkId)) : null,
            p.alsoReads?.addresses ? addresses : null,
            p.alsoReads?.day ? today : null,
            p.alsoReads?.settings ? settingsHash : null,
          ]),
        ),
      );
      const run = projectors.map(
        (p, i) => [...p.tables, ...Object.keys(p.columns ?? {})].some(wanted) && (o.counts !== undefined || stored?.get(projectorKey(p))?.hash !== hashes[i]),
      );
      if (!run.some(Boolean)) return { hashes, run, outputs: [], failed: new Set<number>(), scans: new Map<string, DoneScan>() };
      const controlAccounts = c.accounts().filter((a) => a.entityId === entityId);
      const scans = this.#scansOf(c, accounts);
      const book = c.book(entityId);
      const settings = c.settings();
      const outputs: { p: number; table: string; accountId: string; rows: Row[]; status: TableOutput["status"] }[] = [];
      const failed = new Set<number>();
      projectors.forEach((p, i) => {
        if (!run[i]) return;
        const mine: typeof outputs = [];
        try {
          for (const r of p.project({ repo: c.repo, entity, accounts: controlAccounts, scans, book, settings, today, now: this.#clock() }))
            mine.push({ p: i, table: r.table, accountId: r.accountId, rows: [...r.rows], status: r.status });
          outputs.push(...mine);
        } catch (e) {
          // Nothing it gave is written: a projector that stopped half-way would replace whole tables with part of them.
          failed.add(i);
          this.#log("error", `data entity pass failed error=${errorClass(e)}`);
        }
      });
      return { hashes, run, outputs, failed, scans };
    });
    if (!read) {
      done();
      return 0;
    }
    let written = 0;
    const givens = new Map<string, Map<string, GivenStatus>>();
    const give = (accountId: string, table: string, status: GivenStatus) => {
      if (!givens.has(accountId)) givens.set(accountId, new Map());
      givens.get(accountId)?.set(table, status);
    };
    const hashes = new Map(stored ?? []);
    const batch = new TxBatch(this.#sink);
    for (const [i, p] of projectors.entries()) {
      if (!read.run[i]) continue;
      if (read.failed.has(i)) {
        // Rows are kept only when they were joined over these very accounts: after a move or a removal they may hold
        // what an account that left showed, and the writer can't tell, so they go, as they did before a pass could fail.
        const keep = hashes.get(projectorKey(p))?.joined === joined;
        for (const st of accounts)
          for (const name of tablesOf(p, st)) {
            if (!keep) written += await this.#replace(batch, entityId, st.accountId, this.#table(name) as TableDef, []);
            give(st.accountId, name, { state: keep ? "partial" : "unknown", reason: REASON.entityPass });
          }
        if (keep) hashes.set(projectorKey(p), { hash: "", joined });
        else hashes.delete(projectorKey(p));
        continue;
      }
      const mine = read.outputs.filter((x) => x.p === i);
      for (const st of accounts) {
        for (const name of tablesOf(p, st)) {
          const outs = mine.filter((x) => x.table === name && x.accountId === st.accountId);
          const rows = outs.flatMap((x) => x.rows);
          written += await this.#replace(batch, entityId, st.accountId, this.#table(name) as TableDef, rows);
          o.counts?.set(name, (o.counts.get(name) ?? 0) + rows.length);
          give(st.accountId, name, worst(outs.map((x) => x.status)));
        }
        for (const [name, columns] of Object.entries(p.columns ?? {})) {
          const t = this.#table(name);
          if (!t || !appliesTo(t, st.platform) || !wanted(name)) continue;
          const rows = mine.filter((x) => x.table === name && x.accountId === st.accountId).flatMap((x) => x.rows);
          if (!rows.length) continue;
          const stored = await this.#sink.all<Record<string, unknown>>(entityId, S.selectColumns(t, columns), [st.accountId]);
          const defs = columnsOf(t);
          const now = new Map(
            stored.map((r) => [
              JSON.stringify(t.key.map((k) => r[k] as SqlValue).map((v) => (typeof v === "bigint" ? v.toString() : v))),
              columns.map((c) => jsonOf(r[c])),
            ]),
          );
          const changed: SqlValue[][] = [];
          for (const row of rows) {
            const key = this.#keyOf(t, cleanRow(row, t));
            const id = JSON.stringify(key.map((v) => (typeof v === "bigint" ? v.toString() : v)));
            const current = now.get(id);
            if (!current) continue;
            const values = columns.map((c) => sqliteValue(row[c] ?? null, defs.find((d) => d.name === c) as (typeof defs)[number], t.name));
            if (values.every((v, k) => jsonOf(v) === current[k])) continue;
            changed.push([...values, st.accountId, ...key]);
          }
          // A runMany per step: on PostgreSQL a statement per row was a round trip per row.
          for (let j = 0; j < changed.length; j += STEP_ROWS) {
            const slice = changed.slice(j, j + STEP_ROWS);
            await batch.add(slice.length, (w) => w.runMany(entityId, S.updateColumns(t, columns), slice));
          }
        }
      }
      hashes.set(projectorKey(p), { hash: read.hashes[i], joined });
    }
    await batch.flush();
    // Its hash isn't kept for a projector that threw, so the next trigger runs it again.
    keepHashes(hashes);
    done(await this.#entityStatuses(accounts, givens, read.scans, o));
    return written;
  }

  /** The done scans the writer projected of these accounts, parsed. */
  #scansOf(c: ControlBatch, accounts: readonly AccountState[]): Map<string, DoneScan> {
    const scans = new Map<string, DoneScan>();
    for (const st of accounts) {
      if (st.scanId === null) continue;
      const scan = c.scan(st.accountId, st.scanId);
      if (scan) scans.set(st.accountId, scan);
    }
    return scans;
  }

  /**
   * What an entity pass said of each account's tables, kept for #statuses and applied: the tables' statuses worked out
   * again (no scan, filledBy and coverage still come first), written to table_status and the account's table states, or,
   * in a partial rebuild, to what the rebuild writes with its switch. Returns the accounts whose states changed.
   */
  async #entityStatuses(
    accounts: readonly AccountState[],
    givens: ReadonlyMap<string, ReadonlyMap<string, GivenStatus>>,
    scans: ReadonlyMap<string, DoneScan>,
    o: { counts?: Map<string, number> },
  ): Promise<Set<string>> {
    const changed = new Set<string>();
    for (const st of accounts) {
      const mine = givens.get(st.accountId);
      if (!mine?.size) continue;
      const kept = this.#entityGiven.get(st.accountId) ?? new Map<string, GivenStatus>();
      for (const [name, status] of mine) kept.set(name, status);
      this.#entityGiven.set(st.accountId, kept);
      const scan = scans.get(st.accountId) ?? null;
      const computed = this.#statuses(st, scan, newNotes()).filter((s) => mine.has(s.table));
      const rebuilt = o.counts ? this.#rebuiltStatus.get(st.accountId) : undefined;
      if (rebuilt) {
        rebuilt.states = rebuilt.states.map((s) => computed.find((x) => x.table === s.table) ?? s);
        // Written with the switch, unless the rebuild already wrote its table_status.
        if (!rebuilt.written) continue;
      } else {
        const current = this.#tableStates.get(st.accountId) ?? [];
        const same = computed.every((x) => {
          const now = current.find((s) => s.table === x.table);
          return now?.state === x.state && (now.reason ?? null) === (x.reason ?? null);
        });
        if (same) continue;
        const next = current.map((s) => computed.find((x) => x.table === s.table) ?? s);
        for (const x of computed) if (!next.some((s) => s.table === x.table)) next.push(x);
        this.#tableStates.set(st.accountId, next);
        changed.add(st.accountId);
      }
      if (!this.#applies("table_status", st.platform)) continue;
      const statusTable = this.#table("table_status") as TableDef;
      await this.#sink.tx(async (w) => {
        for (const x of computed) await w.run(st.entityId, S.DELETE_TABLE_STATUS_OF, [st.accountId, x.table]);
        const rows: Row[] = computed.map((x) => ({
          table_name: x.table,
          state: x.state,
          reason: x.reason,
          scan_id: scan?.id ?? null,
          read_at: scan?.finished_at ?? null,
        }));
        if (rows.length)
          await w.insert(
            st.entityId,
            st.accountId,
            "table_status",
            rows.map((r) => cleanRow(r, statusTable)),
          );
      });
    }
    return changed;
  }

  // ── Class 4: history ────────────────────────────────────────────────────────────

  /** One day of an account's history fill-in, then the next day is queued. */
  async #fillHistory(accountId: string): Promise<void> {
    const st = this.#accounts.get(accountId);
    if (!st || st.scanId === null || st.historyFilled || st.movingFrom !== null) {
      this.#historyTick(0, 0);
      return;
    }
    const ctl = this.#read((c) => ({
      settings: c.settings(),
      scans: c
        .keptScans(accountId)
        .filter((s) => s.status === "done" && s.finished_at)
        .map((s) => ({ id: s.id, finished_at: s.finished_at as string })),
    }));
    const today = this.#today();
    const { first } = this.#history.historyWindow(today, ctl.settings.retentionDays);
    const days = this.#history.standingScans(ctl.scans, first, today);
    if (st.historyDay && st.historyDay < first) {
      const ref: WorkRef = { kind: "history", accountId, day: first };
      if (this.#skipped(ref)) {
        this.#historyTick(0, days.length);
        return;
      }
      this.#send({ t: "working", work: ref });
      await this.#restartHistory(st);
    }
    // A day already applied comes again only when its own scan is still to apply (after the seed of the window's first day).
    const done = st.historyDay;
    const todo = done ? days.filter((d) => d.day > done || (d.day === done && !d.carried && d.scanId !== st.historyScanId)) : days;
    const day = todo[0];
    if (!day) {
      await this.#finishHistory(st);
      this.#historyTick(0, 0);
      return;
    }
    // Progress in days: what every account waiting for its history still has to read.
    if (!this.#historyProgress) {
      let total = todo.length;
      for (const id of this.#qHistory) {
        const other = this.#accounts.get(id);
        if (other && !other.historyFilled) total += days.length;
      }
      this.#historyProgress = { done: 0, total };
    }
    const ref: WorkRef = { kind: "history", accountId, day: day.day };
    // A skipped day leaves the history partial: the fill-in stops there.
    if (this.#skipped(ref)) {
      this.#historyTick(0, todo.length);
      return;
    }
    this.#send({ t: "working", work: ref });
    // The window's first day is seeded from the scan that stood the day before it, when there is one: what it held
    // starts there without counting as opened. A scan that also finished that day is then applied on top of it, as it
    // is for an account whose first scan is in the window, so the day is carried only when no scan finished on it.
    const seed = scanBefore(ctl.scans, first);
    if (!done && seed) {
      await this.#applyDay(st, { day: day.day, scanId: seed.id, carried: true }, true);
      if (!day.carried) await this.#applyDay(st, day, false, seed.id);
    } else if (seed && done === first && day.day === first && st.historyScanId === seed.id) await this.#applyDay(st, day, false, seed.id);
    else await this.#applyDay(st, day, false);
    if (todo.length === 1) {
      await this.#finishHistory(st);
      this.#historyTick(1, 0);
      return;
    }
    // The same account goes on until it is filled, ahead of the others.
    this.#qHistory = new Set([accountId, ...this.#qHistory]);
    this.#historyTick(1, 0);
  }

  /** The fill-in's progress: days done, or days given up; cleared once nothing waits. */
  #historyTick(done: number, dropped: number): void {
    const p = this.#historyProgress;
    if (p) {
      p.done += done;
      p.total = Math.max(p.done, p.total - dropped);
    }
    if (!this.#qHistory.size) {
      this.#historyProgress = null;
      if (!this.#build) this.#progress = null;
    } else if (p && !this.#build) this.#progress = { done: p.done, total: p.total, unit: "days" };
    if (!this.#build && Date.now() - this.#lastProgress >= PROGRESS_GAP_MS) {
      this.#lastProgress = Date.now();
      this.#status();
    }
  }

  async #finishHistory(st: AccountState): Promise<void> {
    st.historyFilled = true;
    const states = (this.#tableStates.get(st.accountId) ?? []).map((s) =>
      HISTORY_TABLES.has(s.table) && s.reason === REASON.history ? { ...s, state: "read" as const, reason: null } : s,
    );
    await this.#sink.tx(async (w) => {
      await w.putAccount(st);
      if (this.#applies("table_status", st.platform))
        for (const name of HISTORY_TABLES) {
          if (!this.#applies(name, st.platform)) continue;
          await w.run(st.entityId, S.STATUS_READ, [st.accountId, name, REASON.history]);
        }
    });
    this.#tableStates.set(st.accountId, states);
    this.#send({ t: "projected", accounts: [this.#projected(st)] });
  }

  /**
   * A day before history_day whose standing scan isn't the one its account_days row names: a scan that finished on it
   * was projected after the midnight refresh had carried the next day with the scan before it. History goes back to the
   * day before that one, so the day is applied with its scan and the carried days after it are carried again, as a
   * rebuild of the same scans makes them. Only carried days can follow it: a scan that finished later would have been
   * projected with it. When they don't, or the day is the first the history holds (the one a fill-in seeds), the history
   * is read again from the start, and this returns false. A fill-in needs none of it: it reads the kept scans for each
   * day it applies, and ends with today, so no scan can finish on a day it has passed while it goes on.
   */
  async #rewind(st: AccountState, days: readonly { day: string; scanId: number; carried: boolean }[]): Promise<boolean> {
    const last = st.historyDay;
    if (!last || !days.length || days[0].day >= last) return true;
    const stored = new Map<string, { scanId: number; carried: boolean }>();
    for (const r of await this.#sink.all<{ day: unknown; scan_id: unknown; carried: unknown }>(st.entityId, S.DAY_SCANS, [st.accountId, days[0].day, last]))
      stored.set(String(r.day).slice(0, 10), { scanId: asNumber(r.scan_id), carried: Number(r.carried) === 1 });
    const i = days.findIndex((d) => d.day < last && stored.get(d.day)?.scanId !== d.scanId);
    if (i < 0) return true;
    const from = days[i].day;
    const onlyCarried = [...stored].every(([day, r]) => day <= from || r.carried);
    if (i === 0 || !onlyCarried) {
      await this.#restartHistory(st);
      return false;
    }
    // In memory only: applying the day writes history_day with it, and a stop before then finds the same day again.
    st.historyDay = days[i - 1].day;
    st.historyScanId = days[i - 1].scanId;
    return true;
  }

  /** Applies the days after history_day up to the new scan's day, redoing history_day when a later scan replaced it. */
  async #applyHistoryUpTo(st: AccountState, scanDay: string): Promise<void> {
    const ctl = this.#read((c) => ({
      settings: c.settings(),
      scans: c
        .keptScans(st.accountId)
        .filter((s) => s.status === "done" && s.finished_at)
        .map((s) => ({ id: s.id, finished_at: s.finished_at as string })),
    }));
    const { first } = this.#history.historyWindow(this.#today(), ctl.settings.retentionDays);
    if (st.historyDay && st.historyDay < first) {
      // The fill-in reads it again from the scans kept, with the new scan's findings in the findings table.
      await this.#restartHistory(st);
      return;
    }
    const days = this.#history.standingScans(ctl.scans, first, scanDay < this.#today() ? this.#today() : scanDay);
    if (!(await this.#rewind(st, days))) return;
    for (const d of days) {
      if (st.historyDay && d.day < st.historyDay) continue;
      if (st.historyDay && d.day === st.historyDay && d.scanId === st.historyScanId) continue;
      if (d.day > scanDay && d.day > this.#today()) break;
      await this.#applyDay(st, d, false);
    }
  }

  /** One day of history: a carried day copies the day before; a scanned day goes through applyDay. */
  async #applyDay(st: AccountState, d: { day: string; scanId: number; carried: boolean }, seed: boolean, before?: number | null): Promise<void> {
    const entityId = st.entityId;
    const accountId = st.accountId;
    // Days no scan finished on, between the last applied day and this one, are carried first.
    if (st.historyDay && !seed) {
      for (let day = nextDay(st.historyDay); day < d.day; day = nextDay(day)) await this.#carry(st, day, st.historyScanId as number);
    }
    if (d.carried && !seed) {
      await this.#carry(st, d.day, d.scanId);
      return;
    }
    const prevDay = isoDate(Date.parse(`${d.day}T00:00:00.000Z`) - DAY_MS);
    const open = await this.#sink.all<SpanRowStored>(entityId, S.OPEN_SPANS, [accountId]);
    const ofDay = await this.#sink.all<SpanRowStored>(entityId, S.SPANS_OF_DAY, [accountId, d.day, d.day]);
    const findings: DayFinding[] =
      d.scanId === st.scanId && this.#applies("findings", st.platform)
        ? (await this.#sink.all<DayFinding>(entityId, S.DAY_FINDINGS, [accountId])).map((f) => ({ ...f }))
        : this.#read((c) =>
            c.fingerprints(d.scanId).map((f) => ({ fingerprint: f.fingerprint, check_id: f.check_id, severity: f.severity, category: f.category })),
          );
    const change = this.#history.applyDay(
      {
        open: open.map(spanOf),
        ofDay: ofDay.map(spanOf),
        previousDayScanId: before !== undefined ? before : st.historyDay === prevDay ? st.historyScanId : null,
      },
      d.day,
      d.scanId,
      findings,
      { seed },
    );
    const spans = this.#table("finding_spans") as TableDef;
    // A put span replaces the stored span of its key, so that one is deleted first. Only a span just read can be stored
    // under a put span's key: every put span is one of `open` or `ofDay` or starts on the day, and a stored span that
    // starts on the day is one of `ofDay`. The rest (on a first build, every span) are new, and their deletes would
    // find nothing.
    const read = new Set<string>();
    for (const s of [...open, ...ofDay]) read.add(`${String(s.fingerprint)}\u0000${String(s.first_day).slice(0, 10)}`);
    const del: KeyTuple[] = [
      ...change.deleteSpans.map((s) => [s.fingerprint, s.first_day]),
      ...change.putSpans.filter((s) => read.has(`${s.fingerprint}\u0000${s.first_day}`)).map((s) => [s.fingerprint, s.first_day]),
    ];
    const writes = del.length + change.putSpans.length + change.daily.length + 1;
    // One statement per step: on PostgreSQL a statement per span was a round trip per span.
    const run = async (w: SinkTx, part: KeyTuple[]) => {
      for (let i = 0; i < part.length; i += STEP_ROWS) await w.deleteIn(entityId, accountId, "finding_spans", SPAN_KEY, part.slice(i, i + STEP_ROWS));
    };
    if (writes <= TX_ROWS) {
      const putSpans = this.#prepareRows(spans, change.putSpans as unknown as Row[]).rows;
      await this.#sink.tx(async (w) => {
        await run(w, del);
        if (putSpans.length) await w.insert(entityId, accountId, "finding_spans", putSpans);
        await this.#writeDay(w, st, d.day, change.daily, change.accountDay);
        st.historyDay = d.day;
        st.historyScanId = d.scanId;
        await w.putAccount(st);
      });
      return;
    }
    // Too many for one transaction. Each one deletes the stored spans of some keys and writes their new versions with
    // them, so a stop (or a crash) between two leaves every key either as it was or as the day makes it, never gone:
    // applying the day again then finds a span that ended on it by its resolved_day, as it finds one it didn't reach.
    // Spans that are only deleted started on the day and are undone by applying it again anyway.
    for (let i = 0; i < change.deleteSpans.length; i += STEP_ROWS) {
      const part: KeyTuple[] = change.deleteSpans.slice(i, i + STEP_ROWS).map((s) => [s.fingerprint, s.first_day]);
      await this.#sink.tx((w) => run(w, part));
    }
    for (let i = 0; i < change.putSpans.length; i += STEP_ROWS) {
      const chunk = change.putSpans.slice(i, i + STEP_ROWS);
      const gone: KeyTuple[] = chunk.filter((s) => read.has(`${s.fingerprint}\u0000${s.first_day}`)).map((s) => [s.fingerprint, s.first_day]);
      const part = this.#prepareRows(spans, chunk as unknown as Row[]).rows;
      await this.#sink.tx(async (w) => {
        await run(w, gone);
        await w.insert(entityId, accountId, "finding_spans", part);
      });
    }
    await this.#sink.tx(async (w) => {
      await this.#writeDay(w, st, d.day, change.daily, change.accountDay);
      st.historyDay = d.day;
      st.historyScanId = d.scanId;
      await w.putAccount(st);
    });
  }

  /**
   * History that stops before the window's first day (the data layer was off, or the writer failed, for longer than the
   * window while scans went on) is read again from the start, as a rebuild reads it: the account's history rows go, and
   * the fill-in seeds the window's first day from the kept scan that stood the day before it, or starts at the first
   * kept scan in the window. Going on from the last day applied instead seeded from a scan the control store had often
   * pruned, which read as nothing open, and kept spans that ended on days a rebuild has no row for.
   *
   * The rows go first and the account's state after: a stop in between finds history still behind the window, and
   * starts again.
   */
  async #restartHistory(st: AccountState): Promise<void> {
    for (const name of HISTORY_TABLES) {
      const t = this.#table(name);
      if (t && this.#applies(name, st.platform)) await this.#clear(st.entityId, st.accountId, t);
    }
    st.historyDay = null;
    st.historyScanId = null;
    st.historyFilled = false;
    const states = (this.#tableStates.get(st.accountId) ?? []).map((s) =>
      HISTORY_TABLES.has(s.table) && s.state === "read" ? { ...s, state: "partial" as const, reason: REASON.history } : s,
    );
    await this.#sink.tx(async (w) => {
      await w.putAccount(st);
      if (this.#applies("table_status", st.platform))
        for (const s of states)
          if (HISTORY_TABLES.has(s.table) && s.reason === REASON.history) await w.run(st.entityId, S.STATUS_PARTIAL, [REASON.history, st.accountId, s.table]);
    });
    this.#tableStates.set(st.accountId, states);
    this.#send({ t: "projected", accounts: [this.#projected(st)] });
    if (st.scanId !== null && st.movingFrom === null) this.#qHistory.add(st.accountId);
  }

  async #carry(st: AccountState, day: string, scanId: number): Promise<void> {
    const prevDay = isoDate(Date.parse(`${day}T00:00:00.000Z`) - DAY_MS);
    const previous = await this.#sink.all<Record<string, unknown>>(st.entityId, S.DAILY_OF_DAY, [st.accountId, prevDay]);
    const daily = this.#table("finding_daily") as TableDef;
    const prev: Row[] = previous.map((r) => Object.fromEntries(daily.columns.map((c) => [c.name, cellOf(r[c.name], c)])));
    const { daily: rows, accountDay } = this.#history.carryDay(day, scanId, prev);
    await this.#sink.tx(async (w) => {
      await this.#writeDay(w, st, day, rows, accountDay);
      st.historyDay = day;
      st.historyScanId = scanId;
      await w.putAccount(st);
    });
  }

  async #writeDay(w: SinkTx, st: AccountState, day: string, daily: readonly Row[], accountDay: Row): Promise<void> {
    await w.run(st.entityId, S.DELETE_ACCOUNT_DAY, [st.accountId, day]);
    await w.run(st.entityId, S.DELETE_FINDING_DAILY, [st.accountId, day]);
    if (daily.length) await w.insert(st.entityId, st.accountId, "finding_daily", this.#prepareRows(this.#table("finding_daily") as TableDef, daily).rows);
    await w.insert(st.entityId, st.accountId, "account_days", [cleanRow(accountDay, this.#table("account_days") as TableDef)]);
  }

  // ── Reconcile and the daily refresh ─────────────────────────────────────────────

  /** Compares the control store with the data store and queues what differs. */
  #reconcile(): void {
    if (this.#generation === null || this.#build || this.#state === "failed" || this.#stopping) return;
    let ctl: {
      hash: string;
      latest: Map<string, number>;
      triageMax: number;
      addresses: string;
      own: boolean;
      checks: string;
      settings: string;
      missed: string[];
    };
    try {
      ctl = this.#read((c) => {
        const entities = c.entities();
        const accounts = c.accounts();
        const watermark = Number(this.#meta.triage_watermark ?? 0) || 0;
        const triageMax = c.triageMax();
        return {
          hash: this.#accountsHash(entities, accounts),
          latest: c.latestScanIds(),
          triageMax,
          addresses: c.addressesVersion(),
          own: this.#ownChanged(c).length > 0,
          checks: sha(JSON.stringify(c.overrides())),
          settings: sha(JSON.stringify(c.settings())),
          // Every fingerprint above the watermark, not one step's: #appendEvents appends every event and moves the
          // watermark past them all, so a finding whose event wasn't among those retriaged would never be.
          missed: triageMax > watermark ? c.triageFingerprintsAfter(watermark) : [],
        };
      });
    } catch (e) {
      this.#log("warn", `data reconcile failed error=${errorClass(e)}`);
      return;
    }
    this.#enqueue(() => {
      if (ctl.hash !== this.#meta.accounts_hash) this.#qAccounts = true;
      for (const [accountId, scanId] of ctl.latest) {
        const st = this.#accounts.get(accountId);
        if (st && st.movingFrom === null && st.scanId !== scanId && this.#job?.accountId !== accountId) this.#qProjections.add(accountId);
      }
      // A move that failed part way goes on: its own projection catches up with the latest scan.
      for (const st of this.#accounts.values()) if (st.movingFrom !== null && this.#moveJob?.accountId !== st.accountId) this.#qMoves.add(st.accountId);
      for (const fp of ctl.missed) this.#qTriage.add(fp);
      if (ctl.addresses !== this.#meta.addresses_version) this.#qAddresses = null;
      if (ctl.own) this.#qOwn = true;
      if (ctl.checks !== this.#meta.checks_hash) this.#qChecks = true;
      if (ctl.settings !== this.#meta.settings_hash) this.#qSettings = true;
      if (this.#meta.today !== this.#today()) this.#qRefresh = true;
      for (const st of this.#accounts.values())
        if (st.scanId !== null && !st.historyFilled && this.#table("account_days") && this.#job?.accountId !== st.accountId) this.#qHistory.add(st.accountId);
    });
    // Statistics for every table that needs them, not only those the writer's connection read.
    this.#qMaintenance = true;
  }

  /** The daily refresh: what depends on the date, set-based, per account. */
  async #refresh(): Promise<void> {
    const today = this.#today();
    const now = this.#clock();
    const thirtyDaysAgo = new Date(now - 30 * DAY_MS).toISOString();
    const settings = this.#read((c) => c.settings());
    let first: string | null = null;
    try {
      first = this.#history.historyWindow(today, settings.retentionDays).first;
    } catch {
      first = null;
    }
    const findings = this.#table("findings");
    const spans = this.#table("finding_spans");
    for (const st of [...this.#accounts.values()]) {
      if (st.movingFrom !== null) continue;
      let findingsChanged = 0;
      // Each statement changes a finding or a span once, so a key range of 25,000 stays within 50,000 rows.
      if (findings && this.#applies("findings", st.platform))
        await this.#inRanges(st.entityId, st.accountId, findings, async (w, r) => {
          findingsChanged += await w.run(st.entityId, S.ranged(S.OVERDUE, findings, r), [st.accountId, today, ...r.params]);
          findingsChanged += await w.run(st.entityId, S.ranged(S.ACCEPT_EXPIRED, findings, r), [today, st.accountId, today, ...r.params]);
        });
      await this.#sink.tx(async (w) => {
        if (this.#applies("images", st.platform)) await w.run(st.entityId, S.IMAGES_STORED, [st.accountId, thirtyDaysAgo]);
      });
      // Past a gap longer than the window, the days to carry from are gone: the history is read again, as a rebuild reads it.
      const behind = first !== null && st.historyDay !== null && st.historyDay < first && this.#table("account_days") !== undefined;
      if (behind) {
        try {
          await this.#restartHistory(st);
        } catch (e) {
          // History still behind the window is read again at the next refresh, or the account's next scan.
          if (e instanceof Stopped || e instanceof FloorReached) throw e;
          this.#log("error", `data history restart failed error=${errorClass(e)}`);
        }
      } else if (first) {
        // The window moves on as a rebuild of the same scans would make it: a span from before it begins on its first
        // day with the scan that stood the day before. The spans go first and that day's row after them: a stop between
        // two of their transactions finds the row again on the next run, and the spans already clamped are left as they
        // are. Deleting the row first left the rest with the scan they started with.
        const windowStart = first;
        const dayBefore = isoDate(Date.parse(`${first}T00:00:00.000Z`) - DAY_MS);
        const days = this.#table("account_days") !== undefined && this.#applies("account_days", st.platform);
        let standing: number | null = null;
        if (days) {
          const row = (await this.#sink.all<{ scan_id: unknown }>(st.entityId, S.DAY_SCAN, [st.accountId, dayBefore]))[0];
          standing = row && row.scan_id !== null && row.scan_id !== undefined ? asNumber(row.scan_id) : null;
        }
        if (spans && this.#applies("finding_spans", st.platform))
          await this.#inRanges(st.entityId, st.accountId, spans, async (w, r) => {
            await w.run(st.entityId, S.ranged(S.SPANS_RESOLVED_BEFORE, spans, r), [st.accountId, windowStart, ...r.params]);
            await w.run(st.entityId, S.ranged(S.SPANS_CLASH, spans, r), [st.accountId, windowStart, st.accountId, windowStart, ...r.params]);
            await w.run(st.entityId, S.ranged(S.SPANS_CLAMP, spans, r), [windowStart, standing, st.accountId, windowStart, ...r.params]);
          });
        if (days)
          await this.#sink.tx(async (w) => {
            await w.run(st.entityId, S.ACCOUNT_DAYS_BEFORE, [st.accountId, windowStart]);
            await w.run(st.entityId, S.FINDING_DAILY_BEFORE, [st.accountId, windowStart]);
          });
      }
      if (!behind && st.historyFilled && st.historyDay && st.historyDay < today && st.historyScanId !== null) {
        try {
          const standing = st.historyScanId as number;
          for (let day = nextDay(st.historyDay as string); day <= today; day = nextDay(day)) await this.#carry(st, day, standing);
        } catch (e) {
          // A stop isn't a failure: the refresh ends without saying the day is done, so it runs again at the next start.
          if (e instanceof Stopped || e instanceof FloorReached) throw e;
          this.#log("error", `data history carry failed error=${errorClass(e)}`);
        }
      }
      if (findingsChanged) await this.#rescore(st);
    }
    await this.#sink.tx(async (w) => {
      if (this.#table("settings")) await w.run(0, S.SETTINGS_TODAY, [today]);
      await w.setMeta({ today });
    });
    this.#meta.today = today;
    // Projectors that read the day: an accepted risk past its date is open again.
    if (this.#projectors.entity.some((p) => p.alsoReads?.day))
      for (const entityId of new Set([...this.#accounts.values()].filter((a) => a.movingFrom === null).map((a) => a.entityId))) this.#queueEntity(entityId);
  }
}

/** A build step on the skip list fails the build. */
class BuildSkipped extends Error {
  constructor() {
    super("A step of the build stopped the writer twice, so the build was given up.");
    this.name = "BuildSkipped";
  }
}

type SpanRowStored = Record<keyof SpanRow, unknown>;

function spanOf(r: SpanRowStored): SpanRow {
  return {
    fingerprint: String(r.fingerprint),
    check_id: String(r.check_id),
    severity: String(r.severity),
    category: String(r.category),
    first_day: String(r.first_day).slice(0, 10),
    first_scan_id: asNumber(r.first_scan_id),
    last_scan_id: r.last_scan_id === null || r.last_scan_id === undefined ? null : asNumber(r.last_scan_id),
    resolved_day: r.resolved_day === null || r.resolved_day === undefined ? null : String(r.resolved_day).slice(0, 10),
    resolved_scan_id: r.resolved_scan_id === null || r.resolved_scan_id === undefined ? null : asNumber(r.resolved_scan_id),
  };
}

/** __kd_x_units' name of a unit: "img:<cache key>" or "repo:<name>". */
function unitName(kind: "image" | "repository", unit: string): string {
  return kind === "image" ? (unit.startsWith("img:") ? unit : `img:${unit}`) : `repo:${unit}`;
}
function unitKind(name: string): "image" | "repository" {
  return name.startsWith("img:") ? "image" : "repository";
}
/** The value a unit's rows carry in their unit column: image_key or the repository's name. */
function unitValue(kind: "image" | "repository", name: string): string {
  return kind === "image" ? imageKeyOf(name) : name.slice("repo:".length);
}

/** What triage makes of a finding, as toFinding computes it. */
export function triageValues(
  t: Triage | null,
  severity: Severity,
  firstSeen: string | null,
  sla: SlaDays,
  today: string,
): { triageStatus: string | null; status: string; settled: boolean; due: string | null; overdue: boolean } {
  const status = effectiveStatus(t, today);
  const settled = isSettled(status);
  const due = dateOf(dueDate(severity, firstSeen, t, sla));
  return { triageStatus: t?.status ?? null, status, settled, due, overdue: !settled && due !== null && due < today };
}
