// SQLite's engine: the query processes, on the main side. It forks them, sends
// each job to an idle one (one whose page cache is warm for the same scope when it can),
// reads the result pipe's frames, enforces the time limit, and replaces a process that a
// guard killed or that crashed.
//
// Rows pass through as bytes: the main process reads frame headers only and hands row
// payloads on without parsing them, and it stops reading the pipe while a chunk waits to
// be taken, so a slow reader holds the query back instead of filling memory.
// Every stop is a SIGKILL: SQLite can't be interrupted from outside, and a process killed
// mid-statement leaves nothing behind, since it only reads.

import type { ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, rmSync } from "node:fs";
import type { Readable } from "node:stream";
import { join } from "node:path";
import type { EngineStats } from "../../shared/data/api.ts";
import { columnsOf, TABLES } from "../../shared/data/catalog.ts";
import { MSG } from "../../shared/data/messages.ts";
import { drainOutput, forkChild } from "../child/fork.ts";
import { FRAME_END, FRAME_HEADER_BYTES, FRAME_ROWS, type FromQuery, readFrameHeader, type ToQuery } from "../child/ipc.ts";
import type { EngineReport, QueryEngine } from "../engine.ts";
import { DataUnavailable, QueryError } from "../errors.ts";
import { gateKeyOf } from "../gate.ts";
import { QUERY_ENTRY } from "../paths.ts";
import type { DataConfig, EngineEnd, EngineExport, EngineHead, EngineResult, QueryJob, Tuning } from "../types.ts";

const MIB = 1024 * 1024;
const MINUTE = 60_000;
/** Query processes of a lazy budget exit after this long without a job. */
const IDLE_MS = 10 * MINUTE;
/** The crash pause doubles to this, and falls back after this long without another crash. */
const PAUSE_MAX_MS = 10 * MINUTE;
const QUIET_MS = 10 * MINUTE;
/** A statement that took two processes down within this long is refused for an hour. */
const QUARANTINE_WINDOW_MS = 10 * MINUTE;
const QUARANTINE_MS = 60 * MINUTE;
/** Starts in a row that fail before the engine is `failed`. */
const FAILED_STARTS = 3;
/** The elapsed times p50 and p95 are taken over. */
const SAMPLES = 200;
/** V8 needs some heap to start at all, whatever the guard's limit. */
const MIN_HEAP_MB = 32;

/** Why the pool stopped a process itself. */
type Kill = "timeout" | "cancel" | "pressure" | "dropped" | "stop" | "idle";

interface Child {
  n: number;
  proc: ChildProcess;
  dir: string;
  /** The generation it has open and is ready on; null while it opens one. */
  generation: number | null;
  /** It has been ready once: an exit before that is a failed start. */
  started: boolean;
  job: Running | null;
  /** The scope signature of its last job. */
  scope: string | null;
  lastUsed: number;
  kill: Kill | null;
  /** The watchdog's reason line (fd 5). */
  reason: string;
  /** The name of the error the process stopped on, when it said so before exiting. */
  fatal: string | null;
  output: { heapExhausted(): boolean };
  idle: NodeJS.Timeout | null;
  /** Result pipe bytes not yet read into a frame. */
  buffered: Buffer[];
  bufferedBytes: number;
  pipe: Readable | null;
  closed: Promise<void>;
}

interface Pending {
  id: number;
  job: QueryJob;
  kind: "query" | "export";
  signal: AbortSignal;
  /** The statement and its sender, for the quarantine; null outside the gate, where nothing is quarantined. */
  key: string | null;
  resolve(r: EngineResult | EngineExport): void;
  reject(e: unknown): void;
  onAbort: () => void;
}

interface Running extends Pending {
  child: Child;
  started: number;
  timer: NodeJS.Timeout;
  /** run() has resolved (query) or the export has its end. */
  settled: boolean;
  done: boolean;
  chunks: Uint8Array[];
  wake: (() => void) | null;
  /** The rows are over: the end came, or the job failed after its head. */
  finished: boolean;
  end: Promise<EngineEnd>;
  endResolve(e: EngineEnd): void;
  endReject(e: unknown): void;
  /** The end, when its frame overtook the head on the other channel: the job keeps its process, its time limit and its
   *  abort until the head arrives, and is completed then. */
  ended: EngineEnd | null;
}

/** The widest view the running catalog can make; the process widens its limit for a generation with wider ones. */
const WIDEST = Math.max(...TABLES.map((t) => columnsOf(t).length));

const percentile = (sorted: readonly number[], p: number): number | null =>
  sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))] : null;

/** Until reopen() names a file, run() and exportCsv() reject with DataUnavailable(MSG.preparing). */
export class QueryPool implements QueryEngine {
  private readonly config: DataConfig;
  private readonly tempDir: string;
  private readonly log: (line: string) => void;
  private readonly crashPauseMs: number;
  private readonly children = new Set<Child>();
  private queue: Pending[] = [];
  private file: string | null = null;
  private generation = 0;
  private nextChild = 1;
  private nextJob = 1;
  private closed = false;
  private closing: Promise<void> | null = null;
  private paused = false;
  private failedStarts = 0;
  private failed: string | null = null;
  private pausedUntil = 0;
  private pauseMs: number;
  private lastCrash = 0;
  private readonly quarantine = new Map<string, { crashes: number[]; until: number }>();
  private served = 0;
  private readonly elapsed: number[] = [];
  private readonly killed: EngineStats["killed"] = { timeout: 0, memory: 0, disk: 0, cancel: 0, crash: 0, pressure: 0 };

  constructor(o: { config: DataConfig; tempDir: string; log: (line: string) => void; tuning?: Tuning }) {
    this.config = o.config;
    this.tempDir = o.tempDir;
    this.log = o.log;
    this.crashPauseMs = o.tuning?.crashPauseMs ?? 30_000;
    this.pauseMs = this.crashPauseMs;
  }

  get backend(): "sqlite" {
    return "sqlite";
  }

  /** SQLite: always true. */
  get hardened(): boolean | null {
    return true;
  }

  private get size(): number {
    return Math.max(1, this.config.budget.queryProcesses);
  }

  async start(): Promise<void> {
    if (!this.config.budget.lazy) this.fill();
  }

  run(job: QueryJob, signal: AbortSignal): Promise<EngineResult> {
    return this.submit(job, "query", signal) as Promise<EngineResult>;
  }

  exportCsv(job: QueryJob, signal: AbortSignal): Promise<EngineExport> {
    if (job.exportFile === null) return Promise.reject(new Error("An export needs a file to write."));
    return this.submit(job, "export", signal) as Promise<EngineExport>;
  }

  reopen(generation: number, file: string | null): void {
    if (this.closed || file === null) return;
    this.file = file;
    this.generation = generation;
    this.failed = null;
    this.failedStarts = 0;
    for (const child of this.children) if (!child.job) this.open(child);
    if (!this.config.budget.lazy || this.queue.length) this.fill();
  }

  async pause(ms: number): Promise<void> {
    this.paused = true;
    const until = Date.now() + ms;
    while (this.busy() && Date.now() < until) await new Promise((r) => setTimeout(r, 20).unref());
  }

  resume(): void {
    this.paused = false;
    this.dispatch();
  }

  stopLongest(reason: "wal" | "disk"): void {
    let longest: Running | null = null;
    for (const child of this.children) if (child.job && !child.job.done && (!longest || child.job.started < longest.started)) longest = child.job;
    if (!longest) return;
    this.killed.pressure++;
    this.log(`data pressure reason=${reason} stopped=1`);
    this.stop(longest, "pressure", new QueryError(MSG.pressure, null, "pressure"));
  }

  stats(): EngineStats {
    const sorted = [...this.elapsed].sort((a, b) => a - b);
    return {
      processes: this.children.size,
      busy: this.busy(),
      served: this.served,
      p50Ms: percentile(sorted, 50),
      p95Ms: percentile(sorted, 95),
      killed: { ...this.killed },
      pausedUntil: this.pausedUntil > Date.now() ? new Date(this.pausedUntil).toISOString() : null,
    };
  }

  report(): EngineReport {
    return { failed: this.failed, warnings: [], postgres: null };
  }

  async recheck(): Promise<void> {}

  /** Whether this statement, from this gate key, is refused for the hour. Nothing in the plane asks it: submit()
   *  refuses a quarantined statement itself, once the gate has given it a slot, so it holds that slot only briefly. */
  quarantined(gateKey: string, sql: string): boolean {
    return (this.quarantine.get(this.statementKey(gateKey, sql))?.until ?? 0) > Date.now();
  }

  close(): Promise<void> {
    if (!this.closing) this.closing = this.shutdown();
    return this.closing;
  }

  // ── Jobs ────────────────────────────────────────────────────────────────────────────

  private submit(job: QueryJob, kind: "query" | "export", signal: AbortSignal): Promise<EngineResult | EngineExport> {
    if (this.closed) return Promise.reject(new DataUnavailable(MSG.stopping));
    if (signal.aborted) return Promise.reject(signal.reason);
    if (this.failed !== null) return Promise.reject(new DataUnavailable(MSG.unreachable));
    if (this.file === null) return Promise.reject(new DataUnavailable(MSG.preparing));
    const now = Date.now();
    if (this.pausedUntil > now) return Promise.reject(new DataUnavailable(MSG.restarting, Math.ceil((this.pausedUntil - now) / 1000)));
    // Without a gate key there is no sender to quarantine for: one shared key would refuse a statement for everyone.
    const gateKey = gateKeyOf();
    const key = gateKey === null ? null : this.statementKey(gateKey, job.sql);
    if (key !== null && (this.quarantine.get(key)?.until ?? 0) > now) return Promise.reject(new QueryError(MSG.quarantined, null, "quarantined"));
    return new Promise((resolve, reject) => {
      const pending: Pending = {
        id: this.nextJob++,
        job,
        kind,
        signal,
        key,
        resolve,
        reject,
        onAbort: () => {
          const at = this.queue.indexOf(pending);
          if (at === -1) return;
          this.queue.splice(at, 1);
          this.holdAll();
          reject(signal.reason);
        },
      };
      signal.addEventListener("abort", pending.onAbort, { once: true });
      this.queue.push(pending);
      this.fill();
      this.dispatch();
      this.holdAll();
    });
  }

  /** The statement and who sent it: the SHA-256 of the text and the gate key. */
  private statementKey(gateKey: string, sql: string): string {
    return createHash("sha256").update(`${gateKey}\n${sql}`).digest("hex");
  }

  private busy(): number {
    let n = 0;
    for (const child of this.children) if (child.job && !child.job.done) n++;
    return n;
  }

  /** Sends waiting jobs to idle processes on the current generation: one warm for the same scope first, else the one used
   *  least recently. */
  private dispatch(): void {
    if (this.paused || this.closed) return;
    while (this.queue.length) {
      const idle = [...this.children].filter((c) => !c.job && c.kill === null && c.generation === this.generation);
      if (!idle.length) return;
      const next = this.queue[0];
      const warm = idle.find((c) => c.scope === next.job.scope.signature);
      const child = warm ?? idle.sort((a, b) => a.lastUsed - b.lastUsed)[0];
      this.queue.shift();
      next.signal.removeEventListener("abort", next.onAbort);
      this.send(child, next);
    }
  }

  private send(child: Child, p: Pending): void {
    if (child.idle) clearTimeout(child.idle);
    child.idle = null;
    child.scope = p.job.scope.signature;
    child.lastUsed = Date.now();
    let endResolve!: (e: EngineEnd) => void;
    let endReject!: (e: unknown) => void;
    const end = new Promise<EngineEnd>((res, rej) => {
      endResolve = res;
      endReject = rej;
    });
    // A caller that never asks for the end mustn't make its failure an unhandled rejection.
    end.catch(() => {});
    const running: Running = {
      ...p,
      child,
      started: performance.now(),
      timer: setTimeout(() => this.timedOut(running), p.job.timeoutMs),
      settled: false,
      done: false,
      chunks: [],
      wake: null,
      finished: false,
      end,
      endResolve,
      endReject,
      ended: null,
    };
    running.timer.unref();
    running.onAbort = () => {
      this.killed.cancel++;
      this.stop(running, "cancel", p.signal.reason);
    };
    p.signal.addEventListener("abort", running.onAbort, { once: true });
    child.job = running;
    this.hold(child);
    const message: ToQuery = { t: "run", job: { ...p.job, id: p.id }, deadline: Date.now() + p.job.timeoutMs };
    child.proc.send(message);
  }

  private timedOut(running: Running): void {
    if (running.done) return;
    this.killed.timeout++;
    const seconds = Math.max(1, Math.round(running.job.timeoutMs / 1000));
    this.stop(running, "timeout", new QueryError(MSG.timeout(seconds), null, "timeout"));
  }

  /** Kills the job's process and fails the job with `error`. */
  private stop(running: Running, why: Kill, error: unknown): void {
    if (running.done) return;
    const child = running.child;
    child.kill = why;
    this.fail(running, error);
    child.proc.kill("SIGKILL");
  }

  /** The job is over without an end: before its head the caller gets the error; after it the rows stop and `end` rejects. */
  private fail(running: Running, error: unknown): void {
    if (running.done) return;
    this.finish(running);
    running.finished = true;
    if (!running.settled) {
      running.settled = true;
      running.reject(error);
    }
    running.endReject(error);
    running.wake?.();
  }

  /** The job no longer holds its process. */
  private finish(running: Running): void {
    running.done = true;
    clearTimeout(running.timer);
    running.signal.removeEventListener("abort", running.onAbort);
    const child = running.child;
    if (child.job === running) child.job = null;
    // The job's last chunks may still wait to be taken; the next job's frames must flow.
    child.pipe?.resume();
    this.hold(child);
  }

  /** The end frame arrived. The head comes on the IPC channel and the frames on fd 4, so the end can overtake the head:
   *  a query whose head hasn't come keeps its process, timer and abort, and message() completes it when the head does. */
  private ended(running: Running, end: EngineEnd): void {
    if (running.done) return;
    if (running.kind === "query" && !running.settled) {
      running.ended = end;
      return;
    }
    this.complete(running, end);
  }

  /** The job ended in full: its head (for a query) and its end. */
  private complete(running: Running, end: EngineEnd): void {
    if (running.done) return;
    this.finish(running);
    this.served++;
    this.elapsed.push(Math.round(performance.now() - running.started));
    if (this.elapsed.length > SAMPLES) this.elapsed.shift();
    running.finished = true;
    if (running.kind === "export") {
      running.settled = true;
      running.resolve({ file: running.job.exportFile ?? "", end });
    }
    running.endResolve(end);
    running.wake?.();
    this.afterJob(running.child);
  }

  private head(running: Running, head: EngineHead): void {
    if (running.settled || running.kind !== "query") return;
    running.settled = true;
    running.resolve({ head, rows: this.rows(running), end: running.end });
  }

  /** The rows as the caller reads them. Taking a chunk lets the pipe flow again; leaving early stops the job. */
  private rows(running: Running): AsyncIterable<Uint8Array> {
    return {
      [Symbol.asyncIterator]: () => ({
        next: async (): Promise<IteratorResult<Uint8Array>> => {
          for (;;) {
            const chunk = running.chunks.shift();
            if (chunk) {
              if (!running.chunks.length && !running.done) this.taken(running);
              return { done: false, value: chunk };
            }
            if (running.finished) return { done: true, value: undefined };
            await new Promise<void>((wake) => {
              running.wake = wake;
            });
            running.wake = null;
          }
        },
        return: async (): Promise<IteratorResult<Uint8Array>> => {
          running.chunks = [];
          if (!running.done) {
            this.killed.cancel++;
            const reason = running.signal.aborted ? running.signal.reason : new QueryError(MSG.failed);
            this.stop(running, "dropped", reason);
          }
          return { done: true, value: undefined };
        },
      }),
    };
  }

  // ── Processes ───────────────────────────────────────────────────────────────────────

  /** Starts processes up to the budget: all of them, or (lazy) as many as jobs wait for. */
  private fill(): void {
    if (this.closed || this.file === null || this.failed !== null) return;
    const want = this.config.budget.lazy ? Math.min(this.size, this.busy() + this.queue.length) : this.size;
    while (this.children.size < want) this.spawn();
  }

  private spawn(): void {
    const n = this.nextChild++;
    const dir = join(this.tempDir, `query-${n}`);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const proc = forkChild(QUERY_ENTRY, { heapMb: Math.max(MIN_HEAP_MB, this.config.budget.queryMemoryMb), tempDir: dir, resultPipe: true });
    const output = drainOutput(proc);
    let closed!: () => void;
    const child: Child = {
      n,
      proc,
      dir,
      generation: null,
      started: false,
      job: null,
      scope: null,
      lastUsed: 0,
      kill: null,
      reason: "",
      fatal: null,
      output,
      idle: null,
      buffered: [],
      bufferedBytes: 0,
      pipe: (proc.stdio[4] as Readable | null) ?? null,
      closed: new Promise((r) => {
        closed = r;
      }),
    };
    this.children.add(child);
    // The watchdog writes one word here before it kills the process.
    const reason = (proc.stdio as unknown as (Readable | null)[])[5] ?? null;
    reason?.setEncoding("utf8");
    reason?.on("data", (text: string) => {
      if (child.reason.length < 64) child.reason += text;
    });
    reason?.on("error", () => {});
    child.pipe?.on("data", (bytes: Buffer) => this.frames(child, bytes));
    child.pipe?.on("error", () => {});
    proc.on("message", (m: FromQuery) => this.message(child, m));
    proc.on("error", () => {});
    proc.on("close", (code, signal) => {
      this.exited(child, code, signal);
      closed();
    });
    this.hold(child);
    this.open(child);
  }

  private open(child: Child): void {
    if (this.file === null || child.kill !== null) return;
    child.generation = null;
    const message: ToQuery = {
      t: "open",
      file: this.file,
      generation: this.generation,
      tempDir: child.dir,
      memoryBytes: this.config.budget.queryMemoryMb * MIB,
      tempQuotaBytes: this.config.tempQuotaBytes,
      floorBytes: this.config.diskFloorBytes,
      widest: WIDEST,
    };
    child.proc.send(message);
  }

  /** While a job is outstanding the process and its pipe hold the event loop, and so does a process still opening the
   *  generation while jobs wait for it; an idle process holds nothing. */
  private hold(child: Child): void {
    const on = child.job !== null || (this.queue.length > 0 && child.generation === null);
    const channel = child.proc.channel as { ref?(): void; unref?(): void } | undefined;
    // The process itself and every pipe, so its exit is seen in full (the reason line included) before the loop may end.
    const streams = child.proc.stdio as unknown as ({ ref?(): void; unref?(): void } | null)[];
    if (on) {
      child.proc.ref();
      channel?.ref?.();
      for (const stream of streams) stream?.ref?.();
    } else {
      child.proc.unref();
      channel?.unref?.();
      for (const stream of streams) stream?.unref?.();
    }
  }

  /** hold() for every process, after the queue changed. */
  private holdAll(): void {
    for (const child of this.children) this.hold(child);
  }

  private message(child: Child, m: FromQuery): void {
    if (m.t === "ready") {
      if (m.generation !== this.generation) {
        this.open(child);
        return;
      }
      child.generation = m.generation;
      child.started = true;
      this.failedStarts = 0;
      this.afterJob(child);
      return;
    }
    if (m.t === "fatal") {
      // Only the error's name: the log says what stopped a process without carrying a query's text or rows.
      child.fatal = m.error.slice(0, 64);
      return;
    }
    const running = child.job;
    if (!running || running.id !== m.id) return;
    if (m.t === "head") {
      this.head(running, { columns: m.columns });
      const end = running.ended;
      if (end) {
        // The end frame had already arrived.
        running.ended = null;
        this.complete(running, end);
      }
      return;
    }
    // failed: before any row, so nothing follows on the pipe.
    const error = m.unavailable
      ? new DataUnavailable(m.error.message, null, m.unavailable === "moving" ? "moving" : "unavailable")
      : new QueryError(m.error.message, m.error.position);
    this.fail(running, error);
    this.afterJob(child);
  }

  /** A process is free: it opens the current generation if it has an older one, then takes the next job, or waits. */
  private afterJob(child: Child): void {
    if (child.kill !== null || child.job) return;
    if (child.generation !== null && child.generation !== this.generation) {
      this.open(child);
      return;
    }
    if (child.generation === null) return;
    this.dispatch();
    if (!child.job && this.config.budget.lazy && !child.idle) {
      child.idle = setTimeout(() => {
        child.idle = null;
        if (child.job || child.kill !== null) return;
        child.kill = "idle";
        child.proc.kill("SIGKILL");
      }, IDLE_MS);
      child.idle.unref();
    }
  }

  /** The result pipe: frame headers only; rows go on as bytes. Reading stops while a chunk waits to be taken. */
  private frames(child: Child, bytes: Buffer): void {
    child.buffered.push(bytes);
    child.bufferedBytes += bytes.length;
    this.parse(child);
  }

  /** The reader took the job's last waiting chunk: the frames already read from the pipe go on, then the pipe. */
  private taken(running: Running): void {
    this.parse(running.child);
    if (!running.chunks.length && !running.done) running.child.pipe?.resume();
  }

  /** Reads whole frames from the bytes the pipe gave. A rows frame waits in the buffer while the job has a chunk the reader
   *  hasn't taken, so at most one chunk is ever unacknowledged however small the frames. */
  private parse(child: Child): void {
    for (;;) {
      if (child.bufferedBytes < FRAME_HEADER_BYTES) return;
      // Bytes are joined only once a whole frame has arrived, so a 1 MB frame in many pieces is copied once.
      if (child.buffered[0].length < FRAME_HEADER_BYTES) child.buffered = [Buffer.concat(child.buffered, child.bufferedBytes)];
      const header = readFrameHeader(child.buffered[0]);
      if (!header) return;
      const waiting = child.job;
      if (header.kind === FRAME_ROWS && waiting && !waiting.done && waiting.chunks.length) {
        child.pipe?.pause();
        return;
      }
      const total = FRAME_HEADER_BYTES + header.length;
      if (child.bufferedBytes < total) return;
      if (child.buffered[0].length < total) child.buffered = [Buffer.concat(child.buffered, child.bufferedBytes)];
      const first = child.buffered[0];
      const payload = first.subarray(FRAME_HEADER_BYTES, total);
      const rest = first.subarray(total);
      if (rest.length) child.buffered[0] = rest;
      else child.buffered.shift();
      child.bufferedBytes -= total;
      const running = child.job;
      if (!running || running.done) continue;
      if (header.kind === FRAME_ROWS) {
        // Copied: the buffer it is cut from also holds later frames.
        running.chunks.push(Uint8Array.from(payload));
        if (!child.pipe?.isPaused()) child.pipe?.pause();
        running.wake?.();
      } else if (header.kind === FRAME_END) {
        this.ended(running, JSON.parse(payload.toString("utf8")) as EngineEnd);
      }
      // FRAME_ERROR: the end that follows carries the same error.
    }
  }

  private exited(child: Child, code: number | null, signal: NodeJS.Signals | null): void {
    this.children.delete(child);
    if (child.idle) clearTimeout(child.idle);
    rmSync(child.dir, { recursive: true, force: true });
    const running = child.job && !child.job.done ? child.job : null;
    const guard = child.reason.trim().split("\n")[0] ?? "";
    let reason: string;
    if (child.kill !== null) {
      reason = child.kill === "dropped" ? "cancel" : child.kill;
    } else if (guard === "memory" || guard === "temp" || guard === "disk" || guard === "timeout" || guard === "parent") {
      reason = guard;
    } else if (child.output.heapExhausted()) {
      reason = "memory";
    } else {
      reason = signal === "SIGKILL" ? "oom" : "crash";
    }
    const quiet = child.kill === "stop" || child.kill === "idle" || (child.kill === null && !running && code === 0);
    if (!quiet) {
      const fatal = child.fatal ? ` error=${child.fatal.replace(/\s+/g, "_")}` : "";
      this.log(`data child exit kind=query code=${code ?? "none"} signal=${signal ?? "none"} reason=${reason}${fatal}`);
    }

    if (!child.started && child.kill === null) {
      // It never opened the generation: the file can't be read, or the process can't start.
      this.failedStarts++;
      if (this.failedStarts >= FAILED_STARTS) {
        this.failed = "Keelson's SQL query processes can't open the data store's current file.";
        const queue = this.queue;
        this.queue = [];
        for (const p of queue) {
          p.signal.removeEventListener("abort", p.onAbort);
          p.reject(new DataUnavailable(MSG.unreachable));
        }
      }
    }

    if (running) {
      const mb = this.config.budget.queryMemoryMb;
      switch (reason) {
        case "memory":
          this.killed.memory++;
          this.fail(running, new QueryError(MSG.memory(mb), null, "memory"));
          break;
        case "temp":
          this.killed.disk++;
          this.fail(running, new QueryError(MSG.temp(Math.round(this.config.tempQuotaBytes / MIB)), null, "temp"));
          break;
        case "disk":
          this.killed.disk++;
          this.fail(running, new DataUnavailable(MSG.diskFull, null, "disk"));
          break;
        case "timeout":
          this.killed.timeout++;
          this.fail(running, new QueryError(MSG.timeout(Math.max(1, Math.round(running.job.timeoutMs / 1000))), null, "timeout"));
          break;
        default:
          this.crashed(running, reason === "oom" ? MSG.oom : MSG.crashed);
      }
    } else if (child.kill === null && child.started && code !== 0 && reason !== "parent") {
      // An idle process that died on its own: nothing to answer, but it counts as a crash.
      this.killed.crash++;
    }

    if (this.closed) return;
    if (!this.config.budget.lazy || this.queue.length) this.fill();
    this.dispatch();
  }

  /** An exit no guard of Keelson's explains: the job fails, the engine pauses, and the statement is remembered. */
  private crashed(running: Running, message: string): void {
    this.killed.crash++;
    this.fail(running, new QueryError(message, null, "crash"));
    const now = Date.now();
    this.pauseMs = now - this.lastCrash > QUIET_MS ? this.crashPauseMs : Math.min(PAUSE_MAX_MS, this.pauseMs * 2);
    this.lastCrash = now;
    this.pausedUntil = now + this.pauseMs;
    for (const [key, e] of this.quarantine) if (e.until < now && e.crashes.every((t) => now - t >= QUARANTINE_WINDOW_MS)) this.quarantine.delete(key);
    if (running.key === null) return;
    const entry = this.quarantine.get(running.key) ?? { crashes: [], until: 0 };
    entry.crashes = [...entry.crashes.filter((t) => now - t < QUARANTINE_WINDOW_MS), now];
    if (entry.crashes.length >= 2) entry.until = now + QUARANTINE_MS;
    this.quarantine.set(running.key, entry);
  }

  private async shutdown(): Promise<void> {
    this.closed = true;
    const queue = this.queue;
    this.queue = [];
    for (const p of queue) {
      p.signal.removeEventListener("abort", p.onAbort);
      p.reject(new DataUnavailable(MSG.stopping));
    }
    const children = [...this.children];
    for (const child of children) {
      if (child.job) this.fail(child.job, new DataUnavailable(MSG.stopping));
      child.kill = "stop";
      child.proc.kill("SIGKILL");
      // close() waits for every process to be gone, so nothing outlives the pool.
      child.proc.ref();
      for (const stream of child.proc.stdio as unknown as ((Readable & { ref?(): void }) | null)[]) stream?.ref?.();
    }
    // A process that never started may never report its close: shutdown doesn't wait on it for long.
    await Promise.race([Promise.all(children.map((c) => c.closed)), new Promise((r) => setTimeout(r, 2000).unref())]);
  }
}
