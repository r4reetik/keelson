// The gate in front of the engine: a fixed number of queries run at once, the rest
// wait in a bounded queue, and each user's share is limited so one person can't hold
// every slot. When a slot frees, the waiting job whose key runs the fewest goes first;
// among equals, the one that has waited longest.
//
// The key a job runs under is kept in its async context (gateKeyOf), so the SQLite pool
// can quarantine a statement that crashed a query process for the user who sent it, without the key travelling
// in QueryJob, whose shape is shared with PostgreSQL.

import { AsyncLocalStorage } from "node:async_hooks";
import { MSG } from "../shared/data/messages.ts";
import { Busy, DataUnavailable } from "./errors.ts";

export interface GateOptions {
  slots: number;
  queue: number;
  perKeyWaiting: number;
  perKeyRunning: number;
  waitMs: number;
}

/** Seconds a refused caller is told to wait (Retry-After). */
const RETRY_AFTER = 5;

interface Waiting {
  key: string;
  kind: "query" | "export";
  /** Order of arrival: the longest wait goes first among keys running as many. */
  seq: number;
  start(): void;
  fail(e: unknown): void;
}

interface KeyCount {
  running: number;
  exports: number;
  waiting: number;
}

const context = new AsyncLocalStorage<string>();

/** The gate key the current work runs under, or null outside the gate. */
export function gateKeyOf(): string | null {
  return context.getStore() ?? null;
}

export class QueryGate {
  private readonly o: GateOptions;
  private readonly keys = new Map<string, KeyCount>();
  private waiting: Waiting[] = [];
  private running = 0;
  private refused = 0;
  private seq = 0;
  private closed = false;

  constructor(o: GateOptions) {
    this.o = {
      slots: Math.max(1, Math.floor(o.slots)),
      queue: Math.max(0, Math.floor(o.queue)),
      perKeyWaiting: Math.max(0, Math.floor(o.perKeyWaiting)),
      perKeyRunning: Math.max(1, Math.floor(o.perKeyRunning)),
      waitMs: Math.max(0, o.waitMs),
    };
  }

  /** Runs work when a slot is free. Throws Busy(MSG.busy) when the queue or the key's share of it is full, or the wait
   *  passes waitMs; DataUnavailable(MSG.stopping) when closed; the signal's reason when it aborts. */
  async run<T>(key: string, kind: "query" | "export", signal: AbortSignal, work: (signal: AbortSignal) => Promise<T>): Promise<T> {
    if (this.closed) throw new DataUnavailable(MSG.stopping);
    if (signal.aborted) throw signal.reason;
    // Whenever a slot is free, every waiting job is held by its key's share (pump() runs after each change), so a job that
    // may start now jumps no one.
    if (!this.eligible(key, kind)) {
      if (this.waiting.length >= this.o.queue || (this.keys.get(key)?.waiting ?? 0) >= this.o.perKeyWaiting) {
        this.refused++;
        this.forget(key);
        throw new Busy(MSG.busy, RETRY_AFTER);
      }
      await this.wait(key, kind, signal);
    } else {
      this.take(key, kind);
    }
    try {
      return await context.run(key, () => work(signal));
    } finally {
      this.release(key, kind);
    }
  }

  /** Queued work fails with DataUnavailable(MSG.stopping); later calls too. Running work is stopped by the engine. */
  close(): void {
    this.closed = true;
    const waiting = this.waiting;
    this.waiting = [];
    for (const w of waiting) w.fail(new DataUnavailable(MSG.stopping));
  }

  stats(): { running: number; waiting: number; refused: number } {
    return { running: this.running, waiting: this.waiting.length, refused: this.refused };
  }

  private count(key: string): KeyCount {
    let c = this.keys.get(key);
    if (!c) this.keys.set(key, (c = { running: 0, exports: 0, waiting: 0 }));
    return c;
  }

  private forget(key: string): void {
    const c = this.keys.get(key);
    if (c && !c.running && !c.waiting) this.keys.delete(key);
  }

  /** A slot is free, the key is under its running share, and an export is the key's only one. */
  private eligible(key: string, kind: "query" | "export"): boolean {
    const c = this.keys.get(key);
    if (this.running >= this.o.slots) return false;
    if (!c) return true;
    if (c.running >= this.o.perKeyRunning) return false;
    return kind !== "export" || c.exports === 0;
  }

  private take(key: string, kind: "query" | "export"): void {
    const c = this.count(key);
    c.running++;
    if (kind === "export") c.exports++;
    this.running++;
  }

  private release(key: string, kind: "query" | "export"): void {
    const c = this.count(key);
    c.running--;
    if (kind === "export") c.exports--;
    this.running--;
    this.forget(key);
    this.pump();
  }

  private wait(key: string, kind: "query" | "export", signal: AbortSignal): Promise<void> {
    const c = this.count(key);
    c.waiting++;
    return new Promise<void>((resolve, reject) => {
      let timer: NodeJS.Timeout | null = null;
      const leave = (): boolean => {
        const at = this.waiting.indexOf(entry);
        if (at === -1) return false;
        this.waiting.splice(at, 1);
        c.waiting--;
        if (timer) clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        return true;
      };
      const onAbort = (): void => {
        if (!leave()) return;
        this.forget(key);
        reject(signal.reason);
        this.pump();
      };
      const entry: Waiting = {
        key,
        kind,
        seq: this.seq++,
        start: () => {
          leave();
          this.take(key, kind);
          resolve();
        },
        fail: (e) => {
          c.waiting--;
          if (timer) clearTimeout(timer);
          signal.removeEventListener("abort", onAbort);
          this.forget(key);
          reject(e);
        },
      };
      this.waiting.push(entry);
      signal.addEventListener("abort", onAbort, { once: true });
      timer = setTimeout(() => {
        if (!leave()) return;
        this.refused++;
        this.forget(key);
        reject(new Busy(MSG.busy, RETRY_AFTER));
        this.pump();
      }, this.o.waitMs);
      timer.unref();
      this.pump();
    });
  }

  /** Starts waiting jobs while slots are free: each time, the eligible job whose key runs the fewest, then the oldest. */
  private pump(): void {
    while (this.running < this.o.slots && this.waiting.length) {
      let best: Waiting | null = null;
      let bestRunning = Number.POSITIVE_INFINITY;
      for (const w of this.waiting) {
        if (!this.eligible(w.key, w.kind)) continue;
        const r = this.keys.get(w.key)?.running ?? 0;
        if (r < bestRunning || (r === bestRunning && best !== null && w.seq < best.seq)) {
          best = w;
          bestRunning = r;
        }
      }
      if (!best) return;
      best.start();
    }
  }
}
