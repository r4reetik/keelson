// Keelson's own PostgreSQL client: connections that sign in with SCRAM over TLS,
// run pipelined statements in text format, copy rows in, and stop a command on time or
// when its caller goes away, and a small pool of them. Errors carry the server's message
// or a fixed sentence of Keelson's, never a password.
//
// The protocol itself is in wire.ts; this file is the API runner.ts uses, and the
// pool's rules: a connection that may have been cancelled, failed or outlived its time is
// never handed out again, and a slot that can't connect backs off instead of hammering the
// server.

import type { PgConfig } from "./url.ts";
import { CopyFlight, PgError, PipelineFlight, SimpleFlight, Wire } from "./wire.ts";

// PgError lives in wire.ts, which throws it; it is part of this file's API.
export { PgError } from "./wire.ts";

export type PgValue = string | number | boolean | null;

export interface PgField {
  name: string;
  tableOid: number;
  column: number;
  typeOid: number;
}
export interface PgResult {
  fields: PgField[];
  rows: PgValue[][];
  command: string;
  rowCount: number;
}
export interface PgStep {
  sql: string;
  params?: readonly (string | null)[];
  /** Describe the portal, for its RowDescription. */
  describe?: boolean;
  /** Execute's row limit; 0 or absent: all. */
  maxRows?: number;
  /** Called with the row description before the step's first row. */
  onFields?: (fields: readonly PgField[]) => void;
  /** Called for each row as it arrives. Rows given to it aren't kept in the result. Returning false stops the command:
   *  the connection is cancelled and closed, and the step resolves with the rows so far. */
  // biome-ignore lint/suspicious/noConfusingVoidType: a callback that returns nothing goes on, so a function declared void fits
  onRow?: (row: PgValue[]) => boolean | void;
}
export interface RunOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  /** The most DataRow bytes the command may receive; default 64 MiB. */
  maxBytes?: number;
}

/** Each connection's protocol state, for the pool, which needs more of it than the API shows. */
const wires = new WeakMap<PgConnection, Wire>();

export class PgConnection {
  readonly #wire: Wire;

  /** Made only by connect(). */
  private constructor(wire: Wire) {
    this.#wire = wire;
    wires.set(this, wire);
  }

  /** Connects, signs in and checks the connection's settings; connect_timeout covers all of it. */
  static async connect(cfg: PgConfig, o?: { signal?: AbortSignal; applicationName?: string }): Promise<PgConnection> {
    const wire = await Wire.open(cfg, { signal: o?.signal, applicationName: o?.applicationName ?? "keelson" });
    return new PgConnection(wire);
  }

  /** From BackendKeyData. */
  get pid(): number {
    return this.#wire.pid;
  }

  get serverVersion(): number {
    return this.#wire.serverVersion;
  }

  get parameters(): ReadonlyMap<string, string> {
    return this.#wire.params;
  }

  get broken(): boolean {
    return this.#wire.broken;
  }

  /** Sentences for admins from signing in: today only that channel binding isn't possible with the server's certificate
   *  (see scram.ts), which the engine shows admins in its status. */
  get warnings(): readonly string[] {
    return this.#wire.warnings;
  }

  /** Several unnamed statements, one Sync. Each step's result or error, in order. Rejects, before anything is sent, when a
   *  statement holds U+0000 or has more than 65,535 parameters, and with what a callback threw. */
  pipeline(steps: readonly PgStep[], opts?: RunOptions): Promise<(PgResult | PgError)[]> {
    if (steps.length === 0) return Promise.resolve([]);
    let flight: PipelineFlight;
    try {
      flight = new PipelineFlight(steps, opts);
    } catch (e) {
      return Promise.reject(e);
    }
    this.#wire.run(flight);
    return flight.promise;
  }

  /** One step; throws its PgError. */
  async query(sql: string, params?: readonly (string | null)[], opts?: RunOptions): Promise<PgResult> {
    const [result] = await this.pipeline([{ sql, params, describe: true }], opts);
    if (result instanceof PgError) throw result;
    return result;
  }

  /** The simple protocol, for Keelson's own SQL of several statements (DDL). Never user SQL. */
  simple(sql: string, opts?: RunOptions): Promise<void> {
    let flight: SimpleFlight;
    try {
      flight = new SimpleFlight(sql, opts);
    } catch (e) {
      return Promise.reject(e);
    }
    this.#wire.run(flight);
    return flight.promise;
  }

  /** COPY … FROM STDIN; each line one row in COPY text form, without its line feed. Returns the rows copied. */
  copyIn(sql: string, lines: Iterable<string> | AsyncIterable<string>, opts?: RunOptions): Promise<number> {
    let flight: CopyFlight;
    try {
      flight = new CopyFlight(sql, lines, opts);
    } catch (e) {
      return Promise.reject(e);
    }
    this.#wire.run(flight);
    return flight.promise;
  }

  /** A CancelRequest for the running command, which then fails with KEELSON_CANCELLED; the connection isn't used again
   *  either way. */
  cancel(): Promise<void> {
    return this.#wire.cancel();
  }

  /** Terminate, then end the socket; destroyed after 2 s. */
  close(): Promise<void> {
    return this.#wire.close();
  }
}

export interface PgPoolOptions {
  size: number;
  /** Slot i's configuration: the query pool gives each slot its own role (roles.ts). */
  config: (slot: number) => PgConfig;
  applicationName: string;
  /** Default 30 minutes. */
  maxLifetimeMs?: number;
  /** Runs once per new connection (checkQueryConnection in checks.ts); a throw closes it and fails use(). When the caller goes away or the
   *  pool closes first, use() stops waiting for it, and its connection is cancelled and closed under it. */
  onConnect?: (c: PgConnection, slot: number) => Promise<void>;
}

const LIFETIME_MS = 30 * 60_000;
const FIRST_BACKOFF_MS = 1000;
const MAX_BACKOFF_MS = 60_000;

interface Slot {
  /** 1 to size. */
  readonly n: number;
  conn: PgConnection | null;
  /** A new connection while onConnect checks it, before it becomes conn: close() and the caller's signal reach it too. */
  checking: PgConnection | null;
  /** When its connection was made. */
  born: number;
  /** Taken by a use(), from connecting to the end of its work. */
  busy: boolean;
  /** Connections that failed in a row, and when it may try again. */
  failures: number;
  retryAt: number;
  /** Why its last connection failed; null once one succeeds. */
  error: string | null;
}

interface Waiter {
  take: (slot: Slot) => void;
  fail: (error: unknown) => void;
}

const poolClosed = () => new PgError("The connections to PostgreSQL were closed: Keelson is stopping or reconnecting.", { code: "KEELSON_CONNECT" });
const waitCancelled = () => new PgError("The command was cancelled.", { code: "KEELSON_CANCELLED" });

/** work's outcome, unless stop aborts first: then it rejects at once, and work's outcome is ignored when it comes. */
function untilStopped<T>(work: Promise<T>, stop: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(stop.reason);
    if (stop.aborted) onAbort();
    else stop.addEventListener("abort", onAbort, { once: true });
    work.then(
      (value) => {
        stop.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        stop.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

export class PgPool {
  readonly #o: PgPoolOptions;
  readonly #slots: Slot[];
  readonly #waiters: Waiter[] = [];
  /** Stops connections being made when the pool is closed. */
  readonly #stop = new AbortController();
  readonly #closing = new Set<Promise<void>>();
  #closed = false;
  #failures = 0;
  #lastError: string | null = null;

  constructor(o: PgPoolOptions) {
    if (!Number.isInteger(o.size) || o.size < 1) throw new RangeError("A PostgreSQL pool needs a size of at least 1.");
    this.#o = o;
    this.#slots = Array.from({ length: o.size }, (_, k) => ({
      n: k + 1,
      conn: null,
      checking: null,
      born: 0,
      busy: false,
      failures: 0,
      retryAt: 0,
      error: null,
    }));
  }

  /** A connection of a free slot, in the order asked; the gate (src/data/gate.ts) keeps waits short. */
  async use<T>(work: (c: PgConnection, slot: number) => Promise<T>, signal?: AbortSignal): Promise<T> {
    const slot = await this.#take(signal);
    let conn: PgConnection;
    try {
      conn = slot.conn ?? (await this.#connect(slot, signal));
    } catch (e) {
      slot.busy = false;
      this.#pump();
      throw e;
    }
    try {
      // A caller that went away while its connection was made or checked doesn't have its work run.
      if (signal?.aborted) throw waitCancelled();
      return await work(conn, slot.n);
    } finally {
      this.#release(slot, conn);
    }
  }

  /** CancelRequest for busy connections, Terminate for all; sockets destroyed after 2 s. */
  async close(): Promise<void> {
    if (!this.#closed) {
      this.#closed = true;
      this.#stop.abort();
      for (const waiter of this.#waiters.splice(0)) waiter.fail(poolClosed());
      for (const slot of this.#slots) {
        // A connection still being checked is busy too: whatever its check runs is cancelled with it.
        const checking = slot.checking;
        if (checking) {
          slot.checking = null;
          void checking.cancel();
          this.#closeConnection(checking);
        }
        const conn = slot.conn;
        if (!conn) continue;
        slot.conn = null;
        if (slot.busy) void conn.cancel();
        this.#closeConnection(conn);
      }
    }
    await Promise.all([...this.#closing]);
  }

  stats(): { open: number; busy: number; failures: number; lastError: string | null } {
    let open = 0;
    let busy = 0;
    for (const slot of this.#slots) {
      if (slot.conn || slot.checking) open++;
      if (slot.busy) busy++;
    }
    return { open, busy, failures: this.#failures, lastError: this.#lastError };
  }

  /** A free slot for this caller, now or in turn. When the free slots all back off, fails at once. */
  #take(signal: AbortSignal | undefined): Promise<Slot> {
    if (this.#closed) return Promise.reject(poolClosed());
    if (signal?.aborted) return Promise.reject(waitCancelled());
    if (!this.#waiters.length) {
      const slot = this.#free();
      if (slot) {
        slot.busy = true;
        return Promise.resolve(slot);
      }
      const backing = this.#slots.find((s) => !s.busy);
      if (backing) return Promise.reject(this.#backingOff(backing));
    }
    return new Promise<Slot>((resolve, reject) => {
      const onAbort = () => {
        const at = this.#waiters.indexOf(waiter);
        if (at >= 0) this.#waiters.splice(at, 1);
        reject(waitCancelled());
      };
      const waiter: Waiter = {
        take: (slot) => {
          signal?.removeEventListener("abort", onAbort);
          resolve(slot);
        },
        fail: (error) => {
          signal?.removeEventListener("abort", onAbort);
          reject(error);
        },
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      this.#waiters.push(waiter);
    });
  }

  /** The first free slot with a usable connection, else the first free one that may connect now. */
  #free(): Slot | null {
    const now = Date.now();
    for (const slot of this.#slots) {
      if (slot.busy || !slot.conn) continue;
      // An idle connection can end on its own (an administrator's termination, an idle timeout) or outlive its time.
      if (this.#spent(slot, slot.conn, now)) {
        this.#closeConnection(slot.conn);
        slot.conn = null;
        continue;
      }
      return slot;
    }
    return this.#slots.find((s) => !s.busy && !s.conn && s.retryAt <= now) ?? null;
  }

  #spent(slot: Slot, conn: PgConnection, now: number): boolean {
    const wire = wires.get(conn);
    // A command still running, or a transaction left open, would carry into the next caller's work.
    return !wire || wire.broken || wire.running || wire.status !== "I" || now - slot.born >= (this.#o.maxLifetimeMs ?? LIFETIME_MS);
  }

  #backingOff(slot: Slot): PgError {
    return new PgError(slot.error ?? "Keelson couldn't connect to PostgreSQL.", { code: "KEELSON_CONNECT" });
  }

  async #connect(slot: Slot, signal: AbortSignal | undefined): Promise<PgConnection> {
    const stop = signal ? AbortSignal.any([signal, this.#stop.signal]) : this.#stop.signal;
    let conn: PgConnection;
    try {
      conn = await PgConnection.connect(this.#o.config(slot.n), { signal: stop, applicationName: this.#o.applicationName });
    } catch (e) {
      // A caller that went away, or the pool closing, says nothing about the server.
      if (!stop.aborted) this.#failed(slot, e);
      throw this.#closed ? poolClosed() : e;
    }
    if (this.#o.onConnect) {
      // The connection is on its slot while it is checked, so close() finds it. The caller going away, or the pool
      // closing, ends the check at once: its connection is cancelled and closed, whatever the check was running.
      slot.checking = conn;
      try {
        await untilStopped(this.#o.onConnect(conn, slot.n), stop);
      } catch (e) {
        if (slot.checking === conn) {
          slot.checking = null;
          if (stop.aborted) void conn.cancel();
          this.#closeConnection(conn);
        }
        // A caller that went away, or the pool closing, says nothing about the server.
        if (stop.aborted) throw this.#closed ? poolClosed() : waitCancelled();
        if (!this.#closed) this.#failed(slot, e);
        throw this.#closed ? poolClosed() : e;
      }
      // close() may have taken it, and closed it, between the check's end and this line.
      if (slot.checking !== conn) throw poolClosed();
      slot.checking = null;
    }
    if (this.#closed) {
      this.#closeConnection(conn);
      throw poolClosed();
    }
    slot.conn = conn;
    slot.born = Date.now();
    slot.failures = 0;
    slot.retryAt = 0;
    slot.error = null;
    if (this.#slots.every((s) => s.error === null)) this.#lastError = null;
    return conn;
  }

  /** Backs the slot off: 1 s after its first failure in a row, doubling to 60 s. */
  #failed(slot: Slot, e: unknown): void {
    const message = e instanceof Error ? e.message : "Keelson couldn't connect to PostgreSQL.";
    slot.failures++;
    slot.retryAt = Date.now() + Math.min(FIRST_BACKOFF_MS * 2 ** Math.min(slot.failures - 1, 6), MAX_BACKOFF_MS);
    slot.error = message;
    this.#failures++;
    this.#lastError = message;
  }

  #release(slot: Slot, conn: PgConnection): void {
    slot.busy = false;
    if (slot.conn === conn && (this.#closed || this.#spent(slot, conn, Date.now()))) {
      slot.conn = null;
      this.#closeConnection(conn);
    }
    this.#pump();
  }

  /** Hands free slots to waiters in the order they asked. When nothing is busy, nothing will free a slot: every one is
   *  backing off, and the waiters fail now rather than wait for a retry nobody would start. */
  #pump(): void {
    while (this.#waiters.length) {
      const slot = this.#free();
      if (!slot) break;
      slot.busy = true;
      (this.#waiters.shift() as Waiter).take(slot);
    }
    if (this.#waiters.length && !this.#slots.some((s) => s.busy)) {
      // Every slot backs off: the waiters are told why one couldn't connect.
      const error = this.#backingOff(this.#slots.find((s) => s.error) ?? this.#slots[0]);
      for (const waiter of this.#waiters.splice(0)) waiter.fail(error);
    }
  }

  #closeConnection(conn: PgConnection): void {
    const closing = conn.close();
    this.#closing.add(closing);
    void closing.finally(() => this.#closing.delete(closing));
  }
}

/** "name", with " doubled. */
export function quoteIdent(name: string): string {
  if (name === "" || name.includes("\0")) throw new TypeError("A PostgreSQL name can't be empty or hold U+0000.");
  return `"${name.replaceAll('"', '""')}"`;
}
