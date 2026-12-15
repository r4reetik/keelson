// PostgreSQL's frontend/backend protocol 3.0 on node:net and node:tls: the
// socket and TLS, signing in, framing, the state machine every command runs through, and
// CancelRequest. It is the only file besides src/core/net.ts that opens connections:
// the database is the operator's own infrastructure, like the data folder, so its
// connections don't follow Networks.
//
// Messages are framed from one list of received chunks and dispatched synchronously to the
// running command, without a promise per message. Guards on each message's header keep a
// broken or hostile server from making Keelson buffer more than a command allows. Errors
// carry the server's message or a sentence of Keelson's, never the password.

import { readFileSync } from "node:fs";
import { connect as netConnect, isIP, type Socket } from "node:net";
import { join } from "node:path";
import { checkServerIdentity, connect as tlsConnect, rootCertificates, type TLSSocket } from "node:tls";
import type { PgField, PgResult, PgStep, PgValue, RunOptions } from "./client.ts";
import { endpointBinding, NOT_PROVEN, type ScramClient, scramClient } from "./scram.ts";
import { decodeText } from "./types.ts";
import type { PgConfig } from "./url.ts";

/** Codes are SQLSTATEs from the server, or Keelson's own: KEELSON_CONNECT, KEELSON_TLS, KEELSON_AUTH, KEELSON_PROTOCOL,
 *  KEELSON_SETTING, KEELSON_TIMEOUT, KEELSON_CANCELLED, KEELSON_TOO_LARGE, KEELSON_SKIPPED. */
export class PgError extends Error {
  readonly code: string;
  readonly severity: string | null;
  /** The server's 1-based character position in the statement as sent. */
  readonly position: number | null;
  /** An ErrorResponse that left the connection usable. */
  readonly fromServer: boolean;
  constructor(message: string, o: { code: string; severity?: string | null; position?: number | null; fromServer?: boolean }) {
    super(message);
    this.name = "PgError";
    this.code = o.code;
    this.severity = o.severity ?? null;
    this.position = o.position ?? null;
    this.fromServer = o.fromServer ?? false;
  }
}

const MIB = 1024 * 1024;
const DEFAULT_MAX_BYTES = 64 * MIB;
/** What a row kept in a result costs beyond its body: its message's 5-byte header, and about 32 bytes for the array it
 *  becomes and its place in the result. Without it, rows with no columns (a 2-byte body each) would let a server make
 *  Keelson hold some twenty times the command's budget. */
const KEPT_ROW_BYTES = 5 + 32;
/** How long a server has to answer a CancelRequest, or a Terminate, before the socket is destroyed. */
export const KILL_MS = 2000;
/** The client's time limit is the caller's plus this: the server's statement_timeout should act first. */
const TIMEOUT_GRACE_MS = 1000;
/** About this much row text goes in one CopyData message. */
const COPY_CHUNK = 64 * 1024;

const PROTOCOL_3_0 = 196608;
const SSL_REQUEST = 80877103;
const CANCEL_REQUEST = 80877102;

// Backend message types.
const AUTHENTICATION = 0x52; // R
const BACKEND_KEY_DATA = 0x4b; // K
const PARAMETER_STATUS = 0x53; // S
const READY_FOR_QUERY = 0x5a; // Z
const PARSE_COMPLETE = 0x31; // 1
const BIND_COMPLETE = 0x32; // 2
const CLOSE_COMPLETE = 0x33; // 3
const NO_DATA = 0x6e; // n
const PARAMETER_DESCRIPTION = 0x74; // t
const ROW_DESCRIPTION = 0x54; // T
const DATA_ROW = 0x44; // D
const PORTAL_SUSPENDED = 0x73; // s
const COMMAND_COMPLETE = 0x43; // C
const EMPTY_QUERY_RESPONSE = 0x49; // I
const ERROR_RESPONSE = 0x45; // E
const NOTICE_RESPONSE = 0x4e; // N
const NOTIFICATION_RESPONSE = 0x41; // A
const COPY_IN_RESPONSE = 0x47; // G
const COPY_OUT_RESPONSE = 0x48; // H
const COPY_BOTH_RESPONSE = 0x57; // W
const NEGOTIATE_PROTOCOL_VERSION = 0x76; // v

/** Settings the text Keelson reads depends on: a change while a command runs fails it. */
const WATCHED = new Set(["client_encoding", "DateStyle", "IntervalStyle", "TimeZone", "standard_conforming_strings", "integer_datetimes"]);
/** The most parameters a server may report, and the characters of their names and values in all. PostgreSQL reports
 *  about fifteen, a few hundred characters together; each message is held to 1 MiB, but a stream of new names would
 *  otherwise be kept without end, and fill the process's memory. */
const MAX_PARAMETERS = 64;
const MAX_PARAMETER_CHARS = 64 * 1024;
/** What the settings check wants of each after startup. */
const REQUIRED: readonly (readonly [string, (value: string) => boolean])[] = [
  ["client_encoding", (v) => v === "UTF8"],
  ["DateStyle", (v) => v.startsWith("ISO")],
  ["TimeZone", (v) => v === "UTC"],
  ["IntervalStyle", (v) => v === "iso_8601"],
  ["standard_conforming_strings", (v) => v === "on"],
  ["integer_datetimes", (v) => v === "on"],
];

const UNEXPECTED = "PostgreSQL sent a message Keelson doesn't expect.";
const SETTING_CHANGED = "The query changed a connection setting Keelson relies on.";
const NO_PASSWORD_CHECK =
  "PostgreSQL let Keelson in without checking a password. Keelson only uses a PostgreSQL that checks passwords, except on this machine.";
const SCRAM_ONLY = "Keelson signs in only with SCRAM-SHA-256: set password_encryption = 'scram-sha-256' and set the role's password again.";
const BINDING_IMPOSSIBLE = "Channel binding isn't possible with this server's certificate.";

const unexpected = () => new PgError(UNEXPECTED, { code: "KEELSON_PROTOCOL" });
const closedError = () => new PgError("PostgreSQL closed the connection.", { code: "KEELSON_CONNECT" });
const unusableError = () => new PgError("The connection to PostgreSQL can't be used any more.", { code: "KEELSON_CONNECT" });
const cancelledError = () => new PgError("The command was cancelled.", { code: "KEELSON_CANCELLED" });
const timeoutError = () => new PgError("PostgreSQL didn't finish the command within its time limit.", { code: "KEELSON_TIMEOUT" });
const skippedError = () => new PgError("The statement didn't run, because one before it in the pipeline didn't finish.", { code: "KEELSON_SKIPPED" });
const settingError = () => new PgError(SETTING_CHANGED, { code: "KEELSON_SETTING" });
const tooLargeError = () => new PgError("PostgreSQL sent more row data than the command allows.", { code: "KEELSON_TOO_LARGE" });
const copyRefused = () => new PgError("The statement started a COPY FROM STDIN, which Keelson runs only through copyIn.", { code: "KEELSON_PROTOCOL" });

// ---- Encoding ----

const int16 = (n: number): Buffer => {
  const b = Buffer.allocUnsafe(2);
  b.writeInt16BE(n);
  return b;
};
const int32 = (n: number): Buffer => {
  const b = Buffer.allocUnsafe(4);
  b.writeInt32BE(n);
  return b;
};
/** A NUL-terminated string; one that holds NUL can't be sent, and would end early if it were. */
function cstr(text: string, what: string): Buffer {
  if (text.includes("\0")) throw new PgError(`PostgreSQL can't take ${what} that holds a NUL character.`, { code: "KEELSON_PROTOCOL" });
  return Buffer.from(`${text}\0`, "utf8");
}
const EMPTY = Buffer.from([0]);

function message(type: number, parts: readonly Buffer[]): Buffer {
  let length = 4;
  for (const p of parts) length += p.length;
  const head = Buffer.allocUnsafe(5);
  head[0] = type;
  head.writeInt32BE(length, 1);
  return Buffer.concat([head, ...parts], length + 1);
}

const SYNC = message(0x53, []);
const TERMINATE = message(0x58, []);
const COPY_DONE = message(0x63, []);
const copyFail = (why: string) => message(0x66, [cstr(why, "a reason")]);
const query = (sql: string) => message(0x51, [cstr(sql, "a statement")]);

/** Parse, Bind, Describe and Execute for each step, unnamed and in text format, then one Sync. */
function pipelineBytes(steps: readonly PgStep[]): Buffer {
  const out: Buffer[] = [];
  for (const step of steps) {
    const params = step.params ?? [];
    if (params.length > 65535) throw new PgError("A statement can't take more than 65,535 parameters.", { code: "KEELSON_PROTOCOL" });
    out.push(message(0x50, [EMPTY, cstr(step.sql, "a statement"), int16(0)]));
    const bind: Buffer[] = [EMPTY, EMPTY, int16(0), int16(params.length)];
    for (const p of params) {
      if (p === null) bind.push(int32(-1));
      else {
        const value = Buffer.from(p, "utf8");
        bind.push(int32(value.length), value);
      }
    }
    bind.push(int16(0));
    out.push(message(0x42, bind));
    if (step.describe) out.push(message(0x44, [Buffer.from("P"), EMPTY]));
    const maxRows = step.maxRows && step.maxRows > 0 ? Math.min(Math.floor(step.maxRows), 0x7fffffff) : 0;
    out.push(message(0x45, [EMPTY, int32(maxRows)]));
  }
  out.push(SYNC);
  return Buffer.concat(out);
}

// ---- Decoding ----

/** The NUL-terminated strings of a message body. */
function cstrings(body: Buffer, from = 0): string[] {
  const out: string[] = [];
  let p = from;
  while (p < body.length) {
    const end = body.indexOf(0, p);
    if (end < 0) throw unexpected();
    if (end === p && end === body.length - 1) break;
    out.push(body.toString("utf8", p, end));
    p = end + 1;
  }
  return out;
}

/** ErrorResponse and NoticeResponse fields by their one-letter codes (S, V, C, M, P…). */
function errorFields(body: Buffer): Map<string, string> {
  const out = new Map<string, string>();
  let p = 0;
  while (p < body.length && body[p] !== 0) {
    const end = body.indexOf(0, p + 1);
    if (end < 0) throw unexpected();
    out.set(String.fromCharCode(body[p]), body.toString("utf8", p + 1, end));
    p = end + 1;
  }
  return out;
}

const severityOf = (f: Map<string, string>) => f.get("V") ?? f.get("S") ?? null;
const isFatal = (f: Map<string, string>) => severityOf(f) === "FATAL" || severityOf(f) === "PANIC";

function serverError(f: Map<string, string>, fromServer: boolean): PgError {
  const position = Number(f.get("P"));
  return new PgError(f.get("M") ?? "PostgreSQL reported an error.", {
    code: f.get("C") ?? "XX000",
    severity: severityOf(f),
    position: Number.isInteger(position) && position > 0 ? position : null,
    fromServer,
  });
}

function rowDescription(body: Buffer): PgField[] {
  const n = body.readInt16BE(0);
  const fields: PgField[] = [];
  let p = 2;
  for (let k = 0; k < n; k++) {
    const end = body.indexOf(0, p);
    if (end < 0 || end + 19 > body.length) throw unexpected();
    fields.push({
      name: body.toString("utf8", p, end),
      tableOid: body.readUInt32BE(end + 1),
      column: body.readInt16BE(end + 5),
      typeOid: body.readUInt32BE(end + 7),
    });
    p = end + 19;
  }
  return fields;
}

function dataRow(body: Buffer, oids: readonly number[], columns?: number): PgValue[] {
  const n = body.readInt16BE(0);
  if (columns !== undefined && n !== columns) throw unexpected();
  const row: PgValue[] = new Array(n);
  let p = 2;
  for (let k = 0; k < n; k++) {
    const length = body.readInt32BE(p);
    p += 4;
    if (length < 0) row[k] = null;
    else {
      if (p + length > body.length) throw unexpected();
      row[k] = decodeText(oids[k] ?? 0, body.toString("utf8", p, p + length));
      p += length;
    }
  }
  return row;
}

const DIGITS = /^\d+$/;

/** "INSERT 0 5" → INSERT and 5; "CREATE TABLE" → CREATE TABLE and no count. The numbers at the end are split off a word
 *  at a time, from the end: the tag is the server's text, and a backtracking pattern over it (" 1 1 1 … x") could hold
 *  the event loop for minutes, where no time limit can act. */
function commandTag(tag: string): { command: string; count: number | null } {
  let end = tag.length;
  let count: number | null = null;
  for (;;) {
    const space = end > 0 ? tag.lastIndexOf(" ", end - 1) : -1;
    if (space < 0) break;
    const word = tag.slice(space + 1, end);
    if (!DIGITS.test(word)) break;
    count ??= Number(word);
    end = space;
  }
  return { command: tag.slice(0, end), count };
}

/** server_version as server_version_num would give it: "17.4" → 170004, "16.6 (Debian …)" → 160006, "18beta1" → 180000. */
export function versionNumber(version: string | undefined): number {
  const m = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(version ?? "");
  if (!m) return 0;
  const major = Number(m[1]);
  if (major >= 10) return major * 10000 + Number(m[2] ?? 0);
  return major * 10000 + Number(m[2] ?? 0) * 100 + Number(m[3] ?? 0);
}

// ---- Commands ----

type Interrupt = "timeout" | "cancelled";

/** One command on the wire, from its first message to its ReadyForQuery. */
abstract class Flight {
  readonly signal: AbortSignal | undefined;
  readonly timeoutMs: number | undefined;
  readonly maxBytes: number;
  /** What the DataRows received so far count against the budget (rowCost), for the guard. */
  received = 0;
  /** Why Keelson sent a CancelRequest for it, which decides what its error is. */
  interrupted: Interrupt | null = null;
  onAbort: (() => void) | null = null;
  settled = false;
  wire!: Wire;
  constructor(opts: RunOptions | undefined) {
    this.signal = opts?.signal;
    this.timeoutMs = opts?.timeoutMs;
    this.maxBytes = opts?.maxBytes ?? DEFAULT_MAX_BYTES;
  }
  /** Writes its messages. */
  abstract start(): void;
  /** A backend message of its own, ReadyForQuery included. */
  abstract message(type: number, body: Buffer): void;
  /** An ErrorResponse that left the connection usable. */
  abstract serverError(error: PgError): void;
  /** The connection failed under it, or it never ran. */
  abstract fail(error: PgError): void;
  /** A watched setting changed while it ran: the connection is being closed, and it settles now. */
  abstract settingChanged(): void;
  /** What a DataRow with a body of this size counts against the budget: its body, unless the row is kept. */
  rowCost(bodySize: number): number {
    return bodySize;
  }
  interruptError(): PgError {
    return this.interrupted === "timeout" ? timeoutError() : cancelledError();
  }
  /** Marks it settled; false when it already was. */
  protected settle(): boolean {
    if (this.settled) return false;
    this.settled = true;
    if (this.onAbort) this.signal?.removeEventListener("abort", this.onAbort);
    return true;
  }
}

export class PipelineFlight extends Flight {
  readonly steps: readonly PgStep[];
  readonly bytes: Buffer;
  readonly results: (PgResult | PgError | undefined)[];
  readonly promise: Promise<(PgResult | PgError)[]>;
  private resolve!: (results: (PgResult | PgError)[]) => void;
  private reject!: (error: unknown) => void;
  /** The step whose answer is arriving. */
  private at = 0;
  /** An ErrorResponse came: the server skips to the Sync. */
  private failed = false;
  /** The step's Describe was answered (RowDescription or NoData). */
  private described = false;
  private fields: PgField[] = [];
  private oids: number[] = [];
  private rows: PgValue[][] = [];
  private count = 0;

  constructor(steps: readonly PgStep[], opts: RunOptions | undefined) {
    super(opts);
    this.steps = steps;
    this.bytes = pipelineBytes(steps);
    this.results = new Array(steps.length).fill(undefined);
    this.promise = new Promise((resolve, reject) => {
      this.resolve = resolve;
      this.reject = reject;
    });
  }

  start(): void {
    this.wire.write(this.bytes);
  }

  /** A row kept in the step's result costs what it takes in memory; one given to onRow only its body, since nothing of
   *  it is kept. */
  override rowCost(bodySize: number): number {
    return this.steps[this.at]?.onRow ? bodySize : bodySize + KEPT_ROW_BYTES;
  }

  message(type: number, body: Buffer): void {
    switch (type) {
      case PARSE_COMPLETE:
      case BIND_COMPLETE:
      case CLOSE_COMPLETE:
      case PARAMETER_DESCRIPTION:
        return;
      case NO_DATA:
        this.describedNow();
        return;
      case ROW_DESCRIPTION: {
        // Only Describe answers with a row description, once a step and before its rows: rows read under a
        // description that changed halfway would be decoded as the wrong types.
        this.describedNow();
        if (this.count > 0) throw unexpected();
        this.fields = rowDescription(body);
        this.oids = this.fields.map((f) => f.typeOid);
        const onFields = this.steps[this.at].onFields;
        if (onFields) this.call(() => onFields(this.fields));
        return;
      }
      case DATA_ROW: {
        if (this.failed || this.at >= this.steps.length) throw unexpected();
        const step = this.steps[this.at];
        // A described step's rows come after its description, with its columns.
        if (step.describe && !this.described) throw unexpected();
        const row = dataRow(body, this.oids, step.describe ? this.oids.length : undefined);
        this.count++;
        const onRow = step.onRow;
        if (!onRow) this.rows.push(row);
        else if (this.call(() => onRow(row)) === false) this.stop();
        return;
      }
      case COMMAND_COMPLETE: {
        const tag = commandTag(cstrings(body)[0] ?? "");
        this.complete(tag.command, tag.count ?? this.count);
        return;
      }
      case PORTAL_SUSPENDED:
        this.complete("", this.count);
        return;
      case EMPTY_QUERY_RESPONSE:
        this.complete("", 0);
        return;
      case COPY_IN_RESPONSE:
        // The server ignores the Sync already sent while it is in copy-in mode: CopyFail ends the copy, and a second
        // Sync ends the pipeline, or the connection hangs. A late second ReadyForQuery is why it is retired.
        this.wire.write(Buffer.concat([copyFail("Keelson doesn't copy through an extended statement"), SYNC]));
        this.wire.retire();
        if (!this.failed) this.failStep(copyRefused());
        return;
      case READY_FOR_QUERY:
        if (this.settle()) this.resolve(this.filled());
        return;
      default:
        throw unexpected();
    }
  }

  serverError(error: PgError): void {
    // After the first error the server skips to the Sync; another one (the answer to a CopyFail) changes nothing.
    if (!this.failed) this.failStep(error);
  }

  fail(error: PgError): void {
    if (!this.failed) {
      const at = this.results.indexOf(undefined);
      if (at >= 0) this.results[at] = error;
      else if (this.results.length && !(this.results[this.results.length - 1] instanceof PgError)) this.results[this.results.length - 1] = error;
    }
    if (this.settle()) this.resolve(this.filled());
  }

  settingChanged(): void {
    // Whichever statement changed it, every answer since may have been written under the new setting.
    for (let k = 0; k < this.results.length; k++) if (!(this.results[k] instanceof PgError)) this.results[k] = settingError();
    if (this.settle()) this.resolve(this.filled());
  }

  /** The answer to the step's Describe, which only a step that asked for one gets, and only once. */
  private describedNow(): void {
    if (this.failed || this.at >= this.steps.length || !this.steps[this.at].describe || this.described) throw unexpected();
    this.described = true;
  }

  private complete(command: string, rowCount: number): void {
    if (this.failed || this.at >= this.steps.length) throw unexpected();
    this.results[this.at++] = { fields: this.fields, rows: this.rows, command, rowCount };
    this.described = false;
    this.fields = [];
    this.oids = [];
    this.rows = [];
    this.count = 0;
  }

  private failStep(error: PgError): void {
    // An error after every step finished (a deferred constraint at the Sync's commit) undoes the last one.
    this.results[Math.min(this.at, this.steps.length - 1)] = error;
    this.failed = true;
  }

  /** onRow returned false: the step keeps the rows so far, and the rest of the answer isn't read. */
  private stop(): void {
    this.results[this.at++] = { fields: this.fields, rows: this.rows, command: "", rowCount: this.count };
    this.wire.abandon();
    if (this.settle()) this.resolve(this.filled());
  }

  /** Runs a caller's callback; one that throws stops the command, and the pipeline rejects with what it threw. */
  private call<T>(callback: () => T): T | undefined {
    try {
      return callback();
    } catch (e) {
      this.wire.abandon();
      if (this.settle()) this.reject(e);
      return undefined;
    }
  }

  /** Each step's result or error. Once Keelson sent a CancelRequest the command fails, even when the server
   *  finished before the cancel arrived: no step's answer counts as a success, and errors stay as they came. */
  private filled(): (PgResult | PgError)[] {
    return this.results.map((r) => (r === undefined ? skippedError() : this.interrupted && !(r instanceof PgError) ? this.interruptError() : r));
  }
}

export class SimpleFlight extends Flight {
  readonly bytes: Buffer;
  readonly promise: Promise<void>;
  private resolve!: () => void;
  private reject!: (error: unknown) => void;
  private error: PgError | null = null;

  constructor(sql: string, opts: RunOptions | undefined) {
    super(opts);
    this.bytes = query(sql);
    this.promise = new Promise((resolve, reject) => {
      this.resolve = resolve;
      this.reject = reject;
    });
  }

  start(): void {
    this.wire.write(this.bytes);
  }

  message(type: number, _body: Buffer): void {
    switch (type) {
      case ROW_DESCRIPTION:
      case DATA_ROW:
      case COMMAND_COMPLETE:
      case EMPTY_QUERY_RESPONSE:
      case NO_DATA:
        return;
      case COPY_IN_RESPONSE:
        // In the simple protocol the server answers a CopyFail with an error and ReadyForQuery: no Sync is needed.
        this.wire.write(copyFail("Keelson doesn't copy here"));
        this.error ??= copyRefused();
        return;
      case READY_FOR_QUERY:
        if (!this.settle()) return;
        if (this.error) this.reject(this.error);
        // A cancel that arrived after the statement finished still fails it.
        else if (this.interrupted) this.reject(this.interruptError());
        else this.resolve();
        return;
      default:
        throw unexpected();
    }
  }

  serverError(error: PgError): void {
    this.error ??= error;
  }

  fail(error: PgError): void {
    if (this.settle()) this.reject(error);
  }

  settingChanged(): void {
    if (this.settle()) this.reject(settingError());
  }
}

export class CopyFlight extends Flight {
  readonly bytes: Buffer;
  readonly promise: Promise<number>;
  private resolve!: (count: number) => void;
  private reject!: (error: unknown) => void;
  private readonly lines: Iterable<string> | AsyncIterable<string>;
  private started = false;
  /** The pump stops sending: the server said no, or the command is over. */
  private stopped = false;
  private count: number | null = null;
  private other = false;
  private error: PgError | null = null;
  private source: { error: unknown } | null = null;

  constructor(sql: string, lines: Iterable<string> | AsyncIterable<string>, opts: RunOptions | undefined) {
    super(opts);
    this.bytes = query(sql);
    this.lines = lines;
    this.promise = new Promise((resolve, reject) => {
      this.resolve = resolve;
      this.reject = reject;
    });
  }

  start(): void {
    this.wire.write(this.bytes);
  }

  message(type: number, body: Buffer): void {
    switch (type) {
      case COPY_IN_RESPONSE:
        if (this.started) throw unexpected();
        this.started = true;
        void this.pump();
        return;
      case COMMAND_COMPLETE: {
        const m = /^COPY (\d+)$/.exec(cstrings(body)[0] ?? "");
        if (m && this.started) this.count = Number(m[1]);
        else this.other = true;
        return;
      }
      case ROW_DESCRIPTION:
      case DATA_ROW:
      case EMPTY_QUERY_RESPONSE:
      case NO_DATA:
        this.other = true;
        return;
      case READY_FOR_QUERY:
        this.stopped = true;
        if (!this.settle()) return;
        if (this.source) this.reject(this.source.error);
        else if (this.error) this.reject(this.error);
        // A cancel that arrived after the copy finished still fails it.
        else if (this.interrupted) this.reject(this.interruptError());
        else if (this.count === null || this.other)
          this.reject(new PgError("The statement given to copyIn didn't start a COPY FROM STDIN.", { code: "KEELSON_PROTOCOL" }));
        else this.resolve(this.count);
        return;
      default:
        throw unexpected();
    }
  }

  serverError(error: PgError): void {
    this.error ??= error;
    this.stopped = true;
  }

  fail(error: PgError): void {
    this.stopped = true;
    if (this.settle()) this.reject(error);
  }

  settingChanged(): void {
    this.stopped = true;
    if (this.settle()) this.reject(settingError());
  }

  /** CopyData of about 64 KB, waiting for the socket to drain, then CopyDone; CopyFail when the rows can't be read. */
  private async pump(): Promise<void> {
    let chunk = "";
    try {
      for await (const line of this.lines) {
        if (this.stopped) return;
        if (typeof line !== "string" || line.includes("\n") || line.includes("\0"))
          throw new TypeError("A COPY line must be a string without a line feed or U+0000.");
        chunk += `${line}\n`;
        if (chunk.length >= COPY_CHUNK) {
          await this.wire.copyData(chunk);
          chunk = "";
          if (this.stopped) return;
        }
      }
      if (this.stopped) return;
      if (chunk) await this.wire.copyData(chunk);
      if (!this.stopped) this.wire.write(COPY_DONE);
    } catch (e) {
      if (this.stopped) return;
      this.source = { error: e };
      this.wire.write(copyFail("Keelson stopped the copy"));
    }
  }
}

// ---- The connection ----

const socketPath = (cfg: PgConfig) => join(cfg.socketDir ?? "/tmp", `.s.PGSQL.${cfg.port}`);
const hostShown = (host: string) => (host.includes(":") ? `[${host}]` : host);
const targetOf = (cfg: PgConfig) => (cfg.host === null ? socketPath(cfg) : `${hostShown(cfg.host)}:${cfg.port}`);

const UNTRUSTED = new Set([
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "CERT_UNTRUSTED",
  "CERT_SIGNATURE_FAILURE",
]);

function tlsError(cfg: PgConfig, e: NodeJS.ErrnoException): PgError {
  const code = e.code ?? "";
  const at = `PostgreSQL at ${targetOf(cfg)}`;
  const by = cfg.sslrootcert === "system" ? "an authority Keelson trusts" : `the authority in ${cfg.sslrootcert}`;
  const message = UNTRUSTED.has(code)
    ? `${at} presented a certificate that isn't signed by ${by}.`
    : code === "CERT_HAS_EXPIRED"
      ? `${at} presented a certificate that has expired.`
      : code === "CERT_NOT_YET_VALID"
        ? `${at} presented a certificate that isn't valid yet.`
        : code === "ERR_TLS_CERT_ALTNAME_INVALID"
          ? `${at} presented a certificate for another name than ${hostShown(cfg.host ?? "")}.`
          : `The TLS handshake with ${at} failed (${code || "no error code"}).`;
  return new PgError(message, { code: "KEELSON_TLS" });
}

function socketError(cfg: PgConfig, e: NodeJS.ErrnoException): PgError {
  const code = e.code ?? "";
  if (cfg.host === null) {
    const path = socketPath(cfg);
    const message =
      code === "ENOENT"
        ? `There's no PostgreSQL socket at ${path}.`
        : code === "EACCES" || code === "EPERM"
          ? `Keelson may not open the PostgreSQL socket at ${path}.`
          : code === "ECONNREFUSED"
            ? `Nothing answers at the PostgreSQL socket ${path}.`
            : `The PostgreSQL socket at ${path} couldn't be connected to (${code || "no error code"}).`;
    return new PgError(message, { code: "KEELSON_CONNECT" });
  }
  const why =
    code === "ECONNREFUSED"
      ? "refused the connection"
      : code === "ENOTFOUND" || code === "EAI_AGAIN"
        ? "has a name that doesn't resolve here"
        : code === "EHOSTUNREACH" || code === "ENETUNREACH"
          ? "can't be reached from here"
          : `couldn't be connected to (${code || "no error code"})`;
  return new PgError(`PostgreSQL at ${targetOf(cfg)} ${why}.`, { code: "KEELSON_CONNECT" });
}

/** What a server's ErrorResponse during startup means for Keelson: always a KEELSON_* code. */
function startupError(cfg: PgConfig, f: Map<string, string>): PgError {
  const code = f.get("C");
  if (code === "28P01") return new PgError(`PostgreSQL refused the password for ${cfg.user}.`, { code: "KEELSON_AUTH" });
  if (code === "28000") return new PgError(f.get("M") ?? "PostgreSQL refused to let Keelson in.", { code: "KEELSON_AUTH" });
  return new PgError(f.get("M") ?? "PostgreSQL refused the connection.", { code: "KEELSON_CONNECT" });
}

const METHODS: Readonly<Record<number, string>> = { 2: "Kerberos V5", 6: "SCM credentials", 7: "GSSAPI", 8: "GSSAPI", 9: "SSPI" };

function refusedMethod(code: number): PgError {
  if (code === 3) return new PgError(`PostgreSQL asked for a password in plain text. ${SCRAM_ONLY}`, { code: "KEELSON_AUTH" });
  if (code === 5) return new PgError(`PostgreSQL asked for an MD5 password. ${SCRAM_ONLY}`, { code: "KEELSON_AUTH" });
  const name = METHODS[code];
  return new PgError(
    name
      ? `PostgreSQL asked for ${name} authentication, which Keelson doesn't support. Keelson signs in only with SCRAM-SHA-256.`
      : `PostgreSQL asked for an authentication method Keelson doesn't know (${code}). Keelson signs in only with SCRAM-SHA-256.`,
    { code: "KEELSON_AUTH" },
  );
}

/** A mechanism's name as it may be shown. */
const mechanismShown = (name: string) => name.replace(/[^A-Za-z0-9_-]/g, "?").slice(0, 40);

export class Wire {
  readonly cfg: PgConfig;
  pid = 0;
  /** BackendKeyData's secret key, as long as the message says. */
  key: Buffer = Buffer.alloc(0);
  readonly params = new Map<string, string>();
  /** The characters of the parameters' names and values, for their limit. */
  private paramChars = 0;
  serverVersion = 0;
  /** ReadyForQuery's last transaction status: I, T or E. */
  status = "I";
  /** Can't run another command: closed, failed, cancelled, or its settings changed. */
  broken = false;
  readonly warnings: string[] = [];

  private raw: Socket | null = null;
  private tls: TLSSocket | null = null;
  private stream: Socket | null = null;
  private ready = false;
  /** Set once it failed or closed: why. */
  private dead: PgError | null = null;
  /** Terminate was sent, or it was abandoned: what still arrives isn't read. */
  private closing = false;
  private socketClosed = false;
  private cancelSent = false;

  // The receive buffer: chunks as they arrived, the read offset in the first, and what is buffered in all.
  private chunks: Buffer[] = [];
  private head = 0;
  private buffered = 0;
  private bodyType = -1;
  private bodySize = 0;

  /** Messages during startup, read in turn by signIn. null once the connection is ready. */
  private inbox: { type: number; body: Buffer }[] | null = [];
  private inboxWaiter: { resolve: (m: { type: number; body: Buffer }) => void; reject: (e: PgError) => void } | null = null;
  private startupFailed: ((error: PgError) => void) | null = null;

  private current: Flight | null = null;
  private readonly queue: Flight[] = [];
  private timeoutTimer: NodeJS.Timeout | null = null;
  private killTimer: NodeJS.Timeout | null = null;
  private drainWaiters: (() => void)[] = [];
  private closeWaiters: (() => void)[] = [];

  private constructor(cfg: PgConfig) {
    this.cfg = cfg;
  }

  /** Connects, signs in and checks the settings; connect_timeout covers all of it. */
  static open(cfg: PgConfig, o: { signal?: AbortSignal; applicationName: string }): Promise<Wire> {
    const wire = new Wire(cfg);
    return new Promise<Wire>((resolve, reject) => {
      let done = false;
      const finish = (error: PgError | null) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        o.signal?.removeEventListener("abort", onAbort);
        wire.startupFailed = null;
        if (error) {
          wire.die(error);
          reject(error);
        } else resolve(wire);
      };
      const seconds = Math.round(cfg.connectTimeoutMs / 100) / 10;
      const timer = setTimeout(
        () => finish(new PgError(`PostgreSQL at ${targetOf(cfg)} didn't answer within ${seconds} seconds.`, { code: "KEELSON_CONNECT" })),
        cfg.connectTimeoutMs,
      );
      const onAbort = () => finish(new PgError("Keelson stopped connecting to PostgreSQL.", { code: "KEELSON_CANCELLED" }));
      if (o.signal?.aborted) return onAbort();
      o.signal?.addEventListener("abort", onAbort, { once: true });
      wire.startupFailed = (error) => finish(error);
      wire.handshake(o.applicationName).then(
        () => finish(null),
        (e: unknown) =>
          finish(e instanceof PgError ? e : new PgError(`Keelson couldn't connect to PostgreSQL at ${targetOf(cfg)}.`, { code: "KEELSON_CONNECT" })),
      );
    });
  }

  private async handshake(applicationName: string): Promise<void> {
    const cfg = this.cfg;
    const raw = await this.openSocket();
    const stream = cfg.host !== null && cfg.sslmode !== "disable" ? await this.startTls(raw, cfg.host) : raw;
    this.attach(stream);
    const pairs: [string, string][] = [
      ["user", cfg.user],
      ["database", cfg.database],
      ["application_name", applicationName],
      ["client_encoding", "UTF8"],
      ["DateStyle", "ISO, YMD"],
      ["TimeZone", "UTC"],
      ["IntervalStyle", "iso_8601"],
      ["extra_float_digits", "3"],
    ];
    const body = Buffer.concat([int32(PROTOCOL_3_0), ...pairs.flatMap(([k, v]) => [cstr(k, "a setting"), cstr(v, "a setting")]), EMPTY]);
    this.write(Buffer.concat([int32(body.length + 4), body]));
    await this.signIn();
    for (const [name, ok] of REQUIRED) {
      if (!ok(this.params.get(name) ?? ""))
        throw new PgError(`PostgreSQL didn't accept the connection settings Keelson needs: ${name}.`, { code: "KEELSON_CONNECT" });
    }
    this.serverVersion = versionNumber(this.params.get("server_version"));
    const left = this.inbox ?? [];
    this.inbox = null;
    this.ready = true;
    for (const m of left) this.dispatch(m.type, m.body);
    if (!this.current) this.raw?.unref();
  }

  private openSocket(): Promise<Socket> {
    const cfg = this.cfg;
    return new Promise<Socket>((resolve, reject) => {
      const socket = cfg.host === null ? netConnect({ path: socketPath(cfg) }) : netConnect({ host: cfg.host, port: cfg.port });
      this.raw = socket;
      const cleanup = () => {
        socket.off("connect", onConnect);
        socket.off("error", onError);
        socket.off("close", onClose);
      };
      const onConnect = () => {
        cleanup();
        // An error after this is handled by the connection's own listeners; without one it would crash the process.
        socket.on("error", () => {});
        if (cfg.host !== null) {
          socket.setNoDelay(true);
          socket.setKeepAlive(true, 60_000);
        }
        resolve(socket);
      };
      const onError = (e: NodeJS.ErrnoException) => {
        cleanup();
        socket.on("error", () => {});
        reject(socketError(cfg, e));
      };
      const onClose = () => {
        cleanup();
        reject(closedError());
      };
      socket.once("connect", onConnect);
      socket.once("error", onError);
      socket.once("close", onClose);
    });
  }

  /** SSLRequest, exactly one byte of answer, then TLS on the same socket. */
  private async startTls(raw: Socket, host: string): Promise<Socket> {
    const cfg = this.cfg;
    const request = Buffer.allocUnsafe(8);
    request.writeInt32BE(8, 0);
    request.writeInt32BE(SSL_REQUEST, 4);
    raw.write(request);
    const answer = await new Promise<number>((resolve, reject) => {
      const cleanup = () => {
        raw.off("readable", attempt);
        raw.off("close", onClose);
      };
      const attempt = () => {
        const byte = raw.read(1) as Buffer | null;
        if (!byte) return;
        cleanup();
        resolve(byte[0]);
      };
      const onClose = () => {
        cleanup();
        reject(new PgError(`PostgreSQL at ${targetOf(cfg)} closed the connection when Keelson asked for TLS.`, { code: "KEELSON_TLS" }));
      };
      raw.on("readable", attempt);
      raw.once("close", onClose);
    });
    if (answer === 0x4e)
      throw new PgError(
        `PostgreSQL at ${hostShown(host)} doesn't accept TLS. Set sslmode=disable only if the network between Keelson and PostgreSQL is trusted.`,
        {
          code: "KEELSON_TLS",
        },
      );
    if (answer !== 0x53)
      throw new PgError(`PostgreSQL at ${hostShown(host)} didn't answer Keelson's request for TLS as PostgreSQL does. Check the host and port.`, {
        code: "KEELSON_TLS",
      });
    // Anything already sent after the "S" was written before the handshake: someone on the network may have injected
    // it as plaintext (CVE-2021-23222).
    if (raw.readableLength > 0)
      throw new PgError(
        `PostgreSQL at ${hostShown(host)} sent data before the TLS handshake, which someone on the network may have injected. The connection was closed.`,
        {
          code: "KEELSON_TLS",
        },
      );
    let ca: string | string[] | undefined;
    if (cfg.sslmode !== "require") {
      if (cfg.sslrootcert === "system") ca = [...rootCertificates];
      else {
        try {
          ca = readFileSync(cfg.sslrootcert, "utf8");
        } catch (e) {
          throw new PgError(`Keelson can't read sslrootcert ${cfg.sslrootcert} (${(e as NodeJS.ErrnoException).code ?? "unreadable"}).`, {
            code: "KEELSON_TLS",
          });
        }
        if (!ca.includes("-----BEGIN CERTIFICATE-----")) throw new PgError(`sslrootcert ${cfg.sslrootcert} holds no PEM certificate.`, { code: "KEELSON_TLS" });
      }
    }
    const tlsSocket = tlsConnect({
      socket: raw,
      host,
      servername: isIP(host) ? undefined : host,
      minVersion: "TLSv1.2",
      ALPNProtocols: ["postgresql"],
      ca,
      rejectUnauthorized: cfg.sslmode !== "require",
      checkServerIdentity: cfg.sslmode === "verify-full" ? checkServerIdentity : () => undefined,
    });
    this.tls = tlsSocket;
    await new Promise<void>((resolve, reject) => {
      const cleanup = () => {
        tlsSocket.off("secureConnect", onSecure);
        tlsSocket.off("error", onError);
        tlsSocket.off("close", onClose);
      };
      const onSecure = () => {
        cleanup();
        resolve();
      };
      const onError = (e: NodeJS.ErrnoException) => {
        cleanup();
        tlsSocket.on("error", () => {});
        reject(tlsError(cfg, e));
      };
      const onClose = () => {
        cleanup();
        reject(new PgError(`PostgreSQL at ${targetOf(cfg)} closed the connection during the TLS handshake.`, { code: "KEELSON_TLS" }));
      };
      tlsSocket.once("secureConnect", onSecure);
      tlsSocket.once("error", onError);
      tlsSocket.once("close", onClose);
    });
    return tlsSocket;
  }

  private attach(stream: Socket): void {
    this.stream = stream;
    stream.on("data", (chunk: Buffer) => this.onData(chunk));
    stream.on("drain", () => this.wakeDrain());
    stream.on("error", (e: NodeJS.ErrnoException) => {
      const during = this.ready ? "" : " while Keelson was signing in";
      this.die(
        new PgError(`The connection to PostgreSQL at ${targetOf(this.cfg)} was lost${during} (${e.code ?? "no error code"}).`, { code: "KEELSON_CONNECT" }),
      );
    });
    stream.on("close", () => this.socketGone());
    if (this.raw && this.raw !== stream) this.raw.on("close", () => this.socketGone());
  }

  private socketGone(): void {
    if (!this.socketClosed) {
      this.socketClosed = true;
      for (const wake of this.closeWaiters.splice(0)) wake();
    }
    this.die(
      this.ready
        ? closedError()
        : new PgError(`PostgreSQL at ${targetOf(this.cfg)} closed the connection while Keelson was signing in.`, { code: "KEELSON_CONNECT" }),
    );
  }

  // ---- Signing in ----

  private nextMessage(): Promise<{ type: number; body: Buffer }> {
    if (this.dead) return Promise.reject(this.dead);
    const m = this.inbox?.shift();
    if (m) return Promise.resolve(m);
    return new Promise((resolve, reject) => {
      this.inboxWaiter = { resolve, reject };
    });
  }

  /** Authentication, then the parameters and key that come before the first ReadyForQuery. */
  private async signIn(): Promise<void> {
    const cfg = this.cfg;
    let scram: ScramClient | null = null;
    let proven = false;
    let authenticated = false;
    for (;;) {
      const { type, body } = await this.nextMessage();
      switch (type) {
        case AUTHENTICATION: {
          if (authenticated || body.length < 4) throw unexpected();
          const code = body.readInt32BE(0);
          if (code === 0) {
            if (scram && !proven) throw new PgError(NOT_PROVEN, { code: "KEELSON_AUTH" });
            if (!scram && !cfg.allowNoPassword) throw new PgError(NO_PASSWORD_CHECK, { code: "KEELSON_AUTH" });
            authenticated = true;
          } else if (code === 10) {
            if (scram) throw unexpected();
            scram = this.chooseScram(cstrings(body, 4));
            if (cfg.password === null)
              throw new PgError(`PostgreSQL asked for the password of ${cfg.user}, and Keelson wasn't given one.`, {
                code: "KEELSON_AUTH",
              });
            this.write(message(0x70, [cstr(scram.mechanism, "a mechanism"), int32(scram.first.length), scram.first]));
          } else if (code === 11) {
            if (!scram || cfg.password === null) throw unexpected();
            let final: Buffer;
            try {
              final = await scram.final(body.toString("utf8", 4), cfg.password);
            } catch (e) {
              throw new PgError((e as Error).message, { code: "KEELSON_AUTH" });
            }
            if (this.dead) throw this.dead;
            this.write(message(0x70, [final]));
          } else if (code === 12) {
            if (!scram) throw unexpected();
            try {
              scram.verify(body.toString("utf8", 4));
            } catch (e) {
              throw new PgError((e as Error).message, { code: "KEELSON_AUTH" });
            }
            proven = true;
          } else throw refusedMethod(code);
          break;
        }
        case BACKEND_KEY_DATA:
          if (body.length < 4) throw unexpected();
          this.pid = body.readInt32BE(0);
          this.key = Buffer.from(body.subarray(4));
          break;
        case PARAMETER_STATUS:
          // PostgreSQL reports its parameters only after AuthenticationOk. One before it breaks the protocol, and
          // would be kept from a server that hasn't let Keelson in, or proven who it is.
          if (!authenticated) throw unexpected();
          this.parameterStatus(body);
          break;
        case NEGOTIATE_PROTOCOL_VERSION: {
          if (body.length < 8) throw unexpected();
          const minor = body.readInt32BE(0);
          const options = body.readInt32BE(4);
          // Keelson asked for 3.0 and no options, so only an answer that names exactly that can be accepted.
          if (minor !== 0 || options !== 0)
            throw new PgError(`PostgreSQL answered with protocol version 3.${minor} and ${options} unknown options, which Keelson doesn't use.`, {
              code: "KEELSON_PROTOCOL",
            });
          break;
        }
        case ERROR_RESPONSE:
          throw startupError(cfg, errorFields(body));
        case NOTICE_RESPONSE:
          break;
        case READY_FOR_QUERY:
          if (!authenticated || body.length < 1) throw unexpected();
          this.status = String.fromCharCode(body[0]);
          return;
        default:
          throw unexpected();
      }
    }
  }

  /** SCRAM-SHA-256-PLUS when it can bind to the channel, else SCRAM-SHA-256, as channel_binding and sslmode allow; refuses what they don't. */
  private chooseScram(mechanisms: readonly string[]): ScramClient {
    const cfg = this.cfg;
    const plain = mechanisms.includes("SCRAM-SHA-256");
    const plus = mechanisms.includes("SCRAM-SHA-256-PLUS");
    if (!plain && !plus)
      throw new PgError(
        `PostgreSQL asked to sign in with ${mechanisms.map(mechanismShown).join(", ") || "no mechanism"}. Keelson signs in only with SCRAM-SHA-256.`,
        {
          code: "KEELSON_AUTH",
        },
      );
    const tls = this.tls;
    if (tls && cfg.channelBinding !== "disable" && plus) {
      const der = tls.getPeerX509Certificate()?.raw;
      const binding = der ? endpointBinding(der) : null;
      if (binding) return scramClient({ binding, tls: true });
      if (cfg.channelBinding === "require")
        throw new PgError(
          cfg.sslmode === "require"
            ? `${BINDING_IMPOSSIBLE} Its signature (such as Ed25519 or RSA-PSS) has no hash to bind with, and sslmode=require needs binding. Use sslmode=verify-full, or set channel_binding=disable.`
            : `${BINDING_IMPOSSIBLE} Its signature (such as Ed25519 or RSA-PSS) has no hash to bind with, and channel_binding=require needs binding. Set channel_binding=prefer or disable.`,
          { code: "KEELSON_AUTH" },
        );
      if (!this.warnings.includes(BINDING_IMPOSSIBLE)) this.warnings.push(BINDING_IMPOSSIBLE);
      if (!plain)
        throw new PgError(`PostgreSQL offered only SCRAM-SHA-256-PLUS, and ${BINDING_IMPOSSIBLE.charAt(0).toLowerCase()}${BINDING_IMPOSSIBLE.slice(1)}`, {
          code: "KEELSON_AUTH",
        });
      // "n,,": the server offered binding, so "y,," would read as a downgrade.
      return scramClient({ binding: null, tls: false });
    }
    if (cfg.channelBinding === "require")
      throw new PgError(
        cfg.sslmode === "require"
          ? "PostgreSQL didn't offer channel binding, which sslmode=require needs. Use sslmode=verify-full, or set channel_binding=disable."
          : "PostgreSQL didn't offer channel binding, which channel_binding=require needs. Set channel_binding=prefer or disable.",
        { code: "KEELSON_AUTH" },
      );
    if (!plain) throw new PgError("PostgreSQL offered only SCRAM-SHA-256-PLUS, which needs channel binding over TLS.", { code: "KEELSON_AUTH" });
    return scramClient({ binding: null, tls: tls !== null && cfg.channelBinding !== "disable" });
  }

  // ---- Receiving ----

  private byteAt(offset: number): number {
    let at = this.head + offset;
    let i = 0;
    while (at >= this.chunks[i].length) {
      at -= this.chunks[i].length;
      i++;
    }
    return this.chunks[i][at];
  }

  private take(n: number): Buffer {
    if (n === 0) return Buffer.alloc(0);
    const first = this.chunks[0];
    let out: Buffer;
    if (first.length - this.head >= n) {
      out = first.subarray(this.head, this.head + n);
      this.head += n;
      if (this.head === first.length) {
        this.chunks.shift();
        this.head = 0;
      }
    } else {
      out = Buffer.allocUnsafe(n);
      let filled = 0;
      while (filled < n) {
        const chunk = this.chunks[0];
        const k = Math.min(chunk.length - this.head, n - filled);
        chunk.copy(out, filled, this.head, this.head + k);
        filled += k;
        this.head += k;
        if (this.head === chunk.length) {
          this.chunks.shift();
          this.head = 0;
        }
      }
    }
    this.buffered -= n;
    return out;
  }

  private onData(chunk: Buffer): void {
    if (this.closing || this.dead) return;
    this.chunks.push(chunk);
    this.buffered += chunk.length;
    try {
      while (!this.closing && !this.dead) {
        if (this.bodyType < 0) {
          if (this.buffered < 5) return;
          const type = this.byteAt(0);
          const length = (this.byteAt(1) << 24) | (this.byteAt(2) << 16) | (this.byteAt(3) << 8) | this.byteAt(4);
          const size = length - 4;
          const flight = this.current;
          // The guards, on the header, before a byte of the body is kept: a command's row may take what is left
          // of its budget and 1 MiB more, any other message 1 MiB.
          if (length >= 4 && type === DATA_ROW && flight) {
            if (flight.rowCost(size) > flight.maxBytes - flight.received + MIB) {
              this.tooLarge();
              return;
            }
          } else if (length < 4 || size > MIB) {
            this.die(unexpected());
            return;
          }
          this.take(5);
          this.bodyType = type;
          this.bodySize = size;
        }
        if (this.buffered < this.bodySize) return;
        const type = this.bodyType;
        const body = this.take(this.bodySize);
        this.bodyType = -1;
        if (type === DATA_ROW && this.current) this.current.received += this.current.rowCost(body.length);
        this.dispatch(type, body);
      }
    } catch (e) {
      this.die(e instanceof PgError ? e : unexpected());
    }
  }

  private dispatch(type: number, body: Buffer): void {
    if (this.inbox) {
      const waiter = this.inboxWaiter;
      this.inboxWaiter = null;
      if (waiter) waiter.resolve({ type, body });
      else this.inbox.push({ type, body });
      return;
    }
    switch (type) {
      case NOTICE_RESPONSE:
      case NOTIFICATION_RESPONSE:
        return;
      case PARAMETER_STATUS:
        this.parameterStatus(body);
        return;
      case COPY_OUT_RESPONSE:
      case COPY_BOTH_RESPONSE:
        this.die(unexpected());
        return;
      case ERROR_RESPONSE: {
        const fields = errorFields(body);
        const flight = this.current;
        // A FATAL (an administrator's termination, idle_in_transaction_session_timeout) ends the connection.
        if (isFatal(fields)) this.die(serverError(fields, false));
        else if (!flight) this.broken = true;
        // The answer to Keelson's own CancelRequest is the reason Keelson sent it.
        else flight.serverError(flight.interrupted && fields.get("C") === "57014" ? flight.interruptError() : serverError(fields, true));
        return;
      }
    }
    const flight = this.current;
    if (!flight) {
      // A broken connection is on its way out: a second ReadyForQuery after a refused COPY is expected there.
      if (!this.broken) this.die(unexpected());
      return;
    }
    flight.message(type, body);
    if (type === READY_FOR_QUERY && this.current === flight) {
      this.status = String.fromCharCode(body[0]);
      this.endFlight();
      // A CancelRequest that arrives late would stop the next command.
      if (this.cancelSent) this.broken = true;
      this.next();
    }
  }

  private parameterStatus(body: Buffer): void {
    const [name, given] = cstrings(body);
    if (name === undefined) throw unexpected();
    const value = given ?? "";
    const before = this.params.get(name);
    const chars = this.paramChars + value.length - (before === undefined ? -name.length : before.length);
    if ((before === undefined && this.params.size >= MAX_PARAMETERS) || chars > MAX_PARAMETER_CHARS) throw unexpected();
    this.paramChars = chars;
    this.params.set(name, value);
    if (!this.ready || !WATCHED.has(name) || before === value) return;
    const flight = this.current;
    this.broken = true;
    if (flight) {
      // The text of the rest of the answer can't be trusted: the command settles now and the connection is closed.
      this.abandon();
      flight.settingChanged();
    }
  }

  // ---- Commands ----

  run(flight: Flight): void {
    if (flight.signal) {
      if (flight.signal.aborted) {
        flight.fail(cancelledError());
        return;
      }
      flight.onAbort = () => this.aborted(flight);
      flight.signal.addEventListener("abort", flight.onAbort, { once: true });
    }
    this.queue.push(flight);
    if (!this.current) this.next();
  }

  private next(): void {
    while (!this.current && this.queue.length) {
      const flight = this.queue.shift() as Flight;
      if (this.dead || this.broken || this.closing) flight.fail(unusableError());
      else if (flight.signal?.aborted) flight.fail(cancelledError());
      else this.begin(flight);
    }
  }

  private begin(flight: Flight): void {
    this.current = flight;
    flight.wire = this;
    this.raw?.ref();
    if (flight.timeoutMs !== undefined && flight.timeoutMs > 0)
      this.timeoutTimer = setTimeout(() => this.interrupt("timeout"), flight.timeoutMs + TIMEOUT_GRACE_MS);
    flight.start();
  }

  private endFlight(): void {
    this.current = null;
    if (this.timeoutTimer) clearTimeout(this.timeoutTimer);
    if (this.killTimer) clearTimeout(this.killTimer);
    this.timeoutTimer = null;
    this.killTimer = null;
    if (!this.queue.length) this.raw?.unref();
  }

  private aborted(flight: Flight): void {
    if (this.current === flight) {
      void this.interrupt("cancelled");
      return;
    }
    const at = this.queue.indexOf(flight);
    if (at >= 0) {
      this.queue.splice(at, 1);
      flight.fail(cancelledError());
    }
  }

  /** A CancelRequest for the running command, and the socket destroyed if no ReadyForQuery follows in 2 s. */
  private interrupt(kind: Interrupt): Promise<void> {
    const flight = this.current;
    if (!flight || flight.interrupted) return Promise.resolve();
    flight.interrupted = kind;
    this.cancelSent = true;
    this.killTimer = setTimeout(() => this.die(flight.interruptError()), KILL_MS);
    return this.sendCancel();
  }

  /** Cancels the running command; with none, only retires the connection. Best effort: never rejects. */
  cancel(): Promise<void> {
    if (this.current) return this.interrupt("cancelled");
    this.broken = true;
    return Promise.resolve();
  }

  /** Once its command ends the connection isn't used again (a refused COPY may still send a ReadyForQuery). */
  retire(): void {
    this.cancelSent = true;
  }

  /** Ends the running command now, unread, and closes the connection (onRow's stop, a changed setting). */
  abandon(): void {
    const flight = this.current;
    this.endFlight();
    this.broken = true;
    if (flight) void this.sendCancel();
    void this.close();
    for (const waiting of this.queue.splice(0)) waiting.fail(unusableError());
  }

  /** The connection is over: the running command and the queued ones fail, and the socket is destroyed. */
  private die(error: PgError): void {
    if (this.dead) return;
    this.dead = error;
    this.broken = true;
    this.closing = true;
    this.destroySockets();
    this.startupFailed?.(error);
    const waiter = this.inboxWaiter;
    this.inboxWaiter = null;
    waiter?.reject(error);
    const flight = this.current;
    this.endFlight();
    if (flight) flight.fail(flight.interrupted ? flight.interruptError() : error);
    for (const waiting of this.queue.splice(0)) waiting.fail(unusableError());
    this.wakeDrain();
  }

  private tooLarge(): void {
    void this.sendCancel();
    this.die(tooLargeError());
  }

  private destroySockets(): void {
    this.tls?.destroy();
    this.raw?.destroy();
  }

  // ---- Sending ----

  write(bytes: Buffer): boolean {
    if (this.dead || this.socketClosed || !this.stream) return false;
    return this.stream.write(bytes);
  }

  /** One CopyData message; resolves once the socket can take more, or the connection is over. */
  copyData(text: string): Promise<void> {
    const size = Buffer.byteLength(text);
    const bytes = Buffer.allocUnsafe(size + 5);
    bytes[0] = 0x64;
    bytes.writeInt32BE(size + 4, 1);
    bytes.write(text, 5, "utf8");
    if (this.write(bytes) || this.dead || this.closing) return Promise.resolve();
    return new Promise((resolve) => this.drainWaiters.push(resolve));
  }

  private wakeDrain(): void {
    for (const wake of this.drainWaiters.splice(0)) wake();
  }

  /** CancelRequest on its own connection, plain TCP or the Unix socket, closed once written. */
  sendCancel(): Promise<void> {
    const cfg = this.cfg;
    const request = Buffer.alloc(12 + this.key.length);
    request.writeInt32BE(request.length, 0);
    request.writeInt32BE(CANCEL_REQUEST, 4);
    request.writeInt32BE(this.pid, 8);
    this.key.copy(request, 12);
    return new Promise<void>((resolve) => {
      const socket = cfg.host === null ? netConnect({ path: socketPath(cfg) }) : netConnect({ host: cfg.host, port: cfg.port });
      const timer = setTimeout(() => socket.destroy(), Math.min(cfg.connectTimeoutMs, 10_000));
      timer.unref();
      socket.unref();
      socket.on("error", () => {});
      socket.once("connect", () => socket.end(request));
      socket.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  /** Terminate, then end the socket; destroyed after 2 s. */
  close(): Promise<void> {
    if (this.socketClosed || !this.stream) {
      this.destroySockets();
      return Promise.resolve();
    }
    if (!this.closing) {
      this.closing = true;
      this.broken = true;
      this.stream.write(TERMINATE);
      this.stream.end();
    }
    // An idle connection's socket doesn't keep the process alive; one being closed does, until it is gone or destroyed.
    this.raw?.ref();
    const timer = setTimeout(() => this.destroySockets(), KILL_MS);
    timer.unref();
    return new Promise<void>((resolve) =>
      this.closeWaiters.push(() => {
        clearTimeout(timer);
        resolve();
      }),
    );
  }

  get running(): boolean {
    return this.current !== null;
  }
}
