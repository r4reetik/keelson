// Every message between the main process and its children: the writer and the SQLite
// query processes, and the frames of a query process's result pipe. Messages go
// over Node's IPC channel with the advanced serialization; rows go over the pipe on fd 4
// as JSON text, so the main process passes them to the response without parsing them.

import type { ProviderId } from "../../shared/providers.ts";
import type { QueryColumn, QueryErrorBody } from "../../shared/data/api.ts";
import type { PublishedList } from "../../shared/public-ranges.ts";
import type { Change } from "../../store/changes.ts";
import type { PgConfig } from "../postgres/url.ts";
import type { EngineEnd, QueryJob } from "../types.ts";

// ── The writer ────────────────────────────────────────────────────────────────────────

/** A piece of work the writer announces before it starts, so a crash can be pinned on it. */
export type WorkRef =
  /** The account's own tables (not units, not history). */
  | { kind: "account"; accountId: string }
  /** unit: the `img:` cache key. */
  | { kind: "image"; accountId: string; unit: string }
  /** unit: the repository's name. */
  | { kind: "repository"; accountId: string; unit: string }
  /** One day of history. */
  | { kind: "history"; accountId: string; day: string }
  /** The entity pass. */
  | { kind: "entity"; entityId: number }
  /** The global tables. */
  | { kind: "global" }
  /** A build step: an entity, or the globals. */
  | { kind: "build"; entityId: number | null };

export interface PlacementRow {
  accountId: string;
  entityId: number;
  platform: ProviderId;
  movingFrom: number | null;
}
export interface TableState {
  table: string;
  state: "read" | "partial" | "unknown";
  reason: string | null;
}
export interface Projected {
  accountId: string;
  scanId: number | null;
  seq: number;
  /** The projected_at of the account's last transaction, or AccountState.projectedAt when the writer reports
   *  its state at start: the host answers freshness() and status() from it, without asking the store. */
  projectedAt: string;
  entityPending: boolean;
  tables: TableState[];
}

export type ToWriter =
  | {
      t: "init";
      controlPath: string;
      migrations: number;
      tempDir: string;
      floorBytes: number;
      skip: WorkRef[];
      /** The vendors' address lists as the main process holds them ([] when they aren't read): the writer never reads them itself. */
      published: PublishedList[];
      backend: "sqlite";
      storeDir: string;
    }
  | {
      t: "init";
      controlPath: string;
      migrations: number;
      tempDir: string;
      floorBytes: number;
      skip: WorkRef[];
      published: PublishedList[];
      backend: "postgres";
      owner: PgConfig;
      rolePrefix: string;
      unlogged: boolean;
    }
  /** n: the host's running count of changes sent (DataPlane.idle). */
  | { t: "change"; n: number; change: Change }
  /** The host's current skip list, after it changes. */
  | { t: "skip"; work: WorkRef[] }
  /** An admin asked, on the data API's rebuild route. */
  | { t: "rebuild" }
  /** Answer to `want-window`. */
  | { t: "window"; granted: boolean }
  /** Tests only: the writer's clock (ISO), or null for the real one. */
  | { t: "clock"; now: string | null }
  /** Tests only: run the daily refresh now. */
  | { t: "refresh" }
  /** Tests only: stop once the next move has copied the tables that don't depend on the entity (step 2 of the
   *  writer's #moveSteps), or go on. */
  | { t: "hold"; at: "move" | null }
  | { t: "stop" };

export type WriterState = "building" | "rebuilding" | "ready" | "failed";
export type FromWriter =
  | {
      t: "status";
      state: WriterState;
      pending: number;
      message: string | null;
      /** The highest n whose work, follow-ups included, is done. */
      applied: number;
      progress: { done: number; total: number | null; unit: "rows" | "accounts" | "days" } | null;
    }
  /** A build finished: file is the new SQLite file of a full build, else null. */
  | { t: "generation"; generation: number; file: string | null }
  /** SQLite: the file of a build in progress, for current.json. */
  | { t: "building"; file: string }
  /** After every change of placement, and at start. */
  | { t: "placement"; accounts: PlacementRow[] }
  /** After each account's last transaction. */
  | { t: "projected"; accounts: Projected[] }
  /** Before each work item; null when idle. */
  | { t: "working"; work: WorkRef | null }
  | { t: "built"; startedAt: string; finishedAt: string; ms: number; rows: number; bytes: number }
  /** Every 10 s. */
  | {
      t: "metrics";
      rssBytes: number;
      heapUsedBytes: number;
      heapLimitBytes: number;
      dataBytes: number;
      walBytes: number | null;
      freeBytes: number;
    }
  /** Readers must pause: SQLite's long checkpoint, or PostgreSQL's swap. */
  | { t: "want-window" }
  | { t: "window-done" }
  /** Stop the longest query or export. */
  | { t: "pressure"; reason: "wal" | "disk" }
  /** Metadata only (counts, sizes, states, error classes): never SQL, a value or an account ID. */
  | { t: "log"; level: "info" | "warn" | "error"; message: string }
  /** Sent by the uncaughtException handler before it exits: the error's class only. */
  | { t: "fatal"; error: string };

// ── SQLite query processes ───────────────────────────────────────────────────────────

export type ToQuery =
  | {
      t: "open";
      file: string;
      generation: number;
      tempDir: string;
      memoryBytes: number;
      tempQuotaBytes: number;
      floorBytes: number;
      widest: number;
    }
  /** deadline: epoch ms; the watchdog kills at deadline + 2 s as a backstop. */
  | { t: "run"; job: QueryJob; deadline: number }
  | { t: "stop" };
export type FromQuery =
  | { t: "ready"; generation: number }
  /** After prepare; rows follow on the result pipe. */
  | { t: "head"; id: number; columns: QueryColumn[] }
  /** Before any row. With `unavailable` the pool throws DataUnavailable(error.message, null, unavailable): MSG.moving (a move
   *  is under way in the query's snapshot) or MSG.unreadable and MSG.tempFolder ("unavailable"); otherwise QueryError(error.message, error.position). */
  | { t: "failed"; id: number; error: QueryErrorBody; unavailable?: "moving" | "unavailable" }
  /** The uncaughtException handler: the error's class only, then exit. */
  | { t: "fatal"; error: string };

// ── The result pipe (fd 4) ───────────────────────────────────────────────────────────
// Each frame is a 4-byte big-endian length (of the payload alone), a 1-byte kind, then the payload. The main process
// reads headers only: a rows payload goes to the response, or is counted for an export, without being parsed.

/** JSON text of whole rows, as EngineResult.rows describes: at most FRAME_ROWS_BYTES, or one row when a row is larger. */
export const FRAME_ROWS = 1;
/** The EngineEnd, as JSON. The last frame of a job. */
export const FRAME_END = 2;
/** A QueryErrorBody, as JSON: a failure after rows had started. The job's end frame still follows. */
export const FRAME_ERROR = 3;
export type FrameKind = typeof FRAME_ROWS | typeof FRAME_END | typeof FRAME_ERROR;
/** The length and the kind. */
export const FRAME_HEADER_BYTES = 5;
/** Most bytes of rows in one frame: 1 MB. */
export const FRAME_ROWS_BYTES = 1_048_576;
/** A frame as the main process reads it. */
export type ResultFrame =
  | { kind: typeof FRAME_ROWS; rows: Uint8Array }
  | { kind: typeof FRAME_END; end: EngineEnd }
  | { kind: typeof FRAME_ERROR; error: QueryErrorBody };

/** A frame's header, for a payload of `length` bytes. */
export function frameHeader(kind: FrameKind, length: number): Uint8Array {
  const header = new Uint8Array(FRAME_HEADER_BYTES);
  new DataView(header.buffer).setUint32(0, length, false);
  header[4] = kind;
  return header;
}

/** The header at the start of `bytes`, or null until all five bytes have arrived. Throws on a kind it doesn't know. */
export function readFrameHeader(bytes: Uint8Array): { kind: FrameKind; length: number } | null {
  if (bytes.length < FRAME_HEADER_BYTES) return null;
  const length = new DataView(bytes.buffer, bytes.byteOffset, FRAME_HEADER_BYTES).getUint32(0, false);
  const kind = bytes[4];
  if (kind !== FRAME_ROWS && kind !== FRAME_END && kind !== FRAME_ERROR) throw new Error("The result pipe sent a frame of an unknown kind.");
  return { kind, length };
}
