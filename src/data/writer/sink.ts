// What the writer writes through. sqliteSink() (sqlite-sink.ts) and pgSink()
// (pg-sink.ts) each make one, and the writer's main picks one from its `init` message, so
// the writer's own logic (batches, moves, history, builds) is written once for both
// backends. Every statement here is Keelson's own trusted SQL, never a user's.

import type { DataBackend, TableGroup } from "../../shared/data/types.ts";
import type { PlacementRow } from "../child/ipc.ts";
import type { Row } from "../project/types.ts";

export type SqlValue = string | number | bigint | boolean | null;
export type KeyTuple = readonly SqlValue[];
/** The writer's own trusted statements, written for each backend (src/data/writer/statements.ts).
 *  In a Stmt, {findings} stands for the physical table of a logical table: one entity's on SQLite, keelson.findings on PostgreSQL. */
export interface Stmt {
  sqlite: string;
  postgres: string;
}

export interface AccountState extends PlacementRow {
  scanId: number | null;
  seq: number;
  projectedAt: string;
  historyDay: string | null;
  historyScanId: number | null;
  historyFilled: boolean;
}
export interface SinkState {
  /** null: none, or unreadable. */
  generation: number | null;
  /** A build that can resume. */
  building: { generation: number; done: number[] } | null;
  meta: Record<string, string>;
  accounts: Map<string, AccountState>;
}

export interface Sink {
  readonly backend: DataBackend;
  open(): Promise<SinkState>;
  /** One transaction. The writer keeps each under 50,000 rows written. */
  tx<T>(fn: (w: SinkTx) => Promise<T>): Promise<T>;
  /** Trusted reads, each its own short read. */
  all<T>(entityId: number | null, stmt: Stmt, params: readonly SqlValue[]): Promise<T[]>;
  /** Make the named logical tables for an entity (0: globals and templates), with their indexes, in one transaction. */
  ensureTables(entityId: number, logical: readonly string[]): Promise<void>;
  dropTables(entityId: number, logical: readonly string[]): Promise<void>;
  /** Builds. */
  beginBuild(o: { full: boolean; groups: readonly TableGroup[]; generation: number }): Promise<void>;
  /** Statistics, then the switch. */
  finishBuild(meta: Record<string, string>): Promise<void>;
  abandonBuild(): Promise<void>;
  /** Housekeeping. */
  checkpoint(mode: "passive" | "restart"): Promise<void>;
  optimize(): Promise<void>;
  sizes(): Promise<{ dataBytes: number; walBytes: number | null }>;
  close(): Promise<void>;
}

export interface SinkTx {
  insert(entityId: number, accountId: string | null, table: string, rows: Iterable<Row>): Promise<number>;
  /** Delete one account's rows of a table with key in (from, to]; null bounds are open. Returns the rows deleted. */
  deleteRange(entityId: number, accountId: string, table: string, from: KeyTuple | null, to: KeyTuple | null): Promise<number>;
  /** Delete one account's rows of a table whose `columns` hold one of `tuples` (each in the columns' order), as one
   *  statement on PostgreSQL however many there are (the values go as arrays) and one prepared statement run per tuple
   *  in process on SQLite. The writer's way to delete many rows by key: a statement per row is a round trip per row on
   *  PostgreSQL. Returns the rows deleted. */
  deleteIn(entityId: number, accountId: string, table: string, columns: readonly string[], tuples: readonly KeyTuple[]): Promise<number>;
  run(entityId: number | null, stmt: Stmt, params: readonly SqlValue[]): Promise<number>;
  /** One statement run once for each list of parameters, as one pipeline on PostgreSQL (a round trip for all of them,
   *  where `run` is a round trip each) and one prepared statement run per list in process on SQLite. The writer's way to
   *  change many rows by key. Returns the rows changed. */
  runMany(entityId: number | null, stmt: Stmt, params: readonly (readonly SqlValue[])[]): Promise<number>;
  all<T>(entityId: number | null, stmt: Stmt, params: readonly SqlValue[]): Promise<T[]>;
  putAccount(a: AccountState): Promise<void>;
  removeAccount(accountId: string): Promise<void>;
  /** null deletes. */
  putUnits(accountId: string, stamps: ReadonlyMap<string, string | null>): Promise<void>;
  units(accountId: string): Promise<Map<string, string>>;
  setMeta(values: Readonly<Record<string, string | null>>): Promise<void>;
}

/** What the writer gives a sink: the host's attention, through IPC. */
export interface SinkHooks {
  /** want-window, then wait for window; true when granted. */
  window(): Promise<boolean>;
  windowDone(): void;
  pressure(reason: "wal" | "disk"): void;
  /** SQLite: a full build's file, for current.json (FromWriter "building"). */
  building(file: string): void;
  log(line: string): void;
}
