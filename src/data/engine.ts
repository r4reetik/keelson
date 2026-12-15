// What runs user SQL: QueryPool, SQLite's query processes (src/data/sqlite/pool.ts),
// and PostgresEngine, the query roles' connections (src/data/postgres/runner.ts). The
// plane holds one of them and talks to it only through this interface, so the two
// backends answer the same calls the same way.

import type { DataAdminStatus, EngineStats } from "../shared/data/api.ts";
import type { DataBackend } from "../shared/data/types.ts";
import type { EngineExport, EngineResult, QueryJob } from "./types.ts";

/** Declared in src/shared/data/api.ts, since DataAdminStatus uses it and src/shared is portable. */
export type { EngineStats } from "../shared/data/api.ts";

export interface QueryEngine {
  readonly backend: DataBackend;
  /** SQLite: always true. PostgreSQL: null until the self-test has run, then its verdict (src/data/postgres/checks.ts). */
  readonly hardened: boolean | null;
  start(): Promise<void>;
  /** Resolves when the statement is prepared (head known); rejects with QueryError, DataUnavailable or Busy before that. */
  run(job: QueryJob, signal: AbortSignal): Promise<EngineResult>;
  exportCsv(job: QueryJob, signal: AbortSignal): Promise<EngineExport>;
  /** SQLite: a new generation's file. PostgreSQL: file is null; the relation map is read again. */
  reopen(generation: number, file: string | null): void;
  /** Stop dispatching, wait up to ms for running jobs, then resolve; resume() undoes it. */
  pause(ms: number): Promise<void>;
  resume(): void;
  /** Stop the longest-running query or export: the writer's WAL or the disk is under pressure. */
  stopLongest(reason: "wal" | "disk"): void;
  stats(): EngineStats;
  /** For admins' status on GET /api/data/status, without SQL. */
  report(): EngineReport;
  /** PostgreSQL: checkRoles and the self-test again. SQLite: resolves at once. */
  recheck(): Promise<void>;
  close(): Promise<void>;
}

export interface EngineReport {
  /** Why the engine refuses queries, in the operator's words. */
  failed: string | null;
  warnings: string[];
  /** null on SQLite. */
  postgres: DataAdminStatus["postgres"];
}
