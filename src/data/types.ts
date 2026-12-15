// The data plane's own types: its configuration and resource budget, a query on its way
// from a route to an engine and back, and the hooks tests use to drive it. Every part of
// the SQL data layer builds on these, so they change only together with the code on both
// sides.

import type { SessionUser } from "../shared/api.ts";
import type { QueryColumn, QueryErrorBody, QueryParamValue, QueryTrailer } from "../shared/data/api.ts";
import type { Scope } from "../store/repo.ts";
import type { PgConfig } from "./postgres/url.ts";

// ── Configuration ────────────────────────────────────────────────────────────────────

/** How much of the machine the data layer may use, from resourceBudget() in src/data/budget.ts. */
export interface ResourceBudget {
  totalMb: number;
  writerMemoryMb: number;
  queryMemoryMb: number;
  queryProcesses: number;
  lazy: boolean;
}

export interface DataConfig {
  backend: "sqlite" | "postgres" | "off";
  /** null: no data folder, the plane uses its temporary folder. */
  storeDir: string | null;
  /** postgres only, password included. */
  owner: PgConfig | null;
  /** postgres only. */
  rolePrefix: string | null;
  unlogged: boolean;
  timeoutMs: number;
  exportTimeoutMs: number;
  rows: number;
  resultBytes: number;
  exportRows: number;
  exportBytes: number;
  connections: number;
  tempQuotaBytes: number;
  diskFloorBytes: number;
  budget: ResourceBudget;
}

// ── A query ─────────────────────────────────────────────────────────────────────────

export interface PlaneRequest {
  user: SessionUser;
  /** Made by the route: `u:<user ID>` when the user's ID is above 0, else `a:<ctx.auth.ip(c)>` (KEELSON_AUTH=none,
   *  whose proxy user is 0). The gate shares slots by it. */
  gateKey: string;
  /** Resolved on this request (c.get("scope")). */
  scope: Scope;
  sql: string;
  params: Record<string, QueryParamValue>;
  /** 1 to config.rows; ignored by exportCsv. */
  limit: number;
  /** SQLite only; false for exportCsv. */
  plan: boolean;
}

export interface QueryScope {
  key: string;
  /** The closure: each entity, with every account the control store says it holds, sorted. */
  entities: readonly { entityId: number; accounts: readonly string[] }[];
  /** The scope's accounts, sorted. */
  accounts: readonly string[];
  narrowed: boolean;
  /** SHA-256 of the three above, for dispatching to a process that has just used the same scope. */
  signature: string;
}

export interface QueryJob {
  id: number;
  /** As written, after checkText. */
  sql: string;
  /** With :name replaced (? on SQLite, $n on PostgreSQL): toPositional().text. */
  positional: string;
  /** In positional order. */
  params: QueryParamValue[];
  /** Catalog tables (and aliases) the text names: namedTables(). */
  tables: string[];
  scope: QueryScope;
  limit: number;
  maxBytes: number;
  timeoutMs: number;
  plan: boolean;
  /** CSV: write here instead of returning rows. */
  exportFile: string | null;
  /** Tests only: the ISO time SQLite's date helpers read instead of the real clock. */
  clock: string | null;
}

export interface EngineHead {
  columns: QueryColumn[];
}
export interface TableStatusRows {
  table: string;
  rows: { accountId: string; state: "partial" | "unknown"; reason: string | null }[];
}
export interface EngineEnd {
  truncated: false | "rows" | "bytes";
  rowCount: number;
  elapsedMs: number;
  generation: number;
  /** Each scope account's projected scan, sequence and time, read in the query's own snapshot. */
  projected: { accountId: string; scanId: number | null; seq: number; projectedAt: string }[];
  /** Tables the query read (SQLite: what the authorizer saw read; PostgreSQL: what the text names). */
  read: string[];
  /** Only rows that aren't `read`. */
  status: TableStatusRows[];
  plan: string[] | null;
  /** A failure after rows had started. */
  error: QueryErrorBody | null;
}
export interface EngineResult {
  head: EngineHead;
  /** JSON text of the rows: whole rows as JSON arrays, separated by commas, without the enclosing brackets. Every chunk
   *  but the first starts with ","; a chunk is at most 1 MB, or one row when a row is larger. The plane passes them on. */
  rows: AsyncIterable<Uint8Array>;
  end: Promise<EngineEnd>;
}
export interface EngineExport {
  file: string;
  end: EngineEnd;
}

// ── The plane ────────────────────────────────────────────────────────────────────────

export type PlaneState = "off" | "starting" | "building" | "rebuilding" | "ready" | "failed" | "stopping";

/** What DataPlane.query gives a route. rows: chunks of JSON text, whole rows separated by commas, no enclosing brackets;
 *  every chunk but the first starts with ","; a chunk is at most 1 MB, or one row when a row is larger. */
export interface PlaneResult {
  columns: QueryColumn[];
  rows: AsyncIterable<Uint8Array>;
  trailer: Promise<QueryTrailer>;
}
/** A finished CSV file in the plane's temporary folder; the route sends it, then calls cleanup(). */
export interface PlaneExport {
  file: string;
  truncated: false | "rows" | "bytes";
  rowCount: number;
  cleanup(): Promise<void>;
}

/** Tests only. Production never sets it. */
export interface Tuning {
  /** First restart backoff of the writer; default 5,000. */
  writerBackoffMs?: number;
  /** First pause after a query process crash; default 30,000. */
  crashPauseMs?: number;
  /** Start with changes held (PlaneTestHooks.pause). */
  pauseWriter?: boolean;
}
export interface PlaneTestHooks {
  /** Hold changes in the host instead of sending them to the writer; their scans count as behind. false sends what was held, in order. */
  pause(on: boolean): void;
  /** The writer stops once the next move has copied the tables that don't depend on the entity (step 2 of its
   *  #moveSteps), and goes on at hold(null). */
  hold(at: "move" | null): void;
  /** The writer's clock and the clock SQLite's date helpers read (QueryJob.clock); null for the real one. */
  clock(iso: string | null): void;
  /** Run the writer's daily refresh now. */
  refresh(): void;
}
