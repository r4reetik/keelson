// What the SQL data routes send and answer: a query and its result, the schema, coverage
// and status of the data store, and saved queries and dashboards. The server returns
// these with `satisfies`, and the web imports them as types, so both read one
// definition. Portable: nothing here touches Node.js or the DOM.

import type { Finding } from "../api.ts";
import type { ProviderId } from "../providers.ts";
import type { DashboardDefinition } from "./dashboard.ts";
import type { ColumnRole, DataBackend, JoinDef, LogicalType, ScopeClass, TableGroup } from "./types.ts";

// ── Queries ───────────────────────────────────────────────────────────────

export type QueryValue = string | number | boolean | null;
export type QueryParamValue = string | number | boolean | null;
export interface QueryErrorBody {
  message: string;
  /** A 0-based UTF-16 offset in the SQL as written; null when the error points nowhere. */
  position: number | null;
}

export interface QueryColumn {
  name: string;
  type: LogicalType | "unknown";
  /** Where the column comes from, when it is a catalog column read straight through: the web renders it as the pages do. */
  origin: { table: string; column: string } | null;
}

export interface QueryRequest {
  sql: string;
  params?: Record<string, QueryParamValue>;
  /** A scope key, as every page sends it. */
  scope: string;
  /** 1 to KEELSON_QUERY_ROWS; default 1,000. */
  limit?: number;
  /** SQLite only. */
  plan?: boolean;
}

export interface TableUse {
  table: string;
  scope: ScopeClass;
  /** Accounts in the scope whose platform the table applies to; null for an entity or global table. */
  applies: number | null;
  read: number;
  partial: number;
  unknown: number;
}

export interface QueryNote {
  kind: "unknown" | "partial" | "not_applicable" | "sonar_off";
  table: string;
  /** table_status's reason, or Keelson's sentence for not_applicable and sonar_off. */
  text: string;
  /** Every account or entity it concerns, in the scope, with display names. */
  accounts: { id: string; name: string; platform: ProviderId }[];
  entities: { id: number; name: string }[];
}

export interface Freshness {
  state: "ready" | "behind" | "rebuilding";
  generation: number;
  /** The scope's data version: the generation and the highest projection sequence among its accounts. */
  version: string;
  /** When the newest of the scope's accounts was projected. */
  asOf: string | null;
  /** Accounts whose latest done scan isn't fully in the data store, in the query's own snapshot. */
  behind: { id: string; name: string }[];
  /** While rebuilding: results are from before this time. */
  frozenAt: string | null;
}

export interface QueryResult {
  columns: QueryColumn[];
  rows: QueryValue[][];
  truncated: false | "rows" | "bytes";
  elapsedMs: number;
  backend: DataBackend;
  tables: TableUse[];
  notes: QueryNote[];
  freshness: Freshness;
  plan: string[] | null;
  /** A failure after rows had started; rows holds what came before it. */
  error: QueryErrorBody | null;
}

/** What the plane adds after the rows: everything but columns and rows. */
export type QueryTrailer = Omit<QueryResult, "columns" | "rows">;

/** The engine's counters, for admins' status. Declared here because DataAdminStatus uses it and src/shared is portable;
 *  src/data/engine.ts re-exports it. */
export interface EngineStats {
  processes: number;
  busy: number;
  served: number;
  p50Ms: number | null;
  p95Ms: number | null;
  killed: { timeout: number; memory: number; disk: number; cancel: number; crash: number; pressure: number };
  pausedUntil: string | null;
}

// ── Data routes ─────────────────────────────────────────────────────────────

export interface ExportRequest {
  sql: string;
  params?: Record<string, QueryParamValue>;
  scope: string;
  filename?: string;
}

export interface SchemaColumn {
  name: string;
  type: LogicalType;
  nullable: boolean;
  nullMeans: "unknown" | "none";
  description: string;
  /** An enumerated column's allowed values. */
  values: string[] | null;
  role: ColumnRole | null;
  joins: JoinDef[];
  pii: boolean;
  /** For a stored copy kept under a column's old name, the column's name now. */
  renamedTo: string | null;
  /** In this Keelson's catalog, but not yet in the SQL data queries read: it arrives when a rebuild finishes. */
  arriving: boolean;
}
export interface SchemaTable {
  name: string;
  group: TableGroup;
  scope: ScopeClass;
  description: string;
  /** Standard columns first: account_id, entity_id, platform. */
  columns: SchemaColumn[];
  /** Standard columns included. */
  key: string[];
  platforms: ProviderId[] | "all";
  renamedFrom: string[];
  /** Accounts in the scope whose platform the table applies to; null for global and entity tables. */
  accounts: number | null;
}
export interface SchemaResponse {
  backend: DataBackend;
  /** Catalog order. */
  tables: SchemaTable[];
  helpers: { name: string; signature: string; returns: LogicalType; description: string }[];
}
/** Every account table that applies in the scope. */
export interface CoverageResponse {
  tables: TableUse[];
  notes: QueryNote[];
}

export interface DataStatus {
  backend: DataBackend | "off";
  /** For this scope: building (no generation yet), rebuilding, updating (an account of the scope is behind), ready, failed, off, stopping. */
  state: "building" | "rebuilding" | "updating" | "ready" | "failed" | "off" | "stopping";
  /** Whether this user may run SQL here (Session.sql). */
  sql: boolean;
  generation: number | null;
  builtAt: string | null;
  /** The newest projected_at among the scope's accounts. */
  updatedAt: string | null;
  /** The scope's accounts whose latest done scan isn't fully in the data store. */
  behind: { id: string; name: string }[];
  /** During a full build, over the scope's accounts only. */
  progress: { done: number; total: number } | null;
  /** The `settings` permission only. */
  admin?: DataAdminStatus;
}
export interface DataAdminStatus {
  /** "SQLite in /data/datastore", or describePg() in src/data/postgres/url.ts, which leaves out the password. */
  target: string;
  /** Why the plane failed, in the operator's words. */
  message: string | null;
  /** Network storage, a superuser owner, low disk, PostgreSQL not hardened… */
  warnings: string[];
  /** Changes waiting, instance-wide. */
  pending: number;
  /** A build, instance-wide. */
  progress: { done: number; total: number } | null;
  dataBytes: number | null;
  walBytes: number | null;
  freeBytes: number | null;
  floorBytes: number;
  lastBuild: { startedAt: string; finishedAt: string; ms: number; rows: number } | null;
  writer: {
    state: "running" | "restarting" | "stopped";
    rssBytes: number | null;
    heapUsedBytes: number | null;
    heapLimitBytes: number;
    restarts: number;
    lastExit: string | null;
    unit: string | null;
    pausedUntil: string | null;
  };
  behind: { accounts: number; oldestSince: string | null };
  /** Display names: admins see every account. */
  skipped: { account: string; reason: string }[];
  /** Counters over the last 15 minutes. */
  pool: EngineStats & { running: number; waiting: number; refused: number };
  postgres: {
    serverVersion: string;
    unlogged: boolean;
    roles: string[];
    connections: number;
    busy: number;
    /** null until the self-test has run. */
    hardened: boolean | null;
    /** The self-test's probes that read what they shouldn't (selfTest in src/data/postgres/checks.ts). */
    leaks: string[];
    /** The operator's hardening script (hardeningSql in src/data/postgres/checks.ts), while not hardened or a role misses its settings. */
    hardeningSql: string | null;
    checkedAt: string | null;
  } | null;
}

/** GET /api/findings/triage: each finding's current fields from the control store, for bulk triage from a result. */
export interface FindingsTriageResponse {
  findings: Finding[];
}

// ── Saved queries and dashboards ─────────────────────────────────────────

export type Visibility = "private" | "entity" | "instance";
/** Typed parameters pick from what the view already holds. */
export type ParamType =
  | "text"
  | "number"
  | "date"
  | "choice"
  | "severity"
  | "status"
  | "platform"
  | "account"
  | "entity"
  | "check"
  | "owner"
  | "category"
  | "framework";
export interface ParamDef {
  /** [a-z_][a-z0-9_]{0,63}, as :name in the SQL. */
  name: string;
  /** 1 to 60 characters. */
  label: string;
  type: ParamType;
  /** Several values, bound as one JSON array of strings: use has_item(:name, column). Not for text, number, date or entity. */
  multiple?: boolean;
  default: string | number | string[] | null;
  /** choice only: 1 to 50 values of up to 200 characters. */
  choices?: string[];
  required?: boolean;
}
export interface SavedQueryInput {
  title: string;
  description?: string;
  sql: string;
  params?: ParamDef[];
}
export interface SharingInput {
  visibility: Visibility;
  entityId: number | null;
}
export interface SavedItemMeta {
  visibility: Visibility;
  entityId: number | null;
  entityName: string | null;
  /** The owner's display name; null once removed, or without sign-in. */
  owner: string | null;
  mine: boolean;
  canEdit: boolean;
  canShare: boolean;
  /** A previous version is kept and the user may change the item. */
  canUndo: boolean;
  /** Who else loses it if it is deleted, for the confirmation: "everyone who can see Acme". Empty for a private item. */
  audience: string;
  createdAt: string;
  updatedAt: string;
  updatedBy: string | null;
  /** Names the SQL uses that this Keelson no longer has, one sentence each (staleNames in sql-text.ts). Empty when all is well. */
  problems: string[];
}
/** A saved query as a list shows it: without its SQL, which GET /api/queries/:id gives when it is opened. */
export interface SavedQuerySummary extends SavedItemMeta {
  id: number;
  title: string;
  description: string;
}
export interface SavedQueryDto extends SavedQuerySummary {
  sql: string;
  params: ParamDef[];
}
export interface DashboardInput {
  title: string;
  description?: string;
  definition: DashboardDefinition;
}
export interface DashboardSummary extends SavedItemMeta {
  id: string;
  builtin: boolean;
  title: string;
  description: string;
  widgets: number;
}
export interface DashboardDto extends DashboardSummary {
  definition: DashboardDefinition;
  /** Per widget ID, as SavedItemMeta.problems. */
  widgetProblems: Record<string, string[]>;
}

/** GET /api/queries: those the user sees, newest first, without their SQL. */
export interface SavedQueriesResponse {
  queries: SavedQuerySummary[];
}
/** GET /api/dashboards: built-ins first, then those the user sees. */
export interface DashboardsResponse {
  dashboards: DashboardSummary[];
}
/** PUT /api/queries/:id: the item's updatedAt as the user last read it, so a change made meanwhile answers 409. */
export type SavedQueryUpdate = SavedQueryInput & { updatedAt: string };
/** PUT /api/dashboards/:id, likewise. */
export type DashboardUpdate = DashboardInput & { updatedAt: string };
/** POST /api/queries/:id/undo and /api/dashboards/:id/undo. */
export interface UndoInput {
  updatedAt: string;
}
