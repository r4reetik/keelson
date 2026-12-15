// The words Keelson's SQL data is described in: a column's logical type, a table's
// scope class and group, and the definitions the catalog (catalog.ts) is made of.
// Shared by the server, the writer, the query processes and the web, so every
// side reads a table the same way. Portable: nothing here touches Node.js or the DOM.

import type { ProviderId } from "../providers.ts";

export type LogicalType = "text" | "integer" | "real" | "boolean" | "timestamp" | "date" | "json" | "cidr" | "inet";
export type ScopeClass = "global" | "entity" | "account";
export type TableGroup = "core" | "findings" | "history" | "reference" | "inventory" | "code" | "images" | "network" | "exposure";
export type DataBackend = "sqlite" | "postgres";

/** How the web renders a value, found from the result column's origin (the catalog column it reads straight through). Copy and CSV keep raw values. */
export type ColumnRole =
  | "severity"
  | "status"
  | "triage_status"
  | "platform"
  | "account"
  | "entity"
  | "check"
  | "fingerprint"
  | "repository"
  | "image"
  | "console_link"
  | "labels"
  | "spans";

export interface JoinDef {
  table: string;
  column: string;
  /** "same": join on account_id too. "none": the target is global. Otherwise the column of this table that holds the target's account. */
  account: "same" | "none" | string;
}

export interface ColumnDef {
  name: string;
  type: LogicalType;
  nullable: boolean;
  /** One or two plain sentences: the unit for numbers, and what NULL means when nullable. */
  description: string;
  /**
   * Where the value comes from, for people who change the catalog: `ctl:` a control-store table and column, `snap:` a path
   * in the latest done scan's snapshot, `links:` a ProviderLinks list, `cache:` a provider_cache key, `code:` a symbol in
   * the code, `computed:` worked out by the writer, by the rule given.
   */
  source: string;
  /** Default "unknown". "none": NULL means there is none (an alias, a triage never set), shown as "None". */
  nullMeans?: "unknown" | "none";
  /** The allowed values of an enumerated text column, in order (severities, states, kinds). */
  values?: readonly string[];
  role?: ColumnRole;
  joins?: readonly JoinDef[];
  pii?: true;
  /** Names this column had in an earlier release line, kept as stored copies until the next line. */
  renamedFrom?: readonly string[];
}

export interface TableDef {
  name: string;
  group: TableGroup;
  scope: ScopeClass;
  /** Entity tables whose rows for every entity are global (known addresses). */
  alsoGlobal?: true;
  description: string;
  /** Without the standard columns, which columnsOf() adds first. */
  columns: readonly ColumnDef[];
  /** Without the standard columns, which the DDL adds first. */
  key: readonly string[];
  indexes: readonly (readonly string[])[];
  /** WITHOUT ROWID on SQLite. */
  narrow?: true;
  platforms: readonly ProviderId[] | "all";
  /**
   * The platforms whose scans fill the table today, when that is fewer than `platforms`. On the others the writer marks
   * the table unknown for each account ("Keelson doesn't read this on <platform> yet"), so a zero there reads as not
   * read, never as none. `platforms` still names every platform the table is for, so its name stays when another
   * platform starts filling it. Not part of the shape: filling a table on one more platform rebuilds nothing.
   */
  filledBy?: readonly ProviderId[];
  /** Coverage source keys whose gap makes the table partial or unknown for an account (the table_status table). */
  coverage?: readonly string[];
  history?: true;
  /** Replaced per unit (one image, one repository), not per account. */
  unit?: "image" | "repository";
  /** Written by the writer's pass over a whole entity, not by the account's own projection. */
  entityPass?: true;
  renamedFrom?: readonly string[];
}

/** The name prefix of tables in one platform's own shape. Sonar's is "surface_". */
export const PLATFORM_PREFIX: Record<ProviderId, string> = {
  cloudflare: "cloudflare_",
  vercel: "vercel_",
  aws: "aws_",
  alibaba: "alibaba_",
  gcp: "gcp_",
  googleworkspace: "workspace_",
  github: "github_",
  gitlab: "gitlab_",
  gitea: "gitea_",
  internet: "surface_",
};

/** Bump a group's number when its projector's output changes for the same input: that group is rebuilt. */
export const PROJECTOR_VERSIONS: Record<TableGroup, number> = {
  core: 1,
  findings: 1,
  history: 1,
  reference: 1,
  inventory: 1,
  code: 1,
  images: 1,
  network: 1,
  exposure: 1,
};

export interface HelperDef {
  name: string;
  args: readonly { name: string; type: LogicalType }[];
  returns: LogicalType;
  description: string;
  /** The PostgreSQL definition (CREATE OR REPLACE FUNCTION …), generated into the helpers schema. */
  postgres: string;
}

/** The physical shape of a table, as a generation stores it. shapeOf(t) is JSON.stringify of this object with its keys
 *  in this order; readers parse it with JSON.parse. It is the same for both backends; SQLite's DDL leaves entity_id out of
 *  physical tables and keys, since each holds one entity, and its views add it back. */
export interface Shape {
  name: string;
  scope: ScopeClass;
  alsoGlobal: boolean;
  /** columnsOf(t): standard columns, own columns, stored copies. */
  columns: { name: string; type: LogicalType; nullable: boolean }[];
  /** The standard key column first (account_id, or entity_id for entity tables). */
  key: string[];
  indexes: string[][];
  narrow: boolean;
}
