// What a projector is: a pure function from what the control store holds (an
// account's latest done scan, its findings, an image or repository from the cache, an
// entity's scans together) to rows of the SQL data's tables. The writer runs them and
// writes what they give through its sink; projectors never write, never contact the
// network, and read no clock but `today` and `now`.

import type { Settings } from "../../shared/api.ts";
import type { TableGroup } from "../../shared/data/types.ts";
import type { AddressBook } from "../../shared/known-addresses.ts";
import type { StoredFinding } from "../../store/findings.ts";
import type { Account, Entity, Overrides, Repo } from "../../store/repo.ts";
import type { DoneScan } from "../../store/scans.ts";

/** One value: json columns take arrays and objects; timestamps are ISO strings. */
export type Cell = string | number | boolean | bigint | null | readonly unknown[] | { readonly [k: string]: unknown };
/** Keys are exactly the table's own columns (columnsOf minus the standard ones); the sink adds account_id, entity_id and platform. */
export type Row = Readonly<Record<string, Cell>>;

export interface TableOutput {
  table: string;
  rows: readonly Row[] | Iterable<Row>;
  /** This account's table_status for the table, when the projector knows it isn't `read`. */
  status?: { state: "partial" | "unknown"; reason: string };
}

export interface AccountInput {
  /** Read-only, fresh for the item. */
  repo: Repo;
  account: Account;
  entity: Entity;
  /** The entity's accounts, for columns that name another account (Sonar's lb_account_id). */
  entityAccounts: readonly Account[];
  /** null: no done scan yet. */
  scan: DoneScan | null;
  /** forScan(scan.id, slaDays); [] without a scan. */
  findings: readonly StoredFinding[];
  /** Fingerprints of the previous done scan; null: none. */
  previous: ReadonlySet<string> | null;
  /** image_key → use, as stored. */
  previousUse: ReadonlyMap<string, string>;
  book: AddressBook;
  settings: Settings;
  /** YYYY-MM-DD, UTC. */
  today: string;
  /** ms, the writer's clock. */
  now: number;
}

export interface AccountProjector {
  group: TableGroup;
  /** Every table it writes; test/data-projection.test.ts checks them against the catalog. */
  tables: readonly string[];
  project(input: AccountInput): Iterable<TableOutput>;
}

export interface UnitInput {
  repo: Repo;
  account: Account;
  scan: DoneScan;
  unit: string;
  today: string;
  now: number;
}
export interface UnitOutput {
  unit: string;
  outputs: TableOutput[];
}
export interface UnitProjector {
  kind: "image" | "repository";
  group: TableGroup;
  tables: readonly string[];
  /** The units the snapshot names, with how to read each stamp. */
  units(scan: DoneScan): readonly string[];
  /** Reads its one cache entry through input.repo.cache. */
  project(input: UnitInput): UnitOutput;
  /**
   * Each table's status for the scan when it is the same for every unit (null: read). The writer counts it for a unit
   * it doesn't project again because its stamp is unchanged, so a table still says what the scan left out.
   */
  statuses?(scan: DoneScan): ReadonlyMap<string, TableOutput["status"] | null>;
}

export interface EntityInput {
  repo: Repo;
  entity: Entity;
  accounts: readonly Account[];
  /**
   * Each account's latest done scan, parsed. The snapshots are shared (ScanRepo keeps them parsed for every reader), so
   * a projector never changes one: it copies before sorting, adding to or assigning into anything under `snap`.
   */
  scans: ReadonlyMap<string, DoneScan>;
  book: AddressBook;
  /**
   * As AccountInput's: read once for the pass. Triage is judged with its slaDays on `today`, the writer's day, so a
   * projector that reads them (due dates, overdue) says `settings` in alsoReads.
   */
  settings: Settings;
  today: string;
  now: number;
}
export interface EntityProjector {
  /** Whole tables of each account it replaces. */
  tables: readonly string[];
  /** Columns it updates in tables it doesn't own (images: ["use"]). */
  columns?: Readonly<Record<string, readonly string[]>>;
  /**
   * What the projector reads besides the entity's scans, so the writer runs it again when that changes, and only then:
   * a pass runs a projector when its accounts' scans, or what it names here, changed since its last run.
   * - triage: the triage of the entity's findings, of every check (true) or of the checks the function accepts. A
   *   triage change of such a finding queues the entity's pass.
   * - addresses: the known addresses and the vendors' lists. A change of either for the entity, or for every entity,
   *   queues the pass.
   * - day: the writer's day. Its daily refresh queues the pass when the day changes.
   * - settings: Settings (slaDays, which set findings' due dates and overdue). A change of them queues every entity's pass.
   * Nothing reruns a projector for an account's name: an entity table never holds an account's display name.
   */
  alsoReads?: { triage?: true | ((checkId: string) => boolean); addresses?: true; day?: true; settings?: true };
  project(input: EntityInput): Iterable<TableOutput & { accountId: string }>;
}

export interface GlobalProjector {
  tables: readonly string[];
  project(input: { repo: Repo; settings: Settings; overrides: Overrides; today: string }): Iterable<TableOutput>;
}

// ── History, pure ───────────────────────────────────────────────────────────────────

export interface SpanRow {
  fingerprint: string;
  check_id: string;
  severity: string;
  category: string;
  first_day: string;
  first_scan_id: number;
  last_scan_id: number | null;
  resolved_day: string | null;
  resolved_scan_id: number | null;
}
export interface DayFinding {
  fingerprint: string;
  check_id: string;
  severity: string;
  category: string;
}
export interface HistoryState {
  /** Spans with resolved_day NULL. */
  open: readonly SpanRow[];
  /** Spans with first_day = day or resolved_day = day (for undo). */
  ofDay: readonly SpanRow[];
  previousDayScanId: number | null;
  /**
   * The findings of the scan that stood for the day before (previousDayScanId), as the writer reads them for that
   * scan. Undoing the day restores each open span's check, severity and category from them, so an earlier
   * scan of the same day that changed them leaves no trace. Without them an open span keeps the values it has.
   */
  previousDay?: readonly DayFinding[];
}
export interface DayChange {
  deleteSpans: readonly { fingerprint: string; first_day: string }[];
  /** Inserted or replaced by key. */
  putSpans: readonly SpanRow[];
  /** finding_daily rows of the day. */
  daily: readonly Row[];
  /** account_days row of the day. */
  accountDay: Row;
}
export interface HistoryOps {
  historyWindow(today: string, retentionDays: number): { first: string };
  standingScans(scans: readonly { id: number; finished_at: string }[], first: string, today: string): { day: string; scanId: number; carried: boolean }[];
  applyDay(state: HistoryState, day: string, scanId: number, findings: readonly DayFinding[], o: { seed?: boolean }): DayChange;
  carryDay(day: string, scanId: number, previousDaily: readonly Row[]): { daily: Row[]; accountDay: Row };
}

/** What each projector module exports as `projectors` (core, findings, reference, inventory, network, code, images,
 *  exposure). history.ts exports `history: HistoryOps`. src/data/project/index.ts builds PROJECTORS by concatenating the
 *  eight modules' sets in that order, and HISTORY = history. Every projector is given shared parsed snapshots (a scan's
 *  `snap`, in every input) and must never change them: ScanRepo keeps one parsed copy for every reader, and tests
 *  freeze it, so a change in place throws there. */
export interface ProjectorSet {
  account?: readonly AccountProjector[];
  unit?: readonly UnitProjector[];
  entity?: readonly EntityProjector[];
  global?: readonly GlobalProjector[];
}
