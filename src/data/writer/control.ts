// Every read the writer makes of the control store, on its own read-only connection.
// Each work item gets a fresh Repo, so no repository's cache outlives it, and every read is
// short (one account, one scan, or 500 fingerprints at a time): the writer never holds a
// read transaction across an item, so keelson.db's WAL can always be checkpointed while
// scans write. Nothing here writes; the read-only connection makes any write throw.
// The vendors' address lists aren't in the control store: the main process gives them
// (setPublished), and every batch's Repo labels with them.

import type { Settings } from "../../shared/api.ts";
import type { AddressBook } from "../../shared/known-addresses.ts";
import type { PublishedList } from "../../shared/public-ranges.ts";
import { publishedVersionOf } from "../../store/addresses.ts";
import type { SlaDays, Triage, TriageStatus } from "../../shared/triage.ts";
import { Store } from "../../store/db.ts";
import type { StoredFinding } from "../../store/findings.ts";
import { type Account, type Entity, type Overrides, Repo } from "../../store/repo.ts";
import type { TriageRecord } from "../../store/rows.ts";
import type { DoneScan, ScanRepo } from "../../store/scans.ts";

/** A done or failed scan without its snapshot (keptScans). */
export interface ScanRowLite {
  id: number;
  started_at: string;
  finished_at: string | null;
  trigger: string;
  status: "done" | "failed";
  score: number | null;
  counts: string | null;
  category_totals: string | null;
  api_calls: number | null;
  error: string | null;
}

export interface HistoryRow {
  fingerprint: string;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  reopen_count: number;
  reopened_at: string | null;
}

export interface TriageEventRow {
  id: number;
  fingerprint: string;
  at: string;
  by: string | null;
  /** JSON: { field: { from, to } }. */
  changes: string;
}

export type ScanFingerprint = ReturnType<ScanRepo["fingerprints"]>[number];

/** A fingerprint that left the account: the last kept scan that held it, with what that scan said of it. */
export interface ResolvedRow {
  fingerprint: string;
  scan_id: number;
  check_id: string;
  severity: string;
  category: string;
  zone: string | null;
  resource: string;
  title: string;
}

/** How many fingerprints one IN list holds. */
const CHUNK = 500;

export interface ControlBatch {
  /** new Repo(store), read-only. */
  repo: Repo;
  /** Rows of schema_migrations. */
  migrations(): number;
  entities(): Entity[];
  accounts(): Account[];
  settings(): Settings;
  overrides(): Overrides;
  /** MAX(id) of done scans by account. */
  latestScanIds(): Map<string, number>;
  /** repo.scans.latest, snapshot parsed. */
  latest(accountId: string): DoneScan | null;
  /** One done scan of the account, snapshot parsed: the projected scan, for an entity pass or a partial rebuild. */
  scan(accountId: string, scanId: number): DoneScan | null;
  /** repo.scans.previous. */
  previousDone(accountId: string, beforeId: number): number | null;
  /** Done and failed scans, without snapshots. */
  keptScans(accountId: string): ScanRowLite[];
  /** Done scans finished since fromIso, by finished_at. */
  standing(accountId: string, fromIso: string): { id: number; finished_at: string }[];
  /** repo.findings.forScan. */
  findings(scanId: number, sla: SlaDays): StoredFinding[];
  /** repo.scans.fingerprints. */
  fingerprints(scanId: number): ScanFingerprint[];
  /** Fingerprints in the account's done scans before latestScanId and not in it, each from the last scan that held it. */
  resolvedOf(accountId: string, latestScanId: number): ResolvedRow[];
  /** finding_history, 500 at a time. */
  findingHistory(fps: readonly string[]): Map<string, HistoryRow>;
  /** triage, 500 at a time. */
  triageOf(fps: readonly string[]): Map<string, Triage>;
  /** fingerprint → account, 500 at a time. */
  accountsOf(fps: readonly string[]): Map<string, string>;
  /** fingerprint → the account and check of the findings that carry it, 500 at a time. */
  checksOf(fps: readonly string[]): Map<string, { accountId: string; checkId: string }>;
  /**
   * For each check with triage among these scans' findings: how many of them have triage, the newest change and the
   * newest event. Any triage change of one of them changes its check's stamp, and the stamp is read again after a restart.
   */
  triageStamps(scanIds: readonly number[]): Map<string, string>;
  /** Ordered by id. */
  triageEvents(afterId: number, limit: number): TriageEventRow[];
  /** Every event of these fingerprints. */
  triageEventsOf(fps: readonly string[]): TriageEventRow[];
  triageMax(): number;
  /** The fingerprints of every event after this one, each once: what the reconcile retriages, however many events. */
  triageFingerprintsAfter(afterId: number): string[];
  /** img: key → updated_at, no blob read. */
  imageStamps(accountId: string): Map<string, string>;
  /** The raw blob, to hash a deps: entry. */
  cacheBytes(accountId: string, key: string): Uint8Array | null;
  /** repo.cache.get: gunzipped JSON. */
  cache<T>(accountId: string, key: string): T | null;
  /** repo.addresses.list() first, then book(): labelled with the vendors' lists the reader was given. */
  book(entityId: number): AddressBook;
  /** The same expression AddressRepo uses, then "|lists:" and the vendors' lists' version: either changing relabels. */
  addressesVersion(): string;
  /** A hash of the entity's own public addresses, from its accounts' latest scans: it changes exactly when the labels they give do. "" for none. */
  ownVersion(entityId: number): string;
}

/** As FindingRepo maps a triage row. */
function toTriage(r: TriageRecord): Triage {
  return {
    status: r.status as TriageStatus,
    owner: r.owner,
    note: r.note,
    dueDate: r.due_date,
    acceptUntil: r.accept_until,
    updatedAt: r.updated_at,
    updatedBy: r.updated_by,
  };
}

function* chunks<T>(items: readonly T[]): Generator<T[]> {
  for (let i = 0; i < items.length; i += CHUNK) yield items.slice(i, i + CHUNK);
}

const marks = (n: number): string => Array.from({ length: n }, () => "?").join(", ");

export class ControlReader {
  readonly #store: Store;
  #published: PublishedList[] = [];
  #publishedVersion = "";

  /** Store.openReadOnly(path): throws a plain Error when the schema isn't this code's. The vendors' lists are [] until set. */
  constructor(path: string) {
    this.#store = Store.openReadOnly(path);
  }

  /** The vendors' lists the main process holds: every batch's Repo labels with them from now on. */
  setPublished(lists: PublishedList[]): void {
    this.#published = lists;
    this.#publishedVersion = publishedVersionOf(lists);
  }

  /** Their version: a hash of their content, "" for none. */
  get publishedVersion(): string {
    return this.#publishedVersion;
  }

  /** A fresh Repo for one work item, so repositories' caches never outlive it. Each call is its own short read. */
  batch<T>(fn: (c: ControlBatch) => T): T {
    const store = this.#store;
    const repo = new Repo(store);
    // Before anything reads a book or the lists: the same array each time, so its hash and entries are made once.
    repo.addresses.setPublished(this.#published, []);
    const listsVersion = this.#publishedVersion;
    const c: ControlBatch = {
      repo,
      migrations: () => store.get<{ n: number }>("SELECT COUNT(*) AS n FROM schema_migrations")?.n ?? 0,
      entities: () => repo.entities.list(),
      accounts: () => repo.accounts.list(),
      settings: () => repo.settings.get(),
      overrides: () => repo.settings.overrides(),
      latestScanIds: () =>
        new Map(
          store
            .all<{ account_id: string; id: number }>("SELECT account_id, MAX(id) AS id FROM scans WHERE status = 'done' GROUP BY account_id")
            .map((r) => [r.account_id, r.id]),
        ),
      latest: (accountId) => repo.scans.latest(accountId),
      scan: (accountId, scanId) => {
        const r = store.get<DoneScan & { snapshot: string | null }>(
          "SELECT * FROM scans WHERE id = ? AND account_id = ? AND status = 'done'",
          scanId,
          accountId,
        );
        if (!r) return null;
        const { snapshot, ...rest } = r;
        return { ...rest, snapshot, finished_at: r.finished_at, snap: JSON.parse(snapshot || "{}") };
      },
      previousDone: (accountId, beforeId) => repo.scans.previous(accountId, beforeId)?.id ?? null,
      keptScans: (accountId) =>
        store.all<ScanRowLite>(
          "SELECT id, started_at, finished_at, trigger, status, score, counts, category_totals, api_calls, error FROM scans WHERE account_id = ? AND status IN ('done', 'failed') ORDER BY id",
          accountId,
        ),
      standing: (accountId, fromIso) =>
        store.all<{ id: number; finished_at: string }>(
          "SELECT id, finished_at FROM scans WHERE account_id = ? AND status = 'done' AND finished_at >= ? ORDER BY finished_at, id",
          accountId,
          fromIso,
        ),
      findings: (scanId, sla) => repo.findings.forScan(scanId, sla),
      fingerprints: (scanId) => repo.scans.fingerprints(scanId),
      resolvedOf: (accountId, latestScanId) =>
        store.all<ResolvedRow>(
          `SELECT f.fingerprint, f.scan_id, f.check_id, f.severity, f.category, f.zone, f.resource, f.title
           FROM findings f JOIN (
             SELECT g.fingerprint AS fp, MAX(g.scan_id) AS sid FROM findings g JOIN scans s ON s.id = g.scan_id
             WHERE s.account_id = ? AND s.status = 'done' AND g.scan_id < ? GROUP BY g.fingerprint
           ) last ON last.fp = f.fingerprint AND last.sid = f.scan_id
           WHERE f.fingerprint NOT IN (SELECT fingerprint FROM findings WHERE scan_id = ?)`,
          accountId,
          latestScanId,
          latestScanId,
        ),
      findingHistory: (fps) => {
        const out = new Map<string, HistoryRow>();
        for (const part of chunks(fps))
          for (const r of store.all<HistoryRow>(`SELECT * FROM finding_history WHERE fingerprint IN (${marks(part.length)})`, ...part))
            out.set(r.fingerprint, r);
        return out;
      },
      triageOf: (fps) => {
        const out = new Map<string, Triage>();
        for (const part of chunks(fps))
          for (const r of store.all<TriageRecord>(`SELECT * FROM triage WHERE fingerprint IN (${marks(part.length)})`, ...part))
            out.set(r.fingerprint, toTriage(r));
        return out;
      },
      accountsOf: (fps) => {
        const out = new Map<string, string>();
        for (const part of chunks(fps))
          for (const r of store.all<{ fingerprint: string; account_id: string }>(
            `SELECT DISTINCT f.fingerprint, s.account_id FROM findings f JOIN scans s ON s.id = f.scan_id WHERE f.fingerprint IN (${marks(part.length)})`,
            ...part,
          ))
            out.set(r.fingerprint, r.account_id);
        return out;
      },
      checksOf: (fps) => {
        const out = new Map<string, { accountId: string; checkId: string }>();
        for (const part of chunks(fps))
          for (const r of store.all<{ fingerprint: string; account_id: string; check_id: string }>(
            `SELECT DISTINCT f.fingerprint, s.account_id, f.check_id FROM findings f JOIN scans s ON s.id = f.scan_id WHERE f.fingerprint IN (${marks(part.length)})`,
            ...part,
          ))
            out.set(r.fingerprint, { accountId: r.account_id, checkId: r.check_id });
        return out;
      },
      triageStamps: (scanIds) => {
        const out = new Map<string, string>();
        for (const part of chunks(scanIds))
          for (const r of store.all<{ check_id: string; n: number; updated: string | null; event: number | null }>(
            `SELECT f.check_id, COUNT(*) AS n, MAX(t.updated_at) AS updated,
               MAX((SELECT MAX(e.id) FROM triage_events e WHERE e.fingerprint = f.fingerprint)) AS event
             FROM findings f JOIN triage t ON t.fingerprint = f.fingerprint
             WHERE f.scan_id IN (${marks(part.length)}) GROUP BY f.check_id`,
            ...part,
          )) {
            const stamp = `${r.n}|${r.updated ?? ""}|${r.event ?? 0}`;
            out.set(r.check_id, out.has(r.check_id) ? `${out.get(r.check_id)};${stamp}` : stamp);
          }
        return out;
      },
      triageEvents: (afterId, limit) =>
        store.all<TriageEventRow>("SELECT id, fingerprint, at, by, changes FROM triage_events WHERE id > ? ORDER BY id LIMIT ?", afterId, limit),
      triageEventsOf: (fps) => {
        const out: TriageEventRow[] = [];
        for (const part of chunks(fps))
          out.push(
            ...store.all<TriageEventRow>(
              `SELECT id, fingerprint, at, by, changes FROM triage_events WHERE fingerprint IN (${marks(part.length)}) ORDER BY id`,
              ...part,
            ),
          );
        return out.sort((a, b) => a.id - b.id);
      },
      triageMax: () => store.get<{ m: number | null }>("SELECT MAX(id) AS m FROM triage_events")?.m ?? 0,
      triageFingerprintsAfter: (afterId) =>
        store.all<{ fingerprint: string }>("SELECT DISTINCT fingerprint FROM triage_events WHERE id > ?", afterId).map((r) => r.fingerprint),
      imageStamps: (accountId) =>
        new Map(
          store
            .all<{ key: string; updated_at: string }>(
              "SELECT key, updated_at FROM provider_cache WHERE account_id = ? AND key >= 'img:' AND key < 'img;'",
              accountId,
            )
            .map((r) => [r.key, r.updated_at]),
        ),
      cacheBytes: (accountId, key) =>
        store.get<{ data: Uint8Array }>("SELECT data FROM provider_cache WHERE account_id = ? AND key = ?", accountId, key)?.data ?? null,
      cache: <T>(accountId: string, key: string) => repo.cache.get<T>(accountId, key),
      book: (entityId) => {
        repo.addresses.list();
        return repo.addresses.book(entityId);
      },
      addressesVersion: () =>
        `${store.get<{ v: string }>("SELECT COUNT(*) || '|' || IFNULL(MAX(id), 0) || '|' || IFNULL(MAX(updated_at), '') AS v FROM known_addresses")?.v ?? ""}|lists:${listsVersion}`,
      ownVersion: (entityId) => repo.addresses.ownVersion(entityId),
    };
    return fn(c);
  }

  close(): void {
    this.#store.db.close();
  }
}
