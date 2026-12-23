// Scan records: lifecycle, history for trends, and retention.

import { getHeapStatistics } from "node:v8";
import type { Store } from "./db.ts";
import type { Change } from "./changes.ts";
import { deleteOrphans } from "./findings.ts";
import { forgetOwnAddresses } from "./own-addresses.ts";
import type { ScanRecord, ScanSummaryRecord } from "./rows.ts";
import type { Result, CategoryTotals } from "../core/types.ts";
import type { ScanSnapshot } from "../shared/api.ts";
import { historyFirstDay } from "../shared/data/history.ts";
import { DAY_MS, isoDate } from "../shared/time.ts";

const SUMMARY_COLUMNS = "id, account_id, started_at, finished_at, trigger, status, score, counts, api_calls, error";

/** A completed scan with its snapshot parsed. */
export interface DoneScan extends ScanRecord {
  finished_at: string;
  snap: Partial<ScanSnapshot>;
}

/**
 * How much of the accounts' latest snapshots stays parsed in memory, in characters of their stored text (a parsed
 * snapshot takes a few times that), and whether a kept snapshot is frozen so that changing one in place throws.
 */
export const scanSnapshots = {
  // A sixteenth of what the process may use at most, and never over 128 million characters.
  budget: Math.min(128_000_000, Math.floor(getHeapStatistics().heap_size_limit / 16)),
  freeze: false,
};

function deepFreeze(value: unknown): void {
  if (typeof value !== "object" || value === null || Object.isFrozen(value)) return;
  Object.freeze(value);
  for (const v of Array.isArray(value) ? value : Object.values(value)) deepFreeze(v);
}

export class ScanRepo {
  readonly #s: Store;
  readonly #emit: (c: Change) => void;
  /** Each account's latest snapshot as it was last read, the one used longest ago first. */
  readonly #latest = new Map<string, { id: number; text: string | null; snap: Partial<ScanSnapshot>; size: number }>();
  #kept = 0;
  readonly #checks = new Map<number, Set<string>>();
  constructor(store: Store, emit: (c: Change) => void = () => {}) {
    this.#s = store;
    this.#emit = emit;
  }

  /** Marks scans left "running" by a crash or restart as failed. */
  recoverInterrupted(): void {
    const closed = this.#s.all<{ account_id: string }>(
      "UPDATE scans SET status = 'failed', finished_at = ?, error = 'Interrupted: the server stopped during the scan.' WHERE status = 'running' RETURNING account_id",
      new Date().toISOString(),
    );
    for (const accountId of new Set(closed.map((r) => r.account_id))) this.#emit({ kind: "scan", accountId });
  }

  create(accountId: string, trigger: string): { id: number; started: string } {
    const started = new Date().toISOString();
    const r = this.#s.run("INSERT INTO scans (account_id, started_at, trigger, status) VALUES (?, ?, ?, 'running')", accountId, started, trigger);
    return { id: Number(r.lastInsertRowid), started };
  }

  fail(id: number, error: string, calls: number): void {
    const r = this.#s.get<{ account_id: string }>(
      "UPDATE scans SET finished_at = ?, status = 'failed', error = ?, api_calls = ? WHERE id = ? RETURNING account_id",
      new Date().toISOString(),
      error.slice(0, 2000),
      calls,
      id,
    );
    if (r) this.#emit({ kind: "scan", accountId: r.account_id });
  }

  /** Stores a finished scan's findings and snapshot, and updates each finding's history. */
  complete(
    id: number,
    data: {
      findings: Result[];
      score: number | null;
      counts: Record<string, number>;
      categories: CategoryTotals;
      snapshot: Partial<ScanSnapshot>;
      calls: number;
    },
  ): void {
    const now = new Date().toISOString();
    this.#s.tx(() => {
      const insert = this.#s.db.prepare(
        "INSERT OR REPLACE INTO findings (scan_id, fingerprint, check_id, source, severity, category, zone, resource, title, detail, evidence, link, confidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      );
      const reopen = this.#s.db.prepare(
        "UPDATE finding_history SET reopen_count = reopen_count + 1, reopened_at = ? WHERE fingerprint = ? AND resolved_at IS NOT NULL",
      );
      const seen = this.#s.db.prepare(
        "INSERT INTO finding_history (fingerprint, first_seen, last_seen) VALUES (?, ?, ?) ON CONFLICT(fingerprint) DO UPDATE SET last_seen = excluded.last_seen, resolved_at = NULL",
      );
      for (const f of data.findings) {
        const evidence = {
          ...(f.evidence || {}),
          ...(f.corroborated ? { securityCenter: f.corroborated } : {}),
          ...(f.alsoReported?.length ? { alsoReported: f.alsoReported } : {}),
        };
        insert.run(
          id,
          f.fingerprint!,
          f.checkId,
          f.source,
          f.severity,
          f.category,
          f.zone,
          f.resource,
          f.title,
          f.detail || "",
          Object.keys(evidence).length ? JSON.stringify(evidence) : null,
          f.link,
          f.confidence ?? null,
        );
        reopen.run(now, f.fingerprint!);
        seen.run(f.fingerprint!, now, now);
      }
      // Anything in the account's previous scan that this scan no longer reports is resolved.
      this.#s.run(
        `UPDATE finding_history SET resolved_at = ? WHERE resolved_at IS NULL
         AND fingerprint IN (SELECT fingerprint FROM findings WHERE scan_id = (
           SELECT p.id FROM scans p, scans c WHERE c.id = ? AND p.account_id = c.account_id AND p.status = 'done' AND p.id < c.id ORDER BY p.id DESC LIMIT 1))
         AND fingerprint NOT IN (SELECT fingerprint FROM findings WHERE scan_id = ?)`,
        now,
        id,
        id,
      );
      const done = this.#s.get<{ account_id: string }>(
        "UPDATE scans SET finished_at = ?, status = 'done', score = ?, counts = ?, category_totals = ?, snapshot = ?, api_calls = ? WHERE id = ? RETURNING account_id",
        now,
        data.score,
        JSON.stringify(data.counts),
        JSON.stringify(data.categories),
        JSON.stringify(data.snapshot),
        data.calls,
        id,
      );
      if (done) this.#emit({ kind: "scan", accountId: done.account_id });
    });
  }

  /**
   * The account's latest completed scan, with its snapshot. The snapshot, which nothing changes once its scan is
   * done, is kept as text and parsed until the account's next scan, and shared by everyone who asks, so it must be
   * read and never changed in place (`scanSnapshots.freeze` makes a change throw, and the tests run with it). Nearly
   * every page reads the latest scan of every account in view, and parsing a large account's snapshot again for each
   * request took longer than the rest of the request. The scan's other columns are read every time.
   */
  latest(accountId: string): DoneScan | null {
    const row = this.#s.get<Omit<ScanRecord, "snapshot">>(
      `SELECT ${SUMMARY_COLUMNS}, category_totals FROM scans WHERE account_id = ? AND status = 'done' ORDER BY id DESC LIMIT 1`,
      accountId,
    );
    let had = this.#latest.get(accountId);
    if (had && had.id !== row?.id) {
      this.#drop(accountId);
      had = undefined;
    }
    if (!row) return null;
    if (had) {
      // Used last, dropped last.
      this.#latest.delete(accountId);
      this.#latest.set(accountId, had);
      return { ...row, finished_at: row.finished_at!, snapshot: had.text, snap: had.snap };
    }
    const text = this.#s.get<{ snapshot: string | null }>("SELECT snapshot FROM scans WHERE id = ?", row.id)?.snapshot ?? null;
    const snap = JSON.parse(text || "{}") as Partial<ScanSnapshot>;
    const size = text?.length ?? 0;
    // One too large for what is kept is parsed each time, as before.
    if (size <= scanSnapshots.budget) {
      if (scanSnapshots.freeze) deepFreeze(snap);
      this.#latest.set(accountId, { id: row.id, text, snap, size });
      this.#kept += size;
      for (const [other, e] of this.#latest) {
        if (this.#kept <= scanSnapshots.budget) break;
        if (other !== accountId) this.#drop(other, e);
      }
    }
    return { ...row, finished_at: row.finished_at!, snapshot: text, snap };
  }

  /** Drops the snapshots kept in memory: for whoever rewrites a done scan's snapshot behind the store, as a test does. */
  forget(): void {
    this.#latest.clear();
    this.#checks.clear();
    this.#kept = 0;
    forgetOwnAddresses(this.#s);
  }

  #drop(accountId: string, e = this.#latest.get(accountId)): void {
    if (!e) return;
    this.#latest.delete(accountId);
    this.#kept -= e.size;
  }

  /** The latest completed scan without its snapshot: cheap enough for status polling. */
  latestSummary(accountId: string): ScanSummaryRecord | null {
    return (
      this.#s.get<ScanSummaryRecord>(`SELECT ${SUMMARY_COLUMNS} FROM scans WHERE account_id = ? AND status = 'done' ORDER BY id DESC LIMIT 1`, accountId) ??
      null
    );
  }

  previous(accountId: string, beforeId: number): Pick<ScanRecord, "id" | "finished_at"> | null {
    return (
      this.#s.get<Pick<ScanRecord, "id" | "finished_at">>(
        "SELECT id, finished_at FROM scans WHERE account_id = ? AND status = 'done' AND id < ? ORDER BY id DESC LIMIT 1",
        accountId,
        beforeId,
      ) ?? null
    );
  }

  /**
   * The scan the account's latest one is compared with: its last completed scan at or before `from`, or the first it has
   * when it was first scanned later. `from` null is the scan before the latest. Null when the latest is the only scan
   * there is to compare; when nothing was scanned since `from`, it is the latest itself, and nothing changed.
   */
  baseline(accountId: string, latestId: number, from: string | null): { id: number; finished_at: string; category_totals: string | null } | null {
    type Row = { id: number; finished_at: string; category_totals: string | null };
    const one = (where: string, ...args: (string | number)[]) =>
      this.#s.get<Row>(
        `SELECT id, finished_at, category_totals FROM scans WHERE account_id = ? AND status = 'done' AND ${where} LIMIT 1`,
        accountId,
        ...args,
      ) ?? null;
    if (from == null) return one("id < ? ORDER BY id DESC", latestId);
    return one("id <= ? AND finished_at <= ? ORDER BY id DESC", latestId, from) ?? one("id < ? ORDER BY id", latestId);
  }

  /** The checks a completed scan had a result for. Its snapshot never changes, so the answer is kept for the last few hundred scans asked about. */
  checksWithResults(scanId: number): Set<string> {
    let ids = this.#checks.get(scanId);
    if (!ids) {
      ids = new Set(
        this.#s.all<{ key: string }>("SELECT j.key FROM scans, json_each(scans.snapshot, '$.checks') j WHERE scans.id = ?", scanId).map((r) => r.key),
      );
      this.#checks.set(scanId, ids);
      if (this.#checks.size > 300) this.#checks.delete(this.#checks.keys().next().value!);
    }
    return ids;
  }

  lastFailed(accountId: string): Pick<ScanRecord, "id" | "finished_at" | "error"> | null {
    return (
      this.#s.get<Pick<ScanRecord, "id" | "finished_at" | "error">>(
        "SELECT id, finished_at, error FROM scans WHERE account_id = ? AND status = 'failed' ORDER BY id DESC LIMIT 1",
        accountId,
      ) ?? null
    );
  }

  list(accountIds: string[], limit = 100): ScanSummaryRecord[] {
    if (!accountIds.length) return [];
    return this.#s.all<ScanSummaryRecord>(
      `SELECT ${SUMMARY_COLUMNS} FROM scans WHERE account_id IN (${accountIds.map(() => "?").join(",")}) ORDER BY id DESC LIMIT ?`,
      ...accountIds,
      limit,
    );
  }

  /** When the account's last scan started (0 if never), for the scheduler. */
  lastStarted(accountId: string): number {
    const r = this.#s.get<{ started_at: string }>("SELECT started_at FROM scans WHERE account_id = ? ORDER BY id DESC LIMIT 1", accountId);
    return r ? Date.parse(r.started_at) : 0;
  }

  /** Completed scans, oldest first, for the score trend. */
  trend(accountId: string, limit = 90): Pick<ScanRecord, "id" | "finished_at" | "score" | "counts">[] {
    return this.#s
      .all<Pick<ScanRecord, "id" | "finished_at" | "score" | "counts">>(
        "SELECT id, finished_at, score, counts FROM scans WHERE account_id = ? AND status = 'done' ORDER BY id DESC LIMIT ?",
        accountId,
        limit,
      )
      .reverse();
  }

  /** Short records of a scan's findings, for "new and resolved since the last scan". */
  fingerprints(scanId: number): {
    fingerprint: string;
    check_id: string;
    source: string;
    title: string;
    resource: string;
    severity: string;
    zone: string | null;
    category: string;
    confidence: string | null;
  }[] {
    return this.#s.all("SELECT fingerprint, check_id, source, title, resource, severity, zone, category, confidence FROM findings WHERE scan_id = ?", scanId);
  }

  /**
   * Deletes scans (and their findings) older than the retention window, and the triage of findings that leaves behind.
   * It always keeps the latest, and the scans the data layer's finding history reads (historyScans), so history the
   * writer keeps day by day stays what a rebuild of the same control store makes.
   */
  prune(accountId: string, retentionDays: number, now: number = Date.now()): void {
    const latest = this.latestSummary(accountId);
    const keep = this.historyScans(accountId, retentionDays, now);
    if (latest) keep.push(latest.id);
    const { changes } = this.#s.run(
      "DELETE FROM scans WHERE account_id = ? AND started_at < ? AND id NOT IN (SELECT value FROM json_each(?))",
      accountId,
      new Date(now - retentionDays * DAY_MS).toISOString(),
      JSON.stringify(keep),
    );
    if (Number(changes) > 0) {
      deleteOrphans(this.#s);
      this.#emit({ kind: "scan", accountId });
    }
  }

  /**
   * The done scans the finding history's window reads (src/shared/data/history.ts): every one that finished in it, and
   * the last that finished before it, which stands for the day before its first day and seeds that day. With
   * retentionDays of 90 or less the window is as long as retention, so the scan that stood the day before is older than
   * retention the day after it finished, and pruning it left a rebuild nothing to seed from. The window is taken from
   * the day before `now`: the writer's day moves on only at its midnight refresh, and a day more holds what either
   * day's window reads.
   */
  historyScans(accountId: string, retentionDays: number, now: number = Date.now()): number[] {
    const first = Date.parse(`${historyFirstDay(isoDate(now - DAY_MS), retentionDays)}T00:00:00.000Z`);
    const keep: number[] = [];
    let seed: { id: number; at: number } | null = null;
    for (const s of this.#s.all<{ id: number; finished_at: string | null }>(
      "SELECT id, finished_at FROM scans WHERE account_id = ? AND status = 'done'",
      accountId,
    )) {
      const at = s.finished_at ? Date.parse(s.finished_at) : Number.NaN;
      if (!Number.isFinite(at)) continue;
      if (at >= first) keep.push(s.id);
      else if (!seed || at > seed.at || (at === seed.at && s.id > seed.id)) seed = { id: s.id, at };
    }
    if (seed) keep.push(seed.id);
    return keep;
  }
}
