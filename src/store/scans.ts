// Scan records: lifecycle, history for trends, and retention.

import { getHeapStatistics } from "node:v8";
import type { Store } from "./db.ts";
import { deleteOrphans } from "./findings.ts";
import type { ScanRecord, ScanSummaryRecord } from "./rows.ts";
import type { Result, CategoryTotals } from "../core/types.ts";
import type { ScanSnapshot } from "../shared/api.ts";
import { DAY_MS } from "../shared/time.ts";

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
  /** Each account's latest snapshot as it was last read, the one used longest ago first. */
  readonly #latest = new Map<string, { id: number; text: string | null; snap: Partial<ScanSnapshot>; size: number }>();
  #kept = 0;
  constructor(store: Store) {
    this.#s = store;
  }

  /** Marks scans left "running" by a crash or restart as failed. */
  recoverInterrupted(): void {
    this.#s.run(
      "UPDATE scans SET status = 'failed', finished_at = ?, error = 'Interrupted: the server stopped during the scan.' WHERE status = 'running'",
      new Date().toISOString(),
    );
  }

  create(accountId: string, trigger: string): { id: number; started: string } {
    const started = new Date().toISOString();
    const r = this.#s.run("INSERT INTO scans (account_id, started_at, trigger, status) VALUES (?, ?, ?, 'running')", accountId, started, trigger);
    return { id: Number(r.lastInsertRowid), started };
  }

  fail(id: number, error: string, calls: number): void {
    this.#s.run(
      "UPDATE scans SET finished_at = ?, status = 'failed', error = ?, api_calls = ? WHERE id = ?",
      new Date().toISOString(),
      error.slice(0, 2000),
      calls,
      id,
    );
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
      this.#s.run(
        "UPDATE scans SET finished_at = ?, status = 'done', score = ?, counts = ?, category_totals = ?, snapshot = ?, api_calls = ? WHERE id = ?",
        now,
        data.score,
        JSON.stringify(data.counts),
        JSON.stringify(data.categories),
        JSON.stringify(data.snapshot),
        data.calls,
        id,
      );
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
    this.#kept = 0;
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
    title: string;
    resource: string;
    severity: string;
    zone: string | null;
    category: string;
    confidence: string | null;
  }[] {
    return this.#s.all("SELECT fingerprint, check_id, title, resource, severity, zone, category, confidence FROM findings WHERE scan_id = ?", scanId);
  }

  /** Deletes scans (and their findings) older than the retention window, always keeping the latest, and the triage of findings that leaves behind. */
  prune(accountId: string, retentionDays: number): void {
    const latest = this.latestSummary(accountId);
    const { changes } = this.#s.run(
      "DELETE FROM scans WHERE account_id = ? AND started_at < ? AND id != ?",
      accountId,
      new Date(Date.now() - retentionDays * DAY_MS).toISOString(),
      latest?.id ?? -1,
    );
    if (Number(changes) > 0) deleteOrphans(this.#s);
  }
}
