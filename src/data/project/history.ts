// History: how a day's findings turn into spans (when a finding was first seen and
// when it was resolved), daily counts and each account's day, kept for the history
// window. Pure, so the writer can apply a day, undo it and carry it forward without
// reading anything but what it is given.
//
// The day a scan belongs to is the UTC date it finished. The scan that stands for a day
// is the last done scan that finished that day, else the one that stood for the day
// before: how the Overview's trend carries an account forward (trend() in
// src/server/scope.ts). A day a scan finished on is applied (applyDay); a day none did is
// carried (carryDay). The writer reads the spans it needs back from the data store and
// writes what each call returns.
//
// Scan IDs are the control store's: they grow with time, and an account's scans run one
// after another, so of two scans of one account the later one has the higher ID. Undoing
// a day relies on it (startedOn).

import { HISTORY_DAYS, historyFirstDay } from "../../shared/data/history.ts";
import { DAY_MS } from "../../shared/time.ts";
import type { DayChange, DayFinding, HistoryOps, HistoryState, Row, SpanRow } from "./types.ts";

export { HISTORY_DAYS };

const DAY = /^\d{4}-\d{2}-\d{2}$/;

/** Midnight UTC of a YYYY-MM-DD day, in ms; throws on anything else, so a wrong day can't shift the window quietly. */
function startOf(day: string): number {
  const t = DAY.test(day) ? Date.parse(`${day}T00:00:00.000Z`) : Number.NaN;
  if (!Number.isFinite(t)) throw new Error("A history day must be a UTC date written YYYY-MM-DD.");
  return t;
}

const addDays = (day: string, n: number): string => new Date(startOf(day) + n * DAY_MS).toISOString().slice(0, 10);

/** The UTC day of a timestamp; null when it can't be read. */
function dayOf(at: string | null | undefined): string | null {
  const t = at ? Date.parse(at) : Number.NaN;
  return Number.isFinite(t) ? new Date(t).toISOString().slice(0, 10) : null;
}

/** A span's key in finding_spans. */
const keyOf = (s: Pick<SpanRow, "fingerprint" | "first_day">): string => `${s.fingerprint}\u0000${s.first_day}`;

/** A finding_daily group's key. */
const groupOf = (r: { check_id: string; severity: string; category: string }): string => `${r.check_id}\u0000${r.severity}\u0000${r.category}`;

const byKey = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The window's first day: today and the days before it, 90 in all, or retentionDays when that is shorter. The control
 * store's prune keeps the scans that finished in it and the one that stood the day before it (ScanRepo.prune), so a
 * rebuild reads the same scans the writer applied.
 */
function historyWindow(today: string, retentionDays: number): { first: string } {
  return { first: historyFirstDay(today, retentionDays) };
}

/**
 * The scan that stands for each day from `first` to `today`, starting at the first of those days that has one: the
 * window's first day when a scan finished before it, else the day of the first scan in the window. `carried` days are
 * those no scan finished on. Scans whose finish time can't be read are left out.
 *
 * Fill-in seeds from the scan that stood for the day before the window: the last of `scans` that finished
 * before `first`. When the first entry is carried, its scan is that one; when a scan also finished on `first`, the
 * writer seeds with the earlier scan and then applies the first day's own.
 */
function standingScans(
  scans: readonly { id: number; finished_at: string }[],
  first: string,
  today: string,
): { day: string; scanId: number; carried: boolean }[] {
  startOf(first);
  startOf(today);
  const sorted = scans
    .map((s) => ({ id: s.id, at: Date.parse(s.finished_at), day: dayOf(s.finished_at) }))
    .filter((s): s is { id: number; at: number; day: string } => s.day !== null)
    .sort((a, b) => a.at - b.at || a.id - b.id);
  const out: { day: string; scanId: number; carried: boolean }[] = [];
  let next = 0;
  let standing: { id: number; day: string } | null = null;
  for (let day = first; day <= today; day = addDays(day, 1)) {
    while (next < sorted.length && sorted[next].day <= day) standing = sorted[next++];
    if (standing) out.push({ day, scanId: standing.id, carried: standing.day < day });
  }
  return out;
}

/**
 * Applies one day `day` whose standing scan is `scanId`, holding `findings`:
 * 1. Undo the day, in case an earlier scan of the same day was applied: spans that started on it are deleted, spans
 *    resolved on it are open again, and open spans take back the check, severity and category the day before's scan
 *    gave them (`state.previousDay`), which an earlier scan of the day may have changed.
 * 2. A finding without an open span starts one (first_day `day`, first_scan_id `scanId`); an open span whose finding
 *    isn't in the day's scan ends (resolved_day `day`, resolved_scan_id `scanId`, last_scan_id the day before's scan);
 *    an open span whose severity or category changed takes the new values.
 * 3. The day's finding_daily rows: per check, severity and category, the findings the scan held, the spans that started
 *    with it (first_day `day` and first_scan_id `scanId`) and the spans that ended.
 * 4. The day's account_days row.
 *
 * `state.previousDayScanId` is the scan that stood for the day before (for the window's first day, the scan fill-in
 * seeds from); null when no scan did. With `seed`, `scanId` is that scan, which stood for the day before the window:
 * its findings start spans on `day` without counting as opened, and the day is marked carried. When a scan also
 * finished on the window's first day, the writer then applies it to the same day with previousDayScanId the seed's
 * scan, and the seeded spans stay.
 *
 * `daily` is every finding_daily row of the day: the writer deletes the day's rows first. `putSpans` are inserted or
 * replaced by key, after `deleteSpans` are deleted.
 */
function applyDay(state: HistoryState, day: string, scanId: number, findings: readonly DayFinding[], o: { seed?: boolean }): DayChange {
  startOf(day);
  const prev = state.previousDayScanId;
  // A span this day started: it began on the day with a scan later than the one that stood for the day before. Spans
  // seeded from that scan, or clamped to the window's first day, began earlier and stay.
  const startedOn = (s: SpanRow) => s.first_day === day && (prev === null || s.first_scan_id > prev);

  // 1. Undo the day.
  const deleted = new Map<string, SpanRow>();
  for (const s of [...state.open, ...state.ofDay]) if (startedOn(s)) deleted.set(keyOf(s), s);
  const put = new Map<string, SpanRow>();
  const before = new Map<string, DayFinding>();
  for (const f of state.previousDay ?? []) if (!before.has(f.fingerprint)) before.set(f.fingerprint, f);
  /** A span as the day before left it: an earlier scan of this day may have changed its check, severity or category. */
  const restored = (s: SpanRow): SpanRow => {
    const f = before.get(s.fingerprint);
    return f && (s.check_id !== f.check_id || s.severity !== f.severity || s.category !== f.category)
      ? { ...s, check_id: f.check_id, severity: f.severity, category: f.category }
      : s;
  };
  const open = new Map<string, SpanRow>();
  for (const s of state.open) {
    if (deleted.has(keyOf(s)) || s.resolved_day !== null || open.has(s.fingerprint)) continue;
    const r = restored(s);
    open.set(s.fingerprint, r);
    if (r !== s) put.set(keyOf(r), r);
  }
  /** Spans resolved on the day that stay resolved: a later span of the same finding is open (a state undo can't mend). */
  const stillResolved: SpanRow[] = [];
  for (const s of state.ofDay) {
    if (s.resolved_day !== day || deleted.has(keyOf(s))) continue;
    if (open.has(s.fingerprint)) {
      stillResolved.push(s);
      continue;
    }
    const reopened: SpanRow = { ...restored(s), resolved_day: null, resolved_scan_id: null, last_scan_id: null };
    open.set(s.fingerprint, reopened);
    put.set(keyOf(reopened), reopened);
  }

  // 2. The day's findings against the open spans.
  const held = new Map<string, DayFinding>();
  for (const f of findings) if (!held.has(f.fingerprint)) held.set(f.fingerprint, f);
  for (const f of held.values()) {
    const s = open.get(f.fingerprint);
    if (!s) {
      const started: SpanRow = {
        fingerprint: f.fingerprint,
        check_id: f.check_id,
        severity: f.severity,
        category: f.category,
        first_day: day,
        first_scan_id: scanId,
        last_scan_id: null,
        resolved_day: null,
        resolved_scan_id: null,
      };
      open.set(f.fingerprint, started);
      put.set(keyOf(started), started);
    } else if (s.severity !== f.severity || s.category !== f.category || s.check_id !== f.check_id) {
      const changed: SpanRow = { ...s, check_id: f.check_id, severity: f.severity, category: f.category };
      open.set(f.fingerprint, changed);
      put.set(keyOf(changed), changed);
    }
  }
  const resolved: SpanRow[] = [...stillResolved];
  for (const s of [...open.values()]) {
    if (held.has(s.fingerprint)) continue;
    const ended: SpanRow = { ...s, resolved_day: day, resolved_scan_id: scanId, last_scan_id: prev ?? s.first_scan_id };
    open.delete(s.fingerprint);
    put.set(keyOf(ended), ended);
    resolved.push(ended);
  }

  // 3. finding_daily for the day.
  const groups = new Map<string, { check_id: string; severity: string; category: string; open_findings: number; opened: number; resolved: number }>();
  const group = (r: { check_id: string; severity: string; category: string }) => {
    const k = groupOf(r);
    let g = groups.get(k);
    if (!g) groups.set(k, (g = { check_id: r.check_id, severity: r.severity, category: r.category, open_findings: 0, opened: 0, resolved: 0 }));
    return g;
  };
  for (const f of held.values()) group(f).open_findings++;
  if (!o.seed) for (const s of open.values()) if (s.first_day === day && s.first_scan_id === scanId) group(s).opened++;
  for (const s of resolved) group(s).resolved++;
  const daily: Row[] = [...groups.entries()].sort(([a], [b]) => byKey(a, b)).map(([, g]) => ({ day, ...g }));

  return {
    deleteSpans: [...deleted.keys()]
      .filter((k) => !put.has(k))
      .sort(byKey)
      .map((k) => ({ fingerprint: deleted.get(k)!.fingerprint, first_day: deleted.get(k)!.first_day })),
    putSpans: [...put.entries()].sort(([a], [b]) => byKey(a, b)).map(([, s]) => s),
    daily,
    accountDay: { day, scan_id: scanId, carried: !!o.seed },
  };
}

/**
 * A day no scan finished on: the day before's finding_daily rows with opened and resolved 0, and an account_days row
 * for the scan that still stands. Spans don't change. Rows that only counted spans ending the day before hold nothing
 * for this day and are left out.
 */
function carryDay(day: string, scanId: number, previousDaily: readonly Row[]): { daily: Row[]; accountDay: Row } {
  startOf(day);
  const groups = new Map<string, Row>();
  for (const r of previousDaily) {
    const g = { check_id: String(r.check_id), severity: String(r.severity), category: String(r.category) };
    const held = Number(r.open_findings);
    const k = groupOf(g);
    if (!Number.isFinite(held) || held <= 0 || groups.has(k)) continue;
    groups.set(k, { day, ...g, open_findings: held, opened: 0, resolved: 0 });
  }
  return {
    daily: [...groups.entries()].sort(([a], [b]) => byKey(a, b)).map(([, r]) => r),
    accountDay: { day, scan_id: scanId, carried: true },
  };
}

export const history: HistoryOps = { historyWindow, standingScans, applyDay, carryDay };
