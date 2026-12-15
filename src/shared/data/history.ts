// The finding history's window, in one place for the two sides that must agree on it: the
// data layer's writer, which keeps finding_spans, finding_daily and account_days for the
// window, and the control store's prune, which must keep every scan a rebuild of that
// window reads (the scans that finished in it, and the one that stood the day before it).
// If the two disagreed, history the writer kept day by day would differ from a rebuild.

import { DAY_MS } from "../time.ts";

/** The history window's length, in days, when retentionDays doesn't make it shorter. */
export const HISTORY_DAYS = 90;

/**
 * The window's first day, YYYY-MM-DD: today and the days before it, 90 in all, or retentionDays when that is shorter.
 * `today` is a UTC date written YYYY-MM-DD; anything else throws, so a wrong day can't shift the window quietly.
 */
export function historyFirstDay(today: string, retentionDays: number): string {
  const start = /^\d{4}-\d{2}-\d{2}$/.test(today) ? Date.parse(`${today}T00:00:00.000Z`) : Number.NaN;
  if (!Number.isFinite(start)) throw new Error("A history day must be a UTC date written YYYY-MM-DD.");
  const wanted = Number.isFinite(retentionDays) ? Math.floor(retentionDays) : HISTORY_DAYS;
  const days = Math.max(1, Math.min(HISTORY_DAYS, wanted));
  return new Date(start - (days - 1) * DAY_MS).toISOString().slice(0, 10);
}
