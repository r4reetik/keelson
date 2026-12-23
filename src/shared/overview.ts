// The Overview's comparison with an earlier time: which period it looks back over, what the server says changed, and
// the one-line verdict the page opens with. No DOM and no Node.js, so the rules for "better" and "worse" are tested on
// their own (test/overview.test.ts).

import type { Severity } from "./severity.ts";
import type { ProviderId } from "./providers.ts";
import type { FindingBrief } from "./api.ts";

/** How far back the Overview compares: each account's previous scan, or its last scan this many days ago. */
export const OVERVIEW_PERIODS = {
  scan: { days: null, tab: "Last scan", since: "since the previous scan" },
  "7d": { days: 7, tab: "7 days", since: "in the last 7 days" },
  "30d": { days: 30, tab: "30 days", since: "in the last 30 days" },
  "90d": { days: 90, tab: "90 days", since: "in the last 90 days" },
} as const satisfies Record<string, { days: number | null; tab: string; since: string }>;

export type OverviewPeriod = keyof typeof OVERVIEW_PERIODS;
/** A week: long enough for something to have been fixed, short enough to act on. */
export const DEFAULT_PERIOD: OverviewPeriod = "7d";
export const isPeriod = (v: unknown): v is OverviewPeriod => typeof v === "string" && Object.hasOwn(OVERVIEW_PERIODS, v);

/** One check with more or fewer open findings than at the earlier time. */
export interface CheckChange {
  checkId: string;
  title: string;
  severity: Severity;
  category: string;
  /** The platforms of the accounts it changed in, and the other platforms its check compares them with. */
  providers: ProviderId[];
  spans: ProviderId[];
  /** Open findings then and now, in the accounts compared. */
  before: number;
  now: number;
}

/**
 * What changed since the earlier time, over the accounts that have a scan from then. Changes are now less then, so a
 * score's is better above zero and a count's below it; null when there is nothing to compare.
 */
export interface OverviewChange {
  /** The period these are of: what the page labels them with, also while another period's are on their way. */
  period: OverviewPeriod;
  /** The oldest scan compared with. */
  at: string;
  /** Accounts compared, the ones among them first scanned later than the period reaches (compared with that first scan), and the ones with a single scan, left out. */
  compared: number;
  late: number;
  uncompared: number;
  /** Of the accounts compared, the ones not scanned since then: nobody looked, so nothing is known to have changed. */
  stale: number;
  score: number | null;
  /** Critical and high findings, and checks with an open finding. */
  urgent: number;
  failing: number;
  categories: Record<string, number>;
  /**
   * What the verdict and the areas it names come from: the severity weight of the findings that appeared less that of
   * the ones resolved, so below zero is better. Not the score, which also moves when a risk is accepted, a check is
   * turned off, added or can't run, or its severity is changed: none of those fixes or breaks anything.
   */
  worked: { weight: number; urgent: number; categories: Record<string, number> };
  providers: Partial<Record<ProviderId, number>>;
  accounts: Record<string, number>;
  /** Findings open now that weren't reported then, and open then that a scan which looked again no longer finds. */
  added: number;
  resolved: number;
  /** Open then and accepted or marked a false positive since: they leave the score, and nothing was fixed. */
  settled: number;
  /** Accepted or marked a false positive then and open now: the acceptance ran out or was undone. Not new. */
  lapsed: number;
  /** Open then and not judged by the latest scan (the check is off, couldn't run, or had nothing left to judge): not known to be fixed. */
  unread: number;
  /** Of `added`, the ones whose check had no result in the account at the earlier time, so they may be older than they look. Left out of `worked` and of the checks that got worse. */
  firstResults: number;
  worse: CheckChange[];
  better: CheckChange[];
  worseCount: number;
  betterCount: number;
  /** The first of `added` and `resolved`, worst first. */
  newFindings: FindingBrief[];
  resolvedFindings: FindingBrief[];
}

/** Everything behind the Overview's short lists (GET /api/overview/changes), for the dialogs that open them in full. */
export type OverviewChanges = Pick<OverviewChange, "worse" | "better" | "newFindings" | "resolvedFindings">;

export type Verdict = "better" | "worse" | "mixed" | "same" | "accepted" | "unscanned";

type Moves = { weight: number; urgent: number };

/** Better or worse, from every finding by its weight and the critical and high ones alone: both agree, or one stands still. */
function direction({ weight, urgent }: Moves): "better" | "worse" | "mixed" | "same" {
  const sum = Math.sign(weight) + Math.sign(urgent);
  if (sum === 0) return weight === 0 ? "same" : "mixed";
  return sum < 0 ? "better" : "worse";
}

/** The page's verdict. A score that rose only because findings were accepted or marked false positives is said to be that. */
export function verdictOf(c: Pick<OverviewChange, "compared" | "stale" | "score" | "settled"> & { worked: Moves }): Verdict {
  if (c.stale === c.compared) return "unscanned";
  const worked = direction(c.worked);
  return worked === "same" && c.settled > 0 && (c.score ?? 0) > 0 ? "accepted" : worked;
}
