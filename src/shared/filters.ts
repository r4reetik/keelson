// Finding filters as they appear in the Findings page URL. The same function
// filters the table in the browser and the export on the server.

import type { Finding } from "./api.ts";
import { hasLabel } from "./known-addresses.ts";
import { matchesSeen, type SeenFilter } from "./sightings.ts";
import { findingTriageText, haystack, holdsWords, searchWords, SEARCH_TEXT } from "./search.ts";

/** Status tabs on the Findings page. */
export const STATUS_VIEWS = ["active", "overdue", "unowned", "new", "accepted", "false_positive", "all"] as const;
export type StatusView = (typeof STATUS_VIEWS)[number];
export const STATUS_VIEW_LABEL: Record<StatusView, string> = {
  active: "Open",
  overdue: "Overdue",
  unowned: "No owner",
  new: "New",
  accepted: "Accepted risk",
  false_positive: "False positive",
  all: "All",
};

export interface FindingFilters {
  status?: StatusView;
  /** One severity, or several separated by commas ("critical,high"). */
  severity?: string;
  category?: string;
  zone?: string;
  accountId?: string;
  checkId?: string;
  source?: Finding["source"];
  confidence?: "confirmed" | "likely" | "config";
  /** "1": only findings from checks that compare platforms. */
  spans?: "1";
  /** A label of who the finding's rule lets in: a known address's tag, or Internet, Cloudflare, Private, Unknown. */
  admits?: string;
  /** "yes": Sonar's latest scan saw the finding's port answering on its address; "no": Shodan answered for it and didn't report it. */
  seen?: SeenFilter;
  q?: string;
}

/** URL parameter names, so links and the export use the same spelling. */
export const FILTER_PARAMS = {
  status: "status",
  severity: "severity",
  category: "category",
  zone: "zone",
  accountId: "account",
  checkId: "check",
  source: "source",
  confidence: "confidence",
  spans: "spans",
  admits: "admits",
  seen: "seen",
  q: "q",
} as const satisfies Record<keyof FindingFilters, string>;

export function filtersFromParams(get: (name: string) => string | null | undefined): FindingFilters {
  const out: FindingFilters = {};
  for (const [key, param] of Object.entries(FILTER_PARAMS) as [keyof FindingFilters, string][]) {
    const v = get(param);
    if (v) (out as Record<string, string>)[key] = v;
  }
  return out;
}

export function matchesStatus(f: Finding, view: StatusView, isNew?: (fp: string) => boolean): boolean {
  switch (view) {
    case "active":
      return !f.settled;
    case "overdue":
      return f.overdue;
    case "unowned":
      return !f.settled && !f.triage?.owner;
    case "new":
      return !!isNew?.(f.fingerprint);
    case "accepted":
      return f.status === "accepted";
    case "false_positive":
      return f.status === "false_positive";
    case "all":
      return true;
  }
}

/** Everything but the status tab: the filters a finding passes whatever tab is shown. */
function passes(f: FindingFilters): (x: Finding) => boolean {
  const words = searchWords(f.q);
  const severities = f.severity ? f.severity.split(",") : null;
  return (x) =>
    (!severities || severities.includes(x.severity)) &&
    (!f.category || x.category === f.category) &&
    (!f.zone || (x.zone || "account") === f.zone) &&
    (!f.accountId || x.accountId === f.accountId) &&
    (!f.checkId || x.checkId === f.checkId) &&
    (!f.source || x.source === f.source) &&
    (!f.confidence || (f.confidence === "config" ? x.confidence === null : x.confidence === f.confidence)) &&
    (!f.spans || x.spans.length > 0) &&
    (!f.admits || hasLabel(x.admits, f.admits)) &&
    (!f.seen || matchesSeen(x.sightings, f.seen)) &&
    (!words.length || holdsWords(textOf(x), words));
}

export function filterFindings(findings: Finding[], f: FindingFilters, isNew?: (fp: string) => boolean): Finding[] {
  const pass = passes(f);
  return findings.filter((x) => matchesStatus(x, f.status || "active", isNew) && pass(x));
}

/** How many findings each status tab holds with every other filter applied, counted in one pass over the list. */
export function statusCounts(findings: Finding[], f: FindingFilters, isNew?: (fp: string) => boolean): Record<StatusView, number> {
  const counts = Object.fromEntries(STATUS_VIEWS.map((s) => [s, 0])) as Record<StatusView, number>;
  const pass = passes(f);
  for (const x of findings) {
    if (!pass(x)) continue;
    for (const s of STATUS_VIEWS) if (matchesStatus(x, s, isNew)) counts[s]++;
  }
  return counts;
}

/**
 * A finding's text as it is searched, made once per finding: the Findings page filters the whole list again for every
 * search, and a finding's detail can be long. Triage that changes makes a new finding object, so the text is never stale.
 */
const TEXT = new WeakMap<Finding, string>();
function textOf(x: Finding): string {
  let text = TEXT.get(x);
  if (text === undefined) {
    text = haystack([...SEARCH_TEXT.finding(x), ...findingTriageText(x.triage)]);
    TEXT.set(x, text);
  }
  return text;
}
