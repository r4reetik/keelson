// What changed since an earlier time, as the Overview shows it: the verdict the page opens with, the change beside a
// number, and the checks that got worse and better. What counts as better is decided in src/shared/overview.ts and
// src/server/progress.ts; nothing here judges.

import type { ReactNode } from "react";
import { LayerCard, Link, cn } from "@cloudflare/kumo";
import { ArrowDownIcon, ArrowUpIcon, ArrowsDownUpIcon, CheckCircleIcon, ClockIcon, EqualsIcon, TrendDownIcon, TrendUpIcon } from "@phosphor-icons/react";
import {
  api,
  dateOnly,
  num,
  OVERVIEW_PERIODS,
  plural,
  SEVERITY_LABEL,
  verdictOf,
  withScope,
  type CheckChange,
  type FindingBrief,
  type OverviewChange,
  type OverviewChanges,
  type OverviewPeriod,
  type Verdict,
} from "../lib.ts";
import { ListCard, NoRows, PlatformMark, SeverityBadge } from "./ui.tsx";
import { MoreLink, type FullList } from "./full-list.tsx";

/**
 * A change beside the number it is of: an arrow for its direction, its size, and a colour for whether that is good.
 * `good` says which way is better: a score's is up, a count of findings' is down. Said in words to a screen reader.
 */
export function Delta({ value, good }: { value: number | null | undefined; good: "up" | "down" }) {
  if (value == null) return null;
  if (value === 0) return <span className="text-kumo-subtle">No change</span>;
  const better = value > 0 === (good === "up");
  const Arrow = value > 0 ? ArrowUpIcon : ArrowDownIcon;
  return (
    <span className={cn("inline-flex items-center gap-0.5 font-medium whitespace-nowrap tabular-nums", better ? "text-kumo-success" : "text-kumo-danger")}>
      <Arrow weight="bold" className="h-3 w-3" aria-hidden />
      {num(Math.abs(value))}
      <span className="sr-only">
        {value > 0 ? " more" : " less"}, {better ? "better" : "worse"}
      </span>
    </span>
  );
}

/** A tile's note: the change first, then what else the number says. */
export const withDelta = (delta: ReactNode, note: ReactNode): ReactNode => (
  <span className="inline-flex flex-wrap items-center gap-x-1.5">
    {delta}
    <span>{note}</span>
  </span>
);

const VERDICT: Record<Verdict, { icon: typeof TrendUpIcon; tone: string; title: (since: string) => string }> = {
  better: { icon: TrendUpIcon, tone: "text-kumo-success", title: (s) => `Improved ${s}` },
  worse: { icon: TrendDownIcon, tone: "text-kumo-danger", title: (s) => `Got worse ${s}` },
  mixed: { icon: ArrowsDownUpIcon, tone: "text-kumo-warning", title: (s) => `Better in some ways and worse in others ${s}` },
  same: { icon: EqualsIcon, tone: "text-kumo-subtle", title: (s) => `About the same ${s}` },
  accepted: { icon: CheckCircleIcon, tone: "text-kumo-subtle", title: (s) => `Better only because findings were accepted or marked false positives ${s}` },
  unscanned: { icon: ClockIcon, tone: "text-kumo-warning", title: (s) => `Not scanned ${s}` },
};

/** "Email, DNS and 2 more". */
const names = (xs: string[]) => (xs.length > 3 ? `${xs.slice(0, 2).join(", ")} and ${xs.length - 2} more` : xs.join(xs.length === 2 ? " and " : ", "));

/** The page's first line: better or worse than then, and in which areas. */
export function VerdictCard({ change }: { change: OverviewChange | null }) {
  if (!change) {
    return (
      <LayerCard className="p-4 text-sm text-kumo-subtle">
        This is the first scan, so there is nothing to compare it with yet. After the next one, this page says what got better and what got worse.
      </LayerCard>
    );
  }
  const verdict = verdictOf(change);
  const v = VERDICT[verdict];
  const Icon = v.icon;
  // Everything compared started later than the period reaches: say from when instead of claiming the whole period.
  const since = change.late === change.compared && change.late > 0 ? `since ${dateOnly(change.at)}` : OVERVIEW_PERIODS[change.period].since;
  // Below zero is less open than then.
  const areas = Object.entries(change.worked.categories);
  const up = areas.filter(([, d]) => d < 0).sort((a, b) => a[1] - b[1]);
  const down = areas.filter(([, d]) => d > 0).sort((a, b) => b[1] - a[1]);
  const pick = (n: number, one: string, many: string) => (n === 1 ? one : many);
  const { firstResults, settled, lapsed, unread, stale, late, uncompared, compared } = change;
  const caveats = [
    firstResults
      ? `${num(firstResults)} of the new findings ${pick(firstResults, "is from a check", "are from checks")} with no result there before: ${pick(firstResults, "it", "they")} may be older, so ${pick(firstResults, "it doesn't", "they don't")} count as getting worse.`
      : "",
    settled ? `${plural(settled, "finding")} left the score by being accepted or marked a false positive.` : "",
    lapsed ? `${plural(lapsed, "finding")} accepted or marked a false positive before ${pick(lapsed, "counts", "count")} again.` : "",
    unread
      ? `${plural(unread, "finding")} ${pick(unread, "isn't", "aren't")} counted as resolved, because ${pick(unread, "its check", "their checks")} gave no result this time.`
      : "",
    stale ? `${plural(stale, "account")} ${pick(stale, "wasn't", "weren't")} scanned in this time.` : "",
    late && late < compared
      ? `${plural(late, "account")} ${pick(late, "was", "were")} first scanned within this time and ${pick(late, "is", "are")} compared with that scan.`
      : "",
    uncompared ? `${plural(uncompared, "account")} with a single scan ${pick(uncompared, "isn't", "aren't")} compared.` : "",
  ].filter(Boolean);
  const counts =
    change.resolved || change.added ? `${plural(change.resolved, "finding")} resolved, ${num(change.added)} new.` : "No finding was resolved and none is new.";
  const unscanned = verdict === "unscanned";
  return (
    <LayerCard className="flex items-start gap-3 p-4">
      <Icon weight="bold" className={cn("mt-0.5 h-6 w-6 shrink-0", v.tone)} aria-hidden />
      <div className="min-w-0">
        <h2 className="m-0 text-lg font-semibold text-kumo-default">{v.title(since)}</h2>
        <p className="m-0 mt-0.5 text-base text-kumo-default">
          {unscanned ? `The latest scan is older than that, so what changed isn't known. The Scans page says why a scan failed.` : counts}{" "}
          {up.length > 0 && `Improved: ${names(up.map(([c]) => c))}. `}
          {down.length > 0 && `Worse: ${names(down.map(([c]) => c))}.`}
        </p>
        {!unscanned && caveats.length > 0 && <p className="m-0 mt-1 text-sm text-kumo-subtle">{caveats.join(" ")}</p>}
      </div>
    </LayerCard>
  );
}

const CHECK_COLUMNS: FullList<CheckChange>["columns"] = [
  { label: "Severity", value: (c) => SEVERITY_LABEL[c.severity], cell: (c) => <SeverityBadge severity={c.severity} /> },
  { label: "ID", value: (c) => c.checkId, copy: { label: "Check IDs", what: ["check ID", "check IDs"] } },
  { label: "Check", value: (c) => c.title, copy: { label: "Checks", what: ["check", "checks"] }, cell: (c) => <CheckTitle check={c} /> },
  { label: "Area", value: (c) => c.category },
  { label: "Open before", value: (c) => String(c.before) },
  { label: "Open now", value: (c) => String(c.now) },
];

/**
 * A check's title, leading to its open findings, or to the check itself when it has none left. Security Center's
 * insights aren't on the Checks page, so one with none left leads nowhere.
 */
function CheckTitle({ check: c, plain }: { check: CheckChange; plain?: boolean }) {
  const id = encodeURIComponent(c.checkId);
  if (!c.now && c.checkId.startsWith("SC:")) return <span className="text-kumo-default">{c.title}</span>;
  return (
    <Link variant={plain ? "plain" : undefined} className="inline!" href={c.now ? `/findings?check=${id}` : `/checks?q=${id}`}>
      {c.title}
    </Link>
  );
}

const everything = (scope: string, period: OverviewPeriod) => api<OverviewChanges>(withScope(`/api/overview/changes?since=${period}`, scope));

/** The checks with more open findings than then, beside the ones with fewer. */
export function ChangedChecks({ change, scope }: { change: OverviewChange; scope: string }) {
  const { period } = change;
  const list = (kind: "worse" | "better", title: string, empty: string) => {
    const rows = change[kind];
    const total = kind === "worse" ? change.worseCount : change.betterCount;
    return (
      <ListCard
        title={`${title}${total ? ` ${num(total)}` : ""}`}
        footer={
          total > rows.length ? (
            <MoreLink
              list={() => ({
                title: `${title} ${OVERVIEW_PERIODS[period].since}`,
                description: "Checks by how many findings each had open then and has open now, in the accounts compared.",
                noun: ["check", "checks"],
                columns: CHECK_COLUMNS,
                rows: async () => (await everything(scope, period))[kind],
                keyOf: (c) => c.checkId,
                file: `keelson-checks-${kind}-${period}`,
              })}
            >
              All {plural(total, "check")}
            </MoreLink>
          ) : undefined
        }
      >
        {rows.length ? (
          <ul className="m-0 list-none divide-y divide-kumo-hairline p-0">
            {rows.map((c) => (
              <li key={c.checkId} className="flex items-start gap-3 px-3 py-2.5">
                <span className="flex w-22 shrink-0">
                  <SeverityBadge severity={c.severity} />
                </span>
                {/* The mark sits in the text flow, so a title that wraps goes under it instead of beside a gap. */}
                <span className="min-w-0 flex-1 text-pretty">
                  <span className="mr-2 inline-flex align-middle empty:hidden">
                    <PlatformMark provider={c.providers} spans={c.spans} />
                  </span>
                  <CheckTitle check={c} plain />
                </span>
                <span className="shrink-0 text-sm whitespace-nowrap text-kumo-subtle tabular-nums" title="Open findings then, and now">
                  {num(c.before)} <span aria-hidden>→</span>
                  <span className="sr-only">then, now</span>{" "}
                  <span className={cn("font-medium", kind === "worse" ? "text-kumo-danger" : "text-kumo-success")}>{num(c.now)}</span>
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <NoRows>{empty}</NoRows>
        )}
      </ListCard>
    );
  };
  return (
    <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
      {list("worse", "Checks that got worse", "No check has more open findings than before.")}
      {list("better", "Checks that improved", "No check has fewer open findings than before.")}
    </div>
  );
}

/** Every finding that is new, or resolved, over the period: for the list the Overview shows the first few of. */
export function findingsList(kind: "new" | "resolved", period: OverviewPeriod, scope: string): FullList<FindingBrief> {
  return {
    title: `${kind === "new" ? "New" : "Resolved"} ${OVERVIEW_PERIODS[period].since}`,
    noun: ["finding", "findings"],
    columns: [
      { label: "Severity", value: (f) => SEVERITY_LABEL[f.severity], cell: (f) => <SeverityBadge severity={f.severity} /> },
      { label: "Finding", value: (f) => f.title, cell: (f) => <Link href={`/findings/${f.fingerprint}`}>{f.title}</Link> },
      { label: "Resource", value: (f) => f.resource, copy: { label: "Resources", what: ["resource", "resources"] } },
      { label: "Location", value: (f) => f.zone ?? "", csvOnly: true },
      { label: "Account", value: (f) => f.account },
      { label: "Area", value: (f) => f.category },
      { label: "Check ID", value: (f) => f.checkId, csvOnly: true },
    ],
    rows: async () => (await everything(scope, period))[kind === "new" ? "newFindings" : "resolvedFindings"],
    keyOf: (f) => f.fingerprint,
    file: `keelson-findings-${kind}-${period}`,
  };
}
