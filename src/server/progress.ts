// What changed in a view since an earlier time, for the Overview: each account's latest scan against its scan from then,
// with the triage each finding had on that day. Everything comes from scans and triage already stored.
//
// A finding can leave the list without anything being fixed, and that is never told as an improvement: one that was
// accepted or marked a false positive is `settled`, and one whose check gave no result this time (turned off, a source
// that can't be read any more, nothing left to judge) is `unread`. Only a finding whose check ran again and didn't
// report it is `resolved`. The other way round, a finding from a check with no earlier result may have been there all
// along (`firstResults`), and one that was settled and is open again is `lapsed`, not new.

import type { Repo } from "../store/repo.ts";
import { displayName } from "../store/repo.ts";
import type { FindingRecord } from "../store/rows.ts";
import type { SourceKey } from "../core/sources.ts";
import { computeScore } from "../core/engine.ts";
import { CHECK_BY_ID } from "../providers/catalog.ts";
import { SEVERITY_WEIGHT, SCORED_SEVERITIES, type Severity } from "../shared/severity.ts";
import { effectiveStatus, isSettled, type Triage } from "../shared/triage.ts";
import { DAY_MS, isoDate } from "../shared/time.ts";
import { groupBy } from "../shared/collections.ts";
import type { Finding, FindingBrief } from "../shared/api.ts";
import type { ProviderId } from "../shared/providers.ts";
import { OVERVIEW_PERIODS, type CheckChange, type OverviewChange, type OverviewPeriod } from "../shared/overview.ts";
import { brief, type AccountScan, type scores } from "./scope.ts";

/** How many rows each short list on the Overview has; the rest open in a dialog. */
const SHOWN = 5;

const scored = (f: { severity: string }) => (SCORED_SEVERITIES as readonly string[]).includes(f.severity);
const urgent = (f: { severity: string }) => f.severity === "critical" || f.severity === "high";
const worstFirst = (a: { severity: Severity; title: string }, b: { severity: Severity; title: string }) =>
  SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity] || a.title.localeCompare(b.title);

/** The mean of the changes, to one decimal like a score; null without any. */
const mean = (xs: number[]): number | null => (xs.length ? Math.round((xs.reduce((a, b) => a + b, 0) / xs.length) * 10) / 10 : null);

/** Whether each finding was settled (accepted, or a false positive) at a time, by undoing the triage changes made since. */
function settledAt(repo: Repo, oldest: string): (fingerprint: string, at: string) => boolean {
  const current = repo.findings.triageByFingerprint();
  const events = groupBy(repo.findings.triageChangesSince(oldest), (e) => e.fingerprint);
  return (fingerprint, at) => {
    const t: Pick<Triage, "status" | "acceptUntil"> = current.get(fingerprint) ?? { status: "open", acceptUntil: null };
    const later = (events.get(fingerprint) ?? []).filter((e) => e.at > at);
    // The first change after that time says what the field was until then.
    const status = later.find((e) => e.changes.status)?.changes.status;
    const until = later.find((e) => e.changes.acceptUntil)?.changes.acceptUntil;
    const then = { status: status ? ((status.from as Triage["status"]) ?? "open") : t.status, acceptUntil: until ? until.from : t.acceptUntil };
    return isSettled(effectiveStatus(then, isoDate(Date.parse(at))));
  };
}

/** Cloudflare's Security Center, whose insights are listed by their class and not by a check of Keelson's. */
const INSIGHTS: SourceKey = "securityCenter";

/** Whether a finding's check could have reported it again in the account's latest scan. */
function lookedAgain(repo: Repo, scan: AccountScan["scan"]): (f: { checkId: string; source: string }) => boolean {
  const off = repo.settings.overrides().disabled;
  const gaps = (scan.snap.coverage ?? []).filter((c) => !c.ok);
  const skipped = new Set(gaps.flatMap((g) => g.skippedChecks ?? []));
  const insights = !gaps.some((g) => g.key === INSIGHTS);
  const ran = scan.snap.checks ?? {};
  return ({ checkId, source }) => {
    if (skipped.has(checkId)) return false;
    if (source === "security_center") return insights;
    // A scan records every check of Keelson's that judged something. One that left no result was off, is gone, or skipped
    // itself without a gap (a check across platforms whose other side is unknown): its silence proves nothing.
    if (source === "custom") return checkId in ran;
    // A detector's findings are never in that record.
    if (off.has(checkId)) return false;
    return checkId in CHECK_BY_ID;
  };
}

type Then = Pick<FindingRecord, "fingerprint" | "check_id" | "source" | "severity" | "category" | "title" | "resource" | "zone"> & {
  confidence?: string | null;
};

export function changeSince(
  repo: Repo,
  scans: AccountScan[],
  findings: Finding[],
  now: Pick<ReturnType<typeof scores>, "accounts">,
  period: OverviewPeriod,
  { every = false, at: today = Date.now() }: { every?: boolean; at?: number } = {},
): OverviewChange | null {
  const days = OVERVIEW_PERIODS[period].days;
  const from = days == null ? null : new Date(today - days * DAY_MS).toISOString();
  const pairs = scans.flatMap((s) => {
    const before = repo.scans.baseline(s.account.id, s.scan.id, from);
    return before ? [{ ...s, before }] : [];
  });
  if (!pairs.length) return null;

  const at = pairs.map((p) => p.before.finished_at).sort()[0];
  const wasSettled = settledAt(repo, at);
  const mine = groupBy(findings, (f) => f.accountId);
  const summary = new Map(now.accounts.map((a) => [a.id, a]));

  const added: Finding[] = [];
  const resolved: FindingBrief[] = [];
  let settled = 0;
  let unread = 0;
  let firstResults = 0;
  let urgentNow = 0;
  let urgentThen = 0;
  let lapsed = 0;
  const worked: OverviewChange["worked"] = { weight: 0, urgent: 0, categories: {} };
  /** A finding that appeared (1) or was resolved (-1). */
  const move = (f: { severity: Severity; category: string }, by: 1 | -1) => {
    const w = by * SEVERITY_WEIGHT[f.severity];
    worked.weight += w;
    worked.categories[f.category] = (worked.categories[f.category] ?? 0) + w;
    if (urgent(f)) worked.urgent += by;
  };
  const failingNow = new Set<string>();
  const failingThen = new Set<string>();
  const accounts: Record<string, number> = {};
  const byCategory = new Map<string, number[]>();
  const byProvider = new Map<ProviderId, number[]>();
  const perCheck = new Map<string, { title: string; severity: Severity; category: string; providers: Set<ProviderId>; before: number; now: number }>();
  const count = (f: { checkId: string; title: string; severity: Severity; category: string; provider: ProviderId }, then: number, today: number) => {
    let c = perCheck.get(f.checkId);
    if (!c) {
      c = { title: CHECK_BY_ID[f.checkId]?.title ?? f.title, severity: f.severity, category: f.category, providers: new Set(), before: 0, now: 0 };
      perCheck.set(f.checkId, c);
    }
    if (SEVERITY_WEIGHT[f.severity] > SEVERITY_WEIGHT[c.severity]) c.severity = f.severity;
    if (then !== today) c.providers.add(f.provider);
    c.before += then;
    c.now += today;
  };

  for (const { account, scan, before } of pairs) {
    const reported: Then[] = repo.scans.fingerprints(before.id);
    // Triage as it was when the period began, or at the scan compared with when that is later.
    const day = from != null && from > before.finished_at ? from : before.finished_at;
    const then = reported.map((r) => ({ ...r, severity: r.severity as Severity, checkId: r.check_id, settled: wasSettled(r.fingerprint, day) }));
    const reportedThen = new Map(then.map((f) => [f.fingerprint, f]));
    const openThen = new Map(then.filter((f) => !f.settled && scored(f)).map((f) => [f.fingerprint, f]));
    const latest = new Map((mine.get(account.id) ?? []).map((f) => [f.fingerprint, f]));
    const looked = lookedAgain(repo, scan);
    let hadResult: Set<string> | null = null;

    for (const f of latest.values()) {
      if (f.settled || !scored(f)) continue;
      if (urgent(f)) urgentNow++;
      if (f.source === "custom") failingNow.add(f.checkId);
      if (openThen.has(f.fingerprint)) {
        count(f, 1, 1);
        continue;
      }
      const known = reportedThen.get(f.fingerprint);
      if (known) {
        // Settled then, or its check's severity was info: there already, so not new.
        if (known.settled) lapsed++;
        count(f, 1, 1);
        if (f.source === "custom") failingThen.add(f.checkId);
        continue;
      }
      added.push(f);
      hadResult ??= repo.scans.checksWithResults(before.id);
      if (f.source === "custom" && !hadResult.has(f.checkId)) {
        // Perhaps there all along: counted on both sides, so the check isn't told as having got worse.
        firstResults++;
        count(f, 1, 1);
        failingThen.add(f.checkId);
        continue;
      }
      count(f, 0, 1);
      move(f, 1);
    }
    for (const f of openThen.values()) {
      const today = latest.get(f.fingerprint);
      if (!today && !looked(f)) {
        unread++;
        continue;
      }
      if (urgent(f)) urgentThen++;
      // Its check's severity was set to info since: it isn't counted now, and nothing was fixed.
      if (f.source === "custom" && (!today || scored(today))) failingThen.add(f.checkId);
      if (today) {
        if (today.settled) settled++;
        continue;
      }
      move(f, -1);
      count({ ...f, provider: account.provider }, 1, 0);
      resolved.push({
        fingerprint: f.fingerprint,
        checkId: f.checkId,
        title: f.title,
        resource: f.resource,
        severity: f.severity,
        zone: f.zone,
        category: f.category,
        accountId: account.id,
        provider: account.provider,
        spans: CHECK_BY_ID[f.checkId]?.spans ?? [],
        account: displayName(account),
        confidence: (f.confidence as FindingBrief["confidence"]) || null,
      });
    }

    const scoreThen = computeScore(JSON.parse(before.category_totals || "{}"), then);
    const scoreNow = summary.get(account.id);
    if (scoreThen.overall != null && scoreNow?.score != null) {
      const d = scoreNow.score - scoreThen.overall;
      accounts[account.id] = Math.round(d * 10) / 10;
      byProvider.set(account.provider, [...(byProvider.get(account.provider) ?? []), d]);
    }
    for (const [cat, was] of Object.entries(scoreThen.byCategory)) {
      const is = scoreNow?.categoryScores[cat];
      if (was != null && is != null) byCategory.set(cat, [...(byCategory.get(cat) ?? []), is - was]);
    }
  }

  const checks = [...perCheck].map(([checkId, c]): CheckChange => ({ ...c, checkId, providers: [...c.providers], spans: CHECK_BY_ID[checkId]?.spans ?? [] }));
  const bySize = (a: CheckChange, b: CheckChange) =>
    worstFirst({ ...a, title: "" }, { ...b, title: "" }) || Math.abs(b.now - b.before) - Math.abs(a.now - a.before) || worstFirst(a, b);
  const worse = checks.filter((c) => c.now > c.before).sort(bySize);
  const better = checks.filter((c) => c.now < c.before).sort(bySize);
  const some = <T>(xs: T[]) => (every ? xs : xs.slice(0, SHOWN));
  const byPlace = (a: FindingBrief, b: FindingBrief) => worstFirst(a, b) || a.resource.localeCompare(b.resource);
  return {
    period,
    at,
    compared: pairs.length,
    late: from == null ? 0 : pairs.filter((p) => p.before.finished_at > from).length,
    uncompared: scans.length - pairs.length,
    stale: from == null ? 0 : pairs.filter((p) => p.before.id === p.scan.id).length,
    score: mean([...byProvider.values()].flat()),
    urgent: urgentNow - urgentThen,
    failing: failingNow.size - failingThen.size,
    categories: Object.fromEntries([...byCategory].map(([c, xs]) => [c, mean(xs)!])),
    worked,
    providers: Object.fromEntries([...byProvider].map(([p, xs]) => [p, mean(xs)!])),
    accounts,
    added: added.length,
    resolved: resolved.length,
    settled,
    lapsed,
    unread,
    firstResults,
    worse: some(worse),
    better: some(better),
    worseCount: worse.length,
    betterCount: better.length,
    newFindings: some(added.map(brief).sort(byPlace)),
    resolvedFindings: some(resolved.sort(byPlace)),
  };
}
