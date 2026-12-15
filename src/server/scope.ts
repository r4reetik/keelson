// Combines the latest scan of every account in a scope into one view. A scope
// with one account returns that account's data unchanged; with several, lists
// are concatenated and tagged with their account, counts are summed, and scores
// are the average of the accounts' scores, so a large account doesn't hide a
// small one.

import { computeScore } from "../core/engine.ts";
import { CHECK_BY_ID } from "../providers/catalog.ts";
import { PROVIDERS } from "../shared/providers.ts";
import { displayName, type Account, type DoneScan, type Entity, type Repo, type Scope } from "../store/repo.ts";
import { byImportance } from "../store/findings.ts";
import { groupBy } from "../shared/collections.ts";
import { countBySeverity, SEVERITY_WEIGHT, type SeverityCounts } from "../shared/severity.ts";
import type { AddressBook, AdmitsView } from "../shared/known-addresses.ts";
import { sightingsFor } from "./sightings.ts";
import { changesFor } from "./changes.ts";
import type {
  AccountSummary,
  ActivityView,
  Coverage,
  Evidence,
  Finding,
  FindingBrief,
  FindingGroup,
  ProjectRow,
  RegionRow,
  RepoRow,
  ResourcesView,
  SurfaceView,
  ProviderScore,
  ScanMeta,
  Settings,
  TrendPoint,
  ValueView,
  ZoneRow,
} from "../shared/api.ts";

export interface AccountScan {
  account: Account;
  entity: Entity | null;
  scan: DoneScan;
}

export function latestScans(repo: Repo, scope: Scope): AccountScan[] {
  const entities = new Map(repo.entities.list().map((e) => [e.id, e]));
  const out: AccountScan[] = [];
  for (const account of scope.accounts) {
    const scan = repo.scans.latest(account.id);
    if (scan) out.push({ account, entity: entities.get(account.entityId) ?? null, scan });
  }
  return out;
}

/**
 * Who a finding's rule lets in: the ranges it recorded, labelled with the known addresses for every entity and its
 * entity's own, as the list is now. Never another entity's entries.
 */
export function admitsOf(repo: Repo, evidence: Evidence | null, entityId: number | null): AdmitsView | null {
  const ranges = evidence?.admits;
  return Array.isArray(ranges) ? repo.addresses.book(entityId).admits(ranges.filter((r): r is string => typeof r === "string")) : null;
}

/** The scans' findings with current triage, on `today` (the clock's day when left out, as pages do). */
export function scopeFindings(repo: Repo, scans: AccountScan[], settings: Settings, today?: string): Finding[] {
  const all = scans.flatMap(({ account, entity, scan }) => {
    // What Sonar saw from outside, for findings about a rule that lets someone in (src/server/sightings.ts).
    const seen = sightingsFor(repo, account, scan);
    // Who last changed the finding's resource, as the scan looked it up (src/server/changes.ts).
    const changed = changesFor(repo, account, scan);
    return repo.findings.forScan(scan.id, settings.slaDays, today).map((f): Finding => {
      const sightings = seen?.(f);
      const lastChange = changed?.(f);
      return {
        ...f,
        account: displayName(account),
        entity: entity?.name ?? null,
        admits: admitsOf(repo, f.evidence, account.entityId),
        ...(sightings ? { sightings } : {}),
        ...(lastChange ? { lastChange } : {}),
      };
    });
  });
  return scans.length > 1 ? all.sort(byImportance) : all;
}

export const brief = (f: Finding): FindingBrief => ({
  fingerprint: f.fingerprint,
  checkId: f.checkId,
  title: f.title,
  resource: f.resource,
  severity: f.severity,
  zone: f.zone,
  category: f.category,
  accountId: f.accountId,
  provider: f.provider,
  spans: f.spans,
  account: f.account,
  confidence: f.confidence,
});

/** When the scope was last scanned, and with how many calls. */
export function scanMeta(scans: AccountScan[]): ScanMeta | null {
  if (!scans.length) return null;
  const latest = scans.reduce((a, b) => (a.scan.finished_at > b.scan.finished_at ? a : b)).scan;
  const oldest = scans.reduce((a, b) => (a.scan.finished_at < b.scan.finished_at ? a : b)).scan;
  return {
    id: latest.id,
    startedAt: latest.started_at,
    finishedAt: latest.finished_at,
    trigger: latest.trigger,
    oldestFinishedAt: oldest.finished_at,
    accounts: scans.length,
    apiCalls: scans.reduce((s, x) => s + Number(x.scan.api_calls || 0), 0),
  };
}

/** Per-account scores recomputed with current triage, plus the combined score. */
export function scores(scans: AccountScan[], findings: Finding[]) {
  const byAccount = groupBy(findings, (f) => f.accountId);
  const accounts: AccountSummary[] = scans.map(({ account, entity, scan }) => {
    const mine = byAccount.get(account.id) || [];
    const s = computeScore(JSON.parse(scan.category_totals || "{}"), mine);
    return {
      id: account.id,
      provider: account.provider,
      name: displayName(account),
      entity: entity?.name ?? null,
      score: s.overall,
      categoryScores: s.byCategory,
      counts: countBySeverity(mine.filter((f) => !f.settled)),
      finishedAt: scan.finished_at,
    };
  });
  const categoryScores: Record<string, number | null> = {};
  for (const cat of new Set(accounts.flatMap((a) => Object.keys(a.categoryScores)))) {
    categoryScores[cat] = mean(accounts.map((a) => a.categoryScores[cat]));
  }
  return { overall: mean(accounts.map((a) => a.score)), byCategory: categoryScores, accounts };
}

/** With accounts from several providers in view: each provider's score (the mean of its accounts') and open counts. */
export function providerScores(accounts: AccountSummary[], open: Finding[]): ProviderScore[] {
  const byProvider = groupBy(accounts, (a) => a.provider);
  if (byProvider.size < 2) return [];
  return PROVIDERS.filter((p) => byProvider.has(p)).map((p) => {
    const list = byProvider.get(p)!;
    return {
      provider: p,
      score: mean(list.map((a) => a.score)),
      accounts: list.length,
      counts: countBySeverity(open.filter((f) => f.provider === p)),
    };
  });
}

function mean(xs: (number | null | undefined)[]): number | null {
  const v = xs.filter((x): x is number => x != null);
  return v.length ? Math.round((v.reduce((a, b) => a + b, 0) / v.length) * 10) / 10 : null;
}

/**
 * Open critical and high findings grouped by check, so one problem in three
 * accounts is one row. Ranked by severity, then confirmed before likely, then
 * overdue, then how many places it appears.
 */
export function fixFirst(open: Finding[], limit = 8): FindingGroup[] {
  const groups = groupBy(
    open.filter((f) => f.severity === "critical" || f.severity === "high"),
    (f) => f.checkId,
  );
  const confidenceRank = (c: Finding["confidence"]) => (c === "confirmed" ? 2 : c === null ? 1 : 0);
  return [...groups.entries()]
    .map(([checkId, fs]): FindingGroup => {
      const worst = fs.reduce((a, b) => (SEVERITY_WEIGHT[b.severity] > SEVERITY_WEIGHT[a.severity] ? b : a));
      return {
        checkId,
        providers: [...new Set(fs.map((f) => f.provider))],
        spans: CHECK_BY_ID[checkId]?.spans ?? [],
        title: CHECK_BY_ID[checkId]?.title || worst.title,
        severity: worst.severity,
        category: worst.category,
        confidence: fs.some((f) => f.confidence === "confirmed") ? "confirmed" : fs.some((f) => f.confidence === null) ? null : "likely",
        count: fs.length,
        accounts: [...new Set(fs.map((f) => f.account))],
        zones: [...new Set(fs.map((f) => f.zone).filter((z): z is string => !!z))],
        overdue: fs.filter((f) => f.overdue).length,
        fingerprint: fs.length === 1 ? fs[0].fingerprint : null,
      };
    })
    .sort(
      (a, b) =>
        SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity] ||
        confidenceRank(b.confidence) - confidenceRank(a.confidence) ||
        b.overdue - a.overdue ||
        b.count - a.count,
    )
    .slice(0, limit);
}

/**
 * Score history: a point per scan. With several accounts, each point carries
 * every account's latest score forward, averages the scores and sums the counts.
 * It starts once every account has been scanned, so an account joining the view
 * doesn't look like a jump in findings.
 */
export function trend(repo: Repo, accounts: Account[]): TrendPoint[] {
  const series = accounts
    .map((a) => repo.scans.trend(a.id).map((t): TrendPoint => ({ at: t.finished_at!, score: t.score, counts: JSON.parse(t.counts || "{}") })))
    .filter((s) => s.length);
  if (series.length === 1) return series[0];
  // biome-ignore lint/complexity/useMathMinMax: these are ISO timestamps (strings); Math.max would turn them into NaN.
  const start = series.reduce((m, s) => (s[0].at > m ? s[0].at : m), "");
  const times = [...new Set(series.flat().map((p) => p.at))]
    .filter((t) => t >= start)
    .sort()
    .slice(-180);
  return times.map((at) => {
    const latest = series.map((s) => s.filter((p) => p.at <= at).at(-1)).filter((p) => p != null);
    const counts: Partial<SeverityCounts> = {};
    for (const p of latest) for (const [k, v] of Object.entries(p.counts) as [keyof SeverityCounts, number][]) counts[k] = (counts[k] || 0) + v;
    return { at, score: mean(latest.map((p) => p.score)), counts };
  });
}

/** One row per data source; with several accounts, which accounts can't read it. Sources of different providers stay apart. */
export function coverage(scans: AccountScan[]): Coverage[] {
  if (scans.length === 1) return (scans[0].scan.snap.coverage || []).map((c) => ({ ...c, provider: scans[0].account.provider }));
  const by = new Map<string, Coverage>();
  for (const { account, scan } of scans) {
    for (const c of scan.snap.coverage || []) {
      const key = `${account.provider}|${c.label}`;
      let cur = by.get(key);
      if (!cur)
        by.set(
          key,
          (cur = { key: c.key, label: c.label, ok: true, permission: c.permission, provider: account.provider, notReadableIn: [], skippedChecks: [] }),
        );
      if (!c.ok) {
        cur.ok = false;
        cur.notReadableIn!.push({ id: account.id, name: displayName(account) });
        cur.status ??= c.status;
        cur.message ??= c.message;
        cur.skippedChecks = [...new Set([...(cur.skippedChecks || []), ...(c.skippedChecks || [])])];
      }
    }
  }
  return [...by.values()];
}

const tag = <T extends object>(rows: T[] | undefined, a: Account) => (rows || []).map((r) => ({ ...r, account: displayName(a), accountId: a.id }));

export function zones(scans: AccountScan[]): ZoneRow[] | null {
  if (!scans.some((s) => s.scan.snap.zones)) return null;
  return scans.flatMap(({ account, scan }) => tag(scan.snap.zones, account));
}

export function projects(scans: AccountScan[]): ProjectRow[] | null {
  if (!scans.some((s) => s.scan.snap.projects)) return null;
  return scans.flatMap(({ account, scan }) => tag(scan.snap.projects, account));
}

export function regions(scans: AccountScan[]): RegionRow[] | null {
  if (!scans.some((s) => s.scan.snap.regions)) return null;
  return scans.flatMap(({ account, scan }) => tag(scan.snap.regions, account).map((r) => ({ ...r, provider: account.provider })));
}

/** Gives the address book an entity's rows are labelled with: the known addresses for every entity and its own. */
export type BookFor = (entityId: number) => AddressBook;

/** A row's ranges, replaced by whose addresses they are; unchanged without a book (the report, which doesn't show them). */
function labelled<T extends { ranges?: string[]; admits?: AdmitsView | null }>(row: T, book: AddressBook | null): T {
  if (!book) return row;
  const { ranges, ...rest } = row;
  return { ...rest, admits: book.admits(ranges) } as T;
}

/** Every account's cloud resources, rows and regions tagged with their account. */
export function resources(scans: AccountScan[], bookFor?: BookFor): ResourcesView | null {
  const views = scans.filter((s) => s.scan.snap.resources);
  if (!views.length) return null;
  return {
    rows: views.flatMap(({ account, scan }) => {
      const book = bookFor?.(account.entityId) ?? null;
      return tag(scan.snap.resources!.rows, account).map((r) => labelled(r, book));
    }),
    regions: views.flatMap(({ account, scan }) => tag(scan.snap.resources!.regions, account)),
    emptyRegions: views.reduce((n, { scan }) => n + scan.snap.resources!.emptyRegions, 0),
    skippedRegions: [...new Set(views.flatMap(({ scan }) => scan.snap.resources!.skippedRegions))].sort(),
    // Regions, or organizational units: named once when every view agrees, else by the word that covers both.
    ...(() => {
      const places = new Set(views.map(({ scan }) => scan.snap.resources!.place ?? "region"));
      return places.size === 1 && places.has("region") ? {} : { place: places.size === 1 ? [...places][0] : "location" };
    })(),
  };
}

export function repos(scans: AccountScan[]): RepoRow[] | null {
  if (!scans.some((s) => s.scan.snap.repos)) return null;
  // The organization's login makes each repository's name ("owner/repo"), for copying and links: GitHub scans share
  // it with the entity's other accounts, and a platform people host themselves records it on the row with its address.
  return scans.flatMap(({ account, scan }) => tag(scan.snap.repos, account).map((r) => ({ ...r, owner: r.owner ?? scan.snap.links?.githubOrgs?.[0] ?? null })));
}

/** Sonar's outside view, every row tagged with its account and named by its entity: there is one such account per entity. */
export function surface(scans: AccountScan[], bookFor?: BookFor): SurfaceView | null {
  const views = scans.filter((s) => s.scan.snap.surface);
  if (!views.length) return null;
  const named = <T extends object>(rows: T[], { account, entity }: AccountScan) =>
    tag(rows, account).map((r) => ({ ...r, account: entity?.name ?? r.account }));
  const book = (v: AccountScan) => bookFor?.(v.account.entityId) ?? null;
  // An address an entry people keep holds says whose it is; built-in labels (Cloudflare's, private, a vendor's list) aren't tags.
  const known = (b: AddressBook | null, ip: string) => (b ? b.ownTagsOf(ip) : []);
  return {
    domains: views.flatMap((v) => named(v.scan.snap.surface!.domains, v)),
    hosts: views.flatMap((v) => named(v.scan.snap.surface!.hosts, v)),
    addresses: views.flatMap((v) => {
      const b = book(v);
      return named(v.scan.snap.surface!.addresses, v).map((a) => ({ ...labelled(a, b), ...(b ? { known: known(b, a.ip) } : {}) }));
    }),
    loadBalancers: views.flatMap((v) => named(v.scan.snap.surface!.loadBalancers ?? [], v).map((lb) => labelled(lb, book(v)))),
    unresolved: views.reduce((n, { scan }) => n + scan.snap.surface!.unresolved, 0),
    // Amass's numbers add up across the entities in view; it ran in none of them when none has numbers.
    amass: views.some((v) => v.scan.snap.surface!.amass)
      ? views.reduce(
          (sum, v) => {
            const a = v.scan.snap.surface!.amass;
            return a ? { names: sum.names + a.names, added: sum.added + a.added, minutes: Math.max(sum.minutes, a.minutes) } : sum;
          },
          { names: 0, added: 0, minutes: 0 },
        )
      : null,
  };
}

export function value(scans: AccountScan[]): ValueView | null {
  const views = scans.filter((s) => s.scan.snap.value).map((s) => ({ account: s.account, v: s.scan.snap.value! }));
  if (!views.length) return null;
  if (views.length === 1)
    return { ...views[0].v, subscriptions: tag(views[0].v.subscriptions, views[0].account), zones: tag(views[0].v.zones, views[0].account) };
  const counts = { ...views[0].v.counts };
  for (const { v } of views.slice(1)) {
    for (const [k, n] of Object.entries(v.counts) as [keyof typeof counts, number | null][]) {
      counts[k] = (n == null ? counts[k] : (counts[k] || 0) + n) as never;
    }
  }
  return {
    subscriptions: views.flatMap(({ account, v }) => tag(v.subscriptions, account)),
    monthly: Math.round(views.reduce((s, x) => s + Number(x.v.monthly || 0), 0) * 100) / 100,
    zones: views.flatMap(({ account, v }) => tag(v.zones, account)),
    counts,
  };
}

export function activity(scans: AccountScan[]): ActivityView | null {
  const views = scans.filter((s) => s.scan.snap.activity).map((s) => ({ account: s.account, v: s.scan.snap.activity! }));
  if (!views.length) return null;
  const sum = (key: "byCategory" | "byActor") => {
    const out: Record<string, number> = {};
    for (const { v } of views) for (const [k, n] of Object.entries(v[key])) out[k] = (out[k] || 0) + n;
    return out;
  };
  return {
    available: views.some((x) => x.v.available),
    since: views.map((x) => x.v.since).sort()[0],
    total: views.reduce((s, x) => s + Number(x.v.total || 0), 0),
    byCategory: sum("byCategory"),
    byActor: sum("byActor"),
    events: views
      .flatMap(({ account, v }) => tag(v.events, account))
      .sort((a, b) => String(b.when).localeCompare(String(a.when)))
      .slice(0, 2000),
  };
}

export function checkStats(scans: AccountScan[]): Record<string, { evaluated: number; failed: number }> {
  const out: Record<string, { evaluated: number; failed: number }> = {};
  for (const { scan } of scans) {
    for (const [id, s] of Object.entries(scan.snap.checks || {})) {
      const cur = (out[id] ||= { evaluated: 0, failed: 0 });
      cur.evaluated += s.evaluated;
      cur.failed += s.failed;
    }
  }
  return out;
}

export function securityCenter(scans: AccountScan[]) {
  const sc = scans.map((s) => s.scan.snap.securityCenter).filter((x) => x != null);
  if (!sc.length) return { imported: 0, corroborated: 0, total: null };
  return {
    imported: sc.reduce((s, x) => s + (x.imported || 0), 0),
    corroborated: sc.reduce((s, x) => s + (x.corroborated || 0), 0),
    total: sc.some((x) => x.total != null) ? sc.reduce((s, x) => s + (x.total || 0), 0) : null,
  };
}
