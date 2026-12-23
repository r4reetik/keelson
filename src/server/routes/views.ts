// What the pages read for a view (?scope=all | e:<id> | a:<id>, with @<provider> to narrow it), scans, and finding
// permalinks. Called views rather than dashboards, since a dashboard is now a saved set of SQL queries (routes/saved.ts).

import type { AppContext } from "../env.ts";
import type { Routes } from "../router.ts";
import { displayName, type Repo, type Scope } from "../../store/repo.ts";
import { countBySeverity, emptyCounts, type SeverityCounts } from "../../shared/severity.ts";
import { badRequest, notFound } from "../errors.ts";
import { FINGERPRINT, param, readJson } from "../validate.ts";
import { requirePermission } from "../middleware.ts";
import { reaches, viewOf } from "../access.ts";
import { locate } from "../locate.ts";
import { sightingsFor, withSightings } from "../sightings.ts";
import { changesFor, withLastChange } from "../changes.ts";
import { attackPaths } from "../attack-paths.ts";
import { changeSince } from "../progress.ts";
import { DEFAULT_PERIOD, isPeriod, OVERVIEW_PERIODS, type OverviewChanges, type OverviewPeriod } from "../../shared/overview.ts";
import {
  activity,
  checkStats,
  coverage,
  admitsOf,
  fixFirst,
  latestScans,
  scanMeta,
  projects,
  providerScores,
  regions,
  resources,
  repos,
  surface,
  scopeFindings,
  scores,
  securityCenter,
  trend,
  value,
  zones,
  type AccountScan,
} from "../scope.ts";
import type {
  ActivityResponse,
  ScanRequest,
  Finding,
  FindingDetail,
  LocatedResponse,
  FindingsResponse,
  Overview,
  ProjectsResponse,
  RegionsResponse,
  ResourcesResponse,
  ReposResponse,
  SurfaceResponse,
  Report,
  ScanRow,
  ScansResponse,
  ScanStatus,
  TriagedFinding,
  TriagedResponse,
  ValueResponse,
  ZonesResponse,
} from "../../shared/api.ts";
import type { AttackRating } from "../../shared/attack.ts";

/** The worst attack paths the Overview lists first: critical and high only, so a quiet view's first screen stays quiet. */
const ATTACK_PATHS_SHOWN = 5;
const OVERVIEW_ATTACK: AttackRating[] = ["critical", "high"];

/** Findings that weren't in their account's previous scan; none for an account with a single scan. */
function newSincePreviousScan(repo: Repo, scans: AccountScan[], findings: Finding[]): string[] {
  return scans.flatMap(({ account, scan }) => {
    const prev = repo.scans.previous(account.id, scan.id);
    if (!prev) return [];
    const before = new Set(repo.scans.fingerprints(prev.id).map((r) => r.fingerprint));
    return findings.filter((f) => f.accountId === account.id && !before.has(f.fingerprint)).map((f) => f.fingerprint);
  });
}

/** The period the Overview compares with (?since=), a week unless asked otherwise. */
function periodOf(v: string | undefined): OverviewPeriod {
  if (v === undefined) return DEFAULT_PERIOD;
  if (!isPeriod(v)) throw badRequest(`Unknown period. Use ${Object.keys(OVERVIEW_PERIODS).join(", ")}.`);
  return v;
}

export function viewRoutes(r: Routes, { repo, scanner, version, data }: AppContext) {
  const load = (scope: Scope) => {
    const scans = latestScans(repo, scope);
    return { scans, findings: scopeFindings(repo, scans, repo.settings.get()) };
  };

  // Scans the accounts in `scope` (one account, an entity, or "all"), or with `every: true`
  // every account in every entity the user sees, including entities kept out of "All accounts".
  r.with(requirePermission("scan")).post("/api/scan", async (c) => {
    const body = (await readJson(c)) as ScanRequest | null;
    const accounts = body?.every === true ? viewOf(repo, c).accounts : c.get("scope").accounts;
    if (!accounts.length) throw badRequest("No accounts in this view.");
    const s = scanner.start(
      "manual",
      accounts.map((a) => a.id),
    );
    return c.json({ queued: s.queued, alreadyRunning: s.alreadyRunning }, 202);
  });

  r.get("/api/scan/status", (c) => {
    const scope = c.get("scope");
    let lastScanAt: string | null = null;
    let lastFailed: ScanStatus["lastFailed"] = null;
    for (const a of scope.accounts) {
      const l = repo.scans.latestSummary(a.id);
      const f = repo.scans.lastFailed(a.id);
      if (l?.finished_at && (!lastScanAt || l.finished_at > lastScanAt)) lastScanAt = l.finished_at;
      if (f && (!l || f.id > l.id) && (!lastFailed || String(f.finished_at) > lastFailed.finishedAt)) {
        lastFailed = { id: f.id, finishedAt: f.finished_at!, error: f.error || "", account: displayName(a) };
      }
    }
    const inScope = new Set(scope.accounts.map((a) => a.id));
    // Scans of accounts in entities this user can't see run too, but their account IDs aren't shown.
    const seen = new Set(viewOf(repo, c).accounts.map((a) => a.id));
    const s = scanner.state;
    const hidden = !!s.accountId && !seen.has(s.accountId);
    // The same for images read in the background: nothing of it is shown to someone who sees none of its accounts.
    const b = scanner.background;
    const reading = b ? [b.accountId, ...b.queued].filter((id) => seen.has(id)) : [];
    return c.json({
      ...s,
      accountId: hidden ? null : s.accountId,
      scanId: hidden ? null : s.scanId,
      queued: s.queued.filter((id) => seen.has(id)),
      inScope: !!(s.accountId && inScope.has(s.accountId)) || s.queued.some((id) => inScope.has(id)),
      background:
        b && reading.length
          ? {
              accountId: seen.has(b.accountId) ? b.accountId : null,
              done: b.done,
              total: b.total,
              checking: b.checking,
              queued: b.queued.filter((id) => seen.has(id)).length,
              inScope: reading.some((id) => inScope.has(id)),
            }
          : null,
      lastScanAt,
      lastFailed,
      data: data?.freshness(scope) ?? null,
    } satisfies ScanStatus);
  });

  r.get("/api/overview", (c) => {
    const scope = c.get("scope");
    const period = periodOf(c.req.query("since"));
    const { scans, findings } = load(scope);
    const unscanned = scope.accounts.filter((a) => !scans.some((s) => s.account.id === a.id)).map((a) => ({ id: a.id, name: displayName(a) }));
    if (!scans.length) return c.json({ scan: null, unscanned } satisfies Overview);
    const score = scores(scans, findings);
    const open = findings.filter((f) => !f.settled);
    const covered = coverage(scans);
    const categoryCounts: Record<string, SeverityCounts> = {};
    for (const f of open) (categoryCounts[f.category] ||= emptyCounts())[f.severity]++;
    const points = trend(
      repo,
      scans.map((s) => s.account),
    );
    // The last point reflects current triage, like the score above it.
    if (points.length) points[points.length - 1] = { ...points[points.length - 1], score: score.overall, counts: countBySeverity(open) };
    // The Attack paths page's own list, from the same scans and triage, so the card and the page can't disagree.
    const paths = attackPaths(repo, scope, c.get("user").entities, {
      q: "",
      thing: null,
      rating: null,
      platform: null,
      impact: null,
      offset: 0,
      every: false,
    });
    return c.json({
      scan: scanMeta(scans),
      unscanned,
      score: score.overall,
      categoryScores: score.byCategory,
      categoryCounts,
      accounts: score.accounts,
      byProvider: providerScores(score.accounts, open),
      counts: countBySeverity(open),
      triage: {
        open: findings.filter((f) => f.status === "open").length,
        inProgress: findings.filter((f) => f.status === "in_progress").length,
        accepted: findings.filter((f) => f.status === "accepted").length,
        falsePositive: findings.filter((f) => f.status === "false_positive").length,
        unowned: open.filter((f) => !f.triage?.owner && (f.severity === "critical" || f.severity === "high")).length,
        overdue: open.filter((f) => f.overdue).length,
        reopened: open.filter((f) => f.reopened).length,
      },
      trend: points,
      change: changeSince(repo, scans, findings, score, period),
      checks: {
        failing: new Set(open.filter((f) => f.source === "custom" && f.severity !== "info").map((f) => f.checkId)).size,
        ran: Object.keys(checkStats(scans)).length,
        skipped: new Set(covered.filter((g) => !g.ok).flatMap((g) => g.skippedChecks ?? [])).size,
      },
      fixFirst: fixFirst(open),
      attackPaths: paths.paths.filter((p) => OVERVIEW_ATTACK.includes(p.rating)).slice(0, ATTACK_PATHS_SHOWN),
      attackPathCounts: paths.counts,
      coverage: covered,
      securityCenter: securityCenter(scans),
      valueCounts: value(scans)?.counts,
    } satisfies Overview);
  });

  // Every row behind the Overview's short lists, when someone opens one in full.
  r.get("/api/overview/changes", (c) => {
    const period = periodOf(c.req.query("since"));
    const { scans, findings } = load(c.get("scope"));
    const all = changeSince(repo, scans, findings, scores(scans, findings), period, { every: true });
    return c.json({
      worse: all?.worse ?? [],
      better: all?.better ?? [],
      newFindings: all?.newFindings ?? [],
      resolvedFindings: all?.resolvedFindings ?? [],
    } satisfies OverviewChanges);
  });

  r.get("/api/findings", (c) => {
    const { scans, findings } = load(c.get("scope"));
    return c.json({ scan: scanMeta(scans), findings, newFingerprints: newSincePreviousScan(repo, scans, findings) } satisfies FindingsResponse);
  });

  r.get("/api/triaged", (c) => {
    const scope = c.get("scope");
    const entities = new Map(repo.entities.list().map((e) => [e.id, e.name]));
    const accounts = new Map(scope.accounts.map((a) => [a.id, a]));
    const lastChange = (f: { events: { kind: string; at: string }[] }) => f.events.findLast((e) => e.kind === "triage")?.at ?? "";
    const latest = latestScans(repo, scope);
    // What Sonar saw, for findings still present: they are in their account's latest scan.
    const seen = new Map(latest.map((s) => [s.account.id, sightingsFor(repo, s.account, s.scan)]));
    const changed = new Map(latest.map((s) => [s.account.id, changesFor(repo, s.account, s.scan)]));
    const findings = repo.findings
      .triaged([...accounts.keys()], repo.settings.get().slaDays)
      .map((f): TriagedFinding => {
        const account = accounts.get(f.accountId)!;
        const sightings = f.present ? seen.get(account.id)?.(f) : undefined;
        const lastChange = f.present ? changed.get(account.id)?.(f) : undefined;
        return {
          ...f,
          ...(lastChange ? { lastChange } : {}),
          account: displayName(account),
          entity: entities.get(account.entityId) ?? null,
          admits: admitsOf(repo, f.evidence, account.entityId),
          ...(sightings ? { sightings } : {}),
          resolvedAt: f.present ? null : (f.events.findLast((e) => e.kind === "resolved")?.at ?? null),
        };
      })
      .sort((a, b) => (lastChange(b) || b.triage?.updatedAt || "").localeCompare(lastChange(a) || a.triage?.updatedAt || ""));
    return c.json({ scan: scanMeta(latest), findings } satisfies TriagedResponse);
  });

  r.get("/api/zones", (c) => {
    const s = latestScans(repo, c.get("scope"));
    return c.json({ scan: scanMeta(s), zones: zones(s), coverage: coverage(s) } satisfies ZonesResponse);
  });
  r.get("/api/projects", (c) => {
    const s = latestScans(repo, c.get("scope"));
    return c.json({ scan: scanMeta(s), projects: projects(s), coverage: coverage(s) } satisfies ProjectsResponse);
  });
  r.get("/api/regions", (c) => {
    const s = latestScans(repo, c.get("scope"));
    return c.json({ scan: scanMeta(s), regions: regions(s), coverage: coverage(s) } satisfies RegionsResponse);
  });
  r.get("/api/resources", (c) => {
    const s = latestScans(repo, c.get("scope"));
    return c.json({ scan: scanMeta(s), resources: resources(s, (id) => repo.addresses.book(id)), coverage: coverage(s) } satisfies ResourcesResponse);
  });
  r.get("/api/repos", (c) => {
    const s = latestScans(repo, c.get("scope"));
    return c.json({ scan: scanMeta(s), repos: repos(s), coverage: coverage(s) } satisfies ReposResponse);
  });
  r.get("/api/surface", (c) => {
    const s = latestScans(repo, c.get("scope"));
    return c.json({ scan: scanMeta(s), surface: surface(s, (id) => repo.addresses.book(id)), coverage: coverage(s) } satisfies SurfaceResponse);
  });
  r.get("/api/value", (c) => {
    const s = latestScans(repo, c.get("scope"));
    return c.json({ scan: scanMeta(s), value: value(s), coverage: coverage(s) } satisfies ValueResponse);
  });
  r.get("/api/activity", (c) => {
    const s = latestScans(repo, c.get("scope"));
    return c.json({ scan: scanMeta(s), activity: activity(s), coverage: coverage(s) } satisfies ActivityResponse);
  });

  r.get("/api/scans", (c) => {
    const scope = c.get("scope");
    const names = new Map(scope.accounts.map((a) => [a.id, displayName(a)]));
    return c.json({
      scans: repo.scans
        .list(
          scope.accounts.map((a) => a.id),
          200,
        )
        .map(
          (s): ScanRow => ({
            id: s.id,
            accountId: s.account_id,
            account: names.get(s.account_id) ?? s.account_id,
            startedAt: s.started_at,
            finishedAt: s.finished_at,
            trigger: s.trigger,
            status: s.status,
            score: s.score,
            counts: s.counts ? JSON.parse(s.counts) : null,
            apiCalls: s.api_calls,
            error: s.error,
          }),
        ),
      coverage: coverage(latestScans(repo, scope)),
    } satisfies ScansResponse);
  });

  r.get("/api/report", (c) => {
    const scope = c.get("scope");
    const { scans, findings } = load(scope);
    if (!scans.length) return c.json({ scan: null } satisfies Report);
    const score = scores(scans, findings);
    return c.json({
      scan: scanMeta(scans),
      scope: { kind: scope.kind, label: scope.label, entity: scope.entity?.name ?? null },
      accountId: scope.accounts.length === 1 ? scope.accounts[0].id : null,
      accounts: score.accounts,
      generatedAt: new Date().toISOString(),
      version,
      score: score.overall,
      categoryScores: score.byCategory,
      counts: countBySeverity(findings.filter((f) => !f.settled)),
      findings,
      coverage: coverage(scans),
      zones: zones(scans),
      projects: projects(scans),
      regions: regions(scans),
      resources: resources(scans)?.rows ?? null,
      repos: repos(scans),
      valueCounts: value(scans)?.counts,
      checks: checkStats(scans),
    } satisfies Report);
  });
}

/** A finding by fingerprint, in whichever account it lives: permalinks work from any scope the user may see. */
export function findingRoutes(r: Routes, { repo }: AppContext) {
  r.get("/api/finding/:fp", (c) => {
    const fp = param(c, "fp");
    if (!FINGERPRINT.test(fp)) throw notFound("Unknown finding");
    const where = repo.findings.locate(fp);
    const account = where && repo.accounts.get(where.accountId);
    // A finding in an entity this user can't see answers as if it didn't exist.
    if (!where || !account || !reaches(c.get("user"), account.entityId)) throw notFound("This finding no longer exists.");
    const entity = repo.entities.get(account.entityId);
    const current =
      where.scanId === where.latestScanId ? (repo.findings.forScan(where.scanId, repo.settings.get().slaDays).find((f) => f.fingerprint === fp) ?? null) : null;
    const events = repo.findings.timeline(fp, account.id);
    return c.json({
      finding: current
        ? withLastChange(
            withSightings(
              { ...current, account: displayName(account), entity: entity?.name ?? null, admits: admitsOf(repo, current.evidence, account.entityId) },
              sightingsFor(repo, account),
            ),
            changesFor(repo, account),
          )
        : null,
      resolvedAt: current ? null : (events.findLast((e) => e.kind === "resolved")?.at ?? null),
      accountId: account.id,
      account: displayName(account),
      entityId: entity?.id ?? null,
      last: current ? null : repo.findings.lastBrief(fp, where.scanId, displayName(account)),
      events,
    } satisfies FindingDetail);
  });

  // Where the finding's addresses and hostnames are in its entity's other accounts. Only that entity's scans are read.
  r.get("/api/finding/:fp/located", (c) => {
    const fp = param(c, "fp");
    if (!FINGERPRINT.test(fp)) throw notFound("Unknown finding");
    const where = repo.findings.locate(fp);
    const account = where && repo.accounts.get(where.accountId);
    if (!where || !account || !reaches(c.get("user"), account.entityId)) throw notFound("This finding no longer exists.");
    const f =
      repo.findings.forScan(where.scanId, repo.settings.get().slaDays).find((x) => x.fingerprint === fp) ??
      repo.findings.lastBrief(fp, where.scanId, displayName(account));
    if (!f) throw notFound("This finding no longer exists.");
    const scans = repo.accounts
      .list()
      .filter((a) => a.entityId === account.entityId)
      .flatMap((a) => {
        const scan = repo.scans.latest(a.id);
        return scan ? [{ provider: a.provider, accountId: a.id, account: displayName(a), snap: scan.snap }] : [];
      });
    const full = f as Partial<Finding>;
    return c.json(
      locate(
        {
          accountId: account.id,
          zone: f.zone,
          title: f.title,
          checkId: f.checkId,
          resource: f.resource,
          detail: full.detail ?? "",
          evidence: full.evidence ?? null,
        },
        scans,
        repo.addresses.book(account.entityId),
      ) satisfies LocatedResponse,
    );
  });
}
