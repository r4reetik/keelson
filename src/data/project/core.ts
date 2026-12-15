// The projectors of the tables for accounts and scans: pure functions from
// what the control store holds to rows of those tables, which the writer writes
// through its sink. src/data/project/index.ts puts every module's set together.
//
// `scans`, `scan_categories` and `table_status` are the writer's own; everything
// else here is a projector's. Entity tables (`entities`, `entity_domains`) have no
// projector kind of their own (types.ts), so a global projector gives their rows, each
// carrying its standard `entity_id` for the writer to place them by.
//
// Also the small helpers the other projector modules in this folder share: timestamps
// and dates as the tables store them, a finding's triage as of the writer's day, and the
// table_status of an account that has no done scan.

import { computeScore } from "../../core/engine.ts";
import type { CategoryTotals } from "../../core/types.ts";
import { PROVIDER_INFO, PROVIDERS } from "../../shared/providers.ts";
import { displayName } from "../../shared/scope.ts";
import { isSeverity, SEVERITY_WEIGHT } from "../../shared/severity.ts";
import { isCalendarDate } from "../../shared/time.ts";
import { dueDate, effectiveStatus, isSettled, type SlaDays, type TriageStatus } from "../../shared/triage.ts";
import type { Coverage } from "../../shared/api.ts";
import type { Entity } from "../../store/accounts.ts";
import type { StoredFinding } from "../../store/findings.ts";
import type { DoneScan } from "../../store/scans.ts";
import type { AccountInput, AccountProjector, GlobalProjector, ProjectorSet, Row, TableOutput } from "./types.ts";

// ── Shared helpers ──────────────────────────────────────────────────────────────

/** A timestamp as the tables store it (Date#toISOString: UTC, milliseconds, Z); null when there is none or it can't be read. */
export function timestamp(v: unknown): string | null {
  if (typeof v !== "string" || !v) return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

/** For columns that always have a value: the timestamp normalised, or as stored when it can't be read. */
export const timestampOr = (v: string): string => timestamp(v) ?? v;

/** A date as the tables store it (YYYY-MM-DD), a day that exists; null for anything else, 2026-02-30 included. */
export const dateOf = (v: unknown): string | null => (typeof v === "string" && isCalendarDate(v) ? v : null);

/** A category's score in account_categories: computeScore's own figure for the categories it knows, the same formula for
 *  any other (one a stored scan names that Keelson no longer lists), and NULL only without weight. The accounts projector
 *  and the writer's rescore after triage both use it, so the two can't disagree. */
export function categoryScore(own: number | null | undefined, weight: number, failingWeight: number): number | null {
  if (own !== undefined) return own;
  return weight ? Math.round(1000 * Math.max(0, 1 - failingWeight / weight)) / 10 : null;
}

/** Text for a column whose NULL means none: an empty text is none too. */
export const textOrNull = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

/** What table_status records for every table of an account that has no done scan. */
export const NOT_SCANNED = { state: "unknown", reason: "Not scanned yet" } as const;

/** What table_status records when the latest scan's snapshot doesn't have a list at all: it predates the list. */
export const NOT_KEPT = { state: "unknown", reason: "Scanned before Keelson kept this" } as const;

/** A finding's triage as of the writer's day: the date decides whether an accepted risk has lapsed and what is overdue. */
export interface LiveTriage {
  status: TriageStatus;
  settled: boolean;
  due: string | null;
  overdue: boolean;
}

/**
 * The effective status, due date and overdue flag of a finding as FindingRepo's toFinding computes them, but for
 * `today` (the writer's clock) rather than the real one, and with the SLA days given.
 */
export function liveTriage(f: Pick<StoredFinding, "severity" | "firstSeen" | "triage">, today: string, sla: SlaDays): LiveTriage {
  const status = effectiveStatus(f.triage, today);
  const settled = isSettled(status);
  // A first-seen time that can't be read gives no SLA date, where toFinding would fail.
  const due = dateOf(dueDate(f.severity, timestamp(f.firstSeen), f.triage, sla));
  return { status, settled, due, overdue: !settled && !!due && due < today };
}

// ── accounts, account_categories ────────────────────────────────────────────────

/** The scan's category totals; null when the scan stored none or they can't be read. */
function totalsOf(scan: DoneScan): CategoryTotals | null {
  if (!scan.category_totals) return null;
  try {
    const parsed = JSON.parse(scan.category_totals) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as CategoryTotals) : null;
  } catch {
    return null;
  }
}

const finite = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

/**
 * What the platforms' detectors reported in the scan, as the Overview sums it (securityCenter() in src/server/scope.ts):
 * a scan without the block has none of the three, and within the block a missing count of listed or confirmed findings
 * is 0, while a missing total stays unknown.
 */
function detectorCounts(scan: DoneScan | null): { detector_reported: number | null; detector_listed: number | null; detector_confirmed: number | null } {
  const sc: unknown = scan?.snap.securityCenter;
  if (!sc || typeof sc !== "object") return { detector_reported: null, detector_listed: null, detector_confirmed: null };
  const block = sc as { imported?: unknown; corroborated?: unknown; total?: unknown };
  const count = (v: unknown) => {
    const n = finite(v);
    return n === null ? null : Math.trunc(n);
  };
  return {
    detector_reported: count(block.total),
    detector_listed: count(block.imported) ?? 0,
    detector_confirmed: count(block.corroborated) ?? 0,
  };
}

/**
 * `accounts` and `account_categories`: the account as the Accounts page and the Overview show it, scored with current
 * triage the way scores() in src/server/scope.ts scores it (computeScore over the scan's category totals and the
 * findings that aren't settled).
 */
const accounts: AccountProjector = {
  group: "core",
  tables: ["accounts", "account_categories"],
  *project(input: AccountInput): Iterable<TableOutput> {
    const { account, scan } = input;
    const totals = scan ? totalsOf(scan) : null;
    const scored = input.findings.map((f) => ({
      source: f.source,
      category: f.category,
      severity: f.severity,
      settled: liveTriage(f, input.today, input.settings.slaDays).settled,
    }));
    // As scores(): a scan without totals scores over none, which gives no score.
    const score = scan ? computeScore(totals ?? {}, scored) : null;
    yield {
      table: "accounts",
      rows: [
        {
          // The platform's name isn't known for an account added before its first scan read it: its ID stands in, as displayName() does.
          name: account.name || account.id,
          alias: textOrNull(account.alias),
          display_name: displayName(account),
          scheduled: account.scheduled,
          position: account.position,
          added_at: timestampOr(account.addedAt),
          latest_scan_id: scan?.id ?? null,
          latest_scan_at: scan ? timestamp(scan.finished_at) : null,
          score: score?.overall ?? null,
          scan_score: scan ? finite(scan.score) : null,
          ...detectorCounts(scan),
        },
      ],
      ...(scan ? {} : { status: NOT_SCANNED }),
    };

    if (!scan) {
      yield { table: "account_categories", rows: [], status: NOT_SCANNED };
      return;
    }
    if (!totals) {
      yield { table: "account_categories", rows: [], status: NOT_KEPT };
      return;
    }
    // The weight of each category's open findings from Keelson's own checks, as computeScore counts it.
    const failing = new Map<string, number>();
    for (const f of scored) {
      if (f.source !== "custom" || f.settled) continue;
      failing.set(f.category, (failing.get(f.category) ?? 0) + (SEVERITY_WEIGHT[f.severity] || 0));
    }
    const rows: Row[] = [];
    for (const [category, t] of Object.entries(totals)) {
      const weight = finite(t?.total);
      const evaluated = finite(t?.evaluated);
      if (weight === null || evaluated === null) continue;
      const failingWeight = failing.get(category) ?? 0;
      const own = score?.byCategory[category];
      rows.push({
        category,
        weight,
        evaluated: Math.trunc(evaluated),
        failing_weight: failingWeight,
        score: categoryScore(own, weight, failingWeight),
      });
    }
    rows.sort((a, b) => String(a.category).localeCompare(String(b.category)));
    yield { table: "account_categories", rows };
  },
};

// ── coverage, coverage_skipped_checks, check_stats ──────────────────────────────

/** One coverage row per data source: the snapshot names each once, and a repeat keeps the failure, if either failed. */
function coverageBySource(list: readonly Coverage[]): Map<string, { c: Coverage; skipped: Set<string> }> {
  const by = new Map<string, { c: Coverage; skipped: Set<string> }>();
  for (const c of list) {
    if (!c || typeof c !== "object") continue;
    const source = textOrNull(c.key) ?? textOrNull(c.label);
    if (!source) continue;
    const skipped = (Array.isArray(c.skippedChecks) ? c.skippedChecks : []).filter((id): id is string => typeof id === "string" && !!id);
    const seen = by.get(source);
    if (!seen) by.set(source, { c, skipped: new Set(skipped) });
    else {
      if (seen.c.ok && !c.ok) seen.c = c;
      for (const id of skipped) seen.skipped.add(id);
    }
  }
  return by;
}

/** The checks a scan skipped because a data source couldn't be read, each once. */
export function skippedChecks(scan: DoneScan): Set<string> {
  const out = new Set<string>();
  const list = scan.snap.coverage;
  if (Array.isArray(list)) for (const { skipped } of coverageBySource(list).values()) for (const id of skipped) out.add(id);
  return out;
}

/** `coverage`, `coverage_skipped_checks` and `check_stats`: what the latest done scan read, and what each check judged. */
const coverage: AccountProjector = {
  group: "core",
  tables: ["coverage", "coverage_skipped_checks", "check_stats"],
  *project({ scan }: AccountInput): Iterable<TableOutput> {
    if (!scan) {
      for (const table of this.tables) yield { table, rows: [], status: NOT_SCANNED };
      return;
    }
    const list = scan.snap.coverage;
    if (!Array.isArray(list)) {
      yield { table: "coverage", rows: [], status: NOT_KEPT };
      yield { table: "coverage_skipped_checks", rows: [], status: NOT_KEPT };
    } else {
      const by = coverageBySource(list);
      const sources = [...by.keys()].sort();
      yield {
        table: "coverage",
        rows: sources.map((source) => {
          const { c } = by.get(source)!;
          const status = finite(c.status);
          return {
            scan_id: scan.id,
            data_source: source,
            label: textOrNull(c.label) ?? source,
            ok: c.ok === true,
            http_status: status === null ? null : Math.trunc(status),
            message: textOrNull(c.message),
            permission: textOrNull(c.permission),
          };
        }),
      };
      yield {
        table: "coverage_skipped_checks",
        rows: sources.flatMap((source) => [...by.get(source)!.skipped].sort().map((check_id) => ({ data_source: source, check_id }))),
      };
    }

    const checks = scan.snap.checks;
    if (!checks || typeof checks !== "object" || Array.isArray(checks)) {
      yield { table: "check_stats", rows: [], status: NOT_KEPT };
      return;
    }
    const rows: Row[] = [];
    for (const id of Object.keys(checks).sort()) {
      const s = checks[id];
      const evaluated = finite(s?.evaluated);
      const failed = finite(s?.failed);
      if (!id || evaluated === null || failed === null) continue;
      rows.push({ scan_id: scan.id, check_id: id, evaluated: Math.trunc(evaluated), failed: Math.trunc(failed) });
    }
    yield { table: "check_stats", rows };
  },
};

// ── platforms ───────────────────────────────────────────────────────────────────

/** `platforms`: what Keelson says about each platform, Sonar's internet included. */
const platforms: GlobalProjector = {
  tables: ["platforms"],
  *project(): Iterable<TableOutput> {
    yield {
      table: "platforms",
      rows: PROVIDERS.map((p) => {
        const info = PROVIDER_INFO[p];
        return {
          platform: p,
          label: info.label,
          category: info.category,
          account_word: info.account,
          location_word: info.resource,
          credential_word: info.credential,
          console_name: info.dashboard,
          self_hosted: !!info.selfHosted,
          per_entity: !!info.perEntity,
        };
      }),
    };
  },
};

// ── entities, entity_domains ────────────────────────────────────────────────────

/** An entity's own domains, lowercase, each once. */
function domainsOf(e: Entity): string[] {
  const list = Array.isArray(e.orgDomains) ? e.orgDomains : [];
  return [
    ...new Set(
      list
        .filter((d): d is string => typeof d === "string")
        .map((d) => d.trim().toLowerCase().replace(/\.$/, ""))
        .filter(Boolean),
    ),
  ].sort();
}

/**
 * `entities` and `entity_domains`. Entity tables: each row carries `entity_id`, its standard column, which the writer
 * places it by and doesn't store on SQLite. Alert channels' URLs are never read into a row: only whether
 * each is set.
 */
const entities: GlobalProjector = {
  tables: ["entities", "entity_domains"],
  *project({ repo }): Iterable<TableOutput> {
    // The Entity type has no creation time; the control store's row does.
    const created = new Map(repo.store.all<{ id: number; created_at: string }>("SELECT id, created_at FROM entities").map((r) => [r.id, r.created_at]));
    const list = repo.entities.list();
    yield {
      table: "entities",
      rows: list.map((e) => {
        const slack = !!textOrNull(e.notifications?.slackWebhookUrl);
        const webhook = !!textOrNull(e.notifications?.webhookUrl);
        const min = e.notifications?.minSeverity;
        return {
          entity_id: e.id,
          name: e.name,
          include_in_all: e.includeInAll,
          position: e.position,
          created_at: timestampOr(created.get(e.id) ?? ""),
          alert_min_severity: (slack || webhook) && isSeverity(min) ? min : null,
          slack_alerts: slack,
          webhook_alerts: webhook,
        };
      }),
    };
    yield { table: "entity_domains", rows: list.flatMap((e) => domainsOf(e).map((domain) => ({ entity_id: e.id, domain }))) };
  },
};

export const projectors: ProjectorSet = {
  account: [accounts, coverage],
  global: [platforms, entities],
};
