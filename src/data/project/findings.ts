// The projectors of the tables for findings and triage: pure functions from
// what the control store holds to rows of those tables, which the writer writes
// through its sink. src/data/project/index.ts puts every module's set together.
//
// `findings` is what the Findings page shows (FindingRepo.forScan and toFinding),
// with the date-dependent columns computed for the writer's day rather than the real
// clock, and beside it the detectors its evidence names. `finding_last_change` is what
// the page joins from the scan's activity-log lookups (changesFor). `finding_targets`
// and the sightings are the entity pass's: a hostname counts only when a scan of the
// entity knows it, and what Sonar saw comes from the entity's own Sonar scan, never
// another entity's. `resolved_findings`, `triage_events` and the history tables are
// the writer's own; history.ts holds the history's transitions.

import { createHash } from "node:crypto";
import { changesFor } from "../../server/changes.ts";
import { type EntityScan, targetsOf } from "../../server/locate.ts";
import { accountIndex, sightingsOf, sonarIndexOf, type SonarIndex } from "../../server/sightings.ts";
import type { Evidence } from "../../shared/api.ts";
import { changeLine, personOf } from "../../shared/changes.ts";
import { DETECTORS } from "../../shared/detectors.ts";
import type { AdmitsView } from "../../shared/known-addresses.ts";
import { accountIdForEntity, PROVIDER_INFO } from "../../shared/providers.ts";
import { displayName } from "../../shared/scope.ts";
import { matchesSeen, sightingsLine } from "../../shared/sightings.ts";
import type { SlaDays } from "../../shared/triage.ts";
import type { StoredFinding } from "../../store/findings.ts";
import { dateOf, liveTriage, NOT_KEPT, NOT_SCANNED, skippedChecks, textOrNull, timestamp, timestampOr } from "./core.ts";
import { Keyed, tableDef } from "./inventory.ts";
import type { AccountInput, AccountProjector, EntityInput, EntityProjector, ProjectorSet, Row, TableOutput } from "./types.ts";

/**
 * An image's key in every image table: 16 hex characters of the SHA-256 of its stored result key
 * (`img:<registry>/<repository>@<digest>`), the same as imageKeyOf() in images.ts gives.
 */
export const imageKey = (resultKey: string): string => createHash("sha256").update(resultKey).digest("hex").slice(0, 16);

/**
 * A finding's triage columns as of `today`: the stored triage, the effective status and what follows from it. The
 * writer recomputes the same columns when only triage, the SLA days or the day changed.
 */
export function triageColumns(f: Pick<StoredFinding, "severity" | "firstSeen" | "triage">, today: string, sla: SlaDays): Row {
  const t = f.triage;
  const live = liveTriage(f, today, sla);
  return {
    triage_status: t?.status ?? null,
    status: live.status,
    settled: live.settled,
    is_open: !live.settled,
    owner: textOrNull(t?.owner),
    note: textOrNull(t?.note),
    due_date: dateOf(t?.dueDate),
    accept_until: dateOf(t?.acceptUntil),
    triaged_at: t ? timestamp(t.updatedAt) : null,
    triaged_by: textOrNull(t?.updatedBy),
    due: live.due,
    overdue: live.overdue,
  };
}

/** Who a finding's rule lets in, as admitsOf() in src/server/scope.ts reads it, with the entity's book. */
function admitsOf(input: AccountInput, f: StoredFinding): AdmitsView | null {
  const ranges = f.evidence?.admits;
  return Array.isArray(ranges) ? input.book.admits(ranges.filter((r): r is string => typeof r === "string")) : null;
}

const CONFIDENCE = new Set(["confirmed", "likely"]);

const byFingerprint = (a: { fingerprint: string }, b: { fingerprint: string }) => (a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0);

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

interface HistoryRecord {
  fingerprint: string;
  last_seen: string | null;
  reopen_count: number | null;
  reopened_at: string | null;
}

/** `findings` and `finding_ranges`: every finding of the latest done scan, with current triage and whom its rule lets in. */
const findings: AccountProjector = {
  group: "findings",
  tables: ["findings", "finding_ranges", "finding_detectors"],
  *project(input: AccountInput): Iterable<TableOutput> {
    const { scan } = input;
    if (!scan) {
      for (const table of this.tables) yield { table, rows: [], status: NOT_SCANNED };
      return;
    }
    // StoredFinding carries first_seen and whether it came back; the rest of its history is read beside it.
    const history = new Map(
      input.repo.store
        .all<HistoryRecord>(
          "SELECT f.fingerprint, h.last_seen, h.reopen_count, h.reopened_at FROM findings f JOIN finding_history h ON h.fingerprint = f.fingerprint WHERE f.scan_id = ?",
          scan.id,
        )
        .map((r) => [r.fingerprint, r]),
    );
    const rows: Row[] = [];
    const ranges: Row[] = [];
    const detectors = new Keyed("finding_detectors");
    for (const f of [...input.findings].sort(byFingerprint)) {
      const h = history.get(f.fingerprint);
      const reopenCount = Math.max(0, Math.trunc(Number(h?.reopen_count) || 0));
      const evidence = f.evidence && typeof f.evidence === "object" ? f.evidence : null;
      const admits = admitsOf(input, f);
      rows.push({
        fingerprint: f.fingerprint,
        scan_id: scan.id,
        check_id: f.checkId,
        reported_by: f.source,
        severity: f.severity,
        category: f.category,
        location: textOrNull(f.zone),
        resource: f.resource,
        title: f.title,
        detail: f.detail || "",
        link: textOrNull(f.link),
        confidence: f.confidence && CONFIDENCE.has(f.confidence) ? f.confidence : null,
        evidence,
        first_seen: timestamp(f.firstSeen),
        last_seen: timestamp(h?.last_seen),
        reopen_count: reopenCount,
        reopened: reopenCount > 0,
        reopened_at: timestamp(h?.reopened_at),
        // As the Overview's "new since the last scan": no previous done scan, nothing is new.
        is_new: input.previous !== null && !input.previous.has(f.fingerprint),
        ...triageColumns(f, input.today, input.settings.slaDays),
        lets_in: admits ? admits.labels : null,
      });
      for (const r of admits?.ranges ?? []) ranges.push({ fingerprint: f.fingerprint, cidr: r.range, labels: r.labels, whole: r.whole });
      for (const d of detectorsOf(evidence)) detectors.add({ fingerprint: f.fingerprint, ...d });
    }
    const skipped = skippedChecks(scan).size;
    yield {
      table: "findings",
      rows,
      ...(skipped ? { status: { state: "partial", reason: `${plural(skipped, "check was", "checks were")} skipped because data couldn't be read` } } : {}),
    };
    yield { table: "finding_ranges", rows: ranges };
    yield { table: "finding_detectors", rows: detectors.rows };
  },
};

const isDetector = (v: unknown): v is string => typeof v === "string" && Object.hasOwn(DETECTORS, v);
const words = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

/**
 * The detectors a finding's evidence names, as the finding view says them: those that report it too (alsoReported,
 * and Cloudflare Security Center's insight classes), and those that are on where it is and don't (notReported).
 */
export function detectorsOf(evidence: Evidence | null): { detector: string; reports: boolean; detail: string }[] {
  if (!evidence) return [];
  const out: { detector: string; reports: boolean; detail: string }[] = [];
  const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
  for (const a of list(evidence.alsoReported)) {
    const { by, what } = (a ?? {}) as { by?: unknown; what?: unknown };
    const detail = words(what);
    if (isDetector(by) && detail) out.push({ detector: by, reports: true, detail });
  }
  for (const c of list(evidence.securityCenter)) {
    const detail = words(c);
    if (detail) out.push({ detector: "security_center", reports: true, detail });
  }
  for (const n of list(evidence.notReported)) {
    const { by, where } = (n ?? {}) as { by?: unknown; where?: unknown };
    const detail = words(where);
    if (isDetector(by) && detail) out.push({ detector: by, reports: false, detail });
  }
  return out;
}

/** The platforms whose scans look up who last changed a resource (the table's filledBy). */
const LAST_CHANGE_FILLED: readonly string[] = tableDef("finding_last_change").filledBy ?? [];

/** The reason a scan's lookups left some resources for the next one. */
const waitingReason = (n: number) =>
  `${plural(n, "failing finding's resource wasn't", "failing findings' resources weren't")} looked up in this scan: the activity log is asked about a limited number each scan, and the rest wait for the next`;

/**
 * `finding_last_change`: who last changed each finding's resource, as the latest scan looked it up and the Findings page
 * joins it (changesFor). Only the account's own scan is read.
 */
const lastChange: AccountProjector = {
  group: "findings",
  tables: ["finding_last_change"],
  *project(input: AccountInput): Iterable<TableOutput> {
    const { scan } = input;
    if (!scan) {
      yield { table: "finding_last_change", rows: [], status: NOT_SCANNED };
      return;
    }
    // On a platform Keelson doesn't look this up on yet, the writer says so (filledBy).
    const filled = LAST_CHANGE_FILLED.includes(input.account.provider);
    const view = scan.snap.changes;
    if (!view) {
      yield { table: "finding_last_change", rows: [], ...(filled ? { status: NOT_KEPT } : {}) };
      return;
    }
    const join = changesFor(input.repo, input.account, scan);
    const rows: Row[] = [];
    for (const f of [...input.findings].sort(byFingerprint)) {
      const c = join?.(f);
      if (!c) continue;
      const l = c.last;
      rows.push({
        fingerprint: f.fingerprint,
        activity_log: c.log,
        log_days: c.days,
        looked_up_name: c.name,
        region: c.region,
        looked_up_at: timestampOr(c.lookedUpAt),
        complete: c.complete,
        history_link: textOrNull(c.history),
        event: textOrNull(l?.event),
        changed_at: timestamp(l?.at),
        identity_kind: l?.kind ?? null,
        user_name: textOrNull(l?.user),
        role_name: textOrNull(l?.role),
        session_name: textOrNull(l?.session),
        access_key_last4: textOrNull(l?.key),
        how: l?.how ?? null,
        via_service: textOrNull(l?.service),
        event_link: textOrNull(l?.link),
        person: l ? textOrNull(personOf(l)) : null,
        // As the findings CSV's lastChange cell (src/server/routes/exports.ts).
        summary: changeLine(c, (iso) => iso.slice(0, 10)),
      });
    }
    const waiting = Math.max(0, Math.trunc(Number(view.waiting) || 0));
    yield { table: "finding_last_change", rows, ...(waiting > 0 ? { status: { state: "partial", reason: waitingReason(waiting) } } : {}) };
  },
};

/** `finding_images`: the images an image finding names (evidence.image.images[].key), by their image key. */
const findingImages: AccountProjector = {
  group: "findings",
  tables: ["finding_images"],
  *project(input: AccountInput): Iterable<TableOutput> {
    if (!input.scan) {
      yield { table: "finding_images", rows: [], status: NOT_SCANNED };
      return;
    }
    const rows: Row[] = [];
    for (const f of [...input.findings].sort(byFingerprint)) {
      const images = (f.evidence?.image as { images?: unknown } | undefined)?.images;
      if (!Array.isArray(images)) continue;
      const keys = new Set<string>();
      for (const i of images) {
        const key = i && typeof i === "object" ? (i as { key?: unknown }).key : null;
        if (typeof key === "string" && key) keys.add(imageKey(key));
      }
      for (const image_key of [...keys].sort()) rows.push({ fingerprint: f.fingerprint, image_key });
    }
    yield { table: "finding_images", rows };
  },
};

/** What targetsOf reads of a finding, straight from the control store. */
interface TargetRecord {
  fingerprint: string;
  zone: string | null;
  resource: string;
  detail: string | null;
  evidence: string | null;
}

function evidenceOf(text: string | null): unknown {
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

/**
 * `finding_targets`, in the entity pass: the public addresses and known hostnames each finding of the entity's accounts
 * names, read against every latest scan of the entity, as "In your infrastructure" reads them. Never another entity's.
 */
const findingTargets: EntityProjector = {
  tables: ["finding_targets"],
  *project(input: EntityInput): Iterable<TableOutput & { accountId: string }> {
    // One list for the whole pass, so targetsOf indexes the entity's scans once.
    const scans: EntityScan[] = input.accounts.flatMap((a) => {
      const scan = input.scans.get(a.id);
      return scan ? [{ provider: a.provider, accountId: a.id, account: displayName(a), snap: scan.snap }] : [];
    });
    for (const a of input.accounts) {
      const scan = input.scans.get(a.id);
      if (!scan) {
        yield { accountId: a.id, table: "finding_targets", rows: [], status: NOT_SCANNED };
        continue;
      }
      const rows: Row[] = [];
      const records = input.repo.store.all<TargetRecord>(
        "SELECT fingerprint, zone, resource, detail, evidence FROM findings WHERE scan_id = ? ORDER BY fingerprint",
        scan.id,
      );
      for (const r of records) {
        const t = targetsOf({ zone: r.zone, resource: r.resource, detail: r.detail || "", evidence: evidenceOf(r.evidence) }, scans);
        for (const value of [...t.hostnames].sort()) rows.push({ fingerprint: r.fingerprint, target_kind: "hostname", value });
        for (const value of [...t.ips].sort()) rows.push({ fingerprint: r.fingerprint, target_kind: "ip", value });
      }
      yield { accountId: a.id, table: "finding_targets", rows };
    }
  },
};

/** What table_status records for the sightings when the entity has no Sonar account to read them from. */
export const NO_SONAR = { state: "unknown", reason: "Sonar doesn't watch this entity" } as const;
/** ...and when it has one that hasn't finished a scan yet: it watches the entity, it just hasn't looked. */
export const SONAR_NOT_SCANNED = { state: "unknown", reason: "Sonar hasn't scanned this entity yet" } as const;

/** What sightingsOf reads of a finding, straight from the control store. */
interface SightingRecord {
  fingerprint: string;
  check_id: string;
  title: string;
  zone: string | null;
  resource: string;
  detail: string | null;
  evidence: string | null;
}

/**
 * `finding_sightings` and `finding_sighting_addresses`, in the entity pass: what the entity's own Sonar scan saw on the
 * addresses each finding of its other accounts is about, joined as the Findings page joins it (src/server/sightings.ts).
 * The Sonar scan is the one the pass holds for the entity's own Sonar account, and sonarIndexOf refuses any other
 * account's scan, so another entity's Sonar is never read.
 */
const SIGHTING_TABLES = ["finding_sightings", "finding_sighting_addresses"] as const;
const findingSightings: EntityProjector = {
  tables: SIGHTING_TABLES,
  *project(input: EntityInput): Iterable<TableOutput & { accountId: string }> {
    const sonarId = accountIdForEntity(input.entity.id);
    const watched = input.accounts.some((a) => a.id === sonarId);
    const sonarScan = watched ? input.scans.get(sonarId) : undefined;
    const sonar: SonarIndex | null = sonarScan ? sonarIndexOf(sonarScan, input.entity.id) : null;
    const noSonar = watched && !sonarScan ? SONAR_NOT_SCANNED : NO_SONAR;
    for (const a of input.accounts) {
      if (PROVIDER_INFO[a.provider].perEntity) continue;
      const scan = input.scans.get(a.id);
      const none = (status: TableOutput["status"]) => SIGHTING_TABLES.map((table) => ({ accountId: a.id, table, rows: [], status }));
      if (!scan) {
        yield* none(NOT_SCANNED);
        continue;
      }
      if (!sonar) {
        yield* none(noSonar);
        continue;
      }
      const index = accountIndex(scan.snap);
      const sightings: Row[] = [];
      const addresses = new Keyed("finding_sighting_addresses");
      const records = input.repo.store.all<SightingRecord>(
        "SELECT fingerprint, check_id, title, zone, resource, detail, evidence FROM findings WHERE scan_id = ? ORDER BY fingerprint",
        scan.id,
      );
      for (const r of records) {
        const view = sightingsOf(
          {
            provider: a.provider,
            checkId: r.check_id,
            title: r.title,
            zone: r.zone,
            resource: r.resource,
            detail: r.detail || "",
            evidence: evidenceOf(r.evidence) as Evidence | null,
          },
          index,
          sonar,
        );
        if (!view) continue;
        sightings.push({
          fingerprint: r.fingerprint,
          asked_at: timestampOr(view.askedAt),
          about_ports: view.about,
          seen: matchesSeen(view, "yes") ? true : matchesSeen(view, "no") ? false : null,
          summary: sightingsLine(view),
        });
        for (const i of view.items)
          addresses.add({
            fingerprint: r.fingerprint,
            ip: i.ip,
            status: i.status,
            ports: i.ports.map((p) => ({ port: p.port, transport: p.transport, product: p.product })),
            shodan_via: i.via,
            shodan_last_seen: timestamp(i.lastSeen),
          });
      }
      yield { accountId: a.id, table: "finding_sightings", rows: sightings };
      yield { accountId: a.id, table: "finding_sighting_addresses", rows: addresses.rows };
    }
  },
};

export const projectors: ProjectorSet = {
  account: [findings, findingImages, lastChange],
  entity: [findingTargets, findingSightings],
};
