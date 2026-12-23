// The projectors of the tables for checks, compliance, known addresses and settings: pure functions from
// what the control store holds to rows of those tables, which the writer writes
// through its sink. src/data/project/index.ts puts every module's set together.
//
// All of them are global projectors. Checks, the detectors, categories, the compliance
// frameworks, the vendors' address lists and the built-in ranges come from code; overrides,
// settings and the vendors' ranges as last read from the control store's Repo.
// The known addresses are entity tables that are also global: each row carries
// its standard `entity_id`, NULL for an entry for every entity, for the writer to
// place it by.

import { checksOf, FRAMEWORKS, TOPICS, topicsOf } from "../../compliance/index.ts";
import { CATEGORIES, CHECKS, SC_CLASSES } from "../../providers/catalog.ts";
import { FOOTHOLD_CHECKS } from "../../shared/attack.ts";
import { parseCidr } from "../../shared/cidr.ts";
import { FRAMEWORK_IDS, TOPIC_IDS } from "../../shared/compliance.ts";
import { DETECTORS, type DetectorId, sourceLabel } from "../../shared/detectors.ts";
import { BUILT_IN_LABELS } from "../../shared/known-addresses.ts";
import { listStatus, PUBLIC_LISTS } from "../../shared/public-ranges.ts";
import { isSeverity, SEVERITIES, type Severity } from "../../shared/severity.ts";
import { textOrNull, timestampOr } from "./core.ts";
import type { GlobalProjector, ProjectorSet, Row, TableOutput } from "./types.ts";

/**
 * A Security Center insight class has no severity of its own: each insight brings one. The checks table needs one, so
 * a class takes the severity an insight gets when Cloudflare names none (securityCenterFindings).
 */
const SECURITY_CENTER_SEVERITY: Severity = "medium";

/** The kind of way in a check's open findings are on attack paths; null when they never are. */
const wayIn = (id: string): string | null => (Object.hasOwn(FOOTHOLD_CHECKS, id) ? FOOTHOLD_CHECKS[id] : null);

/** `checks` and `check_sources`: the catalog with the instance's overrides from the Checks page, as /api/checks lists it. */
const checks: GlobalProjector = {
  tables: ["checks", "check_sources"],
  *project({ overrides }): Iterable<TableOutput> {
    const severityOf = (id: string): Severity | null => {
      const s = overrides.severity[id];
      return isSeverity(s) ? s : null;
    };
    const rows: Row[] = [];
    const sources: Row[] = [];
    for (const d of CHECKS) {
      const override = severityOf(d.id);
      rows.push({
        check_id: d.id,
        platform: d.provider,
        reported_by: d.reportedBy ?? "custom",
        category: d.category,
        severity: d.severity,
        severity_override: override,
        effective_severity: override ?? d.severity,
        disabled: overrides.disabled.has(d.id),
        title: d.title,
        why: textOrNull(d.why),
        fix: textOrNull(d.fix),
        docs: textOrNull(d.docs),
        way_in: wayIn(d.id),
        spans: [...(d.spans ?? [])],
      });
      for (const source of new Set(d.requires ?? [])) sources.push({ check_id: d.id, data_source: source });
    }
    // Security Center insight classes are Cloudflare's, imported as findings with "SC:<class>" check IDs.
    for (const [cls, meta] of Object.entries(SC_CLASSES)) {
      const id = `SC:${cls}`;
      const override = severityOf(id);
      rows.push({
        check_id: id,
        platform: "cloudflare",
        reported_by: "security_center",
        category: meta.category,
        severity: SECURITY_CENTER_SEVERITY,
        severity_override: override,
        effective_severity: override ?? SECURITY_CENTER_SEVERITY,
        disabled: overrides.disabled.has(id),
        title: meta.title,
        why: null,
        fix: null,
        docs: null,
        way_in: null,
        spans: [],
      });
    }
    yield { table: "checks", rows };
    yield { table: "check_sources", rows: sources };
  },
};

/** `detectors`: who reports findings, Keelson's own checks first, then DETECTORS in order, zizmor included. */
const detectors: GlobalProjector = {
  tables: ["detectors"],
  *project(): Iterable<TableOutput> {
    const rows: Row[] = [{ detector: "custom", label: sourceLabel("custom"), platform: null, kind: "keelson" }];
    for (const id of Object.keys(DETECTORS) as DetectorId[]) {
      const d = DETECTORS[id];
      const platform = "provider" in d ? d.provider : null;
      rows.push({ detector: id, label: sourceLabel(id), platform, kind: platform ? "platform" : "tool" });
    }
    yield { table: "detectors", rows };
  },
};

/** `categories`: the check categories in the Overview's order. */
const categories: GlobalProjector = {
  tables: ["categories"],
  *project(): Iterable<TableOutput> {
    yield { table: "categories", rows: CATEGORIES.map((category, position) => ({ category, position })) };
  },
};

/**
 * The compliance frameworks, their controls in the standard's order, the topics, and every check behind each control.
 * A control is in scope when some check speaks to it: what /api/compliance reports as anything but out of scope.
 */
const compliance: GlobalProjector = {
  tables: ["compliance_frameworks", "compliance_controls", "compliance_topics", "topic_checks", "control_checks"],
  *project(): Iterable<TableOutput> {
    const frameworks: Row[] = [];
    const controls: Row[] = [];
    const controlChecks: Row[] = [];
    for (const id of FRAMEWORK_IDS) {
      const { info, controls: defs } = FRAMEWORKS[id];
      frameworks.push({
        framework_id: id,
        name: info.name,
        short_name: info.short,
        version: info.version,
        publisher: info.publisher,
        url: info.url,
      });
      defs.forEach((c, position) => {
        controls.push({
          framework_id: id,
          control_id: c.id,
          title: c.title,
          control_group: c.group,
          position,
          in_scope: checksOf(c).length > 0,
          refs: textOrNull(c.refs),
          note: textOrNull(c.note),
          by_configuration: c.configuration === true || (checksOf(c).length > 0 && !c.evidence),
          evidence: textOrNull(c.evidence),
        });
        // A check reached through two of the control's topics is one row: the key doesn't hold the topic, so the first names it.
        const seen = new Set<string>();
        const add = (checkId: string, via: "topic" | "check", topicId: string | null) => {
          const k = `${checkId}\u0000${via}`;
          if (seen.has(k)) return;
          seen.add(k);
          controlChecks.push({ framework_id: id, control_id: c.id, check_id: checkId, via, topic_id: topicId });
        };
        for (const t of topicsOf(c)) for (const checkId of TOPICS[t].checks) add(checkId, "topic", t);
        for (const checkId of c.checks ?? []) add(checkId, "check", null);
      });
    }
    yield { table: "compliance_frameworks", rows: frameworks };
    yield { table: "compliance_controls", rows: controls };
    yield {
      table: "compliance_topics",
      rows: TOPIC_IDS.map((t) => ({ topic_id: t, label: TOPICS[t].label, about: TOPICS[t].about })),
    };
    yield {
      table: "topic_checks",
      rows: TOPIC_IDS.flatMap((t) => [...new Set(TOPICS[t].checks)].map((checkId) => ({ topic_id: t, check_id: checkId }))),
    };
    yield { table: "control_checks", rows: controlChecks };
  },
};

/**
 * `known_addresses` and `known_address_tags`: every entry, each row with the entity it applies to (`entity_id`, NULL
 * for every entity). The writer gives each scope the entries for every entity and its own entities', so no
 * entity reads another's.
 */
const knownAddresses: GlobalProjector = {
  tables: ["known_addresses", "known_address_tags"],
  *project({ repo }): Iterable<TableOutput> {
    const rows: Row[] = [];
    const tags: Row[] = [];
    for (const e of [...repo.addresses.list()].sort((a, b) => a.id - b.id)) {
      // Stored canonical; an entry this version can't read names no range, as the address book skips it.
      const cidr = parseCidr(e.cidr);
      if (!cidr) continue;
      const list = [...new Set(e.tags.filter((t) => typeof t === "string" && t.length > 0))];
      rows.push({
        entity_id: e.entityId,
        address_id: e.id,
        cidr: cidr.text,
        tags: list,
        note: textOrNull(e.note),
        updated_at: timestampOr(e.updatedAt),
        updated_by: textOrNull(e.updatedBy),
      });
      for (const tag of list) tags.push({ entity_id: e.entityId, address_id: e.id, tag });
    }
    yield { table: "known_addresses", rows };
    yield { table: "known_address_tags", rows: tags };
  },
};

/** `address_lists`: the vendors' published lists, as the Known addresses page lists them (without how each read went). */
const addressLists: GlobalProjector = {
  tables: ["address_lists"],
  *project(): Iterable<TableOutput> {
    yield {
      table: "address_lists",
      rows: PUBLIC_LISTS.map((l) => ({
        list_id: l.id,
        label: l.label,
        list_group: l.group,
        parent_list_id: l.parent ?? null,
        description: l.description,
        docs: l.docs,
        // The page's own rule for where a list is read from; its counts and dates describe Keelson's downloads, not a list.
        source_hosts: listStatus(l.id, { count: 0, updatedAt: null, error: null }).hosts,
      })),
    };
  },
};

/**
 * `builtin_ranges`: the ranges behind the built-in labels, then each vendor's list as Keelson last read it (none before
 * it has been). Unknown has none: it is what nothing else covers.
 */
const builtinRanges: GlobalProjector = {
  tables: ["builtin_ranges"],
  *project({ repo }): Iterable<TableOutput> {
    const rows: Row[] = [];
    const add = (label: string, ranges: readonly string[], listId: string | null) => {
      const seen = new Set<string>();
      for (const r of ranges) {
        const cidr = parseCidr(r);
        if (!cidr || seen.has(cidr.text)) continue;
        seen.add(cidr.text);
        rows.push({ label, cidr: cidr.text, list_id: listId });
      }
    };
    for (const b of BUILT_IN_LABELS) add(b.label, b.ranges, null);
    for (const l of PUBLIC_LISTS) add(l.label, repo.addresses.publishedRanges(l.id), l.id);
    yield { table: "builtin_ranges", rows };
  },
};

const twoDigits = (n: number) => String(Math.trunc(n)).padStart(2, "0");

/** `sla_days` and `settings`: the readable settings, and the day the date-dependent columns are for. */
const settings: GlobalProjector = {
  tables: ["sla_days", "settings"],
  *project({ settings: s, today }): Iterable<TableOutput> {
    const sla = s.slaDays as Partial<Record<Severity, number>>;
    yield {
      table: "sla_days",
      rows: SEVERITIES.map((severity) => {
        const days = sla[severity];
        return { severity, days: typeof days === "number" && Number.isFinite(days) ? Math.trunc(days) : null };
      }),
    };
    yield {
      table: "settings",
      rows: [
        {
          retention_days: Math.trunc(s.retentionDays),
          schedule_enabled: !!s.schedule.enabled,
          schedule_time_utc: `${twoDigits(s.schedule.hourUtc)}:${twoDigits(s.schedule.minuteUtc)}`,
          takeover_probes: !!s.probes.takeover,
          update_checks: !!s.updates.check,
          base_url: textOrNull(s.baseUrl),
          today,
        },
      ],
    };
  },
};

export const projectors: ProjectorSet = {
  global: [checks, detectors, categories, compliance, knownAddresses, addressLists, builtinRanges, settings],
};
