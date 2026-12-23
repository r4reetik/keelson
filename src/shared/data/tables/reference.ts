// The catalog's reference tables: what Keelson knows besides scans. Checks with the
// instance's overrides, who reports findings, categories, the compliance frameworks and how
// their controls map to checks, the known addresses people named, the vendors' address lists,
// the built-in ranges, SLA days and the readable settings. All global except the known
// addresses, which belong to an entity or to every one.

import { FOOTHOLD_KINDS } from "../../attack.ts";
import { DETECTORS } from "../../detectors.ts";
import { FRAMEWORK_IDS } from "../../compliance.ts";
import { PROVIDERS } from "../../providers.ts";
import { PUBLIC_LIST_GROUPS, type PublicListGroup, PUBLIC_LISTS } from "../../public-ranges.ts";
import { SEVERITIES } from "../../severity.ts";
import type { TableDef } from "../types.ts";
import { anyAccount, checkId, col, listed, opt, reportedBy, severity } from "./core.ts";

/** The labels builtin_ranges holds: the three Keelson knows, then every vendor's list in PUBLIC_LISTS' order. */
const BUILT_IN_RANGE_LABELS: readonly string[] = ["Internet", "Cloudflare", "Private", ...PUBLIC_LISTS.map((l) => l.label)];

/** Every row of detectors: Keelson's own checks, then DETECTORS in order, zizmor included. */
const DETECTOR_IDS: readonly string[] = ["custom", ...Object.keys(DETECTORS)];

const LIST_GROUPS = Object.keys(PUBLIC_LIST_GROUPS) as PublicListGroup[];

export const REFERENCE_TABLES: readonly TableDef[] = [
  {
    name: "checks",
    group: "reference",
    scope: "global",
    description: "Every check in the catalog, plus Security Center insight classes, with the instance's overrides from the Checks page.",
    columns: [
      col("check_id", "text", "The check's ID; SC:<class> for a Security Center insight class.", "code:CHECKS[].id; SC:<class> for SC_CLASSES", {
        role: "check",
      }),
      col("platform", "text", "The platform it judges. cloudflare for Security Center classes.", "code:CheckDef.provider", {
        values: PROVIDERS,
        role: "platform",
        joins: [anyAccount("platforms", "platform")],
      }),
      reportedBy("code:CheckDef.reportedBy; Security Center insights are security_center"),
      col("category", "text", "Its category.", "code:CheckDef.category", { joins: [anyAccount("categories", "category")] }),
      severity("severity", "The catalog's severity.", "code:CheckDef.severity"),
      severity("severity_override", "The severity set on the Checks page. NULL: none.", "ctl:check_overrides.severity", { nullMeans: "none" }, true),
      severity("effective_severity", "severity_override, else severity.", "computed: severity_override, else severity"),
      col("disabled", "boolean", "Turned off on the Checks page.", "ctl:check_overrides.disabled"),
      col("title", "text", "What it checks, in a line.", "code:CheckDef.title"),
      opt("why", "text", "Why it matters. NULL for Security Center classes.", "code:CheckDef.why", { nullMeans: "none" }),
      opt("fix", "text", "How to fix a finding. NULL for Security Center classes.", "code:CheckDef.fix", { nullMeans: "none" }),
      opt("docs", "text", "A link to the platform's documentation. NULL: none.", "code:CheckDef.docs", { nullMeans: "none" }),
      opt(
        "way_in",
        "text",
        "exploited, vulnerable, remote, api, credential or metadata. The kind of way in this check's open findings are on attack paths (FOOTHOLD_CHECKS), as the Attack paths page names it. NULL: its findings are never a way in.",
        "code:FOOTHOLD_CHECKS",
        { values: FOOTHOLD_KINDS, nullMeans: "none" },
      ),
      col("spans", "json", "The platforms a check that compares platforms spans, in order. [] for a check on one platform.", "code:CheckDef.spans", {
        role: "spans",
      }),
    ],
    key: ["check_id"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "check_sources",
    group: "reference",
    scope: "global",
    description: "The data sources each check reads. A check is skipped when one of them couldn't be read: join coverage.data_source.",
    columns: [
      checkId("The check.", "code:CHECKS[].id"),
      col("data_source", "text", "A source it reads, as coverage.data_source names it.", "code:CheckDef.requires[]"),
    ],
    key: ["check_id", "data_source"],
    indexes: [],
    narrow: true,
    platforms: "all",
  },
  {
    name: "detectors",
    group: "reference",
    scope: "global",
    description:
      "Who reports findings: Keelson's own checks (custom), the platforms' own detectors whose findings Keelson reads, and the tools Keelson runs that confirm its findings (zizmor). findings.reported_by and checks.reported_by join it.",
    columns: [
      col("detector", "text", "Its ID, as reported_by names it: custom, or a detector's ID.", "code:DETECTORS key; custom for Keelson's own checks", {
        values: DETECTOR_IDS,
      }),
      col("label", "text", 'Its name, as the Findings page\'s "Reported by" shows it ("Amazon GuardDuty").', "code:sourceLabel()"),
      opt("platform", "text", "The platform whose detector it is. NULL: Keelson's own checks, or a tool Keelson runs.", "code:DETECTORS[].provider", {
        values: PROVIDERS,
        role: "platform",
        joins: [anyAccount("platforms", "platform")],
      }),
      col(
        "kind",
        "text",
        "keelson, platform or tool. keelson: Keelson's own checks; platform: a platform's own detector, whose findings are listed but never scored; tool: a scanner Keelson runs, never a finding's source.",
        "code:DETECTORS[].provider or .tool",
        { values: ["keelson", "platform", "tool"] },
      ),
    ],
    key: ["detector"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "categories",
    group: "reference",
    scope: "global",
    description: "The check categories, in the order the Overview shows them.",
    columns: [
      col("category", "text", "The category.", "code:CATEGORIES"),
      col("position", "integer", "Its order on the Overview, from 0.", "code:index in CATEGORIES"),
    ],
    key: ["category"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "compliance_frameworks",
    group: "reference",
    scope: "global",
    description: "The compliance frameworks Keelson's checks give an indication for.",
    columns: [
      col("framework_id", "text", "Its ID, such as iso27001 or pci-dss.", "code:FrameworkInfo.id", { values: FRAMEWORK_IDS }),
      col("name", "text", "Its full name.", "code:FrameworkInfo.name"),
      col("short_name", "text", "Its short name.", "code:FrameworkInfo.short"),
      col("version", "text", "The version Keelson maps.", "code:FrameworkInfo.version"),
      col("publisher", "text", "Who publishes it.", "code:FrameworkInfo.publisher"),
      col("url", "text", "Where it is published.", "code:FrameworkInfo.url"),
    ],
    key: ["framework_id"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "compliance_controls",
    group: "reference",
    scope: "global",
    description: "Every control of each framework, in the standard's order, with the parts Keelson's checks can speak to.",
    columns: [
      col("framework_id", "text", "The framework.", "code:FRAMEWORKS key", { joins: [anyAccount("compliance_frameworks", "framework_id")] }),
      col(
        "control_id",
        "text",
        'The control\'s number in its framework: "8.20" for ISO/IEC 27001\'s Annex A, "1.2" for PCI DSS. Frameworks share some numbers, so match framework_id too.',
        "code:ControlDef.id",
      ),
      col("title", "text", "The standard's short title.", "code:ControlDef.title"),
      col("control_group", "text", "The group of controls it is in.", "code:ControlDef.group"),
      col("position", "integer", "Its order in the standard, from 0.", "code:index in the framework"),
      col("in_scope", "boolean", "Some check of Keelson's speaks to it.", "computed: it has topics or checks"),
      col(
        "by_configuration",
        "boolean",
        "Its main point is configuration that Keelson's checks judge, so the Compliance page can call it compliant when they hold. Any evidence is still to show.",
        "computed: ControlDef.configuration, or checks and no evidence",
      ),
      opt("refs", "text", "The parts of the control Keelson's checks speak to. NULL: none named.", "code:ControlDef.refs", { nullMeans: "none" }),
      opt("note", "text", "How to read its checks, or what a control without any is about. NULL: none.", "code:ControlDef.note", { nullMeans: "none" }),
      opt(
        "evidence",
        "text",
        "What has to be shown outside Keelson for the whole control, in Keelson's words. NULL: its checks cover all of it.",
        "code:ControlDef.evidence",
        {
          nullMeans: "none",
        },
      ),
    ],
    key: ["framework_id", "control_id"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "compliance_topics",
    group: "reference",
    scope: "global",
    description: "The security topics checks and controls are mapped through.",
    columns: [
      col("topic_id", "text", "The topic's ID.", "code:TOPICS key"),
      col("label", "text", "Its name.", "code:Topic.label"),
      col("about", "text", "What it covers.", "code:Topic.about"),
    ],
    key: ["topic_id"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "topic_checks",
    group: "reference",
    scope: "global",
    description: "The checks behind each topic.",
    columns: [
      col("topic_id", "text", "The topic.", "code:TOPICS key", { joins: [anyAccount("compliance_topics", "topic_id")] }),
      checkId("A check behind it.", "code:Topic.checks[]"),
    ],
    key: ["topic_id", "check_id"],
    indexes: [],
    narrow: true,
    platforms: "all",
  },
  {
    name: "control_checks",
    group: "reference",
    scope: "global",
    description:
      "Every check behind each control, through its topics or named on its own. It says which controls a finding bears on, never whether a control passes: a control passes only when every check behind it that applies has run with nothing open, which the Compliance page decides. Don't count passing or failing controls from it.",
    columns: [
      col("framework_id", "text", "The framework.", "code:FRAMEWORKS key", { joins: [anyAccount("compliance_frameworks", "framework_id")] }),
      col("control_id", "text", "The control, within its framework.", "code:ControlDef.id", { joins: [anyAccount("compliance_controls", "control_id")] }),
      checkId("A check behind it.", "code:ControlDef.checks[], or a topic's checks"),
      col("via", "text", "topic or check: through one of its topics, or named on its own.", "computed: where the check came from", {
        values: ["topic", "check"],
      }),
      opt("topic_id", "text", "The topic, for via = 'topic'. NULL for a check named on its own.", "code:ControlDef.topics[]", {
        nullMeans: "none",
        joins: [anyAccount("compliance_topics", "topic_id")],
      }),
    ],
    key: ["framework_id", "control_id", "check_id", "via"],
    indexes: [["check_id"]],
    narrow: true,
    platforms: "all",
  },
  {
    name: "known_addresses",
    group: "reference",
    scope: "entity",
    alsoGlobal: true,
    description:
      "The known addresses this scope sees: the entries for every entity (entity_id NULL), and those of the scope's entities. A tag names whose addresses they are, never that they are safe.",
    columns: [
      col("address_id", "integer", "The entry's ID in Keelson.", "ctl:known_addresses.id"),
      col("cidr", "cidr", "Canonical; a single address is /32 or /128.", "ctl:known_addresses.cidr"),
      col("tags", "json", "Its tags, as a list.", "ctl:known_addresses.tags", { role: "labels" }),
      opt("note", "text", "The note people wrote. NULL: none.", "ctl:known_addresses.note", { pii: true, nullMeans: "none" }),
      col("updated_at", "timestamp", "When it last changed.", "ctl:known_addresses.updated_at"),
      opt("updated_by", "text", "The username of who last changed it. NULL: nobody was signed in.", "ctl:known_addresses.updated_by", {
        pii: true,
        nullMeans: "none",
      }),
    ],
    key: ["address_id"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "known_address_tags",
    group: "reference",
    scope: "entity",
    alsoGlobal: true,
    description: "Every tag of every known address this scope sees, one per row.",
    columns: [
      col("address_id", "integer", "The entry.", "ctl:known_addresses.id", { joins: [anyAccount("known_addresses", "address_id")] }),
      col("tag", "text", "One of its tags.", "ctl:known_addresses.tags[]"),
    ],
    key: ["address_id", "tag"],
    indexes: [["tag"]],
    narrow: true,
    platforms: "all",
  },
  {
    name: "address_lists",
    group: "reference",
    scope: "global",
    description:
      "The address lists vendors publish about themselves, which Keelson reads from each vendor's own files and labels ranges with, as the Known addresses page lists them. Their ranges are in builtin_ranges.",
    columns: [
      col("list_id", "text", 'The list\'s ID ("aws", "github-hooks").', "code:PUBLIC_LISTS[].id"),
      col("label", "text", 'The label findings and pages carry for its ranges ("AWS", "GitHub webhooks").', "code:PUBLIC_LISTS[].label"),
      col("list_group", "text", `${listed(LIST_GROUPS)} Where the Known addresses page groups it.`, "code:PUBLIC_LISTS[].group", { values: LIST_GROUPS }),
      opt(
        "parent_list_id",
        "text",
        "The list every range of this one is inside (CloudFront's is inside AWS's). NULL: not inside another list.",
        "code:PUBLIC_LISTS[].parent",
        { nullMeans: "none", joins: [anyAccount("address_lists", "list_id")] },
      ),
      col("description", "text", "What its ranges are, in Keelson's words.", "code:PUBLIC_LISTS[].description"),
      col("docs", "text", "The vendor's page that says what the list is.", "code:PUBLIC_LISTS[].docs"),
      col("source_hosts", "json", "The hosts of the vendor's own files it is read from, as a list.", "code:listStatus().hosts"),
    ],
    key: ["list_id"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "builtin_ranges",
    group: "reference",
    scope: "global",
    description:
      "The ranges behind the built-in labels: the internet, Cloudflare's, private ranges, and each vendor's published list as Keelson last read it (empty until it has been). Public ranges in no known address and no built-in range are Unknown. A range can have a row under a list and another under its parent (CloudFront's under AWS's, Googlebot's under Google's), so a join on cidr alone counts it twice. The label finding_ranges and resource_ranges carry is the narrowest list that holds the range, or the parent when the range spans both.",
    columns: [
      col("label", "text", listed(BUILT_IN_RANGE_LABELS), "code:BUILT_IN_LABELS, PUBLIC_LISTS[].label", { values: BUILT_IN_RANGE_LABELS }),
      col("cidr", "cidr", "One of its ranges, canonical.", "code:BUILT_IN_LABELS[].ranges, CLOUDFLARE_RANGES, PRIVATE_RANGES; a vendor's list as last read"),
      opt("list_id", "text", "The vendor's list it is from. NULL: Internet, Cloudflare or Private.", "code:PUBLIC_LISTS[].id", {
        nullMeans: "none",
        joins: [anyAccount("address_lists", "list_id")],
      }),
    ],
    key: ["label", "cidr"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "sla_days",
    group: "reference",
    scope: "global",
    description: "How many days a finding of each severity may stay open before it is overdue, as Settings has them.",
    columns: [
      col("severity", "text", "The severity.", "code:SEVERITIES", { values: SEVERITIES, role: "severity" }),
      opt("days", "integer", "Days a finding may stay open before it is overdue. NULL: no SLA for this severity.", "ctl:settings.slaDays", {
        nullMeans: "none",
      }),
    ],
    key: ["severity"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "settings",
    group: "reference",
    scope: "global",
    description: "One row: the settings anyone signed in can read, and the UTC day the date-dependent columns were computed for.",
    columns: [
      col(
        "retention_days",
        "integer",
        "Days scans are kept. Each account's latest scan, and the done scans the finding history reads (the last one before its window, and with a period of 90 days or fewer one that finished on the period's first day), are kept even when older than that.",
        "ctl:settings.retentionDays",
      ),
      col("schedule_enabled", "boolean", "Scans run every day.", "ctl:settings.schedule.enabled"),
      col("schedule_time_utc", "text", "When the daily scans start, as HH:MM in UTC.", "ctl:settings.schedule.hourUtc and minuteUtc"),
      col("takeover_probes", "boolean", "Takeover probes are on.", "ctl:settings.probes.takeover"),
      col("update_checks", "boolean", "Keelson checks for newer releases.", "ctl:settings.updates.check"),
      opt("base_url", "text", "The address people open Keelson at, as set in Settings. NULL: not set.", "ctl:settings.baseUrl", { nullMeans: "none" }),
      col(
        "today",
        "date",
        "The UTC date the date-dependent columns (findings.status, settled, is_open, overdue) were last computed for.",
        "computed: the writer's day",
      ),
    ],
    key: ["today"],
    indexes: [],
    platforms: "all",
  },
];
