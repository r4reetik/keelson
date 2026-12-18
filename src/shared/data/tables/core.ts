// The catalog's core tables: entities, accounts, platforms, scans, coverage and
// what each account's latest scan read. Also the small builders every table file uses to
// write a column or a join, so the seven files read alike.

import { DETECTORS, type DetectorId, isPlatformDetector } from "../../detectors.ts";
import { PROVIDERS } from "../../providers.ts";
import { SEVERITIES } from "../../severity.ts";
import type { ColumnDef, JoinDef, LogicalType, TableDef } from "../types.ts";

/** What a column may add to its name, type, description and source. */
export type ColumnMore = Omit<Partial<ColumnDef>, "name" | "type" | "nullable" | "description" | "source">;

/** A column that always has a value. */
export const col = (name: string, type: LogicalType, description: string, source: string, more: ColumnMore = {}): ColumnDef => ({
  name,
  type,
  nullable: false,
  description,
  source,
  ...more,
});

/** A column that may be NULL. Its description says what NULL means. */
export const opt = (name: string, type: LogicalType, description: string, source: string, more: ColumnMore = {}): ColumnDef => ({
  name,
  type,
  nullable: true,
  description,
  source,
  ...more,
});

/** A join to a table of the same account: join on account_id too. */
export const sameAccount = (table: string, column: string): JoinDef => ({ table, column, account: "same" });
/** A join with no account to match: to a global table, or by value across the entity's accounts. */
export const anyAccount = (table: string, column: string): JoinDef => ({ table, column, account: "none" });
/** A join to a table of the account another column of this table names. */
export const inAccount = (table: string, column: string, accountColumn: string): JoinDef => ({ table, column, account: accountColumn });

// Columns many tables share, written once so they read and join the same everywhere.

/** A check's ID, which joins `checks`. */
export const checkId = (description: string, source: string, more: ColumnMore = {}): ColumnDef =>
  col("check_id", "text", description, source, { role: "check", joins: [anyAccount("checks", "check_id")], ...more });

/** A finding's fingerprint, which joins the account's `findings`. */
export const fingerprint = (description: string, source: string, more: ColumnMore = {}): ColumnDef =>
  col("fingerprint", "text", description, source, { role: "fingerprint", joins: [sameAccount("findings", "fingerprint")], ...more });

/** A severity as checks rate findings: critical to info. */
export const severity = (name: string, description: string, source: string, more: ColumnMore = {}, nullable = false): ColumnDef =>
  (nullable ? opt : col)(name, "text", description, source, { values: SEVERITIES, role: "severity", ...more });

/** A check category, which joins `categories`. */
export const category = (description: string, source: string): ColumnDef =>
  col("category", "text", description, source, { joins: [anyAccount("categories", "category")] });

/** A scan of the same account, which joins `scans`. */
export const scanId = (name: string, description: string, source: string, nullable = false, more: ColumnMore = {}): ColumnDef =>
  (nullable ? opt : col)(name, "integer", description, source, { joins: [sameAccount("scans", "scan_id")], ...more });

/**
 * Who reports a finding: "custom" for Keelson's own checks, then each of the platforms' detectors in DETECTORS' order.
 * zizmor is in DETECTORS but never a finding's source, so isPlatformDetector leaves it out.
 */
export const REPORTED_BY: readonly string[] = ["custom", ...(Object.keys(DETECTORS) as DetectorId[]).filter(isPlatformDetector)];

/** The values of a list, as a description that lists them starts: "a, b or c." */
export const listed = (values: readonly string[]): string => `${values.slice(0, -1).join(", ")} or ${values.at(-1)}.`;

/** `reported_by` of findings and checks: who reports it, one rule for both, joining `detectors`. */
export const reportedBy = (source: string): ColumnDef =>
  col(
    "reported_by",
    "text",
    `${listed(REPORTED_BY)} custom: one of Keelson's own checks, scored. Any other: the platform's detector that reported it (detectors.label names it), listed and triaged but never scored.`,
    source,
    { values: REPORTED_BY, joins: [anyAccount("detectors", "detector")] },
  );

/** Labels of whom some ranges let in, as the known addresses name them. */
export const letsIn = (description: string, source: string): ColumnDef => opt("lets_in", "json", description, source, { role: "labels", nullMeans: "none" });

/** The three columns of a range a rule or a resource lets in (`finding_ranges`, `resource_ranges`, and the others). */
export const rangeColumns = (source: string): ColumnDef[] => [
  col(
    "cidr",
    "cidr",
    "A range it lets in, canonical, as src/shared/cidr.ts writes it. Join known_addresses.cidr, or use range_contains(known.cidr, cidr).",
    source,
    {
      joins: [anyAccount("known_addresses", "cidr")],
    },
  ),
  col(
    "labels",
    "json",
    'Whose addresses they are: the built-in labels ("Internet", "Cloudflare", "Private", "Unknown", and the vendors\' published lists, such as "AWS" or "GitHub webhooks", as builtin_ranges and address_lists hold them), "Own NAT gateway", "Own CI runner", "Own egress address", "Own address" and "Own network" for the entity\'s own public addresses (own_addresses), and the tags of the known addresses the entity sees.',
    "computed: AddressBook(entity).admits(ranges).ranges[].labels",
    {
      role: "labels",
    },
  ),
  col(
    "whole",
    "boolean",
    "Every address in the range is in a known address or a built-in range, or is one of the entity's own. False when part of it is Unknown.",
    "computed: AddressBook(entity).admits(ranges).ranges[].whole",
  ),
];

const SCAN_TRIGGERS = ["schedule", "catch-up", "manual", "setup", "token", "images"] as const;

export const CORE_TABLES: readonly TableDef[] = [
  {
    name: "entities",
    group: "core",
    scope: "entity",
    description:
      "The entities the scope covers: who owns accounts (a company, a legal entity or a team). Its entity_id is the entity's ID, as scope keys name it (e:<id>).",
    columns: [
      col("name", "text", "The entity's name.", "ctl:entities.name"),
      col("include_in_all", "boolean", "Shown in All accounts.", "ctl:entities.include_in_all"),
      col("position", "integer", "Its place on the Accounts page, from 0.", "ctl:entities.position"),
      col("created_at", "timestamp", "When it was created in Keelson.", "ctl:entities.created_at"),
      severity(
        "alert_min_severity",
        "The least severe finding alerts are sent for. NULL when no alert channel is set.",
        "ctl:entities.notifications.minSeverity",
        { nullMeans: "none" },
        true,
      ),
      col(
        "slack_alerts",
        "boolean",
        "A Slack channel is set for alerts. Its URL is never stored.",
        "computed: entities.notifications.slackWebhookUrl is non-empty",
      ),
      col("webhook_alerts", "boolean", "A webhook is set for alerts. Its URL is never stored.", "computed: entities.notifications.webhookUrl is non-empty"),
    ],
    key: [],
    indexes: [],
    platforms: "all",
  },
  {
    name: "entity_domains",
    group: "core",
    scope: "entity",
    description: "The entity's own domains, which count as its internal email domains everywhere.",
    columns: [col("domain", "text", "One of the entity's own domains, lowercase.", "ctl:entities.org_domains[]")],
    key: ["domain"],
    indexes: [],
    narrow: true,
    platforms: "all",
  },
  {
    name: "accounts",
    group: "core",
    scope: "account",
    description: "One row per account the scope covers, with its latest done scan and its score as the Overview shows it.",
    columns: [
      col(
        "name",
        "text",
        "Its name at the platform. It can name a person: a personal Vercel account is named after its owner, and Cloudflare names a new account after its creator's email.",
        "ctl:accounts.name",
        { pii: true },
      ),
      opt("alias", "text", "The name people gave it in Keelson. NULL: none.", "ctl:accounts.alias", { nullMeans: "none" }),
      col(
        "display_name",
        "text",
        "The alias, else the name, as every page shows it. It can name a person, as the name can.",
        "computed: displayName(account)",
        {
          pii: true,
        },
      ),
      col("scheduled", "boolean", "Scanned every day.", "ctl:accounts.scheduled"),
      col("position", "integer", "Its place in its entity, from 0.", "ctl:accounts.position"),
      col("added_at", "timestamp", "When it was added to Keelson.", "ctl:accounts.added_at"),
      scanId("latest_scan_id", "Its latest done scan. NULL before the first.", "ctl:scans (ScanRepo.latest)", true, { nullMeans: "none" }),
      opt("latest_scan_at", "timestamp", "When that scan finished. NULL before the first scan.", "ctl:scans.finished_at", { nullMeans: "none" }),
      opt(
        "score",
        "real",
        "Its score from 0 to 100 with current triage, as the Overview shows it. NULL before the first scan, or when no category has evaluations.",
        "computed: computeScore(category_totals, findings with live triage), as scores() in src/server/scope.ts",
      ),
      opt(
        "scan_score",
        "real",
        "The score the latest done scan stored, from 0 to 100, with triage as it was then. NULL before the first scan.",
        "ctl:scans.score",
      ),
      opt(
        "detector_reported",
        "integer",
        "How many findings the platforms' own detectors reported in the latest done scan. NULL: no scan yet, a scan without that count, or no detector was read.",
        "snap:securityCenter.total",
      ),
      opt(
        "detector_listed",
        "integer",
        "How many of those the latest done scan lists as findings of their own. NULL: no scan yet, or a scan without that block; 0 when the block doesn't give the count.",
        "snap:securityCenter.imported",
      ),
      opt(
        "detector_confirmed",
        "integer",
        "How many of Keelson's own findings the platforms' detectors confirm in the latest done scan. NULL: no scan yet, or a scan without that block; 0 when the block doesn't give the count.",
        "snap:securityCenter.corroborated",
      ),
    ],
    key: [],
    indexes: [],
    platforms: "all",
  },
  {
    name: "account_categories",
    group: "core",
    scope: "account",
    description: "The latest done scan's check categories, each scored with current triage. A category's score is part of the account's.",
    columns: [
      category("The check category.", "ctl:scans.category_totals key"),
      col("weight", "real", "The severity weight of every evaluation in the category (SEVERITY_WEIGHT).", "ctl:scans.category_totals[category].total"),
      col("evaluated", "integer", "Evaluations in the category: resources its checks judged.", "ctl:scans.category_totals[category].evaluated"),
      col("failing_weight", "real", "The weight of its open findings from Keelson's own checks, with current triage.", "computed: as computeScore"),
      opt(
        "score",
        "real",
        "round(1000 × max(0, 1 − failing_weight / weight)) / 10, from 0 to 100. NULL when weight is 0.",
        "computed: from weight and failing_weight",
        {
          nullMeans: "none",
        },
      ),
    ],
    key: ["category"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "platforms",
    group: "core",
    scope: "global",
    description: "What Keelson says about each platform it connects to (PROVIDER_INFO), including Sonar as internet.",
    columns: [
      col("platform", "text", "Its ID, as accounts.platform says it.", "code:PROVIDERS", { values: PROVIDERS, role: "platform" }),
      col("label", "text", 'Its name for people ("Alibaba Cloud").', "code:PROVIDER_INFO.label"),
      col("category", "text", "Its group in Add accounts: cloud, edge, code, workspace or outside.", "code:PROVIDER_INFO.category", {
        values: ["cloud", "edge", "code", "workspace", "outside"],
      }),
      col("account_word", "text", 'What it calls an account: "account", "team", "project", "organization"…', "code:PROVIDER_INFO.account"),
      col("location_word", "text", 'What a finding\'s location is there: "zone", "region", "repository"…', "code:PROVIDER_INFO.resource"),
      col("credential_word", "text", 'What its credential is called: "API token", "access key"…', "code:PROVIDER_INFO.credential"),
      col("console_name", "text", "What its dashboard is called.", "code:PROVIDER_INFO.dashboard"),
      col("self_hosted", "boolean", "People host it themselves (Gitea, GitLab).", "code:PROVIDER_INFO.selfHosted"),
      col("per_entity", "boolean", "One account per entity (Sonar).", "code:PROVIDER_INFO.perEntity"),
    ],
    key: ["platform"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "scans",
    group: "core",
    scope: "account",
    description:
      "Every finished scan Keelson keeps, done or failed: those in the retention period (retentionDays), each account's latest, and the done scans the finding history reads: the last one before its window, which it starts from, and with a period of 90 days or fewer one that finished on the period's first day. A running scan isn't a row until it finishes.",
    columns: [
      col("scan_id", "integer", "The scan's ID in Keelson.", "ctl:scans.id"),
      col("started_at", "timestamp", "When it started.", "ctl:scans.started_at"),
      opt("finished_at", "timestamp", "When it finished. NULL: not recorded.", "ctl:scans.finished_at"),
      col(
        "trigger",
        "text",
        "What started it: schedule, catch-up, manual, setup, token (a credential was added or replaced) or images (the background read images a scan had no time for).",
        "ctl:scans.trigger",
        { values: SCAN_TRIGGERS },
      ),
      col("status", "text", "done or failed.", "ctl:scans.status", { values: ["done", "failed"] }),
      opt("score", "real", "The score it stored, from 0 to 100, with triage as it was then (accounts.scan_score). NULL for a failed scan.", "ctl:scans.score", {
        nullMeans: "none",
      }),
      ...SEVERITIES.map((s) =>
        opt(s, "integer", `Its unsettled ${s} findings, as stored. NULL for a failed scan.`, `ctl:scans.counts.${s}`, { nullMeans: "none" }),
      ),
      opt("api_calls", "integer", "Requests it sent to the platform. NULL: not recorded.", "ctl:scans.api_calls"),
      opt(
        "error",
        "text",
        "Why a failed scan failed, as the Scans page shows it. A platform's refusal can name the identity Keelson signs in as, which can be a person's IAM user. NULL: it didn't fail.",
        "ctl:scans.error",
        { nullMeans: "none", pii: true },
      ),
      col("latest", "boolean", "It is the account's latest done scan.", "computed: the account's latest done scan"),
    ],
    key: ["scan_id"],
    indexes: [["started_at"]],
    platforms: "all",
    history: true,
  },
  {
    name: "scan_categories",
    group: "core",
    scope: "account",
    description: "The category totals of every done scan Keelson keeps, for trends.",
    columns: [
      scanId("scan_id", "The scan.", "ctl:scans.id"),
      category("The check category.", "ctl:scans.category_totals key"),
      col("weight", "real", "As account_categories.weight, for this scan.", "ctl:scans.category_totals[category].total"),
      col("evaluated", "integer", "Evaluations in the category in this scan.", "ctl:scans.category_totals[category].evaluated"),
    ],
    key: ["scan_id", "category"],
    indexes: [],
    narrow: true,
    platforms: "all",
    history: true,
  },
  {
    name: "coverage",
    group: "core",
    scope: "account",
    description: "The latest done scan's data sources: what was read and what wasn't. A check whose data couldn't be read is skipped, never passed.",
    columns: [
      scanId("scan_id", "The scan it is from: the account's latest done scan.", "computed: the projected scan"),
      col("data_source", "text", 'The source\'s key ("zoneSettings", "iamUsers"); its label when it has no key.', "snap:coverage[].key", {
        joins: [anyAccount("check_sources", "data_source")],
      }),
      col("label", "text", "The source as the Data coverage table names it.", "snap:coverage[].label"),
      col("ok", "boolean", "It was read.", "snap:coverage[].ok"),
      opt("http_status", "integer", "The HTTP status that refused it. NULL: it was read, or it failed without one.", "snap:coverage[].status", {
        nullMeans: "none",
      }),
      opt(
        "message",
        "text",
        "What went wrong, as Keelson words it. A platform's refusal, kept in it, can name the identity Keelson signs in as, which can be a person's IAM user or IAM Identity Center session. NULL: nothing did.",
        "snap:coverage[].message",
        { nullMeans: "none", pii: true },
      ),
      opt("permission", "text", "What grants it, in the platform's terms. NULL: the scan didn't name one.", "snap:coverage[].permission", {
        nullMeans: "none",
      }),
    ],
    key: ["data_source"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "coverage_skipped_checks",
    group: "core",
    scope: "account",
    description: "The checks the latest done scan skipped, by the data source that couldn't be read.",
    columns: [
      col("data_source", "text", "The source that couldn't be read.", "snap:coverage[].key", { joins: [sameAccount("coverage", "data_source")] }),
      checkId("A check that didn't run because the source couldn't be read.", "snap:coverage[].skippedChecks[]"),
    ],
    key: ["data_source", "check_id"],
    indexes: [],
    narrow: true,
    platforms: "all",
  },
  {
    name: "check_stats",
    group: "core",
    scope: "account",
    description:
      "The latest done scan's evaluations per check. A check whose reported_by isn't custom (a platform's detector) has no rows: summarize() keeps its results out of the score and out of the scan's check totals, so join it from checks with a LEFT JOIN and read no row as not scored, not as never run.",
    columns: [
      scanId("scan_id", "The scan they are from: the account's latest done scan.", "computed: the projected scan"),
      checkId("The check.", "snap:checks key"),
      col("evaluated", "integer", "Resources the check judged.", "snap:checks[check_id].evaluated"),
      col("failed", "integer", "Resources that failed it.", "snap:checks[check_id].failed"),
    ],
    key: ["check_id"],
    indexes: [],
    platforms: "all",
  },
  {
    name: "table_status",
    group: "core",
    scope: "account",
    description:
      "Whether each table that applies to the account's platform was read in full for it: read, partial or unknown. A count over a table with unknown accounts doesn't count what wasn't read.",
    columns: [
      col("table_name", "text", "A logical table name, as this page lists them.", "computed: the tables that apply to the platform"),
      col("state", "text", "read, partial or unknown.", "computed: the table's coverage keys and what each projector in src/data/project reports", {
        values: ["read", "partial", "unknown"],
      }),
      opt(
        "reason",
        "text",
        'Why it isn\'t read, in Keelson\'s words ("Not scanned yet", "Couldn\'t read: Load balancers", "3 regions refused the credential"). NULL when it was read.',
        "computed: the table's coverage keys and what each projector in src/data/project reports",
        { nullMeans: "none" },
      ),
      scanId("scan_id", "The scan the rows are from. NULL before the first scan.", "computed: the projected scan", true, { nullMeans: "none" }),
      opt("read_at", "timestamp", "When that scan finished. NULL before the first scan.", "computed: the projected scan's finished_at", { nullMeans: "none" }),
    ],
    key: ["table_name"],
    indexes: [],
    platforms: "all",
  },
];
