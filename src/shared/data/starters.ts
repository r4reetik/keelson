// The built-in dashboards: examples every user sees, served as `builtin:<slug>`
// and copied to make one's own. They use only SQL both backends read the same way and
// the portable helpers (helpers.ts), leave out `info` wherever the Overview does, count "open"
// with `is_open`, and select every column they sort by. Each stays small: an example to
// copy, not a page. test/data-starters.test.ts runs every widget on both backends.

import type { DashboardDefinition, Widget } from "./dashboard.ts";

export interface StarterDashboard {
  /** builtin:<slug> in the API. */
  slug: string;
  title: string;
  description: string;
  definition: DashboardDefinition;
}

const sql = (...lines: string[]): string => lines.join("\n");
const dashboard = (widgets: Widget[]): DashboardDefinition => ({ format: 1, params: [], widgets });

/** Not scanned in two days: the same test the entities starter and the coverage starter use. */
const NOT_SCANNED_LATELY = "(a.latest_scan_at IS NULL OR utc_day(a.latest_scan_at) < days_ago(2))";

export const STARTERS: readonly StarterDashboard[] = [
  {
    slug: "posture",
    title: "Posture",
    description: "Scores, open findings by severity and category, and critical and high findings over the last 90 days.",
    definition: dashboard([
      {
        id: "scores",
        kind: "bar",
        title: "Score by account",
        x: 0,
        y: 0,
        w: 6,
        h: 4,
        options: { horizontal: true },
        sql: sql("SELECT a.display_name AS account, a.score", "FROM accounts a", "WHERE a.score IS NOT NULL", "ORDER BY a.score, account"),
      },
      {
        id: "by-severity",
        kind: "donut",
        title: "Open findings by severity",
        x: 6,
        y: 0,
        w: 6,
        h: 4,
        sql: sql(
          "SELECT f.severity, count(*) AS findings, severity_rank(f.severity) AS severity_order",
          "FROM findings f",
          "WHERE f.is_open AND f.severity <> 'info'",
          "GROUP BY f.severity",
          "ORDER BY severity_order DESC",
        ),
      },
      {
        id: "trend",
        kind: "line",
        title: "Critical and high findings over time",
        x: 0,
        y: 4,
        w: 12,
        h: 4,
        // Each account's standing scan for the day (account_days carries the last scan forward), on days every account
        // in view had one, as the Overview's trend counts: a skipped scan doesn't dip the line, and a new account
        // doesn't make it jump.
        sql: sql(
          "WITH full_days AS (",
          "  SELECT day FROM account_days",
          "  GROUP BY day",
          "  HAVING count(*) = (SELECT count(*) FROM accounts WHERE latest_scan_id IS NOT NULL)",
          ")",
          "SELECT f.day, f.severity, sum(f.open_findings) AS findings",
          "FROM finding_daily f",
          "JOIN full_days d ON d.day = f.day",
          "WHERE f.severity IN ('critical', 'high') AND f.day >= days_ago(90)",
          "GROUP BY f.day, f.severity",
          "ORDER BY f.day, f.severity",
        ),
      },
      {
        id: "by-category",
        kind: "bar",
        title: "Open findings by category and platform",
        x: 0,
        y: 8,
        w: 12,
        h: 5,
        options: { stacked: true, horizontal: true },
        sql: sql(
          "SELECT f.category, f.platform, count(*) AS findings",
          "FROM findings f",
          "WHERE f.is_open AND f.severity <> 'info'",
          "GROUP BY f.category, f.platform",
          "ORDER BY f.category, f.platform",
        ),
      },
    ]),
  },
  {
    slug: "exposure",
    title: "Internet exposure",
    description:
      "What the internet reaches: the attack paths into it, workloads running exploited vulnerabilities, open findings on what anyone can reach, rules open to unnamed ranges, and sign-ins a direct request skips.",
    definition: dashboard([
      {
        id: "public-resources",
        kind: "number",
        title: "Internet-facing resources",
        x: 0,
        y: 0,
        w: 4,
        h: 2,
        sql: sql("SELECT count(*) AS resources", "FROM resources r", "WHERE r.internet_facing"),
      },
      {
        id: "public-workloads",
        kind: "number",
        title: "Internet-facing workloads",
        x: 4,
        y: 0,
        w: 4,
        h: 2,
        sql: sql("SELECT count(*) AS workloads", "FROM workloads w", "WHERE w.internet_facing"),
      },
      {
        id: "things-reached",
        kind: "number",
        title: "Things the internet reaches",
        x: 8,
        y: 0,
        w: 4,
        h: 2,
        sql: sql("SELECT count(*) AS things", "FROM thing_reach t", "WHERE t.verdict = 'internet'"),
      },
      {
        id: "attack-paths",
        kind: "table",
        title: "Attack paths, worst first",
        x: 0,
        y: 2,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT p.rating, t.name AS thing, p.title, p.route, w.check_id, w.title AS way_in, severity_rank(p.rating) AS rating_order",
          "FROM attack_paths p",
          "JOIN thing_reach t ON t.account_id = p.account_id AND t.thing_key = p.thing_key",
          "LEFT JOIN attack_path_ways_in w ON w.account_id = p.account_id AND w.thing_key = p.thing_key",
          "ORDER BY rating_order DESC, thing, way_in",
        ),
      },
      {
        id: "exploited-workloads",
        kind: "table",
        title: "Internet-facing workloads running an image with a known exploited vulnerability",
        x: 0,
        y: 6,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT DISTINCT w.name AS workload, w.kind, h.hostname, v.vuln_id, i.image_repository",
          "FROM workloads w",
          "JOIN workload_containers c ON c.account_id = w.account_id AND c.workload_key = w.workload_key",
          "JOIN images i ON i.account_id = c.image_account_id AND i.image_key = c.image_key AND i.entity_id = w.entity_id",
          "JOIN image_vulnerabilities v ON v.account_id = i.account_id AND v.image_key = i.image_key",
          "LEFT JOIN workload_hosts h ON h.account_id = w.account_id AND h.workload_key = w.workload_key",
          "WHERE w.internet_facing AND v.kev",
          "ORDER BY w.name, h.hostname",
        ),
      },
      {
        id: "public-findings",
        kind: "table",
        title: "Open findings on what the internet reaches",
        x: 0,
        y: 10,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT r.platform, r.kind, r.name AS resource, r.location, f.severity, f.title, severity_rank(f.severity) AS severity_order",
          "FROM resources r",
          "JOIN thing_reach t ON t.account_id = r.account_id AND t.resource_key = r.resource_key",
          "JOIN resource_findings rf ON rf.account_id = r.account_id AND rf.resource_key = r.resource_key",
          "JOIN findings f ON f.account_id = rf.account_id AND f.fingerprint = rf.fingerprint",
          "WHERE t.verdict = 'internet' AND f.is_open AND f.severity <> 'info'",
          "ORDER BY severity_order DESC, resource, f.title",
        ),
      },
      {
        id: "unnamed-ranges",
        kind: "table",
        title: "Rules that let in public ranges nobody named",
        x: 0,
        y: 14,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT r.platform, r.kind, r.name AS resource, r.location, rr.cidr",
          "FROM resources r",
          "JOIN resource_ranges rr ON rr.account_id = r.account_id AND rr.resource_key = r.resource_key",
          "WHERE has_item(rr.labels, 'Unknown')",
          "ORDER BY r.platform, resource, rr.cidr",
        ),
      },
      {
        id: "skipped-sign-in",
        kind: "table",
        title: "Hostnames whose targets can be reached directly, skipping a load balancer's sign-in",
        x: 0,
        y: 18,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT t.hostname, t.rule, t.target, t.public_ip, t.target_port",
          "FROM surface_host_targets t",
          "WHERE t.authenticates AND t.direct",
          "ORDER BY t.hostname, t.target",
        ),
      },
    ]),
  },
  {
    slug: "supply-chain",
    title: "Supply chain",
    description: "Exploited vulnerabilities in both code and images, the repositories behind vulnerable images in use, and vulnerable packages by ecosystem.",
    definition: dashboard([
      {
        id: "by-ecosystem",
        kind: "bar",
        title: "Vulnerable packages by ecosystem",
        x: 0,
        y: 0,
        w: 12,
        h: 4,
        options: { stacked: true },
        sql: sql(
          "SELECT d.ecosystem, COALESCE(d.worst_severity, 'unknown') AS severity, count(DISTINCT d.package_key) AS packages",
          "FROM dependencies d",
          "WHERE d.vulns > 0",
          "GROUP BY d.ecosystem, COALESCE(d.worst_severity, 'unknown')",
          "ORDER BY d.ecosystem, severity",
        ),
      },
      {
        id: "code-and-images",
        kind: "table",
        title: "Packages with a known exploited vulnerability in both code and images",
        x: 0,
        y: 4,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT DISTINCT d.ecosystem, d.name AS package, dv.cve, d.repository, i.image_repository",
          "FROM dependency_vulnerabilities dv",
          "JOIN dependencies d ON d.account_id = dv.account_id AND d.repository = dv.repository AND d.package_key = dv.package_key",
          "JOIN image_vulnerabilities iv ON iv.entity_id = dv.entity_id AND iv.cve = dv.cve AND iv.ecosystem = d.ecosystem AND iv.package_name = d.name",
          "JOIN images i ON i.account_id = iv.account_id AND i.image_key = iv.image_key",
          "WHERE dv.kev AND iv.kev",
          "ORDER BY d.ecosystem, package, dv.cve, d.repository, i.image_repository",
        ),
      },
      {
        id: "builders",
        kind: "table",
        title: "Repositories that build images in use with fixable critical vulnerabilities",
        x: 0,
        y: 8,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT r.platform, r.name AS repository, i.image_repository, i.use, i.fixable_critical",
          "FROM images i",
          "JOIN image_builders b ON b.account_id = i.account_id AND b.image_key = i.image_key",
          "JOIN repositories r ON r.account_id = b.builder_account_id AND r.name = b.builder_repository AND r.entity_id = b.entity_id",
          "WHERE i.use <> 'stored' AND i.fixable_critical > 0",
          "ORDER BY i.fixable_critical DESC, repository, i.image_repository",
        ),
      },
    ]),
  },
  {
    slug: "triage",
    title: "Triage",
    description: "Overdue findings and who owns them, open findings by status, and what changed in triage over the last 30 days.",
    definition: dashboard([
      {
        id: "overdue",
        kind: "number",
        title: "Overdue findings",
        x: 0,
        y: 0,
        w: 3,
        h: 2,
        sql: sql("SELECT count(*) AS findings", "FROM findings f", "WHERE f.overdue"),
      },
      {
        id: "by-owner",
        kind: "bar",
        title: "Overdue findings by owner",
        x: 0,
        y: 2,
        w: 6,
        h: 4,
        options: { horizontal: true },
        sql: sql(
          "SELECT COALESCE(f.owner, 'No owner') AS owner, count(*) AS findings",
          "FROM findings f",
          "WHERE f.overdue",
          "GROUP BY COALESCE(f.owner, 'No owner')",
          "ORDER BY findings DESC, owner",
        ),
      },
      {
        id: "by-status",
        kind: "donut",
        title: "Open findings by status",
        x: 6,
        y: 2,
        w: 6,
        h: 4,
        sql: sql(
          "SELECT f.status, count(*) AS findings",
          "FROM findings f",
          "WHERE f.is_open AND f.severity <> 'info'",
          "GROUP BY f.status",
          "ORDER BY f.status",
        ),
      },
      {
        id: "changes",
        kind: "bar",
        title: "Triage changes in the last 30 days, by field",
        x: 0,
        y: 6,
        w: 12,
        h: 4,
        options: { stacked: true },
        sql: sql(
          "SELECT utc_day(e.happened_at) AS day, e.field, count(*) AS changes",
          "FROM triage_events e",
          "WHERE utc_day(e.happened_at) >= days_ago(30)",
          "GROUP BY utc_day(e.happened_at), e.field",
          "ORDER BY day, e.field",
        ),
      },
    ]),
  },
  {
    slug: "coverage",
    title: "Coverage",
    description:
      "Accounts that haven't been scanned lately, data sources the latest scans couldn't read, and the tables that are partial or unknown because of them.",
    definition: dashboard([
      {
        id: "stale",
        kind: "number",
        title: "Scheduled accounts without a scan in two days",
        x: 0,
        y: 0,
        w: 4,
        h: 2,
        // Only scheduled accounts: the others are scanned when someone asks. The note says when the daily scan is off.
        sql: sql(
          "SELECT",
          `  (SELECT count(*) FROM accounts a WHERE a.scheduled AND ${NOT_SCANNED_LATELY}) AS accounts,`,
          "  (SELECT CASE WHEN s.schedule_enabled THEN NULL ELSE 'The daily scan is turned off in Settings.' END FROM settings s) AS note",
        ),
      },
      {
        id: "stale-list",
        kind: "table",
        title: "Which ones",
        x: 4,
        y: 0,
        w: 8,
        h: 3,
        sql: sql(
          "SELECT a.display_name AS account, a.platform, a.latest_scan_at",
          "FROM accounts a",
          `WHERE a.scheduled AND ${NOT_SCANNED_LATELY}`,
          "ORDER BY a.latest_scan_at NULLS FIRST, account",
        ),
      },
      {
        id: "unread-sources",
        kind: "table",
        title: "Data sources the latest scans couldn't read",
        x: 0,
        y: 3,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT a.display_name AS account, c.platform, c.label, c.http_status, c.message",
          "FROM coverage c",
          "JOIN accounts a ON a.account_id = c.account_id",
          "WHERE NOT c.ok",
          "ORDER BY account, c.label",
        ),
      },
      {
        id: "tables",
        kind: "table",
        title: "Tables that are partial or unknown, by account",
        x: 0,
        y: 7,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT a.display_name AS account, t.platform, t.table_name, t.state, t.reason",
          "FROM table_status t",
          "JOIN accounts a ON a.account_id = t.account_id",
          "WHERE t.state <> 'read'",
          "ORDER BY account, t.table_name",
        ),
      },
    ]),
  },
  {
    slug: "entities",
    title: "Entities side by side",
    description:
      "For an agency comparing its clients: each entity's open critical and high findings, mean score, overdue findings and accounts not scanned lately.",
    definition: dashboard([
      {
        id: "critical-high",
        kind: "bar",
        title: "Open critical and high findings by entity",
        x: 0,
        y: 0,
        w: 12,
        h: 4,
        options: { horizontal: true },
        sql: sql(
          "SELECT e.name AS entity, count(f.fingerprint) AS critical_and_high",
          "FROM entities e",
          "LEFT JOIN findings f ON f.entity_id = e.entity_id AND f.is_open AND f.severity IN ('critical', 'high')",
          "GROUP BY e.entity_id, e.name",
          "ORDER BY entity",
        ),
      },
      // "Accounts behind" would be the natural column, but whether an account's latest scan is in the SQL data yet is the plane's to say
      // (DataStatus.behind, from memory) and no table holds it, so this counts accounts not scanned in two days, as the
      // description says.
      {
        id: "side-by-side",
        kind: "table",
        title: "Entities side by side",
        x: 0,
        y: 4,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT e.name AS entity,",
          "  (SELECT count(*) FROM findings f WHERE f.entity_id = e.entity_id AND f.is_open AND f.severity IN ('critical', 'high')) AS critical_and_high,",
          "  (SELECT avg(a.score) FROM accounts a WHERE a.entity_id = e.entity_id) AS mean_score,",
          "  (SELECT count(*) FROM findings f WHERE f.entity_id = e.entity_id AND f.overdue) AS overdue,",
          `  (SELECT count(*) FROM accounts a WHERE a.entity_id = e.entity_id AND ${NOT_SCANNED_LATELY}) AS not_scanned_lately`,
          "FROM entities e",
          "ORDER BY entity",
        ),
      },
    ]),
  },
];

/** The starter a builtin:<slug> ID names, or null. */
export function starterOf(id: string): StarterDashboard | null {
  if (!id.startsWith("builtin:")) return null;
  const slug = id.slice("builtin:".length);
  return STARTERS.find((s) => s.slug === slug) ?? null;
}
