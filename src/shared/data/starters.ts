// The built-in dashboards: examples every user sees, served as `builtin:<slug>`
// and copied to make one's own. They use only SQL both backends read the same way and
// the portable helpers (helpers.ts), leave out `info` wherever the Overview does, count "open"
// with `is_open`, and select every column they sort by. Each opens with a row of numbers,
// as the Overview does, and stays small: an example to copy, not a page.
// test/data-starters.test.ts runs every widget on both backends.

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

/** The numbers a dashboard opens with, side by side. A column called note is the line under the number, and href where it leads. */
const numbers = (...tiles: { id: string; title: string; sql: string }[]): Widget[] =>
  tiles.map((t, i) => ({ id: t.id, kind: "number", title: t.title, x: (12 / tiles.length) * i, y: 0, w: 12 / tiles.length, h: 2, sql: t.sql }));

/** Not scanned in two days: the same test the entities starter and the coverage starter use. */
const NOT_SCANNED_LATELY = "(a.latest_scan_at IS NULL OR utc_day(a.latest_scan_at) < days_ago(2))";

export const STARTERS: readonly StarterDashboard[] = [
  {
    slug: "posture",
    title: "Posture",
    description: "Scores, open findings by severity and category, and critical and high findings over the last 90 days.",
    definition: dashboard([
      // The Overview's own numbers: test/data-parity.test.ts checks that they stay the same.
      ...numbers(
        {
          id: "score",
          title: "Mean score",
          sql: sql(
            "SELECT avg(a.score) AS score,",
            "  CASE count(*) WHEN 1 THEN '1 account' ELSE count(*) || ' accounts' END AS note",
            "FROM accounts a",
            "WHERE a.score IS NOT NULL",
          ),
        },
        {
          id: "critical-high",
          title: "Critical and high",
          sql: sql(
            "SELECT count(*) AS findings,",
            "  count(CASE WHEN f.severity = 'critical' THEN 1 END) || ' critical, ' || count(CASE WHEN f.severity = 'high' THEN 1 END) || ' high' AS note,",
            "  '/findings?severity=critical,high' AS href",
            "FROM findings f",
            "WHERE f.is_open AND f.severity IN ('critical', 'high')",
          ),
        },
        {
          id: "overdue",
          title: "Overdue",
          sql: sql(
            "SELECT count(*) AS findings, 'Past their due date or SLA' AS note, '/findings?status=overdue' AS href",
            "FROM findings f",
            "WHERE f.overdue",
          ),
        },
        {
          id: "unowned",
          title: "Without an owner",
          sql: sql(
            "SELECT count(*) AS findings, 'Critical and high findings' AS note, '/findings?status=unowned&severity=critical,high' AS href",
            "FROM findings f",
            "WHERE f.is_open AND f.severity IN ('critical', 'high') AND f.owner IS NULL",
          ),
        },
      ),
      {
        id: "scores",
        kind: "bar",
        title: "Score by account",
        x: 0,
        y: 2,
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
        y: 2,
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
        y: 6,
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
        y: 10,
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
      ...numbers(
        {
          id: "attack-path-count",
          title: "Attack paths",
          sql: sql(
            "SELECT count(*) AS paths,",
            "  count(CASE WHEN p.rating IN ('critical', 'high') THEN 1 END) || ' critical or high' AS note,",
            "  '/attack-paths' AS href",
            "FROM attack_paths p",
          ),
        },
        {
          id: "things-reached",
          title: "Reached from the internet",
          sql: sql("SELECT count(*) AS things, 'Everything on the map' AS note, '/map' AS href", "FROM thing_reach t", "WHERE t.verdict = 'internet'"),
        },
        {
          id: "public-resources",
          title: "Internet-facing resources",
          sql: sql("SELECT count(*) AS resources, 'Cloud resources' AS note, '/resources' AS href", "FROM resources r", "WHERE r.internet_facing"),
        },
        {
          id: "public-workloads",
          title: "Internet-facing workloads",
          sql: sql("SELECT count(*) AS workloads, 'Services, functions and containers' AS note", "FROM workloads w", "WHERE w.internet_facing"),
        },
      ),
      {
        id: "attack-paths",
        kind: "table",
        title: "Attack paths, worst first",
        x: 0,
        y: 2,
        w: 12,
        h: 5,
        sql: sql(
          "SELECT p.rating, p.title AS attack_path, p.route,",
          "  (SELECT count(*) FROM attack_path_ways_in w WHERE w.account_id = p.account_id AND w.thing_key = p.thing_key) AS ways_in,",
          "  severity_rank(p.rating) AS rating_order",
          "FROM attack_paths p",
          "ORDER BY rating_order DESC, attack_path, p.route",
        ),
      },
      {
        id: "exploited-workloads",
        kind: "table",
        title: "Internet-facing workloads running an image with a known exploited vulnerability",
        x: 0,
        y: 7,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT DISTINCT w.name AS workload, w.kind, h.hostname, v.vuln_id AS vulnerability, i.image_repository",
          "FROM workloads w",
          "JOIN workload_containers c ON c.account_id = w.account_id AND c.workload_key = w.workload_key",
          "JOIN images i ON i.account_id = c.image_account_id AND i.image_key = c.image_key AND i.entity_id = w.entity_id",
          "JOIN image_vulnerabilities v ON v.account_id = i.account_id AND v.image_key = i.image_key",
          "LEFT JOIN workload_hosts h ON h.account_id = w.account_id AND h.workload_key = w.workload_key",
          "WHERE w.internet_facing AND v.kev",
          "ORDER BY workload, h.hostname, vulnerability, i.image_repository",
        ),
      },
      {
        id: "public-findings",
        kind: "table",
        title: "Open findings on what the internet reaches",
        x: 0,
        y: 11,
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
        y: 15,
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
        y: 19,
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
      ...numbers(
        {
          id: "vulnerable-packages",
          title: "Vulnerable packages",
          sql: sql(
            "SELECT count(DISTINCT d.package_key) AS packages, 'In your repositories' AS note, '/dependencies' AS href",
            "FROM dependencies d",
            "WHERE d.vulns > 0",
          ),
        },
        {
          id: "exploited-in-code",
          title: "Exploited in code",
          sql: sql(
            "SELECT count(DISTINCT COALESCE(dv.cve, dv.vuln_id)) AS vulnerabilities, 'Known exploited vulnerabilities' AS note",
            "FROM dependency_vulnerabilities dv",
            "WHERE dv.kev",
          ),
        },
        {
          id: "exploited-in-images",
          title: "Exploited in images in use",
          sql: sql(
            "SELECT count(DISTINCT COALESCE(iv.cve, iv.vuln_id)) AS vulnerabilities, 'Known exploited vulnerabilities' AS note",
            "FROM image_vulnerabilities iv",
            "JOIN images i ON i.account_id = iv.account_id AND i.image_key = iv.image_key",
            "WHERE iv.kev AND i.use <> 'stored'",
          ),
        },
        {
          id: "images-past-support",
          title: "Images past support",
          sql: sql(
            "SELECT count(*) AS images, 'In use, with no more fixes coming' AS note, '/images' AS href",
            "FROM images i",
            "WHERE i.os_eol AND i.use <> 'stored'",
          ),
        },
      ),
      {
        id: "by-ecosystem",
        kind: "bar",
        title: "Vulnerable packages by ecosystem",
        x: 0,
        y: 2,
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
        y: 6,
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
        y: 10,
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
      ...numbers(
        {
          id: "overdue",
          title: "Overdue",
          sql: sql(
            "SELECT count(*) AS findings, 'Past their due date or SLA' AS note, '/findings?status=overdue' AS href",
            "FROM findings f",
            "WHERE f.overdue",
          ),
        },
        {
          id: "unowned",
          title: "Without an owner",
          sql: sql(
            "SELECT count(*) AS findings, 'Critical and high findings' AS note, '/findings?status=unowned&severity=critical,high' AS href",
            "FROM findings f",
            "WHERE f.is_open AND f.severity IN ('critical', 'high') AND f.owner IS NULL",
          ),
        },
        {
          id: "in-progress",
          title: "In progress",
          sql: sql(
            "SELECT count(*) AS findings, 'Someone is working on them' AS note, '/findings?status=in_progress' AS href",
            "FROM findings f",
            "WHERE f.status = 'in_progress'",
          ),
        },
        {
          id: "accepted",
          title: "Accepted risk",
          sql: sql(
            "SELECT count(*) AS findings, 'Not fixed, by decision' AS note, '/findings?status=accepted' AS href",
            "FROM findings f",
            "WHERE f.status = 'accepted'",
          ),
        },
      ),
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
      ...numbers(
        // Only scheduled accounts: the others are scanned when someone asks. The note says when the daily scan is off.
        {
          id: "stale",
          title: "Not scanned in two days",
          sql: sql(
            "SELECT",
            `  (SELECT count(*) FROM accounts a WHERE a.scheduled AND ${NOT_SCANNED_LATELY}) AS accounts,`,
            "  (SELECT CASE WHEN s.schedule_enabled THEN 'Accounts on the daily scan' ELSE 'The daily scan is turned off in Settings.' END FROM settings s) AS note",
          ),
        },
        {
          id: "unread-count",
          title: "Data sources not read",
          sql: sql("SELECT count(*) AS data_sources, 'By the latest scan of each account' AS note", "FROM coverage c", "WHERE NOT c.ok"),
        },
        {
          id: "limited-accounts",
          title: "Accounts with something missing",
          sql: sql(
            "SELECT count(DISTINCT t.account_id) AS accounts, 'At least one table is partial or unknown' AS note",
            "FROM table_status t",
            "WHERE t.state <> 'read'",
          ),
        },
      ),
      {
        id: "stale-list",
        kind: "table",
        title: "Scheduled accounts without a scan in two days",
        x: 0,
        y: 2,
        w: 12,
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
        y: 5,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT a.display_name AS account, c.platform, c.label AS data_source, c.message AS why",
          "FROM coverage c",
          "JOIN accounts a ON a.account_id = c.account_id",
          "WHERE NOT c.ok",
          "ORDER BY account, data_source, why",
        ),
      },
      {
        id: "tables",
        kind: "table",
        title: "Tables that are partial or unknown, by account",
        x: 0,
        y: 9,
        w: 12,
        h: 4,
        sql: sql(
          "SELECT a.display_name AS account, t.platform, t.table_name, t.state, t.reason AS why",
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
