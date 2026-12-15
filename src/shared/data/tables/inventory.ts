// The catalog's inventory tables: each platform's own inventory as its pages list
// it. Resources of the clouds and Google Workspace with the ranges they let in, the
// findings that name them, the identity they run as and the groups that guard them, what
// the clouds read inside their servers, AWS's regions, Cloudflare's zones and audit log, Vercel's
// projects, repositories, Workspace's users and groups, and what other platforms' checks
// recognise an account by.

import { RESOURCE_GROUPS } from "../../api.ts";
import { DATA_KINDS, MOST_DATA_NAMES } from "../../attack.ts";
import { MAX_HOST_VULNS } from "../../hosts.ts";
import { VULN_SEVERITIES } from "../../images.ts";
import type { TableDef } from "../types.ts";
import { anyAccount, col, fingerprint, letsIn, listed, opt, rangeColumns, sameAccount } from "./core.ts";

/** Platforms whose scans keep resource rows. */
const RESOURCE_PLATFORMS = ["aws", "alibaba", "gcp", "googleworkspace"] as const;
/**
 * The clouds Keelson is to read what a resource runs as, what guards it and what is inside its servers on. Only AWS fills
 * those tables today (filledBy); the others are marked "Keelson doesn't read this on … yet".
 */
const CLOUD_PLATFORMS = ["aws", "alibaba", "gcp"] as const;
/** Platforms that host code. */
export const CODE_PLATFORMS = ["github", "gitlab", "gitea"] as const;

const ON_OFF = ["on", "off", "n/a"] as const;

/** The coverage keys behind resource rows, on every platform that keeps them. */
const RESOURCE_COVERAGE = [
  // AWS
  "instances",
  "loadBalancers",
  "databases",
  "s3Buckets",
  "functions",
  "ecs",
  "eks",
  "cloudfront",
  "apiDomains",
  "securityGroups",
  "vpcs",
  "iamUsers",
  "iamDetails",
  "networkInterfaces",
  "dynamodb",
  "elasticache",
  "redshift",
  "opensearch",
  // Alibaba Cloud, beside the keys AWS shares
  "redis",
  "mongodb",
  "ossBuckets",
  "clusters",
  "ramUsers",
  "ramRoles",
  "cdn",
  "dns",
  // Google Cloud
  "buckets",
  "sql",
  "run",
  "gke",
  "firewalls",
  "bigquery",
  // Google Workspace
  "domains",
  "groups",
  "users",
  "orgUnits",
  // What stands in front of a resource (since 2026-12-08), which its exposure and ranges are narrowed by
  "apiGateway",
  "networkAcls",
  "cloudFirewall",
  "firewallPolicies",
];

/** The coverage keys behind what a server's inside was read from: the instances, Inspector, Systems Manager, Grype and CISA's list. */
const SERVER_COVERAGE = ["regions", "instances", "inspector", "ssmInventory", "grype", "kev"];

/** A server, as servers.server_key names it in the same account. */
const serverKey = (description: string) =>
  col("server_key", "text", description, "computed: <location>|<resource_id>", { joins: [sameAccount("servers", "server_key")] });

/** Where the servers tables come from, and what they leave out. */
const SERVERS_NOTE = "Only servers with a public address are published; other servers' vulnerabilities are in their findings' evidence (AEC-016, AEC-017).";

/** A resource, as resources.resource_key names it. `pii` where the table's rows can be IAM or Google Workspace users,
 *  whose key holds their name or email; tables of ranges, identities and guards never hold a user. */
const resourceKey = (description: string, o: { pii?: boolean } = {}) =>
  col("resource_key", "text", description, "computed: <location>|<kind>|<resource_id>", {
    joins: [sameAccount("resources", "resource_key")],
    ...(o.pii ? { pii: true } : {}),
  });

export const INVENTORY_TABLES: readonly TableDef[] = [
  {
    name: "resources",
    group: "inventory",
    scope: "account",
    description:
      "Each AWS, Alibaba Cloud, Google Cloud and Google Workspace account's resource rows, as the Resources page lists them: what each is, how the internet reaches it, the ranges it lets in and a few facts.",
    columns: [
      col(
        "resource_key",
        "text",
        "<location>|<kind>|<resource_id>, unique in the account. A later duplicate gets #2, #3. It holds resource_id, so it names a person where the row is a user: an IAM user by name, a Google Workspace user by email.",
        "computed: <location>|<kind>|<resource_id>",
        { pii: true },
      ),
      col("kind", "text", 'The platform\'s own word: "EC2 instance", "OSS bucket", "Cloud Run service".', "snap:resources.rows[].kind"),
      col("resource_group", "text", "Compute, Networking, Storage, Databases, Identity or Edge.", "snap:resources.rows[].group", { values: RESOURCE_GROUPS }),
      col("resource_id", "text", "The ID its findings name it by. For Google Workspace users, their email.", "snap:resources.rows[].id", { pii: true }),
      col("name", "text", "Its name. For Google Workspace users, their email.", "snap:resources.rows[].name", { pii: true }),
      col("location", "text", 'Its region ("Global" for global services), or an organizational unit for Google Workspace.', "snap:resources.rows[].region"),
      opt(
        "exposure",
        "text",
        'How the internet reaches it, in the Resources page\'s words ("Public address 203.0.113.7"). When a network ACL, a route table, Cloud Firewall or a firewall policy keeps the internet out anyway, it says so after ", but …". NULL: as far as the scan read, it doesn\'t.',
        "snap:resources.rows[].exposure",
        {
          nullMeans: "none",
        },
      ),
      col(
        "internet_facing",
        "boolean",
        'exposure is set: the Resources page\'s "public only" filter. Network controls may still keep the internet out; exposure says so when they do. Whether any path from outside reaches it is thing_reach.verdict (join thing_reach on resource_key in the same account): a server with a public address that no rule lets anyone reach is internet-facing here and internal there.',
        "computed: exposure IS NOT NULL",
      ),
      col(
        "facts",
        "json",
        'A few facts the checks read ("Linux", "MySQL 8.0"). For a Google Workspace user, their last sign-in, as workspace_users.last_login_at.',
        "snap:resources.rows[].facts",
        { pii: true },
      ),
      opt("link", "text", "Its console page. For a user, its address holds their name or ID. NULL: none.", "snap:resources.rows[].link", {
        role: "console_link",
        nullMeans: "none",
        pii: true,
      }),
      col("by_id", "boolean", "Its platform's findings name it by its ID alone (namedById).", "snap:resources.rows[].byId"),
      letsIn(
        "Labels of whom its ranges let in. NULL: the row recorded no ranges.",
        "computed: AddressBook(entity).admits(snap:resources.rows[].ranges).labels",
      ),
      opt(
        "identity_kind",
        "text",
        "The kind of identity it runs as, in its platform's words (\"IAM role\"). NULL: none known, or IAM couldn't be read (resource_identity_data's status says which); Keelson reads it for AWS EC2 instances, ECS services and Lambda functions.",
        "snap:resources.rows[].identity.kind",
      ),
      opt("identity_name", "text", "The name of the identity it runs as, never an ARN. NULL: no identity known.", "snap:resources.rows[].identity.name"),
      opt(
        "identity_admin",
        "boolean",
        "The identity it runs as can do anything, or grant itself anything, once every limit Keelson reads is applied. NULL: no identity known.",
        "snap:resources.rows[].identity.admin",
      ),
      opt(
        "identity_escalates",
        "boolean",
        "The identity it runs as can give itself, or an identity it controls, more access. NULL: no identity known.",
        "snap:resources.rows[].identity.escalates",
      ),
      opt(
        "identity_limited_by",
        "text",
        "What takes some of that identity's access away, in Keelson's words (\"its permission boundary app-boundary\"). NULL: nothing Keelson read does, or no identity known.",
        "snap:resources.rows[].identity.limit",
      ),
    ],
    key: ["resource_key"],
    indexes: [["kind"], ["location"], ["resource_id"]],
    platforms: RESOURCE_PLATFORMS,
    coverage: RESOURCE_COVERAGE,
  },
  {
    name: "resource_ranges",
    group: "inventory",
    scope: "account",
    description:
      "The ranges that get through to each resource: its security groups' or firewall rules' sources (an instance's through its groups, a database's allowlist), narrowed where those were read: on AWS by its subnet's network ACL and route table, on Alibaba Cloud by its vSwitch's network ACL and Cloud Firewall, on Google Cloud by the firewall policies. A range kept out is left out, and a rule open to 0.0.0.0/0 can show as the narrower ranges that get through.",
    columns: [resourceKey("The resource."), ...rangeColumns("snap:resources.rows[].ranges[]")],
    key: ["resource_key", "cidr"],
    indexes: [],
    narrow: true,
    platforms: RESOURCE_PLATFORMS,
    coverage: RESOURCE_COVERAGE,
  },
  {
    name: "resource_findings",
    group: "inventory",
    scope: "account",
    description:
      "Which of the account's current findings name each resource, by the Map's rule: same account and location; a by_id row by its ID alone, any other by its ID or name. Join findings for status and severity.",
    columns: [
      resourceKey("The resource. It names a person where the resource is a user, as resources.resource_key does.", { pii: true }),
      fingerprint("A current finding that names it.", "computed: namedById or namedBy, as the Map matches them"),
    ],
    key: ["resource_key", "fingerprint"],
    indexes: [["fingerprint"]],
    narrow: true,
    platforms: RESOURCE_PLATFORMS,
    coverage: RESOURCE_COVERAGE,
  },
  {
    name: "resource_regions",
    group: "inventory",
    scope: "account",
    description:
      "The regions (or organizational units) that hold something, and the regions that refused the credential. The count of empty regions is in table_status.reason.",
    columns: [
      col(
        "location",
        "text",
        "A region (or organizational unit) that holds something, or that refused the credential.",
        "snap:resources.regions[].name, snap:resources.skippedRegions[]",
      ),
      opt("label", "text", 'Its name for people ("Singapore"). NULL: the platform gave none.', "snap:resources.regions[].label"),
      opt("resources", "integer", "Rows there. NULL when it was skipped.", "snap:resources.regions[].resources"),
      col("skipped", "boolean", "It refused the credential, so nothing there was read.", "computed: in skippedRegions"),
    ],
    key: ["location"],
    indexes: [],
    platforms: RESOURCE_PLATFORMS,
    coverage: ["regions"],
  },
  {
    name: "resource_identity_data",
    group: "inventory",
    scope: "account",
    description:
      "What the identity each resource runs as can reach of each kind of data, once every limit on it is applied (a Deny, a permission boundary, the organization's service control policies): every one of that kind, or the names its policies give. Never a policy or an ARN.",
    columns: [
      resourceKey("The resource that runs as the identity."),
      col("data_kind", "text", `${listed(DATA_KINDS)} objects-write is changing objects; the rest are reading.`, "snap:resources.rows[].identity.data[].kind", {
        values: DATA_KINDS,
      }),
      col("every_one", "boolean", "It reaches every one of that kind in the account.", "snap:resources.rows[].identity.data[].all"),
      col(
        "names",
        "json",
        `The names it reaches (a secret's, a bucket's, a table's, a database user's), at most ${MOST_DATA_NAMES}; patterns stay as policies write them ("prod/*"). A database user's name can be a person's. [] when every_one.`,
        "snap:resources.rows[].identity.data[].names",
        { pii: true },
      ),
      col("more_names", "integer", "Names past the ones kept.", "snap:resources.rows[].identity.data[].more"),
    ],
    key: ["resource_key", "data_kind"],
    indexes: [],
    platforms: CLOUD_PLATFORMS,
    filledBy: ["aws"],
    coverage: ["regions", "instances", "ecs", "functions", "iamDetails", "iamManagedPolicies", "organization"],
  },
  {
    name: "resource_guards",
    group: "inventory",
    scope: "account",
    description:
      "The security groups that guard each resource (an EC2 instance's, through its network interfaces too, and an ECS service's): a finding about a group is about every resource it guards.",
    columns: [
      resourceKey("The resource it guards."),
      col("guard_id", "text", "The security group's ID.", "snap:resources.rows[].guardedBy[]"),
      opt(
        "guard_key",
        "text",
        "The group's own row, in the same location. NULL: no row of that group.",
        "computed: the Security group row at the resource's location with guard_id",
        { joins: [sameAccount("resources", "resource_key")] },
      ),
    ],
    key: ["resource_key", "guard_id"],
    indexes: [["guard_key"]],
    narrow: true,
    platforms: CLOUD_PLATFORMS,
    filledBy: ["aws"],
    coverage: ["regions", "instances", "networkInterfaces", "ecs", "securityGroups"],
  },
  {
    name: "servers",
    group: "inventory",
    scope: "account",
    description: `What the cloud read inside each server: its own vulnerability scanner (Amazon Inspector) or its package inventory (Systems Manager, matched by Keelson with Grype). One row per server, whatever addresses it has. ${SERVERS_NOTE}`,
    columns: [
      col("server_key", "text", "<location>|<resource_id>, unique in the account.", "computed: <location>|<resource_id>"),
      col("location", "text", "Its region.", "links:awsHostVulns[].region"),
      col("resource_id", "text", "The server's ID in its cloud (an EC2 instance ID).", "links:awsHostVulns[].resource"),
      opt("resource_key", "text", "Its resource row. NULL: no row lists it.", "computed: the row at location with resource_id", {
        joins: [sameAccount("resources", "resource_key")],
      }),
      col(
        "read_by",
        "text",
        "scanner or inventory: the cloud's own vulnerability scanner, or its package inventory matched by Keelson.",
        "links:awsHostVulns[].via",
        {
          values: ["scanner", "inventory"],
        },
      ),
      col("source", "text", 'Who read it, in words ("Amazon Inspector").', "links:awsHostVulns[].source"),
      opt("scanned_at", "timestamp", "When the cloud last read its inside. NULL: the cloud didn't say.", "links:awsHostVulns[].scannedAt"),
      opt("os", "text", 'The operating system the cloud reports ("Ubuntu 22.04"). NULL: none reported.', "links:awsHostVulns[].os"),
      opt(
        "software",
        "json",
        '[{"name": "openssh-server", "version": "1:8.9p1-3"}]: its network software\'s packages, what Shodan\'s banners can be about. NULL: the cloud listed no packages.',
        "links:awsHostVulns[].software",
      ),
      col(
        "vuln_ids",
        "json",
        "Every vulnerability found on it, by each of its IDs, including the ones not in server_vulnerabilities.",
        "links:awsHostVulns[].ids",
      ),
      col(
        "truncated",
        "boolean",
        "The inside view is incomplete (a limit, or a list that failed part way): a vulnerability not in vuln_ids may still be there.",
        "links:awsHostVulns[].truncated",
      ),
    ],
    key: ["server_key"],
    indexes: [["resource_id"]],
    platforms: CLOUD_PLATFORMS,
    filledBy: ["aws"],
    coverage: SERVER_COVERAGE,
  },
  {
    name: "server_addresses",
    group: "inventory",
    scope: "account",
    description: `The public addresses each server in servers answers on. ${SERVERS_NOTE}`,
    columns: [
      col("ip", "inet", "The public address, as public_addresses.ip in the same account.", "links:awsHostVulns[].ip", {
        joins: [sameAccount("public_addresses", "ip")],
      }),
      serverKey("The server that answers on it."),
    ],
    key: ["ip"],
    indexes: [["server_key"]],
    narrow: true,
    platforms: CLOUD_PLATFORMS,
    filledBy: ["aws"],
    coverage: SERVER_COVERAGE,
  },
  {
    name: "server_vulnerabilities",
    group: "inventory",
    scope: "account",
    description: `The vulnerabilities found inside each server, by package: its network software's first, then the worst of the rest, at most ${MAX_HOST_VULNS} a server (servers.vuln_ids names every one, and the table is partial when a server has more or its inside is incomplete). Aliases are kept as json: to match one, join cve, or use json_each on aliases. ${SERVERS_NOTE}`,
    columns: [
      serverKey("The server."),
      col("vuln_id", "text", "The CVE when there is one, else the advisory's own ID.", "links:awsHostVulns[].vulns[].id"),
      opt("cve", "text", "The CVE ID, when vuln_id is one. NULL: none.", "computed: vuln_id when it starts with CVE-", {
        nullMeans: "none",
        joins: [anyAccount("image_vulnerabilities", "cve"), anyAccount("dependency_vulnerabilities", "cve")],
      }),
      col("package_name", "text", "The installed package it is in.", "links:awsHostVulns[].vulns[].pkg"),
      col("package_version", "text", "That package's version.", "links:awsHostVulns[].vulns[].version"),
      col("aliases", "json", "The same vulnerability's other IDs (the distribution's advisory, a GitHub advisory).", "links:awsHostVulns[].vulns[].aliases"),
      opt("fixed_in", "text", "The version that fixes it. NULL: no fix yet.", "links:awsHostVulns[].vulns[].fixedIn", { nullMeans: "none" }),
      col("severity", "text", "critical, high, medium, low or unknown.", "links:awsHostVulns[].vulns[].severity", {
        values: VULN_SEVERITIES,
        role: "severity",
      }),
      col("kev", "boolean", "In CISA's catalog of known exploited vulnerabilities, as of the latest scan.", "links:awsHostVulns[].vulns[].kev"),
      opt("epss", "real", "Probability of exploitation in the next 30 days, from 0 to 1 (FIRST's EPSS). NULL: no score.", "links:awsHostVulns[].vulns[].epss"),
      opt("epss_percentile", "real", "Its EPSS percentile, from 0 to 1. NULL: no score.", "links:awsHostVulns[].vulns[].percentile"),
      opt(
        "public_exploits",
        "json",
        'The collections that hold a public exploit for it ("metasploit", "nuclei"). NULL: none of them names it, or they weren\'t read.',
        "links:awsHostVulns[].vulns[].exploits",
      ),
      col("likely_exploited", "boolean", "Likely to be exploited: a public exploit exists, or EPSS is 10% or more.", "code:likelyExploited"),
    ],
    key: ["server_key", "vuln_id", "package_name", "package_version"],
    indexes: [["vuln_id"], ["cve"]],
    platforms: CLOUD_PLATFORMS,
    filledBy: ["aws"],
    coverage: SERVER_COVERAGE,
  },
  {
    name: "aws_regions",
    group: "inventory",
    scope: "account",
    description: "AWS's Regions page: each enabled region, whether GuardDuty is on, and how many of each kind of resource it holds.",
    columns: [
      col("location", "text", "The region.", "snap:regions[].name"),
      opt("guard_duty", "boolean", "GuardDuty is on. NULL: unreadable or not applicable.", "snap:regions[].guardDuty"),
      col("skipped", "boolean", "It refused the credential, so nothing there was read.", "snap:regions[].skipped"),
      col("resources", "json", '[{"label": "Instances", "count": 3}]; kinds that couldn\'t be read are left out.', "snap:regions[].resources"),
    ],
    key: ["location"],
    indexes: [],
    platforms: ["aws"],
    coverage: ["regions", "guardduty"],
  },
  {
    name: "cloudflare_zones",
    group: "inventory",
    scope: "account",
    description: "Cloudflare's zones, with their settings and traffic as the Zones page shows them.",
    columns: [
      col("name", "text", "The zone's domain.", "snap:zones[].name"),
      col("plan", "text", "The plan's ID.", "snap:zones[].plan"),
      col("plan_name", "text", "The plan's name.", "snap:zones[].planName"),
      col("status", "text", "The zone's status at Cloudflare.", "snap:zones[].status"),
      col("paused", "boolean", "Cloudflare is paused for the zone.", "snap:zones[].paused"),
      col("proxied_zone", "boolean", "The zone is set up to be proxied.", "snap:zones[].proxiedZone"),
      col("records", "integer", "DNS records.", "snap:zones[].records"),
      col("proxied", "integer", "DNS records Cloudflare proxies.", "snap:zones[].proxied"),
      opt("ssl", "text", "The SSL/TLS encryption mode. NULL: unreadable.", "snap:zones[].ssl"),
      opt("min_tls", "text", "The minimum TLS version. NULL: unreadable.", "snap:zones[].minTls"),
      opt("always_https", "text", "Always Use HTTPS. NULL: unreadable.", "snap:zones[].alwaysHttps"),
      opt("tls13", "text", "TLS 1.3. NULL: unreadable.", "snap:zones[].tls13"),
      opt("dnssec", "text", "DNSSEC's status. NULL: unreadable.", "snap:zones[].dnssec"),
      opt("ai_bots", "text", "How AI crawlers are treated. NULL: unreadable.", "snap:zones[].aiBots"),
      opt("security_level", "text", "The security level. NULL: unreadable.", "snap:zones[].securityLevel"),
      opt("hsts", "boolean", "HSTS is on. NULL: unreadable.", "snap:zones[].hsts"),
      opt("bot_protection", "boolean", "Bot protection is on. NULL: unreadable.", "snap:zones[].botProtection"),
      opt("page_shield", "boolean", "Page Shield is on. NULL: unreadable.", "snap:zones[].pageShield"),
      opt("leaked_credentials", "boolean", "Leaked credentials detection is on. NULL: unreadable.", "snap:zones[].leakedCredentials"),
      opt("caa", "boolean", "The zone has CAA records. NULL: unreadable.", "snap:zones[].caa"),
      opt("waf_managed", "text", "Cloudflare's managed WAF ruleset: on, off, or n/a (not on the plan). NULL: unreadable.", "snap:zones[].wafManaged", {
        values: ON_OFF,
      }),
      opt("owasp", "text", "The OWASP core ruleset: on, off, or n/a (not on the plan). NULL: unreadable.", "snap:zones[].owasp", { values: ON_OFF }),
      opt("rate_limit_rules", "integer", "Rate limiting rules. NULL: unreadable.", "snap:zones[].rateLimitRules"),
      opt("requests_30d", "integer", "Requests over the last 30 days at scan time. NULL: traffic couldn't be read.", "snap:zones[].traffic.requests"),
      opt(
        "cached_requests_30d",
        "integer",
        "Requests served from cache over the last 30 days at scan time. NULL: traffic couldn't be read.",
        "snap:zones[].traffic.cachedRequests",
      ),
      opt("threats_30d", "integer", "Threats over the last 30 days at scan time. NULL: traffic couldn't be read.", "snap:zones[].traffic.threats"),
      opt("bytes_30d", "integer", "Bytes served over the last 30 days at scan time. NULL: traffic couldn't be read.", "snap:zones[].traffic.bytes"),
    ],
    key: ["name"],
    indexes: [],
    platforms: ["cloudflare"],
    coverage: [
      "zones",
      "zoneSettings",
      "tlsSettings",
      "dnsRecords",
      "dnssec",
      "bot",
      "pageShield",
      "leakedCredentials",
      "wafRulesets",
      "otherRulesets",
      "traffic",
    ],
  },
  {
    name: "vercel_projects",
    group: "inventory",
    scope: "account",
    description: "Vercel's projects, as the Projects page shows them. Environment variables are counted, never read.",
    columns: [
      col("project_id", "text", "The project's ID at Vercel.", "snap:projects[].id"),
      col("name", "text", "The project's name, as findings' location names it.", "snap:projects[].name"),
      opt("framework", "text", "Its framework. NULL: none set.", "snap:projects[].framework", { nullMeans: "none" }),
      opt("node_version", "text", "Its Node.js version. NULL: not set.", "snap:projects[].nodeVersion", { nullMeans: "none" }),
      opt("git", "text", "The Git provider it deploys from. NULL: no repository connected.", "snap:projects[].git", { nullMeans: "none" }),
      col("previews", "text", 'Who can open preview deployments: "Vercel Authentication", "Password", "Trusted IPs" or "Public".', "snap:projects[].previews"),
      col("production_urls", "text", "Whether *.vercel.app production URLs are protected too.", "snap:projects[].productionUrls"),
      opt("firewall", "boolean", "Vercel's firewall is on. NULL: unreadable.", "snap:projects[].firewall"),
      opt("managed_rules", "json", "The managed rulesets turned on. NULL: unreadable.", "snap:projects[].managedRules"),
      opt("env_vars", "integer", "Environment variables; values are never read. NULL: unreadable.", "snap:projects[].envVars"),
      opt("sensitive_env_vars", "integer", "Environment variables marked sensitive. NULL: unreadable.", "snap:projects[].sensitiveEnvVars"),
      opt("git_fork_protection", "boolean", "Pull requests from forks need approval to deploy. NULL: unreadable.", "snap:projects[].gitForkProtection"),
    ],
    key: ["project_id"],
    indexes: [],
    platforms: ["vercel"],
    coverage: ["projects", "env", "firewall"],
  },
  {
    name: "vercel_project_domains",
    group: "inventory",
    scope: "account",
    description: "Each Vercel project's domains.",
    columns: [
      col("project_id", "text", "The project.", "snap:projects[].id", { joins: [sameAccount("vercel_projects", "project_id")] }),
      col("domain", "text", "One of its domains.", "snap:projects[].domains[]"),
      opt(
        "protects_deployment_urls",
        "boolean",
        "Vercel's protection covers its deployment URLs too. NULL: unknown.",
        "links:vercelDomains, matched by project ID and host",
      ),
    ],
    key: ["project_id", "domain"],
    indexes: [],
    narrow: true,
    platforms: ["vercel"],
    coverage: ["projects", "projectDomains", "domains"],
  },
  {
    name: "repositories",
    group: "inventory",
    scope: "account",
    description: "GitHub, GitLab and Gitea repositories, as the Repositories page shows them, with a summary of their dependencies.",
    columns: [
      col("name", "text", "Its name (GitLab: its path below the group), as findings' location names it.", "snap:repos[].name", { role: "repository" }),
      opt("owner", "text", "The organization or group. NULL: the scan didn't record it.", "snap:repos[].owner"),
      opt("url", "text", "Where it is opened. NULL: the owner and name say it.", "snap:repos[].url"),
      col("visibility", "text", "public, private or internal.", "snap:repos[].visibility", { values: ["public", "private", "internal"] }),
      col("archived", "boolean", "It is archived.", "snap:repos[].archived"),
      col("default_branch", "text", "Its default branch.", "snap:repos[].defaultBranch"),
      opt("protection", "text", "How the default branch is protected. NULL: unreadable, archived or empty.", "snap:repos[].protection"),
      opt("secret_scanning", "boolean", "Secret scanning is on. NULL: unreadable, or not on this platform.", "snap:repos[].secretScanning"),
      opt("push_protection", "boolean", "Push protection is on. NULL: unreadable, or not on this platform.", "snap:repos[].pushProtection"),
      opt("secret_alerts", "integer", "Open secret scanning alerts. NULL: unreadable or the scanner is off.", "snap:repos[].alerts.secrets"),
      opt(
        "dependabot_alerts",
        "integer",
        "Open critical and high Dependabot alerts. NULL: unreadable or the scanner is off.",
        "snap:repos[].alerts.dependabot",
      ),
      opt(
        "code_scanning_alerts",
        "integer",
        "Open critical and high code scanning alerts. NULL: unreadable or the scanner is off.",
        "snap:repos[].alerts.codeScanning",
      ),
      opt("pages", "text", "The Pages site's custom domain, github.io without one. NULL: no site.", "snap:repos[].pages", { nullMeans: "none" }),
      opt("reviewed", "boolean", "A change to the default branch needs a reviewed pull or merge request. NULL: unknown.", "links:githubRepos, gitlabProjects"),
      opt(
        "sbom_generated_at",
        "timestamp",
        "When its SBOM was made: the last time a manifest or lock file changed. NULL: dependency files weren't read.",
        "snap:repos[].dependencies.generatedAt",
      ),
      opt(
        "languages",
        "json",
        '[{"name": "TypeScript", "share": 0.8}], largest first. NULL: dependency files weren\'t read.',
        "snap:repos[].dependencies.languages",
      ),
      opt("ecosystems", "json", "The package ecosystems it uses. NULL: dependency files weren't read.", "snap:repos[].dependencies.ecosystems"),
      opt("parts", "integer", "Projects in it, not counting its workflows. NULL: dependency files weren't read.", "snap:repos[].dependencies.parts"),
      opt("packages", "integer", "Packages it depends on. NULL when Syft didn't run.", "snap:repos[].dependencies.packages"),
      opt("vulnerable_packages", "integer", "Packages with a known vulnerability. NULL when Grype didn't run.", "snap:repos[].dependencies.vulnerable"),
      opt(
        "exploited",
        "integer",
        "Vulnerabilities attackers are known to exploit (CISA's catalog). NULL when Grype didn't run.",
        "snap:repos[].dependencies.exploited",
      ),
      opt("copyleft", "integer", "Packages under a strong copyleft license. NULL when Grant didn't run.", "snap:repos[].dependencies.copyleft"),
      opt(
        "vulns_critical",
        "integer",
        "Critical vulnerabilities, counted once per package. NULL when Grype didn't run.",
        "snap:repos[].dependencies.vulns.critical",
      ),
      opt("vulns_high", "integer", "High vulnerabilities, counted once per package. NULL when Grype didn't run.", "snap:repos[].dependencies.vulns.high"),
      opt("vulns_medium", "integer", "Medium vulnerabilities, counted once per package. NULL when Grype didn't run.", "snap:repos[].dependencies.vulns.medium"),
      opt("vulns_low", "integer", "Low vulnerabilities, counted once per package. NULL when Grype didn't run.", "snap:repos[].dependencies.vulns.low"),
      opt(
        "unlocked",
        "integer",
        "Projects that install dependencies without a lock file. NULL: dependency files weren't read.",
        "snap:repos[].dependencies.unlocked",
      ),
      opt(
        "dependencies_partial",
        "boolean",
        "Some files were too large or too many to read. NULL: dependency files weren't read.",
        "snap:repos[].dependencies.partial",
      ),
    ],
    key: ["name"],
    indexes: [],
    platforms: CODE_PLATFORMS,
    coverage: ["repos", "projects", "protection", "rules", "codeSecurity", "secretScanning", "dependabot", "codeScanning", "pages", "approvals"],
  },
  {
    name: "workspace_users",
    group: "inventory",
    scope: "account",
    description: "Google Workspace users, with their admin role and 2-Step Verification.",
    columns: [
      col("email", "text", "The user's primary email.", "links:workspaceUsers[].email", { pii: true }),
      col("admin_role", "text", "super, delegated or none.", "links:workspaceUsers[].admin", { values: ["super", "delegated", "none"] }),
      col("two_step", "boolean", "Enrolled in 2-Step Verification.", "links:workspaceUsers[].twoSv"),
      col("two_step_enforced", "boolean", "2-Step Verification is enforced for them.", "links:workspaceUsers[].enforced"),
      col("suspended", "boolean", "Suspended or archived.", "links:workspaceUsers[].suspended"),
      opt(
        "last_login_at",
        "timestamp",
        "Their last sign-in. NULL: never signed in, as Google reports it. When the list wasn't read in full, the table is unknown for the account instead.",
        "links:workspaceUsers[].lastLogin",
        { pii: true, nullMeans: "none" },
      ),
    ],
    key: ["email"],
    indexes: [],
    platforms: ["googleworkspace"],
    coverage: ["users", "roles"],
  },
  {
    name: "workspace_groups",
    group: "inventory",
    scope: "account",
    description: "Google Workspace groups, with how many members are outside the organization's domains. Who the members are is never kept.",
    columns: [
      col("email", "text", "The group's email.", "links:workspaceGroups[].email"),
      col("members", "integer", "Members.", "links:workspaceGroups[].members"),
      col("outsiders", "integer", "Members outside the organization's domains.", "links:workspaceGroups[].outsiders"),
    ],
    key: ["email"],
    indexes: [],
    platforms: ["googleworkspace"],
    coverage: ["groups"],
  },
  {
    name: "account_identifiers",
    group: "inventory",
    scope: "account",
    description:
      "What other platforms' checks recognise the account by: its cloud account or project, organization, group, Workspace domains and owned domains.",
    columns: [
      col(
        "kind",
        "text",
        "aws_account, alibaba_account, gcp_project_id, gcp_project_number, github_org, gitlab_group, workspace_domain, workspace_customer or owned_domain.",
        "computed: the list it comes from",
        {
          values: [
            "aws_account",
            "alibaba_account",
            "gcp_project_id",
            "gcp_project_number",
            "github_org",
            "gitlab_group",
            "workspace_domain",
            "workspace_customer",
            "owned_domain",
          ],
        },
      ),
      col(
        "value",
        "text",
        "Lowercase where the platform compares lowercase. A GitLab group is <host>/<path>.",
        "links:awsAccounts, alibabaAccounts, gcpProjects, githubOrgs, gitlabGroups, workspaceDomains, workspaceCustomers; snap:ownedDomains",
      ),
    ],
    key: ["kind", "value"],
    indexes: [["value"]],
    platforms: ["aws", "alibaba", "gcp", "github", "gitlab", "googleworkspace"],
    coverage: ["identity", "project", "orgSettings", "group", "customer", "domains"],
  },
  {
    name: "cloudflare_audit_events",
    group: "inventory",
    scope: "account",
    description: "Cloudflare's audit log for the latest scan's window, as the Activity page shows it.",
    columns: [
      col("event_no", "integer", "Its position in the scan's list, from 0.", "computed: index in snap:activity.events"),
      col("happened_at", "timestamp", "When it happened.", "snap:activity.events[].when"),
      col("actor", "text", "Who did it.", "snap:activity.events[].actor", { pii: true }),
      opt("actor_type", "text", "What kind of actor: a user, a token… NULL: Cloudflare didn't say.", "snap:activity.events[].actorType"),
      opt("ip", "inet", "The address the change came from. NULL: Cloudflare didn't say.", "snap:activity.events[].ip", { pii: true }),
      col("event_type", "text", "What was done.", "snap:activity.events[].type"),
      col("info", "text", "What changed, in words.", "snap:activity.events[].info"),
      col("ok", "boolean", "It succeeded.", "snap:activity.events[].ok"),
      col("resource", "text", "What it changed.", "snap:activity.events[].resource"),
      opt("location", "text", "The zone it changed. NULL: account-wide.", "snap:activity.events[].zone", { nullMeans: "none" }),
      col("event_category", "text", "The kind of change, as the Activity page groups them.", "snap:activity.events[].category"),
      col("routine", "boolean", "A routine change.", "snap:activity.events[].routine"),
      col("destructive", "boolean", "It deleted or turned off something.", "snap:activity.events[].destructive"),
    ],
    key: ["event_no"],
    indexes: [["happened_at"]],
    platforms: ["cloudflare"],
    coverage: ["auditLogs"],
  },
];
