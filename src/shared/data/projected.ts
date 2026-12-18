// Where each part of a scan reaches the SQL data: for every list the scans publish to their entity (ProviderLinks)
// and every part of a scan's snapshot, the catalog tables that hold it, or why none does. Both maps are keyed by
// every key there is, so a new list or snapshot part doesn't compile until someone says where it goes, and nothing
// a scan found leaves SQL without a sentence that says so. docs/data.md's "What the catalog leaves out, and why"
// is made from the reasons (scripts/data-doc.ts), and test/data-projected.test.ts checks every table named here
// exists and holds what the catalog's sources say it does. Portable: types only.

import type { LinkKey, ScanSnapshot } from "../api.ts";

/** The tables that hold it, or why no table does, in a sentence. */
export type Projected = { readonly tables: readonly string[] } | { readonly leftOut: string };

const LOAD_BALANCER_TABLES = ["load_balancers", "lb_listeners", "lb_routes", "lb_targets", "lb_ranges"];
const EXPOSURE_TABLES = ["public_addresses", "address_open_rules", "address_ranges"];
const ORIGIN_TABLES = ["origins", "origin_ranges"];
const WORKLOAD_TABLES = ["workloads", "workload_load_balancers", "workload_containers"];
/** Cloudflare's lists of its records that point at another platform: every Cloudflare host record is in dns_records, with the platform it points at. */
const CLOUDFLARE_RECORDS = ["dns_records"];

export const LINKS_PROJECTED: Readonly<Record<LinkKey, Projected>> = {
  toVercel: { tables: CLOUDFLARE_RECORDS },
  vercelDomains: { tables: ["vercel_project_domains"] },
  toAws: { tables: CLOUDFLARE_RECORDS },
  dnsAddresses: { tables: CLOUDFLARE_RECORDS },
  awsEndpoints: { tables: ["endpoints"] },
  awsAddresses: { tables: ["public_addresses"] },
  awsOrigins: { tables: ORIGIN_TABLES },
  awsReleased: { tables: ["released_addresses"] },
  awsAccounts: { tables: ["account_identifiers"] },
  awsOrgPolicies: {
    leftOut:
      "What an AWS organization's service and resource control policies take away from each member account isn't a table: no page lists it, and its effect is in findings (the passes that name the policy) and in the resources' identity_* columns, which apply it.",
  },
  githubPages: { tables: ["pages_sites"] },
  githubOrgs: { tables: ["account_identifiers"] },
  githubRepos: { tables: ["repositories"] },
  githubOidcJobs: {
    leftOut:
      "The GitHub jobs someone outside the organization can start that may ask for an OIDC token aren't a table: no page lists them, and what they mean is in the findings of XP-052, XP-053 and XP-054, which are in findings.",
  },
  gitlabPages: { tables: ["pages_sites"] },
  gitlabGroups: { tables: ["account_identifiers"] },
  gitlabProjects: { tables: ["repositories"] },
  cloudflareZones: { tables: ["dns_zones"] },
  cloudflareDns: { tables: ["dns_records"] },
  route53Zones: { tables: ["dns_zones"] },
  route53Dns: { tables: ["dns_records"] },
  awsLoadBalancers: { tables: LOAD_BALANCER_TABLES },
  awsExposure: { tables: EXPOSURE_TABLES },
  awsApis: { tables: ["apis", "api_domains", "api_routes"] },
  toAlibaba: { tables: CLOUDFLARE_RECORDS },
  alibabaEndpoints: { tables: ["endpoints"] },
  alibabaAddresses: { tables: ["public_addresses"] },
  alibabaReleased: { tables: ["released_addresses"] },
  alibabaAccounts: { tables: ["account_identifiers"] },
  alibabaOrigins: { tables: ORIGIN_TABLES },
  alidnsZones: { tables: ["dns_zones"] },
  alidnsDns: { tables: ["dns_records"] },
  alibabaLoadBalancers: { tables: LOAD_BALANCER_TABLES },
  alibabaExposure: { tables: EXPOSURE_TABLES },
  awsWorkloads: { tables: [...WORKLOAD_TABLES, "workload_target_groups"] },
  awsHostVulns: { tables: ["servers", "server_addresses", "server_vulnerabilities"] },
  alibabaWorkloads: { tables: WORKLOAD_TABLES },
  githubImageBuilds: { tables: ["image_builds", "image_builders"] },
  gcpProjects: { tables: ["account_identifiers"] },
  gcpEndpoints: { tables: ["endpoints"] },
  gcpAddresses: { tables: ["public_addresses"] },
  gcpReleased: { tables: ["released_addresses"] },
  gcpOrigins: { tables: ORIGIN_TABLES },
  gcpExposure: { tables: EXPOSURE_TABLES },
  gcpDnsZones: { tables: ["dns_zones"] },
  gcpDns: { tables: ["dns_records"] },
  gcpWorkloads: { tables: WORKLOAD_TABLES },
  workspaceDomains: { tables: ["account_identifiers"] },
  workspaceCustomers: { tables: ["account_identifiers"] },
  workspaceUsers: { tables: ["workspace_users"] },
  workspaceGroups: { tables: ["workspace_groups"] },
};

/** Every table some list of the links reaches, in the order first named. */
const linkTables = (): string[] => [...new Set(Object.values(LINKS_PROJECTED).flatMap((p) => ("tables" in p ? p.tables : [])))];

export const SNAPSHOT_PROJECTED: Readonly<Record<keyof ScanSnapshot, Projected>> = {
  accountName: { tables: ["accounts"] },
  coverage: { tables: ["coverage", "coverage_skipped_checks"] },
  checks: { tables: ["check_stats"] },
  zones: { tables: ["cloudflare_zones"] },
  value: {
    leftOut:
      "Cloudflare's subscriptions, what they cost and the account's usage counts, which the Value page shows, are about what an account pays for rather than its security, and aren't in the catalog yet; each zone's plan and its last 30 days of traffic are in cloudflare_zones.",
  },
  activity: { tables: ["cloudflare_audit_events"] },
  securityCenter: { tables: ["accounts"] },
  probes: {
    leftOut:
      "How many hostnames the takeover check probed, and how many it found unclaimed, are counts beside that check's findings, and the findings themselves are in findings.",
  },
  projects: { tables: ["vercel_projects", "vercel_project_domains"] },
  regions: { tables: ["aws_regions"] },
  resources: { tables: ["resources", "resource_ranges", "resource_regions", "resource_identity_data", "resource_guards", "workloads", "apis"] },
  repos: { tables: ["repositories"] },
  surface: {
    tables: [
      "surface_domains",
      "surface_hostnames",
      "surface_host_targets",
      "surface_addresses",
      "surface_address_services",
      "surface_address_hosts",
      "surface_lb_hosts",
    ],
  },
  addressHistory: { tables: ["released_addresses"] },
  addressHolders: { tables: ["own_addresses"] },
  machines: { tables: ["own_addresses"] },
  runners: { tables: ["own_addresses"] },
  changes: { tables: ["finding_last_change"] },
  ownedDomains: { tables: ["account_identifiers"] },
  images: {
    tables: ["images", "image_tags", "image_builders", "image_build_inputs", "image_components", "image_vulnerabilities", "image_secrets", "image_runtimes"],
  },
  links: { tables: linkTables() },
};
