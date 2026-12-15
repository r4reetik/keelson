// The resource finder (GET /api/finder, the Resource finder page): everything the
// accounts in view have, on every platform, counted by kind ("10 S3 buckets, 32
// EC2 instances, 4 OSS buckets"), listed and searched in one place; and a lookup
// that says whether an address, a range or a hostname is anywhere in the entity's
// infrastructure, and how it is tied to it: what holds it, which names point at
// it, which load balancer forwards to it, which rules let it in, whose it is by the
// known addresses, and whether an account released it.

import type { Coverage, LocatedItem, ResourceRow, ScanMeta } from "./api.ts";
import type { WorkloadLink } from "./images.ts";
import type { ProviderId } from "./providers.ts";
import type { SeverityCounts } from "./severity.ts";

/** What a thing is for, in the order the page lists them. */
export const FINDER_CATEGORIES = ["Compute", "Containers", "Storage", "Databases", "Networking", "Edge", "DNS", "Code", "Identity"] as const;
export type FinderCategory = (typeof FINDER_CATEGORIES)[number];

export const FINDER_CATEGORY_TEXT: Record<FinderCategory, string> = {
  Compute: "Servers, functions, clusters and hosted projects",
  Containers: "Images and the workloads that run them",
  Storage: "Buckets and file systems",
  Databases: "Managed databases and caches",
  Networking: "Load balancers, networks, rules and public addresses",
  Edge: "CDNs, distributions, APIs and what answers visitors",
  DNS: "Zones and the names in them",
  Code: "Repositories",
  Identity: "Users, roles and groups",
};

/** One thing in one line. */
export interface FinderRow {
  /** Unique in the response. */
  key: string;
  provider: ProviderId;
  accountId: string;
  account: string;
  entityId: number;
  entity: string;
  category: FinderCategory;
  /** In the platform's words: "EC2 instance", "OSS bucket", "Hostname", "Repository". */
  kind: string;
  name: string;
  /** Its ID, when that isn't its name. */
  id: string | null;
  /** Its region, DNS zone or organizational unit. */
  place: string | null;
  /** How the internet reaches it, as its scan put it; null when nothing outside does. */
  exposure: string | null;
  /** What else to know in one line: a name's records, a server's facts. */
  detail: string | null;
  /** The addresses it holds. */
  addresses: string[];
  findings: SeverityCounts;
  /** Its page in the platform's console. */
  link: string | null;
  /** Its page in Keelson. */
  page: string | null;
  /** How to ask for its paths: GET /api/reach?account=<accountId>&<reach>. Null for what no request reaches (a user, a rule). */
  reach: string | null;
}

/** How many of one kind there are, on one platform. */
export interface FinderKind {
  category: FinderCategory;
  provider: ProviderId;
  kind: string;
  total: number;
  /** How many the internet reaches, as their scans put it. */
  exposed: number;
  /** How many have open findings. */
  withFindings: number;
}

/** How a looked-up address, range or name is tied to one thing, in a sentence. */
export interface FinderRelation {
  /**
   * holds: the thing has it. points: a DNS record names it. target: a load balancer forwards to it. routes: a load
   * balancer's rule matches the name. admits: a rule lets it in. known: the known addresses name it. seen: Sonar saw it
   * from outside. released: an account let it go.
   */
  kind: "holds" | "points" | "target" | "routes" | "admits" | "known" | "seen" | "released";
  text: string;
  provider: ProviderId | null;
  account: string | null;
  /** The thing, when it is a row of the list, so its paths can be opened. */
  row: FinderRow | null;
}

/** What one entity's infrastructure says about the value looked up. */
export interface FinderLookupEntity {
  entityId: number;
  entity: string;
  /** found: in the entity's accounts. released: one held it and let it go. outside: none of them holds it. unknown: nothing says. */
  status: LocatedItem["status"];
  summary: string;
  relations: FinderRelation[];
}

export interface FinderLookup {
  kind: "address" | "range" | "hostname";
  value: string;
  entities: FinderLookupEntity[];
}

export interface FinderResponse {
  scan: ScanMeta | null;
  /** Every kind in view with its counts, whatever the filters: the inventory at a glance. */
  kinds: FinderKind[];
  /** The page of rows that match. */
  rows: FinderRow[];
  /** Rows that match, and rows in view. */
  total: number;
  all: number;
  /** Rows past which the page starts. */
  offset: number;
  /** Set when what was typed is an address, a range or a hostname. */
  lookup: FinderLookup | null;
  coverage: Coverage[];
}

export const FINDER_PAGE = 50;
/** Rows a Copy or a CSV of every match carries at most. */
export const FINDER_EVERY = 20_000;

const IPV4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const HOSTNAME = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$/i;

/** What a typed value is, for a lookup: an address, a range, a hostname, or none of them. */
export function lookupKind(q: string): FinderLookup["kind"] | null {
  const v = q.trim();
  if (!v || /\s/.test(v)) return null;
  if (IPV4.test(v) || (v.includes(":") && /^[0-9a-f:]+$/i.test(v) && v.split(":").length > 2)) return "address";
  if (/^[0-9a-f:.]+\/\d{1,3}$/i.test(v)) return "range";
  if (HOSTNAME.test(v)) return "hostname";
  return null;
}

/**
 * The resource row that lists a container workload, so the workload isn't a thing of its own: a Compute row in the
 * workload's location whose ID or name is "<group>/<name>", or "<name>" when nothing holds the workload, compared in
 * lowercase (an ECS service is the row "main/web", a Cloud Run service the row "checkout"). The Resource finder skips a
 * workload such a row lists, and the SQL data's workloads.resource_key names that row. Made once over an account's rows;
 * the function it gives answers the index of the first such row in `rows`, or -1 when none lists the workload.
 */
export function workloadRowFinder(
  rows: readonly Pick<ResourceRow, "group" | "region" | "id" | "name">[],
): (w: Pick<WorkloadLink, "region" | "group" | "name">) => number {
  const first = new Map<string, number>();
  rows.forEach((r, i) => {
    if (r.group !== "Compute") return;
    for (const k of [`${r.region}|${r.id}`.toLowerCase(), `${r.region}|${r.name}`.toLowerCase()]) if (!first.has(k)) first.set(k, i);
  });
  return (w) => first.get(`${w.region}|${w.group ? `${w.group}/` : ""}${w.name}`.toLowerCase()) ?? -1;
}
