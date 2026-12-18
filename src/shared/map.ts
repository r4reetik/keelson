// The map: one entity's infrastructure as a picture. Its hostnames, load balancers,
// servers, containers, functions, databases, buckets and repositories are the
// things on it; the lines between them are where a request goes (a name leads to a
// load balancer, which forwards to a server) and where what runs comes from (a
// repository). Above them are the sources: who each thing's own rules let in. The
// internet, Cloudflare, every tag of the known addresses, and public ranges nobody
// named. Everything is read from what the latest scans already stored; nothing is
// kept for the map itself.

import type { IdentityReach } from "./attack.ts";
import type { Coverage, ScanMeta } from "./api.ts";
import type { ProviderId } from "./providers.ts";
import type { Severity, SeverityCounts } from "./severity.ts";

/** The map's columns, left to right: a request enters at a name or an entry point and goes right. */
export const MAP_COLUMNS = [
  { id: "names", label: "Names", description: "Hostnames in public DNS, and what each leads to" },
  { id: "edge", label: "Entry points", description: "Load balancers and CDNs" },
  { id: "compute", label: "Compute", description: "Servers, containers, functions and hosted projects" },
  { id: "data", label: "Data", description: "Databases and storage" },
  { id: "code", label: "Code", description: "The repositories that what runs is built from" },
] as const;
export type MapColumn = (typeof MAP_COLUMNS)[number]["id"];

/** Who can reach things: a label of the known addresses (src/shared/known-addresses.ts). */
export interface MapSource {
  /** The label itself: "Internet", "Cloudflare", "Unknown", one of the entity's own addresses' labels, or a tag people gave. */
  label: string;
  kind: "internet" | "cloudflare" | "unknown" | "known" | "own";
  /** How many things on the map let it in. */
  reaches: number;
  /** On one of the entity's own labels: others may be behind it too, so it counts as outside somewhere on the map. */
  shared?: true;
}

/** One source a thing lets in, and how: the ports anyone can reach, or the ranges of that label its rules name. */
export interface MapReach {
  source: string;
  how: string[];
  /** Only the entity's own public addresses are behind it (its NAT gateways, its servers): nobody from outside comes in this way. */
  own?: true;
}

/** Who from outside a thing lets in: every source but the ones that are only the entity's own addresses. */
export const fromOutside = (reach: readonly MapReach[]): MapReach[] => reach.filter((r) => !r.own);

/** An open finding on a thing, in one line. */
export interface MapFinding {
  fingerprint: string;
  checkId: string;
  title: string;
  severity: Severity;
}

/** Known vulnerabilities in the images a workload runs, from the image scans. */
export interface MapVulns {
  /** Images it runs, and how many of them were scanned. */
  images: number;
  scanned: number;
  critical: number;
  high: number;
  /** Vulnerabilities attackers are known to exploit (CISA KEV). */
  exploited: number;
}

/** One thing on the map. */
export interface MapNode {
  id: string;
  column: MapColumn;
  /** What it is, in its platform's words: "ECS instance", "Application load balancer", "Hostname". */
  kind: string;
  name: string;
  /** Its ID or address, when that isn't its name. */
  detail: string | null;
  provider: ProviderId | null;
  accountId: string | null;
  account: string | null;
  /** The box it is drawn in: a DNS zone for names, an account and its region for everything else. */
  section: string;
  sectionLabel: string;
  /** Its page in the platform's console. */
  link: string | null;
  /** Its own page in Keelson (a repository's), when it has one. */
  page: string | null;
  /** How the outside reaches it, as its scan put it: "Public address 203.0.113.7". Null when nothing outside does. */
  exposure: string | null;
  /** What anyone on the internet can reach there: "tcp 22", "all traffic". */
  open: string[];
  /** Who its rules let in. Empty for a thing only reached through another. */
  reach: MapReach[];
  facts: string[];
  /** A hostname that leads to nothing in the entity's connected accounts: another company's service, or a dead record. */
  outside?: boolean;
  /** Open findings on it, with the worst few named. */
  findings: SeverityCounts;
  top: MapFinding[];
  /** The Findings page, filtered to it. */
  findingsHref: string | null;
  vulns?: MapVulns | null;
  /** What the identity it runs as can do: its role's administrator access, ways to more access and data (src/shared/attack.ts). */
  identity?: IdentityReach | null;
  /** What its account's scan made it from, as the lists name it, so another reading of the scan can find the same thing without parsing its ID. */
  madeFrom?: MapMadeFrom;
}

/**
 * What a thing on the map was made from in its own account's scan. Set where each kind of thing is made; a thing two
 * lists say (a row and the workload it runs) carries both.
 */
export interface MapMadeFrom {
  /** A cloud's resource row: its location, kind and ID. */
  resource?: { region: string; kind: string; id: string };
  /** A container workload: its location, kind, what holds it and its name. */
  workload?: { region: string; kind: string; group: string | null; name: string };
  /** A name in public DNS. */
  hostname?: string;
  /** A public address its account holds. */
  ip?: string;
  /** A hosted project, by its ID. */
  project?: string;
  /** A repository, or the repository whose Pages site it is, by its name. */
  repository?: string;
}

export interface MapEdge {
  from: string;
  to: string;
  /** "dns": the name leads there. "route": the load balancer forwards to it. "built": what runs there is built from the repository. */
  kind: "dns" | "route" | "built";
  /** In words: "CNAME", "443 HTTPS", "Deploys from". */
  label: string | null;
  /** A DNS record Cloudflare proxies: requests arrive through Cloudflare. */
  proxied?: boolean;
  /** The target has a public address anyone can reach on the port it serves on: the load balancer can be skipped. */
  bypass?: boolean;
  /** The load balancer's target groups it forwards through ("web-tg"). */
  groups?: string[];
  /** The conditions of the load balancer's rules that send requests this way ("api.example.com /v1/*"); absent for its default. */
  rules?: string[];
  /** Each listener, rule and target group a request can take this way, kept together: which rule sends to which group. */
  legs?: MapLeg[];
}

/** One way a load balancer forwards to a target: its listener and port, the rule (null for the default) and the target group. */
export interface MapLeg {
  /** "443 HTTPS to port 8080". */
  label: string | null;
  rule: string | null;
  group: string | null;
}

export interface MapView {
  sources: MapSource[];
  nodes: MapNode[];
  edges: MapEdge[];
  /** What the map can't show, in sentences. */
  notes: string[];
}

/** GET /api/map. One entity is drawn at a time: entities are different companies, and nothing links them. */
export interface MapResponse {
  scan: ScanMeta | null;
  /** The entities in view. */
  entities: { id: number; name: string }[];
  /** The one drawn. */
  entityId: number | null;
  map: MapView | null;
  coverage: Coverage[];
}
