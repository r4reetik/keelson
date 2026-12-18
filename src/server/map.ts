// The map of one entity's infrastructure (src/shared/map.ts), made from what its
// accounts' latest scans already stored: the resource rows clouds list, the load
// balancers with their routing, the public addresses and what is open on them,
// DNS records, hosted projects, Pages sites, container workloads and repositories.
// Nothing is read from a platform for it, and nothing is kept.
//
// A scan can say one thing twice: as a row, and in a list it publishes for other
// platforms' checks (a load balancer with its routing, an address with what is
// open on it, a workload with its images). The lists add to the row; they never
// draw a second box. A scan without rows is drawn from its lists alone.
//
// It is made in two steps. The structure (what exists, what leads where, and the
// address ranges each thing's rules name) changes only with a scan, so it is made
// once per set of scans. Who those ranges are (the known addresses) and which
// findings are open (triage) change at any time, so they are joined on every
// request, as they are for findings and the Resources page.
//
// Entities stay apart: a map is one entity's, made from that entity's scans and
// labelled with the known addresses that entity sees.

import { PROVIDER_INFO, type ProviderId } from "../shared/providers.ts";
import {
  exposedAddresses,
  LINK_PROVIDER,
  namedBy,
  namedById,
  type AwsExposureLink,
  type AwsApiLink,
  type AwsLoadBalancerLink,
  type DnsHostRecord,
  type Finding,
  type LinkKey,
  type ProviderLinks,
  type RepoRow,
  type ResourceRow,
} from "../shared/api.ts";
import type { ImageBuildRef, WorkloadLink, WorkloadRow } from "../shared/images.ts";
import type { MapColumn, MapEdge, MapFinding, MapNode, MapReach, MapSource, MapView, MapVulns } from "../shared/map.ts";
import { BUILT_IN, isOwnLabel, onlyOwn, sortLabels, type AddressBook } from "../shared/known-addresses.ts";
import { countBySeverity, emptyCounts, SEVERITY_WEIGHT } from "../shared/severity.ts";
import { alibabaEndpointOf, awsEndpointOf, gcpEndpointOf } from "../core/links.ts";
import { isInternal } from "../core/cloudflare-ranges.ts";
import type { EntityScan } from "./locate.ts";

/** How a thing's open findings are found among its entity's. */
type Match =
  /**
   * A resource of one account: the finding names it by ID, by name, or as "name (ID)"; by its ID alone when its row
   * says its platform's findings carry the ID (`byId`). Any zone when `zone` is null.
   */
  | { by: "resource"; accountId: string; zone: string | null; id: string; name: string; byId?: true }
  /** Everything in one location of an account: a project's or a repository's findings. */
  | { by: "zone"; accountId: string; zone: string }
  /** A hostname, in any account of the entity. */
  | { by: "host"; host: string };

type Fixed = Omit<MapNode, "reach" | "findings" | "top" | "findingsHref">;

interface Draft {
  node: Fixed;
  /** The ranges its rules let in, on any port, as the scan stored them. */
  ranges: string[];
  /** The outside can reach it at all: only then do its ranges say who gets in. */
  exposed: boolean;
  /** Who reaches it for a reason other than a range: a function anyone may call, a public bucket. */
  fixed: MapReach[];
  match: Match | null;
  /** The IDs of the rows that guard it (its security groups), in its own account and place: their findings are about it too. */
  guardedBy?: string[];
}

/** What a scan changes: everything but who the ranges are and which findings are open. */
export interface MapStructure {
  drafts: Draft[];
  edges: MapEdge[];
  notes: string[];
  /** The thing that holds each address (public, or a load balancer's private target), for looking one up. */
  addresses: Map<string, string>;
  /** The things that run each scanned image, by its ID in the Images view. */
  images: Map<string, string[]>;
}

export interface MapInput {
  scans: EntityScan[];
  /** The entity's workloads with what their images hold, from the Images view. Without it they come from the scans' links, with no vulnerabilities. */
  workloads?: WorkloadRow[];
  /** The repositories that build an image, by its ID in the Images view. */
  buildersOf?: (imageId: string) => ImageBuildRef[];
}

/** The lists each kind of thing is published in. A new cloud adds its keys here. */
const EXPOSURE: LinkKey[] = ["awsExposure", "alibabaExposure", "gcpExposure"];
const LOAD_BALANCERS: LinkKey[] = ["awsLoadBalancers", "alibabaLoadBalancers"];
const ENDPOINTS: LinkKey[] = ["awsEndpoints", "alibabaEndpoints", "gcpEndpoints"];
const WORKLOADS: LinkKey[] = ["awsWorkloads", "alibabaWorkloads", "gcpWorkloads"];
/** API gateways, with the domains each answers at and what its routes send requests to (AwsApiLink). */
const APIS: LinkKey[] = ["awsApis"];
/** DNS records by the service that serves them, named as people know it. */
const DNS: Partial<Record<LinkKey, string>> = { cloudflareDns: "Cloudflare DNS", route53Dns: "Route 53", alidnsDns: "Alibaba Cloud DNS", gcpDns: "Cloud DNS" };

/** What each platform calls a server, a function and a kind of load balancer, for things its scan names without a row of their own. */
const INSTANCE_WORD: Partial<Record<ProviderId, string>> = { aws: "EC2 instance", alibaba: "ECS instance", gcp: "Compute Engine instance" };
const FUNCTION_WORD: Partial<Record<ProviderId, string>> = { aws: "Lambda function", alibaba: "Function", gcp: "Cloud Run function" };
const LB_WORD: Partial<Record<ProviderId, Record<string, string>>> = {
  aws: { application: "Application load balancer", network: "Network load balancer", gateway: "Gateway load balancer", classic: "Classic load balancer" },
  alibaba: { application: "ALB", network: "NLB", classic: "CLB" },
};
/** Endpoint kinds (src/core/links.ts) in words, the column each is drawn in, and the list its cloud publishes it in. */
const ENDPOINT: Record<string, { word: string; column: MapColumn; list: LinkKey }> = {
  cloudfront: { word: "CloudFront distribution", column: "edge", list: "awsEndpoints" },
  cdn: { word: "CDN domain", column: "edge", list: "alibabaEndpoints" },
  s3: { word: "S3 bucket", column: "data", list: "awsEndpoints" },
  oss: { word: "OSS bucket", column: "data", list: "alibabaEndpoints" },
  gcs: { word: "Cloud Storage bucket", column: "data", list: "gcpEndpoints" },
};

const GLOBAL = "Global";
const MAX_HOPS = 5;
/** Listener, rule and group combinations kept on one line: a load balancer with many rules to one target. */
const MAX_LEGS = 24;
/** The worst findings named on a thing; the rest are counted. */
const TOP_FINDINGS = 5;
const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;
const isAddress = (s: string) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s);
const host = (s: string) => s.toLowerCase().replace(/\.$/, "");
const list = <T>(links: ProviderLinks, key: LinkKey) => links[key] as T[] | undefined;
const unique = <T>(xs: T[]) => [...new Set(xs)];

/** An inbound rule open to anyone, in words: "tcp 22", "tcp 8000-8100", "all traffic". */
function ruleText(r: { protocol: string; from: number | null; to: number | null }): string {
  if (r.protocol === "-1" || r.protocol === "all") return "all traffic";
  if (r.from == null || r.to == null) return r.protocol;
  return r.from === r.to ? `${r.protocol} ${r.from}` : `${r.protocol} ${r.from}-${r.to}`;
}

/** The column a cloud's resource row is drawn in; null for what isn't a thing on the map (identities, networks, rules, zones). */
function columnOf(row: ResourceRow): MapColumn | null {
  switch (row.group) {
    case "Compute":
      return "compute";
    case "Databases":
    case "Storage":
      return "data";
    case "Networking":
      return /security group|firewall|vpc|network$/i.test(row.kind) ? null : "edge";
    case "Edge":
      // What answers visitors (a CDN domain, a distribution, an API and the custom domain it answers at); a DNS zone isn't a thing here.
      return /cdn|distribution|custom domain|\bAPI$/i.test(row.kind) ? "edge" : null;
    default:
      return null;
  }
}

/**
 * Whether a row's exposure is decided by address ranges (a server's security groups, a database's whitelist): then
 * only its ranges say who gets in, and none means nobody. Anything else that is exposed is open to anyone.
 */
const byRanges = (row: ResourceRow): boolean => row.group !== "Networking" && /^(Public address|External address|Public endpoint)/.test(row.exposure ?? "");

/** Everything of one entity that a scan decides. */
export function mapStructure({ scans, workloads, buildersOf }: MapInput): MapStructure {
  const drafts = new Map<string, Draft>();
  const edges = new Map<string, MapEdge & { labels: Set<string> }>();
  const notes: string[] = [];
  const put = (d: Draft): Draft => {
    const had = drafts.get(d.node.id);
    if (had) return had;
    drafts.set(d.node.id, d);
    return d;
  };
  const link = (
    from: string,
    to: string,
    kind: MapEdge["kind"],
    label: string | null,
    flags: { proxied?: boolean; bypass?: boolean; group?: string; rule?: string } = {},
  ) => {
    if (from === to) return;
    const key = `${from}>${to}>${kind}`;
    const e = edges.get(key) ?? { from, to, kind, label: null, labels: new Set<string>() };
    if (label) e.labels.add(label);
    if (flags.proxied) e.proxied = true;
    if (flags.bypass) e.bypass = true;
    if (flags.group) e.groups = unique([...(e.groups ?? []), flags.group]);
    if (flags.rule) e.rules = unique([...(e.rules ?? []), flags.rule]);
    if (kind === "route" && (label || flags.group || flags.rule)) {
      const leg = { label, rule: flags.rule ?? null, group: flags.group ?? null };
      const legs = e.legs ?? [];
      if (legs.length < MAX_LEGS && !legs.some((l) => l.label === leg.label && l.rule === leg.rule && l.group === leg.group)) e.legs = [...legs, leg];
    }
    edges.set(key, e);
  };
  /** Private addresses a load balancer forwards to, by what holds them. */
  const privateTargets = new Map<string, string>();
  const imagesRun = new Map<string, string[]>();

  // What DNS records and load balancer targets are resolved to.
  const byAddress = new Map<string, string>();
  const byDnsName = new Map<string, string>();
  const byBucket = new Map<string, string>();
  const byServedHost = new Map<string, { id: string; label: string }[]>();
  const byInstance = new Map<string, string>();
  const byFunction = new Map<string, string>();
  /** A row by its account, region, kind and ID: what a workload or a function a load balancer forwards to is, exactly. */
  const byKind = new Map<string, string>();
  const lbByName = new Map<string, string>();
  const repoByName = new Map<string, { scan: EntityScan; row: RepoRow }>();
  const regionNames = new Map<string, string>();
  const balancers: { draft: Draft; lb: AwsLoadBalancerLink; scan: EntityScan }[] = [];
  const serve = (name: string, id: string, label: string) => byServedHost.set(host(name), [...(byServedHost.get(host(name)) ?? []), { id, label }]);
  /** A function something sends requests to: its row, else a box of its own by name. */
  const functionOf = (s: EntityScan, region: string, name: string): string =>
    byKind.get(`${s.accountId}|${region}|${FUNCTION_WORD[s.provider] ?? ""}|${name}`.toLowerCase()) ??
    byFunction.get(`${s.accountId}|${region}|${name}`.toLowerCase()) ??
    put({
      node: {
        ...base(s),
        id: `fn:${s.accountId}:${region}:${name}`,
        column: "compute",
        kind: FUNCTION_WORD[s.provider] ?? "Function",
        name,
        detail: null,
        ...section(s, region),
        link: null,
        exposure: null,
        facts: [],
      },
      ranges: [],
      exposed: false,
      fixed: [],
      match: { by: "resource", accountId: s.accountId, zone: region, id: name, name },
    }).node.id;

  const section = (s: EntityScan, place: string | null) => ({
    section: `${s.accountId}|${place ?? ""}`,
    sectionLabel: place ? `${s.account} · ${place === GLOBAL ? GLOBAL : (regionNames.get(`${s.accountId}|${place}`) ?? place)}` : s.account,
  });
  const base = (s: EntityScan) => ({ provider: s.provider, accountId: s.accountId, account: s.account, page: null, open: [] as string[] });

  for (const s of scans) for (const r of s.snap.resources?.regions ?? []) if (r.label) regionNames.set(`${s.accountId}|${r.name}`, r.label);

  // 1. What each cloud lists row by row: servers, functions, clusters, databases, buckets, load balancers, CDN domains.
  for (const s of scans)
    for (const row of s.snap.resources?.rows ?? []) {
      const column = columnOf(row);
      if (!column) continue;
      const ranged = byRanges(row);
      const d = put({
        node: {
          ...base(s),
          id: `res:${s.accountId}:${row.region}:${row.kind}:${row.id}`,
          column,
          kind: row.kind,
          name: row.name,
          detail: row.id !== row.name ? row.id : null,
          ...section(s, row.region),
          link: row.link,
          exposure: row.exposure,
          facts: row.facts,
          ...(row.identity ? { identity: row.identity } : {}),
          madeFrom: { resource: { region: row.region, kind: row.kind, id: row.id } },
        },
        ranges: row.ranges ?? [],
        exposed: !!row.exposure,
        fixed: row.exposure && !ranged ? [{ source: BUILT_IN.internet, how: [row.exposure] }] : [],
        match: { by: "resource", accountId: s.accountId, zone: row.region, id: row.id, name: row.name, byId: row.byId },
        ...(row.guardedBy?.length ? { guardedBy: row.guardedBy } : {}),
      });
      for (const ip of exposedAddresses(row.exposure)) byAddress.set(ip, d.node.id);
      if (column === "compute") {
        byInstance.set(`${s.accountId}|${row.id}`, d.node.id);
        byFunction.set(`${s.accountId}|${row.region}|${row.name}`.toLowerCase(), d.node.id);
        byKind.set(`${s.accountId}|${row.region}|${row.kind}|${row.id}`.toLowerCase(), d.node.id);
      }
      if (column === "edge") {
        lbByName.set(`${s.accountId}|${row.region}|${row.name}`, d.node.id);
        byDnsName.set(row.id.toLowerCase(), d.node.id);
        // "Internet-facing at alb-….alb.aliyuncs.com": the name DNS records point at.
        const named = /^Internet-facing at (\S+)$/.exec(row.exposure ?? "")?.[1];
        if (named && !isAddress(named)) byDnsName.set(host(named), d.node.id);
        // A CDN domain is the hostname it serves; a distribution is named by the address DNS records point at.
        if (/cdn/i.test(row.kind)) serve(row.name, d.node.id, "Served by the CDN");
        else if (row.name.includes(".") && !isAddress(row.name)) byDnsName.set(host(row.name), d.node.id);
      }
      // A bucket is found by the kind of endpoint its own cloud publishes, so a bucket of one cloud never answers for
      // a name in another's.
      if (column === "data" && row.group === "Storage")
        for (const [kind, what] of Object.entries(ENDPOINT))
          if (what.column === "data" && LINK_PROVIDER[what.list] === s.provider) byBucket.set(`${kind}:${row.name.toLowerCase()}`, d.node.id);
    }

  // 2. Load balancers, with their routing. One a cloud also lists as a row is that row, with what the routing adds.
  for (const s of scans)
    for (const key of LOAD_BALANCERS)
      for (const lb of list<AwsLoadBalancerLink>(s.snap.links ?? {}, key) ?? []) {
        const name = host(lb.dnsName);
        const known = byDnsName.get(name) ?? (isAddress(name) ? byAddress.get(name) : undefined) ?? lbByName.get(`${s.accountId}|${lb.region}|${lb.name}`);
        const listeners = unique(lb.listeners.map((l) => `${l.port ?? "?"} ${l.protocol}`));
        const d =
          (known ? drafts.get(known) : undefined) ??
          put({
            node: {
              ...base(s),
              id: `lb:${s.accountId}:${name}`,
              column: "edge",
              kind: LB_WORD[s.provider]?.[lb.type] ?? "Load balancer",
              name: lb.name,
              detail: lb.dnsName === lb.name ? null : lb.dnsName,
              ...section(s, lb.region),
              link: null,
              exposure: lb.internetFacing ? `Internet-facing at ${lb.dnsName}` : null,
              facts: [],
            },
            ranges: [],
            exposed: lb.internetFacing,
            fixed: [],
            match: { by: "resource", accountId: s.accountId, zone: lb.region, id: lb.name, name: lb.name },
          });
        d.exposed = lb.internetFacing;
        d.ranges = lb.ranges ?? [];
        // Without groups of its own (or in a scan from before ranges were kept), who gets in is what the scan concluded.
        d.fixed =
          !lb.internetFacing || d.ranges.length
            ? []
            : [
                lb.web === "cloudflare"
                  ? { source: BUILT_IN.cloudflare, how: ["Its security groups admit only Cloudflare's ranges on 80 and 443"] }
                  : lb.web === "other"
                    ? { source: BUILT_IN.unknown, how: ["Its security groups admit some public ranges on 80 and 443"] }
                    : { source: BUILT_IN.internet, how: [lb.web === "open" ? "Its security groups let anyone in on 80 or 443" : "Internet-facing"] },
              ];
        if (lb.internetFacing) d.node.open = listeners;
        d.node.facts = unique([
          ...d.node.facts.filter((f) => !f.startsWith("Listens on")),
          lb.internetFacing ? "" : "Internal: answers only inside its network",
          listeners.length ? `Listens on ${listeners.join(", ")}` : "No listeners",
          lb.waf === true ? "Behind a WAF web ACL" : lb.waf === false ? "No WAF web ACL" : "",
        ]).filter(Boolean);
        byDnsName.set(name, d.node.id);
        if (isAddress(name)) byAddress.set(name, d.node.id);
        lbByName.set(`${s.accountId}|${lb.region}|${lb.name}`, d.node.id);
        balancers.push({ draft: d, lb, scan: s });
      }

  // 3. Public addresses: what is open on the things already drawn, and the servers no row lists.
  for (const s of scans)
    for (const key of EXPOSURE)
      for (const e of list<AwsExposureLink>(s.snap.links ?? {}, key) ?? []) {
        const open = unique((e.open ?? []).map(ruleText));
        const inst = /^instance (?:(.+) \(([^()]+)\)|(\S+))$/.exec(e.resource);
        // An instance already drawn (a row, or another of its addresses) is that one, whichever address this is.
        const known = byAddress.get(e.ip) ?? (inst ? byInstance.get(`${s.accountId}|${inst[2] ?? inst[3]}`) : undefined);
        if (known) {
          const d = drafts.get(known)!;
          // A load balancer's listeners say what answers there; its groups' rules are in its ranges.
          if (d.node.column !== "edge") d.node.open = unique([...d.node.open, ...open]);
          // The first public address its own account lists for it.
          if (d.node.accountId === s.accountId && !d.node.madeFrom?.ip) d.node.madeFrom = { ...d.node.madeFrom, ip: e.ip };
          if (!d.ranges.length) d.ranges = e.ranges ?? [];
          byAddress.set(e.ip, known);
          continue;
        }
        const lbName = /^load balancer (.+)$/.exec(e.resource)?.[1];
        const lbId = lbName ? lbByName.get(`${s.accountId}|${e.region}|${lbName}`) : undefined;
        if (lbId) {
          byAddress.set(e.ip, lbId);
          continue;
        }
        // A NAT gateway sends traffic out and takes none in.
        if (lbName || /^NAT gateway/i.test(e.resource)) continue;
        // A database's own interface, where its cloud lists databases row by row: the database is drawn already, with
        // the ranges the same security groups let in.
        if (s.snap.resources && /^database /i.test(e.resource)) continue;
        // Anything else with a public address is drawn only when something is open on it.
        if (!inst && !open.length) continue;
        const id = inst ? (inst[2] ?? inst[3]) : e.ip;
        const d = put({
          node: {
            ...base(s),
            id: inst ? `inst:${s.accountId}:${id}` : `addr:${s.accountId}:${e.ip}`,
            column: "compute",
            kind: inst ? (INSTANCE_WORD[s.provider] ?? "Instance") : "Public address",
            name: inst ? (inst[1] ?? id) : e.resource,
            detail: inst ? (inst[1] ? id : null) : e.ip,
            ...section(s, e.region),
            link: null,
            exposure: `Public address ${e.ip}`,
            facts: [],
            open,
            madeFrom: { ip: e.ip },
          },
          ranges: e.ranges ?? [],
          exposed: true,
          fixed: [],
          match: { by: "resource", accountId: s.accountId, zone: e.region, id, name: inst?.[1] ?? id },
        });
        byAddress.set(e.ip, d.node.id);
        if (inst) byInstance.set(`${s.accountId}|${id}`, d.node.id);
      }

  // 4. Endpoints a DNS record can name, where no row lists them: distributions and buckets, known by name alone.
  for (const s of scans) {
    if (s.snap.resources) continue;
    for (const key of ENDPOINTS)
      for (const e of list<{ kind: string; name: string }>(s.snap.links ?? {}, key) ?? []) {
        const what = ENDPOINT[e.kind];
        if (!what) continue;
        const d = put({
          node: {
            ...base(s),
            id: `ep:${s.accountId}:${e.kind}:${e.name.toLowerCase()}`,
            column: what.column,
            kind: what.word,
            name: e.name,
            detail: null,
            ...section(s, GLOBAL),
            link: null,
            exposure: what.column === "edge" ? "Serves anyone who asks" : null,
            facts: [],
          },
          ranges: [],
          exposed: what.column === "edge",
          fixed: what.column === "edge" ? [{ source: BUILT_IN.internet, how: ["A CDN answers anyone"] }] : [],
          match: { by: "resource", accountId: s.accountId, zone: null, id: e.name, name: e.name },
        });
        if (what.column === "edge") byDnsName.set(e.name.toLowerCase(), d.node.id);
        else byBucket.set(`${e.kind}:${e.name.toLowerCase()}`, d.node.id);
      }
  }

  // 5. Hosted projects and Pages sites, with the hostnames each serves.
  for (const s of scans) {
    const projects = new Map<string, string>();
    for (const p of s.snap.projects ?? []) {
      const open = p.domains.length > 0 || p.productionUrls === "Public";
      const d = put({
        node: {
          ...base(s),
          id: `proj:${s.accountId}:${p.id}`,
          column: "compute",
          kind: "Project",
          name: p.name,
          detail: null,
          ...section(s, null),
          link: null,
          exposure: p.domains.length
            ? `Serves ${p.domains.length === 1 ? p.domains[0] : `${p.domains.length} domains`}`
            : open
              ? "Its deployment address is public"
              : null,
          facts: [
            p.framework ?? "",
            p.firewall === true ? "Firewall on" : p.firewall === false ? "Firewall off" : "",
            `Previews: ${p.previews}`,
            `Deployment addresses: ${p.productionUrls.toLowerCase()}`,
          ].filter(Boolean),
          madeFrom: { project: p.id },
        },
        ranges: [],
        exposed: open,
        fixed: open ? [{ source: BUILT_IN.internet, how: [p.domains.length ? "Its domains answer anyone" : "Its deployment address answers anyone"] }] : [],
        match: { by: "zone", accountId: s.accountId, zone: p.name },
      });
      projects.set(p.id, d.node.id);
      for (const name of p.domains) serve(name, d.node.id, "Served by the project");
    }
    for (const dom of s.snap.links?.vercelDomains ?? []) {
      const id = projects.get(dom.projectId);
      if (id && !byServedHost.get(host(dom.host))?.some((x) => x.id === id)) serve(dom.host, id, "Served by the project");
    }
    for (const r of s.snap.repos ?? []) {
      const owner = r.owner ?? s.snap.links?.githubOrgs?.[0] ?? "";
      repoByName.set(`${owner}/${r.name}`.toLowerCase(), { scan: s, row: r });
    }
    for (const p of [...(s.snap.links?.githubPages ?? []), ...(s.snap.links?.gitlabPages ?? [])]) {
      const name = p.repo.split("/").pop() ?? p.repo;
      const d = put({
        node: {
          ...base(s),
          id: `pages:${s.accountId}:${p.repo.toLowerCase()}`,
          column: "compute",
          kind: "Pages site",
          name,
          detail: null,
          ...section(s, null),
          link: null,
          page: `/repositories/${encodeURIComponent(s.accountId)}/${encodeURIComponent(name)}`,
          exposure: "A public site",
          facts: [],
          madeFrom: { repository: name },
        },
        ranges: [],
        exposed: true,
        fixed: [{ source: BUILT_IN.internet, how: ["A Pages site answers anyone"] }],
        match: { by: "zone", accountId: s.accountId, zone: name },
      });
      serve(p.host, d.node.id, "Served by the Pages site");
    }
  }

  /** A repository of a connected organization, drawn the first time something is built from it. */
  const repoNode = (full: string): string | null => {
    const found = repoByName.get(full.toLowerCase());
    if (!found) return null;
    const { scan: s, row } = found;
    const deps = row.dependencies;
    return put({
      node: {
        ...base(s),
        id: `repo:${s.accountId}:${row.name.toLowerCase()}`,
        column: "code",
        kind: "Repository",
        name: row.name,
        detail: null,
        ...section(s, null),
        link: row.url ?? null,
        page: `/repositories/${encodeURIComponent(s.accountId)}/${encodeURIComponent(row.name)}`,
        exposure: null,
        facts: [
          row.visibility,
          row.archived ? "Archived" : "",
          row.protection ? `Default branch: ${row.protection}` : "",
          deps?.exploited ? `${deps.exploited} known exploited ${deps.exploited === 1 ? "vulnerability" : "vulnerabilities"} in its dependencies` : "",
          deps?.vulns && deps.vulns.critical + deps.vulns.high > 0
            ? `${deps.vulns.critical} critical and ${deps.vulns.high} high vulnerabilities in its dependencies`
            : "",
        ].filter(Boolean),
        madeFrom: { repository: row.name },
      },
      ranges: [],
      exposed: false,
      fixed: [],
      match: { by: "zone", accountId: s.accountId, zone: row.name },
    }).node.id;
  };
  for (const s of scans)
    for (const p of s.snap.projects ?? []) {
      const repo = p.git ? repoNode(p.git) : null;
      if (repo) link(`proj:${s.accountId}:${p.id}`, repo, "built", "Deploys from");
    }

  // 6. Container workloads: what runs images, what is in them, and the repositories that build them.
  const names = new Map(scans.map((s) => [s.accountId, s]));
  const running: WorkloadRow[] =
    workloads ??
    scans.flatMap((s) =>
      WORKLOADS.flatMap((k) =>
        (list<WorkloadLink>(s.snap.links ?? {}, k) ?? []).map(
          (w): WorkloadRow => ({
            ...w,
            accountId: s.accountId,
            hosts: [],
            containers: w.containers.map((c) => ({ ...c, imageId: null, unscanned: null, vulns: null, exploited: 0 })),
          }),
        ),
      ),
    );
  const fronted = new Map<string, number>();
  /** The workload that registers in a load balancer's target group, by the load balancer's thing and the group's name. */
  const groupOwner = new Map<string, string>();
  for (const w of running) {
    const s = names.get(w.accountId);
    if (!s) continue;
    const direct = w.internet ? w.via.filter((v) => !/^load balancer /.test(v)) : [];
    const scanned = w.containers.filter((c) => c.vulns);
    const vulns: MapVulns | null = w.containers.length
      ? {
          images: w.containers.length,
          scanned: scanned.length,
          critical: scanned.reduce((n, c) => n + (c.vulns?.critical ?? 0), 0),
          high: scanned.reduce((n, c) => n + (c.vulns?.high ?? 0), 0),
          exploited: scanned.reduce((n, c) => n + c.exploited, 0),
        }
      : null;
    const images = unique(
      w.containers.map(
        (c) =>
          c.image
            .replace(/@sha256:.*/, "")
            .split("/")
            .slice(-1)[0],
      ),
    );
    const facts = [w.running != null ? `${w.running} running` : "", images.length ? `Runs ${images.slice(0, 3).join(", ")}` : ""].filter(Boolean);
    // A function or service its cloud also lists as a row is that row, with what it runs. One a cluster holds is the
    // row of its own kind in that cluster, or none: two clusters can each run a service of one name, and a workload
    // in a cluster is never the server or the function that happens to share its name. One nothing holds is the row
    // of its name, since a cloud's rows and its workloads don't always call a function the same thing.
    const row =
      byKind.get(`${w.accountId}|${w.region}|${w.kind}|${w.group ? `${w.group}/` : ""}${w.name}`.toLowerCase()) ??
      (w.group ? undefined : byFunction.get(`${w.accountId}|${w.region}|${w.name}`.toLowerCase()));
    const d =
      (row ? drafts.get(row) : undefined) ??
      put({
        node: {
          ...base(s),
          id: `wl:${w.accountId}:${w.region}:${w.group ?? ""}:${w.name}`,
          column: "compute",
          kind: w.kind,
          name: w.name,
          detail: w.group,
          ...section(s, w.region),
          link: w.link,
          exposure: w.internet ? `Reached from the internet through ${w.via.join(" and ")}` : null,
          facts: [],
        },
        ranges: [],
        exposed: direct.length > 0,
        fixed: direct.length ? [{ source: BUILT_IN.internet, how: direct }] : [],
        match: { by: "resource", accountId: w.accountId, zone: w.region, id: w.name, name: w.name },
      });
    d.node.facts = unique([...d.node.facts, ...facts]);
    d.node.vulns = vulns;
    // A row it is, or a box of its own: either way, the workload its account lists.
    if (d.node.accountId === w.accountId)
      d.node.madeFrom = { ...d.node.madeFrom, workload: { region: w.region, kind: w.kind, group: w.group ?? null, name: w.name } };
    for (const name of w.loadBalancers) {
      const lb = byDnsName.get(host(name));
      if (!lb) continue;
      link(lb, d.node.id, "route", null);
      fronted.set(lb, (fronted.get(lb) ?? 0) + 1);
      // The target groups it registers in: the load balancer's routes to those groups are routes to it.
      for (const g of w.targetGroups ?? []) groupOwner.set(`${lb}|${g}`, d.node.id);
    }
    for (const c of w.containers) {
      if (!c.imageId) continue;
      imagesRun.set(c.imageId, unique([...(imagesRun.get(c.imageId) ?? []), d.node.id]));
      for (const b of buildersOf?.(c.imageId) ?? []) {
        const repo = repoNode(b.repo);
        if (repo) link(d.node.id, repo, "built", b.how === "name" ? "Built from (by its name)" : "Built from");
      }
    }
  }

  // 7. What each load balancer forwards to, through which of its rules and target groups.
  for (const { draft, lb, scan: s } of balancers) {
    const layer7 = lb.type === "application" || lb.type === "classic";
    for (const l of lb.listeners)
      for (const r of l.routes ?? [])
        for (const t of r.targets ?? []) {
          const rule = ruleOf(r);
          const label = `${l.port ?? "?"} ${l.protocol}${t.port != null ? ` to port ${t.port}` : ""}`;
          const owner = t.group ? groupOwner.get(`${draft.node.id}|${t.group}`) : undefined;
          if (owner) {
            // The group a workload registers in: the line into the workload says which group and rule.
            link(draft.node.id, owner, "route", label, { group: t.group, rule });
            // A task's own address is the workload, not a thing of its own. An instance in the group (ECS on EC2)
            // is still the instance the task runs on, and keeps its own line.
            if (t.kind === "ip") {
              if (!t.publicIp) privateTargets.set(t.id, owner);
              continue;
            }
          }
          let to: string | undefined;
          if (t.kind === "alb") to = lbByName.get(`${s.accountId}|${lb.region}|${t.id}`);
          else if (t.kind === "lambda") to = functionOf(s, lb.region, t.id);
          else if (t.kind === "instance")
            to =
              byInstance.get(`${s.accountId}|${t.id}`) ??
              put({
                node: {
                  ...base(s),
                  id: `inst:${s.accountId}:${t.id}`,
                  column: "compute",
                  kind: INSTANCE_WORD[s.provider] ?? "Instance",
                  name: t.name ?? t.id,
                  detail: t.name ? t.id : null,
                  ...section(s, lb.region),
                  link: null,
                  exposure: t.publicIp ? `Public address ${t.publicIp}` : null,
                  facts: [],
                  ...(t.publicIp ? { madeFrom: { ip: t.publicIp } } : {}),
                },
                ranges: [],
                exposed: !!t.publicIp,
                fixed: [],
                match: { by: "resource", accountId: s.accountId, zone: lb.region, id: t.id, name: t.name ?? t.id },
              }).node.id;
          else {
            to = t.publicIp ? byAddress.get(t.publicIp) : undefined;
            // A task's own address behind a load balancer that fronts a workload is that workload, already drawn.
            if (!to && !t.publicIp && !t.name && fronted.get(draft.node.id)) continue;
            to ??= put({
              node: {
                ...base(s),
                id: `ipt:${s.accountId}:${lb.region}:${t.id}`,
                column: "compute",
                kind: "Address behind a load balancer",
                name: t.name ?? t.id,
                detail: t.name ? t.id : null,
                ...section(s, lb.region),
                link: null,
                exposure: t.publicIp ? `Public address ${t.publicIp}` : null,
                facts: [],
                ...(t.publicIp ? { madeFrom: { ip: t.publicIp } } : {}),
              },
              ranges: [],
              exposed: !!t.publicIp,
              fixed: [],
              match: null,
            }).node.id;
          }
          if (!to) continue;
          if (t.kind === "instance") byInstance.set(`${s.accountId}|${t.id}`, to);
          if (t.kind === "ip" && !t.publicIp) privateTargets.set(t.id, to);
          const bypass = lb.internetFacing && layer7 && !!t.publicIp && t.openOnPort === true;
          link(draft.node.id, to, "route", label, { bypass, group: t.group || undefined, rule });
          // What the scan saw open on the target's own address, when no exposure list said so.
          if (bypass) {
            const target = drafts.get(to)!;
            if (!target.node.open.length && t.port != null) target.node.open = [`tcp ${t.port}`];
          }
        }
  }

  // 7b. API Gateway APIs: the custom domains that map each, and what its routes send requests to. An API a scan lists as
  // a row is that row; the line from a custom domain says the API also answers at its own endpoint, around the domain.
  for (const s of scans)
    for (const api of APIS.flatMap((key) => list<AwsApiLink>(s.snap.links ?? {}, key) ?? [])) {
      const d =
        drafts.get(`res:${s.accountId}:${api.region}:${api.kind}:${api.id}`) ??
        put({
          node: {
            ...base(s),
            id: `api:${s.accountId}:${api.region}:${api.id}`,
            column: "edge",
            kind: api.kind,
            name: api.name,
            detail: api.id !== api.name ? api.id : null,
            ...section(s, api.region),
            link: null,
            exposure: api.endpoint ? `Internet-facing at ${api.endpoint}` : null,
            facts: [],
          },
          ranges: [],
          exposed: !!api.endpoint,
          fixed: api.endpoint ? [{ source: BUILT_IN.internet, how: [`Internet-facing at ${api.endpoint}`] }] : [],
          match: { by: "resource", accountId: s.accountId, zone: api.region, id: api.id, name: api.name, byId: true },
        });
      // Its resource policy's ranges, when its row has them, say who calls its own endpoint.
      if (d.ranges.length) d.fixed = [];
      if (api.endpoint) byDnsName.set(host(api.endpoint), d.node.id);
      for (const dom of api.domains) {
        const from = byDnsName.get(host(dom.name));
        if (from && from !== d.node.id) link(from, d.node.id, "route", "HTTPS", { rule: dom.path ? `/${dom.path}/*` : undefined, bypass: !!api.endpoint });
      }
      for (const t of api.targets) {
        const to =
          t.kind === "lambda"
            ? functionOf(s, api.region, t.id)
            : t.kind === "loadBalancer"
              ? lbByName.get(`${s.accountId}|${api.region}|${t.id}`)
              : (byDnsName.get(host(t.id).replace(/^dualstack\./, "")) ?? (isAddress(t.id) ? byAddress.get(t.id) : undefined));
        if (!to) continue;
        for (const r of t.routes) link(d.node.id, to, "route", "HTTPS", { rule: `${r.route}${r.open ? "" : " (callers authorized first)"}` });
      }
    }

  // 8. Hostnames: every name the entity's DNS, projects, Pages sites or Sonar know, and what each leads to.
  interface Named {
    zone: string | null;
    records: { service: string; scan: EntityScan; record: DnsHostRecord }[];
    points: string | null;
    owner: EntityScan | null;
  }
  const hosts = new Map<string, Named>();
  const named = (name: string): Named => {
    const key = host(name);
    let h = hosts.get(key);
    if (!h) hosts.set(key, (h = { zone: null, records: [], points: null, owner: null }));
    return h;
  };
  const zones = new Set<string>();
  for (const s of scans) {
    for (const [key, service] of Object.entries(DNS) as [LinkKey, string][])
      for (const r of list<DnsHostRecord>(s.snap.links ?? {}, key) ?? []) {
        // Names with a label that starts with an underscore (certificate validation, DKIM) aren't hostnames.
        if (/(^|\.)_/.test(r.host)) continue;
        const h = named(r.host);
        h.records.push({ service, scan: s, record: r });
        h.zone ??= host(r.zone);
        h.owner ??= s;
        zones.add(host(r.zone));
      }
    for (const h of s.snap.surface?.hosts ?? []) {
      const n = named(h.name);
      n.points ??= h.points;
      n.zone ??= host(h.domain);
      n.owner ??= s;
      zones.add(host(h.domain));
    }
  }
  const owners = new Map(scans.map((s) => [s.accountId, s]));
  for (const [name, served] of byServedHost) {
    const h = named(name);
    h.owner ??= owners.get(drafts.get(served[0].id)?.node.accountId ?? "") ?? null;
  }
  /** The zone a name without a record of its own belongs to: the longest of the entity's zones that holds it, else its last two labels. */
  const zoneOf = (name: string): string => {
    let best = "";
    for (const z of zones) if ((name === z || name.endsWith(`.${z}`)) && z.length > best.length) best = z;
    return best || name.split(".").slice(-2).join(".");
  };

  interface Lead {
    id: string;
    label: string;
    proxied: boolean;
  }
  const leadsOf = (name: string, hops = 0, seen = new Set<string>()): Lead[] => {
    if (seen.has(name)) return [];
    seen.add(name);
    const out: Lead[] = (byServedHost.get(name) ?? []).map((x) => ({ ...x, proxied: false }));
    const h = hosts.get(name);
    for (const { record: r } of h?.records ?? []) {
      if (r.type === "AAAA") continue;
      const t = host(r.target).replace(/^dualstack\./, "");
      const direct =
        (isAddress(t) ? byAddress.get(t) : undefined) ??
        byDnsName.get(t) ??
        ((): string | undefined => {
          const e = awsEndpointOf(t) ?? alibabaEndpointOf(t) ?? gcpEndpointOf(name, t);
          return e ? (byBucket.get(`${e.kind}:${e.name.toLowerCase()}`) ?? byDnsName.get(e.name.toLowerCase())) : undefined;
        })();
      if (direct) out.push({ id: direct, label: `${r.type} record`, proxied: r.proxied });
      else if (!isAddress(t) && hosts.has(t) && hops < MAX_HOPS)
        for (const next of leadsOf(t, hops + 1, seen)) out.push({ id: next.id, label: `${r.type} record, through ${t}`, proxied: r.proxied || next.proxied });
    }
    // Sonar's public DNS answer, for a name no connected account serves the DNS of.
    if (!h?.records.length)
      for (const ip of h?.points?.match(IPV4) ?? []) if (byAddress.has(ip)) out.push({ id: byAddress.get(ip)!, label: "A record", proxied: false });
    return out;
  };

  for (const [name, h] of hosts) {
    const leads = leadsOf(name);
    const zone = h.zone ?? zoneOf(name);
    const services = unique(h.records.map((r) => r.service));
    const points = unique(h.records.filter((r) => r.record.type !== "AAAA").map((r) => `${r.record.type} ${r.record.target}`));
    const proxied = h.records.some((r) => r.record.proxied);
    const id = `host:${name}`;
    put({
      node: {
        id,
        column: "names",
        kind: "Hostname",
        name,
        detail: null,
        provider: h.owner?.provider ?? null,
        accountId: h.owner?.accountId ?? null,
        account: h.owner?.account ?? null,
        section: `zone:${zone}`,
        sectionLabel: zone,
        link: null,
        page: null,
        exposure: null,
        open: [],
        facts: [
          ...points.slice(0, 3),
          points.length > 3 ? `${points.length} records in all` : "",
          proxied ? "Proxied by Cloudflare" : "",
          services.length ? `In ${services.join(" and ")}` : h.points ? "Found from outside (Sonar)" : "",
        ].filter(Boolean),
        ...(leads.length ? {} : { outside: true }),
        madeFrom: { hostname: name },
      },
      ranges: [],
      exposed: false,
      fixed: [],
      match: { by: "host", host: name },
    });
    for (const l of leads) link(id, l.id, "dns", l.label, { proxied: l.proxied });
  }

  // 9. What Shodan has seen at the addresses, where Sonar watches the entity.
  for (const s of scans)
    for (const a of s.snap.surface?.addresses ?? []) {
      const d = drafts.get(byAddress.get(a.ip) ?? "");
      if (!d || !a.shodan?.seen) continue;
      d.node.facts = unique([
        ...d.node.facts,
        a.shodan.ports.length ? `Shodan saw ports ${a.shodan.ports.slice(0, 8).join(", ")} open` : "",
        a.shodan.vulns ? `Shodan lists ${a.shodan.vulns} known ${a.shodan.vulns === 1 ? "vulnerability" : "vulnerabilities"} there` : "",
      ]).filter(Boolean);
    }

  // A cloud that lists no resources row by row (an AWS scan from before it did) is drawn from what it publishes for other platforms' checks.
  const partial = scans.filter((s) => !s.snap.resources && EXPOSURE.some((k) => list(s.snap.links ?? {}, k)));
  if (partial.length)
    notes.push(
      `${unique(partial.map((s) => PROVIDER_INFO[s.provider].label)).join(" and ")}: the map shows what has a public address, load balancers and what they forward to, container workloads, and the CDN distributions and buckets DNS can name. Servers and databases nothing outside reaches aren't listed one by one yet.`,
    );

  // An address the clouds hold is its thing's; a private one only a load balancer names, the target it was found as.
  const addresses = new Map(privateTargets);
  for (const [ip, id] of byAddress) addresses.set(ip, id);
  return {
    drafts: [...drafts.values()],
    edges: [...edges.values()].map(({ labels, ...e }) => ({ ...e, label: labels.size ? [...labels].slice(0, 4).join("; ") : null })),
    notes,
    addresses,
    images: imagesRun,
  };
}

/** A load balancer rule's conditions in words, when it has any: "api.example.com /v1/*", with whether visitors sign in first. */
function ruleOf(r: { rule: string; hosts: string[]; paths: string[]; conditions: string[]; authenticates: boolean }): string | undefined {
  const when = [r.hosts.join(" or "), r.paths.join(" or "), r.conditions.join(", ")].filter(Boolean).join(" ");
  if (!when && !r.authenticates) return undefined;
  return `${when || "any request"}${r.authenticates ? " (signs visitors in first)" : ""}`;
}

/**
 * Whether a finding is about a thing, by the thing's way of being matched: the rule itself, for one thing and one
 * finding. Every finding is placed through `thingsNamed`, which answers the same for every thing at once.
 */
export function findingNames(m: Match | null, f: Pick<Finding, "accountId" | "zone" | "resource">): boolean {
  if (!m) return false;
  if (m.by === "host") return m.host === f.resource.split(/\s/)[0].toLowerCase();
  if (m.accountId !== f.accountId) return false;
  const place = f.zone ?? GLOBAL;
  if (m.by === "zone") return m.zone === place;
  if (m.zone != null && m.zone !== place) return false;
  return m.byId ? namedById(f.resource, m.id) : namedBy(f.resource, m.id, m.name);
}

/** The things of one account and place, by what a finding's resource has to say to name them. */
interface Pool {
  /** By ID: the resource is the ID, or holds "(ID)". */
  ids: Map<string, number[]>;
  /** By ID, for a thing matched by its ID alone: the resource starts "ID (". */
  opened: Map<string, number[]>;
  /** By name, for a thing a finding may name by its name: the resource is the name, starts with it or ends with it. */
  names: Map<string, number[]>;
  /** By the ID of a rule that guards them (`guardedThings`). */
  guards: Map<string, number[]>;
}

/**
 * A structure's things by how findings name them, so a finding is placed by looking its resource up, not by asking
 * every thing in turn. Asking was the things of a place times its findings: with a registry's image findings and a
 * cluster's workloads in one region, millions of comparisons on every request that draws the map or lists paths.
 */
interface Matcher {
  hosts: Map<string, number[]>;
  zones: Map<string, number[]>;
  pools: Map<string, Pool>;
}
const matchers = new WeakMap<MapStructure, Matcher>();
/** An account and a place as one key; a null place is the things of any place. No name holds the separator. */
const poolKey = (accountId: string, zone: string | null) => `${accountId}\u0000${zone ?? "\u0000"}`;

function matcherOf(structure: MapStructure): Matcher {
  let m = matchers.get(structure);
  if (m) return m;
  m = { hosts: new Map(), zones: new Map(), pools: new Map() };
  const add = (map: Map<string, number[]>, key: string, n: number) => {
    const list = map.get(key);
    if (list) list.push(n);
    else map.set(key, [n]);
  };
  const pool = (key: string): Pool => {
    let found = m!.pools.get(key);
    if (!found) m!.pools.set(key, (found = { ids: new Map(), opened: new Map(), names: new Map(), guards: new Map() }));
    return found;
  };
  structure.drafts.forEach(({ match, guardedBy }, n) => {
    if (!match) return;
    if (match.by === "host") return add(m!.hosts, match.host, n);
    if (match.by === "zone") return add(m!.zones, poolKey(match.accountId, match.zone), n);
    const mine = pool(poolKey(match.accountId, match.zone));
    add(mine.ids, match.id, n);
    if (match.byId) add(mine.opened, match.id, n);
    else add(mine.names, match.name, n);
    if (match.zone != null) for (const g of new Set(guardedBy ?? [])) add(mine.guards, g, n);
  });
  matchers.set(structure, m);
  return m;
}

/** A finding's resource as `names` and `namedById` read it: itself, what it holds in brackets, and what it starts and ends with. */
function partsOf(resource: string): { inBrackets: string[]; before: { text: string; bracket: boolean }[]; after: string[] } {
  const inBrackets: string[] = [];
  const opens: number[] = [];
  for (let i = resource.indexOf("("); i !== -1; i = resource.indexOf("(", i + 1)) opens.push(i);
  if (opens.length)
    for (let close = resource.indexOf(")"); close !== -1; close = resource.indexOf(")", close + 1))
      for (const open of opens) if (open < close) inBrackets.push(resource.slice(open + 1, close));
  const before: { text: string; bracket: boolean }[] = [];
  const after: string[] = [];
  for (let i = resource.indexOf(" "); i !== -1; i = resource.indexOf(" ", i + 1)) {
    before.push({ text: resource.slice(0, i), bracket: resource[i + 1] === "(" });
    after.push(resource.slice(i + 1));
  }
  return { inBrackets, before, after };
}

/** The things a finding names (`findingNames`), by their place in the structure, in its order. */
function thingsNamed(structure: MapStructure, f: Pick<Finding, "accountId" | "zone" | "resource">): number[] {
  const m = matcherOf(structure);
  const place = f.zone ?? GLOBAL;
  const found = new Set<number>();
  const take = (list: number[] | undefined) => {
    if (list) for (const n of list) found.add(n);
  };
  take(m.hosts.get(f.resource.split(/\s/)[0].toLowerCase()));
  take(m.zones.get(poolKey(f.accountId, place)));
  let parts: ReturnType<typeof partsOf> | null = null;
  for (const key of [poolKey(f.accountId, place), poolKey(f.accountId, null)]) {
    const pool = m.pools.get(key);
    if (!pool) continue;
    parts ??= partsOf(f.resource);
    take(pool.ids.get(f.resource));
    take(pool.names.get(f.resource));
    for (const id of parts.inBrackets) take(pool.ids.get(id));
    for (const b of parts.before) {
      take(pool.names.get(b.text));
      if (b.bracket) take(pool.opened.get(b.text));
    }
    for (const name of parts.after) take(pool.names.get(name));
  }
  return found.size > 1 ? [...found].sort((a, b) => a - b) : [...found];
}

/** The things a finding is about, by the same rules `mapView` counts each thing's open findings with. */
export function thingsOf(structure: MapStructure, f: Pick<Finding, "accountId" | "zone" | "resource">): string[] {
  const ids = thingsNamed(structure, f).map((n) => structure.drafts[n].node.id);
  // An address the finding names is about what holds it, in whichever account: Sonar's, Cloudflare's and Security
  // Center's findings name an origin or a server by its address alone. A private address only in the finding's own
  // account, since two networks of one entity can use the same one.
  for (const word of f.resource.split(/[\s(),;]+/)) {
    const held = structure.addresses.get(word);
    if (!held || ids.includes(held)) continue;
    if (isInternal(word) && structure.drafts.find((d) => d.node.id === held)?.node.accountId !== f.accountId) continue;
    ids.push(held);
  }
  return ids;
}

/**
 * The things a finding about what guards them is about: a security group's finding ("reports (sg-…)") is about the
 * instances and services that use it, in the same account and place. Security groups aren't drawn on the map.
 */
export function guardedThings(structure: MapStructure, f: Pick<Finding, "accountId" | "zone" | "resource">): string[] {
  const guards = matcherOf(structure).pools.get(poolKey(f.accountId, f.zone ?? GLOBAL))?.guards;
  if (!guards?.size) return [];
  // `namedById`, for every rule at once: the resource is the rule's ID, starts "ID (" or holds "(ID)".
  const { inBrackets, before } = partsOf(f.resource);
  const found = new Set<number>(guards.get(f.resource));
  for (const id of inBrackets) for (const n of guards.get(id) ?? []) found.add(n);
  for (const b of before) if (b.bracket) for (const n of guards.get(b.text) ?? []) found.add(n);
  return [...found].sort((a, b) => a - b).map((n) => structure.drafts[n].node.id);
}

const sourceKind = (label: string): MapSource["kind"] =>
  label === BUILT_IN.internet
    ? "internet"
    : label === BUILT_IN.cloudflare
      ? "cloudflare"
      : label === BUILT_IN.unknown
        ? "unknown"
        : isOwnLabel(label)
          ? "own"
          : "known";

/**
 * The map as it reads now: the structure, with who each thing lets in by the entity's known addresses and its open
 * findings. With `inView`, only what those accounts hold is drawn, with what leads to it and what it leads to.
 */
export function mapView(structure: MapStructure, book: AddressBook, findings: Finding[], inView: Set<string> | null = null): MapView {
  // Each thing's open findings, in the order they were given: every finding is looked up once (`thingsNamed`).
  const about: (Finding[] | undefined)[] = new Array(structure.drafts.length);
  for (const f of findings) {
    if (f.settled) continue;
    for (const n of thingsNamed(structure, f)) (about[n] ??= []).push(f);
  }
  const hrefOf = (m: Match | null): string | null => {
    if (!m) return null;
    const q = new URLSearchParams();
    if (m.by !== "host") q.set("account", m.accountId);
    if (m.by !== "host" && m.zone != null) q.set("zone", m.zone);
    if (m.by !== "zone") q.set("q", m.by === "host" ? m.host : m.id);
    return `/findings?${q}`;
  };

  const spelled = new Map<string, string>();
  let nodes = structure.drafts.map((d, at): MapNode => {
    const reach = new Map<string, Set<string>>();
    // Sources someone outside the entity is behind: the others are only its own public addresses.
    const outside = new Set<string>();
    const let_in = (label: string, how: string[], own = false) => {
      // Tags are the same whatever their capitals: the first spelling seen names the source.
      const source = spelled.get(label.toLowerCase()) ?? label;
      spelled.set(label.toLowerCase(), source);
      const set = reach.get(source) ?? new Set<string>();
      for (const h of how) set.add(h);
      reach.set(source, set);
      if (!own) outside.add(source);
    };
    if (d.exposed) {
      for (const f of d.fixed) let_in(f.source, f.how);
      for (const r of book.admits(d.ranges)?.ranges ?? [])
        for (const label of r.labels) if (label !== BUILT_IN.private) let_in(label, label === BUILT_IN.internet ? [] : [r.range], onlyOwn(r, label));
      // What a scan saw open to anyone, where its ranges don't say so (a scan from before ranges were kept).
      if (d.node.open.length && d.node.column !== "edge" && !reach.has(BUILT_IN.internet)) let_in(BUILT_IN.internet, []);
      const anyone = reach.get(BUILT_IN.internet);
      if (anyone && !anyone.size) for (const o of d.node.open.length ? d.node.open : ["0.0.0.0/0"]) anyone.add(o);
    }
    const mine = (about[at] ?? []).sort((a, b) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity]);
    return {
      ...d.node,
      // Only what the internet can reach is "open to anyone": a rule open to anyone on a thing nobody outside reaches isn't.
      open: reach.has(BUILT_IN.internet) ? d.node.open : [],
      reach: sortLabels(reach.keys()).map((source) => ({ source, how: [...reach.get(source)!], ...(outside.has(source) ? {} : { own: true as const }) })),
      findings: mine.length ? countBySeverity(mine) : emptyCounts(),
      top: mine.slice(0, TOP_FINDINGS).map((f): MapFinding => ({ fingerprint: f.fingerprint, checkId: f.checkId, title: f.title, severity: f.severity })),
      findingsHref: mine.length ? hrefOf(d.match) : null,
    };
  });

  let edges = structure.edges;
  if (inView) {
    // What the accounts in view hold, what leads to it, and what it leads to. Each way starts from what they hold, so
    // another account's thing that only shares a repository or a target with theirs stays out.
    const held = nodes.filter((n) => n.accountId && inView.has(n.accountId)).map((n) => n.id);
    const keep = new Set(held);
    for (const [from, to] of [
      ["from", "to"],
      ["to", "from"],
    ] as const) {
      const next = new Map<string, string[]>();
      for (const e of edges) {
        const list = next.get(e[from]);
        if (list) list.push(e[to]);
        else next.set(e[from], [e[to]]);
      }
      const seen = new Set(held);
      const walk = [...held];
      for (let id = walk.pop(); id; id = walk.pop())
        for (const n of next.get(id) ?? [])
          if (!seen.has(n)) {
            seen.add(n);
            keep.add(n);
            walk.push(n);
          }
    }
    nodes = nodes.filter((n) => keep.has(n.id));
    edges = edges.filter((e) => keep.has(e.from) && keep.has(e.to));
  }

  const reaches = new Map<string, number>();
  const shared = new Set<string>();
  for (const n of nodes)
    for (const r of n.reach) {
      reaches.set(r.source, (reaches.get(r.source) ?? 0) + 1);
      if (!r.own && isOwnLabel(r.source)) shared.add(r.source);
    }
  // The internet first, then Cloudflare, then the names people gave, the entity's own addresses, and addresses nobody named.
  const rank = (s: MapSource) => ({ internet: 0, cloudflare: 1, known: 2, own: 3, unknown: 4 })[s.kind];
  const sources = [...reaches]
    .map(([label, n]): MapSource => ({ label, kind: sourceKind(label), reaches: n, ...(shared.has(label) ? { shared: true as const } : {}) }))
    .sort((a, b) => rank(a) - rank(b) || b.reaches - a.reaches || a.label.localeCompare(b.label));
  return { sources, nodes, edges, notes: structure.notes };
}
