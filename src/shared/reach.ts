// How a thing is reached, and where it leads: paths through one entity's map
// (src/shared/map.ts). A request starts with whoever a thing's own rules let in
// (the internet, Cloudflare, a tag of the known addresses), often at a name in
// public DNS, and goes through load balancers, their rules and target groups, to
// what runs: "app.example.com, proxied by Cloudflare → web-alb, 443 HTTPS to
// target group web → ECS service checkout → the image it runs". Each thing gets
// every path to it, from its first step, and everything it leads to as a tree.
//
// It reads a map that is already made and sends nothing anywhere, so it is
// portable: the server answers an image's, a finding's, a zone's or a resource's
// paths with it (src/server/routes/reach.ts), and the Map page lists a picked
// thing's paths from the map it already holds.

import type { MapColumn, MapEdge, MapNode, MapReach, MapView, MapVulns } from "./map.ts";
import { BUILT_IN } from "./known-addresses.ts";
import type { ProviderId } from "./providers.ts";
import type { SeverityCounts } from "./severity.ts";

/** One step of a path: a thing, and how the step before leads to it. */
export interface ReachHop {
  id: string;
  column: MapColumn;
  kind: string;
  name: string;
  detail: string | null;
  provider: ProviderId | null;
  accountId: string | null;
  account: string | null;
  /** Its account and region, or the DNS zone of a name. */
  place: string;
  link: string | null;
  page: string | null;
  exposure: string | null;
  /** What anyone on the internet can reach there: "tcp 22". */
  open: string[];
  /** Who its own rules let in, with at most a few ports or ranges each. */
  reach: MapReach[];
  findings: SeverityCounts;
  findingsHref: string | null;
  vulns: MapVulns | null;
  /** How the step before leads here: "CNAME record", "443 HTTPS to port 8080". Null on a path's first step. */
  via: string | null;
  /** The target groups the load balancer before it forwards through. */
  groups: string[];
  /** The conditions of the load balancer's rules that send requests here ("api.example.com /v1/*"); empty for its default. */
  rules: string[];
  /** The name before it is proxied by Cloudflare. */
  proxied: boolean;
  /** It has a public address anyone can reach on the port the load balancer forwards to: the load balancer can be skipped. */
  bypass: boolean;
}

/** A name in public DNS that leads to a path's first step. */
export interface ReachName {
  name: string;
  /** "CNAME record", "A record, through www.example.com", "Served by the project". */
  via: string | null;
  proxied: boolean;
  findings: SeverityCounts;
  findingsHref: string | null;
}

/** One way to the thing. */
export interface ReachPath {
  /** Who can take it: whoever its first step lets in, with the ports or ranges. Empty: nobody outside can. */
  from: MapReach[];
  /** Anyone on the internet can take it: its first step lets the internet in, or Cloudflare's ranges behind a name Cloudflare proxies. */
  open: boolean;
  /** Names in public DNS that lead to its first step, the proxied ones first. */
  names: ReachName[];
  /** The names past the ones listed, by name alone. */
  otherNames: string[];
  /** Its steps, from the first to the thing itself. */
  hops: ReachHop[];
}

/** What a thing leads to, as a tree. */
export interface ReachBranch {
  hop: ReachHop;
  next: ReachBranch[];
}

/**
 * internet: anyone on the internet can reach it, directly or through something. restricted: only some addresses
 * (a tag, Cloudflare's ranges, addresses nobody named). internal: nothing outside can. none: requests don't reach
 * it at all (a repository), or a name that leads outside the connected accounts.
 */
export type ReachVerdict = "internet" | "restricted" | "internal" | "none";

export interface ThingReach {
  thing: ReachHop & { facts: string[]; outside: boolean };
  verdict: ReachVerdict;
  /** The verdict and the way that matters most, in a sentence. */
  summary: string;
  paths: ReachPath[];
  /** Where it leads: a name's load balancer, a load balancer's targets, what those run. */
  leadsTo: ReachBranch[];
  /** The repositories what it runs is built from. */
  builtFrom: ReachHop[];
  /** Paths and steps past the limits, left out. */
  more: number;
}

/** GET /api/reach: how one thing, or each of several (the workloads an image runs in, a zone's names), is reached. */
export interface ReachResponse {
  entityId: number;
  entity: string;
  things: ThingReach[];
  /** Things past the ones answered for. */
  more: number;
  /** Why there is nothing to show, when there isn't. */
  note: string | null;
}

/** The map's lines, by where they start and end. Made once per map. */
export interface ReachGraph {
  nodes: Map<string, MapNode>;
  into: Map<string, MapEdge[]>;
  out: Map<string, MapEdge[]>;
}

export const MAX_PATHS = 24;
const MAX_DEPTH = 6;
const MAX_NAMES = 12;
/** Names a path carries by name alone, past the listed ones: a wildcard load balancer can have hundreds. */
const MAX_OTHER_NAMES = 500;
const MAX_BRANCHES = 80;
/** Ports or ranges a step names under each source; the rest are counted. */
const MOST_HOW = 6;

export function reachGraph(view: Pick<MapView, "nodes" | "edges">): ReachGraph {
  const into = new Map<string, MapEdge[]>();
  const out = new Map<string, MapEdge[]>();
  for (const e of view.edges) {
    into.set(e.to, [...(into.get(e.to) ?? []), e]);
    out.set(e.from, [...(out.get(e.from) ?? []), e]);
  }
  return { nodes: new Map(view.nodes.map((n) => [n.id, n])), into, out };
}

const trimmed = (reach: MapReach[]): MapReach[] =>
  reach.map((r) => (r.how.length > MOST_HOW ? { source: r.source, how: [...r.how.slice(0, MOST_HOW), `and ${r.how.length - MOST_HOW} more`] } : r));

function hopOf(n: MapNode, e: MapEdge | null): ReachHop {
  return {
    id: n.id,
    column: n.column,
    kind: n.kind,
    name: n.name,
    detail: n.detail,
    provider: n.provider,
    accountId: n.accountId,
    account: n.account,
    place: n.sectionLabel,
    link: n.link,
    page: n.page,
    exposure: n.exposure,
    open: n.open,
    reach: trimmed(n.reach),
    findings: n.findings,
    findingsHref: n.findingsHref,
    vulns: n.vulns ?? null,
    via: e?.label ?? null,
    groups: e?.groups ?? [],
    rules: e?.rules ?? [],
    proxied: !!e?.proxied,
    bypass: !!e?.bypass,
  };
}

const lets = (reach: MapReach[], label: string) => reach.some((r) => r.source === label);

/** Anyone on the internet gets in: the internet itself, or Cloudflare's ranges when a name Cloudflare proxies leads there. */
const openTo = (reach: MapReach[], proxied: boolean) => lets(reach, BUILT_IN.internet) || (proxied && lets(reach, BUILT_IN.cloudflare));

function pathOf(g: ReachGraph, chain: string[], edges: MapEdge[], names: MapEdge[]): ReachPath {
  const head = g.nodes.get(chain[0])!;
  const listed = names
    .map((e): ReachName => {
      const n = g.nodes.get(e.from)!;
      return { name: n.name, via: e.label, proxied: !!e.proxied, findings: n.findings, findingsHref: n.findingsHref };
    })
    .sort((a, b) => Number(b.proxied) - Number(a.proxied) || a.name.localeCompare(b.name));
  return {
    from: trimmed(head.reach),
    open: openTo(
      head.reach,
      listed.some((n) => n.proxied),
    ),
    names: listed.slice(0, MAX_NAMES),
    otherNames: listed.slice(MAX_NAMES, MAX_OTHER_NAMES).map((n) => n.name),
    hops: chain.map((id, i) => hopOf(g.nodes.get(id)!, i ? edges[i - 1] : null)),
  };
}

/**
 * Every way to a thing, from its first step. A step is a first step when its own rules let someone in or a name in
 * public DNS leads to it; the walk goes on back through what forwards to it, so a server behind a load balancer has
 * both the way through the load balancer and, if it lets anyone in itself, the direct one.
 */
export function pathsInto(g: ReachGraph, id: string): { paths: ReachPath[]; more: number } {
  const paths: ReachPath[] = [];
  let more = 0;
  const visit = (chain: string[], edges: MapEdge[]) => {
    const head = g.nodes.get(chain[0]);
    if (!head) return;
    const into = g.into.get(head.id) ?? [];
    const names = into.filter((e) => e.kind === "dns" && g.nodes.get(e.from)?.column === "names");
    if (head.reach.length || names.length) {
      if (paths.length < MAX_PATHS) paths.push(pathOf(g, chain, edges, names));
      else more++;
    }
    if (chain.length > MAX_DEPTH) return;
    // Names are listed with the step they lead to, not walked: they are where a request starts, not a step on the way.
    for (const e of into) if (e.kind === "route" && !chain.includes(e.from)) visit([e.from, ...chain], [e, ...edges]);
  };
  visit([id], []);
  paths.sort(
    (a, b) =>
      Number(b.open) - Number(a.open) ||
      Number(b.from.length > 0) - Number(a.from.length > 0) ||
      a.hops.length - b.hops.length ||
      b.names.length - a.names.length,
  );
  return { paths, more };
}

/** Everything a thing leads to: a name to its load balancer, a load balancer to its targets, on to what they forward to. */
export function leadsFrom(g: ReachGraph, id: string): { leadsTo: ReachBranch[]; more: number } {
  const seen = new Set([id]);
  let left = MAX_BRANCHES;
  let more = 0;
  const grow = (from: string, depth: number): ReachBranch[] => {
    if (depth >= MAX_DEPTH) return [];
    const out: ReachBranch[] = [];
    for (const e of g.out.get(from) ?? []) {
      if (e.kind === "built" || seen.has(e.to)) continue;
      const n = g.nodes.get(e.to);
      if (!n) continue;
      if (left <= 0) {
        more++;
        continue;
      }
      left--;
      seen.add(e.to);
      out.push({ hop: hopOf(n, e), next: [] });
    }
    // Breadth first, so a wide load balancer lists all its targets before any of them goes deeper.
    for (const b of out) b.next = grow(b.hop.id, depth + 1);
    return out;
  };
  return { leadsTo: grow(id, 0), more };
}

/** A step's "how" that is a port or a protocol ("443 HTTPS", "tcp 22"), not a sentence. */
const PORTS = /^(tcp|udp|icmp|all|any|\d)/i;

const sourceText = (label: string) => (label === BUILT_IN.internet ? "the internet" : label === BUILT_IN.unknown ? "addresses nobody named" : label);

/** A path in a few words: "app.example.com → web-alb", or "directly, on tcp 22". */
export function pathText(p: ReachPath): string {
  const steps = p.hops.slice(0, -1).map((h) => h.name);
  const others = p.names.length + p.otherNames.length - 1;
  const name = p.names[0] ? `${p.names[0].name}${others > 0 ? ` (and ${others} more ${others === 1 ? "name" : "names"})` : ""}` : null;
  if (!name && !steps.length) {
    const how = p.from.find((r) => r.source === BUILT_IN.internet)?.how ?? p.from[0]?.how ?? [];
    if (!how.length) return "directly";
    // Ports read "on tcp 22"; what a bucket or an endpoint says of itself reads as it is.
    return PORTS.test(how[0]) ? `directly, on ${how.slice(0, 3).join(", ")}` : `directly (${how[0].charAt(0).toLowerCase()}${how[0].slice(1)})`;
  }
  return [name, ...steps].filter(Boolean).join(" → ") + (p.names.some((n) => n.proxied) ? ", through Cloudflare's proxy" : "");
}

function verdictOf(thing: MapNode, paths: ReachPath[], leads: ReachBranch[]): ReachVerdict {
  if (thing.column === "code" || thing.outside) return "none";
  if (thing.column === "names") {
    // A name is as reachable as what it leads to first.
    if (leads.some((b) => openTo(b.hop.reach, b.hop.proxied))) return "internet";
    return leads.some((b) => b.hop.reach.length) ? "restricted" : "internal";
  }
  if (paths.some((p) => p.open)) return "internet";
  return paths.some((p) => p.from.length) ? "restricted" : "internal";
}

function summaryOf(thing: MapNode, verdict: ReachVerdict, paths: ReachPath[], leads: ReachBranch[]): string {
  if (thing.column === "code") return "A repository: requests don't reach it, but what is built from it runs where they do.";
  if (thing.outside) return "It leads to nothing in the connected accounts: another company's service, or a record left behind.";
  if (thing.column === "names") {
    const first = leads.map((b) => b.hop.name);
    if (!first.length) return "A name in public DNS that leads to nothing Keelson can follow.";
    const to = `${first.slice(0, 2).join(" and ")}${first.length > 2 ? ` and ${first.length - 2} more` : ""}`;
    if (verdict === "internet") return `Anyone on the internet can follow it to ${to}.`;
    if (verdict === "restricted") return `It leads to ${to}, which only lets some addresses in.`;
    return `It leads to ${to}, which nothing outside can connect to.`;
  }
  if (verdict === "internet") {
    const ways = paths.filter((p) => p.open);
    const listed = ways.slice(0, 2).map(pathText).join("; ");
    return `Anyone on the internet can reach it${ways.length > 1 ? `, ${ways.length} ways` : ""}: ${listed}${ways.length > 2 ? "; and more" : ""}.`;
  }
  if (verdict === "restricted") {
    const who = [...new Set(paths.flatMap((p) => p.from.map((r) => r.source)))].map(sourceText);
    return `Only some addresses can reach it: ${who.slice(0, 4).join(", ")}${who.length > 4 ? ` and ${who.length - 4} more` : ""}.`;
  }
  if (paths.some((p) => p.names.length)) return "Names in public DNS lead to it, but nothing outside can connect to it.";
  return "Nothing outside reaches it, as far as the latest scans show.";
}

/** How one thing on the map is reached, where it leads, and what it is built from. Null for a thing the map doesn't hold. */
export function reachOf(g: ReachGraph, id: string): ThingReach | null {
  const n = g.nodes.get(id);
  if (!n) return null;
  const { paths, more: pathsLeft } = n.column === "names" ? { paths: [], more: 0 } : pathsInto(g, id);
  const { leadsTo, more: stepsLeft } = leadsFrom(g, id);
  const verdict = verdictOf(n, paths, leadsTo);
  return {
    thing: { ...hopOf(n, null), facts: n.facts, outside: !!n.outside },
    verdict,
    summary: summaryOf(n, verdict, paths, leadsTo),
    paths,
    leadsTo,
    builtFrom: (g.out.get(id) ?? []).filter((e) => e.kind === "built" && g.nodes.has(e.to)).map((e) => hopOf(g.nodes.get(e.to)!, e)),
    more: pathsLeft + stepsLeft,
  };
}

/** The order things are answered in: what anyone can reach first, then what some can, then the rest. */
export const VERDICT_RANK: Record<ReachVerdict, number> = { internet: 0, restricted: 1, internal: 2, none: 3 };
