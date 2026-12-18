// How a thing is reached, and where it leads: paths through one entity's map
// (src/shared/map.ts). A request starts with whoever a thing's own rules let in
// (the internet, Cloudflare, a tag of the known addresses), often at a name in
// public DNS, and goes through load balancers, their rules and target groups, to
// what runs: "app.example.com, proxied by Cloudflare → web-alb, 443 HTTPS to
// target group web → ECS service checkout → the image it runs". Each thing gets
// every path to it, from its first step, and everything it leads to as a tree,
// and every route through it one by one (routesOf): each source, each name and
// the step's own address, each target group, on to what it forwards to, as the
// boxes and lines of a diagram (laid out by src/shared/route-layout.ts).
//
// It reads a map that is already made and sends nothing anywhere, so it is
// portable: the server answers an image's, a finding's, a zone's or a resource's
// paths with it (src/server/routes/reach.ts), and the Map page lists a picked
// thing's paths from the map it already holds.

import { fromOutside, type MapColumn, type MapEdge, type MapLeg, type MapNode, type MapReach, type MapView, type MapVulns } from "./map.ts";
import { BUILT_IN, isOwnLabel, labelText, sortLabels } from "./known-addresses.ts";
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
  /** Every route through it, one by one, as a diagram. */
  routes: RouteMap;
  /** Paths and steps past the limits, left out. */
  more: number;
}

/**
 * A box of the route diagram. source: who sends the request (the internet, Cloudflare, a tag of the known addresses,
 * addresses nobody named). name: a name in public DNS. more: the names past the ones drawn, in one box. step: a thing
 * on the map. group: a load balancer's target group.
 */
export interface RouteNode {
  id: string;
  role: "source" | "name" | "more" | "step" | "group";
  /** The thing the diagram is about. */
  focus: boolean;
  name: string;
  /** What it is, in a few words: "Application load balancer · mock-aws · eu-west-1", "Target group". */
  sub: string | null;
  provider: ProviderId | null;
  /** A source's label, which picks its colour: BUILT_IN's, or a tag. */
  source: string | null;
  link: string | null;
  page: string | null;
  findings: SeverityCounts | null;
  findingsHref: string | null;
  vulns: MapVulns | null;
  /** A target group's listeners and rules ("443 HTTPS when api.example.com /v1/*"); the names a "more" box stands for. */
  lines: string[];
}

/** A line of the route diagram. */
export interface RouteEdge {
  from: string;
  to: string;
  /** A few words on the line: "tcp 443", "CNAME record", "443 HTTPS". */
  label: string | null;
  /** Everything the line says, for its hint. */
  title: string | null;
  /** proxied: through Cloudflare's proxy. skips: a way past Cloudflare or a load balancer. idle: it leads there, but nobody outside can connect. */
  style: "plain" | "proxied" | "skips" | "idle";
  /** The source a line starts at, which gives it its colour. */
  source: string | null;
}

/** One route: the boxes a request goes through, from who sends it to the last step. */
export interface ReachRoute {
  nodes: string[];
  /** Anyone on the internet can take it. */
  open: boolean;
  /** Only the entity's own addresses can take it: its private machines behind a NAT gateway, its servers. */
  own?: true;
  /** What it skips: "Skips Cloudflare: web-alb lets anyone connect to it directly". */
  warning: string | null;
}

export interface RouteMap {
  nodes: RouteNode[];
  edges: RouteEdge[];
  /** Open to anyone first, the ones that skip something first among them, the entity's own last, then the shortest. */
  routes: ReachRoute[];
  /** Routes past the ones listed. */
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
/** Routes listed for one thing; the diagram draws every box and line of the ones enumerated. */
const MAX_ROUTES = 200;
/** Routes enumerated before the rest are only counted: a wildcard load balancer can have thousands. */
const MAX_ENUMERATED = 2000;
/** Ways onward from a thing: the ends of what it forwards to. */
const MAX_FORWARD = 60;
/** Ways one chain forks into through target groups. */
const MAX_FORKS = 16;
/** Lines a target group's box lists. */
const MAX_GROUP_LINES = 6;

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
  reach.map((r) => (r.how.length > MOST_HOW ? { ...r, how: [...r.how.slice(0, MOST_HOW), `and ${r.how.length - MOST_HOW} more`] } : r));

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

/** Steps from a first step to a thing (or from a thing to where it ends), with the lines between them. */
interface Chain {
  ids: string[];
  edges: MapEdge[];
}

/** The names in public DNS that lead to a step. */
const namesInto = (g: ReachGraph, id: string): MapEdge[] => (g.into.get(id) ?? []).filter((e) => e.kind === "dns" && g.nodes.get(e.from)?.column === "names");

/**
 * Every chain to a thing, from its first step. A step is a first step when its own rules let someone in or a name in
 * public DNS leads to it; the walk goes on back through what forwards to it, so a server behind a load balancer has
 * both the way through the load balancer and, if it lets anyone in itself, the direct one.
 */
function chainsInto(g: ReachGraph, id: string, limit: number): { chains: Chain[]; more: number } {
  const chains: Chain[] = [];
  let more = 0;
  const visit = (ids: string[], edges: MapEdge[]) => {
    const head = g.nodes.get(ids[0]);
    if (!head) return;
    if (head.reach.length || namesInto(g, head.id).length) {
      if (chains.length < limit) chains.push({ ids, edges });
      else more++;
    }
    if (ids.length > MAX_DEPTH) return;
    // Names are listed with the step they lead to, not walked: they are where a request starts, not a step on the way.
    for (const e of g.into.get(head.id) ?? []) if (e.kind === "route" && !ids.includes(e.from)) visit([e.from, ...ids], [e, ...edges]);
  };
  visit([id], []);
  return { chains, more };
}

/** Every chain onward from a thing, to where it ends: a name to its load balancer, on through what it forwards to. */
function chainsFrom(g: ReachGraph, id: string): { chains: Chain[]; more: number } {
  const chains: Chain[] = [];
  let more = 0;
  const walk = (ids: string[], edges: MapEdge[]) => {
    const last = ids[ids.length - 1];
    const out = (g.out.get(last) ?? []).filter(
      (e) => (e.kind === "route" || (e.kind === "dns" && ids.length === 1)) && g.nodes.has(e.to) && !ids.includes(e.to),
    );
    if (!out.length || ids.length > MAX_DEPTH) {
      if (chains.length < MAX_FORWARD) chains.push({ ids, edges });
      else more++;
      return;
    }
    for (const e of out) walk([...ids, e.to], [...edges, e]);
  };
  walk([id], []);
  return { chains, more };
}

/** Every way to a thing, from its first step, with the names that lead there. */
export function pathsInto(g: ReachGraph, id: string): { paths: ReachPath[]; more: number } {
  const { chains, more } = chainsInto(g, id, MAX_PATHS);
  const paths = chains.map((c) => pathOf(g, c.ids, c.edges, namesInto(g, c.ids[0])));
  paths.sort(
    (a, b) =>
      Number(b.open) - Number(a.open) ||
      Number(fromOutside(b.from).length > 0) - Number(fromOutside(a.from).length > 0) ||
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

/* ------------------------------------------------------------------ routes */

const STYLE_RANK: Record<RouteEdge["style"], number> = { idle: 0, plain: 1, proxied: 2, skips: 3 };
const uniq = <T>(xs: T[]): T[] => [...new Set(xs)];
/** "443 HTTPS to port 8080": the listener, and the port it forwards to. */
const listenerOf = (label: string | null) => label?.split(" to port ")[0] ?? null;
const portOf = (label: string | null) => (label?.includes(" to port ") ? `port ${label.split(" to port ")[1]}` : null);
/** What each label of the entity's own addresses stands for, under its name in a diagram. */
const OWN_SUB: Readonly<Record<string, string>> = {
  [BUILT_IN.nat]: "Private machines going out through it",
  [BUILT_IN.runner]: "Where the entity's CI jobs run",
  [BUILT_IN.egress]: "Dedicated to the entity's own traffic",
  [BUILT_IN.own]: "Held by the entity's own accounts",
  [BUILT_IN.network]: "Where its tunnels and offices connect from",
};

const sourceWords = (label: string): { name: string; sub: string } =>
  label === BUILT_IN.internet
    ? { name: "The internet", sub: "Anyone" }
    : label === BUILT_IN.unknown
      ? { name: "Other addresses", sub: "Public addresses nobody named" }
      : label === BUILT_IN.cloudflare
        ? { name: "Cloudflare", sub: "Cloudflare's address ranges" }
        : { name: label, sub: OWN_SUB[label] ?? "Known addresses" };

/**
 * Every route through a thing, one by one, as the boxes and lines of a diagram: who sends the request, the name in
 * public DNS it starts at (or the first step's own address), each step, each target group a load balancer forwards
 * through, the thing, and on to what the thing forwards to. A name is followed onward only. Nothing here is a model
 * of its own: the boxes are the map's things and the lines are the map's lines.
 */
export function routesOf(g: ReachGraph, id: string): RouteMap {
  const focus = g.nodes.get(id);
  const nodes = new Map<string, RouteNode>();
  const edges = new Map<string, RouteEdge>();
  const routes: ReachRoute[] = [];
  const seen = new Set<string>();
  let more = 0;
  if (!focus || focus.column === "code" || focus.outside) return { nodes: [], edges: [], routes: [], more: 0 };

  const box = (n: MapNode): string => {
    if (!nodes.has(n.id))
      nodes.set(n.id, {
        id: n.id,
        role: n.column === "names" ? "name" : "step",
        focus: n.id === id,
        name: n.name,
        sub: (n.column === "names" ? ["Hostname"] : [n.kind, n.detail, n.sectionLabel]).filter(Boolean).join(" · ") || null,
        provider: n.provider,
        source: null,
        link: n.link,
        page: n.page,
        findings: n.findings,
        findingsHref: n.findingsHref,
        vulns: n.vulns ?? null,
        lines: [],
      });
    return n.id;
  };
  const sourceBox = (label: string): string => {
    const key = `src:${label}`;
    if (!nodes.has(key))
      nodes.set(key, {
        id: key,
        role: "source",
        focus: false,
        ...sourceWords(label),
        provider: label === BUILT_IN.cloudflare ? "cloudflare" : null,
        source: label,
        link: null,
        page: null,
        findings: null,
        findingsHref: null,
        vulns: null,
        lines: [],
      });
    return key;
  };
  const line = (from: string, to: string, l: Partial<Omit<RouteEdge, "from" | "to">>) => {
    const key = `${from}>${to}`;
    const had = edges.get(key);
    const style = l.style ?? "plain";
    if (!had) {
      edges.set(key, { from, to, label: l.label ?? null, title: l.title ?? l.label ?? null, style, source: l.source ?? null });
      return;
    }
    if (STYLE_RANK[style] > STYLE_RANK[had.style]) had.style = style;
    const join = (a: string | null, b: string | null | undefined) =>
      a && b && a !== b ? uniq([...a.split("; "), ...b.split("; ")]).join("; ") : (a ?? b ?? null);
    had.label = join(had.label, l.label);
    had.title = join(had.title, l.title ?? l.label);
  };

  /** A chain's boxes, with a load balancer's target groups between it and the next step: one sequence per group. */
  const forks = (c: Chain): string[][] => {
    let ways: string[][] = [[box(g.nodes.get(c.ids[0])!)]];
    c.edges.forEach((e, i) => {
      const from = c.ids[i];
      const to = box(g.nodes.get(c.ids[i + 1])!);
      const byGroup = new Map<string | null, MapLeg[]>();
      for (const l of e.legs ?? []) byGroup.set(l.group, [...(byGroup.get(l.group) ?? []), l]);
      if (!byGroup.size) byGroup.set(null, [{ label: e.label, rule: e.rules?.[0] ?? null, group: null }]);
      const steps: string[][] = [];
      for (const [group, legs] of byGroup) {
        const listeners = uniq(legs.map((l) => listenerOf(l.label)).filter((x): x is string => !!x));
        const ports = uniq(legs.map((l) => portOf(l.label)).filter((x): x is string => !!x));
        const said = legs.map((l) => `${listenerOf(l.label) ?? "Forwards"}${l.rule ? ` when ${l.rule}` : ", by default"}`);
        if (group) {
          const gid = `tg:${from}|${group}`;
          const had = nodes.get(gid);
          if (had) had.lines = uniq([...had.lines, ...said]).slice(0, MAX_GROUP_LINES);
          else
            nodes.set(gid, {
              id: gid,
              role: "group",
              focus: false,
              name: group,
              sub: "Target group",
              provider: nodes.get(from)?.provider ?? null,
              source: null,
              link: null,
              page: null,
              findings: null,
              findingsHref: null,
              vulns: null,
              lines: uniq(said).slice(0, MAX_GROUP_LINES),
            });
          line(from, gid, { label: listeners.join(", ") || null, title: uniq(said).join("; ") });
          line(gid, to, { label: ports.join(", ") || null });
          steps.push([gid, to]);
        } else {
          line(from, to, { label: listeners.join(", ") || null, title: legs[0].label ? uniq(said).join("; ") : null });
          steps.push([to]);
        }
      }
      const next: string[][] = [];
      for (const w of ways) for (const st of steps) if (next.length < MAX_FORKS) next.push([...w, ...st]);
      ways = next;
    });
    return ways;
  };

  const add = (r: ReachRoute) => {
    const key = r.nodes.join(">");
    if (seen.has(key)) return;
    seen.add(key);
    if (routes.length < MAX_ENUMERATED) routes.push(r);
    else more++;
  };

  /** Who can send a request to a first step, by each name that leads to it and by its own address. */
  const enter = (head: MapNode, ways: string[][], only: MapEdge | null) => {
    const reach = head.reach;
    const names = only ? [only] : namesInto(g, head.id);
    const proxied = names.filter((e) => e.proxied).sort((a, b) => a.from.localeCompare(b.from));
    const plain = names.filter((e) => !e.proxied).sort((a, b) => a.from.localeCompare(b.from));
    const throughCloudflare = lets(reach, BUILT_IN.internet) || lets(reach, BUILT_IN.cloudflare);
    const byName = reach.filter((r) => r.source !== BUILT_IN.cloudflare);
    const how = (r: MapReach) => (r.how.length ? r.how.slice(0, 3).join(", ") + (r.how.length > 3 ? ` +${r.how.length - 3}` : "") : null);

    /** The names drawn, up to the limit; the rest in one box. */
    const drawn = (list: MapEdge[], isProxied: boolean, used: boolean): string[] => {
      const style: RouteEdge["style"] = used ? (isProxied ? "proxied" : "plain") : "idle";
      const ids = list.slice(0, MAX_NAMES).map((e) => {
        const n = g.nodes.get(e.from)!;
        box(n);
        // The record's type is in the hint: on the line it only crowds the labels that say who gets in.
        line(n.id, head.id, { title: `${e.label ?? "Leads to it"}${isProxied ? ", proxied by Cloudflare" : ""}`, style });
        return n.id;
      });
      if (list.length > MAX_NAMES) {
        const rest = list.slice(MAX_NAMES).map((e) => g.nodes.get(e.from)!.name);
        const mid = `more:${head.id}:${isProxied ? "proxied" : "plain"}`;
        nodes.set(mid, {
          id: mid,
          role: "more",
          focus: false,
          name: `${rest.length} more ${rest.length === 1 ? "name" : "names"}`,
          sub: isProxied ? "Hostnames, proxied by Cloudflare" : "Hostnames",
          provider: null,
          source: null,
          link: null,
          page: null,
          findings: null,
          findingsHref: null,
          vulns: null,
          lines: rest.slice(0, MAX_OTHER_NAMES),
        });
        line(mid, head.id, { style });
        ids.push(mid);
      }
      return ids;
    };

    for (const n of drawn(proxied, true, throughCloudflare)) {
      if (!throughCloudflare) continue;
      // Cloudflare's proxy takes anyone's request for a proxied name, and connects from its own ranges.
      const src = sourceBox(BUILT_IN.internet);
      line(src, n, { source: BUILT_IN.internet, title: "Anyone, through Cloudflare's proxy" });
      for (const w of ways) add({ nodes: [src, n, ...w], open: true, warning: null });
    }
    for (const n of drawn(plain, false, byName.length > 0))
      for (const r of byName) {
        const src = sourceBox(r.source);
        line(src, n, { label: how(r), source: r.source });
        for (const w of ways) add({ nodes: [src, n, ...w], open: r.source === BUILT_IN.internet, ...(r.own ? { own: r.own } : {}), warning: null });
      }
    if (only) return;
    // By its own address: an internet-facing load balancer's own DNS name, a server's public address.
    const past = (g.into.get(head.id) ?? []).find((e) => e.kind === "route" && e.bypass);
    for (const r of reach) {
      if (r.source === BUILT_IN.cloudflare && proxied.length) continue;
      const anyone = r.source === BUILT_IN.internet;
      const warning =
        anyone && proxied.length
          ? `Skips Cloudflare: ${head.name} lets anyone connect to it directly, not only through the names Cloudflare proxies`
          : anyone && past
            ? `Skips ${g.nodes.get(past.from)?.name ?? "the load balancer"}: ${head.name} answers anyone on its own address`
            : null;
      const src = sourceBox(r.source);
      line(src, head.id, {
        label: how(r),
        title: `${sourceWords(r.source).name}, directly${r.how.length ? ` on ${r.how.join(", ")}` : ""}`,
        style: warning ? "skips" : "plain",
        source: r.source,
      });
      for (const w of ways) add({ nodes: [src, ...w], open: anyone, ...(r.own ? { own: r.own } : {}), warning });
    }
  };

  if (focus.column === "names") {
    box(focus);
    for (const f of chainsFrom(g, id).chains) {
      if (f.ids.length < 2) continue;
      const head = g.nodes.get(f.ids[1])!;
      enter(head, forks({ ids: f.ids.slice(1), edges: f.edges.slice(1) }), f.edges[0]);
    }
  } else {
    const onward = chainsFrom(g, id);
    const back = chainsInto(g, id, MAX_PATHS);
    more += onward.more + back.more;
    for (const c of back.chains) {
      const head = g.nodes.get(c.ids[0])!;
      const ways = onward.chains.flatMap((f) => forks({ ids: [...c.ids, ...f.ids.slice(1)], edges: [...c.edges, ...f.edges] }));
      enter(head, ways, null);
    }
    // Nothing outside reaches it: where it leads is still drawn, with no route to list.
    if (!back.chains.length) for (const f of onward.chains) forks(f);
    box(focus);
  }

  const weight = (r: ReachRoute) => (r.open ? 0 : r.own ? 4 : 2) + (r.warning ? 0 : 1);
  routes.sort((a, b) => weight(a) - weight(b) || a.nodes.length - b.nodes.length);
  more += Math.max(0, routes.length - MAX_ROUTES);
  return { nodes: [...nodes.values()], edges: [...edges.values()], routes: routes.slice(0, MAX_ROUTES), more };
}

/** A route in words, from its boxes: "The internet → app.example.com → web-alb → target group web → web". */
export function routeText(m: Pick<RouteMap, "nodes">, r: ReachRoute): string {
  const byId = new Map(m.nodes.map((n) => [n.id, n]));
  return r.nodes
    .map((id) => {
      const n = byId.get(id);
      return !n ? id : n.role === "group" ? `target group ${n.name}` : n.name;
    })
    .join(" → ");
}

/** A step's "how" that is a port or a protocol ("443 HTTPS", "tcp 22"), not a sentence. */
const PORTS = /^(?:(?:tcp|udp|icmp|all|any)\b|\d)/i;

const sourceText = (label: string) => (label === BUILT_IN.unknown ? "addresses nobody named" : labelText(label));

/** A path in a few words: "app.example.com → web-alb", or "directly, on tcp 22". */
export function pathText(p: ReachPath): string {
  const steps = p.hops.slice(0, -1).map((h) => h.name);
  const others = p.names.length + p.otherNames.length - 1;
  const name = p.names[0] ? `${p.names[0].name}${others > 0 ? ` (and ${others} more ${others === 1 ? "name" : "names"})` : ""}` : null;
  if (!name && !steps.length) {
    const how = (p.from.find((r) => r.source === BUILT_IN.internet) ?? fromOutside(p.from)[0] ?? p.from[0])?.how ?? [];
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
    return leads.some((b) => fromOutside(b.hop.reach).length) ? "restricted" : "internal";
  }
  if (paths.some((p) => p.open)) return "internet";
  // Its own NAT gateways and servers aren't outside: something only they can reach is internal.
  return paths.some((p) => fromOutside(p.from).length) ? "restricted" : "internal";
}

/** "your own NAT gateways and your own public addresses", for what only the entity's own addresses reach; null when nothing does. */
const ownOnly = (reach: MapReach[]): string | null =>
  reach.length ? listed([...new Set(reach.filter((r) => r.own && isOwnLabel(r.source)).map((r) => labelText(r.source)))]) || null : null;

/** "a", "a and b", "a, b and 3 more". */
const listed = (xs: string[], most = 3) =>
  xs.length <= 1
    ? (xs[0] ?? "")
    : xs.length <= most
      ? `${xs.slice(0, -1).join(", ")} and ${xs.at(-1)}`
      : `${xs.slice(0, most).join(", ")} and ${xs.length - most} more`;

function summaryOf(thing: MapNode, verdict: ReachVerdict, paths: ReachPath[], leads: ReachBranch[], routes: RouteMap): string {
  if (thing.column === "code") return "A repository: requests don't reach it, but what is built from it runs where they do.";
  if (thing.outside) return "It leads to nothing in the connected accounts: another company's service, or a record left behind.";
  if (thing.column === "names") {
    const first = leads.map((b) => b.hop.name);
    if (!first.length) return "A name in public DNS that leads to nothing Keelson can follow.";
    const to = `${first.slice(0, 2).join(" and ")}${first.length > 2 ? ` and ${first.length - 2} more` : ""}`;
    if (verdict === "internet") return `Anyone on the internet can follow it to ${to}.`;
    if (verdict === "restricted") return `It leads to ${to}, which only lets some addresses in.`;
    const inside = ownOnly(leads.flatMap((b) => b.hop.reach));
    return inside ? `It leads to ${to}, which only ${inside} can connect to.` : `It leads to ${to}, which nothing outside can connect to.`;
  }
  if (verdict === "internet") {
    // Where the open routes start: a name in public DNS, or a step's own address.
    const open = routes.routes.filter((r) => r.open);
    const byId = new Map(routes.nodes.map((n) => [n.id, n]));
    const entries = uniq(open.map((r) => r.nodes[1]));
    const names = entries.filter((x) => byId.get(x)?.role !== "step").map((x) => byId.get(x)!.name);
    const direct = entries.filter((x) => byId.get(x)?.role === "step").map((x) => byId.get(x)!.name);
    const ways = [names.length ? `through ${listed(names)}` : "", direct.length ? `directly at ${listed(direct)}` : ""].filter(Boolean);
    if (!ways.length) {
      const first = paths.find((p) => p.open);
      return `Anyone on the internet can reach it${first ? `: ${pathText(first)}` : ""}.`;
    }
    const count = open.length + (routes.more && open.length === routes.routes.length ? routes.more : 0);
    return `Anyone on the internet can reach it${count > 1 ? ` by ${count} routes` : ""}, ${ways.join(", and ")}.`;
  }
  if (verdict === "restricted") {
    const who = [...new Set(paths.flatMap((p) => fromOutside(p.from).map((r) => r.source)))].map(sourceText);
    return `Only some addresses can reach it: ${who.slice(0, 4).join(", ")}${who.length > 4 ? ` and ${who.length - 4} more` : ""}.`;
  }
  const inside = ownOnly(paths.flatMap((p) => p.from));
  if (inside) return `Nothing outside reaches it: only ${inside} can.`;
  if (paths.some((p) => p.names.length)) return "Names in public DNS lead to it, but nothing outside can connect to it.";
  return "Nothing outside reaches it, as far as the latest scans show.";
}

/** What the reach dialog says of a thing before it draws anything: its verdict and sentence, who can send it a request, and whether an open way skips something. */
export interface ReachSummary {
  verdict: ReachVerdict;
  summary: string;
  /**
   * Who can send a request on its ways: the known addresses' labels of the route diagram's sources ("Internet",
   * "Cloudflare", "Unknown", a tag, or the entity's own addresses), in their order. A request for a name Cloudflare
   * proxies is anyone's.
   */
  sources: string[];
  /** A way anyone can take skips something: Cloudflare's proxy, a load balancer, or an API's custom domain. */
  bypass: boolean;
}

/**
 * Who can send a request to a way's first step, and whether one anyone can send skips something, as routesOf draws it:
 * through each name that leads there (anyone's, through Cloudflare's proxy, for a proxied name) and at its own address
 * (unless `only` names the one way in, a name's own record).
 */
function entering(g: ReachGraph, head: MapNode, only: MapEdge | null): { sources: string[]; bypass: boolean } {
  const reach = head.reach;
  const names = only ? [only] : namesInto(g, head.id);
  const proxied = names.some((e) => e.proxied);
  const plain = names.some((e) => !e.proxied);
  const throughCloudflare = lets(reach, BUILT_IN.internet) || lets(reach, BUILT_IN.cloudflare);
  const sources: string[] = [];
  if (proxied && throughCloudflare) sources.push(BUILT_IN.internet);
  if (plain) for (const r of reach) if (r.source !== BUILT_IN.cloudflare) sources.push(r.source);
  if (only) return { sources, bypass: false };
  for (const r of reach) if (!(r.source === BUILT_IN.cloudflare && proxied)) sources.push(r.source);
  // Anyone at its own address, while a proxied name or a step in front (a load balancer, an API's custom domain) leads there too.
  const past = (g.into.get(head.id) ?? []).some((e) => e.kind === "route" && e.bypass);
  return { sources, bypass: lets(reach, BUILT_IN.internet) && (proxied || past) };
}

/** The first steps a thing is entered at, with the one way in each: a name's own records, else every way to it. */
function entries(g: ReachGraph, n: MapNode): { head: MapNode; only: MapEdge | null }[] {
  if (n.column === "names")
    return chainsFrom(g, n.id)
      .chains.filter((c) => c.ids.length > 1)
      .map((c) => ({ head: g.nodes.get(c.ids[1])!, only: c.edges[0] }));
  return chainsInto(g, n.id, MAX_PATHS).chains.map((c) => ({ head: g.nodes.get(c.ids[0])!, only: null }));
}

function summarize(g: ReachGraph, n: MapNode, paths: ReachPath[], leads: ReachBranch[], routes: () => RouteMap): ReachSummary {
  const verdict = verdictOf(n, paths, leads);
  // The diagram is drawn only for what the sentence counts the routes of.
  const summary = summaryOf(
    n,
    verdict,
    paths,
    leads,
    verdict === "internet" && n.column !== "names" ? routes() : { nodes: [], edges: [], routes: [], more: 0 },
  );
  const labels = new Set<string>();
  let bypass = false;
  if (n.column !== "code" && !n.outside)
    for (const { head, only } of entries(g, n)) {
      const e = entering(g, head, only);
      for (const s of e.sources) labels.add(s);
      bypass ||= e.bypass;
    }
  return { verdict, summary, sources: sortLabels(labels), bypass };
}

/** A thing's verdict, sentence, sources and whether an open way skips something; null for a thing the map doesn't hold. The reach dialog says the same (reachOf). */
export function reachSummary(g: ReachGraph, id: string): ReachSummary | null {
  const n = g.nodes.get(id);
  if (!n) return null;
  const paths = n.column === "names" ? [] : pathsInto(g, id).paths;
  return summarize(g, n, paths, leadsFrom(g, id).leadsTo, () => routesOf(g, id));
}

/** How one thing on the map is reached, where it leads, and what it is built from. Null for a thing the map doesn't hold. */
export function reachOf(g: ReachGraph, id: string): ThingReach | null {
  const n = g.nodes.get(id);
  if (!n) return null;
  const { paths, more: pathsLeft } = n.column === "names" ? { paths: [], more: 0 } : pathsInto(g, id);
  const { leadsTo, more: stepsLeft } = leadsFrom(g, id);
  const routes = routesOf(g, id);
  const { verdict, summary } = summarize(g, n, paths, leadsTo, () => routes);
  return {
    thing: { ...hopOf(n, null), facts: n.facts, outside: !!n.outside },
    verdict,
    summary,
    paths,
    leadsTo,
    builtFrom: (g.out.get(id) ?? []).filter((e) => e.kind === "built" && g.nodes.has(e.to)).map((e) => hopOf(g.nodes.get(e.to)!, e)),
    routes,
    more: pathsLeft + stepsLeft,
  };
}

/** The order things are answered in: what anyone can reach first, then what some can, then the rest. */
export const VERDICT_RANK: Record<ReachVerdict, number> = { internet: 0, restricted: 1, internal: 2, none: 3 };
