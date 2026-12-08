// What a subnet's network ACL and route table leave of a security group's rules.
// A security group says who may reach a network interface; the subnet it sits in
// filters that traffic again, with ordered allow and deny rules (first match
// wins, AWS by rule number, Alibaba Cloud by position), and replies need both the
// ACL's outbound rules (ACLs are stateless) and a route back to the internet. So
// what the internet really reaches is the group's ranges narrowed by those: a
// rule open to 0.0.0.0/0 behind an ACL that only lets 443 in is open on 443, and
// a public address in a subnet whose routes never lead to an internet gateway
// can't be reached at all. Where an answer depends on things Keelson doesn't read
// (which ephemeral ports a client picks, a firewall appliance in the route),
// the rule is kept and marked as one Keelson can't tell about, never dropped.
// Shared by every cloud whose subnets have ACLs; each turns its own API's
// answer into these shapes.

import { PRIVATE_RANGES } from "../shared/known-addresses.ts";
import { inCloudflare, isInternal } from "./cloudflare-ranges.ts";
import { contains, formatCidr, intersect, isEverything, parseCidr, subtract, union, type Cidr } from "../shared/cidr.ts";

export interface AclRule {
  action: "allow" | "deny";
  /** "all", "tcp", "udp", "icmp", "icmpv6", or another protocol's number. */
  protocol: string;
  /** Ports, for TCP and UDP; null: every port. */
  from: number | null;
  to: number | null;
  cidr: string;
}

/** A network ACL's rules in the order the cloud evaluates them, the first that matches deciding. */
export interface NetworkAcl {
  id: string;
  /** What it is called in a sentence, when it isn't "network ACL <id>": "Cloud Firewall's internet border". */
  name?: string;
  inbound: AclRule[];
  outbound: AclRule[];
}

/**
 * A route table reduced to where replies to the internet go, most specific first: "internet" to an internet gateway,
 * "maybe" to something Keelson can't follow (a firewall endpoint, an appliance), "no" anywhere else (a NAT gateway,
 * a transit gateway, a peering connection, the VPC itself).
 */
export interface RouteRule {
  cidr: string;
  to: "internet" | "maybe" | "no";
}

/** A security group's inbound rule, or what is left of one. */
export interface GroupRule {
  protocol: string;
  from: number | null;
  to: number | null;
  cidr: string;
}

/** What a subnet leaves of one rule: the parts that still reach, and why the rest doesn't. */
export interface Narrowed {
  /** What still reaches. `anyone`: the rule's 0.0.0.0/0 or ::/0 still lets in any address no narrower ACL rule names. */
  kept: (GroupRule & { anyone: boolean })[];
  /** Why some or all of the rule doesn't reach: "network ACL acl-1 denies tcp 22", "no route to an internet gateway". */
  why: string[];
  /** Part of the answer depends on what Keelson can't read; what is kept may reach less than it says. */
  unsure: string[];
}

/** AWS writes protocols as numbers in ACL entries and as names or numbers in security groups. */
export function protocolName(p: string | null | undefined): string {
  const s = String(p ?? "-1").toLowerCase();
  return { "-1": "all", all: "all", "6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6" }[s] ?? s;
}

const PORTED = new Set(["tcp", "udp"]);
const EPHEMERAL: [number, number] = [1024, 65535];
/** The private ranges a VPC and the networks joined to it use: loopback and link-local addresses never come from outside. */
const PRIVATE = PRIVATE_RANGES.filter((r) => !["127.", "169.254.", "fe80:", "::1"].some((p) => r.startsWith(p))).map((r) => parseCidr(r)!);

function applies(r: AclRule, protocol: string, port: number | null): boolean {
  if (r.protocol === "all") return true;
  // A rule for one protocol doesn't decide for traffic of every protocol: callers split that traffic when it matters.
  if (protocol === "all" || r.protocol !== protocol) return false;
  if (!PORTED.has(protocol) || port == null || r.from == null || r.to == null) return true;
  return r.from <= port && port <= r.to;
}

interface Decision {
  /** The addresses of the sources the rules allow. */
  allowed: Cidr[];
  /** Whether the first rule for each family's whole internet (0.0.0.0/0, ::/0) allows it: what any address no narrower rule names gets. */
  anyone: { v4: boolean; v6: boolean };
}

/** First match wins, for each address of the sources, for one protocol and port. */
export function decide(rules: AclRule[], protocol: string, port: number | null, sources: Cidr[]): Decision {
  let left = union(sources);
  const allowed: Cidr[] = [];
  const anyone = { v4: false, v6: false };
  const decided = { v4: false, v6: false };
  for (const r of rules) {
    if (!applies(r, protocol, port)) continue;
    const c = parseCidr(r.cidr);
    if (!c) continue;
    const family = c.v6 ? "v6" : "v4";
    if (isEverything(c) && !decided[family]) {
      decided[family] = true;
      anyone[family] = r.action === "allow";
    }
    const hit = intersect(left, [c]);
    if (!hit.length) continue;
    if (r.action === "allow") allowed.push(...hit);
    left = subtract(left, [c]);
  }
  return { allowed: union(allowed), anyone };
}

/** The port ranges within from..to on which no rule's port range starts or ends: every rule decides the same across each. */
function segments(rules: AclRule[], protocol: string, from: number, to: number): [number, number][] {
  const cuts = new Set([from, to + 1]);
  for (const r of rules) {
    if (r.protocol !== protocol || r.from == null || r.to == null) continue;
    if (r.from > from && r.from <= to) cuts.add(r.from);
    if (r.to + 1 > from && r.to + 1 <= to) cuts.add(r.to + 1);
  }
  const sorted = [...cuts].sort((a, b) => a - b);
  return sorted.slice(0, -1).map((s, i) => [s, sorted[i + 1] - 1]);
}

const family = (c: Cidr) => (c.v6 ? "v6" : "v4");

/** Exactly the addresses of the source. */
const isWhole = (cidrs: Cidr[], source: Cidr) => {
  const u = union(cidrs);
  return u.length === 1 && u[0].start === source.start && u[0].end === source.end;
};

/** The ranges a decision lets in, for one source range: the source itself when it is a whole internet the ACL lets in. */
function admitted(d: Decision, source: Cidr): { cidrs: Cidr[]; anyone: boolean } {
  if (isEverything(source) && d.anyone[family(source)]) return { cidrs: [source], anyone: true };
  return { cidrs: d.allowed, anyone: false };
}

/**
 * Whether replies to the sources get back out through the ACL's outbound rules on the ports clients pick (1024 to
 * 65535, which covers Linux's, Windows' and load balancers'): "yes", "no", or "unsure" when some of those ports are
 * let out and others aren't, since which a client picks isn't known.
 */
function replies(acl: NetworkAcl, protocol: string, source: Cidr): "yes" | "no" | "unsure" {
  const covers = (d: Decision) => (isEverything(source) ? d.anyone[family(source)] : isWhole(intersect(d.allowed, [source]), source));
  const none = (d: Decision) => !intersect(d.allowed, [source]).length && !(isEverything(source) && d.anyone[family(source)]);
  const ds = PORTED.has(protocol)
    ? segments(acl.outbound, protocol, EPHEMERAL[0], EPHEMERAL[1]).map(([s]) => decide(acl.outbound, protocol, s, [source]))
    : [decide(acl.outbound, protocol, null, [source])];
  if (ds.every(covers)) return "yes";
  if (ds.every(none)) return "no";
  return "unsure";
}

/** "tcp 22, tcp 3306 and udp", at most four named. */
function listText(parts: string[]): string {
  const shown = parts.slice(0, 4);
  const more = parts.length - shown.length;
  if (more) return `${shown.join(", ")} and ${more} more`;
  return shown.length > 1 ? `${shown.slice(0, -1).join(", ")} and ${shown[shown.length - 1]}` : (shown[0] ?? "");
}

const portText = (protocol: string, from: number | null, to: number | null) =>
  protocol === "all"
    ? "all traffic"
    : from == null || to == null || (from === 0 && to === 65535)
      ? protocol
      : `${protocol} ${from === to ? from : `${from}-${to}`}`;

/** "network ACL acl-1", or the name it was given. */
export const nameOf = (acl: NetworkAcl): string => acl.name ?? `network ACL ${acl.id}`;

/**
 * What a network ACL leaves of one inbound rule of a security group: for each port range on which the ACL decides the
 * same, the source ranges it lets in and whose replies it lets out. A rule for every protocol is kept whole when the
 * ACL doesn't tell protocols apart, and split into TCP and UDP when it does.
 */
export function throughAcl(acl: NetworkAcl, rule: GroupRule): Narrowed {
  const source = parseCidr(rule.cidr);
  if (!source) return { kept: [{ ...rule, anyone: false }], why: [], unsure: [] };
  const protocol = protocolName(rule.protocol);
  const specific = [...acl.inbound, ...acl.outbound].some((r) => r.protocol !== "all");
  const parts: { protocol: string; from: number | null; to: number | null }[] =
    protocol === "all"
      ? specific
        ? ["tcp", "udp"].flatMap((p) => segments(acl.inbound, p, 0, 65535).map(([from, to]) => ({ protocol: p, from, to })))
        : [{ protocol: "all", from: null, to: null }]
      : PORTED.has(protocol)
        ? segments(acl.inbound, protocol, rule.from ?? 0, rule.to ?? 65535).map(([from, to]) => ({ protocol, from, to }))
        : [{ protocol, from: rule.from, to: rule.to }];
  const kept: Narrowed["kept"] = [];
  const denied: string[] = [];
  const some: string[] = [];
  let noReplies = false;
  const unsure = new Set<string>();
  for (const part of parts) {
    const d = decide(acl.inbound, part.protocol, part.from, [source]);
    const { cidrs, anyone } = admitted(d, source);
    // Private sources aren't the internet: an entry that keeps only them out of a rule open to anyone denies it.
    const outside = cidrs.some((c) => !PRIVATE.some((p) => contains(p, c)));
    if (isEverything(source) ? !anyone : !isWhole(cidrs, source)) (outside ? some : denied).push(portText(part.protocol, part.from, part.to));
    for (const c of cidrs) {
      const back = replies(acl, part.protocol, c);
      if (back === "no") {
        noReplies = true;
        continue;
      }
      if (back === "unsure") unsure.add(`${nameOf(acl)} lets replies out on only some of ports 1024-65535`);
      kept.push({
        protocol: part.protocol === "all" ? rule.protocol : part.protocol,
        from: part.from,
        to: part.to,
        cidr: anyone ? rule.cidr : formatCidr(c),
        anyone,
      });
    }
  }
  const why = [
    ...(denied.length ? [`${nameOf(acl)} denies ${listText(denied)}`] : []),
    ...(some.length ? [`${nameOf(acl)} lets only some addresses in on ${listText(some)}`] : []),
    ...(noReplies ? [`${nameOf(acl)} doesn't let replies out on ports 1024-65535`] : []),
  ];
  return { kept: merge(kept), why, unsure: [...unsure] };
}

/** Adjacent port ranges with the same source and protocol are one rule again. */
function merge(rules: Narrowed["kept"]): Narrowed["kept"] {
  const out: Narrowed["kept"] = [];
  for (const r of rules) {
    const prev = out.find(
      (o) => o.protocol === r.protocol && o.cidr === r.cidr && o.anyone === r.anyone && o.to != null && r.from != null && o.to + 1 === r.from,
    );
    if (prev) prev.to = r.to;
    else out.push({ ...r });
  }
  return out;
}

/**
 * What a route table leaves of the sources a rule lets in: replies to an address go by the most specific route that
 * covers it, so an address whose route leads to an internet gateway can be answered, one whose route leads somewhere
 * Keelson can't follow is kept but unsure, and one whose route leads elsewhere can't, unless it is a private address,
 * which comes from inside and needs no route to the internet.
 */
export function throughRoutes(routes: RouteRule[], rule: GroupRule & { anyone: boolean }, table: string): Narrowed {
  const source = parseCidr(rule.cidr);
  if (!source) return { kept: [rule], why: [], unsure: [] };
  const ordered = routes
    .map((r) => ({ ...r, c: parseCidr(r.cidr)! }))
    .filter((r) => r.c && r.c.v6 === source.v6)
    .sort((a, b) => b.c.bits - a.c.bits);
  // A whole internet the rule lets anyone into is decided by the route a random address takes: the family's default route.
  if (rule.anyone) {
    const fallback = ordered.find((r) => isEverything(r.c));
    if (fallback?.to === "internet") return { kept: [rule], why: [], unsure: [] };
    if (fallback?.to === "maybe")
      return { kept: [rule], why: [], unsure: [`route table ${table} sends traffic for the internet through something Keelson doesn't follow`] };
  }
  let left: Cidr[] = [source];
  const reach: Cidr[] = [];
  let maybe = false;
  for (const r of ordered) {
    const hit = intersect(left, [r.c]);
    if (!hit.length) continue;
    if (r.to !== "no") reach.push(...hit);
    if (r.to === "maybe") maybe = true;
    left = subtract(left, [r.c]);
  }
  const inside = intersect([source], PRIVATE);
  const cidrs = union([...reach, ...inside]);
  const whole = isWhole(cidrs, source);
  return {
    kept: whole && !rule.anyone ? [rule] : cidrs.map((c) => ({ ...rule, cidr: formatCidr(c), anyone: false })),
    why:
      whole && !rule.anyone
        ? []
        : [
            reach.length
              ? `route table ${table} leads to an internet gateway for only some addresses`
              : `route table ${table} has no route to an internet gateway`,
          ],
    unsure: maybe ? [`route table ${table} sends some traffic through something Keelson doesn't follow`] : [],
  };
}

const OPEN = new Set(["0.0.0.0/0", "::/0"]);

/** The parts of a security group that reachability narrows, the same on every cloud. */
export interface NarrowableGroup {
  open: GroupRule[];
  inbound?: GroupRule[];
  webFrom?: { cloudflare: boolean; other: boolean; prefixLists: string[] };
}

/**
 * A security group as something sees it once what stands in front of it has filtered each rule: `through` gives what
 * each way in (a subnet, an interface) leaves of a rule, and a rule reaches when it reaches through any of them. Its
 * `open` rules are the ones the internet still reaches as a whole, `inbound` every range still let in, and `webFrom`
 * worked out again from those. Only rules open to anyone explain why something isn't reached (narrower ones are
 * labelled by who they let in), and only when they reach everyone through none of the ways in.
 */
/** One rule's key in `whyOf`: its protocol, ports and range. */
export const ruleKey = (r: Pick<GroupRule, "protocol" | "from" | "to" | "cidr">): string => `${r.protocol}|${r.from}|${r.to}|${r.cidr}`;

export function narrowGroup<G extends NarrowableGroup>(
  g: G,
  through: (rule: GroupRule) => Narrowed[],
): { group: G; why: string[]; unsure: string[]; whyOf: Record<string, string[]> } {
  const rules: GroupRule[] = g.inbound ?? g.open;
  const kept = new Map<string, GroupRule & { anyone: boolean }>();
  const why = new Set<string>();
  const unsure = new Set<string>();
  // Why each rule open to anyone reaches less, so a finding about some of the rules names only their reasons.
  const whyOf: Record<string, string[]> = {};
  for (const rule of rules) {
    if (!rule.cidr) continue;
    const ways = through(rule);
    for (const n of ways) for (const k of n.kept) kept.set(`${k.protocol}|${k.from}|${k.to}|${k.cidr}|${k.anyone}`, k);
    if (!OPEN.has(rule.cidr)) continue;
    const whole = ways.some((n) => n.kept.some((k) => k.anyone && k.protocol === rule.protocol && k.from === rule.from && k.to === rule.to));
    for (const n of ways) {
      if (!whole)
        for (const w of n.why) {
          why.add(w);
          const own = (whyOf[ruleKey(rule)] ??= []);
          if (!own.includes(w)) own.push(w);
        }
      for (const w of n.unsure) unsure.add(w);
    }
  }
  const list = [...kept.values()];
  const strip = ({ anyone: _, ...rule }: GroupRule & { anyone: boolean }) => rule;
  const group: G = {
    ...g,
    open: list.filter((k) => k.anyone && OPEN.has(k.cidr)).map(strip),
    ...(g.inbound ? { inbound: list.map(strip) } : {}),
    ...(g.webFrom ? { webFrom: webFromOf(list, g.webFrom.prefixLists) } : {}),
  };
  return { group, why: [...why], unsure: [...unsure], whyOf };
}

const onWeb = (k: GroupRule) =>
  k.protocol === "-1" ||
  k.protocol === "all" ||
  ((k.protocol === "tcp" || k.protocol === "6") && k.from != null && k.to != null && [80, 443].some((n) => k.from! <= n && n <= k.to!));

/** Who still reaches the web ports, by kind: Cloudflare's ranges, or other public ones. */
function webFromOf(kept: GroupRule[], prefixLists: string[]): NonNullable<NarrowableGroup["webFrom"]> {
  const out = { cloudflare: false, other: false, prefixLists };
  for (const k of kept) {
    if (!onWeb(k) || OPEN.has(k.cidr) || isInternal(k.cidr)) continue;
    if (inCloudflare(k.cidr)) out.cloudflare = true;
    else out.other = true;
  }
  return out;
}
