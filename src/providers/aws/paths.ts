// What the internet really reaches in an AWS subnet. A security group says who may
// reach a network interface; the subnet's network ACL filters that traffic again
// (and the replies, since ACLs are stateless), and replies to an address on the
// internet only get back through a route to an internet gateway. Everything that
// judges exposure (the ANW checks, databases, instances, origins, the published
// exposure and load balancer lists, resource rows, workloads) reads a group as
// its subnet sees it, through groupsThrough(), so one evaluation decides all of
// them. Without the ACLs and route tables (a scan from before they were read, or
// one that couldn't read them) a group is returned unchanged: reachability is
// judged from security groups alone, as it was.

import { narrowGroup, ruleKey, throughAcl, throughRoutes, type GroupRule, type Narrowed, type NetworkAcl, type RouteRule } from "../../core/network-acl.ts";
import type { AwsLoadBalancer, AwsRegion, AwsSecurityGroup } from "./types.ts";

const OPEN = new Set(["0.0.0.0/0", "::/0"]);

/** A subnet's network ACL and route table; null for what couldn't be read or isn't known. */
export interface SubnetPath {
  subnet: string;
  acl: NetworkAcl | null;
  routes: { id: string; rules: RouteRule[] } | null;
}

/** Whether a region's scan read its network ACLs and route tables at all. */
export const knowsPaths = (r: AwsRegion): boolean => !!r.networkAcls || !!r.routeTables;

/** A subnet's ACL (every subnet is associated with exactly one) and its route table, or its VPC's main table. */
export function pathOf(r: AwsRegion, subnet: string): SubnetPath {
  const acl = r.networkAcls?.find((a) => a.subnets.includes(subnet)) ?? null;
  const own = r.routeTables?.find((t) => t.subnets.includes(subnet));
  const vpc = acl?.vpcId ?? null;
  const table = own ?? (vpc ? r.routeTables?.find((t) => t.main && t.vpcId === vpc) : undefined);
  return { subnet, acl, routes: table ? { id: table.id, rules: table.routes } : null };
}

/** What a subnet leaves of one rule: the ACL first, then the route back. */
export function ruleThrough(path: SubnetPath, rule: GroupRule): Narrowed {
  const acl: Narrowed = path.acl ? throughAcl(path.acl, rule) : { kept: [{ ...rule, anyone: OPEN.has(rule.cidr) }], why: [], unsure: [] };
  if (!path.routes) return acl;
  const out: Narrowed = { kept: [], why: [...acl.why], unsure: [...acl.unsure] };
  for (const k of acl.kept) {
    const via = throughRoutes(path.routes.rules, k, path.routes.id);
    out.kept.push(...via.kept);
    out.why.push(...via.why.filter((w) => !out.why.includes(w)));
    out.unsure.push(...via.unsure.filter((w) => !out.unsure.includes(w)));
  }
  return out;
}

/** A security group as something in these subnets sees it, with why its open rules reach less than they say. */
export interface GroupPath {
  group: AwsSecurityGroup;
  /** Why some of its rules open to anyone don't reach: "network ACL acl-1 denies tcp 22", "route table rtb-1 has no route…". */
  why: string[];
  /** Why what is kept may reach less than it says, where it depends on what Keelson doesn't read. */
  unsure: string[];
  /** The same reasons by rule (`ruleKey`), so a finding about some of its rules names only theirs. */
  whyOf: Record<string, string[]>;
  /** Whether any subnet's ACL or route table was known: false leaves the group as it is. */
  known: boolean;
}

const cache = new WeakMap<AwsRegion, Map<string, GroupPath>>();

/**
 * A security group narrowed by the network ACLs and route tables of the subnets something sits in: a rule reaches when
 * it reaches through any of them, as a load balancer or database in several subnets is reached through each. Its
 * `open` rules are the ones the internet still reaches as a whole, `inbound` every range still let in, and `webFrom`
 * worked out again from those.
 */
export function groupThrough(r: AwsRegion, subnets: (string | null | undefined)[] | null | undefined, g: AwsSecurityGroup): GroupPath {
  const ids = [...new Set((subnets ?? []).filter((s): s is string => !!s))].sort();
  if (!ids.length || !knowsPaths(r)) return { group: g, why: [], unsure: [], whyOf: {}, known: false };
  const key = `${ids.join(",")}|${g.id}`;
  let byKey = cache.get(r);
  if (!byKey) cache.set(r, (byKey = new Map()));
  const hit = byKey.get(key);
  if (hit) return hit;

  const paths = ids.map((s) => pathOf(r, s)).filter((p) => p.acl || p.routes);
  if (!paths.length) {
    const none = { group: g, why: [], unsure: [], whyOf: {}, known: false };
    byKey.set(key, none);
    return none;
  }
  const narrowed = narrowGroup(g, (rule) => paths.map((p) => ruleThrough(p, rule)));
  const out = { ...narrowed, known: true };
  byKey.set(key, out);
  return out;
}

/** Security groups as something in these subnets sees them (groupThrough). */
export const groupsThrough = (r: AwsRegion, subnets: (string | null | undefined)[] | null | undefined, groups: AwsSecurityGroup[]): AwsSecurityGroup[] =>
  groups.map((g) => groupThrough(r, subnets, g).group);

/** Why groups reach less through these subnets than their rules say, without repeats: for their rules on one port, when given. */
export function whyThrough(
  r: AwsRegion,
  subnets: (string | null | undefined)[] | null | undefined,
  groups: AwsSecurityGroup[],
  port?: number,
): { why: string[]; unsure: string[] } {
  const on = (rule: AwsSecurityGroup["open"][number]) =>
    port == null || rule.protocol === "-1" || (rule.from != null && rule.to != null && rule.from <= port && port <= rule.to);
  const paths = groups.map((g) => ({ g, p: groupThrough(r, subnets, g) }));
  const why = paths.flatMap(({ g, p }) => (port == null ? p.why : g.open.filter(on).flatMap((rule) => p.whyOf[ruleKey(rule)] ?? [])));
  return { why: [...new Set(why)], unsure: [...new Set(paths.flatMap(({ p }) => p.unsure))] };
}

/**
 * Whether the internet reaches a load balancer's listener through its subnets' ACLs and routes: true when anyone gets
 * through at least one subnet, false when nobody does through any, null when it isn't known (no subnets, nothing read).
 * Its own security groups are judged apart.
 */
export function listenerReach(r: AwsRegion, lb: AwsLoadBalancer, port: number | null, protocol: string): { reaches: boolean | null; why: string[] } {
  if (!lb.internetFacing) return { reaches: false, why: [] };
  const ids = (lb.subnets ?? []).filter(Boolean);
  if (port == null || !ids.length || !knowsPaths(r)) return { reaches: null, why: [] };
  const paths = ids.map((s) => pathOf(r, s)).filter((p) => p.acl || p.routes);
  if (!paths.length) return { reaches: null, why: [] };
  const proto = /udp/i.test(protocol) && !/tcp/i.test(protocol) ? "udp" : "tcp";
  const why = new Set<string>();
  for (const p of paths) {
    const n = ruleThrough(p, { protocol: proto, from: port, to: port, cidr: "0.0.0.0/0" });
    if (n.kept.some((k) => k.anyone)) return { reaches: true, why: [] };
    for (const w of n.why) why.add(w);
  }
  return { reaches: false, why: [...why] };
}

/**
 * Whether an internet-facing load balancer is reachable from the internet at all: false only when its subnets let
 * nobody reach any of its listeners (an unknown one counts as reachable, as everything did before ACLs were read).
 */
export function lbReachable(r: AwsRegion, lb: AwsLoadBalancer): boolean {
  if (!lb.internetFacing) return false;
  const listeners = lb.listeners ?? [];
  if (!listeners.length) return true;
  return listeners.some((l) => listenerReach(r, lb, l.port, l.protocol).reaches !== false);
}
