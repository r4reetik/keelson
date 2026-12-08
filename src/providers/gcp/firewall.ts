// Who Google Cloud's firewalls let reach an instance, evaluated the way Google
// Cloud evaluates them: the hierarchical firewall policies of the organization
// and the folders above the project, from the top down; then the VPC's own
// firewall rules and the network firewall policies (global, then regional) in
// the order the network names; then an implied deny. Within a policy the rule
// with the highest priority that matches decides: allow, deny, or goto_next,
// which hands the traffic on to the next level. Among the VPC's own rules a deny
// beats an allow of the same priority. So a deny in the organization's policy
// takes a port back from every project, and an allow in a network firewall
// policy opens one that the VPC's rules don't show. The checks, the exposure
// lists and the resource rows all read this one evaluation. A rule whose sources
// aren't all ranges (countries, address groups, domain names, threat
// intelligence lists) is evaluated on its ranges; one whose targets Keelson
// can't match (secure tags) or whose destination it doesn't follow is skipped.
// Both are named as what Keelson can't tell about, never guessed.

import { formatCidr, intersect, isEverything, parseCidr, subtract, union, type Cidr } from "../../shared/cidr.ts";
import { appliesTo } from "./checks/define.ts";
import type { AwsExposureLink } from "../../shared/api.ts";
import type { GcpFirewallPolicy, GcpFirewallRule, GcpInstance, GcpInventory, GcpPolicyRule } from "./types.ts";

type Target = Pick<GcpInstance, "network" | "tags" | "serviceAccount" | "region">;
type Inv = Pick<GcpInventory, "firewalls" | "firewallPolicies">;

/** One rule of any kind, as evaluation sees it. */
export interface FwRule {
  /** How a sentence names it: "firewall rule allow-ssh", "rule 1000 of hierarchical firewall policy org-baseline". */
  text: string;
  /** What a list names it by: the VPC rule's name, or "<policy> rule <priority>". */
  key: string;
  /** Where it is set: the VPC's own rules, an organization's or folder's policy, or a network firewall policy. */
  level: "vpc" | GcpFirewallPolicy["kind"];
  action: GcpPolicyRule["action"];
  priority: number;
  sources: Cidr[];
  unresolved: string[];
  rules: { protocol: string; ports: string[] }[];
  /** Whether it applies to an instance in a network; null when Keelson can't tell. */
  applies: (i: Target, network: string) => boolean | null;
  /** Why `applies` can be null: "applies to instances by secure tag, which Keelson doesn't read". */
  unknown: string | null;
}

/** What one rule decided for part of the sources. */
export interface Decision {
  cidrs: Cidr[];
  action: "allow" | "deny";
  by: FwRule;
}

export interface Verdict {
  /** Every address the firewalls let in, on this protocol and port. */
  allowed: Cidr[];
  decided: Decision[];
  /**
   * Per family, what decided an address that no narrower range of any rule names: the internet at large. Null when no
   * rule did (the implied deny).
   */
  anyone: { v4: Decision | null; v6: Decision | null };
  /** Rules that may decide some of this traffic in a way Keelson can't tell. */
  unsure: string[];
}

const EVERYTHING = [parseCidr("0.0.0.0/0")!, parseCidr("::/0")!];
const MAX_PORT = 65535;
const PROTOCOL: Record<string, string> = { "6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6" };
const protocolOf = (p: string) => PROTOCOL[p] ?? p;
const KIND_TEXT: Record<GcpFirewallPolicy["kind"], string> = {
  hierarchy: "hierarchical firewall policy",
  network: "network firewall policy",
  regional: "regional network firewall policy",
};

const cidrs = (xs: string[]): Cidr[] => xs.map((x) => parseCidr(x)).filter((c): c is NonNullable<typeof c> => !!c);

export function vpcRule(r: GcpFirewallRule): FwRule {
  return {
    text: `firewall rule ${r.name}`,
    key: r.name,
    level: "vpc",
    action: r.action,
    priority: r.priority,
    sources: cidrs(r.sources),
    unresolved: [],
    rules: r.rules,
    applies: (i) => appliesTo(r, i),
    unknown: null,
  };
}

/** How lists and findings name a policy's rule: "org-baseline rule 1000". */
export const policyRuleKey = (p: Pick<GcpFirewallPolicy, "name">, r: Pick<GcpPolicyRule, "priority">): string => `${p.name} rule ${r.priority}`;
/** "rule 1000 (no-mongo) of hierarchical firewall policy org-baseline". */
export const policyRuleText = (p: GcpFirewallPolicy, r: GcpPolicyRule): string =>
  `rule ${r.priority}${r.name ? ` (${r.name})` : ""} of ${KIND_TEXT[p.kind]} ${p.name}`;

export function policyRule(p: GcpFirewallPolicy, r: GcpPolicyRule): FwRule {
  const unknown = r.bySecureTags
    ? "applies to instances by secure tag, which Keelson doesn't read"
    : r.destination
      ? "has destination conditions Keelson doesn't follow"
      : null;
  return {
    text: policyRuleText(p, r),
    key: policyRuleKey(p, r),
    level: p.kind,
    action: r.action,
    priority: r.priority,
    sources: r.internalOnly ? [] : cidrs(r.sources),
    unresolved: r.internalOnly ? [] : r.unresolved,
    rules: r.rules,
    applies: (i, network) => {
      if (r.forLoadBalancers) return false;
      if (r.targetNetworks.length && !r.targetNetworks.includes(network)) return false;
      if (r.targetServiceAccounts.length && !(i.serviceAccount && r.targetServiceAccounts.includes(i.serviceAccount))) return false;
      return unknown ? null : true;
    },
    unknown,
  };
}

/** Whether a rule's protocols and ports cover a protocol and port (null: a protocol without ports). */
export function matches(rules: FwRule["rules"], protocol: string, port: number | null): boolean {
  return rules.some((x) => {
    const p = protocolOf(x.protocol);
    if (p !== "all" && p !== protocol) return false;
    if (!x.ports.length || port == null) return true;
    return x.ports.some((s) => {
      const [a, b] = s.split("-").map(Number);
      return a <= port && port <= (b ?? a);
    });
  });
}

/**
 * The levels of rules Google Cloud evaluates for a network in a region, in order, each sorted as it is evaluated. Without
 * the policies (unread, or none for this network), the VPC's own rules alone.
 */
export function stagesFor(inv: Inv, network: string, region: string): FwRule[][] {
  const vpc = (inv.firewalls ?? [])
    .filter((r) => r.network === network && r.direction === "INGRESS" && !r.disabled)
    .sort((a, b) => a.priority - b.priority || (a.action === "deny" ? 0 : 1) - (b.action === "deny" ? 0 : 1))
    .map(vpcRule);
  const set = inv.firewallPolicies?.find((p) => p.network === network && p.region === region);
  if (!set) return [vpc];
  const level = (p: GcpFirewallPolicy) =>
    p.rules
      .filter((r) => !r.disabled)
      .sort((a, b) => a.priority - b.priority)
      .map((r) => policyRule(p, r));
  const byPriority = (a: GcpFirewallPolicy, b: GcpFirewallPolicy) => (a.priority ?? 0) - (b.priority ?? 0);
  const hierarchy = set.policies.filter((p) => p.kind === "hierarchy").map(level);
  const network_ = [
    ...set.policies.filter((p) => p.kind === "network").sort(byPriority),
    ...set.policies.filter((p) => p.kind === "regional").sort(byPriority),
  ].map(level);
  return set.order === "before" ? [...hierarchy, ...network_, vpc] : [...hierarchy, vpc, ...network_];
}

/** Every address of the internet, through the levels in order, for one protocol and port. */
export function evaluate(stages: FwRule[][], i: Target, network: string, protocol: string, port: number | null): Verdict {
  let left = union(EVERYTHING);
  const decided: Decision[] = [];
  const unsure = new Set<string>();
  const named: Cidr[] = [];
  for (const stage of stages) {
    let pending = left;
    const next: Cidr[] = [];
    for (const r of stage) {
      if (!pending.length) break;
      if (!matches(r.rules, protocol, port)) continue;
      const applies = r.applies(i, network);
      if (applies === false) continue;
      if (applies === null) {
        if (intersect(pending, r.sources).length || r.unresolved.length) unsure.add(`${r.text} ${r.unknown}`);
        continue;
      }
      if (r.unresolved.length) unsure.add(`${r.text} also matches ${r.unresolved.join(", ")}, which Keelson can't turn into addresses`);
      for (const c of r.sources) if (!isEverything(c)) named.push(c);
      const hit = intersect(pending, r.sources);
      if (!hit.length) continue;
      pending = subtract(pending, r.sources);
      if (r.action === "goto_next") next.push(...hit);
      else decided.push({ cidrs: hit, action: r.action === "deny" ? "deny" : "allow", by: r });
    }
    left = union([...next, ...pending]);
  }
  const allowed = union(decided.filter((d) => d.action === "allow").flatMap((d) => d.cidrs));
  // Every address no narrower range names is treated alike by every rule: one of them stands for the internet at large.
  const probe = (v6: boolean): Decision | null => {
    const rest = subtract([EVERYTHING[v6 ? 1 : 0]], union(named));
    if (!rest.length) return null;
    const at = rest[0].start;
    return decided.find((d) => d.cidrs.some((c) => c.v6 === v6 && c.start <= at && at <= c.end)) ?? null;
  };
  return { allowed, decided, anyone: { v4: probe(false), v6: probe(true) }, unsure: [...unsure] };
}

/** The address families an instance can be reached in from outside: those of its external addresses (both when it has none). */
export type Families = { v4: boolean; v6: boolean };
export const familiesOf = (i: Pick<GcpInstance, "publicIps">): Families => {
  const v6 = i.publicIps.some((ip) => ip.includes(":"));
  const v4 = i.publicIps.some((ip) => !ip.includes(":"));
  return v4 || v6 ? { v4, v6 } : { v4: true, v6: true };
};
export const IPV4: Families = { v4: true, v6: false };

/** Whether the internet at large gets in, in the families given (an IPv6 rule doesn't reach an instance with only an IPv4 address). */
export const openToAnyone = (v: Verdict, f: Families = { v4: true, v6: true }): boolean =>
  (f.v4 && v.anyone.v4?.action === "allow") || (f.v6 && v.anyone.v6?.action === "allow");
/** What decided the internet at large in the families given: an allow when one did, else a deny, else nothing. */
export const anyoneDecision = (v: Verdict, f: Families = { v4: true, v6: true }): Decision | null => {
  const ds = [f.v4 ? v.anyone.v4 : null, f.v6 ? v.anyone.v6 : null];
  return ds.find((d) => d?.action === "allow") ?? ds.find((d) => d) ?? null;
};

/** Whether a rule decided that the internet at large gets in. */
export const openedBy = (v: Verdict, key: string): boolean => [v.anyone.v4, v.anyone.v6].some((d) => d?.action === "allow" && d.by.key === key);

/** The ranges that get in, as the rules that let them in name them: 0.0.0.0/0 for the internet at large. */
export function admitsOf(v: Verdict, only?: string): string[] {
  const out = new Set<string>();
  for (const d of v.decided) {
    if (d.action !== "allow" || (only && d.by.key !== only)) continue;
    for (const c of d.by.sources) {
      if (isEverything(c)) {
        // The internet at large when this rule let it in; otherwise the part a rule before it handed on.
        if (v.anyone[c.v6 ? "v6" : "v4"]?.by === d.by) out.add(formatCidr(c));
        else for (const got of d.cidrs) if (got.v6 === c.v6) out.add(formatCidr(got));
        continue;
      }
      for (const got of intersect([c], d.cidrs)) out.add(formatCidr(got));
    }
  }
  return [...out];
}

/** Several networks' verdicts as one: an instance is reached through any of its interfaces. */
function combine(vs: Verdict[]): Verdict {
  if (vs.length === 1) return vs[0];
  const pick = (f: "v4" | "v6") => vs.map((v) => v.anyone[f]).find((d) => d?.action === "allow") ?? vs.map((v) => v.anyone[f]).find((d) => d) ?? null;
  return {
    allowed: union(vs.flatMap((v) => v.allowed)),
    decided: vs.flatMap((v) => v.decided),
    anyone: { v4: pick("v4"), v6: pick("v6") },
    unsure: [...new Set(vs.flatMap((v) => v.unsure))],
  };
}

/** The port ranges on which every rule decides alike, for a protocol. */
function segments(stages: FwRule[][], protocol: string): [number, number][] {
  const cuts = new Set([0, MAX_PORT + 1]);
  for (const stage of stages)
    for (const r of stage)
      for (const x of r.rules) {
        if (protocolOf(x.protocol) !== protocol) continue;
        for (const s of x.ports) {
          const [a, b] = s.split("-").map(Number);
          if (Number.isFinite(a)) cuts.add(a);
          if (Number.isFinite(b ?? a)) cuts.add((b ?? a) + 1);
        }
      }
  const sorted = [...cuts].filter((n) => n >= 0 && n <= MAX_PORT + 1).sort((a, b) => a - b);
  return sorted.slice(0, -1).map((s, k) => [s, sorted[k + 1] - 1]);
}

export interface PortVerdict {
  protocol: "tcp" | "udp";
  from: number;
  to: number;
  verdict: Verdict;
}

/** A project's firewalls, evaluated per instance; each answer is worked out once. */
export class GcpFirewalls {
  readonly #inv: Inv;
  readonly #stages = new Map<string, FwRule[][]>();
  readonly #verdicts = new Map<string, Verdict>();
  readonly #ports = new Map<GcpInstance, PortVerdict[]>();

  constructor(inv: Inv) {
    this.#inv = inv;
  }

  /** Whether the policies above and beside the VPC's rules were read: without them the VPC's rules are judged alone. */
  get policiesRead(): boolean {
    return !!this.#inv.firewallPolicies;
  }

  stages(network: string, region: string): FwRule[][] {
    const k = `${network} ${region}`;
    let s = this.#stages.get(k);
    if (!s) this.#stages.set(k, (s = stagesFor(this.#inv, network, region)));
    return s;
  }

  /** Who reaches an instance on a protocol and port, through any of its networks. */
  verdict(i: GcpInstance, protocol: string, port: number | null): Verdict {
    const k = `${i.zone}/${i.name} ${protocol} ${port}`;
    let v = this.#verdicts.get(k);
    if (!v) {
      const networks = i.network.length ? i.network : [""];
      v = combine(networks.map((n) => evaluate(this.stages(n, i.region), i, n, protocol, port)));
      this.#verdicts.set(k, v);
    }
    return v;
  }

  /** Every TCP and UDP port range of an instance on which the rules decide alike, with who gets in there. */
  ports(i: GcpInstance): PortVerdict[] {
    let out = this.#ports.get(i);
    if (out) return out;
    const stages = i.network.flatMap((n) => this.stages(n, i.region));
    out = (["tcp", "udp"] as const).flatMap((protocol) =>
      segments(stages, protocol).map(([from, to]) => ({ protocol, from, to, verdict: this.verdict(i, protocol, from) })),
    );
    this.#ports.set(i, out);
    return out;
  }

  /** Every range that gets in on some port, as the rules name them. */
  ranges(i: GcpInstance): string[] {
    return [...new Set([...this.ports(i), { verdict: this.verdict(i, "icmp", null) }].flatMap((p) => admitsOf(p.verdict)))];
  }

  /** The ports the internet at large reaches over IPv4 (the exposure list's addresses), with the rule that lets it in, in the shape AWS's exposure list uses. */
  open(i: GcpInstance): NonNullable<AwsExposureLink["open"]> {
    const parts: { protocol: string; from: number; to: number; key: string; whole: boolean }[] = [];
    for (const p of this.ports(i)) {
      const d = anyoneDecision(p.verdict, IPV4);
      if (d?.action !== "allow") continue;
      const prev = parts.at(-1);
      if (prev && prev.protocol === p.protocol && prev.key === d.by.key && prev.to + 1 === p.from) prev.to = p.to;
      else parts.push({ protocol: p.protocol, from: p.from, to: p.to, key: d.by.key, whole: d.by.rules.some((x) => protocolOf(x.protocol) === "all") });
    }
    const all = (x: (typeof parts)[number]) => x.from === 0 && x.to === MAX_PORT;
    const tcp = parts.find((x) => x.protocol === "tcp" && all(x));
    const udp = parts.find((x) => x.protocol === "udp" && all(x));
    // A rule for every protocol that decides every port of both is one entry, as AWS writes "all traffic".
    if (tcp && udp && tcp.key === udp.key && tcp.whole)
      return [{ protocol: "-1", from: null, to: null, groups: [tcp.key] }, ...parts.filter((x) => x !== tcp && x !== udp).map((x) => entry(x, all(x)))];
    return parts.map((x) => entry(x, all(x)));
  }
}

const entry = (x: { protocol: string; from: number; to: number; key: string }, whole: boolean) => ({
  protocol: x.protocol,
  from: whole ? null : x.from,
  to: whole ? null : x.to,
  groups: [x.key],
});

const CACHE = new WeakMap<object, GcpFirewalls>();
/** The project's firewalls, evaluated once per inventory. */
export function firewallsOf(inv: Inv): GcpFirewalls {
  let f = CACHE.get(inv);
  if (!f) CACHE.set(inv, (f = new GcpFirewalls(inv)));
  return f;
}

/** Every rule of the policies in force, once each, with the policy it is in (a hierarchical policy is in force on every network). */
export function policyRules(inv: Pick<GcpInventory, "firewallPolicies">): { policy: GcpFirewallPolicy; rule: GcpPolicyRule; regions: string[] }[] {
  const seen = new Map<string, { policy: GcpFirewallPolicy; rule: GcpPolicyRule; regions: string[] }>();
  for (const set of inv.firewallPolicies ?? [])
    for (const p of set.policies)
      for (const r of p.rules) {
        const k = `${p.kind} ${p.id} ${r.priority}`;
        const had = seen.get(k);
        if (had) {
          if (!had.regions.includes(set.region)) had.regions.push(set.region);
        } else seen.set(k, { policy: p, rule: r, regions: [set.region] });
      }
  return [...seen.values()];
}
