// What the internet really reaches on Alibaba Cloud. A security group says who may
// reach a network interface; the vSwitch's network ACL filters that traffic again
// (and the replies: ACLs are stateless), and Cloud Firewall's internet border, when
// the account has it and an address's protection is on, applies its inbound
// policies to traffic from the internet. Everything that judges exposure (the LNW
// checks, the published exposure, origin and load balancer lists, resource rows,
// container groups) reads a group as an interface sees it, through groupThrough(),
// so one evaluation decides all of them. Without the ACLs or Cloud Firewall (a scan
// from before they were read, one that couldn't read them, or an account without
// Cloud Firewall) a group is returned unchanged: judged by its own rules, as it was.

import { parseCidr, contains } from "../../shared/cidr.ts";
import { PRIVATE_RANGES } from "../../shared/known-addresses.ts";
import { isInternal } from "../../core/cloudflare-ranges.ts";
import { narrowGroup, throughAcl, type AclRule, type GroupRule, type Narrowed, type NetworkAcl } from "../../core/network-acl.ts";
import type { AlibabaCloudFirewall, AlibabaInventory, AlibabaRegion, AlibabaSecurityGroup } from "./types.ts";

const OPEN = new Set(["0.0.0.0/0", "::/0"]);
const allowAll = (cidr: string): AclRule => ({ action: "allow", protocol: "all", from: null, to: null, cidr });
/** The internet border sees only traffic from the internet: private sources pass it untouched. */
const INSIDE = PRIVATE_RANGES.filter((r) => !["127.", "169.254.", "fe80:", "::1"].some((p) => r.startsWith(p))).map(allowAll);

/** Where something is: its vSwitch, for the network ACL, and its public address, for Cloud Firewall. */
export interface Placement {
  vSwitchId?: string | null;
  publicIp?: string | null;
}

/**
 * Cloud Firewall's internet border as a network ACL for one public address: its inbound policies that apply to the
 * address, in order, then everything else let through (traffic no policy matches passes). Null when the account
 * doesn't have it or the address's protection is off. A policy Keelson can't turn into addresses, or one that matches
 * less than it says (an application, a time window), is counted when it lets traffic through and left out when it
 * drops it, so it never makes something look closed that might not be, and is named in `unsure`.
 */
export function firewallFor(fw: AlibabaCloudFirewall | null | undefined, ip: string | null | undefined): { acl: NetworkAcl; unsure: string[] } | null {
  if (!fw?.on || !ip || !fw.protected.includes(ip)) return null;
  const address = parseCidr(ip);
  if (!address) return null;
  const unsure = new Set<string>();
  const inbound: AclRule[] = [...INSIDE];
  for (const r of fw.rules) {
    const drop = r.action === "deny";
    if (r.destinations && !r.destinations.some((d) => (parseCidr(d) ? contains(parseCidr(d)!, address) : false))) continue;
    if (drop && (!r.exact || !r.destinations || !r.sources)) {
      unsure.add("Cloud Firewall has drop policies for an application, a time window, a region or a domain, which Keelson doesn't count");
      continue;
    }
    if (!r.sources || !r.destinations) unsure.add("Cloud Firewall lets in by region or domain, which Keelson counts as anyone");
    for (const cidr of r.sources ?? [...OPEN])
      for (const [from, to] of r.ports ?? [[null, null]]) inbound.push({ action: r.action, protocol: r.protocol, from, to, cidr });
  }
  inbound.push(allowAll("0.0.0.0/0"), allowAll("::/0"));
  return {
    acl: { id: "cloudfw", name: "Cloud Firewall's internet border", inbound, outbound: [allowAll("0.0.0.0/0"), allowAll("::/0")] },
    unsure: [...unsure],
  };
}

/** The network ACL that filters a vSwitch, if one does and the region's ACLs were read. */
export const aclOf = (r: AlibabaRegion, vSwitchId: string | null | undefined): NetworkAcl | null =>
  (vSwitchId && r.networkAcls?.find((a) => a.vSwitches.includes(vSwitchId))) || null;

/** What a placement leaves of one rule: the vSwitch's ACL first, then Cloud Firewall. */
function ruleAt(acl: NetworkAcl | null, fw: ReturnType<typeof firewallFor>, rule: GroupRule): Narrowed {
  const first: Narrowed = acl ? throughAcl(acl, rule) : { kept: [{ ...rule, anyone: OPEN.has(rule.cidr) }], why: [], unsure: [] };
  if (!fw) return first;
  const out: Narrowed = { kept: [], why: [...first.why], unsure: [...first.unsure, ...fw.unsure] };
  for (const k of first.kept) {
    const n = throughAcl(fw.acl, k);
    out.kept.push(...n.kept);
    out.why.push(...n.why.filter((w) => !out.why.includes(w)));
    out.unsure.push(...n.unsure.filter((w) => !out.unsure.includes(w)));
  }
  return out;
}

/** A security group as one placement sees it, with why its open rules reach less than they say (see the AWS GroupPath). */
export interface GroupPath {
  group: AlibabaSecurityGroup;
  why: string[];
  unsure: string[];
  /** The same reasons by rule (`ruleKey`), so a finding about some of its rules names only theirs. */
  whyOf: Record<string, string[]>;
  /** Whether an ACL or Cloud Firewall applied: false leaves the group as it is. */
  known: boolean;
}

const cache = new WeakMap<AlibabaRegion, Map<string, GroupPath>>();

/** A security group narrowed by the vSwitch's network ACL and Cloud Firewall's internet border, for one placement. */
export function groupThrough(inv: AlibabaInventory, r: AlibabaRegion, at: Placement, g: AlibabaSecurityGroup): GroupPath {
  const acl = aclOf(r, at.vSwitchId);
  const fw = firewallFor(inv.cloudFirewall, at.publicIp);
  if (!acl && !fw) return { group: g, why: [], unsure: [], whyOf: {}, known: false };
  const key = `${acl?.id ?? ""}|${fw ? at.publicIp : ""}|${g.id}`;
  let byKey = cache.get(r);
  if (!byKey) cache.set(r, (byKey = new Map()));
  const hit = byKey.get(key);
  if (hit) return hit;
  const out = { ...narrowGroup(g, (rule) => [ruleAt(acl, fw, rule)]), known: true };
  byKey.set(key, out);
  return out;
}

/** Security groups as one placement sees them. */
export const groupsThrough = (inv: AlibabaInventory, r: AlibabaRegion, at: Placement, groups: AlibabaSecurityGroup[]): AlibabaSecurityGroup[] =>
  groups.map((g) => groupThrough(inv, r, at, g).group);

/**
 * Whether the internet reaches a port on a public address past Cloud Firewall (a load balancer's, which no vSwitch ACL
 * filters): true, false with why, or null when Cloud Firewall doesn't apply.
 */
export function firewallReach(
  inv: AlibabaInventory,
  ip: string | null | undefined,
  protocol: string,
  port: number | null,
): { reaches: boolean | null; why: string[] } {
  const fw = firewallFor(inv.cloudFirewall, ip);
  if (!fw || port == null) return { reaches: null, why: [] };
  const n = throughAcl(fw.acl, { protocol: /udp/i.test(protocol) ? "udp" : "tcp", from: port, to: port, cidr: "0.0.0.0/0" });
  return n.kept.some((k) => k.anyone) ? { reaches: true, why: [] } : { reaches: false, why: n.why };
}

/**
 * Why the internet can't reach anything at a placement at all (its vSwitch's ACL or Cloud Firewall lets no address in
 * on any port, or only the ones they name), or null when it can reach something, or when that isn't known.
 */
export function closedTo(inv: AlibabaInventory, r: AlibabaRegion, at: Placement): string | null {
  const acl = aclOf(r, at.vSwitchId);
  const fw = firewallFor(inv.cloudFirewall, at.publicIp);
  if (!acl && !fw) return null;
  const probe = (a: NetworkAcl) => ["tcp", "udp"].map((protocol) => throughAcl(a, { protocol, from: 0, to: 65535, cidr: "0.0.0.0/0" }));
  const shut = (a: NetworkAcl, what: string) => {
    const n = probe(a);
    if (n.some((x) => x.kept.some((k) => k.anyone))) return null;
    return n.some((x) => x.kept.some((k) => !isInternal(k.cidr))) ? `${what} lets in only the addresses it names` : `${what} lets no one from the internet in`;
  };
  return (acl && shut(acl, `its vSwitch's network ACL ${acl.id}`)) || (fw && shut(fw.acl, "Cloud Firewall's internet border")) || null;
}
