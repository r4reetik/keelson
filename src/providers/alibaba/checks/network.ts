// Security groups that let the whole internet in: on every port, on SSH and RDP,
// or on database ports, and instances still in the classic network. Then a path
// security groups don't show: a classic load balancer (CLB) has no security group
// of its own, and its backends must admit its addresses (100.64.0.0/10), so a
// listener on an admin or database port with no access control list exposes that
// port to the internet whatever the backends' groups say about 0.0.0.0/0. As with AWS,
// what matters is what a group is attached to: a group on something with a public
// address is a way in today, one on private interfaces needs another mistake
// first, and one attached to nothing is waiting for its first use. A public address
// is only a way in when what stands in front of it lets the internet through: each
// interface's vSwitch network ACL and Cloud Firewall's internet border narrow the
// group's rules first, and Cloud Firewall a load balancer's listeners.

import { admitsOn, defineChecks, isServer, opens, ruleText, usedBy } from "./define.ts";
import { firewallReach, groupThrough } from "../paths.ts";
import { withAdmits } from "../../../core/admits.ts";
import { ruleKey } from "../../../core/network-acl.ts";
import type { AlibabaInterface, AlibabaRegion, AlibabaSecurityGroup, AlibabaSecurityRule } from "../types.ts";
import type { Severity } from "../../../core/types.ts";
import { DATABASE_PORTS } from "../../../core/ports.ts";

const ADMIN_PORTS: Record<number, string> = { 22: "SSH", 3389: "RDP" };

const isAll = (r: AlibabaSecurityRule) => r.protocol === "all";
const covers = (r: AlibabaSecurityRule, port: number) => r.protocol === "tcp" && r.from != null && r.to != null && r.from <= port && port <= r.to;
/** The open rules of a group that reach any of the ports, with the service each one exposes. All-traffic rules have their own check. */
const exposed = (g: AlibabaSecurityGroup, ports: Record<number, string>) =>
  g.open
    .filter((r) => !isAll(r))
    .flatMap((r) => Object.entries(ports).flatMap(([p, name]) => (covers(r, Number(p)) ? [{ rule: r, name, port: Number(p) }] : [])));

/** "web-1 (i-…)" or "load balancer lb-…": what an interface belongs to. */
export function ownerText(region: AlibabaRegion, i: AlibabaInterface): string {
  if (i.kind !== "instance") return i.owner ? `${i.kind} ${i.owner}`.slice(0, 80) : i.kind;
  const inst = region.instances?.find((x) => x.id === i.owner);
  return inst?.name ? `${inst.name} (${inst.id})` : (i.owner ?? "instance");
}

const ONE_LOWER: Record<string, Severity> = { critical: "high", high: "medium", medium: "low", low: "low" };

export default defineChecks(
  {
    "LNW-001": {
      category: "Attack surface",
      severity: "high",
      docs: "https://www.alibabacloud.com/help/en/ecs/user-guide/security-group-rules",
      requires: ["securityGroups", "networkInterfaces"],
      title: "Security group opens SSH or RDP to the internet",
      why: "Remote administration ports are scanned and brute-forced around the clock. An exposed SSH or RDP port turns one weak password or unpatched service into a foothold.",
      fix: "1. Edit the group's inbound rules and replace 0.0.0.0/0 with your office or VPN range. 2. Better: remove the rule and connect with Session Manager (Workbench) or Cloud Assistant, which need no inbound port. 3. If nothing uses the group, delete it.",
    },
    "LNW-002": {
      category: "Attack surface",
      severity: "high",
      docs: "https://www.alibabacloud.com/help/en/ecs/user-guide/security-group-rules",
      requires: ["securityGroups", "networkInterfaces"],
      title: "Security group opens a database port to the internet",
      why: "A database reachable from the internet is protected by its password alone, and exposed to every bug in its network protocol.",
      fix: "Edit the group's inbound rules so the database port is allowed only from the security group of the application that uses it, not from 0.0.0.0/0. If nothing uses the group, delete it.",
    },
    "LNW-003": {
      category: "Attack surface",
      severity: "critical",
      docs: "https://www.alibabacloud.com/help/en/ecs/user-guide/security-group-rules",
      requires: ["securityGroups", "networkInterfaces"],
      title: "Security group allows all traffic from the internet",
      why: "Every port of everything that uses this group is reachable by anyone: admin interfaces, databases, debug ports and services nobody remembers are listening.",
      fix: "Edit the group's inbound rules: delete the rule that allows all traffic from 0.0.0.0/0 or ::/0, and add rules for the specific ports the service needs. If nothing uses the group, delete it.",
    },
    "LNW-005": {
      category: "Attack surface",
      severity: "high",
      docs: "https://www.alibabacloud.com/help/en/slb/classic-load-balancer/user-guide/access-control",
      requires: ["loadBalancers"],
      title: "Internet-facing load balancer forwards an admin or database port to anyone",
      why: "The load balancer passes connections from the whole internet to SSH, RDP or a database behind it. The servers' security groups don't stop it: they must let the load balancer's own addresses in, and the load balancer lets everyone through. This exposure doesn't show in the security groups' rules.",
      fix: "1. Remove the listener if nothing outside needs the port; reach servers through Workbench or a VPN instead. 2. Otherwise turn on access control for the listener (CLB → the instance → Listener → Access Control) with a whitelist of the addresses that need it, or, for an NLB, attach a security group that allows only those addresses.",
    },
    "LNW-004": {
      category: "Attack surface",
      severity: "medium",
      docs: "https://www.alibabacloud.com/help/en/ecs/user-guide/migrate-ecs-instances-from-the-classic-network-to-a-vpc",
      requires: ["instances"],
      title: "Instance runs in the classic network",
      why: "The classic network is shared between Alibaba Cloud customers. Instances on it aren't isolated in a VPC of your own, so other tenants' instances sit on the same network and only security groups stand between them.",
      fix: "Migrate the instance to a VPC (ECS console → the instance → Migrate to VPC), then check its security groups.",
    },
  },
  ({ inv, d }, report) => {
    const SENSITIVE: Record<number, string> = { ...ADMIN_PORTS, ...DATABASE_PORTS };
    for (const region of inv.regions)
      for (const lb of region.loadBalancers ?? []) {
        // An ALB speaks only HTTP and HTTPS; a listener whose access control couldn't be read is left out.
        if (!lb.internetFacing || lb.type === "alb" || !lb.listeners) continue;
        const groups = (region.securityGroups ?? []).filter((g) => lb.securityGroups.includes(g.id));
        // An NLB with security groups is judged by them; one without any, like every CLB, lets everyone in.
        if (lb.type === "nlb" && lb.securityGroups.length && !region.securityGroups) continue;
        const exposed = lb.listeners.flatMap((l) => {
          if (lb.type === "clb" && l.access === undefined) return [];
          const port = [l.port, l.backendPort].find((p) => p != null && SENSITIVE[p]);
          if (port == null) return [];
          const open = lb.type === "clb" ? l.access !== "allow" : !lb.securityGroups.length || groups.some((g) => opens(g, l.port ?? port));
          // Cloud Firewall's internet border, when it protects the load balancer's address, may still keep the internet out.
          const fw = firewallReach(inv, lb.address, l.protocol, l.port);
          return open
            ? [{ text: `${SENSITIVE[port]} (${l.protocol} ${l.port}${l.backendPort && l.backendPort !== l.port ? ` to ${l.backendPort}` : ""})`, fw }]
            : [];
        });
        if (lb.type === "clb" && lb.listeners.some((l) => l.access === undefined) && !exposed.length) continue;
        const reaching = exposed.filter((e) => e.fw.reaches !== false);
        const kept = exposed.filter((e) => e.fw.reaches === false);
        const shown = reaching.length ? reaching : kept;
        const why = [...new Set(kept.flatMap((e) => e.fw.why))];
        const at = lb.address ?? lb.dnsName ?? "its public address";
        report("LNW-005", {
          zone: region.name,
          resource: `${lb.name} (${lb.id})`,
          pass: !exposed.length,
          // One step lower when Cloud Firewall keeps the internet away from every such listener.
          severity: exposed.length && !reaching.length ? "medium" : undefined,
          detail: exposed.length
            ? `${shown.map((e) => e.text).join(", ")} on ${at}, ${lb.type === "clb" ? "with no access control whitelist" : "with no security group limiting who connects"}${
                reaching.length
                  ? ""
                  : `, but the internet doesn't reach ${kept.length === 1 ? "it" : "them"}: ${why.join("; ") || "Cloud Firewall's internet border keeps it out"}`
              }`
            : "",
          evidence: exposed.length
            ? {
                chain: [
                  { label: "Internet-facing load balancer", value: `${lb.type.toUpperCase()} ${lb.name} at ${lb.address ?? lb.dnsName ?? "a public address"}` },
                  ...reaching.map((e) => ({ label: "Listener", value: e.text })),
                  ...kept.map((e) => ({ label: "Kept out by Cloud Firewall", value: `${e.text}: ${e.fw.why.join("; ") || "nothing gets through"}` })),
                  ...(reaching.length
                    ? [
                        {
                          label: "Who can connect",
                          value: lb.type === "clb" ? "Anyone: the listener has no whitelist" : "Anyone: no security group narrows it",
                        },
                      ]
                    : []),
                ],
              }
            : null,
          link: d.loadBalancer(region.name, lb.type, lb.id),
        });
      }
    for (const region of inv.regions) {
      for (const i of region.instances ?? [])
        report("LNW-004", {
          zone: region.name,
          resource: i.name ? `${i.name} (${i.id})` : i.id,
          pass: i.network !== "classic",
          detail: i.network === "classic" ? "In the classic network, not a VPC" : "",
          link: d.instance(region.name, i.id),
        });
      if (!region.securityGroups || !region.interfaces) continue;
      for (const g of region.securityGroups) {
        const users = usedBy(region, g.id);
        // A group only load balancers and Alibaba Cloud's own services use exposes their listeners, judged elsewhere.
        if (users.length && !users.some(isServer)) {
          for (const id of ["LNW-001", "LNW-002", "LNW-003"] as const)
            report(id, { zone: region.name, resource: `${g.name} (${g.id})`, pass: true, link: d.securityGroup(region.name, g.id) });
          continue;
        }
        const attached = users.filter(isServer);
        const publicOnes = attached.filter((i) => i.publicIp);
        // The group as each public interface sees it: its vSwitch's network ACL and Cloud Firewall may keep the internet out.
        const through = publicOnes.map((i) => ({ i, p: groupThrough(inv, region, i, g) }));
        const base = { zone: region.name, resource: `${g.name} (${g.id})`, link: d.securityGroup(region.name, g.id) };

        /** Judges one kind of exposure: the rules of the group that cause it, and whether each public interface's group still has them. */
        const judge = (
          id: "LNW-001" | "LNW-002" | "LNW-003",
          own: Severity,
          rules: AlibabaSecurityRule[],
          label: string,
          exposes: (x: AlibabaSecurityGroup) => boolean,
          ports: number[] | "all",
        ) => {
          if (!rules.length) {
            report(id, { ...base, pass: true, detail: "" });
            return;
          }
          const reachable = through.filter((t) => exposes(t.p.group));
          const kept = through.filter((t) => !exposes(t.p.group));
          // Only the reasons that concern these rules: another rule of the group may be kept out for its own.
          const whyFor = (t: (typeof through)[number]) => [...new Set(rules.flatMap((r) => t.p.whyOf[ruleKey(r)] ?? []))];
          const why = [...new Set(kept.flatMap(whyFor))];
          const unsure = [...new Set(reachable.flatMap((t) => t.p.unsure))];
          const where = reachable.length
            ? `, reachable on ${reachable.length} public address${reachable.length === 1 ? "" : "es"}: ${reachable
                .slice(0, 3)
                .map((t) => ownerText(region, t.i))
                .join(", ")}${reachable.length > 3 ? " and more" : ""}`
            : kept.length
              ? `, attached to ${attached.length} network interface${attached.length === 1 ? "" : "s"}; the internet doesn't reach ${kept.length === 1 ? "the one" : `the ${kept.length}`} with a public address on these ports: ${why.join("; ") || "its network ACL or Cloud Firewall keeps it out"}`
              : attached.length
                ? `, attached to ${attached.length} network interface${attached.length === 1 ? "" : "s"}, none with a public address`
                : ", not attached to anything";
          // The check's own severity when the internet reaches something that uses the group, one step down when only
          // private things use it or a network ACL or Cloud Firewall keeps the internet out, low when nothing does.
          const severity: Severity | undefined = reachable.length ? undefined : attached.length ? ONE_LOWER[own] : "low";
          const chain = [
            ...(reachable.length || kept.length ? rules.map((r) => ({ label: "Inbound rule", value: ruleText(r) })) : []),
            ...reachable.slice(0, 5).map((t) => ({ label: "Reachable from the internet", value: `${ownerText(region, t.i)} at ${t.i.publicIp}` })),
            ...kept
              .slice(0, 5)
              .map((t) => ({ label: "Kept out", value: `${ownerText(region, t.i)} at ${t.i.publicIp}: ${whyFor(t).join("; ") || "nothing gets through"}` })),
            ...unsure.map((u) => ({ label: "Keelson can't tell", value: u })),
          ];
          // Who reaches it: through each public interface when it has any, else what the group's rules let in.
          const admits = publicOnes.length ? through.flatMap((t) => admitsOn([t.p.group], ports)) : admitsOn([g], ports);
          report(id, {
            ...base,
            pass: false,
            severity,
            detail: `${label}${where}${unsure.length ? `. Keelson can't tell whether all of it gets through: ${unsure.join("; ")}` : ""}`,
            evidence: withAdmits(chain.length ? { chain } : null, admits),
          });
        };

        const all = g.open.filter(isAll);
        judge("LNW-003", "critical", all, all.map(ruleText).join("; "), (x) => x.open.some(isAll), "all");

        const admin = exposed(g, ADMIN_PORTS);
        const adminPorts = [...new Set(admin.map((a) => a.port))];
        judge(
          "LNW-001",
          "high",
          [...new Set(admin.map((a) => a.rule))],
          `${[...new Set(admin.map((a) => a.name))].join(" and ")}: ${[...new Set(admin.map((a) => ruleText(a.rule)))].join("; ")}`,
          (x) => exposed(x, ADMIN_PORTS).some((e) => adminPorts.includes(e.port)),
          adminPorts,
        );

        const db = exposed(g, DATABASE_PORTS);
        const dbPorts = [...new Set(db.map((a) => a.port))];
        judge(
          "LNW-002",
          "high",
          [...new Set(db.map((a) => a.rule))],
          `${[...new Set(db.map((a) => a.name))].join(", ")}: ${[...new Set(db.map((a) => ruleText(a.rule)))].join("; ")}`,
          (x) => exposed(x, DATABASE_PORTS).some((e) => dbPorts.includes(e.port)),
          dbPorts,
        );
      }
    }
  },
);
