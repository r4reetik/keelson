// Security groups that let the whole internet in: on every port, on SSH and RDP,
// or on database ports. What matters is what the group is attached to, so each
// finding is judged by the network interfaces that use it: a group on something
// with a public address is a way in today, one on private interfaces needs
// another mistake first, and one attached to nothing is waiting for its first use.
// A public address is only a way in when its subnet lets the internet through:
// each interface's network ACL and route table narrow the group's rules first.

import { admitsOn, defineChecks, ruleText, usedBy } from "./define.ts";
import { groupThrough } from "../paths.ts";
import { withAdmits } from "../../../core/admits.ts";
import { ruleKey } from "../../../core/network-acl.ts";
import type { AwsInterface, AwsRegion, AwsSecurityGroup } from "../types.ts";
import type { Severity } from "../../../core/types.ts";
import { DATABASE_PORTS } from "../../../core/ports.ts";

const ADMIN_PORTS: Record<number, string> = { 22: "SSH", 3389: "RDP" };

type Rule = AwsSecurityGroup["open"][number];
const isAll = (r: Rule) => r.protocol === "-1";
const covers = (r: Rule, port: number) => (r.protocol === "tcp" || r.protocol === "6") && r.from != null && r.to != null && r.from <= port && port <= r.to;
/** The open rules of a group that reach any of the ports, with the service each one exposes. All-traffic rules have their own check. */
const exposed = (g: AwsSecurityGroup, ports: Record<number, string>) =>
  g.open
    .filter((r) => !isAll(r))
    .flatMap((r) => Object.entries(ports).flatMap(([p, name]) => (covers(r, Number(p)) ? [{ rule: r, name, port: Number(p) }] : [])));

/** "web-1 (instance)" or "load balancer app/web/…": what a network interface belongs to. */
function ownerText(region: AwsRegion, i: AwsInterface): string {
  if (i.kind !== "instance") return i.owner ? `${i.kind} ${i.owner}`.slice(0, 80) : i.kind;
  const inst = region.instances?.find((x) => x.id === i.owner);
  return inst?.name ? `${inst.name} (${inst.id})` : (i.owner ?? "instance");
}

const ONE_LOWER: Record<string, Severity> = { critical: "high", high: "medium", medium: "low", low: "low" };

export default defineChecks(
  {
    "ANW-001": {
      category: "Attack surface",
      severity: "high",
      docs: "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html",
      requires: ["securityGroups", "networkInterfaces"],
      title: "Security group opens SSH or RDP to the internet",
      why: "Remote administration ports are scanned and brute-forced around the clock. An exposed SSH or RDP port turns one weak password or unpatched service into a foothold.",
      fix: "1. Edit the group's inbound rules and replace 0.0.0.0/0 with your office or VPN range. 2. Better: remove the rule and connect with Session Manager or EC2 Instance Connect Endpoint, which need no inbound port. 3. If nothing uses the group, delete it.",
    },
    "ANW-002": {
      category: "Attack surface",
      severity: "high",
      docs: "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html",
      requires: ["securityGroups", "networkInterfaces"],
      title: "Security group opens a database port to the internet",
      why: "A database reachable from the internet is protected by its password alone, and exposed to every bug in its network protocol.",
      fix: "Edit the group's inbound rules so the database port is allowed only from the security group of the application that uses it, not from 0.0.0.0/0. If nothing uses the group, delete it.",
    },
    "ANW-003": {
      category: "Attack surface",
      severity: "critical",
      docs: "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html",
      requires: ["securityGroups", "networkInterfaces"],
      title: "Security group allows all traffic from the internet",
      why: "Every port of everything that uses this group is reachable by anyone: admin interfaces, databases, debug ports and services nobody remembers are listening.",
      fix: "Edit the group's inbound rules: delete the rule that allows all traffic from 0.0.0.0/0 or ::/0, and add rules for the specific ports the service needs. If nothing uses the group, delete it.",
    },
  },
  ({ inv, d }, report) => {
    for (const region of inv.regions) {
      if (!region.securityGroups || !region.interfaces) continue;
      for (const g of region.securityGroups) {
        const attached = usedBy(region, g.id);
        const publicOnes = attached.filter((i) => i.publicIp);
        // The group as each public interface's subnet sees it: its network ACL and route table may keep the internet out.
        const through = publicOnes.map((i) => ({ i, p: groupThrough(region, [i.subnetId], g) }));
        const base = { zone: region.name, resource: `${g.name} (${g.id})`, link: d.securityGroup(region.name, g.id) };

        /** Judges one kind of exposure: the rules of the group that cause it, and whether a subnet's group still has them. */
        const judge = (
          id: "ANW-001" | "ANW-002" | "ANW-003",
          own: Severity,
          rules: Rule[],
          label: string,
          exposes: (x: AwsSecurityGroup) => boolean,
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
              ? `, attached to ${attached.length} network interface${attached.length === 1 ? "" : "s"}; the internet doesn't reach ${kept.length === 1 ? "the one" : `the ${kept.length}`} with a public address on these ports: ${why.join("; ") || "its subnet keeps it out"}`
              : attached.length
                ? `, attached to ${attached.length} network interface${attached.length === 1 ? "" : "s"}, none with a public address`
                : ", not attached to anything";
          // The check's own severity when the internet reaches something that uses the group, one step down when only private
          // things use it or a subnet keeps the internet out, low when nothing does.
          const severity: Severity | undefined = reachable.length ? undefined : attached.length ? ONE_LOWER[own] : "low";
          const chain = [
            ...(reachable.length || kept.length ? rules.map((r) => ({ label: "Inbound rule", value: ruleText(r) })) : []),
            ...reachable.slice(0, 5).map((t) => ({ label: "Reachable from the internet", value: `${ownerText(region, t.i)} at ${t.i.publicIp}` })),
            ...kept.slice(0, 5).map((t) => ({
              label: "Kept out by its subnet",
              value: `${ownerText(region, t.i)} at ${t.i.publicIp}: ${whyFor(t).join("; ") || "nothing gets through"}`,
            })),
            ...unsure.map((u) => ({ label: "Keelson can't tell", value: u })),
          ];
          // Who reaches it: through each public interface's subnet when it has any, else what the group's rules let in.
          const admits = publicOnes.length ? through.flatMap((t) => admitsOn([t.p.group], ports)) : admitsOn([g], ports);
          report(id, {
            ...base,
            pass: false,
            severity,
            detail: `${label}${where}${unsure.length ? `. Keelson can't tell whether replies get back: ${unsure.join("; ")}` : ""}`,
            evidence: withAdmits(chain.length ? { chain } : null, admits),
          });
        };

        const all = g.open.filter(isAll);
        judge("ANW-003", "critical", all, all.map(ruleText).join("; "), (x) => x.open.some(isAll), "all");

        const admin = exposed(g, ADMIN_PORTS);
        const adminPorts = [...new Set(admin.map((a) => a.port))];
        judge(
          "ANW-001",
          "high",
          [...new Set(admin.map((a) => a.rule))],
          `${[...new Set(admin.map((a) => a.name))].join(" and ")}: ${[...new Set(admin.map((a) => ruleText(a.rule)))].join("; ")}`,
          (x) => exposed(x, ADMIN_PORTS).some((e) => adminPorts.includes(e.port)),
          adminPorts,
        );

        const db = exposed(g, DATABASE_PORTS);
        const dbPorts = [...new Set(db.map((a) => a.port))];
        judge(
          "ANW-002",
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
