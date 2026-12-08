// Firewall rules, judged by what they apply to rather than by their text: the
// VPC's own rules and the rules of the firewall policies in force (the
// organization's and folders', and network firewall policies), each evaluated in
// Google Cloud's order (../firewall.ts). A rule open to the internet is the
// check's own severity when the internet reaches an instance with a public
// address through it, one step lower when a rule evaluated before it keeps the
// internet out (still one change away), low when the organization's or a
// folder's policy does (only its administrators can undo it), one step lower
// when it reaches only private instances, and low when nothing it targets runs.
// Where a rule Keelson can't fully read could decide the traffic, the severity is
// kept and the finding says so. Also the default and legacy networks, and flow
// logs where something runs.

import { withAdmits } from "../../../core/admits.ts";
import { DATABASE_PORTS } from "../../../core/ports.ts";
import { allPorts, appliesTo, covers, defineChecks, list, OPEN, openToAll, ruleText } from "./define.ts";
import { admitsOf, anyoneDecision, familiesOf, firewallsOf, matches, openToAnyone, policyRule, policyRuleKey, policyRules, vpcRule } from "../firewall.ts";
import type { Decision, FwRule } from "../firewall.ts";
import { GLOBAL, type GcpInstance, type GcpPolicyRule } from "../types.ts";
import type { Severity } from "../../../core/types.ts";

const ADMIN_PORTS: Record<number, string> = {
  23: "Telnet",
  21: "FTP",
  445: "SMB",
  5900: "VNC",
  2375: "Docker",
  2376: "Docker",
  10250: "Kubelet",
  2379: "etcd",
  5985: "WinRM",
  5986: "WinRM",
};
const lower = (s: Severity): Severity => (s === "critical" ? "high" : s === "high" ? "medium" : "low");

/** A rule that lets the internet in: one of the VPC's own, or one of a firewall policy's. */
interface Candidate {
  rule: FwRule;
  zone: string;
  resource: string;
  /** "tcp:22 from 0.0.0.0/0 on network prod", "tcp:6379 from 0.0.0.0/0 in rule 1000 of network firewall policy edge". */
  text: string;
  sources: string[];
  link: string;
  covers: (port: number) => boolean;
  allPorts: boolean;
  /** Whether it applies to an instance; null when Keelson can't tell (secure tags). */
  appliesTo: (i: GcpInstance) => boolean | null;
}

/** A policy rule's protocols and ports: "tcp:6379", "all traffic". */
const protocolsText = (rules: GcpPolicyRule["rules"]): string =>
  rules.map((x) => (x.protocol === "all" ? "all traffic" : `${x.protocol}${x.ports.length ? `:${x.ports.join(",")}` : " (all ports)"}`)).join("; ");

export default defineChecks(
  {
    "GCN-001": {
      category: "Attack surface",
      severity: "critical",
      docs: "https://cloud.google.com/firewall/docs/using-firewalls",
      requires: ["firewalls", "instances"],
      title: "SSH is open to the internet",
      why: "A firewall rule lets anyone connect to port 22 on instances it applies to. SSH servers are scanned for constantly, and a weak password, a leaked key or the next OpenSSH vulnerability is enough to get in.",
      fix: "1. Replace 0.0.0.0/0 in the rule with your office or VPN ranges, or with 35.235.240.0/20 to connect through Identity-Aware Proxy. 2. Use OS Login, so access follows IAM. 3. If nothing needs it, delete the rule.",
    },
    "GCN-002": {
      category: "Attack surface",
      severity: "critical",
      docs: "https://cloud.google.com/firewall/docs/using-firewalls",
      requires: ["firewalls", "instances"],
      title: "RDP is open to the internet",
      why: "A firewall rule lets anyone connect to Remote Desktop (3389). RDP is brute-forced and exploited at scale, and is one of the commonest ways ransomware gets in.",
      fix: "Replace 0.0.0.0/0 with the ranges that need it, or with 35.235.240.0/20 to connect through Identity-Aware Proxy's TCP forwarding, or delete the rule.",
    },
    "GCN-003": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/firewall/docs/firewalls",
      requires: ["firewalls", "instances"],
      title: "Database or administration port is open to the internet",
      why: "A firewall rule lets anyone reach a database (MySQL, PostgreSQL, Redis, MongoDB…) or an administration service (Telnet, SMB, VNC, Docker, the kubelet) on instances it applies to. These are scanned for constantly and are rarely meant to face the internet.",
      fix: "Limit the rule's source ranges to the networks that need the port, or remove it and connect through a private address, Identity-Aware Proxy or a VPN.",
    },
    "GCN-004": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/firewall/docs/firewalls",
      requires: ["firewalls", "instances"],
      title: "Every port is open to the internet",
      why: "A firewall rule lets anyone reach every port on instances it applies to: whatever listens on them, including services meant only for localhost or the network, is exposed.",
      fix: "Replace the rule with ones that open only the ports the instances serve (443, 80) to everyone, and the rest to the ranges that need them.",
    },
    "GCN-005": {
      category: "Attack surface",
      severity: "low",
      docs: "https://cloud.google.com/vpc/docs/vpc#default-network",
      requires: ["firewalls"],
      title: "Project still has the default network",
      why: "The default network comes with firewall rules that let anyone reach SSH and RDP on every instance in it (default-allow-ssh, default-allow-rdp), and a subnet in every region. Instances created without thinking land there.",
      fix: "Move workloads to a network of your own with rules you chose, then delete the default network. Enforce compute.skipDefaultNetworkCreation on the organization so new projects don't get one.",
    },
    "GCN-006": {
      category: "Platform",
      severity: "low",
      docs: "https://cloud.google.com/vpc/docs/legacy",
      requires: ["firewalls"],
      title: "Legacy network in use",
      why: "Legacy networks have one address range for every region and no subnetworks, so flow logs, Private Google Access and most network controls can't be used on them.",
      fix: "Create a VPC network with subnetworks, move the instances over, and delete the legacy network.",
    },
    "GCN-007": {
      category: "Monitoring",
      severity: "low",
      docs: "https://cloud.google.com/vpc/docs/using-flow-logs",
      requires: ["firewalls", "instances"],
      title: "VPC flow logs are off where instances run",
      why: "Without flow logs there is no record of which addresses an instance talked to, which an investigation needs to tell how far an intruder got or where data went.",
      fix: "Turn on flow logs for the subnetwork in VPC network → the network → the subnetwork → Edit. A sample rate of 0.5 with 5-second aggregation keeps the cost down.",
    },
  },
  ({ inv, d }, report) => {
    if (inv.firewalls && inv.instances) {
      const fw = firewallsOf(inv);
      const instances = inv.instances.filter((i) => i.status !== "TERMINATED");
      const names = (xs: GcpInstance[]) => list(xs.map((i) => `${i.name}${i.publicIps.length ? ` (${i.publicIps[0]})` : ""}`));
      const judge = (id: "GCN-001" | "GCN-002" | "GCN-003" | "GCN-004", base: Severity, c: Candidate, port: number | null, what: string) => {
        const exposed: GcpInstance[] = [];
        const blocked: { i: GcpInstance; by: Decision | null }[] = [];
        const inside: GcpInstance[] = [];
        const maybe: GcpInstance[] = [];
        const admits = new Set<string>();
        const unsure = new Set<string>();
        for (const i of instances) {
          const applies = c.appliesTo(i);
          if (applies === null) maybe.push(i);
          if (!applies) continue;
          // On one port, or on every TCP port range the rule covers.
          const verdicts =
            port != null
              ? [fw.verdict(i, "tcp", port)]
              : fw
                  .ports(i)
                  .filter((p) => p.protocol === "tcp" && matches(c.rule.rules, "tcp", p.from))
                  .map((p) => p.verdict);
          for (const v of verdicts) for (const r of admitsOf(v, c.rule.key)) admits.add(r);
          if (!i.publicIps.length) {
            if (verdicts.some((v) => v.decided.some((x) => x.by.key === c.rule.key && x.action === "allow"))) inside.push(i);
            continue;
          }
          for (const v of verdicts) for (const u of v.unsure) unsure.add(u);
          const f = familiesOf(i);
          if (verdicts.some((v) => openToAnyone(v, f))) exposed.push(i);
          else blocked.push({ i, by: verdicts.map((v) => anyoneDecision(v, f)).find((x) => x?.action === "deny") ?? null });
        }
        const why = [...new Set(blocked.map((b) => (b.by ? `${b.by.by.text} denies it` : "no rule lets the internet in")))];
        // Kept out by the organization's or a folder's policy: only its administrators can undo it, which is what such a policy is for.
        const heldAbove = blocked.length > 0 && blocked.every((b) => b.by?.by.level === "hierarchy");
        // Targets Keelson can't match (secure tags) on an instance with a public address: as if it reached it, and only "likely".
        const maybePublic = !exposed.length && !blocked.length && !inside.length && maybe.some((i) => i.publicIps.length);
        const severity: Severity = exposed.length
          ? base
          : blocked.length
            ? unsure.size
              ? base
              : heldAbove
                ? "low"
                : lower(base)
            : inside.length
              ? lower(base)
              : maybePublic
                ? base
                : "low";
        const reach = exposed.length
          ? `Reaches ${names(exposed)}${blocked.length ? `. Kept out of ${names(blocked.map((b) => b.i))}: ${list(why)}` : ""}`
          : blocked.length
            ? `Would reach ${names(blocked.map((b) => b.i))}, but ${list(why)}`
            : inside.length
              ? `Reaches only instances without a public address: ${names(inside)}`
              : maybe.length
                ? "Keelson can't tell which instances it reaches"
                : "No running instance has a matching tag or service account";
        const sure = exposed.length || blocked.length || inside.length;
        const extra = [
          maybe.length ? `It may ${sure ? "also " : ""}apply to ${names(maybe)}: it targets secure tags, which Keelson doesn't read.` : "",
          unsure.size ? `Keelson can't tell all of it: ${list([...unsure])}.` : "",
        ].filter(Boolean);
        report(id, {
          zone: c.zone,
          resource: c.resource,
          pass: false,
          severity,
          detail: `${what}: ${c.text}. ${reach}${extra.length ? `. ${extra.join(" ")}` : ""}`,
          // What the rule lets in where it applies (a range a deny above it doesn't cover still gets in); where it applies nowhere, its sources.
          evidence: withAdmits(null, exposed.length || inside.length || blocked.length ? [...admits] : c.sources),
          ...((unsure.size && (exposed.length || blocked.length)) || maybePublic ? { confidence: "likely" as const } : {}),
          link: c.link,
        });
      };

      const candidates: Candidate[] = [
        ...inv.firewalls
          .filter((r) => r.action === "allow" && openToAll(r))
          .map((r): Candidate => {
            const rule = vpcRule(r);
            return {
              rule,
              zone: GLOBAL,
              resource: r.name,
              text: `${ruleText(r)} on network ${r.network}`,
              sources: r.sources,
              link: d.firewall(r.name),
              covers: (port) => covers(r, port),
              allPorts: allPorts(r),
              appliesTo: (i) => appliesTo(r, i),
            };
          }),
        ...policyRules(inv)
          .filter(
            ({ rule: r }) =>
              (r.action === "allow" || r.action === "inspect") && !r.disabled && !r.internalOnly && !r.forLoadBalancers && r.sources.some((x) => OPEN.has(x)),
          )
          .map(({ policy, rule: r, regions }): Candidate => {
            const rule = policyRule(policy, r);
            // Where the policy is in force: the networks and regions whose effective policies list it.
            const inForce = new Set(
              (inv.firewallPolicies ?? [])
                .filter((s) => s.policies.some((p) => p.id === policy.id && p.kind === policy.kind))
                .map((s) => `${s.network} ${s.region}`),
            );
            return {
              rule,
              zone: policy.kind === "regional" ? (regions[0] ?? GLOBAL) : GLOBAL,
              resource: policyRuleKey(policy, r),
              text: `${protocolsText(r.rules)} from ${r.sources.filter((x) => OPEN.has(x)).join(", ")} in ${rule.text}`,
              sources: r.sources,
              link: d.firewallPolicies,
              covers: (port) => matches(r.rules, "tcp", port),
              allPorts: r.rules.some((x) => x.protocol === "all" || (x.protocol === "tcp" && !x.ports.length)),
              appliesTo: (i) => {
                const verdicts = i.network.filter((n) => inForce.has(`${n} ${i.region}`)).map((n) => rule.applies(i, n));
                return verdicts.includes(true) ? true : verdicts.includes(null) ? null : false;
              },
            };
          }),
      ];
      const reported = { ssh: false, rdp: false, db: false, all: false };
      for (const c of candidates) {
        if (c.allPorts) {
          judge("GCN-004", "high", c, null, "Every port");
          reported.all = true;
          continue;
        }
        if (c.covers(22)) {
          judge("GCN-001", "critical", c, 22, "SSH");
          reported.ssh = true;
        }
        if (c.covers(3389)) {
          judge("GCN-002", "critical", c, 3389, "RDP");
          reported.rdp = true;
        }
        const ports = Object.entries({ ...DATABASE_PORTS, ...ADMIN_PORTS }).filter(([p]) => c.covers(Number(p)));
        if (ports.length) {
          judge("GCN-003", "high", c, Number(ports[0][0]), list(ports.map(([p, n]) => `${n} (${p})`)));
          reported.db = true;
        }
      }
      if (!reported.ssh) report("GCN-001", { zone: GLOBAL, resource: "firewall rules", pass: true });
      if (!reported.rdp) report("GCN-002", { zone: GLOBAL, resource: "firewall rules", pass: true });
      if (!reported.db) report("GCN-003", { zone: GLOBAL, resource: "firewall rules", pass: true });
      if (!reported.all) report("GCN-004", { zone: GLOBAL, resource: "firewall rules", pass: true });
    }

    if (inv.networks) {
      const def = inv.networks.find((n) => n.name === "default");
      report("GCN-005", {
        zone: GLOBAL,
        resource: "default",
        pass: !def,
        detail: def ? "The network named default exists" : "",
        link: def ? d.network("default") : d.home,
      });
      for (const n of inv.networks)
        report("GCN-006", {
          zone: GLOBAL,
          resource: n.name,
          pass: !n.legacy,
          detail: n.legacy ? "Legacy network: one range, no subnetworks" : "",
          link: d.network(n.name),
        });
      if (inv.instances) {
        // Only subnetworks where instances run: flow logs elsewhere would record nothing.
        const used = new Set(inv.instances.filter((i) => i.status === "RUNNING").flatMap((i) => i.network.map((n) => `${n}/${i.region}`)));
        for (const n of inv.networks)
          for (const s of n.subnets) {
            if (!used.has(`${n.name}/${s.region}`)) continue;
            report("GCN-007", {
              zone: s.region,
              resource: `${n.name}/${s.name}`,
              pass: s.flowLogs,
              detail: s.flowLogs ? "" : "Flow logs are off",
              link: d.subnet(s.region, s.name),
            });
          }
      }
    }
  },
);
