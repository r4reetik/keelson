// VPC firewall rules, judged by what they apply to rather than by their text: a
// rule open to the internet is the check's own severity when it reaches an instance
// with a public address, one step lower when it reaches only private ones, and low
// when nothing it targets runs. A deny rule of the same or higher precedence takes
// a port back. Also the default and legacy networks, and flow logs where something
// runs.

import { withAdmits } from "../../../core/admits.ts";
import { DATABASE_PORTS } from "../../../core/ports.ts";
import { allPorts, appliesTo, covers, defineChecks, deniedFor, list, openToAll, ruleText } from "./define.ts";
import { GLOBAL, type GcpFirewallRule, type GcpInstance } from "../types.ts";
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

export default defineChecks(
  {
    "GCN-001": {
      category: "Attack surface",
      severity: "critical",
      docs: "https://cloud.google.com/firewall/docs/using-firewalls",
      requires: ["firewalls", "instances"],
      attackPath: true,
      title: "SSH is open to the internet",
      why: "A firewall rule lets anyone connect to port 22 on instances it applies to. SSH servers are scanned for constantly, and a weak password, a leaked key or the next OpenSSH vulnerability is enough to get in.",
      fix: "1. Replace 0.0.0.0/0 in the rule with your office or VPN ranges, or with 35.235.240.0/20 to connect through Identity-Aware Proxy. 2. Use OS Login, so access follows IAM. 3. If nothing needs it, delete the rule.",
    },
    "GCN-002": {
      category: "Attack surface",
      severity: "critical",
      docs: "https://cloud.google.com/firewall/docs/using-firewalls",
      requires: ["firewalls", "instances"],
      attackPath: true,
      title: "RDP is open to the internet",
      why: "A firewall rule lets anyone connect to Remote Desktop (3389). RDP is brute-forced and exploited at scale, and is one of the commonest ways ransomware gets in.",
      fix: "Replace 0.0.0.0/0 with the ranges that need it, or with 35.235.240.0/20 to connect through Identity-Aware Proxy's TCP forwarding, or delete the rule.",
    },
    "GCN-003": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/firewall/docs/firewalls",
      requires: ["firewalls", "instances"],
      attackPath: true,
      title: "Database or administration port is open to the internet",
      why: "A firewall rule lets anyone reach a database (MySQL, PostgreSQL, Redis, MongoDB…) or an administration service (Telnet, SMB, VNC, Docker, the kubelet) on instances it applies to. These are scanned for constantly and are rarely meant to face the internet.",
      fix: "Limit the rule's source ranges to the networks that need the port, or remove it and connect through a private address, Identity-Aware Proxy or a VPN.",
    },
    "GCN-004": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/firewall/docs/firewalls",
      requires: ["firewalls", "instances"],
      attackPath: true,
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
      const rules = inv.firewalls;
      const instances = inv.instances.filter((i) => i.status !== "TERMINATED");
      /** What an open rule reaches on a port: instances with a public address first. */
      const reach = (r: GcpFirewallRule, port: number | null) => {
        const hit = instances.filter((i) => appliesTo(r, i) && (port == null || !deniedFor(rules, r, port, i)));
        return { exposed: hit.filter((i) => i.publicIps.length), inside: hit.filter((i) => !i.publicIps.length) };
      };
      const judge = (id: "GCN-001" | "GCN-002" | "GCN-003" | "GCN-004", base: Severity, r: GcpFirewallRule, port: number | null, what: string) => {
        const { exposed, inside } = reach(r, port);
        const names = (xs: GcpInstance[]) => list(xs.map((i) => `${i.name}${i.publicIps.length ? ` (${i.publicIps[0]})` : ""}`));
        report(id, {
          zone: GLOBAL,
          resource: r.name,
          pass: false,
          severity: exposed.length ? base : inside.length ? lower(base) : "low",
          detail: `${what}: ${ruleText(r)} on network ${r.network}. ${exposed.length ? `Reaches ${names(exposed)}` : inside.length ? `Reaches only instances without a public address: ${names(inside)}` : "No running instance has a matching tag or service account"}`,
          evidence: withAdmits(null, r.sources),
          link: d.firewall(r.name),
        });
      };
      const open = rules.filter((r) => r.action === "allow" && openToAll(r));
      const reported = { ssh: false, rdp: false, db: false, all: false };
      for (const r of open) {
        if (allPorts(r)) {
          judge("GCN-004", "high", r, null, "Every port");
          reported.all = true;
          continue;
        }
        if (covers(r, 22)) {
          judge("GCN-001", "critical", r, 22, "SSH");
          reported.ssh = true;
        }
        if (covers(r, 3389)) {
          judge("GCN-002", "critical", r, 3389, "RDP");
          reported.rdp = true;
        }
        const ports = Object.entries({ ...DATABASE_PORTS, ...ADMIN_PORTS }).filter(([p]) => covers(r, Number(p)));
        if (ports.length) {
          judge("GCN-003", "high", r, Number(ports[0][0]), list(ports.map(([p, n]) => `${n} (${p})`)));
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
