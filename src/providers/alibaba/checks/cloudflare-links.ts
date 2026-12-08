// A check that needs Cloudflare: an Alibaba Cloud load balancer or instance that a
// Cloudflare-proxied hostname sends its traffic to. Cloudflare's WAF, rate limits
// and bot rules only help if the origin refuses everyone else. It reads the DNS
// records of the entity's Cloudflare accounts from their latest scans, and is
// skipped when the entity has none. AWS's counterpart is XP-006.

import { admitsOn, defineChecks, list, opensWeb } from "./define.ts";
import { withAdmits } from "../../../core/admits.ts";
import { ownerText } from "./network.ts";
import { groupsThrough } from "../paths.ts";
import type { AlibabaSecurityGroup } from "../types.ts";

export default defineChecks(
  {
    "XP-018": {
      spans: ["cloudflare"],
      category: "WAF & bots",
      severity: "high",
      docs: "https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/",
      requires: ["loadBalancers", "securityGroups", "networkInterfaces"],
      title: "Alibaba Cloud origin behind Cloudflare accepts traffic from the whole internet",
      why: "Visitors reach this origin through Cloudflare, where your WAF, rate limits and bot rules run. Its security group also lets anyone connect to it directly, and origin addresses are easy to find (certificate logs, old DNS records, internet scans). An attacker who connects directly skips every Cloudflare protection and can flood the origin itself.",
      fix: "1. In the security group, replace 0.0.0.0/0 on ports 80 and 443 with Cloudflare's address ranges (cloudflare.com/ips); a prefix list keeps them in one place. 2. Or connect the origin through Cloudflare Tunnel and remove the inbound rule altogether. 3. Turn on Authenticated Origin Pulls in Cloudflare so the origin can refuse requests that didn't come through your zone.",
    },
  },
  ({ inv, d, related }, report) => {
    if (!related.toAlibaba && !related.dnsAddresses) return;
    const viaName = new Map<string, string[]>();
    for (const r of related.toAlibaba ?? []) if (r.proxied && r.kind === "slb") viaName.set(r.name, [...(viaName.get(r.name) ?? []), r.host]);
    const viaIp = new Map<string, string[]>();
    for (const r of related.dnsAddresses ?? []) if (r.proxied) viaIp.set(r.ip, [...(viaIp.get(r.ip) ?? []), r.host]);

    for (const region of inv.regions) {
      if (!region.securityGroups || !region.loadBalancers || !region.interfaces) continue;
      // Groups as an origin's placement sees them: its vSwitch's network ACL and Cloud Firewall may keep the internet out.
      const groupsOf = (ids: string[], at: { vSwitchId?: string | null; publicIp?: string | null }) =>
        groupsThrough(
          inv,
          region,
          at,
          region.securityGroups!.filter((g) => ids.includes(g.id)),
        );
      const judge = (resource: string, hosts: string[], groups: AlibabaSecurityGroup[], what: string, link: string) => {
        const open = groups.filter(opensWeb);
        report("XP-018", {
          zone: region.name,
          resource,
          pass: !open.length,
          detail: open.length
            ? `${list(hosts)} ${hosts.length === 1 ? "is" : "are"} proxied through Cloudflare to this ${what}, and ${open.map((g) => g.name).join(", ")} allows web traffic from anywhere`
            : "",
          evidence: open.length
            ? withAdmits(
                {
                  chain: [
                    ...hosts.slice(0, 5).map((h) => ({ label: "Proxied through Cloudflare", value: h })),
                    { label: "Origin", value: `${what} ${resource} in ${region.name}` },
                    ...open.map((g) => ({ label: "Security group", value: `${g.name} (${g.id}) allows ports 80 or 443 from 0.0.0.0/0 or ::/0` })),
                    { label: "Also reported", value: "ATS-001 on the entity's Cloudflare account, when the origin's address is published in DNS, SPF or MX" },
                  ],
                },
                admitsOn(groups, [80, 443]),
              )
            : null,
          link,
        });
      };

      for (const lb of region.loadBalancers) {
        const hosts = (lb.dnsName ? viaName.get(lb.dnsName) : undefined) ?? (lb.address ? viaIp.get(lb.address) : undefined);
        // A load balancer without security groups of its own (a CLB, or an NLB without them) is judged through its backends' addresses.
        if (hosts && lb.securityGroups.length)
          judge(lb.name, hosts, groupsOf(lb.securityGroups, { publicIp: lb.address }), "load balancer", d.loadBalancer(region.name, lb.type, lb.id));
      }
      for (const i of region.interfaces) {
        const hosts = i.publicIp ? viaIp.get(i.publicIp) : undefined;
        if (!hosts) continue;
        judge(
          ownerText(region, i),
          hosts,
          groupsOf(i.securityGroups, i),
          i.kind,
          i.kind === "instance" && i.owner ? d.instance(region.name, i.owner) : d.securityGroup(region.name, i.securityGroups[0] ?? ""),
        );
      }
    }
  },
);
