// A check that needs Cloudflare: a Compute Engine instance that a
// Cloudflare-proxied hostname sends its traffic to. Cloudflare's WAF, rate limits
// and bot rules only help if the origin refuses everyone else. It reads the DNS
// records of the entity's Cloudflare accounts from their latest scans, and is
// skipped when the entity has none. AWS's counterpart is XP-006, Alibaba Cloud's
// XP-018.

import { withAdmits } from "../../../core/admits.ts";
import { defineChecks, list } from "./define.ts";
import { webFrom } from "../views.ts";

export default defineChecks(
  {
    "XP-037": {
      spans: ["cloudflare"],
      category: "WAF & bots",
      severity: "high",
      docs: "https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/",
      requires: ["instances", "firewalls"],
      attackPath: true,
      title: "Google Cloud origin behind Cloudflare accepts traffic from the whole internet",
      why: "Visitors reach this instance through Cloudflare, where your WAF, rate limits and bot rules run. Its firewall rules also let anyone connect to it directly, and origin addresses are easy to find (certificate logs, old DNS records, internet scans). An attacker who connects directly skips every Cloudflare protection.",
      fix: "1. In the firewall rule that opens ports 80 and 443, replace 0.0.0.0/0 with Cloudflare's address ranges (cloudflare.com/ips). 2. Or connect the origin through Cloudflare Tunnel and remove the inbound rule. 3. Turn on Authenticated Origin Pulls in Cloudflare so the origin can refuse requests that didn't come through your zone.",
    },
  },
  ({ inv, d, related }, report) => {
    if (!related.dnsAddresses || !inv.instances || !inv.firewalls) return;
    const viaIp = new Map<string, string[]>();
    for (const r of related.dnsAddresses) if (r.proxied) viaIp.set(r.ip, [...(viaIp.get(r.ip) ?? []), r.host]);
    for (const i of inv.instances) {
      const ip = i.publicIps.find((x) => viaIp.has(x));
      if (!ip) continue;
      const w = webFrom(inv, i);
      if (!w) continue;
      const hosts = viaIp.get(ip)!;
      report("XP-037", {
        zone: i.region,
        resource: i.name,
        pass: w.web !== "open",
        detail: w.web === "open" ? `${list(hosts)} reach ${ip} through Cloudflare, and firewall rule ${list(w.rules)} lets anyone connect directly` : "",
        evidence:
          w.web === "open"
            ? withAdmits(
                {
                  chain: [
                    { label: "Cloudflare DNS", value: `${list(hosts)} → ${ip}, proxied` },
                    { label: "Instance", value: `${i.name} (${i.zone})` },
                    { label: "Firewall", value: `${list(w.rules)}: 80/443 from 0.0.0.0/0` },
                  ],
                },
                w.ranges,
              )
            : null,
        link: d.instance(i.zone, i.name),
      });
    }
  },
);
