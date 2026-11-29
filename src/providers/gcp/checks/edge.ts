// External load balancers: the TLS versions their HTTPS and SSL proxies accept,
// Cloud Armor in front of public web backends, and HTTP front ends that don't send
// visitors to HTTPS. Google's front ends accept TLS 1.0 unless an SSL policy says
// otherwise.

import { defineChecks } from "./define.ts";

const MODERN = new Set(["TLS_1_2", "TLS_1_3"]);

export default defineChecks(
  {
    "GCE-001": {
      category: "TLS & HTTPS",
      severity: "medium",
      docs: "https://cloud.google.com/load-balancing/docs/ssl-policies-concepts",
      requires: ["loadBalancers"],
      title: "Load balancer accepts TLS 1.0 or 1.1",
      why: "Without an SSL policy, or with one whose minimum is below TLS 1.2, Google's front end negotiates TLS 1.0 and 1.1 and their weak ciphers with any client that asks. Browsers dropped both years ago; what still uses them is mostly scanners and attackers, and PCI DSS forbids them.",
      fix: "Create an SSL policy with minimum TLS version 1.2 and the MODERN or RESTRICTED profile (Network Security → SSL policies), and attach it to the load balancer's target HTTPS or SSL proxy.",
    },
    "GCE-002": {
      category: "WAF & bots",
      severity: "medium",
      docs: "https://cloud.google.com/armor/docs/security-policy-overview",
      requires: ["loadBalancers"],
      title: "Public web backend has no Cloud Armor policy",
      why: "The external HTTP(S) load balancer sends internet traffic to this backend service with nothing filtering it: no rate limits, no blocking of known attack patterns, no address allowlist. Every request reaches the application.",
      fix: "Create a Cloud Armor security policy (start with the preconfigured OWASP rules in preview mode and a rate-limiting rule), and attach it to the backend service under Network Security → Cloud Armor.",
    },
    "GCE-003": {
      category: "TLS & HTTPS",
      severity: "low",
      docs: "https://cloud.google.com/load-balancing/docs/https/setting-up-http-https-redirect",
      requires: ["loadBalancers"],
      title: "Load balancer serves plain HTTP alongside HTTPS",
      why: "The address answers on HTTP with content instead of redirecting to HTTPS. Anyone on the network path can read and change what is served there, and cookies without the Secure flag travel in the clear.",
      fix: "Point the HTTP front end at a URL map that only redirects to HTTPS (Load balancing → the load balancer → Edit → Frontend configuration, HTTP to HTTPS redirect).",
    },
  },
  ({ inv, d }, report) => {
    if (!inv.loadBalancers) return;
    const httpsAt = new Set(inv.loadBalancers.filter((l) => l.protocol === "https").map((l) => l.address));
    for (const lb of inv.loadBalancers) {
      const where = { zone: lb.region === "global" ? "Global" : lb.region, resource: `${lb.name} (${lb.address})`, link: d.loadBalancers };
      if (lb.tls) {
        const weak = !MODERN.has(lb.tls.minVersion);
        report("GCE-001", {
          ...where,
          pass: !weak,
          detail: weak
            ? lb.tls.policy
              ? `SSL policy ${lb.tls.policy} allows ${lb.tls.minVersion.replace(/_/g, ".").replace("TLS.", "TLS ")}`
              : "No SSL policy: Google's default accepts TLS 1.0"
            : "",
          link: d.sslPolicies,
        });
      }
      if (lb.protocol === "https" || lb.protocol === "http")
        for (const b of lb.backends) {
          if (lb.protocol === "http" && lb.redirectsToHttps) continue;
          report("GCE-002", {
            ...where,
            resource: b.name,
            pass: !!b.armor,
            detail: b.armor ? `Cloud Armor policy ${b.armor}` : `Behind ${lb.name} (${lb.address}), no security policy`,
            link: d.armor,
          });
        }
      if (lb.protocol === "http" && httpsAt.has(lb.address))
        report("GCE-003", { ...where, pass: lb.redirectsToHttps, detail: lb.redirectsToHttps ? "" : "Port 80 serves the site instead of redirecting" });
    }
  },
);
