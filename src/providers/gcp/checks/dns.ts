// Cloud DNS: DNSSEC on public zones, and records that point at something the
// entity doesn't have: a Cloud Storage bucket or address of its own Google Cloud
// projects, an AWS or Alibaba Cloud endpoint or address, a Vercel hostname no
// project serves, or a GitHub or GitLab Pages site none of its organizations
// publishes. Each compares the records with the latest scans of the entity's
// accounts on that platform, and is skipped when one of them hasn't shared its list.

import { defineChecks } from "./define.ts";
import {
  ALIBABA_DANGLING,
  alibabaEndpointOf,
  awsEndpointOf,
  DANGLING,
  gcpEndpointOf,
  gcsDangling,
  pointsAtGithubPages,
  pointsAtGitlabPages,
  pointsAtVercel,
} from "../../../core/links.ts";
import { ownAddresses, ownEndpoints } from "../views.ts";
import { GLOBAL } from "../types.ts";

export default defineChecks(
  {
    "GCZ-001": {
      category: "DNS",
      severity: "low",
      docs: "https://cloud.google.com/dns/docs/dnssec-config",
      requires: ["dns"],
      title: "DNSSEC is off for a public Cloud DNS zone",
      why: "Without DNSSEC, resolvers can't tell a forged answer from a real one, so a poisoned cache or an attacker on the path can send your visitors and mail elsewhere.",
      fix: "Turn on DNSSEC for the zone in Network services → Cloud DNS → the zone, then add the DS record it shows at your registrar.",
    },
    "GCZ-002": {
      category: "DNS",
      severity: "low",
      docs: "https://cloud.google.com/dns/docs/dnssec-advanced#choose_signing_algorithms",
      requires: ["dns"],
      title: "Cloud DNS zone signs with RSASHA1",
      why: "RSASHA1 relies on SHA-1, which is broken for collisions, and some resolvers no longer validate it.",
      fix: "Change the zone's DNSSEC key-signing and zone-signing algorithms to ECDSAP256SHA256 or RSASHA256, then update the DS record at your registrar.",
    },
    "GCZ-003": {
      category: "DNS",
      severity: "medium",
      docs: "https://cloud.google.com/storage/docs/hosting-static-website",
      requires: ["dns", "buckets"],
      title: "Cloud DNS record points at a Cloud Storage bucket the entity doesn't have",
      why: "The record names a bucket that none of the entity's Google Cloud projects has. A bucket named after a domain can only be created by someone who proves they own the domain, so that record is dead; one with a plain name can be created by anyone, and whatever loads from it loads their files.",
      fix: "1. If the site was retired, delete the record in Cloud DNS. 2. If it should be live, recreate the bucket or point the record at the current site. 3. If the bucket is in a project that isn't in Keelson, add the project to this entity.",
    },
    "GCZ-004": {
      category: "DNS",
      severity: "high",
      docs: "https://cloud.google.com/compute/docs/ip-addresses/reserve-static-external-ip-address",
      requires: ["dns", "addresses", "instances"],
      attackPath: true,
      title: "Cloud DNS record points at an address the entity released",
      why: "Keelson saw this address in one of the entity's Google Cloud projects on an earlier scan, and it is gone now: the instance was deleted or the address released. Google hands released addresses to other customers, and whoever gets this one receives your hostname's traffic and can obtain a certificate for it.",
      fix: "1. If the server is gone, delete the record in Cloud DNS. 2. If it moved, point the record at its current address, and reserve a static address so it can't change again. 3. If the address moved to a project that isn't in Keelson, add the project to this entity.",
    },
    "XP-040": {
      spans: ["vercel"],
      category: "DNS",
      severity: "high",
      docs: "https://vercel.com/docs/domains/working-with-domains/add-a-domain",
      requires: ["dns"],
      attackPath: true,
      title: "Cloud DNS record points at Vercel, but no Vercel project in the entity serves it",
      why: "The record sends visitors to Vercel, yet none of the entity's Vercel projects has this hostname. Whoever adds it to their own Vercel project first serves your traffic under your domain.",
      fix: "1. If the site moved or was retired, delete the record in Cloud DNS. 2. If it should be live, add the hostname to the right Vercel project under Settings → Domains. 3. If it belongs to a Vercel team that isn't in Keelson, add that team to this entity, or mark the finding as a false positive.",
    },
    "XP-041": {
      spans: ["aws"],
      category: "DNS",
      severity: "high",
      docs: "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/protection-from-dangling-dns.html",
      requires: ["dns"],
      attackPath: true,
      title: "Cloud DNS record points at an AWS resource or address the entity doesn't have",
      why: "The record names a CloudFront distribution, load balancer or S3 bucket that none of the entity's AWS accounts has, or an address Keelson saw leave them. A missing bucket or CloudFront alias can be claimed by anyone, and a released address is handed to another AWS customer.",
      fix: "1. If the site moved or was retired, delete the record in Cloud DNS. 2. If it should be live, recreate the resource or point the record at the current one. 3. If the resource belongs to an AWS account that isn't in Keelson, add that account to this entity.",
    },
    "XP-042": {
      spans: ["alibaba"],
      category: "DNS",
      severity: "medium",
      docs: "https://www.alibabacloud.com/help/en/oss/user-guide/map-custom-domain-names-5",
      requires: ["dns"],
      title: "Cloud DNS record points at an Alibaba Cloud resource or address the entity doesn't have",
      why: "The record names an OSS bucket, load balancer or CDN domain that none of the entity's Alibaba Cloud accounts has, or an address Keelson saw leave them. A deleted bucket's name can be registered again, and a released address goes to another customer.",
      fix: "1. If the site moved or was retired, delete the record in Cloud DNS. 2. If it should be live, recreate the resource or point the record at the current one. 3. If the resource belongs to an Alibaba Cloud account that isn't in Keelson, add that account to this entity.",
    },
    "XP-043": {
      spans: ["github"],
      category: "DNS",
      severity: "high",
      docs: "https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/verifying-your-custom-domain-for-github-pages",
      requires: ["dns"],
      attackPath: true,
      title: "Cloud DNS record points at GitHub Pages, but no repository in the entity publishes it",
      why: "The record sends visitors to GitHub Pages, yet none of the entity's GitHub organizations has a Pages site with this custom domain. Anyone can add the hostname to a Pages site of their own and serve content under your domain, unless the domain is verified in GitHub.",
      fix: "1. If the site was retired, delete the record in Cloud DNS. 2. If it should be live, set the custom domain on the right repository's Pages settings. 3. Verify the domain in your GitHub organization's settings. 4. If the site belongs to an organization that isn't in Keelson, add it to this entity.",
    },
    "XP-044": {
      spans: ["gitlab"],
      category: "DNS",
      severity: "high",
      docs: "https://docs.gitlab.com/user/project/pages/custom_domains_ssl_tls_certification/",
      requires: ["dns"],
      attackPath: true,
      title: "Cloud DNS record points at GitLab Pages, but no Pages site in the entity uses it",
      why: "The record sends visitors to GitLab Pages on gitlab.com, yet none of the entity's GitLab groups has a Pages site with this domain. Anyone can add an unverified domain to a Pages site of their own and serve content under it.",
      fix: "1. If the site was retired, delete the record in Cloud DNS. 2. If it should be live, add and verify the domain on the right project's Pages settings. 3. If the site belongs to a group that isn't in Keelson, add it to this entity.",
    },
  },
  ({ inv, d, related }, report) => {
    if (!inv.dnsZones) return;
    for (const z of inv.dnsZones) {
      if (z.visibility !== "public") continue;
      const where = { zone: GLOBAL, resource: z.dnsName, link: d.dnsZone(z.name) };
      report("GCZ-001", { ...where, pass: z.dnssec === "on", detail: z.dnssec === "on" ? "" : `DNSSEC is ${z.dnssec}` });
      if (z.dnssec === "on")
        report("GCZ-002", {
          ...where,
          pass: !z.algorithms.some((a) => /^rsasha1/i.test(a)),
          detail: z.algorithms.some((a) => /^rsasha1/i.test(a)) ? `Signs with ${z.algorithms.join(", ")}` : "",
        });
    }

    // What the entity has, on each platform; null when an account of it hasn't shared its list.
    const own = related.unknown.includes("gcpEndpoints") ? null : ownEndpoints(inv);
    const buckets = own ? new Set([...own, ...(related.gcpEndpoints ?? [])].map((e) => e.name)) : null;
    const ownIps = related.unknown.includes("gcpAddresses") ? null : ownAddresses(inv);
    const held = ownIps ? new Set([...ownIps, ...(related.gcpAddresses ?? [])]) : null;
    const released = new Map([...inv.released, ...(related.gcpReleased ?? [])].map((r) => [r.ip, r.at]));
    const served = related.vercelDomains ? new Map(related.vercelDomains.map((x) => [x.host, x])) : null;
    const awsHave = related.awsEndpoints ? new Set(related.awsEndpoints.map((e) => `${e.kind}:${e.name}`)) : null;
    const awsGone = new Map((related.awsReleased ?? []).map((r) => [r.ip, r.at]));
    const aliHave = related.alibabaEndpoints ? new Set(related.alibabaEndpoints.map((e) => `${e.kind}:${e.name}`)) : null;
    const aliGone = new Map((related.alibabaReleased ?? []).map((r) => [r.ip, r.at]));
    const pages = related.githubPages
      ? new Set(related.githubPages.flatMap((p) => [p.host, p.host.startsWith("www.") ? p.host.slice(4) : `www.${p.host}`]))
      : null;
    const gitlabPages = related.gitlabPages ? new Set(related.gitlabPages.map((p) => p.host)) : null;

    for (const z of inv.dnsZones)
      for (const r of z.visibility === "public" ? (z.records ?? []) : [])
        for (const value of r.values) {
          const base = { zone: GLOBAL, resource: r.name, link: d.dnsZone(z.name) };
          const rec = `${r.name} ${r.type} ${value} (zone ${z.dnsName})`;
          const chain = (label: string, v: string) => ({
            chain: [
              { label: "Cloud DNS", value: rec },
              { label, value: v },
            ],
          });

          const gcs = r.type === "CNAME" ? gcpEndpointOf(r.name, value) : null;
          if (gcs && buckets) {
            const found = buckets.has(gcs.name);
            const kind = gcsDangling(gcs.name);
            report("GCZ-003", {
              ...base,
              pass: found,
              severity: found ? undefined : kind.severity,
              confidence: found ? undefined : "likely",
              detail: found ? "" : `CNAME ${value}, ${kind.a} (${gcs.name}) that isn't in this entity's Google Cloud projects. ${kind.risk}`,
              evidence: found ? null : chain("Buckets in this entity's projects", `None is ${gcs.name}`),
            });
          }
          if (held && r.type === "A" && (held.has(value) || released.has(value))) {
            const found = held.has(value);
            report("GCZ-004", {
              ...base,
              pass: found,
              detail: found ? "" : `A ${value}, which left this entity's Google Cloud projects on ${released.get(value)!.slice(0, 10)}`,
              evidence: found
                ? null
                : chain("Last held", `Keelson saw ${value} in the entity's Google Cloud projects until ${released.get(value)!.slice(0, 10)}`),
            });
          }
          if (served && pointsAtVercel(r.type, value)) {
            const match = served.get(r.name) ?? served.get(`*.${r.name.split(".").slice(1).join(".")}`);
            report("XP-040", {
              ...base,
              pass: !!match,
              confidence: match ? undefined : "likely",
              detail: match ? `Served by Vercel project ${match.project}` : `${r.type} ${value}, not on any Vercel project in this entity`,
              evidence: match ? null : chain("Vercel projects in this entity", `None has ${r.name}`),
            });
          }
          const aws = r.type === "CNAME" ? awsEndpointOf(value) : null;
          if (aws && awsHave) {
            const found = awsHave.has(`${aws.kind}:${aws.name}`);
            const kind = DANGLING[aws.kind];
            report("XP-041", {
              ...base,
              pass: found,
              severity: found ? undefined : kind.severity,
              confidence: found ? undefined : "likely",
              detail: found ? "" : `CNAME ${value}, a ${kind.what} that isn't in this entity's AWS accounts. ${kind.risk}`,
              evidence: found ? null : chain(`${kind.what}s in this entity's AWS accounts`, `None is ${aws.name}`),
            });
          }
          if (related.awsAddresses && r.type === "A" && (related.awsAddresses.includes(value) || awsGone.has(value))) {
            const found = related.awsAddresses.includes(value);
            report("XP-041", {
              ...base,
              pass: found,
              detail: found ? "" : `A ${value}, which left this entity's AWS accounts on ${awsGone.get(value)!.slice(0, 10)}`,
            });
          }
          const ali = r.type === "CNAME" ? alibabaEndpointOf(value) : null;
          if (ali && aliHave) {
            const found = aliHave.has(`${ali.kind}:${ali.name}`);
            const kind = ALIBABA_DANGLING[ali.kind];
            report("XP-042", {
              ...base,
              pass: found,
              severity: found ? undefined : kind.severity,
              confidence: found ? undefined : "likely",
              detail: found ? "" : `CNAME ${value}, ${kind.a} that isn't in this entity's Alibaba Cloud accounts. ${kind.risk}`,
            });
          }
          if (related.alibabaAddresses && r.type === "A" && (related.alibabaAddresses.includes(value) || aliGone.has(value))) {
            const found = related.alibabaAddresses.includes(value);
            report("XP-042", {
              ...base,
              pass: found,
              severity: found ? undefined : "high",
              detail: found ? "" : `A ${value}, which left this entity's Alibaba Cloud accounts on ${aliGone.get(value)!.slice(0, 10)}`,
            });
          }
          if (pages && pointsAtGithubPages(r.type, value)) {
            const found = pages.has(r.name);
            report("XP-043", {
              ...base,
              pass: found,
              confidence: found ? undefined : "likely",
              detail: found ? "" : `${r.type} ${value}, not the custom domain of any Pages site in this entity`,
            });
          }
          if (gitlabPages && pointsAtGitlabPages(r.type, value)) {
            const found = gitlabPages.has(r.name);
            report("XP-044", {
              ...base,
              pass: found,
              confidence: found ? undefined : "likely",
              detail: found ? "" : `${r.type} ${value}, not the domain of any GitLab Pages site in this entity`,
            });
          }
        }
  },
);
