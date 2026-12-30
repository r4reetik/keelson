// Dangling DNS on every DNS service Keelson reads: a CNAME whose target no longer
// exists, and a subdomain delegated to nameservers that don't serve it. Whoever
// creates the missing name (a cloud resource, an app, a lapsed domain), or the
// zone at the delegated DNS service, then answers for the hostname. Cloudflare's
// DNS-002 and ATS-008 read the lookups made here; Route 53, Alibaba Cloud DNS,
// Cloud DNS and Vercel DNS have checks of their own (./dangling-dns-checks.ts).
//
// Every lookup is a public DNS query over DoH (doh() in ./cloudflare.ts, sent
// through ./net.ts like everything Keelson reads for itself), never a connection
// to the target. A lookup that fails (the network, a proxy, a timeout, an answer
// that isn't the resolver's) is -1 and is never read as NXDOMAIN: only the
// resolver's own answer says a name doesn't exist, and a scan whose lookups
// mostly failed marks its `doh` source unreadable, so the checks are skipped.

import { doh, pool, type DohAnswer } from "./cloudflare.ts";
import { TUNNEL_CNAME } from "./cf-constants.ts";
import { hostName, isHostRecord } from "./dns-util.ts";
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
} from "./links.ts";
import type { DeepDns, Related, Severity } from "./types.ts";
import type { LinkKey } from "../shared/api.ts";

/**
 * CNAME targets that anyone can claim once they stop existing: a cloud or hosting provider gives the name to whoever
 * creates an app, bucket, site or endpoint with it next. Each answers NXDOMAIN while unclaimed, which is what the
 * lookup sees. The Azure names are the ones Microsoft lists in "Prevent dangling DNS entries and avoid subdomain
 * takeover" (learn.microsoft.com/azure/security/fundamentals/subdomain-takeover): App Service (azurewebsites.net),
 * Blob Storage, CDN (azureedge.net), Front Door (azurefd.net), Container Instances (azurecontainer.io), API Management
 * (azure-api.net), cloud services and public IP names (cloudapp.net, cloudapp.azure.com) and Traffic Manager. The rest
 * are the services Cloudflare's DNS-002 has always rated high.
 */
export const TAKEOVER_PRONE =
  /(amazonaws\.com|cloudfront\.net|elasticbeanstalk\.com|azurewebsites\.net|azureedge\.net|azurefd\.net|azurecontainer\.io|azure-api\.net|cloudapp\.(net|azure\.com)|trafficmanager\.net|blob\.core\.windows\.net|herokuapp\.com|herokudns\.com|github\.io|vercel|netlify|aliyuncs\.com|storage\.googleapis\.com|appspot\.com|firebaseapp\.com|web\.app|pages\.dev|workers\.dev|fly\.dev|railway\.app|onrender\.com|myshopify\.com|wpengine\.com|ghost\.io|zendesk\.com|readme\.io|webflow\.io|surge\.sh|bitbucket\.io)\.?$/i;

/** CNAME targets that are not supposed to resolve (certificate validation and DKIM delegations, tunnels), never looked up. */
export const NON_RESOLVING_TARGET = /(acm-validations\.aws|validate-domain\.mimecast\.com|dcv\.cloudflare\.com|\.dkim\.|domainkey|cfargotunnel\.com)\.?$/i;

/** A name a resolver could be asked about at all (lowercase, without the trailing dot). */
export const validHost = (name: string): boolean => /^[a-z0-9._-]+$/.test(name);

export type Delegation = DeepDns["delegations"][string];

/** What public DNS said about a DNS service's records, for the checks. */
export interface DanglingLookups {
  /** Each CNAME (or ALIAS) target asked about, lowercase without the trailing dot: 0 it exists, 3 NXDOMAIN, 2 SERVFAIL. A lookup that failed is left out. */
  targets: Record<string, number>;
  /** Each subdomain delegated with NS records below its zone's apex, with its nameservers and whether they serve it. */
  delegations: Record<string, Delegation>;
}

/** A record as the lookups and the checks need it: a full name, its type, one value. */
export interface DnsRecordIn {
  name: string;
  type: string;
  value: string;
}

/** Asks public DNS; the default is doh(). Tests and the lookups' own counting pass their own. */
export type Ask = (name: string, type: string) => Promise<DohAnswer>;

/** Whether a CNAME's target is worth a lookup: a host record, a valid name, and not one that never resolves. */
export function lookupWorthy(r: DnsRecordIn): boolean {
  if (r.type !== "CNAME" && r.type !== "ALIAS") return false;
  if (!isHostRecord({ name: r.name, type: "CNAME" })) return false;
  const target = hostName(r.value);
  return validHost(target) && !NON_RESOLVING_TARGET.test(target) && !TUNNEL_CNAME.test(target);
}

/** Looks up each target once, at most ten at a time. */
export async function resolveTargets(targets: Iterable<string>, ask: Ask = doh): Promise<Record<string, DohAnswer>> {
  const list = [...new Set(targets)];
  const res = await pool(list, 10, (t) => ask(t, "A"));
  return Object.fromEntries(list.map((t, i) => [t, res[i]]));
}

/** A delegation is lame when the delegated nameservers don't serve the name, or don't exist. */
export async function delegationHealth(name: string, ns: string[], ask: Ask = doh): Promise<Delegation> {
  const nsLookups = await Promise.all(ns.map((h) => ask(h, "A")));
  const missing = ns.filter((_, i) => nsLookups[i].status === 3);
  if (missing.length === ns.length) return { ns, status: "unresolvable", detail: `None of the nameservers exist: ${missing.join(", ")}.` };
  const soa = await ask(name, "SOA");
  // 2 = SERVFAIL, 5 = REFUSED: the delegated servers don't serve this name.
  if (soa.status === 2 || soa.status === 5)
    return { ns, status: "lame", detail: `Delegated nameservers answer ${soa.status === 2 ? "SERVFAIL" : "REFUSED"} for ${name}.` };
  return { ns, status: "ok", detail: "" };
}

/** NS records below a zone's apex, by the subdomain they delegate. */
export function delegationsOf(zone: string, records: DnsRecordIn[]): Map<string, string[]> {
  const apex = hostName(zone);
  const out = new Map<string, string[]>();
  for (const r of records) {
    const name = hostName(r.name);
    if (r.type !== "NS" || name === apex || !name.endsWith(`.${apex}`)) continue;
    out.set(name, [...(out.get(name) ?? []), hostName(r.value)]);
  }
  return out;
}

/**
 * Every lookup a DNS service's checks need, counted on their own: `error` says the scan should mark its `doh` source
 * unreadable, when a fifth or more of the lookups failed, as Cloudflare's scan does.
 */
export async function lookupDangling(
  zones: { name: string; records: DnsRecordIn[] }[],
  ask: Ask = doh,
): Promise<{ lookups: DanglingLookups; error: Error | null }> {
  let asked = 0;
  let failed = 0;
  const counted: Ask = async (name, type) => {
    asked++;
    const r = await ask(name, type);
    if (r.status === -1) failed++;
    return r;
  };
  const targets = zones.flatMap((z) => z.records.filter(lookupWorthy).map((r) => hostName(r.value)));
  const delegated = zones.flatMap((z) => [...delegationsOf(z.name, z.records)]);
  const [resolved, delegations] = await Promise.all([
    resolveTargets(targets, counted),
    pool(delegated, 5, async ([name, ns]) => [name, await delegationHealth(name, ns, counted)] as const),
  ]);
  const lookups: DanglingLookups = {
    targets: Object.fromEntries(Object.entries(resolved).flatMap(([t, a]) => (a.status === -1 ? [] : [[t, a.status]]))),
    delegations: Object.fromEntries(delegations),
  };
  const broken = failed > 0 && failed >= asked / 5;
  return { lookups, error: broken ? new Error(`${failed} of ${asked} lookups to cloudflare-dns.com failed`) : null };
}

// ---- What another check already judges

/** The DNS services the shared checks run on (Cloudflare has DNS-002 and ATS-008). */
export type DnsService = "route53" | "alidns" | "clouddns" | "vercel";

/** A platform a record can point at, which some DNS services' checks compare with what the entity holds there. */
export type TargetFamily = "aws" | "alibaba" | "gcs" | "vercel" | "githubPages" | "gitlabPages";

/** The platform a CNAME target belongs to, by its name alone. */
export function familyOf(host: string, target: string): TargetFamily | null {
  if (awsEndpointOf(target)) return "aws";
  if (alibabaEndpointOf(target)) return "alibaba";
  if (gcpEndpointOf(host, target)) return "gcs";
  if (pointsAtVercel("CNAME", target)) return "vercel";
  if (pointsAtGithubPages("CNAME", target)) return "githubPages";
  if (pointsAtGitlabPages("CNAME", target)) return "gitlabPages";
  return null;
}

/**
 * The one place that says which records another check already judges, so a dangling record is reported once. Each DNS
 * service's own checks compare a record that points at these platforms with the list the entity's accounts there
 * publish, and judge it only when that list is known:
 * - Route 53: ADN-001 (AWS), XP-021 (Alibaba Cloud), XP-038 (Cloud Storage), XP-005 (Vercel), XP-034 (GitLab Pages).
 * - Alibaba Cloud DNS: LDN-001 (Alibaba Cloud), XP-020 (AWS), XP-019 (Vercel), XP-024 (GitHub Pages), the Google Cloud
 *   and GitLab Pages checks beside them.
 * - Cloud DNS: GCZ-003 (Cloud Storage), XP-041 (AWS), XP-042 (Alibaba Cloud), XP-040 (Vercel), XP-043 and XP-044 (Pages).
 * - Vercel DNS: none yet.
 * A record whose platform has no such check, or whose list isn't known, is judged by its lookup instead.
 */
const JUDGED_BY: Record<DnsService, Partial<Record<TargetFamily, LinkKey>>> = {
  route53: { aws: "awsEndpoints", alibaba: "alibabaEndpoints", gcs: "gcpEndpoints", vercel: "vercelDomains", gitlabPages: "gitlabPages" },
  alidns: {
    alibaba: "alibabaEndpoints",
    aws: "awsEndpoints",
    gcs: "gcpEndpoints",
    vercel: "vercelDomains",
    githubPages: "githubPages",
    gitlabPages: "gitlabPages",
  },
  clouddns: {
    gcs: "gcpEndpoints",
    aws: "awsEndpoints",
    alibaba: "alibabaEndpoints",
    vercel: "vercelDomains",
    githubPages: "githubPages",
    gitlabPages: "gitlabPages",
  },
  vercel: {},
};

/** The platform a DNS service belongs to: its own check also has the scanned account's list, so only another account's unknown list stops it. */
const OWN: Record<DnsService, TargetFamily | null> = { route53: "aws", alidns: "alibaba", clouddns: "gcs", vercel: null };

export function judgedElsewhere(service: DnsService, family: TargetFamily | null, related: Related): boolean {
  const key = family ? JUDGED_BY[service][family] : undefined;
  if (!family || !key) return false;
  if (OWN[service] === family) return !related.unknown.includes(key);
  return related[key] != null;
}

// ---- Ratings

/** What a CNAME to a target that doesn't exist risks: by the endpoint's own rules when the target names one (as the other checks rate it), else by who can claim the name. */
export function cnameRisk(host: string, target: string): { severity: Severity; risk: string } {
  const aws = awsEndpointOf(target);
  if (aws) return { severity: DANGLING[aws.kind].severity, risk: DANGLING[aws.kind].risk };
  const ali = alibabaEndpointOf(target);
  if (ali) return { severity: ALIBABA_DANGLING[ali.kind].severity, risk: ALIBABA_DANGLING[ali.kind].risk };
  const gcs = gcpEndpointOf(host, target);
  if (gcs) return gcsDangling(gcs.name);
  if (TAKEOVER_PRONE.test(target))
    return {
      severity: "high",
      risk: "It is a name at a cloud or hosting provider, which gives it to whoever creates an app, bucket or site with it next: they would serve content under this hostname.",
    };
  return {
    severity: "medium",
    risk: "Requests for the hostname fail. If the name's own domain lapsed, whoever registers it answers for this hostname.",
  };
}

/**
 * DNS services where anyone can create a zone for any name, without proving they own it, and may land it on the
 * nameservers an old delegation names. From "Can I take over DNS?" (github.com/indianajson/can-i-take-over-dns), which
 * lists each service's nameservers and whether a zone can be claimed this way.
 */
const HOSTED_DNS: { name: string; ns: RegExp }[] = [
  { name: "Amazon Route 53", ns: /^ns-\d+\.awsdns-\d+\.(com|net|org|co\.uk)$/ },
  { name: "Google Cloud DNS", ns: /^ns-cloud-[a-z]\d+\.googledomains\.com$/ },
  { name: "Azure DNS", ns: /^ns\d-\d+\.azure-dns\.(com|net|org|info)$/ },
  { name: "DigitalOcean", ns: /^ns[1-3]\.digitalocean\.com$/ },
  { name: "Linode", ns: /^ns[1-5]\.linode\.com$/ },
  { name: "Hurricane Electric", ns: /^ns[1-5]\.he\.net$/ },
  { name: "NS1", ns: /^dns[1-4]\.p\d+\.nsone\.net$/ },
];

/** The hosted DNS service any of the nameservers belongs to, if one does. */
export function hostedDnsOf(ns: string[]): string | null {
  for (const h of ns) {
    const s = HOSTED_DNS.find((x) => x.ns.test(hostName(h)));
    if (s) return s.name;
  }
  return null;
}

/** The zone lists the entity's accounts publish. */
export const ZONE_LISTS = ["cloudflareZones", "route53Zones", "alidnsZones", "gcpDnsZones"] as const satisfies readonly LinkKey[];

/** Every zone the entity's connected accounts serve, the scanned account's own with them; null when an account hasn't shared its list. */
export function entityZones(own: string[], related: Related): Set<string> | null {
  if (ZONE_LISTS.some((k) => related.unknown.includes(k))) return null;
  return new Set([...own, ...ZONE_LISTS.flatMap((k) => related[k] ?? [])].map(hostName));
}

/** How a delegation is rated, and what to say about it. */
export function delegationRisk(
  name: string,
  dlg: Delegation,
  zones: Set<string> | null,
): { severity: Severity; risk: string; service: string | null; inEntity: boolean | null } {
  const service = hostedDnsOf(dlg.ns);
  const inEntity = zones ? zones.has(hostName(name)) : null;
  if (dlg.status === "unresolvable")
    return {
      severity: "high",
      service,
      inEntity,
      risk: "If their domain can be registered, whoever registers it answers for this subdomain and everything under it.",
    };
  if (!service)
    return {
      severity: "low",
      service,
      inEntity,
      risk: "They aren't at a DNS service that lets anyone create a zone for any name, so this is most likely a broken delegation: lookups for the subdomain fail.",
    };
  if (inEntity === false)
    return {
      severity: "high",
      service,
      inEntity,
      risk: `They are ${service}'s, where anyone can create a zone for ${name} without proving they own it, and none of the entity's connected accounts has one. Whoever's zone lands on these nameservers answers for the subdomain.`,
    };
  return {
    severity: "medium",
    service,
    inEntity,
    risk: inEntity
      ? `They are ${service}'s. A connected account of the entity has a zone for ${name}, on other nameservers, so the delegation most likely names an old zone's: anyone can still create a zone at ${service} that lands on them.`
      : `They are ${service}'s, where anyone can create a zone for ${name} without proving they own it. Whether one of the entity's accounts has it isn't known: an account hasn't shared its zones yet.`,
  };
}
