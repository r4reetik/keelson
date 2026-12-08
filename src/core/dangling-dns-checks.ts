// The dangling DNS checks of every DNS service but Cloudflare's (which has DNS-002
// and ATS-008): a CNAME whose target public DNS says doesn't exist, and a
// subdomain delegated to nameservers that don't serve it. Defined once here and
// given each service's IDs and words, like the workflow checks
// (./workflow-checks.ts): Route 53's ADN-, Alibaba Cloud DNS's LDN-, Cloud DNS's
// GCZ- and Vercel DNS's VDM-.
//
// A record that points at a platform whose own check compares it with what the
// entity holds there is left to that check (judgedElsewhere in ./dangling-dns.ts),
// so nothing is reported twice. Every finding is "likely": public DNS can change
// between a scan and a look, and a name may come back.

import type { CheckMeta, EvalInput } from "./checks/define.ts";
import { hostName, isHostRecord } from "./dns-util.ts";
import {
  cnameRisk,
  delegationRisk,
  entityZones,
  familyOf,
  judgedElsewhere,
  lookupWorthy,
  validHost,
  type DanglingLookups,
  type DnsRecordIn,
  type DnsService,
} from "./dangling-dns.ts";
import type { Related } from "./types.ts";

/** The two checks: a service gives each one its own ID. */
export interface DanglingCheckIds<I extends string> {
  /** A CNAME's target doesn't exist. */
  cname: I;
  /** A delegated subdomain's nameservers don't serve it. */
  delegation: I;
}

/** What differs from one DNS service to the next. */
export interface DanglingWording {
  /** "Route 53", "Alibaba Cloud DNS", "Cloud DNS", "Vercel DNS". */
  service: string;
  /** Where its records are changed, for the fix: "the hosted zone in Route 53". */
  where: string;
  docs: { cname: string; delegation: string };
}

export function danglingCheckMeta<I extends string, S extends string>(ids: DanglingCheckIds<I>, requires: S[], w: DanglingWording): Record<I, CheckMeta<S>> {
  return {
    [ids.cname]: {
      category: "DNS",
      severity: "high",
      docs: w.docs.cname,
      requires,
      title: `${w.service} record points at a name that doesn't exist`,
      why: "Public DNS answers that the record's target doesn't exist (NXDOMAIN). When the target is a cloud or hosting provider's name (an app, a bucket, a CDN or Front Door endpoint), whoever creates a resource with that name next serves content, phishing pages or cookies under your hostname. Names a provider can't hand to someone else, such as a load balancer's, are rated lower.",
      fix: `1. If the site was retired, delete the record in ${w.where}. 2. If it should be live, recreate the resource under the same name before someone else does, or point the record at the current one. 3. If the target belongs to an account Keelson doesn't scan, check it there.`,
    },
    [ids.delegation]: {
      category: "DNS",
      severity: "high",
      docs: w.docs.delegation,
      requires,
      title: `${w.service} delegates a subdomain to nameservers that don't serve it`,
      why: "The subdomain's NS records name nameservers that don't answer for it, or don't exist. At DNS services where anyone can create a zone for any name (Route 53, Cloud DNS, Azure DNS and others), someone can create the subdomain's zone until it lands on those nameservers, and then answer for the subdomain and everything under it. It is rated highest when no connected account of the entity has that zone.",
      fix: `1. If the subdomain is no longer used, delete its NS records in ${w.where}. 2. If it is, point them at the nameservers of the zone that serves it now (shown on the zone at its DNS service), or recreate the zone there.`,
    },
  } as Record<I, CheckMeta<S>>;
}

/** One zone of the service: its name, a link to it, and its records named in full (CNAME, ALIAS and NS are read). */
export interface DanglingZone {
  name: string;
  link: string | null;
  records: DnsRecordIn[];
}

export interface DanglingInput {
  service: DnsService;
  zones: DanglingZone[];
  lookups: DanglingLookups;
  related: Related;
  /** The finding's location: the provider's unit for DNS (GLOBAL on the clouds, none on Vercel). */
  zone: string | null;
}

export function reportDangling<I extends string>(
  ids: DanglingCheckIds<I>,
  input: DanglingInput,
  w: DanglingWording,
  report: (id: I, e: EvalInput) => void,
): void {
  const { lookups, related } = input;
  const zones = entityZones(
    input.zones.map((z) => z.name),
    related,
  );
  for (const z of input.zones) {
    const base = { zone: input.zone, link: z.link };
    for (const r of z.records) {
      const name = hostName(r.name);
      if (!lookupWorthy(r)) {
        // A target no resolver can be asked about fails every lookup: the record is broken whatever it was meant for.
        const broken = (r.type === "CNAME" || r.type === "ALIAS") && isHostRecord({ name, type: "CNAME" }) && !validHost(hostName(r.value));
        if (broken)
          report(ids.cname, { ...base, resource: name, pass: false, severity: "medium", detail: `"${r.value}" is not a valid hostname, so lookups fail.` });
        continue;
      }
      const target = hostName(r.value);
      if (judgedElsewhere(input.service, familyOf(name, target), related)) continue;
      const status = lookups.targets[target];
      if (status === undefined) continue;
      if (status !== 3) {
        report(ids.cname, { ...base, resource: name, pass: true });
        continue;
      }
      const { severity, risk } = cnameRisk(name, target);
      report(ids.cname, {
        ...base,
        resource: name,
        pass: false,
        severity,
        confidence: "likely",
        detail: `${r.type} ${target}, which doesn't exist (NXDOMAIN). ${risk}`,
        evidence: {
          chain: [
            { label: w.service, value: `${name} ${r.type} ${target} (zone ${hostName(z.name)})` },
            { label: "Public DNS", value: `${target} doesn't exist (NXDOMAIN)` },
            { label: "Who can claim it", value: risk },
          ],
        },
      });
    }
  }

  for (const z of input.zones)
    for (const [name, dlg] of Object.entries(lookups.delegations)) {
      if (!name.endsWith(`.${hostName(z.name)}`)) continue;
      // A subdomain delegated in a zone that is itself under another of the account's zones belongs to the closest one.
      const closest = input.zones.filter((o) => name.endsWith(`.${hostName(o.name)}`)).sort((a, b) => b.name.length - a.name.length)[0];
      if (closest !== z) continue;
      const base = { zone: input.zone, link: z.link, resource: name };
      if (dlg.status === "ok") {
        report(ids.delegation, { ...base, pass: true });
        continue;
      }
      const { severity, risk, service, inEntity } = delegationRisk(name, dlg, zones);
      report(ids.delegation, {
        ...base,
        pass: false,
        severity,
        confidence: "likely",
        detail: `${dlg.detail} ${risk}`,
        evidence: {
          chain: [
            { label: w.service, value: `${name} NS ${dlg.ns.join(", ")} (zone ${hostName(z.name)})` },
            { label: "Public DNS", value: dlg.detail },
            ...(service
              ? [
                  {
                    label: "The entity's zones",
                    value:
                      inEntity === null
                        ? "Not known: an account of the entity hasn't shared its zones"
                        : inEntity
                          ? `A connected account has a zone for ${name}`
                          : `No connected account has a zone for ${name}`,
                  },
                ]
              : []),
          ],
        },
      });
    }
}
