// Vercel DNS records that point at a name that no longer exists (VDM-004), and
// subdomains delegated to nameservers that don't serve them (VDM-005): the shared
// dangling DNS checks (src/core/dangling-dns-checks.ts) on every domain whose DNS
// Vercel serves. No other Vercel check reads these records, so every target is
// judged by its lookup.

import { defineChecks } from "./define.ts";
import { danglingCheckMeta, reportDangling, type DanglingCheckIds, type DanglingZone } from "../../../core/dangling-dns-checks.ts";
import type { VercelSourceKey } from "../sources.ts";
import type { VercelDomain } from "../types.ts";

const IDS = { cname: "VDM-004", delegation: "VDM-005" } as const satisfies DanglingCheckIds<string>;
type Id = (typeof IDS)[keyof typeof IDS];

const WORDING = {
  service: "Vercel DNS",
  where: "the domain's DNS records on Vercel (Domains)",
  docs: { cname: "https://vercel.com/docs/domains/managing-dns-records", delegation: "https://vercel.com/docs/domains/managing-dns-records" },
};

/** Domains whose records were read, as the shared checks read them. */
export function vercelZones(domains: VercelDomain[], link: (name: string) => string | null = () => null): DanglingZone[] {
  return domains.filter((z) => z.dns).map((z) => ({ name: z.name.toLowerCase(), link: link(z.name), records: z.dns! }));
}

export default defineChecks(danglingCheckMeta<Id, VercelSourceKey>(IDS, ["dnsRecords", "doh"], WORDING), ({ inv, d, related }, report) => {
  if (!inv.dangling || !inv.domains) return;
  reportDangling<Id>(IDS, { service: "vercel", zones: vercelZones(inv.domains, d.domain), lookups: inv.dangling, related, zone: null }, WORDING, report);
});
