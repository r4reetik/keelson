// Alibaba Cloud DNS records that point at a name that no longer exists (LDN-003),
// and subdomains delegated to nameservers that don't serve them (LDN-004): the
// shared dangling DNS checks (src/core/dangling-dns-checks.ts) on every domain. A
// record that points at Alibaba Cloud, AWS, Cloud Storage, Vercel, GitHub Pages or
// GitLab Pages is left to LDN-001 and the checks that compare with those platforms
// when they can judge it.

import { defineChecks } from "./define.ts";
import { danglingCheckMeta, reportDangling, type DanglingCheckIds, type DanglingZone } from "../../../core/dangling-dns-checks.ts";
import type { AlibabaSourceKey } from "../sources.ts";
import { GLOBAL, type AlibabaDomain } from "../types.ts";

const IDS = { cname: "LDN-003", delegation: "LDN-004" } as const satisfies DanglingCheckIds<string>;
type Id = (typeof IDS)[keyof typeof IDS];

const WORDING = {
  service: "Alibaba Cloud DNS",
  where: "the domain's records in Alibaba Cloud DNS",
  docs: {
    cname: "https://www.alibabacloud.com/help/en/dns/add-a-dns-record",
    delegation: "https://www.alibabacloud.com/help/en/dns/add-a-dns-record",
  },
};

/** Domains as the shared checks read them: CNAMEs, and NS records below the apex. */
export function alidnsZones(domains: AlibabaDomain[], link: (name: string) => string | null = () => null): DanglingZone[] {
  return domains
    .filter((z) => z.records)
    .map((z) => ({
      name: z.name,
      link: link(z.name),
      records: [
        ...z.records!.filter((r) => r.type === "CNAME"),
        ...(z.delegations ?? []).flatMap((x) => x.ns.map((value) => ({ name: x.name, type: "NS", value }))),
      ],
    }));
}

export default defineChecks(danglingCheckMeta<Id, AlibabaSourceKey>(IDS, ["dns", "doh"], WORDING), ({ inv, d, related }, report) => {
  if (!inv.dangling || !inv.domains) return;
  reportDangling<Id>(IDS, { service: "alidns", zones: alidnsZones(inv.domains, d.dnsDomain), lookups: inv.dangling, related, zone: GLOBAL }, WORDING, report);
});
