// Cloud DNS records that point at a name that no longer exists (GCZ-005), and
// subdomains delegated to nameservers that don't serve them (GCZ-006): the shared
// dangling DNS checks (src/core/dangling-dns-checks.ts) on every public zone. A
// record that points at Cloud Storage, AWS, Alibaba Cloud, Vercel, GitHub Pages or
// GitLab Pages is left to GCZ-003 and XP-040 to XP-044 when they can judge it.

import { defineChecks } from "./define.ts";
import { danglingCheckMeta, reportDangling, type DanglingCheckIds, type DanglingZone } from "../../../core/dangling-dns-checks.ts";
import type { GcpSourceKey } from "../sources.ts";
import { GLOBAL, type GcpDnsZone } from "../types.ts";

const IDS = { cname: "GCZ-005", delegation: "GCZ-006" } as const satisfies DanglingCheckIds<string>;
type Id = (typeof IDS)[keyof typeof IDS];

const WORDING = {
  service: "Cloud DNS",
  where: "the zone in Cloud DNS",
  docs: {
    cname: "https://cloud.google.com/dns/docs/records",
    delegation: "https://cloud.google.com/dns/docs/records",
  },
};

/** Public zones as the shared checks read them: CNAMEs, and NS records below the apex (Cloud DNS keeps the apex's own too). */
export function clouddnsZones(zones: GcpDnsZone[], link: (name: string) => string | null = () => null): DanglingZone[] {
  return zones
    .filter((z) => z.visibility === "public" && z.records)
    .map((z) => ({
      name: z.dnsName,
      link: link(z.name),
      records: z.records!.filter((r) => r.type === "CNAME" || r.type === "NS").flatMap((r) => r.values.map((value) => ({ name: r.name, type: r.type, value }))),
    }));
}

export default defineChecks(danglingCheckMeta<Id, GcpSourceKey>(IDS, ["dns", "doh"], WORDING), ({ inv, d, related }, report) => {
  if (!inv.dangling || !inv.dnsZones) return;
  reportDangling<Id>(
    IDS,
    { service: "clouddns", zones: clouddnsZones(inv.dnsZones, d.dnsZone), lookups: inv.dangling, related, zone: GLOBAL },
    WORDING,
    report,
  );
});
