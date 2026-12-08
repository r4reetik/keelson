// Route 53 records that point at a name that no longer exists (ADN-004), and
// subdomains delegated to nameservers that don't serve them (ADN-005): the shared
// dangling DNS checks (src/core/dangling-dns-checks.ts) on every public hosted
// zone. A record that points at AWS, Alibaba Cloud, Cloud Storage, Vercel or
// GitLab Pages is left to ADN-001, XP-021, XP-038, XP-005 and XP-034 when they can
// judge it. Aliases always name an AWS resource, which ADN-001 judges.

import { defineChecks } from "./define.ts";
import { danglingCheckMeta, reportDangling, type DanglingCheckIds, type DanglingZone } from "../../../core/dangling-dns-checks.ts";
import type { AwsSourceKey } from "../sources.ts";
import { GLOBAL, type AwsHostedZone } from "../types.ts";

const IDS = { cname: "ADN-004", delegation: "ADN-005" } as const satisfies DanglingCheckIds<string>;
type Id = (typeof IDS)[keyof typeof IDS];

const WORDING = {
  service: "Route 53",
  where: "the hosted zone in Route 53",
  docs: {
    cname: "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/protection-from-dangling-dns.html",
    delegation: "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/CreatingNewSubdomain.html",
  },
};

/** Public hosted zones as the shared checks read them: CNAMEs that aren't aliases, and NS records below the apex. */
export function route53Zones(zones: AwsHostedZone[], link: (id: string) => string | null = () => null): DanglingZone[] {
  return zones
    .filter((z) => !z.private && z.records)
    .map((z) => ({
      name: z.name,
      link: link(z.id),
      records: [
        ...z.records!.filter((r) => r.type === "CNAME" && !r.alias).flatMap((r) => r.targets.map((value) => ({ name: r.name, type: "CNAME", value }))),
        ...(z.delegations ?? []).flatMap((x) => x.ns.map((value) => ({ name: x.name, type: "NS", value }))),
      ],
    }));
}

export default defineChecks(danglingCheckMeta<Id, AwsSourceKey>(IDS, ["route53", "doh"], WORDING), ({ inv, d, related }, report) => {
  if (!inv.dangling || !inv.hostedZones) return;
  reportDangling<Id>(
    IDS,
    { service: "route53", zones: route53Zones(inv.hostedZones, d.hostedZone), lookups: inv.dangling, related, zone: GLOBAL },
    WORDING,
    report,
  );
});
