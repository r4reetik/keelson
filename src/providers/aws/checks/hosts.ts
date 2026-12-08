// Vulnerabilities inside EC2 instances: what Amazon Inspector found, or what Grype
// finds in the packages Systems Manager's inventory lists (../hosts.ts). The checks
// are the shared ones (src/core/host-checks.ts) with AWS's IDs; an instance the
// internet reaches (a public address a security group opens, or an internet-facing
// load balancer that forwards to it) gets the check's severity, any other one step
// lower. Instances whose inside wasn't read aren't judged.

import { defineChecks } from "./define.ts";
import { hostCheckMeta, reportHosts } from "../../../core/host-checks.ts";
import { instanceReach } from "../views.ts";
import type { AwsSourceKey } from "../sources.ts";

const IDS = { exploited: "AEC-016", fixable: "AEC-017" } as const;

const META = hostCheckMeta<"AEC-016", "AEC-017", AwsSourceKey>(
  IDS,
  { hosts: ["instances"], kev: ["kev"] },
  { category: "Attack surface", docs: "https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html", server: "instance" },
);

export default defineChecks(META, ({ inv, d }, report) => {
  if (!inv.hosts) return;
  reportHosts(
    IDS,
    inv.hosts.flatMap((h) => {
      const r = inv.regions.find((x) => x.name === h.region);
      const i = r?.instances?.find((x) => x.id === h.id);
      if (!r || !i) return [];
      const reach = instanceReach(r, i);
      return [
        {
          zone: r.name,
          resource: i.name ? `${i.name} (${i.id})` : i.id,
          link: d.instance(r.name, i.id),
          source: h.via === "scanner" ? "Amazon Inspector" : "Systems Manager inventory, matched with Grype",
          scannedAt: h.scannedAt,
          os: h.os,
          vulns: h.vulns,
          truncated: h.truncated,
          internet: reach.internet,
          via: reach.via,
          // Grype matches a package list by name, without the source packages Inspector reads from the instance itself.
          confidence: h.via === "inventory" ? ("likely" as const) : undefined,
        },
      ];
    }),
    report,
  );
});
