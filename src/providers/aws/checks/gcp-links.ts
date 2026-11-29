// Route 53 records that point at Google Cloud: a Cloud Storage bucket, or an
// address the entity's Google Cloud projects released. XP-038 compares them with
// those projects' latest scans, and is skipped when the entity has no Google Cloud
// project, or one whose buckets or addresses couldn't all be read.

import { defineChecks } from "./define.ts";
import { gcpEndpointOf, gcsDangling } from "../../../core/links.ts";
import { GLOBAL } from "../types.ts";

export default defineChecks(
  {
    "XP-038": {
      spans: ["gcp"],
      category: "DNS",
      severity: "high",
      docs: "https://cloud.google.com/compute/docs/ip-addresses/reserve-static-external-ip-address",
      requires: ["route53"],
      attackPath: true,
      title: "Route 53 record points at a Google Cloud resource or address the entity doesn't have",
      why: "The record names a Cloud Storage bucket that none of the entity's Google Cloud projects has, or an address Keelson saw leave them. Google hands released addresses to other customers, and a deleted bucket with a plain name can be created again by anyone, so someone else may answer for your hostname.",
      fix: "1. If the site moved or was retired, delete the record in Route 53. 2. If it should be live, recreate the resource or point the record at the current one. 3. If it belongs to a Google Cloud project that isn't in Keelson, add the project to this entity.",
    },
  },
  ({ inv, d, related }, report) => {
    const buckets = related.gcpEndpoints ? new Set(related.gcpEndpoints.map((e) => e.name)) : null;
    const held = related.gcpAddresses ? new Set(related.gcpAddresses) : null;
    const gone = new Map((related.gcpReleased ?? []).map((r) => [r.ip, r.at]));
    for (const z of inv.hostedZones ?? [])
      for (const r of z.records ?? []) {
        if (r.alias) continue;
        const base = { zone: GLOBAL, resource: r.name, link: d.hostedZone(z.id) };
        for (const target of r.targets) {
          const gcs = buckets && r.type === "CNAME" ? gcpEndpointOf(r.name, target) : null;
          if (gcs) {
            const found = buckets!.has(gcs.name);
            const kind = gcsDangling(gcs.name);
            report("XP-038", {
              ...base,
              pass: found,
              severity: found ? undefined : kind.severity,
              confidence: found ? undefined : "likely",
              detail: found ? "" : `CNAME ${target}, ${kind.a} (${gcs.name}) that isn't in this entity's Google Cloud projects. ${kind.risk}`,
            });
          }
          if (held && r.type === "A" && (held.has(target) || gone.has(target))) {
            const found = held.has(target);
            report("XP-038", {
              ...base,
              pass: found,
              detail: found ? "" : `A ${target}, which left this entity's Google Cloud projects on ${gone.get(target)!.slice(0, 10)}`,
            });
          }
        }
      }
  },
);
