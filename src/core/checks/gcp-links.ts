// Checks that need Google Cloud: Cloudflare DNS records that name a Cloud Storage
// bucket, or point at an address the entity's Google Cloud projects released. They
// compare them with what those projects have, from their latest scans, and are
// skipped when the entity has no Google Cloud project, or one whose buckets or
// addresses couldn't all be read. AWS's counterparts are XP-004 and XP-007,
// Alibaba Cloud's XP-016 and XP-017.

import { defineChecks } from "./define.ts";
import { gcpEndpointOf, gcsDangling } from "../links.ts";

export default defineChecks(
  {
    "XP-035": {
      spans: ["gcp"],
      category: "DNS",
      severity: "medium",
      docs: "https://cloud.google.com/storage/docs/hosting-static-website",
      requires: ["dnsRecords"],
      title: "DNS record points at a Cloud Storage bucket that no Google Cloud project in the entity has",
      why: "The record names a Cloud Storage bucket that none of the entity's Google Cloud projects has. A bucket named after a domain can only be created by someone who proves they own the domain, so that record is dead; a bucket with a plain name can be created by anyone, and whatever loads from it loads their files.",
      fix: "1. If the site moved or was retired, delete the DNS record in Cloudflare. 2. If it should be live, recreate the bucket or point the record at the current site. 3. If the bucket is in a Google Cloud project that isn't in Keelson, add that project to this entity.",
    },
    "XP-036": {
      spans: ["gcp"],
      category: "DNS",
      severity: "high",
      docs: "https://cloud.google.com/compute/docs/ip-addresses/reserve-static-external-ip-address",
      requires: ["dnsRecords"],
      attackPath: true,
      title: "DNS record points at a Google Cloud address the entity released",
      why: "Keelson saw this address in one of the entity's Google Cloud projects on an earlier scan, and it is gone now: the instance was deleted or the address released. Google hands released addresses to other customers, and whoever gets this one receives your hostname's traffic, through Cloudflare's proxy too, and can obtain a certificate for it.",
      fix: "1. If the server is gone, delete the DNS record in Cloudflare. 2. If it moved, point the record at its current address, and reserve a static address so it can't change again. 3. If the address moved to a project that isn't in Keelson, add that project to this entity.",
    },
  },
  ({ inv, opts, d }, report) => {
    const addresses = opts.related?.gcpAddresses;
    if (addresses) {
      const held = new Set(addresses);
      const released = new Map((opts.related?.gcpReleased ?? []).map((r) => [r.ip, r.at]));
      for (const z of inv.zones) {
        if (!z.dnsReadable) continue;
        for (const r of z.dns) {
          if (r.type !== "A") continue;
          const found = held.has(r.content);
          const gone = released.get(r.content);
          if (!found && !gone) continue;
          const host = r.name.toLowerCase();
          report("XP-036", {
            zone: z.name,
            resource: host,
            pass: found,
            detail: found ? "" : `A ${r.content}${r.proxied ? " (proxied)" : ""}, which left this entity's Google Cloud projects on ${gone!.slice(0, 10)}`,
            evidence: found
              ? null
              : {
                  chain: [
                    { label: "Cloudflare DNS", value: `${host} A ${r.content}${r.proxied ? ", proxied" : ""}` },
                    { label: "Last held", value: `Keelson saw ${r.content} in the entity's Google Cloud projects until ${gone!.slice(0, 10)}` },
                    { label: "Now", value: `${held.size} addresses checked, none is ${r.content}` },
                  ],
                },
            link: d.zone(z.name, "dns/records"),
          });
        }
      }
    }

    const endpoints = opts.related?.gcpEndpoints;
    if (!endpoints) return;
    const have = new Set(endpoints.map((e) => e.name));
    for (const z of inv.zones) {
      if (!z.dnsReadable) continue;
      for (const r of z.dns) {
        const host = r.name.toLowerCase();
        const gcs = r.type === "CNAME" ? gcpEndpointOf(host, r.content) : null;
        if (!gcs) continue;
        const found = have.has(gcs.name);
        const kind = gcsDangling(gcs.name);
        report("XP-035", {
          zone: z.name,
          resource: host,
          pass: found,
          severity: found ? undefined : kind.severity,
          confidence: found ? undefined : "likely",
          detail: found ? "" : `CNAME ${r.content}, ${kind.a} (${gcs.name}) that isn't in this entity's Google Cloud projects. ${kind.risk}`,
          evidence: found
            ? null
            : {
                chain: [
                  { label: "Cloudflare DNS", value: `${host} CNAME ${r.content}` },
                  { label: "Buckets in this entity's Google Cloud projects", value: `None is ${gcs.name}` },
                ],
              },
          link: d.zone(z.name, "dns/records"),
        });
      }
    }
  },
);
