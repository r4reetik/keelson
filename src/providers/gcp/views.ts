// What a Google Cloud scan shares and shows: the lists checks on other platforms
// compare with (its buckets, addresses, origins, exposure, Cloud DNS records and
// Cloud Run services), and one row per resource for the Resources page, in Google
// Cloud's own words.

import { inCloudflare, isInternal } from "../../core/cloudflare-ranges.ts";
import { originRanges, rangesField } from "../../core/admits.ts";
import { addressHistory } from "../../core/addresses.ts";
import { appliesTo, covers, dashFor, openToAll, OPEN } from "./checks/define.ts";
import type { AddressHistory, AwsExposureLink, AwsOrigin, ProviderLinks, ResourceRow, ResourcesView } from "../../shared/api.ts";
import type { WorkloadLink } from "../../shared/images.ts";
import type { Result } from "../../core/types.ts";
import { countBySeverity, type SeverityCounts } from "../../shared/severity.ts";
import { GLOBAL, type GcpFirewallRule, type GcpInstance, type GcpInventory } from "./types.ts";

/** The project's buckets, by name; null when they couldn't be listed. */
export function ownEndpoints(inv: GcpInventory): NonNullable<ProviderLinks["gcpEndpoints"]> | null {
  return inv.buckets ? inv.buckets.map((b) => ({ kind: "gcs" as const, name: b.name })) : null;
}

/** Every external address the project holds: reserved ones, instances' and load balancers'. Null unless all were read. */
export function ownAddresses(inv: GcpInventory): string[] | null {
  if (!inv.addresses || !inv.instances || !inv.loadBalancers) return null;
  return [
    ...new Set([
      ...inv.addresses.filter((a) => a.type === "EXTERNAL").map((a) => a.address),
      ...inv.instances.flatMap((i) => i.publicIps),
      ...inv.loadBalancers.map((l) => l.address),
    ]),
  ]
    .filter((ip) => ip?.includes("."))
    .sort();
}

/** Who an instance's firewall rules let in on ports 80 and 443, in the shape AWS's origins use. */
export function webFrom(inv: GcpInventory, i: GcpInstance): { web: AwsOrigin["web"]; rules: string[]; ranges: string[] } | null {
  if (!inv.firewalls) return null;
  const rules = inv.firewalls.filter(
    (r) => r.action === "allow" && r.direction === "INGRESS" && !r.disabled && appliesTo(r, i) && (covers(r, 80) || covers(r, 443)),
  );
  if (!rules.length) return null;
  // Every range the rules admit on the web ports, for known addresses to name.
  const sources = rules.flatMap((r) => r.sources);
  const open = rules.filter(openToAll);
  if (open.length) return { web: "open", rules: open.map((r) => r.name), ranges: sources };
  const other = sources.some((s) => !inCloudflare(s) && !isInternal(s));
  return { web: other ? "other" : "cloudflare", rules: rules.map((r) => r.name), ranges: sources };
}

export function ownOrigins(inv: GcpInventory): AwsOrigin[] | null {
  if (!inv.instances || !inv.firewalls) return null;
  return inv.instances.flatMap((i) =>
    i.publicIps
      .filter((ip) => ip.includes("."))
      .flatMap((ip): AwsOrigin[] => {
        const w = webFrom(inv, i);
        return w
          ? [
              {
                kind: "ip",
                name: ip,
                region: i.region,
                resource: `instance ${i.name}`,
                web: w.web,
                groups: w.rules.map((r) => ({ id: r, name: r })),
                ...originRanges(w.ranges),
              },
            ]
          : [];
      }),
  );
}

/** Each instance's external address, and the firewall rules that let anyone in there. */
export function exposureLinks(inv: GcpInventory): AwsExposureLink[] | null {
  if (!inv.instances) return null;
  return inv.instances.flatMap((i) =>
    i.publicIps
      .filter((ip) => ip.includes("."))
      .map((ip) => ({
        ip,
        account: inv.projectId,
        region: i.region,
        resource: `instance ${i.name}`,
        open: inv.firewalls
          ? inv.firewalls
              .filter((r) => r.action === "allow" && openToAll(r) && appliesTo(r, i))
              .flatMap((r) =>
                r.rules.map((x) => {
                  const [from, to] = (x.ports[0] ?? "").split("-").map(Number);
                  return {
                    protocol: x.protocol === "all" ? "-1" : x.protocol,
                    from: x.ports.length ? from : null,
                    to: x.ports.length ? (to ?? from) : null,
                    groups: [r.name],
                  };
                }),
              )
          : null,
        ...rangesField(rulesFor(inv, i).flatMap((r) => r.sources)),
      })),
  );
}

/** The enabled ingress allow rules that apply to an instance: who may reach it, on some port. */
const rulesFor = (inv: GcpInventory, i: GcpInstance) =>
  (inv.firewalls ?? []).filter((r) => r.action === "allow" && r.direction === "INGRESS" && !r.disabled && appliesTo(r, i));

/** Host records in Cloud DNS's public zones; null unless every zone's records were read. */
export function gcpDnsRecords(inv: GcpInventory): NonNullable<ProviderLinks["gcpDns"]> | null {
  const zones = (inv.dnsZones ?? []).filter((z) => z.visibility === "public");
  if (!inv.dnsZones || zones.some((z) => !z.records)) return null;
  return zones.flatMap((z) =>
    z
      .records!.filter((r) => ["A", "AAAA", "CNAME"].includes(r.type))
      .flatMap((r) => r.values.map((v) => ({ host: r.name, zone: z.dnsName, type: r.type, target: v.toLowerCase(), proxied: false }))),
  );
}

/** Cloud DNS's public zones: they count as the entity's own email domains. */
export const hostedDomains = (inv: GcpInventory): string[] => (inv.dnsZones ?? []).filter((z) => z.visibility === "public").map((z) => z.dnsName);

/** Cloud Run services as workloads that run images, with whether anyone on the internet can call them. */
export function workloadLinks(inv: GcpInventory): WorkloadLink[] | null {
  if (!inv.runServices) return null;
  const d = dashFor(inv.projectId);
  return inv.runServices.map((s) => ({
    provider: "gcp" as const,
    kind: "Cloud Run service",
    name: s.name,
    group: null,
    account: inv.projectId,
    region: s.region,
    link: d.run(s.region, s.name),
    containers: s.images.map((image, n) => ({ name: `container-${n + 1}`, image })),
    running: null,
    internet: s.ingress === "all" ? s.public || null : false,
    via: s.ingress === "all" && s.public ? [`its URL${s.url ? ` ${s.url}` : ""}, which anyone may call`] : [],
    loadBalancers: [],
  }));
}

export function gcpLinks(inv: GcpInventory): ProviderLinks {
  const endpoints = ownEndpoints(inv);
  const addresses = ownAddresses(inv);
  const origins = ownOrigins(inv);
  const exposure = exposureLinks(inv);
  const dns = gcpDnsRecords(inv);
  const workloads = workloadLinks(inv);
  return {
    gcpProjects: [{ id: inv.projectId, number: inv.projectNumber }],
    gcpReleased: inv.released,
    ...(endpoints ? { gcpEndpoints: endpoints } : {}),
    ...(addresses ? { gcpAddresses: addresses } : {}),
    ...(origins ? { gcpOrigins: origins } : {}),
    ...(exposure ? { gcpExposure: exposure } : {}),
    ...(dns ? { gcpDnsZones: hostedDomains(inv), gcpDns: dns } : {}),
    ...(workloads ? { gcpWorkloads: workloads } : {}),
  };
}

/** The address history carried to the next scan; kept as it was when the addresses couldn't all be read. */
export const gcpAddressHistory = (previous: AddressHistory | null | undefined, inv: GcpInventory): AddressHistory =>
  addressHistory(previous, ownAddresses(inv), inv.now);

/** A firewall rule's protocols and ports: "tcp:22,3389; udp". */
const ports = (r: GcpFirewallRule) => r.rules.map((x) => `${x.protocol}${x.ports.length ? `:${x.ports.join(",")}` : ""}`).join("; ");

/** One row per resource, in Google Cloud's words, with how the internet reaches it and its open findings. */
export function resourceView(inv: GcpInventory, failures: Result[]): ResourcesView {
  const d = dashFor(inv.projectId);
  const rows: ResourceRow[] = [];
  const counts = (zone: string, ...names: string[]): SeverityCounts =>
    countBySeverity(
      failures.filter((f) => f.zone === zone && names.some((k) => f.resource === k || f.resource.startsWith(`${k} `) || f.resource.endsWith(` ${k}`))),
    );
  const row = (r: Omit<ResourceRow, "findings">, ...names: string[]) => rows.push({ ...r, findings: counts(r.region, r.name, ...names) });

  for (const i of inv.instances ?? [])
    row({
      kind: i.managedBy ? `Compute Engine instance (${i.managedBy})` : "Compute Engine instance",
      group: "Compute",
      id: i.id,
      name: i.name,
      region: i.region,
      exposure: i.publicIps.length ? `External address ${i.publicIps.join(", ")}` : null,
      // Who its firewall rules let in, on any port, for known addresses.
      ...rangesField(rulesFor(inv, i).flatMap((r) => r.sources)),
      facts: [i.status.toLowerCase(), i.os, i.serviceAccount ? `Runs as ${i.serviceAccount}` : "No service account", i.osLogin ? "OS Login" : null].filter(
        (x): x is string => !!x,
      ),
      link: d.instance(i.zone, i.name),
    });
  for (const k of inv.clusters ?? [])
    row({
      kind: "GKE cluster",
      group: "Compute",
      id: k.name,
      name: k.name,
      region: k.region,
      exposure: k.publicEndpoint
        ? k.authorizedNetworks && !k.authorizedNetworks.some((n) => OPEN.has(n))
          ? `Public endpoint, ${k.authorizedNetworks.length} authorized networks`
          : "Public endpoint open to anyone"
        : null,
      // Without authorized networks a public endpoint takes every address.
      ...rangesField(k.publicEndpoint ? (k.authorizedNetworks ?? ["0.0.0.0/0", "::/0"]) : []),
      facts: [
        `Kubernetes ${k.version}`,
        k.releaseChannel ? `${k.releaseChannel.toLowerCase()} channel` : "No release channel",
        k.workloadIdentity ? "Workload Identity" : null,
      ].filter((x): x is string => !!x),
      link: d.cluster(k.location, k.name),
    });
  for (const s of inv.runServices ?? [])
    row({
      kind: "Cloud Run service",
      group: "Compute",
      id: s.name,
      name: s.name,
      region: s.region,
      exposure: s.public && s.ingress === "all" ? `Anyone may call ${s.url ?? "it"}` : null,
      facts: [`Ingress ${s.ingress}`, s.serviceAccount ? `Runs as ${s.serviceAccount}` : "Default service account"],
      link: d.run(s.region, s.name),
    });
  for (const f of inv.functions ?? [])
    row({
      kind: "Cloud Run function",
      group: "Compute",
      id: f.name,
      name: f.name,
      region: f.region,
      exposure: f.public && f.ingress === "ALLOW_ALL" ? `Anyone may call ${f.url ?? "it"}` : null,
      facts: [f.runtime, `Ingress ${f.ingress.toLowerCase().replace(/_/g, " ")}`].filter(Boolean),
      link: d.function(f.region, f.name),
    });
  for (const lb of inv.loadBalancers ?? [])
    row({
      kind: `Load balancer (${lb.protocol.toUpperCase()})`,
      group: "Networking",
      id: lb.address,
      name: lb.name,
      region: lb.region === "global" ? GLOBAL : lb.region,
      exposure: `External address ${lb.address}${lb.ports.length ? ` on ${lb.ports.join(", ")}` : ""}`,
      facts: [
        lb.tls ? `Minimum ${lb.tls.minVersion.replace(/_/g, ".")}` : null,
        lb.backends.some((b) => b.armor) ? "Cloud Armor" : null,
        ...lb.hosts.slice(0, 2),
      ].filter((x): x is string => !!x),
      link: d.loadBalancers,
    });
  // Ingress rules that let in the internet, or any public range: who those are is what known addresses name.
  for (const r of inv.firewalls ?? [])
    if (r.action === "allow" && r.direction === "INGRESS" && !r.disabled && (openToAll(r) || r.sources.some((x) => !isInternal(x))))
      row({
        kind: "Firewall rule",
        group: "Networking",
        id: r.name,
        name: r.name,
        region: GLOBAL,
        exposure: openToAll(r) ? `Open to the internet: ${ports(r)}` : null,
        ...rangesField(r.sources),
        facts: [
          `Network ${r.network}`,
          ...(openToAll(r) ? [] : [`From ${r.sources.length === 1 ? r.sources[0] : `${r.sources.length} ranges`}: ${ports(r)}`]),
          r.targetTags.length
            ? `Tags ${r.targetTags.join(", ")}`
            : r.targetServiceAccounts.length
              ? `Service accounts ${r.targetServiceAccounts.join(", ")}`
              : "Every instance",
        ],
        link: d.firewall(r.name),
      });
  for (const b of inv.buckets ?? [])
    row({
      kind: "Cloud Storage bucket",
      group: "Storage",
      id: b.name,
      name: b.name,
      region: GLOBAL,
      exposure:
        b.publicRoles.length || b.publicAcl.length ? `Public: ${[...b.publicRoles.map((r) => `${r.member} ${r.role}`), ...b.publicAcl].join(", ")}` : null,
      facts: [
        b.location,
        b.uniformAccess ? "Uniform access" : "ACLs",
        b.publicAccessPrevention === "enforced" ? "Public access prevention" : null,
        b.website ? "Website" : null,
      ].filter((x): x is string => !!x),
      link: d.bucket(b.name),
    });
  for (const s of inv.sql ?? [])
    row({
      kind: "Cloud SQL instance",
      group: "Databases",
      id: s.name,
      name: s.name,
      region: s.region,
      exposure: s.publicIp
        ? `Public address ${s.publicIp}${s.authorized.length ? `, authorized ${s.authorized.map((n) => n.value).join(", ")}` : ", no authorized networks"}`
        : null,
      ...rangesField(s.publicIp ? s.authorized.map((n) => n.value) : []),
      facts: [
        s.version.replace(/_/g, " "),
        s.sslMode === "ALLOW_UNENCRYPTED_AND_ENCRYPTED" ? "TLS optional" : "TLS required",
        s.backups ? "Backups" : "No backups",
      ],
      link: d.sql(s.name),
    });
  for (const r of inv.redis ?? [])
    row({
      kind: "Memorystore for Redis",
      group: "Databases",
      id: r.name,
      name: r.name,
      region: r.region,
      exposure: null,
      facts: [r.authEnabled ? "AUTH" : "No AUTH", r.transitEncryption ? "TLS" : "No TLS"],
      link: d.redis(r.region, r.name),
    });
  for (const ds of inv.datasets ?? [])
    row({
      kind: "BigQuery dataset",
      group: "Databases",
      id: ds.id,
      name: ds.id,
      region: GLOBAL,
      exposure: ds.publicAccess.length ? `Public: ${ds.publicAccess.join(", ")}` : null,
      facts: [ds.location],
      link: d.dataset(ds.id),
    });
  for (const s of inv.serviceAccounts ?? [])
    row({
      kind: s.isDefault ? "Default service account" : "Service account",
      group: "Identity",
      id: s.email,
      name: s.email,
      region: GLOBAL,
      exposure: null,
      facts: [s.disabled ? "Disabled" : null, s.keys.length ? `${s.keys.length} key${s.keys.length === 1 ? "" : "s"}` : "No keys"].filter(
        (x): x is string => !!x,
      ),
      link: d.serviceAccount(s.email),
    });
  for (const z of inv.dnsZones ?? [])
    row({
      kind: "Cloud DNS zone",
      group: "Edge",
      id: z.name,
      name: z.dnsName,
      region: GLOBAL,
      exposure: null,
      facts: [z.visibility, `DNSSEC ${z.dnssec}`],
      link: d.dnsZone(z.name),
    });

  const byRegion = new Map<string, number>();
  for (const r of rows) byRegion.set(r.region, (byRegion.get(r.region) ?? 0) + 1);
  return {
    rows,
    regions: [...byRegion]
      .map(([name, resources]) => ({ name, label: null, resources }))
      .sort((a, b) => (a.name === GLOBAL ? -1 : b.name === GLOBAL ? 1 : a.name.localeCompare(b.name))),
    emptyRegions: 0,
    skippedRegions: [],
  };
}
