// The external addresses a Google Cloud project holds, and what holds each:
// Cloud NAT (reserved by itself, or given to its Cloud Router), instances, load
// balancers, Cloud SQL instances (with the address they connect to others from),
// GKE clusters' control planes and reserved addresses. An authorized network or a
// firewall rule that names one of them lets in the project's own machines, which
// is what known addresses say with it (src/shared/known-addresses.ts). And the
// instances with an address of their own by name, for a CI runner on one: which
// router's Cloud NAT serves an instance without one isn't read.

import { holdersOf } from "../../core/addresses.ts";
import type { AddressHolder, CloudMachine } from "../../shared/known-addresses.ts";
import type { GcpAddress, GcpInventory } from "./types.ts";

/** An IPv4 address: what the project's other address lists keep. */
const v4 = (ip: string | null | undefined): ip is string => !!ip?.includes(".");

function reserved(a: GcpAddress): AddressHolder {
  const at = { ip: a.address, region: a.region };
  if (a.natRouter || a.natAuto) return { ...at, what: a.natRouter ? `Cloud NAT on router ${a.natRouter}` : "Cloud NAT", kind: "nat" };
  return { ...at, what: `address ${a.name}${a.status === "RESERVED" ? " that nothing uses" : ""}`, kind: "address" };
}

export function addressHolders(inv: GcpInventory): AddressHolder[] {
  const external = (inv.addresses ?? []).filter((a) => a.type === "EXTERNAL" && v4(a.address)).map(reserved);
  const own = (ip: string | null | undefined, what: string, region: string): AddressHolder[] => (v4(ip) ? [{ ip, what, region, kind: "address" }] : []);
  return holdersOf([
    ...external.filter((h) => h.kind === "nat"),
    // What uses a reserved address says more than the address's own name.
    ...(inv.instances ?? []).flatMap((i) => i.publicIps.flatMap((ip) => own(ip, `instance ${i.name}`, i.region))),
    ...(inv.loadBalancers ?? []).flatMap((l) => own(l.address, `load balancer ${l.name}`, l.region ?? "global")),
    ...(inv.sql ?? []).flatMap((q) => [q.publicIp, q.outgoingIp].flatMap((ip) => own(ip, `Cloud SQL instance ${q.name}`, q.region))),
    ...(inv.clusters ?? []).flatMap((k) => own(k.publicIp, `control plane of GKE cluster ${k.name}`, k.region)),
    ...external,
  ]);
}

/**
 * The instances by name, which is their hostname too, with their external addresses. Which Cloud NAT a private one goes
 * out through takes reading Cloud Routers, which the role doesn't ask for: its way out isn't known.
 */
export const machines = (inv: GcpInventory): CloudMachine[] =>
  (inv.instances ?? []).map((i) => ({ names: [i.name.toLowerCase()], what: `instance ${i.name}`, region: i.region, ips: i.publicIps.filter(v4) }));
