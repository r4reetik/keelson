// The public addresses an Alibaba Cloud account holds, and what holds each: an
// EIP's binding says whether it is a NAT gateway's, an instance's or a load
// balancer's, and a container group carries its own. An allowlist that names one
// of them (an ApsaraDB whitelist, a security group) lets in the account's own
// machines, which is what known addresses say with it
// (src/shared/known-addresses.ts). And the instances with an address of their own
// by the names a CI runner on one could carry: which NAT gateway an instance
// without one goes out through needs a permission Keelson's policy doesn't have.

import { holdersOf } from "../../core/addresses.ts";
import type { AddressHolder, AddressKind, CloudMachine } from "../../shared/known-addresses.ts";
import type { AlibabaInventory, AlibabaRegion } from "./types.ts";
import { resourceOf } from "./views.ts";

/** What the VPC API calls the things an EIP binds to, in the words the checks use. */
const BOUND: Record<string, string> = {
  EcsInstance: "instance",
  SlbInstance: "load balancer",
  Nat: "NAT gateway",
  HaVip: "high-availability virtual IP",
  NetworkInterface: "network interface",
};

function inRegion(r: AlibabaRegion): (AddressHolder | null)[] {
  const holder = (ip: string | null | undefined, what: string, kind: AddressKind = "address"): AddressHolder | null =>
    ip ? { ip, what, region: r.name, kind } : null;
  const loadBalancer = (id: string): string | null => {
    const lb = r.loadBalancers?.find((x) => x.id === id);
    return lb ? `load balancer ${lb.name}` : null;
  };
  return [
    ...(r.eips ?? []).map((e) => {
      if (!e.boundTo) return holder(e.ip, `${e.name ? `EIP ${e.name}` : "EIP"} that nothing uses`);
      const { type, id } = e.boundTo;
      if (type === "NetworkInterface") {
        const i = r.interfaces?.find((x) => x.id === id);
        if (i) return holder(e.ip, resourceOf(r, i.kind, i.owner, i.id));
      }
      const what = type === "EcsInstance" ? resourceOf(r, "instance", id, id) : (loadBalancer(id) ?? `${BOUND[type] ?? "resource"} ${id}`);
      return holder(e.ip, what, type === "Nat" ? "nat" : "address");
    }),
    ...(r.interfaces ?? []).map((i) => holder(i.publicIp, resourceOf(r, i.kind, i.owner, i.id))),
    ...(r.instances ?? []).map((i) => holder(i.publicIp, resourceOf(r, "instance", i.id, i.id))),
    ...(r.loadBalancers ?? []).map((lb) => (lb.internetFacing ? holder(lb.address, `load balancer ${lb.name}`) : null)),
  ];
}

export const addressHolders = (inv: AlibabaInventory): AddressHolder[] =>
  holdersOf([
    ...inv.regions.flatMap(inRegion),
    ...(inv.containerGroups ?? []).map((g): AddressHolder | null =>
      g.publicIp ? { ip: g.publicIp, what: `container group ${g.name}`, region: g.region, kind: "address" } : null,
    ),
  ]);

/**
 * The instances by their ID, name and hostname, with their public address. Which NAT gateway a private one goes out
 * through takes reading routes and SNAT entries, which the policy doesn't ask for: its way out isn't known.
 */
export const machines = (inv: AlibabaInventory): CloudMachine[] =>
  inv.regions.flatMap((r) =>
    (r.instances ?? []).map((i) => ({
      names: [...new Set([i.id, i.name, i.hostname].flatMap((n) => (n ? [n.toLowerCase()] : [])))],
      what: resourceOf(r, "instance", i.id, i.id),
      region: r.name,
      ips: i.publicIp ? [i.publicIp] : [],
    })),
  );
