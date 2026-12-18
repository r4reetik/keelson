// The public addresses a Cloudflare account's own traffic comes from, for known
// addresses (src/shared/known-addresses.ts). Dedicated egress addresses of
// Cloudflare Gateway are given to this account alone: people's devices and
// offices reach the internet from them, so an allowlist that names one lets in
// the entity. Where a tunnel's connector runs and the offices an administrator
// named as Gateway locations are only places the entity connects from, which
// others may share, so they get a label and decide nothing.

import { holdersOf } from "./addresses.ts";
import type { AddressHolder } from "../shared/known-addresses.ts";
import type { Inventory } from "./types.ts";

export function addressHolders(inv: Inventory): AddressHolder[] {
  const egress = (inv.gatewayEgress ?? []).flatMap((e) =>
    [e.ipv4, e.ipv6_cidr].flatMap((ip): AddressHolder[] =>
      ip ? [{ ip, what: "Cloudflare Gateway's dedicated egress", region: e.ipv4_colo_name ?? "", kind: "egress" }] : [],
    ),
  );
  const connectors = (inv.tunnels ?? []).flatMap((t) =>
    (t.connections ?? []).flatMap((c): AddressHolder[] =>
      c.origin_ip && !c.is_pending_reconnect ? [{ ip: c.origin_ip, what: `connector of tunnel ${t.name}`, region: "", kind: "network", seen: true }] : [],
    ),
  );
  const offices = (inv.gatewayLocations ?? []).flatMap((l) =>
    (l.networks ?? []).flatMap((n): AddressHolder[] =>
      n?.network ? [{ ip: n.network, what: `Gateway location ${l.name ?? "without a name"}`, region: "", kind: "network", seen: true }] : [],
    ),
  );
  return holdersOf([...egress, ...connectors, ...offices]);
}
