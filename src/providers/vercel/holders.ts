// The public addresses a Vercel team's deployments come from, for known addresses
// (src/shared/known-addresses.ts): a Secure Compute network's egress addresses
// are given to one team alone, so a database allowlist that names one lets in its
// own deployments. Vercel's Static IPs are shared by several teams, so they
// aren't anyone's own and aren't read.

import { holdersOf } from "../../core/addresses.ts";
import type { AddressHolder } from "../../shared/known-addresses.ts";
import type { VercelInventory } from "./types.ts";

export const addressHolders = (inv: VercelInventory): AddressHolder[] =>
  holdersOf(
    (inv.networks ?? []).flatMap((n) =>
      n.egressIps.map((ip): AddressHolder => ({ ip, what: `Vercel Secure Compute network ${n.name}`, region: n.region, kind: "egress" })),
    ),
  );
