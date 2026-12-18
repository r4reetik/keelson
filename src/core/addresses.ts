// The public addresses a cloud account held, carried from scan to scan, so an
// address that left the account is known as released. A DNS record that still
// points at one is dangling: the cloud gives released addresses to other
// customers. AWS, Alibaba Cloud and Google Cloud scans keep one each. And what
// holds each address now, on every platform that says, which tells the entity's
// own addresses in an allowlist from anyone else's.

import { inCloudflare, isInternal } from "./cloudflare-ranges.ts";
import type { AddressHistory } from "../shared/api.ts";
import { parseCidr, shortCidr } from "../shared/cidr.ts";
import type { AddressHolder } from "../shared/known-addresses.ts";

const KEEP_RELEASED_DAYS = 180;
const MAX_RELEASED = 2000;

/**
 * Carries the account's address history one scan forward: an address held at the last complete scan and missing
 * now was released. A released address is forgotten when the account holds it again, or after six months. When
 * this scan couldn't read every region (`current` null) the history is kept as it was.
 */
export function addressHistory(previous: AddressHistory | null | undefined, current: string[] | null, now: number): AddressHistory {
  if (!current) return previous ?? { held: [], released: [] };
  const have = new Set(current);
  const cutoff = now - KEEP_RELEASED_DAYS * 86_400_000;
  const released = (previous?.released ?? []).filter((r) => !have.has(r.ip) && Date.parse(r.at) >= cutoff);
  const known = new Set(released.map((r) => r.ip));
  const at = new Date(now).toISOString();
  for (const ip of previous?.held ?? []) if (!have.has(ip) && !known.has(ip)) released.push({ ip, at });
  return { held: current, released: released.slice(-MAX_RELEASED) };
}

/**
 * One entry per address, from every way a scan learned of it. What goes out through a NAT gateway wins over anything
 * else said of the address (its network interface has no better name), then whichever was said first. `null` is a place
 * that couldn't be read: it adds nothing, and takes nothing away from the others. An address that can't come from the
 * internet (a runner or a tunnel's connector on the same private network) says nothing about who a rule lets in, and
 * one of Cloudflare's that something was seen at is only the proxy in front of whoever saw it.
 */
export function holdersOf(found: (AddressHolder | null | undefined)[]): AddressHolder[] {
  const byIp = new Map<string, AddressHolder>();
  for (const h of found) {
    const range = h?.ip ? parseCidr(h.ip) : null;
    if (!h || !range || isInternal(range.text) || (h.seen && inCloudflare(range.text))) continue;
    // One address reads the same however a platform writes it: "203.0.113.7", not "203.0.113.7/32".
    const ip = shortCidr(range);
    const had = byIp.get(ip);
    if (!had || (h.kind === "nat" && had.kind !== "nat")) byIp.set(ip, { ...h, ip });
  }
  return [...byIp.values()].sort((a, b) => a.region.localeCompare(b.region) || a.ip.localeCompare(b.ip, undefined, { numeric: true }));
}
