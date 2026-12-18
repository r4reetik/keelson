// The address ranges a rule lets in, as checks record them for known addresses
// (src/shared/known-addresses.ts). A check that judges who a security group,
// firewall rule or allowlist lets in puts every range it admits on the ports in
// question into its finding's `evidence.admits`, 0.0.0.0/0 included, and the
// finding is labelled when it is read: "open to Netskope, ICICI and the
// internet". Ranges are configuration, not secrets; labels are never stored.

import type { AwsOrigin } from "../shared/api.ts";
import { coveredBy, parseCidr, type Cidr } from "../shared/cidr.ts";
import { CLOUDFLARE_RANGES, inCloudflare, isInternal } from "./cloudflare-ranges.ts";

/** At most this many ranges per finding or origin: enough to name whose they are, without one rule filling a scan. */
export const MAX_ADMITS = 200;
const MAX_ORIGIN_OTHERS = 50;

const OPEN = new Set(["0.0.0.0/0", "::/0"]);

/** Ranges without repeats or empties, at most MAX_ADMITS. */
export const uniqueRanges = (ranges: (string | null | undefined)[]): string[] =>
  [...new Set(ranges.map((r) => r?.trim()).filter((r): r is string => !!r))].slice(0, MAX_ADMITS);

/** Evidence that carries the ranges a rule admits, beside what a check already says; unchanged when it admits none. */
export function withAdmits<E extends object>(evidence: E | null, ranges: (string | null | undefined)[]): (E & { admits?: string[] }) | null {
  const admits = uniqueRanges(ranges);
  if (!admits.length) return evidence;
  return { ...(evidence ?? ({} as E)), admits };
}

/**
 * What an origin's rules admit on ports 80 and 443 besides the internet and Cloudflare: the public ranges outside
 * Cloudflare's, and whether Cloudflare's are among them, so a finding about the origin can say whose they are.
 */
export function originRanges(ranges: string[]): Pick<AwsOrigin, "others" | "cloudflare"> {
  const others = uniqueRanges(ranges.filter((r) => !OPEN.has(r) && !isInternal(r) && !inCloudflare(r))).slice(0, MAX_ORIGIN_OTHERS);
  return { ...(others.length ? { others } : {}), ...(ranges.some((r) => inCloudflare(r)) ? { cloudflare: true } : {}) };
}

/** Every range an origin lets in on the web ports, as a finding about it records them. */
export const originAdmits = (o: AwsOrigin): string[] => [
  ...(o.web === "open" ? ["0.0.0.0/0"] : []),
  ...(o.others ?? []),
  ...(o.web === "cloudflare" || o.cloudflare ? CLOUDFLARE_RANGES : []),
];

/**
 * Whether the only public ranges an origin's rules admit besides Cloudflare's are addresses the entity itself holds (its
 * NAT gateways, its servers): nobody else can reach it directly. Never when the list of ranges was cut short.
 */
export function admitsOnlyOwn(o: AwsOrigin, own: Cidr[]): boolean {
  const others = o.others ?? [];
  return (
    o.web === "other" &&
    others.length > 0 &&
    others.length < MAX_ORIGIN_OTHERS &&
    others.every((range) => {
      const r = parseCidr(range);
      return !!r && coveredBy(r, own);
    })
  );
}

const MAX_LINK_RANGES = 50;

/** The ranges a link or row carries for known addresses: `{ ranges }` without repeats, at most 50, or nothing when there are none. */
export function rangesField(ranges: (string | null | undefined)[]): { ranges?: string[] } {
  const unique = uniqueRanges(ranges).slice(0, MAX_LINK_RANGES);
  return unique.length ? { ranges: unique } : {};
}
