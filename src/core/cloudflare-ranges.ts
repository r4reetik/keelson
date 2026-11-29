// Cloudflare's published address ranges (cloudflare.com/ips), which proxied traffic
// comes from, and the ranges that can't come from the internet. An AWS scan uses
// them to tell an origin whose security group admits only Cloudflare from one that
// admits anyone, so Cloudflare's origin-exposure check can rate an exposed address
// by whether it can really be reached. The lists live in src/shared/known-addresses.ts,
// where they are also built-in labels of known addresses ("Cloudflare", "Private").
// A range Cloudflare adds later only makes a group look less locked than it is,
// never more.

import { contains, parseCidr, type Cidr } from "../shared/cidr.ts";
import { CLOUDFLARE_RANGES, PRIVATE_RANGES } from "../shared/known-addresses.ts";

export { CLOUDFLARE_RANGES } from "../shared/known-addresses.ts";

const ranges = (cidrs: string[]) => cidrs.flatMap((c) => parseCidr(c) ?? []);
const CLOUDFLARE = ranges(CLOUDFLARE_RANGES);
const INTERNAL = ranges(PRIVATE_RANGES);

const within = (cidr: string, list: Cidr[]) => {
  const r = parseCidr(cidr);
  return !!r && list.some((x) => contains(x, r));
};

/** Whether every address in a CIDR is one of Cloudflare's. */
export const inCloudflare = (cidr: string): boolean => within(cidr, CLOUDFLARE);

/** Whether every address in a CIDR is private or otherwise unreachable from the internet. */
export const isInternal = (cidr: string): boolean => within(cidr, INTERNAL);
