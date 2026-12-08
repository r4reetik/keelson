// IP addresses and CIDR ranges, IPv4 and IPv6, as numbers: parsing what people
// and platforms write ("203.0.113.7", "203.0.113.0/24", "2001:db8::/32",
// "::ffff:192.0.2.1"), writing them back in one canonical form, and comparing
// two ranges. Two CIDR ranges either don't overlap or one holds the other, but a
// range can be partly covered by several smaller ones, so coverage is computed
// over a union. Portable (no node: imports), so the web app checks what is typed
// with the same code the server stores it with.

export interface Cidr {
  v6: boolean;
  /** The first address of the range. */
  start: bigint;
  /** The last address of the range. */
  end: bigint;
  /** Prefix length: 0 to 32, or 0 to 128 for IPv6. */
  bits: number;
}

export interface ParsedCidr extends Cidr {
  /** The range in canonical form: "203.0.113.0/24", "2001:db8::/32", a single address with its /32 or /128. */
  text: string;
  /** What was written named an address inside the range rather than its first ("203.0.113.7/24" is 203.0.113.0/24). */
  hostBits: boolean;
}

const WIDTH = { v4: 32, v6: 128 } as const;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const HEX_GROUP = /^[0-9a-f]{1,4}$/;

function parseV4(s: string): bigint | null {
  const m = IPV4.exec(s);
  if (!m) return null;
  let n = 0n;
  for (const part of m.slice(1)) {
    const v = Number(part);
    if (v > 255) return null;
    n = (n << 8n) | BigInt(v);
  }
  return n;
}

function parseV6(s: string): bigint | null {
  let text = s.toLowerCase();
  // An IPv4 address in the last 32 bits ("::ffff:192.0.2.1", "64:ff9b::192.0.2.1") is two groups.
  const tail = /(?:^|:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (tail) {
    const v4 = parseV4(tail[1]);
    if (v4 == null) return null;
    text = `${text.slice(0, text.length - tail[1].length)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const groups = (part: string) => (part ? part.split(":") : []);
  const head = groups(halves[0]);
  const rest = halves.length === 2 ? groups(halves[1]) : [];
  const fill = 8 - head.length - rest.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
  const all = [...head, ...Array<string>(halves.length === 2 ? fill : 0).fill("0"), ...rest];
  if (all.length !== 8 || !all.every((g) => HEX_GROUP.test(g))) return null;
  return all.reduce((n, g) => (n << 16n) | BigInt(Number.parseInt(g, 16)), 0n);
}

/** An address as a number, or null when it isn't one. A zone ("fe80::1%eth0") isn't accepted. */
export function parseAddress(s: string): { v6: boolean; n: bigint } | null {
  const text = s.trim();
  if (!text) return null;
  if (text.includes(":")) {
    const n = parseV6(text);
    return n == null ? null : { v6: true, n };
  }
  const n = parseV4(text);
  return n == null ? null : { v6: false, n };
}

/** An address ("203.0.113.7", a single-address range) or a CIDR range; null when it is neither. */
export function parseCidr(s: string): ParsedCidr | null {
  const text = s.trim();
  const slash = text.indexOf("/");
  const addr = parseAddress(slash < 0 ? text : text.slice(0, slash));
  if (!addr) return null;
  const width = addr.v6 ? WIDTH.v6 : WIDTH.v4;
  let bits: number = width;
  if (slash >= 0) {
    const p = text.slice(slash + 1);
    if (!/^\d{1,3}$/.test(p)) return null;
    bits = Number(p);
    if (bits > width) return null;
  }
  const size = 1n << BigInt(width - bits);
  const start = (addr.n / size) * size;
  const range = { v6: addr.v6, start, end: start + size - 1n, bits };
  return { ...range, text: formatCidr(range), hostBits: start !== addr.n };
}

/** An address in its canonical form: dotted for IPv4, RFC 5952 for IPv6 (lowercase, the longest run of zero groups as "::"). */
export function formatAddress(n: bigint, v6: boolean): string {
  if (!v6) return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 0xffn)).join(".");
  const groups = Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(112 - 16 * i)) & 0xffffn));
  // An IPv4-mapped address reads as one.
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) return `::ffff:${formatAddress(n & 0xffffffffn, false)}`;
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (best < 0) return hex.join(":");
  return `${hex.slice(0, best).join(":")}::${hex.slice(best + bestLen).join(":")}`;
}

/** A range as "203.0.113.0/24". */
export const formatCidr = (c: Cidr): string => `${formatAddress(c.start, c.v6)}/${c.bits}`;

/** A range as people write it: a single address without its /32 or /128. */
export const shortCidr = (c: Cidr): string => (c.bits === (c.v6 ? WIDTH.v6 : WIDTH.v4) ? formatAddress(c.start, c.v6) : formatCidr(c));

/** The whole internet of one family: 0.0.0.0/0 or ::/0. */
export const isEverything = (c: Cidr): boolean => c.bits === 0;

/** Every address of `inner` is in `outer`. */
export const contains = (outer: Cidr, inner: Cidr): boolean => outer.v6 === inner.v6 && outer.start <= inner.start && inner.end <= outer.end;

/** The two ranges share at least one address. */
export const overlaps = (a: Cidr, b: Cidr): boolean => a.v6 === b.v6 && a.start <= b.end && b.start <= a.end;

/**
 * How a range relates to another one: the same range, inside it, holding it and more, or apart. Two CIDR ranges never
 * overlap partly: when they share an address, one holds the other.
 */
export type Relation = "same" | "inside" | "contains" | "apart";

export function relation(range: Cidr, other: Cidr): Relation {
  if (!overlaps(range, other)) return "apart";
  if (range.start === other.start && range.end === other.end) return "same";
  return contains(other, range) ? "inside" : "contains";
}

/** How many addresses a range holds. */
export const sizeOf = (c: Cidr): bigint => c.end - c.start + 1n;

/** Every address of `range` is in at least one of `ranges` (their union, not one of them alone). */
export function coveredBy(range: Cidr, ranges: Cidr[]): boolean {
  const parts = ranges
    .filter((r) => overlaps(r, range))
    // biome-ignore lint/complexity/useMathMinMax: bigints, which Math.min and Math.max don't take
    .map((r) => [r.start < range.start ? range.start : r.start, r.end > range.end ? range.end : r.end] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  let next = range.start;
  for (const [start, end] of parts) {
    if (start > next) return false;
    if (end >= next) next = end + 1n;
    if (next > range.end) return true;
  }
  return next > range.end;
}

/**
 * The smallest list of CIDR ranges that holds exactly the addresses from `first` to `last` of one family, for people
 * who paste a range written as two addresses ("203.0.113.10-203.0.113.20").
 */
export function rangeToCidrs(first: bigint, last: bigint, v6: boolean): Cidr[] {
  const width = v6 ? WIDTH.v6 : WIDTH.v4;
  const out: Cidr[] = [];
  let start = first;
  while (start <= last) {
    // The largest block that starts here (aligned) and doesn't pass the end.
    let bits = width;
    while (bits > 0) {
      const size = 1n << BigInt(width - bits + 1);
      if (start % size !== 0n || start + size - 1n > last) break;
      bits--;
    }
    const end = start + (1n << BigInt(width - bits)) - 1n;
    out.push({ v6, start, end, bits });
    start = end + 1n;
  }
  return out;
}

/**
 * Addresses, CIDR ranges and "first-last" ranges in a line of text, as people paste them from a vendor's page or a
 * spreadsheet: separated by spaces, commas, semicolons or tabs. What isn't an address is returned as `rest`, in order.
 */
export function addressesIn(text: string): { ranges: ParsedCidr[]; rest: string[] } {
  const ranges: ParsedCidr[] = [];
  const rest: string[] = [];
  for (const token of text.split(/[\s,;]+/).filter(Boolean)) {
    const dash = /^([^-]+)-([^-]+)$/.exec(token);
    const one = parseCidr(token);
    if (one) ranges.push(one);
    else if (dash) {
      const a = parseAddress(dash[1]);
      const b = parseAddress(dash[2]);
      if (a && b && a.v6 === b.v6 && a.n <= b.n) ranges.push(...rangeToCidrs(a.n, b.n, a.v6).map((c) => ({ ...c, text: formatCidr(c), hostBits: false })));
      else rest.push(token);
    } else rest.push(token);
  }
  return { ranges, rest };
}

// Sets of addresses: what network ACLs and routes leave of the ranges a rule names. Each set is held as sorted,
// separate intervals per family and handed back as the fewest CIDR ranges.

type Interval = [bigint, bigint];

function intervals(ranges: Cidr[], v6: boolean): Interval[] {
  const parts = ranges
    .filter((r) => r.v6 === v6)
    .map((r): Interval => [r.start, r.end])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const out: Interval[] = [];
  for (const [s, e] of parts) {
    const last = out[out.length - 1];
    if (last && s <= last[1] + 1n) {
      if (e > last[1]) last[1] = e;
    } else out.push([s, e]);
  }
  return out;
}

const toCidrs = (parts: Interval[], v6: boolean): Cidr[] => parts.flatMap(([s, e]) => rangeToCidrs(s, e, v6));

function eachFamily(f: (v6: boolean) => Interval[]): Cidr[] {
  return [...toCidrs(f(false), false), ...toCidrs(f(true), true)];
}

/** Every address in any of the ranges, as the fewest CIDR ranges. */
export const union = (ranges: Cidr[]): Cidr[] => eachFamily((v6) => intervals(ranges, v6));

/** The addresses in both sets. */
export function intersect(a: Cidr[], b: Cidr[]): Cidr[] {
  return eachFamily((v6) => {
    const x = intervals(a, v6);
    const y = intervals(b, v6);
    const out: Interval[] = [];
    let i = 0;
    let j = 0;
    while (i < x.length && j < y.length) {
      // biome-ignore lint/complexity/useMathMinMax: bigints, which Math.min and Math.max don't take
      const s = x[i][0] > y[j][0] ? x[i][0] : y[j][0];
      // biome-ignore lint/complexity/useMathMinMax: bigints, which Math.min and Math.max don't take
      const e = x[i][1] < y[j][1] ? x[i][1] : y[j][1];
      if (s <= e) out.push([s, e]);
      if (x[i][1] < y[j][1]) i++;
      else j++;
    }
    return out;
  });
}

/** The addresses of `a` that aren't in `b`. */
export function subtract(a: Cidr[], b: Cidr[]): Cidr[] {
  return eachFamily((v6) => {
    const cut = intervals(b, v6);
    const out: Interval[] = [];
    for (const [s0, e] of intervals(a, v6)) {
      let s = s0;
      for (const [cs, ce] of cut) {
        if (ce < s || cs > e) continue;
        if (cs > s) out.push([s, cs - 1n]);
        s = ce + 1n;
        if (s > e) break;
      }
      if (s <= e) out.push([s, e]);
    }
    return out;
  });
}
