// A compact index of what an account's scanned images hold: which package is in
// which image, and which vulnerability is in which package of which image. The
// Images page's lists across every image (vulnerabilities, components) are built
// from it, so the server never has to hold every image's full result in memory:
// on a real registry that was 400 results of a thousand packages each.
//
// Packages, vulnerabilities and fixed versions are each listed once; what is
// where is flat lists of numbers that point at them. A scan writes the index to
// its account's cache (`imgindex`) when it has scanned its images; the server
// builds one from the stored results when an account has none yet.
//
// The two lists of numbers are millions long on a large registry. In memory they
// are 32-bit arrays, and the cache stores them packed (base64 of those bytes):
// as JSON numbers, reading an index back took a second or more of parsing for
// every few thousand images, and held twice the memory. An index stored the old
// way (format 1) is still read, and so is one from before vulnerabilities said how
// likely they are to be exploited (format 2), which says nothing of it until its
// account's next scan writes a new one.

import { endianness } from "node:os";
import type { ImageScan, VulnSeverity } from "../shared/images.ts";
import type { ExploitSource } from "../shared/exploitation.ts";

export const INDEX_FORMAT = 3;
/** Formats `readIndex` understands: plain numbers (1), packed (2), and packed with how likely each vulnerability is to be exploited (3). */
const READABLE = [1, 2, INDEX_FORMAT];
/** Numbers per entry of `has` and of `hits`. */
export const HAS_WIDTH = 3;
export const HIT_WIDTH = 5;

export interface IndexedVuln {
  id: string;
  severity: VulnSeverity;
  cvss: number | null;
  kev: boolean;
  title: string;
  url: string | null;
  /** FIRST's EPSS and its percentile, and the public exploit collections that name it; each absent when not known. */
  epss?: number;
  percentile?: number;
  exploits?: ExploitSource[];
}

export interface IndexedPackage {
  name: string;
  version: string;
  type: string;
  layer: "os" | "app";
  licenses: string[];
}

export interface ImageIndex {
  format: number;
  /** Each image's cache key; the arrays below name an image by its place here. */
  keys: string[];
  /** Each image's layers, bottom first: an image built on another starts with that one's layers. */
  layers: string[][];
  vulns: IndexedVuln[];
  packages: IndexedPackage[];
  /** Fixed versions, each once; place 0 is "no fix". */
  fixes: string[];
  /** Three numbers per package in an image: the image, the package, and 1 when the base image brought it. */
  has: Uint32Array;
  /** Five numbers per vulnerability in a package of an image: the image, the package, the vulnerability, its fix, and 1 for the base image. */
  hits: Uint32Array;
}

/** An index as the cache holds it: its two lists of numbers packed (format 2), or as plain numbers (format 1). */
export interface StoredIndex extends Omit<ImageIndex, "has" | "hits"> {
  has: string | number[];
  hits: string | number[];
}

const LITTLE = endianness() === "LE";

function pack(list: Uint32Array): string {
  const bytes = Buffer.from(list.buffer, list.byteOffset, list.byteLength);
  // Stored little-endian whatever the machine, so a data folder moves between machines.
  return (LITTLE ? bytes : Buffer.from(bytes).swap32()).toString("base64");
}

function unpack(stored: string | number[]): Uint32Array | null {
  if (Array.isArray(stored)) return Uint32Array.from(stored);
  if (typeof stored !== "string") return null;
  const bytes = Buffer.from(stored, "base64");
  if (bytes.byteLength % 4) return null;
  if (!LITTLE) bytes.swap32();
  const out = new Uint32Array(bytes.byteLength / 4);
  new Uint8Array(out.buffer).set(bytes);
  return out;
}

/** An index as it is written to the cache. */
export const packIndex = (index: ImageIndex): StoredIndex => ({ ...index, has: pack(index.has), hits: pack(index.hits) });

/**
 * An index read back from the cache; null for none, for a format this version doesn't know, and for one whose numbers
 * point outside its own lists (a damaged entry is made again rather than trusted).
 */
export function readIndex(stored: StoredIndex | null | undefined): ImageIndex | null {
  if (!stored || !READABLE.includes(stored.format)) return null;
  const { keys, layers, vulns, packages, fixes } = stored;
  if (![keys, vulns, packages, fixes].every(Array.isArray)) return null;
  const has = unpack(stored.has);
  const hits = unpack(stored.hits);
  if (!has || !hits || has.length % HAS_WIDTH || hits.length % HIT_WIDTH) return null;
  for (let n = 0; n < has.length; n += HAS_WIDTH) if (has[n] >= keys.length || has[n + 1] >= packages.length) return null;
  for (let n = 0; n < hits.length; n += HIT_WIDTH)
    if (hits[n] >= keys.length || hits[n + 1] >= packages.length || hits[n + 2] >= vulns.length || hits[n + 3] >= fixes.length) return null;
  return { format: stored.format, keys, layers: Array.isArray(layers) ? layers : [], vulns, packages, fixes, has, hits };
}

/**
 * The entries of one of an index's lists, grouped by one of their numbers (every entry of a package, of a
 * vulnerability): group g's entries start at `at[start[g]] … at[start[g + 1] - 1]` in the list, in the order listed.
 * Two passes over the list and two arrays, so a list is gone through by group without a lookup per entry.
 */
export interface Groups {
  start: Uint32Array;
  at: Uint32Array;
}

export function groupsOf(list: Uint32Array, width: number, field: number, groups: number): Groups {
  const start = new Uint32Array(groups + 1);
  for (let n = field; n < list.length; n += width) start[list[n] + 1]++;
  for (let g = 0; g < groups; g++) start[g + 1] += start[g];
  const next = start.slice(0, groups);
  const at = new Uint32Array(list.length / width);
  for (let n = 0; n < list.length; n += width) at[next[list[n + field]]++] = n;
  return { start, at };
}

/** Builds an index one image at a time, so only one full result is in memory at once. */
export class IndexBuilder {
  readonly #keys: string[] = [];
  readonly #layers: string[][] = [];
  readonly #vulns: IndexedVuln[] = [];
  readonly #vulnAt = new Map<string, number>();
  readonly #packages: IndexedPackage[] = [];
  readonly #packageAt = new Map<string, number>();
  readonly #fixes: string[] = [""];
  readonly #fixAt = new Map<string, number>([["", 0]]);
  readonly #has: number[] = [];
  readonly #hits: number[] = [];

  #package(p: { name: string; version: string; type: string; layer: "os" | "app"; licenses?: string[] }): number {
    const key = `${p.type}|${p.name}|${p.version}`;
    let at = this.#packageAt.get(key);
    if (at === undefined) {
      at = this.#packages.push({ name: p.name, version: p.version, type: p.type, layer: p.layer, licenses: p.licenses ?? [] }) - 1;
      this.#packageAt.set(key, at);
    } else if (p.licenses?.length && !this.#packages[at].licenses.length) this.#packages[at].licenses = p.licenses;
    return at;
  }

  add(key: string, scan: ImageScan): void {
    const image = this.#keys.push(key) - 1;
    this.#layers.push(scan.layers ?? []);
    const seen = new Set<number>();
    for (const p of scan.packages) {
      const at = this.#package(p);
      // A package found twice in one image (two lock files) is in it once.
      if (seen.has(at)) continue;
      seen.add(at);
      this.#has.push(image, at, p.base ? 1 : 0);
    }
    for (const v of scan.vulns) {
      const pkg = this.#package({ name: v.pkg, version: v.version, type: v.type, layer: v.layer });
      if (!seen.has(pkg)) {
        seen.add(pkg);
        this.#has.push(image, pkg, v.base ? 1 : 0);
      }
      let vuln = this.#vulnAt.get(v.id);
      if (vuln === undefined) {
        const row: IndexedVuln = { id: v.id, severity: v.severity, cvss: v.cvss, kev: v.kev, title: v.title, url: v.url };
        if (v.epss != null) row.epss = v.epss;
        if (v.percentile != null) row.percentile = v.percentile;
        if (v.exploits?.length) row.exploits = [...v.exploits];
        vuln = this.#vulns.push(row) - 1;
        this.#vulnAt.set(v.id, vuln);
      } else {
        // One vulnerability is said the same of in every image a scan refreshed; results from different days take the most known.
        const row = this.#vulns[vuln];
        if (v.kev) row.kev = true;
        if (v.epss != null && (row.epss === undefined || v.epss > row.epss)) {
          row.epss = v.epss;
          if (v.percentile != null) row.percentile = v.percentile;
        }
        if (v.exploits?.length && v.exploits.some((s) => !row.exploits?.includes(s)))
          row.exploits = [...new Set([...(row.exploits ?? []), ...v.exploits])].sort();
      }
      const fixed = v.fixedIn ?? "";
      let fix = this.#fixAt.get(fixed);
      if (fix === undefined) {
        fix = this.#fixes.push(fixed) - 1;
        this.#fixAt.set(fixed, fix);
      }
      this.#hits.push(image, pkg, vuln, fix, v.base ? 1 : 0);
    }
  }

  done(): ImageIndex {
    return {
      format: INDEX_FORMAT,
      keys: this.#keys,
      layers: this.#layers,
      vulns: this.#vulns,
      packages: this.#packages,
      fixes: this.#fixes,
      has: Uint32Array.from(this.#has),
      hits: Uint32Array.from(this.#hits),
    };
  }
}
