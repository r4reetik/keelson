// Reads the address ranges vendors publish about themselves (the catalog is
// src/shared/public-ranges.ts), so known addresses can label a range out of one
// of them with its vendor's name. Each file is fetched with a plain GET from the
// address the vendor's documentation gives, with no credential and nothing about
// whoever runs Keelson, through the default network (ownRequest), like CISA's
// catalog and AWS's own ranges.
//
// What comes back is checked before it is used: every range must parse, none may
// be wider than a /8 (IPv4) or a /16 (IPv6), none may hold a private address, and
// each list must hold at least as many ranges as a whole copy does, so a broken
// download, a vendor's error page or a list that suddenly names a slice of the
// internet never becomes a label. A file that fails keeps its last good copy,
// and is tried again an hour later. Copies are kept in the tool folder, so a
// restart without the network still labels with yesterday's lists, and each is
// read again once a day, with a conditional request where the vendor answers one.

import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ownRequest } from "./net.ts";
import { overlaps, parseCidr, type Cidr } from "../shared/cidr.ts";
import { PRIVATE_RANGES } from "../shared/known-addresses.ts";
import {
  listStatus,
  PUBLIC_LIST_BY_ID,
  PUBLIC_LISTS,
  PUBLIC_SOURCES,
  sourcesOf,
  type PublicFormat,
  type PublicListId,
  type PublicListStatus,
  type PublicSource,
  type PublishedList,
} from "../shared/public-ranges.ts";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const FIRST_READ_MS = 20_000;
const TIMEOUT_MS = 60_000;
const MOST_BYTES = 32 * 1024 * 1024;
const AT_ONCE = 4;
const FILE = "public-ranges.json";
/** Wider than this is never one vendor's own: a list that says so is wrong, and would label a slice of the internet. */
const WIDEST = { v4: 8, v6: 16 } as const;

type Read = Partial<Record<PublicListId, string[]>>;

/** One file as last read whole. */
interface Copy {
  fetchedAt: number;
  /** What the vendor's server said of this copy, to ask whether it changed without downloading it again. */
  etag?: string;
  modified?: string;
  lists: Read;
}

interface Stored {
  version: 1;
  copies: Record<string, Copy>;
}

// --- Reading each vendor's format ------------------------------------------------------------------------------------

type Json = Record<string, unknown>;
const obj = (x: unknown): Json => (x && typeof x === "object" && !Array.isArray(x) ? (x as Json) : {});
const arr = (x: unknown): unknown[] => (Array.isArray(x) ? x : []);
const str = (x: unknown): string[] => (typeof x === "string" ? [x] : []);
const strs = (x: unknown): string[] => arr(x).flatMap(str);

/** The services of AWS's file each list is: AMAZON is every range, the others the ranges given to one service. */
const AWS_SERVICES: Partial<Record<PublicListId, string>> = {
  aws: "AMAZON",
  cloudfront: "CLOUDFRONT_ORIGIN_FACING",
  "route53-health": "ROUTE53_HEALTHCHECKS",
  "ec2-instance-connect": "EC2_INSTANCE_CONNECT",
};

/** The keys of GitHub's meta each list is. Actions' and Codespaces' are Azure's shared ranges, so they aren't read. */
const GITHUB_KEYS: Partial<Record<PublicListId, string[]>> = {
  github: ["web", "api", "git", "packages", "pages", "importer", "github_enterprise_importer"],
  "github-hooks": ["hooks"],
};

/** Every value of a "range" key, however deep: Zscaler's file groups its ranges by continent and city. */
function ranges(x: unknown, out: string[] = []): string[] {
  if (Array.isArray(x)) for (const v of x) ranges(v, out);
  else if (x && typeof x === "object")
    for (const [k, v] of Object.entries(x as Json)) {
      if (k === "range" && typeof v === "string") out.push(v);
      else ranges(v, out);
    }
  return out;
}

/** The one list a file gives. */
const only = (src: PublicSource, found: string[]): Read => ({ [Object.keys(src.gives)[0]]: found });

const READERS: Record<PublicFormat, (body: string, src: PublicSource) => Read> = {
  aws: (body) => {
    const j = obj(JSON.parse(body));
    const out: Read = {};
    for (const [list, service] of Object.entries(AWS_SERVICES) as [PublicListId, string][])
      out[list] = [
        ...arr(j.prefixes)
          .map(obj)
          .filter((p) => p.service === service)
          .flatMap((p) => str(p.ip_prefix)),
        ...arr(j.ipv6_prefixes)
          .map(obj)
          .filter((p) => p.service === service)
          .flatMap((p) => str(p.ipv6_prefix)),
      ];
    return out;
  },
  // Google's format, which Bing, OpenAI and Apple use for their crawlers too.
  google: (body, src) =>
    only(
      src,
      arr(obj(JSON.parse(body)).prefixes)
        .map(obj)
        .flatMap((p) => [...str(p.ipv4Prefix), ...str(p.ipv6Prefix)]),
    ),
  oracle: (body, src) =>
    only(
      src,
      arr(obj(JSON.parse(body)).regions)
        .map(obj)
        .flatMap((r) => [...arr(r.cidrs), ...arr(r.ipv6_cidrs)].map(obj).flatMap((c) => str(c.cidr))),
    ),
  // DigitalOcean's and Linode's geolocation feeds: a range, then where it is.
  csv: (body, src) =>
    only(
      src,
      body
        .split(/\r?\n/)
        .filter((l) => l.trim() && !l.startsWith("#"))
        .map((l) => l.split(",")[0].trim()),
    ),
  fastly: (body, src) => {
    const j = obj(JSON.parse(body));
    return only(src, [...strs(j.addresses), ...strs(j.ipv6_addresses)]);
  },
  github: (body) => {
    const j = obj(JSON.parse(body));
    const out: Read = {};
    for (const [list, keys] of Object.entries(GITHUB_KEYS) as [PublicListId, string[]][]) out[list] = keys.flatMap((k) => strs(j[k]));
    return out;
  },
  atlassian: (body, src) =>
    only(
      src,
      arr(obj(JSON.parse(body)).items)
        .map(obj)
        .flatMap((i) => str(i.cidr)),
    ),
  okta: (body, src) =>
    only(
      src,
      Object.values(obj(JSON.parse(body))).flatMap((cell) => strs(obj(cell).ip_ranges)),
    ),
  // Only the cloud enforcement nodes' ranges: the file's "svpnIPs" are single addresses of another service.
  zscaler: (body, src) => only(src, ranges(Object.entries(obj(JSON.parse(body))).filter(([k]) => k !== "svpnIPs"))),
  // A documentation page: NewEdge's ranges are the CIDR cells of the first table in the page's content. A later table
  // (AI Red Team's addresses) is another product's, and the page's own search data repeats every range again.
  netskope: (body, src) => {
    const content = body.slice(Math.max(0, body.indexOf('class="page-title"')));
    const table = /<table[\s\S]*?<\/table>/i.exec(content)?.[0] ?? "";
    return only(
      src,
      [...table.matchAll(/<td[^>]*>\s*([0-9a-fA-F.:]+\/\d{1,3})\s*<\/td>/gi)].map((m) => m[1]),
    );
  },
  microsoft365: (body, src) =>
    only(
      src,
      arr(JSON.parse(body))
        .map(obj)
        .flatMap((e) => strs(e.ips)),
    ),
  // What reaches the customer: synthetic tests and webhooks. The other keys are where the customer sends data to.
  datadog: (body, src) => {
    const j = obj(JSON.parse(body));
    return only(
      src,
      ["synthetics", "webhooks"].flatMap((k) => [...strs(obj(j[k]).prefixes_ipv4), ...strs(obj(j[k]).prefixes_ipv6)]),
    );
  },
  stripe: (body, src) => only(src, strs(obj(JSON.parse(body)).WEBHOOKS)),
  lines: (body, src) => only(src, body.split(/\s+/).filter(Boolean)),
};

const PRIVATE: Cidr[] = PRIVATE_RANGES.map((c) => parseCidr(c)!);

/** Ranges a vendor's list can be taken at its word for: each canonical, once, none too wide, none private. */
export function validRanges(candidates: string[]): string[] {
  const out = new Set<string>();
  for (const c of candidates) {
    const r = parseCidr(c);
    if (!r || r.bits < (r.v6 ? WIDEST.v6 : WIDEST.v4)) continue;
    if (PRIVATE.some((p) => p.v6 === r.v6 && overlaps(p, r))) continue;
    out.add(r.text);
  }
  return [...out];
}

const hostOf = (src: PublicSource) => new URL(src.url).hostname;

/** The lists one file gives, read and checked; throws, saying what was wrong, when the file isn't a whole copy. */
export function readSource(src: PublicSource, body: string): Read {
  let read: Read;
  try {
    read = READERS[src.format](body, src);
  } catch {
    throw new Error(`${hostOf(src)} sent something other than its list of ranges`);
  }
  const out: Read = {};
  for (const [list, fewest] of Object.entries(src.gives) as [PublicListId, number][]) {
    const found = validRanges(read[list] ?? []);
    if (found.length < fewest)
      throw new Error(`${hostOf(src)} sent ${found.length} usable ranges for ${PUBLIC_LIST_BY_ID[list].label}, fewer than a whole list holds`);
    out[list] = found;
  }
  return out;
}

async function download(src: PublicSource, copy: Copy | undefined, now: number): Promise<Copy> {
  const headers: Record<string, string> = { accept: "application/json, text/csv, text/plain;q=0.9, */*;q=0.5", "user-agent": "Keelson" };
  if (copy?.etag) headers["if-none-match"] = copy.etag;
  if (copy?.modified) headers["if-modified-since"] = copy.modified;
  const res = await ownRequest(src.url, { signal: AbortSignal.timeout(TIMEOUT_MS), headers });
  if (res.status === 304 && copy) return { ...copy, fetchedAt: now };
  if (!res.ok) throw new Error(`${hostOf(src)} answered ${res.status}`);
  if (Number(res.headers.get("content-length")) > MOST_BYTES) throw new Error(`${hostOf(src)} sent more than a list of ranges holds`);
  const body = await res.text();
  if (body.length > MOST_BYTES) throw new Error(`${hostOf(src)} sent more than a list of ranges holds`);
  return { fetchedAt: now, etag: res.headers.get("etag") ?? undefined, modified: res.headers.get("last-modified") ?? undefined, lists: readSource(src, body) };
}

const reason = (e: unknown) => (e instanceof Error ? (e.name === "TimeoutError" ? "it didn't answer in time" : e.message) : String(e));

// --- Keeping them ----------------------------------------------------------------------------------------------------

export interface PublicRangesOptions {
  /** The tool folder, where the copies are kept; null keeps them in memory only. */
  dir: string | null;
  /** Called with every list as it now stands, after the copies are loaded and whenever a list's ranges change. */
  apply: (lists: PublishedList[], status: PublicListStatus[]) => void;
  log?: (message: string) => void;
  now?: () => number;
}

export class PublicRanges {
  readonly #o: PublicRangesOptions;
  readonly #copies = new Map<string, Copy>();
  readonly #tried = new Map<string, number>();
  readonly #errors = new Map<string, string>();
  #round: Promise<void> | null = null;

  constructor(o: PublicRangesOptions) {
    this.#o = o;
  }

  #now = () => this.#o.now?.() ?? Date.now();

  #loaded: Promise<void> | null = null;

  /**
   * The copies kept from before, put to use at once. A missing or unreadable file is no copies. Read once: a second call
   * returns the first one's promise, so Keelson can wait for them before it starts the SQL data's writer, and start()
   * doesn't read them again.
   */
  load(): Promise<void> {
    this.#loaded ??= this.#load();
    return this.#loaded;
  }

  async #load(): Promise<void> {
    if (this.#o.dir) {
      try {
        const stored = JSON.parse(await readFile(join(this.#o.dir, FILE), "utf8")) as Stored;
        for (const src of PUBLIC_SOURCES) {
          const c = stored?.version === 1 ? stored.copies?.[src.id] : undefined;
          // A copy is checked again as it is loaded: the file is Keelson's, but a list must never label more than it says.
          if (c && typeof c.fetchedAt === "number" && c.lists && typeof c.lists === "object") {
            const lists: Read = {};
            for (const id of Object.keys(src.gives) as PublicListId[]) lists[id] = validRanges(strs(c.lists[id]));
            this.#copies.set(src.id, { ...c, lists });
          }
        }
      } catch {
        // No copies yet.
      }
    }
    this.#apply();
  }

  /** The files that should be read now: never read, or read a day ago, and not failed in the last hour. */
  due(now = this.#now()): PublicSource[] {
    return PUBLIC_SOURCES.filter((s) => {
      const copy = this.#copies.get(s.id);
      const tried = this.#tried.get(s.id);
      if (this.#errors.has(s.id) && tried !== undefined && now - tried < HOUR) return false;
      return !copy || now - copy.fetchedAt >= DAY;
    });
  }

  /** Reads every file that is due, a few at a time. A round still running isn't started again. */
  refresh(): Promise<void> {
    this.#round ??= this.#read(this.due()).finally(() => {
      this.#round = null;
    });
    return this.#round;
  }

  async #read(sources: PublicSource[]): Promise<void> {
    if (!sources.length) return;
    let changed = false;
    const queue = [...sources];
    const work = async () => {
      for (let src = queue.shift(); src; src = queue.shift()) {
        const now = this.#now();
        this.#tried.set(src.id, now);
        const before = this.#copies.get(src.id);
        try {
          const copy = await download(src, before, now);
          this.#copies.set(src.id, copy);
          this.#errors.delete(src.id);
          if (!before || JSON.stringify(before.lists) !== JSON.stringify(copy.lists)) changed = true;
        } catch (e) {
          this.#errors.set(src.id, reason(e));
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(AT_ONCE, sources.length) }, work));
    const failed = sources.filter((s) => this.#errors.has(s.id));
    if (failed.length)
      this.#o.log?.(
        `Couldn't read ${failed.length} of the vendors' published address lists (${this.#errors.get(failed[0].id)}${failed.length > 1 ? ", and others" : ""}); the last copies stay in use, and Keelson tries again in an hour.`,
      );
    await this.#save();
    // The dates and errors the page shows change every round; the books are made again only when ranges did.
    this.#apply(changed);
  }

  async #save(): Promise<void> {
    if (!this.#o.dir) return;
    const stored: Stored = { version: 1, copies: Object.fromEntries(this.#copies) };
    try {
      await mkdir(this.#o.dir, { recursive: true, mode: 0o700 });
      const tmp = join(this.#o.dir, `${FILE}.${process.pid}.tmp`);
      await writeFile(tmp, JSON.stringify(stored), { mode: 0o600 });
      await rename(tmp, join(this.#o.dir, FILE));
    } catch (e) {
      this.#o.log?.(`Couldn't keep the vendors' address lists in ${this.#o.dir}: ${reason(e)}`);
    }
  }

  #lastLists: PublishedList[] = [];

  #apply(rangesChanged = true): void {
    if (rangesChanged) this.#lastLists = this.lists();
    this.#o.apply(this.#lastLists, this.status());
  }

  /** Every list, from the copies of its files that have been read. */
  lists(): PublishedList[] {
    return PUBLIC_LISTS.map((l) => {
      const all = new Set<string>();
      for (const s of sourcesOf(l.id)) for (const r of this.#copies.get(s.id)?.lists[l.id] ?? []) all.add(r);
      return { id: l.id, ranges: [...all] };
    }).filter((l) => l.ranges.length);
  }

  status(): PublicListStatus[] {
    return PUBLIC_LISTS.map((l) => {
      const files = sourcesOf(l.id);
      const all = new Set<string>();
      for (const s of files) for (const r of this.#copies.get(s.id)?.lists[l.id] ?? []) all.add(r);
      const read = files.map((s) => this.#copies.get(s.id)?.fetchedAt).filter((t): t is number => t !== undefined);
      const failed = files.find((s) => this.#errors.has(s.id));
      return listStatus(l.id, {
        count: all.size,
        // The oldest file's date, once every file has been read: a list read in part says so through its error.
        updatedAt: read.length === files.length ? new Date(Math.min(...read)).toISOString() : null,
        error: failed ? this.#errors.get(failed.id)! : null,
      });
    });
  }

  /** Loads the copies kept from before, reads what is due shortly after start, then checks every hour. Returns a stop. */
  start(): () => void {
    void this.load();
    const round = () => void this.refresh();
    const first = setTimeout(round, FIRST_READ_MS);
    const every = setInterval(round, HOUR);
    first.unref();
    every.unref();
    return () => {
      clearTimeout(first);
      clearInterval(every);
    };
  }
}
