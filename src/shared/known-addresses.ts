// Known addresses: the address ranges people name, so that wherever Keelson
// reads who a rule or an allowlist lets in (a security group, a firewall rule, a
// database whitelist, a WAF rule), it can say whose addresses those are: "open
// to Netskope, ICICI and the internet". People keep the list on the Known
// addresses page; each entry is an address or a CIDR range with one or more
// tags, for every entity or for one. Keelson knows these labels without a list:
// the internet (0.0.0.0/0, ::/0), the entity's own public addresses (its NAT
// gateways, which its private machines go out through, and whatever else its
// cloud accounts hold, as their latest scans saw them), Cloudflare's published
// ranges, private addresses, the ranges other vendors publish about themselves
// (AWS, Google Cloud, GitHub's webhooks, Zscaler…, src/shared/public-ranges.ts),
// and Unknown for public addresses nobody named.
//
// Scans keep the ranges a rule admits (a finding's `evidence.admits`, rows'
// `admits`), never the labels: labels are joined when a page asks, with the
// list as it is then and only the entries of the finding's own entity, as triage
// is. A label says whose the addresses are, not that they are safe, so it
// changes no finding's severity.

import { addressesIn, contains, coveredBy, formatCidr, overlaps, parseAddress, parseCidr, type Cidr, type ParsedCidr } from "./cidr.ts";
import { isPublicLabel, PUBLIC_LIST_BY_ID, PUBLIC_LISTS, type PublicListStatus, type PublishedList } from "./public-ranges.ts";

/** Cloudflare's published ranges (cloudflare.com/ips), which proxied requests come from. It changes rarely. */
export const CLOUDFLARE_RANGES = [
  "173.245.48.0/20",
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "141.101.64.0/18",
  "108.162.192.0/18",
  "190.93.240.0/20",
  "188.114.96.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "162.158.0.0/15",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
  "2400:cb00::/32",
  "2606:4700::/32",
  "2803:f800::/32",
  "2405:b500::/32",
  "2405:8100::/32",
  "2a06:98c0::/29",
  "2c0f:f248::/32",
];

/** Addresses that can't come from the internet: private, shared (100.64.0.0/10), loopback and link-local. */
export const PRIVATE_RANGES = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "fc00::/7",
  "fe80::/10",
  "::1/128",
];

/** The labels Keelson knows without a list. Tags people give can't take the names in RESERVED. */
export const BUILT_IN = {
  internet: "Internet",
  unknown: "Unknown",
  cloudflare: "Cloudflare",
  private: "Private",
  /** A public address the entity's private machines go out through. */
  nat: "Own NAT gateway",
  /** An address the entity's CI runners connect from. */
  runner: "Own CI runner",
  /** A dedicated address a platform sends the entity's own traffic from (Cloudflare Gateway, Vercel Secure Compute). */
  egress: "Own egress address",
  /** Any other public address the entity's accounts hold. */
  own: "Own address",
  /** Where the entity's own machines or offices were seen, or said, to connect from. */
  network: "Own network",
} as const;

/**
 * What one of the entity's own addresses is for, which names its label. "nat": machines without a public address of
 * their own go out through it, and nothing is reached at it. "egress": the same for traffic a platform sends on the
 * entity's behalf. "runner": a CI runner connects from it. "network": an office or a tunnel's connector does. "address":
 * any other.
 */
export type AddressKind = "nat" | "runner" | "egress" | "address" | "network";
/** The label of each kind, in the order pages name them: what most explains an allowlist's entry first. */
export const OWN_LABELS: Readonly<Record<AddressKind, string>> = {
  nat: BUILT_IN.nat,
  runner: BUILT_IN.runner,
  egress: BUILT_IN.egress,
  address: BUILT_IN.own,
  network: BUILT_IN.network,
};
export const ADDRESS_KINDS = Object.keys(OWN_LABELS) as AddressKind[];
/** Each kind's label in a sentence, after "only" or "open to". */
const OWN_TEXT: Readonly<Record<AddressKind, string>> = {
  nat: "machines behind your own NAT gateways",
  runner: "your own CI runners",
  egress: "your own egress addresses",
  address: "your own public addresses",
  network: "networks your own machines connect from",
};
/** What Keelson labels with each name only it may give, for the message that refuses it as a tag. */
const RESERVED = new Map<string, string>([
  [BUILT_IN.internet.toLowerCase(), "0.0.0.0/0 and ::/0"],
  [BUILT_IN.unknown.toLowerCase(), "public addresses no entry names"],
  [BUILT_IN.nat.toLowerCase(), "the addresses of the entity's NAT gateways"],
  [BUILT_IN.runner.toLowerCase(), "the addresses the entity's CI runners connect from"],
  [BUILT_IN.egress.toLowerCase(), "the dedicated addresses platforms send the entity's traffic from"],
  [BUILT_IN.own.toLowerCase(), "the public addresses the entity's accounts hold"],
  [BUILT_IN.network.toLowerCase(), "the addresses the entity's tunnels and offices connect from"],
]);
const BUILT_IN_ORDER: string[] = [...Object.values(OWN_LABELS), BUILT_IN.cloudflare, BUILT_IN.private, BUILT_IN.unknown, BUILT_IN.internet];
/** How many of the entity's own addresses a range names; the rest are counted. */
export const MAX_HELD = 5;

export const MAX_TAGS = 10;
export const MAX_TAG_LENGTH = 40;
export const MAX_NOTE_LENGTH = 200;
/** How many entries one request may add or change, and how many the list may hold in all. */
export const MAX_BATCH = 5000;
export const MAX_ENTRIES = 20000;

/** One entry of the list, as the page shows it. */
export interface KnownAddressRow {
  id: number;
  /** Canonical: "203.0.113.0/24", "2001:db8::/32", a single address with /32 or /128. */
  cidr: string;
  tags: string[];
  note: string | null;
  /** The entity it applies to; null for every entity. */
  entityId: number | null;
  updatedAt: string;
  updatedBy: string | null;
}

/** A built-in label, for the page: what it is and what it covers. */
export interface BuiltInLabel {
  label: string;
  description: string;
  ranges: string[];
}

export interface KnownAddressesResponse {
  entries: KnownAddressRow[];
  builtIn: BuiltInLabel[];
  /** The lists vendors publish about themselves, each a built-in label, and how each stands. */
  published: PublicListStatus[];
  /** How many of their own addresses the entities this user sees have, by label ("Own NAT gateway"). One may carry several. */
  own: Record<string, number>;
  /** Where this user may add and change entries: for every entity, and the entities they may change entries of. */
  editable: { everyone: boolean; entities: number[] };
}

/** One of an entity's own public addresses, as its accounts' latest scans saw it. */
export interface OwnAddressRow extends HeldAddress {
  entityId: number;
}

/** GET /api/addresses/own: every one in the entities this user sees. */
export interface OwnAddressesResponse {
  addresses: OwnAddressRow[];
}

/** An entry as the page sends it. */
export interface KnownAddressInput {
  cidr: string;
  tags: string[];
  /** Left out to keep the stored note when merging; null or empty to have none. */
  note?: string | null;
  entityId: number | null;
}

export interface KnownAddressesChange {
  list: KnownAddressesResponse;
  /** Entries that didn't exist before, for undo. */
  added: number[];
  /** Entries as they were before the change: the ones changed, or the ones removed. For undo. */
  before: KnownAddressRow[];
  /** Entries the request named that were already as it asked. */
  unchanged: number;
}

/**
 * One of an entity's own public addresses, and what holds it, as an account's latest scan saw it: what makes an
 * allowlist's entry the entity's own. Kept for everything that could be read, whatever else couldn't: it says what is
 * there, never that something isn't. Configuration only, never a secret.
 */
export interface AddressHolder {
  /** An address, or a CIDR range where a platform gives a whole one (GitHub's larger runners, a Cloudflare Gateway location). */
  ip: string;
  /** "NAT gateway egress (nat-…)", "instance web-1 (i-…)", "load balancer web-alb", "Elastic IP nothing uses". */
  what: string;
  region: string;
  kind: AddressKind;
  /**
   * Only seen or said to be where something of the entity's connects from (a GitLab runner, a tunnel's connector, an
   * office), never given to it alone: whoever shares that connection comes from it too. It is named, and still counts as
   * outside. Absent for an address the platform holds for this account.
   */
  seen?: true;
}

/**
 * A machine of a cloud account by every name a CI runner on it could carry, and the public addresses it goes out
 * through: its own, or its NAT gateway's. Kept so a runner another platform only names can be found. One whose way out
 * isn't known is here too, without addresses: it can be the runner a name means as well as any other of that name.
 */
export interface CloudMachine {
  /** Its ID, its name, its hostname. Lowercase. */
  names: string[];
  /** "instance ci-1 (i-…)". */
  what: string;
  region: string;
  ips: string[];
}

/** One of the entity's own addresses, with the account it was read from, as a page names it. */
export interface HeldAddress extends AddressHolder {
  accountId: string;
  /** The account's name as the app shows it. */
  account: string;
}

/** "CI runner build-1", "CI runners build-1, build-2, build-3 and 4 more". */
export function runnersText(names: string[]): string {
  const shown = names.slice(0, 3).join(", ");
  return names.length === 1 ? `CI runner ${shown}` : `CI runners ${shown}${names.length > 3 ? ` and ${names.length - 3} more` : ""}`;
}

/** What an address is, where, and in which account: "203.0.113.7: instance web-1 (i-…), Production (eu-west-1)". */
export const heldText = (h: HeldAddress): string => `${h.ip}: ${h.what}, ${h.account}${h.region ? ` (${h.region})` : ""}`;

/** How an own address is tied to what it is for. */
const OWN_VERB: Readonly<Record<AddressKind, string>> = {
  nat: "holds",
  address: "holds",
  runner: "connects from",
  network: "connects from",
  egress: "goes out through",
};

/** The same in a sentence, without the account: "CI runner build-1 connects from 203.0.113.7". */
export const heldSays = (h: HeldAddress): string =>
  `${h.what[0]?.toUpperCase() ?? ""}${h.what.slice(1)} ${OWN_VERB[h.kind]} ${h.ip}${h.region ? `, in ${h.region}` : ""}`;

/** One range a rule admits, with whose addresses it holds. */
export interface RangeLabels {
  /** As the platform wrote it, canonical. */
  range: string;
  labels: string[];
  /** Every address in it is in an entry or a built-in range; false when part of it is Unknown. */
  whole: boolean;
  /** Every address in it is the entity's own, whatever tags it also has: it lets in nobody from outside. Absent otherwise. */
  own?: true;
  /** Its own labels that only say where the entity was seen connecting from: others may be behind them too. Absent without any. */
  seen?: string[];
  /** The entity's own addresses in it and what holds each, at most MAX_HELD, NAT gateways first. Absent without any. */
  held?: HeldAddress[];
  /** How many more of its own addresses are in it. */
  heldMore?: number;
}

/** Who a rule or allowlist lets in: every label over its ranges, and each range's own. */
export interface AdmitsView {
  labels: string[];
  ranges: RangeLabels[];
}

/** A built-in label, an entry's tag or a filter's value, compared without case. */
const key = (s: string) => s.trim().toLowerCase();

/** What is wrong with a tag, fit to show; null when it can be used. */
export function tagProblem(tag: string): string | null {
  const t = tag.trim();
  if (!t) return "A tag can't be empty.";
  if (t.length > MAX_TAG_LENGTH) return `"${t.slice(0, 20)}…" is longer than ${MAX_TAG_LENGTH} characters.`;
  if (/[,;|]/.test(t)) return `"${t}" has a comma, semicolon or bar, which separate tags. Write it as two tags, or without them.`;
  const labelled = RESERVED.get(key(t));
  if (labelled) return `${t} is built in: Keelson labels ${labelled} with it.`;
  return null;
}

/** Tags trimmed and without repeats, in the spelling already used for each, where one is. */
export function cleanTags(tags: string[], used: string[] = []): string[] {
  const spelling = new Map(used.map((t) => [key(t), t.trim()]));
  const out = new Map<string, string>();
  for (const t of tags) {
    const k = key(t);
    if (k && !out.has(k)) out.set(k, spelling.get(k) ?? t.trim());
  }
  return [...out.values()];
}

/** A label Keelson gives on its own, from no entry: the internet, the entity's own addresses, Cloudflare, private addresses, a vendor's list, Unknown. */
export const isBuiltInLabel = (label: string): boolean => BUILT_IN_ORDER.some((b) => key(b) === key(label)) || isPublicLabel(label);

const OWN_KIND = new Map(ADDRESS_KINDS.map((k) => [OWN_LABELS[k], k]));

/** A label for the entity's own addresses. Whether anyone else can be behind it, a range says (onlyOwn). */
export const isOwnLabel = (label: string): boolean => OWN_KIND.has(label);

/** Whether a label of a range stands for the entity's own machines and nobody else's. */
export const onlyOwn = (r: RangeLabels, label: string): boolean => r.own === true || (isOwnLabel(label) && !r.seen?.includes(label));

/**
 * Labels in the order they read: tags people gave and the vendors' lists, by name, then the entity's own addresses,
 * Cloudflare, private addresses, other addresses and the internet. A name doesn't say whether people or a vendor gave it ("Netskope" is both), so the
 * two share an order, and a label people already use keeps its place when a vendor's list of that name arrives.
 */
export function sortLabels(labels: Iterable<string>): string[] {
  const unique = new Map<string, string>();
  for (const l of labels) if (!unique.has(key(l))) unique.set(key(l), l);
  const rank = (l: string) => {
    const b = BUILT_IN_ORDER.findIndex((x) => key(x) === key(l));
    return b >= 0 ? 1 + b : 0;
  };
  return [...unique.values()].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b, undefined, { sensitivity: "base" }));
}

/** A label in a sentence: "the internet", "other addresses". */
export function labelText(label: string): string {
  const own = OWN_KIND.get(label);
  if (own) return OWN_TEXT[own];
  switch (key(label)) {
    case key(BUILT_IN.internet):
      return "the internet";
    case key(BUILT_IN.unknown):
      return "other addresses";
    case key(BUILT_IN.private):
      return "private addresses";
    default:
      return label;
  }
}

/** "Netskope, ICICI and the internet". */
export function admitsText(labels: string[]): string {
  const words = sortLabels(labels).map(labelText);
  return words.length < 2 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`;
}

/** The labels a filter can choose for findings in view: every label they carry, built-in ones included. */
export const labelsIn = (views: (AdmitsView | null | undefined)[]): string[] => sortLabels(views.flatMap((v) => v?.labels ?? []));

/** The view carries this label. */
export const hasLabel = (view: AdmitsView | null | undefined, label: string): boolean => !!view?.labels.some((l) => key(l) === key(label));

interface Entry {
  range: Cidr;
  tags: string[];
  builtIn: boolean;
  /** One of the entity's own addresses, and what holds it. */
  held?: HeldAddress;
}

/** The vendors' lists, read once and shared by every entity's book: one entry per range, labelled with its list. */
export type PublishedEntries = readonly Entry[];

/** The vendors' lists as entries, ready for every book. A range that isn't one is left out. */
export function publishedEntries(lists: PublishedList[]): PublishedEntries {
  const out: Entry[] = [];
  for (const l of lists) {
    const label = PUBLIC_LIST_BY_ID[l.id]?.label;
    if (!label) continue;
    for (const c of l.ranges) {
      const range = parseCidr(c);
      if (range && range.bits > 0) out.push({ range, tags: [label], builtIn: true });
    }
  }
  return out;
}

/** Each list's label, by the label of the list it sits inside. */
const PARENT_OF = new Map(PUBLIC_LISTS.filter((l) => l.parent).map((l) => [key(l.label), key(PUBLIC_LIST_BY_ID[l.parent!].label)]));

/**
 * The labels the built-in ranges give one range: those of the narrowest that hold it (a GitHub webhooks range inside
 * GitHub's, an Okta address inside AWS's, reads as the narrower), and those of every one inside it. Where a list and
 * the list it sits inside both remain, one is said: the narrower when it holds the whole range, the wider when the range
 * only holds parts of both.
 */
function builtInLabels(r: Cidr, found: Entry[]): string[] {
  let narrowest = -1;
  for (const e of found) if (e.range.bits <= r.bits && e.range.bits > narrowest) narrowest = e.range.bits;
  const held = new Map<string, string>();
  const within = new Map<string, string>();
  for (const e of found) {
    const into = e.range.bits <= r.bits ? (e.range.bits === narrowest ? held : null) : within;
    if (into) for (const t of e.tags) into.set(key(t), t);
  }
  for (const [child, parent] of PARENT_OF) {
    if (held.has(child)) {
      held.delete(parent);
      within.delete(parent);
    } else if (within.has(child) && (within.has(parent) || held.has(parent))) within.delete(child);
  }
  return [...held.values(), ...within.values()];
}

const familyKey = (v6: boolean, bits: number, start: bigint) => `${v6 ? 6 : 4}/${bits}/${start}`;

/**
 * The list an evaluation is labelled with: the entries for every entity plus one entity's own, that entity's own public
 * addresses, and the built-in ranges. Built once per request and entity; looking a range up costs one map lookup per prefix length in the list,
 * and a binary search for the entries inside it.
 */
export class AddressBook {
  readonly #exact = new Map<string, Entry[]>();
  readonly #bits: Record<"4" | "6", number[]> = { "4": [], "6": [] };
  readonly #byStart: Record<"4" | "6", Entry[]> = { "4": [], "6": [] };
  readonly #cache = new Map<string, RangeLabels | null>();
  readonly size: number;

  constructor(entries: { cidr: string; tags: string[] }[], published: PublishedEntries = [], held: readonly HeldAddress[] = []) {
    const all: Entry[] = [
      ...CLOUDFLARE_RANGES.map((c) => ({ range: parseCidr(c)!, tags: [BUILT_IN.cloudflare], builtIn: true })),
      ...PRIVATE_RANGES.map((c) => ({ range: parseCidr(c)!, tags: [BUILT_IN.private], builtIn: true })),
      ...published,
    ];
    const known = held.flatMap((h) => {
      const range = parseCidr(h.ip);
      return range && range.bits > 0 ? [{ range, held: h }] : [];
    });
    const kinds = new Map<string, Set<AddressKind>>();
    for (const k of known) kinds.set(k.range.text, (kinds.get(k.range.text) ?? new Set()).add(k.held.kind));
    // The two plainest labels are left out where something says more of the same address: an instance that is a CI
    // runner is "Own CI runner", and one that runs a tunnel's connector is "Own address".
    const plainer = (kind: AddressKind, all: Set<AddressKind>) =>
      kind === "network" ? all.size > 1 : kind === "address" && [...all].some((x) => x !== "address" && x !== "network");
    for (const k of known) all.push({ ...k, tags: plainer(k.held.kind, kinds.get(k.range.text)!) ? [] : [OWN_LABELS[k.held.kind]], builtIn: true });
    let size = 0;
    for (const e of entries) {
      const range = parseCidr(e.cidr);
      if (!range || range.bits === 0 || !e.tags.length) continue;
      all.push({ range, tags: e.tags, builtIn: false });
      size++;
    }
    this.size = size;
    const bits = { "4": new Set<number>(), "6": new Set<number>() };
    for (const e of all) {
      const fam = e.range.v6 ? "6" : "4";
      const k = familyKey(e.range.v6, e.range.bits, e.range.start);
      this.#exact.set(k, [...(this.#exact.get(k) ?? []), e]);
      bits[fam].add(e.range.bits);
      this.#byStart[fam].push(e);
    }
    for (const fam of ["4", "6"] as const) {
      this.#bits[fam] = [...bits[fam]].sort((a, b) => a - b);
      this.#byStart[fam].sort((a, b) => (a.range.start < b.range.start ? -1 : a.range.start > b.range.start ? 1 : a.range.bits - b.range.bits));
    }
  }

  /** Entries that share an address with the range: the ones that hold it, and the ones inside it. */
  #overlapping(r: Cidr): Entry[] {
    const fam = r.v6 ? "6" : "4";
    const width = r.v6 ? 128 : 32;
    const out: Entry[] = [];
    for (const b of this.#bits[fam]) {
      if (b > r.bits) break;
      const size = 1n << BigInt(width - b);
      out.push(...(this.#exact.get(familyKey(r.v6, b, (r.start / size) * size)) ?? []));
    }
    const list = this.#byStart[fam];
    let lo = 0;
    let hi = list.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (list[mid].range.start < r.start) lo = mid + 1;
      else hi = mid;
    }
    for (let i = lo; i < list.length && list[i].range.start <= r.end; i++) if (list[i].range.bits > r.bits) out.push(list[i]);
    return out;
  }

  /** Whose addresses a range holds; null when it isn't an address or a range. */
  match(text: string): RangeLabels | null {
    const cached = this.#cache.get(text);
    if (cached !== undefined) return cached;
    const r = parseCidr(text);
    const out = r ? this.#label(r) : null;
    this.#cache.set(text, out);
    return out;
  }

  #label(r: ParsedCidr): RangeLabels {
    if (r.bits === 0) return { range: r.text, labels: [BUILT_IN.internet], whole: true };
    const found = this.#overlapping(r);
    const people = found.filter((e) => !e.builtIn);
    const own = found.filter((e) => e.held);
    // What the entity's accounts hold for it alone. Where something was only seen connecting from, others may be too.
    const ours = own.filter((e) => !e.held!.seen).map((e) => e.range);
    const whole = coveredBy(
      r,
      found.map((e) => e.range),
    );
    // A range wholly inside entries people named, or that is the entity's own, reads as theirs alone: "VPN pool", not
    // "VPN pool and private addresses"; "Own NAT gateway", not "Own NAT gateway and AWS".
    const named = coveredBy(r, [...people.map((e) => e.range), ...ours]);
    const labels = [
      ...people.flatMap((e) => e.tags),
      // Said beside a tag too: a tag says what people call the address, this that it is the entity's own.
      ...own.flatMap((e) => e.tags),
      ...(named
        ? []
        : builtInLabels(
            r,
            found.filter((e) => e.builtIn && !e.held),
          )),
      ...(whole ? [] : [BUILT_IN.unknown]),
    ];
    const held = own.flatMap((e) => e.held ?? []).sort((a, b) => ADDRESS_KINDS.indexOf(a.kind) - ADDRESS_KINDS.indexOf(b.kind));
    const sure = new Set(own.flatMap((e) => (e.held!.seen && !coveredBy(e.range, ours) ? [] : e.tags)));
    const seen = [...new Set(own.flatMap((e) => e.tags))].filter((t) => !sure.has(t));
    return {
      range: r.text,
      labels: sortLabels(labels),
      whole,
      ...(ours.length && coveredBy(r, ours) ? { own: true as const } : {}),
      ...(seen.length ? { seen } : {}),
      ...(held.length ? { held: held.slice(0, MAX_HELD) } : {}),
      ...(held.length > MAX_HELD ? { heldMore: held.length - MAX_HELD } : {}),
    };
  }

  /** Who a list of ranges lets in; null when none of them is an address range. */
  admits(ranges: string[] | null | undefined): AdmitsView | null {
    if (!ranges?.length) return null;
    const seen = new Map<string, RangeLabels>();
    for (const text of ranges) {
      const m = this.match(text);
      if (m && !seen.has(m.range)) seen.set(m.range, m);
    }
    if (!seen.size) return null;
    const rows = [...seen.values()];
    return { labels: sortLabels(rows.flatMap((r) => r.labels)), ranges: rows };
  }

  /**
   * The tags of the entries people keep that hold one address, without any built-in label: whose it is in the entity
   * ("Head office"), where a vendor's list would only say whose range it is. A tag people gave that shares a vendor's
   * name ("Netskope", for dedicated egress addresses) is still theirs.
   */
  ownTagsOf(address: string): string[] {
    const a = parseAddress(address);
    if (!a) return [];
    const r = { v6: a.v6, start: a.n, end: a.n, bits: a.v6 ? 128 : 32 };
    const tags = new Map<string, string>();
    for (const e of this.#overlapping(r)) if (!e.builtIn) for (const t of e.tags) tags.set(key(t), t);
    return sortLabels(tags.values());
  }

  /** The labels of the entries that hold one address, built-in ones included ("Cloudflare", "AWS"). Empty for an address nobody named. */
  tagsOf(address: string): string[] {
    const a = parseAddress(address);
    if (!a) return [];
    const m = this.match(formatCidr({ v6: a.v6, start: a.n, end: a.n, bits: a.v6 ? 128 : 32 }));
    return m ? m.labels.filter((l) => key(l) !== key(BUILT_IN.unknown)) : [];
  }
}

/** The built-in labels, as the page lists them. */
export const BUILT_IN_LABELS: BuiltInLabel[] = [
  { label: BUILT_IN.internet, description: "Every address: 0.0.0.0/0 and ::/0. A rule with either is open to anyone.", ranges: ["0.0.0.0/0", "::/0"] },
  {
    label: BUILT_IN.nat,
    description:
      "The public addresses of the entity's own NAT gateways, from its cloud accounts' latest scans. Machines in its private subnets go out through them; nothing can be reached at them.",
    ranges: [],
  },
  {
    label: BUILT_IN.runner,
    description:
      "Addresses the entity's CI runners connect from: GitHub's larger runners with static addresses, GitLab runners, and self-hosted runners named like one of its cloud machines.",
    ranges: [],
  },
  {
    label: BUILT_IN.egress,
    description:
      "Dedicated addresses a platform sends the entity's own traffic from: people's devices through Cloudflare Gateway, deployments in a Vercel Secure Compute network.",
    ranges: [],
  },
  {
    label: BUILT_IN.own,
    description: "Any other public address the entity's accounts hold: an instance, a load balancer, a managed database, a reserved address.",
    ranges: [],
  },
  {
    label: BUILT_IN.network,
    description:
      "Where the entity's own Cloudflare Tunnel connectors run, and the offices named as Gateway locations. Others may share such a connection, so it still counts as outside.",
    ranges: [],
  },
  { label: BUILT_IN.cloudflare, description: "Cloudflare's published ranges, which proxied requests come from.", ranges: CLOUDFLARE_RANGES },
  { label: BUILT_IN.private, description: "Private, shared, loopback and link-local addresses, which can't come from the internet.", ranges: PRIVATE_RANGES },
  { label: BUILT_IN.unknown, description: "Public addresses that no entry here names.", ranges: [] },
];

/** Every address of `inner` is in `outer`, for the page's "which entry holds this address" search. */
export function holds(outer: string, inner: string): boolean {
  const a = parseCidr(outer);
  const b = parseCidr(inner);
  return !!a && !!b && contains(a, b);
}

/** The two share an address. */
export function sharesAddresses(a: string, b: string): boolean {
  const x = parseCidr(a);
  const y = parseCidr(b);
  return !!x && !!y && overlaps(x, y);
}

// --- Pasting and importing -------------------------------------------------------------------------------------------

/** One entry read from pasted text or a CSV file, before it is saved. */
export interface PastedEntry {
  cidr: string;
  tags: string[];
  note: string | null;
  /** The entity named in an "Applies to" column: null when the line names none, "" for every entity. */
  appliesTo: string | null;
  /** The line it came from, counted from 1. */
  line: number;
  /** It was written with an address inside the range ("203.0.113.7/24"), and was read as the range. */
  hostBits: boolean;
}

export interface PasteProblem {
  line: number;
  text: string;
  problem: string;
}

export interface PasteResult {
  entries: PastedEntry[];
  problems: PasteProblem[];
}

/** What the CSV export's "Applies to" column says for an entry for every entity. */
export const EVERY_ENTITY = "Every entity";

/** One line of CSV: cells split at commas (or tabs, for a spreadsheet's paste) outside quotes. */
export function csvCells(line: string): string[] {
  const sep = line.includes("\t") ? "\t" : ",";
  const cells: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch === '"' && line[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') quoted = false;
      else cell += ch;
    } else if (ch === '"' && !cell.trim()) quoted = true;
    else if (ch === sep) {
      cells.push(cell.trim());
      cell = "";
    } else cell += ch;
  }
  cells.push(cell.trim());
  return cells;
}

const HEADINGS: Record<"address" | "tags" | "note" | "appliesTo", RegExp> = {
  address: /^(address(es)?|cidrs?|ips?|ip address(es)?|ranges?|networks?|prefix(es)?)$/,
  tags: /^(tags?|labels?)$/,
  note: /^(notes?|description|comments?)$/,
  appliesTo: /^(applies to|entity|scope)$/,
};

const splitTags = (cell: string) => cell.split(/[;|]/).map((t) => t.trim());

/**
 * Entries from pasted text or a CSV file. Each line holds one or more addresses, CIDR ranges or "first-last" ranges,
 * separated by spaces, commas or tabs, and may go on with tags (several separated by ";" or "|") and a note:
 * "203.0.113.0/24, ICICI; Bank, allowlisted for payouts". A first line of headings (Address, Tags, Note, Applies to,
 * as the export writes them) names the columns instead. `extraTags` are added to every entry. The same range twice
 * for the same entity is one entry with both lines' tags.
 */
export function parsePaste(text: string, extraTags: string[] = []): PasteResult {
  const problems: PasteProblem[] = [];
  const byKey = new Map<string, PastedEntry>();
  // A spreadsheet's CSV starts with a byte order mark.
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  let columns: Partial<Record<keyof typeof HEADINGS, number>> | null = null;

  const add = (ranges: ParsedCidr[], tags: string[], note: string | null, appliesTo: string | null, line: number, raw: string) => {
    const all = cleanTags([...tags, ...extraTags]);
    const bad = all.map(tagProblem).find(Boolean);
    if (bad) return problems.push({ line, text: raw, problem: bad });
    if (all.length > MAX_TAGS) return problems.push({ line, text: raw, problem: `An entry can have at most ${MAX_TAGS} tags.` });
    if (!all.length) return problems.push({ line, text: raw, problem: "No tag: add one on the line, or under Tags for every line." });
    for (const r of ranges) {
      if (r.bits === 0) {
        problems.push({ line, text: raw, problem: `${r.text} is the whole internet, which Keelson always labels Internet.` });
        continue;
      }
      const k = `${r.text}|${appliesTo ?? ""}`;
      const prev = byKey.get(k);
      if (prev) {
        prev.tags = cleanTags([...prev.tags, ...all]);
        prev.note = prev.note ?? note;
      } else byKey.set(k, { cidr: r.text, tags: all, note, appliesTo, line, hostBits: r.hostBits });
    }
  };

  lines.forEach((raw, i) => {
    const line = i + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) return;
    const cells = csvCells(trimmed);
    // A line of headings: names a column for addresses, and no cell is an address.
    if (!columns && !byKey.size && !problems.length) {
      const named = cells.map((c) => (Object.keys(HEADINGS) as (keyof typeof HEADINGS)[]).find((k) => HEADINGS[k].test(c.toLowerCase())));
      if (named.includes("address") && !cells.some((c) => parseCidr(c))) {
        columns = {};
        named.forEach((k, idx) => {
          if (k && columns![k] === undefined) columns![k] = idx;
        });
        return;
      }
    }
    if (columns) {
      const cell = (k: keyof typeof HEADINGS) => (columns![k] === undefined ? "" : (cells[columns![k]!] ?? ""));
      const { ranges, rest } = addressesIn(cell("address"));
      if (rest.length) return problems.push({ line, text: raw, problem: `${rest[0]} isn't an address or a CIDR range.` });
      if (!ranges.length) return problems.push({ line, text: raw, problem: "No address or CIDR range in the address column." });
      const applies = columns.appliesTo === undefined ? null : cell("appliesTo").toLowerCase() === EVERY_ENTITY.toLowerCase() ? "" : cell("appliesTo");
      return add(ranges, splitTags(cell("tags")).filter(Boolean), cell("note") || null, applies, line, raw);
    }
    // No headings: every cell that holds addresses gives them; the first cell of words is the tags, the next the note.
    const ranges: ParsedCidr[] = [];
    const words: string[] = [];
    for (const c of cells) {
      const found = addressesIn(c);
      ranges.push(...found.ranges);
      if (found.rest.length) words.push(found.ranges.length ? found.rest.join(" ") : c);
    }
    if (!ranges.length) return problems.push({ line, text: raw, problem: "No address or CIDR range on this line." });
    add(ranges, words[0] ? splitTags(words[0]).filter(Boolean) : [], words[1] || null, null, line, raw);
  });
  return { entries: [...byKey.values()], problems };
}

/** The list as CSV rows, in the shape `parsePaste` reads back. */
export function knownAddressesCsv(rows: KnownAddressRow[], entityName: (id: number) => string): string[][] {
  return [
    ["Address", "Tags", "Note", "Applies to", "Updated", "Updated by"],
    ...rows.map((r) => [r.cidr, r.tags.join("; "), r.note ?? "", r.entityId == null ? EVERY_ENTITY : entityName(r.entityId), r.updatedAt, r.updatedBy ?? ""]),
  ];
}
