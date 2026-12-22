// Attack paths: where a way into one thing, the route to it and what the thing
// runs as add up to more than each finding says alone. A path is who can send a
// request (the internet, Cloudflare, a tag of the known addresses), the route it
// takes (src/shared/reach.ts), a thing on that route with a way in (a foothold:
// a vulnerability attackers exploit, a critical one with a fix, remote
// administration or a database open, an API anyone can call, a stored credential,
// metadata without a token), the identity the thing runs as, and what that
// identity can do: administrator access, giving itself more, or reading secrets
// and data.
//
// A path is worked out when it is read, from the latest scans and current triage
// (src/server/attack-paths.ts): it is never stored and never changes a finding's
// severity. What an identity can do is stored with the thing it runs (a resource
// row's `identity`), as conclusions: never a policy. Portable, so the server and
// the web share the shapes, the rating and the words.

import type { Confidence, ScanMeta } from "./api.ts";
import type { ProviderId } from "./providers.ts";
import type { Severity } from "./severity.ts";
import { byEpss, byLikely, type MaybeExploitation, type PublicExploit } from "./exploitation.ts";

/** Kinds of data an identity can reach: what someone acting as it gets. */
export type DataKind = "secrets" | "parameters" | "keys" | "tables" | "databases" | "objects" | "objects-write";
/** In the order they matter to an attacker: secrets first, since they open the rest. */
export const DATA_KINDS: DataKind[] = ["secrets", "parameters", "keys", "tables", "databases", "objects", "objects-write"];

/** What an identity can do with each kind, in words: for every one, and for the ones named. */
export const DATA_TEXT: Record<DataKind, { all: string; some: string }> = {
  secrets: { all: "read every secret", some: "read the secrets" },
  parameters: { all: "read every stored parameter", some: "read the parameters" },
  keys: { all: "decrypt with every key", some: "decrypt with the keys" },
  tables: { all: "read every table", some: "read the tables" },
  databases: { all: "sign in to every database that lets identities in", some: "sign in as the database users" },
  objects: { all: "read every bucket", some: "read the buckets" },
  "objects-write": { all: "change every bucket", some: "change the buckets" },
};

/** Names kept for one kind of data; the rest are counted. */
export const MOST_DATA_NAMES = 8;

/** One kind of data an identity reaches: every one of them, or the ones its policies name. */
export interface DataReach {
  kind: DataKind;
  all: boolean;
  /** The names (a secret's, a bucket's, a table's), when not every one; patterns stay as policies write them ("prod/*"). */
  names: string[];
  /** Names past the ones kept. */
  more: number;
}

/**
 * What the identity a thing runs as can do, once every limit on it is applied (a Deny, a permission boundary, the
 * organization's policies): conclusions only, never a policy's text.
 */
export interface IdentityReach {
  /** In its platform's words: "IAM role". */
  kind: string;
  name: string;
  /** It can do anything, or grant itself anything. */
  admin: boolean;
  /** It can give itself, or an identity it controls, more access. */
  escalates: boolean;
  /** What takes some of its access away, when something does: "its permission boundary app-boundary". */
  limit: string | null;
  data: DataReach[];
}

/** How much an identity gives whoever acts as it: 3 everything, 2 every one of some kind of data, 1 some data, 0 none known. */
export const identityLevel = (i: IdentityReach | null | undefined): 0 | 1 | 2 | 3 =>
  !i ? 0 : i.admin || i.escalates ? 3 : i.data.some((d) => d.all) ? 2 : i.data.length ? 1 : 0;

/** "a", "a and b", "a, b and 3 more". */
export const listed = (xs: string[], most = 3, more = 0): string => {
  const extra = Math.max(0, xs.length - most) + more;
  const shown = xs.slice(0, most);
  if (!extra) return shown.length <= 1 ? (shown[0] ?? "") : `${shown.slice(0, -1).join(", ")} and ${shown.at(-1)}`;
  return `${shown.join(", ")} and ${extra} more`;
};

/** "read every secret", "read the buckets reports and logs". */
export const dataText = (d: DataReach): string => (d.all ? DATA_TEXT[d.kind].all : `${DATA_TEXT[d.kind].some} ${listed(d.names, 3, d.more)}`);

/** One thing an identity lets an attacker do, worst first. */
export interface Impact {
  kind: "admin" | "escalate" | DataKind;
  text: string;
  /** Every one of its kind. */
  all: boolean;
}

/** What acting as an identity gives, worst first: administrator access, more access, then data, every one before some. */
export function impactsOf(i: IdentityReach | null | undefined): Impact[] {
  if (!i) return [];
  if (i.admin) return [{ kind: "admin", text: "Administrator access", all: true }];
  const out: Impact[] = i.escalates ? [{ kind: "escalate", text: "Can give itself more access", all: true }] : [];
  const data = [...i.data].sort((a, b) => Number(b.all) - Number(a.all) || DATA_KINDS.indexOf(a.kind) - DATA_KINDS.indexOf(b.kind));
  for (const d of data) out.push({ kind: d.kind, text: `Can ${dataText(d)}`, all: d.all });
  return out;
}

/** What an identity can do, in a clause: "has administrator access", "can read every secret and decrypt with every key". */
export function identityText(i: IdentityReach): string {
  if (i.admin) return "has administrator access";
  const data = impactsOf(i).filter((x) => x.kind !== "escalate");
  const can = [...(i.escalates ? ["give itself more access"] : []), ...data.map((x) => x.text.replace(/^Can /, ""))];
  return can.length ? `can ${listed(can, 3)}` : "reaches none of the data Keelson looks for";
}

/** A way into a thing, by what kind of finding opens it. */
export type FootholdKind = "exploited" | "vulnerable" | "remote" | "api" | "credential" | "metadata";

/**
 * The checks whose findings are a way in, on every platform. A check here must exist (test/attack-paths.test.ts); a new
 * platform's check of one of these kinds joins by its ID alone.
 */
export const FOOTHOLD_CHECKS: Record<string, FootholdKind> = {
  // A vulnerability attackers are exploiting, in an image a workload runs or on an instance.
  "AIM-001": "exploited",
  "LIM-001": "exploited",
  "GCM-001": "exploited",
  "GLM-001": "exploited",
  "AEC-016": "exploited",
  // Critical or high vulnerabilities with a fix; Sonar's, from what Shodan saw on an address.
  "AIM-002": "vulnerable",
  "LIM-002": "vulnerable",
  "GCM-002": "vulnerable",
  "GLM-002": "vulnerable",
  "AEC-017": "vulnerable",
  "NSV-003": "vulnerable",
  // Remote administration or a database its rules open to the internet, and what Shodan saw open.
  "ANW-001": "remote",
  "ANW-002": "remote",
  "ANW-003": "remote",
  "LNW-001": "remote",
  "LNW-002": "remote",
  "LNW-003": "remote",
  "NSV-001": "remote",
  "NSV-002": "remote",
  // An API route anyone can call without signing in, in front of what it calls.
  "AAG-001": "api",
  // A credential stored where whoever gets in reads it.
  "AEC-008": "credential",
  "AEC-010": "credential",
  "AEC-014": "credential",
  "ACN-005": "credential",
  "AEK-005": "credential",
  "AIM-004": "credential",
  "LIM-004": "credential",
  "GCM-004": "credential",
  "GLM-004": "credential",
  "LEC-004": "credential",
  "LCN-002": "credential",
  "GCC-001": "credential",
  "GCW-001": "credential",
  // Instance metadata without a token: a request the server can be made to send gets its role's credentials.
  "AEC-001": "metadata",
};

/** Each kind of way in, in words: a short label, and a clause for a path's title. */
export const FOOTHOLD_TEXT: Record<FootholdKind, { short: string; phrase: string }> = {
  exploited: { short: "Exploited vulnerability", phrase: "runs software with a vulnerability attackers are exploiting" },
  vulnerable: { short: "Vulnerability with a fix", phrase: "runs software with critical or high vulnerabilities that have a fix" },
  remote: { short: "Remote administration or a database open", phrase: "has remote administration or a database open" },
  api: { short: "API anyone can call", phrase: "is called by an API anyone can call without signing in" },
  credential: { short: "Stored credential", phrase: "holds a stored credential" },
  metadata: { short: "Metadata without a token", phrase: "hands its role's credentials to any request it can be made to send" },
};

/** Every kind of way in, in FOOTHOLD_TEXT's order: the values of the SQL data's checks.way_in. */
export const FOOTHOLD_KINDS = Object.keys(FOOTHOLD_TEXT) as FootholdKind[];

/** The order ways in are named in, most direct first. */
const FOOTHOLD_ORDER: FootholdKind[] = ["exploited", "vulnerable", "remote", "api", "metadata", "credential"];

/**
 * A vulnerability a way in is made of, as the scan that found it read it, with how likely it is to be exploited (FIRST's
 * EPSS, and the public exploit collections that name it) when the scan knew.
 */
export interface FootholdVuln extends MaybeExploitation {
  id: string;
  severity: "critical" | "high" | "medium" | "low" | "unknown";
  /** On CISA's list of known exploited vulnerabilities. */
  kev: boolean;
  /** The package it is in, at the version found, and the version that fixes it when there is one. */
  pkg: string;
  version: string;
  fixedIn: string | null;
  /** Its advisory, when the scanner gave one. */
  url: string | null;
}

/** Most vulnerabilities named for one place of a way in; the rest are counted. */
export const FOOTHOLD_VULNS = 5;

/**
 * What a way in is made of, in one place: the vulnerabilities of its kind (known exploited ones, or critical and high
 * ones with a fix) in one image the thing runs, or inside the server itself. The worst few, and how many in all.
 */
export interface FootholdFound {
  /** What they are in: "web:v1.4.2", or the server's ID. */
  name: string;
  /** The image's ID on the Images page, when it is an image. */
  image: string | null;
  /** The view the image's pages need, when the view on screen doesn't hold its account: its entity's ("e:3"). */
  scope: string | null;
  vulns: FootholdVuln[];
  total: number;
}

/** One finding that is a way in, on the thing or on a step in front of it. */
export interface Foothold {
  kind: FootholdKind;
  fingerprint: string;
  checkId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  /** The step it is on, when it isn't the thing itself: the API in front of a function. */
  on: string | null;
  /** Where the finding is and what it says it found, in its own words. */
  resource: string;
  detail: string;
  /**
   * For a way in that is a vulnerability: the worst one of its kind, in what the thing runs, that a public exploit
   * exists for, as the finding's own scan recorded it. Known for every path, since a path's rating reads it.
   */
  exploit?: PublicExploit | null;
  /**
   * The vulnerabilities behind it and where they are, for a way in that is one: joined from the latest scans for the
   * paths a page shows, so absent on a path that was only counted, and empty where no scan kept them one by one.
   */
  found?: FootholdFound[];
}

/** The vulnerabilities of a place that a way in of this kind is about: its known exploited ones, or its critical and high ones with a fix. */
export const footholdCounts = (kind: FootholdKind, v: Pick<FootholdVuln, "kev" | "severity" | "fixedIn">): boolean =>
  kind === "exploited" ? v.kev : kind === "vulnerable" ? !!v.fixedIn && (v.severity === "critical" || v.severity === "high") : false;

/**
 * The worst first: known exploited, then likely to be (a public exploit, or EPSS of 10% or more), then by severity, by
 * EPSS among vulnerabilities of one severity, then by ID.
 */
const VULN_RANK = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
export const byVulnUrgency = (a: FootholdVuln, b: FootholdVuln) =>
  Number(b.kev) - Number(a.kev) || byLikely(a, b) || VULN_RANK[b.severity] - VULN_RANK[a.severity] || byEpss(a, b) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

/** An image's own page, in the view that holds it. */
export const foundImageHref = (at: Pick<FootholdFound, "image" | "scope">): string =>
  `/images/view?id=${encodeURIComponent(at.image ?? "")}${at.scope ? `&scope=${encodeURIComponent(at.scope)}` : ""}`;

/**
 * Where a way in leads in the app: the vulnerabilities of the image it is in, as the Images page lists them, or the
 * image itself for a credential stored in it; the finding for everything else.
 */
export function footholdHref(f: Pick<Foothold, "kind" | "fingerprint" | "found">): string {
  const at = f.found?.find((x) => x.image);
  if (!at?.image) return `/findings/${f.fingerprint}`;
  const within = `image=${encodeURIComponent(at.image)}${at.scope ? `&scope=${encodeURIComponent(at.scope)}` : ""}`;
  if (f.kind === "exploited") return `/images?tab=vulnerabilities&status=exploited&${within}`;
  if (f.kind === "vulnerable") return `/images?tab=vulnerabilities&status=fixable&severity=high&${within}`;
  return foundImageHref(at);
}

/** "CVE-2022-0778 in openssl 1.1.1k, fixed in 1.1.1n". */
export const vulnLine = (v: FootholdVuln): string => `${v.id} in ${v.pkg} ${v.version}${v.fixedIn ? `, fixed in ${v.fixedIn}` : ""}`;

/** What a way in of a kind counts in a place, in words: "2 known exploited vulnerabilities". */
export const foundText = (kind: FootholdKind, total: number): string =>
  `${total} ${kind === "exploited" ? "known exploited" : "critical or high"} ${total === 1 ? "vulnerability" : "vulnerabilities"}${kind === "exploited" ? "" : " with a fix"}`;

/**
 * How sure a way in is: 2 for a vulnerability the scan confirmed that attackers exploit, that is critical, or that a
 * public exploit exists for (a Metasploit module, a nuclei template: using it takes no skill); 1 for everything else (a
 * port anyone reaches still needs a password, a stored credential needs a way in first). A public exploit is a fact
 * about the vulnerability, so it counts; EPSS is a forecast that moves from day to day, so it never does. A
 * vulnerability the scan only thinks is there stays at 1 whatever is known about it, as a known exploited one does.
 */
export const footholdStrength = (f: Pick<Foothold, "kind" | "severity" | "confidence" | "exploit">): 1 | 2 =>
  f.confidence === "confirmed" && (f.kind === "exploited" || (f.kind === "vulnerable" && (f.severity === "critical" || !!f.exploit))) ? 2 : 1;

/** The ways in, the strongest and most direct first. */
export const byStrength = (a: Foothold, b: Foothold) =>
  footholdStrength(b) - footholdStrength(a) || FOOTHOLD_ORDER.indexOf(a.kind) - FOOTHOLD_ORDER.indexOf(b.kind) || a.checkId.localeCompare(b.checkId);

export type AttackRating = Exclude<Severity, "info">;
export const ATTACK_RATINGS: AttackRating[] = ["critical", "high", "medium", "low"];

/**
 * A path's rating, from three parts: who reaches it (2 anyone on the internet, 1 some addresses), how sure the way in is
 * (footholdStrength: a public exploit for a confirmed vulnerability counts there, the one place how likely a
 * vulnerability is to be exploited changes a rating), and what its identity gives (identityLevel, every one of a kind counting as much as everything:
 * every secret is as good as administrator access to most attackers). All three at their highest is critical, one step
 * lower high, two medium, the rest low. It is likely unless a way in the scan confirmed is on it.
 */
export function rateAttack(open: boolean, footholds: Foothold[], identity: IdentityReach | null): { rating: AttackRating; confidence: Confidence } {
  const f = footholds.length ? Math.max(...footholds.map(footholdStrength)) : 0;
  const sum = (open ? 2 : 1) + f + Math.min(2, identityLevel(identity));
  return {
    rating: sum >= 6 ? "critical" : sum === 5 ? "high" : sum === 4 ? "medium" : "low",
    confidence: footholds.some((x) => x.confidence === "confirmed") ? "confirmed" : "likely",
  };
}

/**
 * Whether a thing's ways in make a path worth listing: with an identity that reaches something, or a way in that is
 * sure (footholdStrength). A port open on a server that runs as nothing is its finding, and nothing more.
 */
export const worthAPath = (footholds: Foothold[], identity: IdentityReach | null) =>
  footholds.length > 0 && (identityLevel(identity) > 0 || footholds.some((f) => footholdStrength(f) === 2));

/** Who a path starts from, as the start of its title: "The internet", "Netskope and Head office". */
export const sourcesTitle = (open: boolean, sources: string[]) => (open ? "The internet" : listed(sources, 3) || "Some addresses");

/** As whom someone who gets in acts, in a few words: "a role with administrator access", "a role that can read every secret". */
export function identityPhrase(i: IdentityReach): string {
  if (i.admin) return "a role with administrator access";
  if (i.escalates) return "a role that can give itself more access";
  const top = impactsOf(i)[0];
  return top ? `a role that can ${top.text.replace(/^Can /, "")}` : `the role ${i.name}`;
}

/** Image checks: their vulnerabilities are in an image a workload runs. */
const IMAGE_CHECK = /^(AIM|LIM|GCM|GLM)-/;

/** How a way in reads in a title: an image's vulnerability says it is in the image. */
export const footholdPhrase = (f: Pick<Foothold, "kind" | "checkId">): string =>
  IMAGE_CHECK.test(f.checkId) && (f.kind === "exploited" || f.kind === "vulnerable")
    ? FOOTHOLD_TEXT[f.kind].phrase.replace(/^runs software/, "runs an image")
    : FOOTHOLD_TEXT[f.kind].phrase;

/** A path's title: "The internet can reach web, which runs an image with a vulnerability attackers are exploiting, as a role that can read every secret". */
export function attackTitle(o: { open: boolean; sources: string[]; thing: string; footholds: Foothold[]; identity: IdentityReach | null }): string {
  const best = [...o.footholds].sort(byStrength)[0];
  const which = best ? `, which ${footholdPhrase(best)}` : "";
  const as = o.identity && identityLevel(o.identity) > 0 ? `, as ${identityPhrase(o.identity)}` : "";
  return `${sourcesTitle(o.open, o.sources)} can reach ${o.thing}${which}${as}`;
}

/** A box of a path's chain, from who sends the request to what they get. */
export interface AttackStep {
  role: "source" | "name" | "step" | "thing" | "identity" | "impact";
  name: string;
  /** What it is, or how the step before leads here: "Application load balancer · 443 HTTPS". */
  sub: string | null;
  provider: ProviderId | null;
  /** The ways in on this step, one per kind. */
  footholds: StepFoothold[];
}

/** One kind of way in on a step of a chain: its label, and which of the path's `footholds` it stands for. */
export interface StepFoothold {
  kind: FootholdKind;
  label: string;
  /** Places in the path's `footholds`. */
  of: number[];
}

export interface AttackChain {
  /** The thing's ID on its entity's map: a path per thing, by the way that matters most. */
  key: string;
  rating: AttackRating;
  confidence: Confidence;
  title: string;
  /** Why it is rated so, in a few sentences: the way, the way in, and what the identity gives. */
  why: string;
  entityId: number;
  entity: string;
  accountId: string;
  account: string;
  provider: ProviderId | null;
  thing: { id: string; name: string; kind: string; place: string; link: string | null };
  /** Anyone on the internet can take it. */
  open: boolean;
  /** Who can: the known addresses' labels of its first step. */
  sources: string[];
  /** The way in a few words: "app.example.com → web-alb", "directly, on tcp 22". */
  route: string;
  steps: AttackStep[];
  footholds: Foothold[];
  identity: IdentityReach | null;
  impacts: Impact[];
  /** Every platform its steps are on. */
  platforms: ProviderId[];
}

/** What an attack path's impact is, for the filter. */
export type ImpactFilter = "admin" | "data" | "host";
export const IMPACT_FILTER_TEXT: Record<ImpactFilter, string> = {
  admin: "Administrator access or more access",
  data: "Secrets or data",
  host: "Only the thing itself",
};
export const impactOf = (p: Pick<AttackChain, "identity">): ImpactFilter => {
  const level = identityLevel(p.identity);
  return level === 3 ? "admin" : level > 0 ? "data" : "host";
};

/** GET /api/attack-paths: the paths into what the accounts in view hold, worst first, fifty at a time. */
export interface AttackPathsResponse {
  scan: ScanMeta | null;
  paths: AttackChain[];
  /** Paths that match the filters. */
  total: number;
  /** Every path in view, whatever the filters. */
  all: number;
  /** Every path in view by rating, whatever the filters. */
  counts: Record<AttackRating, number>;
  /** Every platform a path in view is on, for the filter. */
  platforms: ProviderId[];
  offset: number;
}

/** GET /api/attack-paths/finding and /image: the paths a finding, or an image, is a way in on, in its entity. */
export interface FindingPathsResponse {
  paths: AttackChain[];
}

export const ATTACK_PAGE = 50;
/** Most paths Copy and CSV ask for at once. */
export const ATTACK_EVERY = 5000;
