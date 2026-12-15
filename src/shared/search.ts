// What "search" means everywhere in Keelson, and the shapes of the search across the
// app (the palette in the top bar, GET /api/search).
//
// One rule for every list: what is typed is split into words, and a row matches when
// its text holds every word, in any order and any column. The text a row is found by
// is said here, once per kind of row, and used by both sides: a page filtering its own
// list in the browser, and the server's index for the search across the app. So the
// number the palette gives for "hostnames" is the number of rows the Attack surface
// page shows for the same words.

import type { ProviderId } from "./providers.ts";
import type { Severity } from "./severity.ts";
import type { TriageStatus } from "./triage.ts";
import type {
  CheckRow,
  Finding,
  ProjectRow,
  RegionRow,
  RepoRow,
  ResourceRow,
  SurfaceAddressRow,
  SurfaceDomainRow,
  SurfaceHostRow,
  SurfaceLoadBalancerRow,
  ZoneRow,
} from "./api.ts";
import type { DashboardSummary, SavedQueryDto, SchemaTable } from "./data/api.ts";

/** A search across the app needs this many characters: one letter matches nearly everything, and says nothing. */
export const MIN_SEARCH = 2;
/** What the server reads of a search; anything longer is cut. */
export const MAX_SEARCH = 200;

type Part = string | null | undefined;

/** The words typed, as they are compared. */
export const searchWords = (q: string | null | undefined): string[] => (q || "").toLowerCase().split(/\s+/).filter(Boolean);

/** A row's text as it is searched. */
export const haystack = (parts: Part[]): string => {
  let out = "";
  for (const p of parts) if (p) out += out ? ` ${p}` : p;
  return out.toLowerCase();
};

/** Whether the text holds every word. */
export const holdsWords = (hay: string, words: string[]): boolean => {
  for (const w of words) if (!hay.includes(w)) return false;
  return true;
};

/** The rows whose text holds every word typed. Nothing typed leaves the list as it is (the same array). */
export function searchRows<T>(rows: T[], q: string | null | undefined, text: (row: T) => Part[]): T[] {
  const words = searchWords(q);
  return words.length ? rows.filter((r) => holdsWords(haystack(text(r)), words)) : rows;
}

/** A repository's main languages, as its row lists them. */
const languagesOf = (r: RepoRow) => r.dependencies?.languages.map((l) => l.name) ?? [];

/**
 * The text each kind of row is found by. A finding's triage (owner and note) is separate, because it changes without a
 * scan: `findingTriageText`.
 */
export const SEARCH_TEXT = {
  finding: (f: Pick<Finding, "title" | "resource" | "zone" | "checkId" | "detail" | "account">): Part[] => [
    f.title,
    f.resource,
    f.zone,
    f.checkId,
    f.detail,
    f.account,
  ],
  check: (c: Pick<CheckRow, "id" | "title" | "why">): Part[] => [c.id, c.title, c.why],
  zone: (z: ZoneRow): Part[] => [z.name, z.account],
  project: (p: ProjectRow): Part[] => [p.name, p.account, ...p.domains],
  region: (r: RegionRow): Part[] => [r.name, r.account],
  resource: (r: ResourceRow): Part[] => [r.name, r.id, r.kind, r.exposure, ...r.facts, r.account],
  repo: (r: RepoRow): Part[] => [r.name, r.account, ...languagesOf(r)],
  host: (h: SurfaceHostRow): Part[] => [h.name, h.points, h.servedBy, h.account],
  address: (a: SurfaceAddressRow): Part[] => [a.ip, ...a.hosts, ...(a.shodan?.products ?? []), ...(a.known ?? []), a.account],
  loadBalancer: (b: SurfaceLoadBalancerRow): Part[] => [b.name, b.region, ...b.hosts, b.awsAccount, b.account],
  domain: (d: SurfaceDomainRow): Part[] => [d.name, d.account],
  /** The SQL page's schema: a table by its name, its columns' names, and what they hold. */
  schemaTable: (t: Pick<SchemaTable, "name" | "description" | "columns">): Part[] => [
    t.name,
    t.description,
    ...t.columns.flatMap((c) => [c.name, c.description]),
  ],
  /** Saved queries and dashboards are matched in the browser, from the lists the user sees; never in the server's index. */
  savedQuery: (q: Pick<SavedQueryDto, "title" | "description" | "owner" | "entityName">): Part[] => [q.title, q.description, q.owner, q.entityName],
  dashboard: (d: Pick<DashboardSummary, "title" | "description" | "owner" | "entityName">): Part[] => [d.title, d.description, d.owner, d.entityName],
} as const;

/** The part of a finding's text that its triage holds. */
export const findingTriageText = (t: { owner?: string | null; note?: string | null } | null | undefined): Part[] => [t?.owner, t?.note];

/**
 * How well a name answers the words typed: 3 when it is exactly what was typed, 2 when it starts with it, 1 when a
 * word starts one of its own, 0 when the words are only somewhere in the row. The best answers of a kind come first.
 */
export const matchRank = (name: string, words: string[]): number => matchRankLower(name.toLowerCase(), words);

/** The same for a name already in lowercase: an index keeps its names that way, so a search doesn't lowercase them again. */
export function matchRankLower(n: string, words: string[]): number {
  if (!words.length) return 0;
  const typed = words.join(" ");
  if (n === typed) return 3;
  if (n.startsWith(typed)) return 2;
  for (const w of words) {
    const at = n.indexOf(w);
    if (at === 0 || (at > 0 && !/[a-z0-9]/.test(n[at - 1]))) return 1;
  }
  return 0;
}

/** Where each word typed is in a text, as inclusive [start, end] ranges, for marking what matched. */
export function matchRanges(text: string, words: string[]): [number, number][] {
  const lower = text.toLowerCase();
  const out: [number, number][] = [];
  for (const w of words) {
    const at = lower.indexOf(w);
    if (at >= 0) out.push([at, at + w.length - 1]);
  }
  return out.sort((a, b) => a[0] - b[0]);
}

/** The kinds of thing the search across the app finds, in the order their groups are listed when none answers better. */
export const SEARCH_KINDS = [
  "finding",
  "host",
  "address",
  "resource",
  "repo",
  "zone",
  "project",
  "loadBalancer",
  "domain",
  "region",
  "image",
  "package",
  "vulnerability",
  "imageVulnerability",
  "check",
  "knownAddress",
] as const;
export type SearchKind = (typeof SEARCH_KINDS)[number];

/** What a group is called, and one of its rows ("3 hostnames"). */
export const SEARCH_KIND_INFO: Record<SearchKind, { label: string; noun: [string, string] }> = {
  finding: { label: "Findings", noun: ["finding", "findings"] },
  host: { label: "Hostnames", noun: ["hostname", "hostnames"] },
  address: { label: "Addresses", noun: ["address", "addresses"] },
  resource: { label: "Resources", noun: ["resource", "resources"] },
  repo: { label: "Repositories", noun: ["repository", "repositories"] },
  zone: { label: "Zones", noun: ["zone", "zones"] },
  project: { label: "Projects", noun: ["project", "projects"] },
  loadBalancer: { label: "Load balancers", noun: ["load balancer", "load balancers"] },
  domain: { label: "Domains", noun: ["domain", "domains"] },
  region: { label: "Regions", noun: ["region", "regions"] },
  image: { label: "Images", noun: ["image", "images"] },
  package: { label: "Packages", noun: ["package", "packages"] },
  vulnerability: { label: "Vulnerabilities in dependencies", noun: ["vulnerability", "vulnerabilities"] },
  imageVulnerability: { label: "Vulnerabilities in images", noun: ["vulnerability", "vulnerabilities"] },
  check: { label: "Checks", noun: ["check", "checks"] },
  knownAddress: { label: "Known addresses", noun: ["known address", "known addresses"] },
};

/**
 * The search is asked for in two parts, so what is quick isn't held up by what isn't: "quick" is everything read from
 * the scans themselves (findings, inventory, checks, known addresses); "deep" is what scanners found inside
 * repositories and images (images, packages, vulnerabilities), which is read from disk the first time after a scan.
 */
export const SEARCH_PARTS = ["quick", "deep"] as const;
export type SearchPart = (typeof SEARCH_PARTS)[number];
export const SEARCH_PART_KINDS: Record<SearchPart, SearchKind[]> = {
  quick: ["finding", "host", "address", "resource", "repo", "zone", "project", "loadBalancer", "domain", "region", "check", "knownAddress"],
  deep: ["image", "package", "vulnerability", "imageVulnerability"],
};

/** The page that lists every match of a kind, with the search applied. */
export const SEARCH_MORE: Record<SearchKind, (q: string) => string> = (() => {
  const to =
    (path: string, extra = "") =>
    (q: string) =>
      `${path}?${extra}q=${encodeURIComponent(q)}`;
  return {
    // Every status: the Findings page opens on what is still open, and the search counted them all.
    finding: (q) => `/findings?q=${encodeURIComponent(q)}&status=all`,
    host: to("/surface"),
    address: to("/surface", "view=addresses&"),
    loadBalancer: to("/surface", "view=balancers&"),
    domain: to("/surface", "view=domains&"),
    resource: to("/resources"),
    repo: to("/repositories"),
    zone: to("/zones"),
    project: to("/projects"),
    region: to("/regions"),
    image: to("/images"),
    package: to("/dependencies"),
    vulnerability: to("/dependencies", "tab=vulnerabilities&"),
    imageVulnerability: to("/images", "tab=vulnerabilities&"),
    check: to("/checks"),
    knownAddress: to("/addresses"),
  };
})();

/** One thing found. */
export interface SearchHit {
  /** Unique within its group. */
  key: string;
  title: string;
  /** Where it is, or what it is, in a line. */
  detail: string;
  /** Its page in the app, or the list it is in with a filter that finds it. The view's scope is added by the app. */
  href: string;
  /** The platform it is on, when the group mixes platforms. */
  provider?: ProviderId;
  /** A finding's or a vulnerability's severity. */
  severity?: Severity;
  /** A finding's triage status now. */
  status?: TriageStatus;
}

export interface SearchGroup {
  kind: SearchKind;
  /** Every match of this kind in the view, not only the ones listed. */
  total: number;
  /** The first few, best answers first. */
  hits: SearchHit[];
  /** The page that lists every match, with the search applied (SEARCH_MORE). */
  more: string;
}

export interface SearchResponse {
  /** The search as the server read it. */
  q: string;
  part: SearchPart;
  /** Groups with at least one match, best answers first. */
  groups: SearchGroup[];
}
