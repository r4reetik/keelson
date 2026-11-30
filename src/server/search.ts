// The search across the app (GET /api/search, the palette in the top bar): one box
// that finds a finding, a hostname, an address, a resource, a repository, a check,
// an image, a package or a vulnerability in the accounts in view.
//
// It has to answer while someone types, on the largest instance, so nothing is read
// from the database or parsed for a search that a scan already settled. Each
// account's findings and inventory are turned into an index once per scan: every
// row's text in lowercase (the same text its own page filters by, from
// src/shared/search.ts) and the little a result shows. A search walks those
// strings, which takes a few milliseconds for a hundred thousand rows, and steps
// aside for other requests if it ever takes longer. Triage is joined when a search
// is made, since owners, notes and statuses change without a scan.
//
// A search stays inside the view it is asked for: the accounts of the scope, which
// the route resolved among the entities the user may see. Nothing is looked up in
// another entity, and an index never mixes accounts.

import type { Account, Entity, Repo, Scope } from "../store/repo.ts";
import { displayName } from "../store/repo.ts";
import { CHECKS } from "../providers/catalog.ts";
import { PROVIDER_INFO, PROVIDERS, type ProviderId } from "../shared/providers.ts";
import { SEVERITY_WEIGHT, totalScored, type Severity } from "../shared/severity.ts";
import { effectiveStatus } from "../shared/triage.ts";
import { isoDate } from "../shared/time.ts";
import { parseCidr } from "../shared/cidr.ts";
import { holds, sharesAddresses } from "../shared/known-addresses.ts";
import { imageName } from "../shared/images.ts";
import {
  findingTriageText,
  haystack,
  holdsWords,
  matchRankLower,
  SEARCH_KINDS,
  SEARCH_MORE,
  SEARCH_PART_KINDS,
  SEARCH_TEXT,
  searchWords,
  type SearchGroup,
  type SearchHit,
  type SearchKind,
  type SearchPart,
  type SearchResponse,
} from "../shared/search.ts";
import type { ScanSnapshot } from "../shared/api.ts";
import { dependencyNames } from "./sbom.ts";
import { imagePage, imagesView, inSlices, vulnPage } from "./images.ts";

/** Results listed per kind unless the request asks for another number. */
export const SEARCH_SHOWN = 5;
export const SEARCH_SHOWN_MAX = 20;

/** One row of an account, as a search reads it. */
interface Entry {
  /** The row's text, in lowercase. */
  hay: string;
  /** Its name in lowercase, for ranking: an exact name comes before a row that only mentions the words. */
  name: string;
  /** Orders equal answers: a finding's severity, a row's open findings. */
  weight: number;
  hit: SearchHit;
  /** Where it is, for the result's second line; the account's name is added when the view has several. */
  account: string;
  /** A finding's fingerprint, to join its triage. */
  fingerprint?: string;
}

type Indexed = Partial<Record<SearchKind, Entry[]>>;

/** Each account's index, with what it was made from: a new scan, or a new name for the account or its entity, makes it again. */
const indexes = new Map<string, { stamp: string; index: Indexed }>();

const enc = encodeURIComponent;
const capital = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : s);

/** What an account's snapshot lists, by kind: each row's text, name, result and weight. Kinds are told by what the snapshot holds, never by the platform's name. */
function inventory(snap: Partial<ScanSnapshot>, account: Account, entity: Entity | null): Indexed {
  const name = displayName(account);
  const info = PROVIDER_INFO[account.provider];
  // Sonar's rows are named by the entity it watches, as its page names them.
  const outside = entity?.name ?? name;
  const out: Indexed = {};
  const add = (kind: SearchKind, parts: (string | null | undefined)[], title: string, detail: string, href: string, weight: number, owner = name) => {
    (out[kind] ??= []).push({
      hay: haystack(parts),
      name: title.toLowerCase(),
      weight,
      account: owner,
      hit: { key: `${account.id}|${kind}|${href}|${title}`, title, detail, href, provider: account.provider },
    });
  };
  for (const z of snap.zones ?? [])
    add(
      "zone",
      SEARCH_TEXT.zone({ ...z, account: name }),
      z.name,
      `${info.label} ${info.resource} · ${z.planName}`,
      `/zones?q=${enc(z.name)}`,
      totalScored(z.findings),
    );
  for (const p of snap.projects ?? [])
    add(
      "project",
      SEARCH_TEXT.project({ ...p, account: name }),
      p.name,
      `${info.label} ${info.resource}${p.domains.length ? ` · ${p.domains[0]}` : ""}`,
      `/projects?q=${enc(p.name)}`,
      totalScored(p.findings),
    );
  for (const r of snap.regions ?? []) {
    const count = r.resources.reduce((n, x) => n + x.count, 0);
    add(
      "region",
      SEARCH_TEXT.region({ ...r, account: name }),
      r.name,
      `${info.label} ${info.resource} · ${count} ${count === 1 ? "resource" : "resources"}`,
      `/regions?q=${enc(r.name)}`,
      totalScored(r.findings),
    );
  }
  for (const r of snap.resources?.rows ?? [])
    add(
      "resource",
      SEARCH_TEXT.resource({ ...r, account: name }),
      r.name,
      [r.kind, r.id !== r.name ? r.id : null, r.region].filter(Boolean).join(" · "),
      `/resources?q=${enc(r.id)}`,
      totalScored(r.findings) + (r.exposure ? 0.5 : 0),
    );
  for (const r of snap.repos ?? [])
    add(
      "repo",
      SEARCH_TEXT.repo({ ...r, account: name }),
      r.name,
      `${capital(r.archived ? "archived" : r.visibility)} ${info.resource} · ${info.label}`,
      // A repository whose dependencies were read has a page of its own; the others are found in the list.
      r.dependencies ? `/repositories/${enc(account.id)}/${enc(r.name)}` : `/repositories?q=${enc(r.name)}`,
      totalScored(r.findings),
    );
  const s = snap.surface;
  for (const h of s?.hosts ?? [])
    add("host", SEARCH_TEXT.host({ ...h, account: outside }), h.name, h.servedBy, `/surface?q=${enc(h.name)}`, totalScored(h.findings), outside);
  for (const a of s?.addresses ?? [])
    add(
      "address",
      // The tags of the known addresses that hold it are joined when the page is read, so they aren't in the index: a tag is found under Known addresses.
      SEARCH_TEXT.address({ ...a, account: outside }),
      a.ip,
      [a.heldBy ? `Held by ${a.heldBy}` : "Not in a connected account", a.hosts[0]].filter(Boolean).join(" · "),
      `/surface?view=addresses&q=${enc(a.ip)}`,
      totalScored(a.findings),
      outside,
    );
  for (const b of s?.loadBalancers ?? [])
    add(
      "loadBalancer",
      SEARCH_TEXT.loadBalancer({ ...b, account: outside }),
      b.name,
      `${b.internetFacing ? "Internet-facing" : "Internal"} · ${b.awsAccount} · ${b.region}`,
      `/surface?view=balancers&q=${enc(b.name)}`,
      totalScored(b.findings),
      outside,
    );
  for (const d of s?.domains ?? [])
    add(
      "domain",
      SEARCH_TEXT.domain({ ...d, account: outside }),
      d.name,
      d.dns ? `DNS at ${PROVIDER_INFO[d.dns].label}` : "DNS outside connected accounts",
      `/surface?view=domains&q=${enc(d.name)}`,
      totalScored(d.findings),
      outside,
    );
  return out;
}

/** An account's index, made once per scan. Null before its first scan. */
function accountIndex(repo: Repo, account: Account, entity: Entity | null): Indexed | null {
  const latest = repo.scans.latestSummary(account.id);
  if (!latest) return null;
  const stamp = `${latest.id}|${displayName(account)}|${entity?.name ?? ""}`;
  const hit = indexes.get(account.id);
  if (hit?.stamp === stamp) return hit.index;
  const scan = repo.scans.latest(account.id);
  if (!scan) return null;
  const name = displayName(account);
  const index = inventory(scan.snap, account, entity);
  // Triage isn't read here: it is joined when a search is made. The SLA only decides due dates, which a search doesn't show.
  index.finding = repo.findings.forScan(scan.id, repo.settings.get().slaDays).map(
    (f): Entry => ({
      hay: haystack(SEARCH_TEXT.finding({ ...f, account: name })),
      name: f.title.toLowerCase(),
      weight: SEVERITY_WEIGHT[f.severity],
      account: name,
      fingerprint: f.fingerprint,
      hit: {
        key: f.fingerprint,
        title: f.title,
        detail: [f.resource, f.zone && f.zone !== f.resource ? f.zone : null].filter(Boolean).join(" · "),
        href: `/findings/${f.fingerprint}`,
        provider: f.provider,
        severity: f.severity,
      },
    }),
  );
  indexes.set(account.id, { stamp, index });
  // An account that was removed leaves nothing behind.
  const known = new Set(repo.accounts.list().map((a) => a.id));
  for (const id of indexes.keys()) if (!known.has(id)) indexes.delete(id);
  return index;
}

/** The check catalog as a search reads it, made once: it only changes with a release. */
let catalog: (Entry & { provider: ProviderId })[] | null = null;
const checkEntries = () =>
  (catalog ??= CHECKS.map((d) => ({
    hay: haystack(SEARCH_TEXT.check(d)),
    name: `${d.id} ${d.title}`.toLowerCase(),
    weight: SEVERITY_WEIGHT[d.severity],
    account: "",
    provider: d.provider,
    hit: { key: d.id, title: d.title, detail: `${d.id} · ${d.category}`, href: `/checks?q=${enc(d.id)}`, provider: d.provider, severity: d.severity },
  })));

/** The best few of a kind while its rows are walked, and how many matched in all. */
class Best {
  total = 0;
  readonly #keep: number;
  readonly #top: { rank: number; weight: number; title: string; hit: SearchHit }[] = [];
  constructor(keep: number) {
    this.#keep = keep;
  }
  /**
   * Counts a match, and keeps it when it is among the best: by how well its name answers, then its weight, then its
   * name. `make` is only called for a match that is kept: a short search matches tens of thousands of rows, and five are shown.
   */
  add(rank: number, weight: number, title: string, make: () => SearchHit): void {
    this.total++;
    const top = this.#top;
    if (top.length >= this.#keep && !before(rank, weight, title, top[top.length - 1])) return;
    let at = top.length;
    while (at > 0 && before(rank, weight, title, top[at - 1])) at--;
    top.splice(at, 0, { rank, weight, title, hit: make() });
    if (top.length > this.#keep) top.pop();
  }
  get best(): number {
    return this.#top[0]?.rank ?? 0;
  }
  get hits(): SearchHit[] {
    return this.#top.map((t) => t.hit);
  }
  /** Changes the hits that were kept: what is only worth working out for the few that are shown. */
  finish(change: (hit: SearchHit) => SearchHit): void {
    for (const t of this.#top) t.hit = change(t.hit);
  }
}

const before = (rank: number, weight: number, title: string, other: { rank: number; weight: number; title: string }) =>
  rank !== other.rank ? rank > other.rank : weight !== other.weight ? weight > other.weight : title.localeCompare(other.title) < 0;

/** Rows walked between two looks at the clock. */
const CHUNK = 2000;

export interface SearchOptions {
  part: SearchPart;
  /** Results listed per kind. */
  shown?: number;
  /** Aborted when whoever asked stopped waiting: the search stops at its next slice. */
  signal?: AbortSignal;
}

/**
 * Searches the accounts in `scope`. Throws `Abandoned` (src/server/images.ts) when the request was dropped meanwhile.
 * Fewer than MIN_SEARCH characters find nothing: the route refuses them before this.
 */
export async function search(repo: Repo, scope: Scope, q: string, { part, shown = SEARCH_SHOWN, signal }: SearchOptions): Promise<SearchResponse> {
  const words = searchWords(q);
  const found = new Map<SearchKind, Best>();
  const of = (kind: SearchKind) => {
    let b = found.get(kind);
    if (!b) found.set(kind, (b = new Best(shown)));
    return b;
  };
  if (words.length) {
    if (part === "quick") await quick(repo, scope, q, words, of, signal);
    else await deep(repo, scope, q, words, of, shown, signal);
  }
  const allowed = new Set(SEARCH_PART_KINDS[part]);
  const groups = SEARCH_KINDS.filter((k) => allowed.has(k) && (found.get(k)?.total ?? 0) > 0)
    .map((kind) => ({
      kind,
      best: found.get(kind)!.best,
      group: { kind, total: found.get(kind)!.total, hits: found.get(kind)!.hits, more: SEARCH_MORE[kind](q) },
    }))
    // The kind with the best answer first (an address typed in full finds the address before the findings that mention it); SEARCH_KINDS' order otherwise.
    .sort((a, b) => b.best - a.best)
    .map((g): SearchGroup => g.group);
  return { q, part, groups };
}

/** Findings, inventory, checks and known addresses: everything a scan's own records hold. */
async function quick(repo: Repo, scope: Scope, q: string, words: string[], of: (kind: SearchKind) => Best, signal?: AbortSignal): Promise<void> {
  const pause = inSlices(signal);
  const entities = new Map(repo.entities.list().map((e) => [e.id, e]));
  const several = scope.accounts.length > 1;
  const where = (e: Entry): SearchHit => (several && e.account ? { ...e.hit, detail: e.hit.detail ? `${e.hit.detail} · ${e.account}` : e.account } : e.hit);
  const triage = repo.findings.triageByFingerprint();
  const today = isoDate();
  let walked = 0;
  for (const account of scope.accounts) {
    const index = accountIndex(repo, account, entities.get(account.entityId) ?? null);
    if (!index) continue;
    for (const kind of SEARCH_PART_KINDS.quick) {
      const entries = index[kind];
      if (!entries) continue;
      const best = of(kind);
      for (const e of entries) {
        if (++walked % CHUNK === 0) await pause();
        if (kind === "finding") {
          // A finding is found by its triage too: a word can be in its text, or in its owner or note.
          const t = triage.get(e.fingerprint!) ?? null;
          const own = t && (t.owner || t.note) ? haystack(findingTriageText(t)) : "";
          let all = true;
          for (const w of words)
            if (!e.hay.includes(w) && !own.includes(w)) {
              all = false;
              break;
            }
          if (!all) continue;
          best.add(matchRankLower(e.name, words), e.weight, e.hit.title, () => where(e));
        } else if (holdsWords(e.hay, words)) best.add(matchRankLower(e.name, words), e.weight, e.hit.title, () => where(e));
      }
    }
  }
  // Where each finding stands now, for the few that are listed.
  of("finding").finish((hit) => ({ ...hit, status: effectiveStatus(triage.get(hit.key) ?? null, today) }));

  // Checks of the platforms in view, as the Checks page lists them.
  const platforms = new Set<ProviderId>(scope.provider ? [scope.provider] : scope.providers.length ? scope.providers : PROVIDERS);
  for (const c of checkEntries())
    if (platforms.has(c.provider) && holdsWords(c.hay, words)) of("check").add(matchRankLower(c.name, words), c.weight, c.hit.title, () => c.hit);

  // Known addresses: the entries for every entity and those of the entities in view. An address or range typed finds
  // the entries that hold it or share addresses with it, as the page does; anything else is looked for in their text.
  const inView = new Set(scope.accounts.map((a) => a.entityId));
  const term = q.trim().toLowerCase();
  const asRange = parseCidr(term) ? term : null;
  for (const e of repo.addresses.list()) {
    if (e.entityId !== null && !inView.has(e.entityId)) continue;
    const match = asRange ? holds(e.cidr, asRange) || sharesAddresses(e.cidr, asRange) : holdsWords(haystack([e.cidr, ...e.tags, e.note]), words);
    if (!match) continue;
    of("knownAddress").add(asRange ? 3 : matchRankLower(e.cidr, words), 0, e.cidr, () => ({
      key: String(e.id),
      title: e.cidr,
      detail: [e.tags.join(", "), e.entityId === null ? "Every entity" : (entities.get(e.entityId)?.name ?? null)].filter(Boolean).join(" · "),
      href: `/addresses?q=${enc(e.cidr)}`,
    }));
  }
}

const VULN_WEIGHT: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
const asSeverity = (s: string): Severity | undefined => (s === "critical" || s === "high" || s === "medium" || s === "low" ? s : undefined);
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** What scanners found inside repositories and images: read from each account's cache the first time after a scan, then kept. */
async function deep(repo: Repo, scope: Scope, q: string, words: string[], of: (kind: SearchKind) => Best, shown: number, signal?: AbortSignal): Promise<void> {
  const pause = inSlices(signal);
  // Packages by name and vulnerabilities by ID, across the accounts in view: the same package in two accounts is one line.
  const packages = new Map<string, { name: string; ecosystem: string; versions: Set<string>; repos: Set<string>; worst: string | null }>();
  const vulns = new Map<string, { id: string; severity: string; summary: string; packages: Set<string>; repos: Set<string> }>();
  let walked = 0;
  for (const account of scope.accounts) {
    const latest = repo.scans.latestSummary(account.id);
    const names = latest && dependencyNames(repo, { account, scan: { id: latest.id } });
    await pause();
    if (!names) continue;
    for (const p of names.packages) {
      if (++walked % CHUNK === 0) await pause();
      if (!holdsWords(p.text, words)) continue;
      const key = `${p.ecosystem}|${p.name}`;
      const row = packages.get(key);
      if (!row) packages.set(key, { name: p.name, ecosystem: p.ecosystem, versions: new Set(p.versions), repos: new Set(p.repos), worst: p.worst });
      else {
        for (const v of p.versions) row.versions.add(v);
        for (const r of p.repos) row.repos.add(r);
        if (p.worst && VULN_WEIGHT[p.worst] > (row.worst ? VULN_WEIGHT[row.worst] : -1)) row.worst = p.worst;
      }
    }
    for (const v of names.vulns) {
      if (++walked % CHUNK === 0) await pause();
      if (!holdsWords(v.text, words)) continue;
      const row = vulns.get(v.id);
      if (!row) vulns.set(v.id, { id: v.id, severity: v.severity, summary: v.summary, packages: new Set(v.packages), repos: new Set(v.repos) });
      else {
        for (const p of v.packages) row.packages.add(p);
        for (const r of v.repos) row.repos.add(r);
      }
    }
  }
  for (const p of packages.values())
    of("package").add(matchRankLower(p.name.toLowerCase(), words), (p.worst ? VULN_WEIGHT[p.worst] + 1 : 0) * 1e6 + p.repos.size, p.name, () => ({
      key: `${p.ecosystem}|${p.name}`,
      title: p.name,
      detail: `${p.ecosystem} · ${count(p.versions.size, "version")} in ${count(p.repos.size, "repository", "repositories")}`,
      href: `/dependencies?q=${enc(p.name)}`,
      severity: p.worst ? asSeverity(p.worst) : undefined,
    }));
  for (const v of vulns.values())
    of("vulnerability").add(matchRankLower(v.id.toLowerCase(), words), VULN_WEIGHT[v.severity] * 1e6 + v.repos.size, v.id, () => ({
      key: v.id,
      title: v.id,
      detail: [v.summary, `in ${count(v.packages.size, "package")} across ${count(v.repos.size, "repository", "repositories")}`].filter(Boolean).join(" · "),
      href: `/dependencies?tab=vulnerabilities&q=${enc(v.id)}`,
      severity: asSeverity(v.severity),
    }));

  // Images and what Trivy found in them, through the Images page's own lists, so its counts are the page's. Its
  // search takes what is typed as one piece of text, so the search across the app asks it the same way.
  const view = imagesView(repo, scope);
  if (!view.images.length) return;
  const term = q.trim();
  const images = imagePage(repo, view, { q: term }, 0, shown);
  const group = of("image");
  // The page lists them in its own order; keep it.
  images.rows.forEach((i, n) => {
    const title = `${i.repository}${i.tags[0] ? `:${i.tags[0]}` : ""}`;
    group.add(0, shown - n, title, () => ({
      key: i.id,
      title,
      detail: [imageName(i), scope.accounts.length > 1 ? i.account : null].filter(Boolean).join(" · "),
      href: `/images/view?id=${enc(i.id)}`,
      provider: i.provider,
    }));
  });
  group.total = images.total;
  const found = await vulnPage(repo, view, { q: term }, 0, shown, false, signal);
  const inImages = of("imageVulnerability");
  found.rows.forEach((v, n) =>
    inImages.add(matchRankLower(v.id.toLowerCase(), words), shown - n, v.id, () => ({
      key: v.id,
      title: v.id,
      detail: [v.title, `in ${count(v.imageCount, "image")}`].filter(Boolean).join(" · "),
      href: `/images?tab=vulnerabilities&q=${enc(v.id)}`,
      severity: asSeverity(v.severity),
    })),
  );
  inImages.total = found.total;
}
