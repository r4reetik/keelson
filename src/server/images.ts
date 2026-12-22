// Container images across the accounts in view, for the Images page: each image
// with what Trivy found in it, the workloads that run it and how the internet
// reaches them, the repository that builds it, the base image it is built on, and
// where each vulnerability is fixed.
//
// An image is scanned by the account whose registry holds it; what runs it and
// what builds it are usually other accounts' knowledge (an AWS account's ECS
// services, a GitHub organization's repositories). Those are joined here inside
// the image's own entity and never across entities.
//
// Everything is built once per set of scans and kept until one of them changes,
// then served a page at a time: a real registry has hundreds of images and tens
// of thousands of packages, and sending or holding all of it made the page, and
// the machine Keelson runs on, slow. The lists across images (vulnerabilities,
// components) are read from each account's compact index (src/core/image-index.ts),
// never from every image's full result. Triage is joined on every request.
//
// A registry that keeps every build holds thousands of images, and its index
// millions of entries. Three rules keep that quick:
// - An account's index is read once per scan of the account and shared by every
//   view, with what is worked out from it (its entries by package and by
//   vulnerability, each package's vulnerabilities).
// - A list goes through the index's numbers only: by package or by vulnerability,
//   never with a text key or a set per entry.
// - A row of a list keeps how many images it is in, and names them only when it
//   is shown (`rows()`), since a page shows fifty rows of tens of thousands.

import type { Repo } from "../store/repo.ts";
import { displayName, type Account, type Scope } from "../store/repo.ts";
import { coverage, scanMeta, type AccountScan } from "./scope.ts";
import { buildersFor } from "../core/image-checks.ts";
import { groupsOf, HAS_WIDTH, HIT_WIDTH, IndexBuilder, packIndex, readIndex, type Groups, type ImageIndex, type StoredIndex } from "../core/image-index.ts";
import { ImageFinder, INDEX_KEY, upgradeScan, usageOf, WorkloadIndex } from "../core/images.ts";
import { ecosystemOfType } from "../core/sbom/manifests.ts";
import type { Coverage, DnsHostRecord, ProviderLinks, ScanMeta } from "../shared/api.ts";
import type { RepoDependencies } from "../shared/dependencies.ts";
import {
  byEpss,
  byLikely,
  EXPLOIT_SOURCES,
  matchesLikelihood,
  mergeExploitation,
  type Exploitation,
  type LikelihoodFilter,
  type VulnSort,
} from "../shared/exploitation.ts";
import {
  countVulns,
  imageName,
  moreInUse,
  NO_VULNS,
  parseImageRef,
  registryKind,
  usageRank,
  type ComponentKind,
  type ComponentRow,
  type FixPlace,
  type ImageBase,
  type ImageBrief,
  type ImageBuildLink,
  type ImageBuildRef,
  type ImageDetailResponse,
  type ImageFindingRef,
  type ImageList,
  type ImageRow,
  type ImageScan,
  type ImagesSnapshot,
  type ImagesSummary,
  type ImageUse,
  type ImageVuln,
  type ImageVulnDetail,
  type ImageVulnRow,
  type ImageVulnStatus,
  type ImageWorkloadRef,
  type RegistryKind,
  type VulnCounts,
  type VulnSeverity,
  type WorkloadLink,
  type WorkloadRow,
} from "../shared/images.ts";

const RANK: Record<VulnSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
const SEVERITIES: VulnSeverity[] = ["critical", "high", "medium", "low", "unknown"];
export const DNS_LISTS = ["cloudflareDns", "route53Dns", "alidnsDns", "gcpDns"] as const satisfies readonly (keyof ProviderLinks)[];
const WORKLOAD_LISTS = ["awsWorkloads", "alibabaWorkloads", "gcpWorkloads"] as const satisfies readonly (keyof ProviderLinks)[];
/** What a row of a list carries of a longer list; the row says how many there are in all. */
const SHOWN = 3;
/** Views and filtered lists kept: enough for the views someone flips between, and no more. */
const VIEWS_KEPT = 4;
const RESULTS_KEPT = 12;

/** One account's latest scan, as the joins need it. */
interface Scanned {
  account: Account;
  scanId: number;
  links: ProviderLinks;
  images: ImagesSnapshot | null;
  /** A GitHub organization's repositories as GitHub spells them, by "org/name" in lowercase. */
  repoNames?: Map<string, string>;
}

/** What an index says of one package's vulnerabilities: the same wherever that version is found. */
interface PackageVulns {
  vulns: VulnCounts;
  worst: VulnSeverity | null;
  kev: boolean;
  /** The version that fixes them all. */
  fixedIn: string | null;
}

/**
 * An account's index as its cache holds it, read once for a scan of the account and shared by every view until the
 * next, with what is worked out from it the first time a list needs it.
 */
interface Loaded {
  scanId: number;
  index: ImageIndex;
  /** Each package's key, and its name in lowercase: a search reads them for every package on every key typed. */
  pkgKeys?: string[];
  names?: string[];
  /** The packages-in-images entries by package, and the vulnerability entries by vulnerability. */
  hasByPackage?: Groups;
  hitsByVuln?: Groups;
  /** The vulnerability entries by image, for one image's own vulnerabilities. */
  hitsByImage?: Groups;
  packageVulns?: (PackageVulns | undefined)[];
}

/** An account's index with each of its images resolved to the row a view shows for it (null for one the view doesn't list). */
interface Part {
  accountId: string;
  loaded: Loaded;
  index: ImageIndex;
  rows: (ImageRow | null)[];
  /** Each row's place in the index, made the first time one image is asked about. */
  places?: Map<string, number>;
}

/** The fields of a finding that don't change with triage. */
type FindingRef = Omit<ImageFindingRef, "status">;

interface View {
  signature: string;
  scan: ScanMeta | null;
  coverage: Coverage[];
  snapshots: ImagesSnapshot[];
  /** Every image in view, most exposed first, with every workload that runs it. Findings are joined when rows are served. */
  images: ImageRow[];
  byId: Map<string, ImageRow>;
  workloads: WorkloadRow[];
  findings: Map<string, FindingRef[]>;
  /** The indexes, read the first time a list across images is asked for. */
  parts: Part[] | null;
  /** The images that were read, by account, and each account's part as it is first asked for. */
  scanned?: Map<string, ImageRow[]>;
  partBy?: Map<string, Part>;
  /** Filtered lists by their filters, the one used last at the end. */
  results: Map<string, unknown[]>;
  /** Lists being made now, shared by every request that asks for one meanwhile. */
  pending: Map<string, Promise<unknown[]>>;
}

/** The sources image scanning depends on, on any platform: their gaps are shown on the page. */
const SOURCES = new Set(["ecr", "ecrImages", "ecs", "imagePull", "registryNetwork", "trivy", "kev", "registries", "containerGroups", "manifests"]);

/** What is kept for one store: its views, and its accounts' indexes. Never shared between stores. */
interface Kept {
  views: Map<string, View>;
  indexes: Map<string, Loaded>;
}
const keptBy = new WeakMap<Repo, Kept>();
function keptFor(repo: Repo): Kept {
  let k = keptBy.get(repo);
  if (!k) keptBy.set(repo, (k = { views: new Map(), indexes: new Map() }));
  return k;
}
/** Drops what is kept for a store, so the next request reads its accounts' indexes from their caches again. For tests. */
export const forgetImages = (repo: Repo): void => void keptBy.delete(repo);
const host = (s: string) => s.toLowerCase().replace(/\.$/, "");

/**
 * Hostnames in the entity's DNS that reach each load balancer name, directly or through other names of the entity (three
 * hops). Every one of them: the page shows the first ten of a workload's, the SQL data's workload_hosts holds them all.
 */
export function hostsByTarget(records: DnsHostRecord[]): (target: string) => string[] {
  const pointing = new Map<string, Set<string>>();
  for (const r of records) {
    if (r.type !== "CNAME" && r.type !== "A" && r.type !== "AAAA") continue;
    const t = host(r.target).replace(/^dualstack\./, "");
    pointing.set(t, (pointing.get(t) ?? new Set()).add(host(r.host)));
  }
  return (target) => {
    const found = new Set<string>();
    let frontier = [host(target).replace(/^dualstack\./, "")];
    for (let hop = 0; hop < 3 && frontier.length; hop++) {
      const next: string[] = [];
      for (const t of frontier)
        for (const h of pointing.get(t) ?? [])
          if (!found.has(h)) {
            found.add(h);
            next.push(h);
          }
      frontier = next;
    }
    return [...found].sort();
  };
}

/** One entity's images and workloads, joined with each other and with the repositories that build the images. */
function joinEntity(scanned: Scanned[], now: number): { images: ImageRow[]; workloads: WorkloadRow[] } {
  const workloads = scanned.flatMap((s) => WORKLOAD_LISTS.flatMap((k) => (s.links[k] ?? []).map((w) => ({ ...w, accountId: s.account.id }))));
  const builds: ImageBuildLink[] = scanned.flatMap((s) => s.links.githubImageBuilds ?? []);
  const repos = scanned.flatMap((s) => [...(s.links.githubRepos ?? []), ...(s.links.gitlabProjects ?? [])].map((r) => r.repo));
  // The GitHub or GitLab account that holds each organization or group, to link a repository's name to its page.
  const orgAccount = new Map(
    scanned.flatMap((s) => [...(s.links.githubOrgs ?? []), ...(s.links.gitlabGroups ?? []).map((g) => g.group)].map((org) => [org, s.account.id] as const)),
  );
  const spelled = new Map(scanned.flatMap((s) => [...(s.repoNames ?? [])]));
  const hostsOf = hostsByTarget(scanned.flatMap((s) => DNS_LISTS.flatMap((k) => s.links[k] ?? [])));
  // A workload's hostnames are asked for once for the workload's own row and once for every image it runs.
  const reached = new Map<WorkloadLink, string[]>();
  const reach = (w: WorkloadLink) => {
    let hosts = reached.get(w);
    if (!hosts) reached.set(w, (hosts = [...new Set(w.loadBalancers.flatMap(hostsOf))].slice(0, 10)));
    return hosts;
  };
  // Every workload's image references and every build are read once, not once per image: see `WorkloadIndex`.
  const running = new WorkloadIndex(workloads);
  const builtBy = buildersFor(builds, repos);

  const images: ImageRow[] = [];
  for (const s of scanned)
    for (const e of s.images?.images ?? []) {
      const uses = running.running(e);
      const refs = uses
        .map(
          (u): ImageWorkloadRef => ({
            kind: u.workload.kind,
            name: u.workload.name,
            group: u.workload.group,
            account: u.workload.account,
            provider: u.workload.provider,
            region: u.workload.region,
            link: u.workload.link,
            container: u.container,
            image: u.image,
            byTag: !u.ref.digest,
            internet: u.workload.internet,
            via: u.workload.via,
            hosts: reach(u.workload),
          }),
        )
        .sort((a, b) => Number(b.internet === true) - Number(a.internet === true));
      images.push({
        ...e,
        id: `${s.account.id}~${e.key}`,
        accountId: s.account.id,
        account: displayName(s.account),
        provider: s.account.provider,
        kind: registryKind(e.registry),
        use: usageOf(e, uses, now),
        workloads: refs,
        workloadCount: refs.length,
        builtBy: builtBy(e, e.summary).map(
          (b): ImageBuildRef => ({
            repo: b.repo,
            ...(spelled.has(b.repo) ? { name: spelled.get(b.repo) } : {}),
            accountId: orgAccount.get(b.repo.split("/")[0]) ?? null,
            how: b.how,
            workflow: b.workflow,
            revision: b.how === "attestation" ? (e.provenance?.revision ?? null) : b.how === "label" ? (e.summary?.revision ?? null) : null,
          }),
        ),
        findings: [],
      });
    }

  // Two accounts can list one image: the one whose registry holds it, and a cloud that runs it and couldn't tell yet
  // whose registry that is (a GitLab instance's own, before the group's first scan). The workload's image is the one that was read, the holder's first.
  const known = (i: ImageRow) => (i.summary ? 2 : 0) + (i.own ? 1 : 0);
  const listed = new ImageFinder([...images].sort((a, b) => known(b) - known(a)));
  const rows: WorkloadRow[] = workloads.map((w) => ({
    ...w,
    hosts: reach(w),
    containers: w.containers.map((c) => {
      const ref = parseImageRef(c.image);
      const image = ref ? listed.find(ref) : undefined;
      return {
        name: c.name,
        image: c.image,
        imageId: image?.summary ? image.id : null,
        unscanned: image?.summary
          ? null
          : image
            ? (image.error ?? "It waits for a later scan: one scan only spends so long on images.")
            : !ref
              ? "Keelson can't read this image reference."
              : "No connected account holds its registry, or its scan hasn't listed this image yet.",
        vulns: image?.summary?.vulns ?? null,
        exploited: image?.summary?.exploited.length ?? 0,
      };
    }),
  }));
  return { images, workloads: rows };
}

/** The image findings of a scan, by image name. What they say doesn't change until the next scan; their triage does. */
function findingRefs(repo: Repo, account: Account, scanId: number, into: Map<string, FindingRef[]>): void {
  for (const f of repo.findings.forScan(scanId, repo.settings.get().slaDays)) {
    if (!/^[A-Z]IM-\d{3}$/.test(f.checkId)) continue;
    const named = (f.evidence as { image?: { images?: { registry: string; repository: string }[] } } | null)?.image?.images ?? [];
    for (const key of new Set(named.map((i) => `${account.id}|${imageName(i)}`))) {
      const ref = { fingerprint: f.fingerprint, checkId: f.checkId, severity: f.severity, title: f.title };
      const list = into.get(key);
      if (list) list.push(ref);
      else into.set(key, [ref]);
    }
  }
}

/** The accounts a view is made from, and its signature: the accounts in view and the latest scan of each account of their entities. */
function viewSignature(repo: Repo, scope: Scope): { inView: Set<string>; entities: Set<number>; accounts: Account[]; signature: string } {
  const inView = new Set(scope.accounts.map((a) => a.id));
  const entities = new Set(scope.accounts.map((a) => a.entityId));
  const accounts = repo.accounts.list().filter((a) => entities.has(a.entityId));
  // Scan IDs only, without their snapshots: reading every snapshot on every request is what a view is kept to avoid.
  const signature = `${[...inView].sort().join(",")}|${accounts.map((a) => `${a.id}:${repo.scans.latestSummary(a.id)?.id ?? 0}`).join(",")}`;
  return { inView, entities, accounts, signature };
}

/**
 * The images and workloads of a view, built when one of the scans behind it is new and kept until the next. Images come
 * from the accounts in view; the workloads, repositories and DNS records they are joined with come from every account
 * of their entity, so a view of one account still shows where its images run.
 */
export function imagesView(repo: Repo, scope: Scope, now = Date.now()): View {
  const signed = viewSignature(repo, scope);
  const { views } = keptFor(repo);
  const hit = views.get(signed.signature);
  if (hit) {
    // The one used last stays longest.
    views.delete(signed.signature);
    views.set(signed.signature, hit);
    return hit;
  }
  const view = buildImagesView(repo, scope, now, signed);
  views.set(view.signature, view);
  while (views.size > VIEWS_KEPT) views.delete(views.keys().next().value!);
  return view;
}

/**
 * The view imagesView keeps, made afresh and kept nowhere. The SQL data's writer calls it once per entity, with the
 * entity's own scope, so the rows it writes are joined exactly as this page joins them, and views it makes never fill
 * the page's cache or its own memory.
 */
export function buildImagesView(repo: Repo, scope: Scope, now: number, signed = viewSignature(repo, scope)): View {
  const { inView, entities, accounts, signature } = signed;
  const scanned: (Scanned & AccountScan)[] = [];
  const names = new Map(repo.entities.list().map((e) => [e.id, e]));
  for (const account of accounts) {
    const scan = repo.scans.latest(account.id);
    if (scan)
      scanned.push({
        account,
        entity: names.get(account.entityId) ?? null,
        scan,
        scanId: scan.id,
        links: scan.snap.links ?? {},
        images: scan.snap.images ?? null,
        // "owner/name" as registries and workflows spell it, to the name its account knows it by.
        repoNames: new Map((scan.snap.repos ?? []).map((r) => [`${r.owner ?? scan.snap.links?.githubOrgs?.[0] ?? ""}/${r.name}`.toLowerCase(), r.name])),
      });
  }
  const mine = scanned.filter((s) => inView.has(s.account.id));
  const images: ImageRow[] = [];
  const workloads: WorkloadRow[] = [];
  for (const entityId of entities) {
    const joined = joinEntity(
      scanned.filter((s) => s.account.entityId === entityId),
      now,
    );
    images.push(...joined.images.filter((i) => inView.has(i.accountId)));
    workloads.push(...joined.workloads.filter((w) => inView.has(w.accountId)));
  }
  const worst = (i: ImageRow) => (i.summary ? i.summary.exploited.length * 1000 + i.summary.fixable.critical * 100 + i.summary.fixable.high : -1);
  images.sort((a, b) => usageRank(b.use) - usageRank(a.use) || worst(b) - worst(a) || imageName(a).localeCompare(imageName(b)));
  workloads.sort((a, b) => Number(b.internet === true) - Number(a.internet === true) || a.name.localeCompare(b.name));
  const findings = new Map<string, FindingRef[]>();
  for (const s of mine) if (s.images?.images.length) findingRefs(repo, s.account, s.scanId, findings);

  return {
    signature,
    scan: scanMeta(mine),
    coverage: coverage(mine).filter((c) => SOURCES.has(c.key ?? "")),
    snapshots: mine.map((s) => s.images).filter((x): x is ImagesSnapshot => !!x),
    images,
    byId: new Map(images.map((i) => [i.id, i])),
    workloads,
    findings,
    parts: null,
    results: new Map(),
    pending: new Map(),
  };
}

/**
 * Each account's index, with its images resolved to the view's rows. An index is read from the cache once per scan of
 * its account, whichever view asks first: reading one back takes a second on a large registry, and a view is new after
 * every scan of any account of the entity. An account scanned before indexes were kept gets one made now, once.
 */
function partsOf(repo: Repo, view: View): Part[] {
  if (view.parts) return view.parts;
  const { indexes } = keptFor(repo);
  // An index read for an earlier scan, or for an account that is gone, is of no more use.
  for (const [accountId, l] of indexes) if (repo.scans.latestSummary(accountId)?.id !== l.scanId) indexes.delete(accountId);
  const parts: Part[] = [];
  for (const accountId of scannedBy(view).keys()) parts.push(partFor(repo, view, accountId)!);
  view.parts = parts;
  return parts;
}

/** The view's images that were read, by the account whose scan read them. */
function scannedBy(view: View): Map<string, ImageRow[]> {
  if (view.scanned) return view.scanned;
  const byAccount = new Map<string, ImageRow[]>();
  for (const i of view.images) {
    if (!i.summary) continue;
    const list = byAccount.get(i.accountId);
    if (list) list.push(i);
    else byAccount.set(i.accountId, [i]);
  }
  view.scanned = byAccount;
  return byAccount;
}

/**
 * One account's part of a view: its index, read from its cache the first time anything asks after its scan, and the
 * view's row for each image in it. Asking about one image reads its own account's index and no other.
 */
function partFor(repo: Repo, view: View, accountId: string): Part | null {
  const had = (view.partBy ??= new Map()).get(accountId);
  if (had) return had;
  const rows = scannedBy(view).get(accountId);
  if (!rows) return null;
  const { indexes } = keptFor(repo);
  const byKey = new Map(rows.map((r) => [r.key, r]));
  const scanId = repo.scans.latestSummary(accountId)?.id ?? 0;
  let loaded = indexes.get(accountId);
  if (!loaded || loaded.scanId !== scanId) {
    let index = readIndex(repo.cache.get<StoredIndex>(accountId, INDEX_KEY));
    if (!index?.keys.some((k) => byKey.has(k))) {
      const builder = new IndexBuilder();
      for (const r of rows) {
        const scan = upgradeScan(repo.cache.get<ImageScan>(accountId, r.key));
        if (scan) builder.add(r.key, scan);
      }
      index = builder.done();
      repo.cache.put(accountId, INDEX_KEY, packIndex(index));
    }
    loaded = { scanId, index };
    indexes.set(accountId, loaded);
  }
  // An image is counted once, should an index ever list it twice.
  const taken = new Set<ImageRow>();
  const part: Part = {
    accountId,
    loaded,
    index: loaded.index,
    rows: loaded.index.keys.map((k) => {
      const row = byKey.get(k);
      if (!row || taken.has(row)) return null;
      taken.add(row);
      return row;
    }),
  };
  view.partBy.set(accountId, part);
  return part;
}

/** How much each image of a part is in use, plus one; zero for an image the filters leave out or the view doesn't list. */
function inScope(part: Part, f: ImageFilters): Uint8Array {
  const out = new Uint8Array(part.rows.length);
  for (let n = 0; n < out.length; n++) {
    const row = part.rows[n];
    if (row && usedEnough(row, f.use) && (!f.image || row.id === f.image)) out[n] = usageRank(row.use) + 1;
  }
  return out;
}
const USES: ImageUse[] = (["internet", "running", "pulled", "stored"] as ImageUse[]).sort((a, b) => usageRank(a) - usageRank(b));

const pkgKeysOf = (l: Loaded): string[] => (l.pkgKeys ??= l.index.packages.map((p) => `${p.type}|${p.name}|${p.version}`));

/** Each package's vulnerabilities in an index: each counted once, however many images hold the package. */
function packageVulnsOf(l: Loaded): (PackageVulns | undefined)[] {
  if (l.packageVulns) return l.packageVulns;
  const { index } = l;
  const h = index.hits;
  const { start, at } = groupsOf(h, HIT_WIDTH, 1, index.packages.length);
  const out: (PackageVulns | undefined)[] = new Array(index.packages.length);
  // Which vulnerabilities and fixed versions the package in hand has already counted: its number plus one.
  const counted = new Uint32Array(index.vulns.length);
  const compared = new Uint32Array(index.fixes.length);
  for (let pi = 0; pi < index.packages.length; pi++) {
    if (start[pi] === start[pi + 1]) continue;
    const found: PackageVulns = { vulns: { ...NO_VULNS }, worst: null, kev: false, fixedIn: null };
    for (let k = start[pi]; k < start[pi + 1]; k++) {
      const n = at[k];
      const vi = h[n + 2];
      if (counted[vi] !== pi + 1) {
        counted[vi] = pi + 1;
        const v = index.vulns[vi];
        found.vulns[v.severity]++;
        if (!found.worst || RANK[v.severity] > RANK[found.worst]) found.worst = v.severity;
        found.kev ||= v.kev;
      }
      const fix = h[n + 3];
      if (fix && compared[fix] !== pi + 1) {
        compared[fix] = pi + 1;
        found.fixedIn = newer(found.fixedIn, index.fixes[fix]);
      }
    }
    out[pi] = found;
  }
  l.packageVulns = out;
  return out;
}

/**
 * A filtered list, computed once per filter and kept while its view is. The one used longest ago goes first: a search
 * is narrowed from the list without it, which every search uses and so stays.
 */
function kept<T>(view: View, key: string, make: () => T[]): T[] {
  return had<T>(view, key) ?? keep(view, key, make());
}

function had<T>(view: View, key: string): T[] | null {
  const hit = view.results.get(key);
  if (!hit) return null;
  view.results.delete(key);
  view.results.set(key, hit);
  return hit as T[];
}

function keep<T>(view: View, key: string, rows: T[]): T[] {
  view.results.set(key, rows);
  while (view.results.size > RESULTS_KEPT) view.results.delete(view.results.keys().next().value!);
  return rows;
}

/**
 * The same for a list that takes long enough to be made in slices. With `shared`, requests that arrive while it is
 * being made wait for that one piece of work instead of each starting their own.
 */
async function keptLater<T>(view: View, key: string, make: () => Promise<T[]>, shared = false): Promise<T[]> {
  const hit = had<T>(view, key);
  if (hit) return hit;
  if (!shared) return keep(view, key, await make());
  let work = view.pending.get(key) as Promise<T[]> | undefined;
  if (!work) {
    work = make()
      .then((rows) => keep(view, key, rows))
      .finally(() => view.pending.delete(key));
    view.pending.set(key, work);
  }
  return work;
}

/** Thrown when whoever asked stopped waiting: the browser drops a search as soon as the next one starts. */
export class Abandoned extends Error {}

/** How long a list is worked on before other requests get their turn. */
export const SLICE_MS = 10;

/**
 * For work that goes through every vulnerability of every image: returns a function to call now and then, which
 * steps aside for other requests every few milliseconds and stops the work once nobody waits for its answer. Without
 * it the server answered nothing else for up to a second, and worked through searches the browser had already dropped.
 */
export function inSlices(signal?: AbortSignal): () => Promise<void> | undefined {
  let until = performance.now() + SLICE_MS;
  return () => {
    if (performance.now() < until) return;
    return new Promise<void>((resolve, reject) =>
      setImmediate(() => {
        until = performance.now() + SLICE_MS;
        if (signal?.aborted) reject(new Abandoned());
        else resolve();
      }),
    );
  };
}

const brief = (row: ImageRow): ImageBrief => ({ id: row.id, name: imageName(row), tag: row.tags[0] ?? null, use: row.use });
const mostExposed = (rows: Iterable<ImageRow>): ImageBrief[] => [...rows].sort((a, b) => usageRank(b.use) - usageRank(a.use)).map(brief);
const page = <T>(rows: T[], offset: number, limit: number): ImageList<T> => ({ rows: rows.slice(offset, offset + limit), total: rows.length });
// One collator for every comparison of versions: `localeCompare` with options makes a new one on each call, which on
// a large registry was most of the time a list took.
const VERSIONS = new Intl.Collator(undefined, { numeric: true });
const newer = (a: string | null, b: string | null) => (!a ? b : !b ? a : a === b || VERSIONS.compare(a, b) >= 0 ? a : b);
const older = (a: string | null, b: string | null) => (!a ? b : !b ? a : a === b || VERSIONS.compare(a, b) <= 0 ? a : b);
const endOfLife = (i: ImageRow) => !!i.summary && (i.summary.eol || !!i.summary.runtimes?.some((r) => r.eol));

export interface ImageFilters {
  q?: string;
  /** At least this much in use ("stored": stored only). */
  use?: ImageUse;
  /** Images: what was found in them. Workloads: what they run. */
  has?: string;
  registry?: string;
  builder?: "known" | "unknown";
  reach?: "internet" | "private" | "unknown";
  severity?: string;
  status?: ImageVulnStatus;
  layer?: "os" | "app";
  /** From the base image, or added by the image's own build. */
  from?: "base" | "added";
  kind?: ComponentKind;
  type?: string;
  vulnerable?: boolean;
  eol?: boolean;
  /** One image, by its row's id. */
  image?: string;
  /** Vulnerabilities: only the ones this likely to be exploited (a public exploit, FIRST's EPSS). */
  likely?: LikelihoodFilter;
  /** Vulnerabilities: the order they are listed in. Most urgent first when absent. */
  sort?: VulnSort;
  /** Only these rows, by their keys: a selection. */
  keys?: string[];
}

const usedEnough = (row: ImageRow, use: ImageUse | undefined) => !use || (use === "stored" ? row.use === "stored" : usageRank(row.use) >= usageRank(use));

function imageMatches(i: ImageRow, f: ImageFilters, open: (i: ImageRow) => boolean): boolean {
  const s = i.summary;
  if (f.q) {
    const text = `${imageName(i)} ${i.tags.join(" ")} ${i.account} ${i.builtBy.map((b) => b.repo).join(" ")} ${s?.os ?? ""} ${(s?.runtimes ?? []).map((r) => `${r.name} ${r.version}`).join(" ")} ${s?.baseName ?? ""}`;
    if (!text.toLowerCase().includes(f.q.toLowerCase())) return false;
  }
  if (!usedEnough(i, f.use) || (f.registry && i.kind !== f.registry)) return false;
  if (f.builder && (f.builder === "known") !== i.builtBy.length > 0) return false;
  switch (f.has) {
    case "exploited":
      return !!s?.exploited.length;
    case "fixable":
      return !!s && s.fixable.critical + s.fixable.high > 0;
    case "eol":
      return endOfLife(i);
    case "secrets":
      return !!s && s.secrets > 0;
    case "findings":
      return open(i);
    case "unscanned":
      return !s;
    default:
      return true;
  }
}

/** The images that match, a page of them, each with its findings as they are triaged now. */
export function imagePage(repo: Repo, view: View, f: ImageFilters, offset: number, limit: number, full = false): ImageList<ImageRow> {
  const refsOf = (i: ImageRow) => view.findings.get(`${i.accountId}|${imageName(i)}`) ?? [];
  let settled: Set<string> | null = null;
  const open = (i: ImageRow) => refsOf(i).some((r) => !(settled ??= repo.findings.settled()).has(r.fingerprint));
  const keys = f.keys?.length ? new Set(f.keys) : null;
  // Open findings change with triage, so that filter isn't kept; the others are.
  const { keys: _k, ...shape } = f;
  const all =
    f.has === "findings"
      ? view.images.filter((i) => imageMatches(i, f, open))
      : kept(view, `images|${JSON.stringify(shape)}`, () => view.images.filter((i) => imageMatches(i, f, open)));
  const rows = keys ? all.filter((i) => keys.has(i.id)) : all;
  const out = page(rows, offset, limit);
  return { total: out.total, rows: out.rows.map((i) => served(repo, view, i, full)) };
}

/** An image as a list sends it: its findings as they are triaged now, and every workload or the first few. */
function served(repo: Repo, view: View, i: ImageRow, full: boolean): ImageRow {
  return {
    ...i,
    workloads: full ? i.workloads : i.workloads.slice(0, SHOWN),
    findings: (view.findings.get(`${i.accountId}|${imageName(i)}`) ?? []).map((r) => ({
      ...r,
      status: repo.findings.triageOf(r.fingerprint)?.status ?? "open",
    })),
  };
}

/**
 * The images one vulnerability or one component is in, in full and most exposed first: what a row's "and 43 more"
 * opens. Under the list's own filters, so it is the same images the row counted.
 */
export async function imagesWithin(
  repo: Repo,
  view: View,
  list: "vulnerabilities" | "components",
  f: ImageFilters,
  key: string,
  offset: number,
  limit: number,
  signal?: AbortSignal,
): Promise<ImageList<ImageRow> | null> {
  const row =
    list === "vulnerabilities" ? (await vulnRows(repo, view, f, signal)).find((v) => v.id === key) : componentRows(repo, view, f).find((c) => c.key === key);
  if (!row) return null;
  const out = page(
    imagesIn(row).sort((a, b) => usageRank(b.use) - usageRank(a.use) || imageName(a).localeCompare(imageName(b))),
    offset,
    limit,
  );
  return { total: out.total, rows: out.rows.map((i) => served(repo, view, i, true)) };
}

const workloadKey = (w: WorkloadRow) => `${w.accountId}|${w.region}|${w.kind}|${w.group ?? ""}|${w.name}`;

export function workloadPage(view: View, f: ImageFilters, offset: number, limit: number): ImageList<WorkloadRow & { key: string }> {
  const q = f.q?.toLowerCase();
  const keys = f.keys?.length ? new Set(f.keys) : null;
  const rows = view.workloads
    .filter(
      (w) =>
        (!q ||
          `${w.kind} ${w.name} ${w.group ?? ""} ${w.account} ${w.hosts.join(" ")} ${w.containers.map((c) => c.image).join(" ")}`.toLowerCase().includes(q)) &&
        (!f.reach || (f.reach === "internet" ? w.internet === true : f.reach === "private" ? w.internet === false : w.internet == null)) &&
        (f.has !== "exploited" || w.containers.some((c) => c.exploited > 0)) &&
        (f.has !== "unscanned" || w.containers.some((c) => !c.imageId)) &&
        (!keys || keys.has(workloadKey(w))),
    )
    .map((w) => ({ ...w, key: workloadKey(w) }));
  return page(rows, offset, limit);
}

/** A vulnerability with every package it is in, before a row is cut down to what a list shows. */
interface VulnAll extends Omit<ImageVulnRow, "packages" | "images"> {
  packages: Map<string, ImageVulnRow["packages"][number]>;
  /** Where the images it is in are read from, one per index that lists it; `imageCount` says how many there are. */
  from: (() => ImageRow[])[];
  /** What a search reads of the vulnerability itself, in lowercase. */
  text: string;
}

/**
 * The images a row of a list across images is in, named when the row is shown: a page shows fifty rows of tens of
 * thousands, and holding every row's images took most of a list's time and memory.
 */
const imagesIn = (row: { from: (() => ImageRow[])[] }): ImageRow[] => row.from.flatMap((images) => images());

/**
 * Most urgent first: known to be exploited, then where it runs, then likely to be exploited (a public exploit, or EPSS
 * of 10% or more), then severity, with EPSS between vulnerabilities of one severity.
 */
const byUrgency = (a: VulnAll, b: VulnAll) =>
  Number(b.kev) - Number(a.kev) ||
  usageRank(b.use) - usageRank(a.use) ||
  byLikely(a, b) ||
  RANK[b.severity] - RANK[a.severity] ||
  byEpss(a, b) ||
  b.imageCount - a.imageCount ||
  a.id.localeCompare(b.id);

/** The orders the list can be asked for in (`VULN_SORTS`): each ends in the urgent order, so every order is total. */
const VULN_ORDER: Record<VulnSort, (a: VulnAll, b: VulnAll) => number> = {
  urgency: byUrgency,
  epss: (a, b) => byEpss(a, b) || Number(b.exploits.length > 0) - Number(a.exploits.length > 0) || byUrgency(a, b),
  severity: (a, b) => RANK[b.severity] - RANK[a.severity] || (b.cvss ?? 0) - (a.cvss ?? 0) || byUrgency(a, b),
};
const orderOf = (f: ImageFilters) => VULN_ORDER[f.sort ?? "urgency"];

/** How many index entries are read between looks at the clock. */
const CHECK_EVERY = 4096;

/** Two sorted lists as one, without sorting again. */
function merged<T>(a: T[], b: T[], order: (x: T, y: T) => number): T[] {
  if (!a.length || !b.length) return a.length ? a : b;
  const out: T[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) out.push(order(a[i], b[j]) <= 0 ? a[i++] : b[j++]);
  while (i < a.length) out.push(a[i++]);
  while (j < b.length) out.push(b[j++]);
  return out;
}

/** What a search leaves of a part: the vulnerabilities it has no need to look up again, and the packages it looks in. */
interface Narrowed {
  without: boolean[];
  packages: boolean[];
}

/**
 * The vulnerabilities the filters leave, each with the packages and images it is in. `only` narrows them further, by
 * vulnerability and package as an index numbers them.
 *
 * An index is gone through one vulnerability at a time (its entries are grouped once per index), so nothing is looked
 * up per entry: what an entry adds to its vulnerability is told from arrays of numbers. Before, every entry cost a
 * set, a map by text and a comparison of versions, which on a registry with a million entries was over a second.
 */
async function gatherVulns(repo: Repo, view: View, f: ImageFilters, only?: (part: Part) => Narrowed | null, signal?: AbortSignal): Promise<VulnAll[]> {
  const out = new Map<string, VulnAll>();
  const pause = inSlices(signal);
  const min = f.severity ? (RANK[f.severity as VulnSeverity] ?? 0) : 0;
  let read = 0;
  for (const part of partsOf(repo, view)) {
    const { index, rows, loaded } = part;
    const narrowed = only?.(part);
    if (narrowed === null) continue;
    const { start, at } = (loaded.hitsByVuln ??= groupsOf(index.hits, HIT_WIDTH, 2, index.vulns.length));
    const pkgKeys = pkgKeysOf(loaded);
    const scope = inScope(part, f);
    const h = index.hits;
    // Whether an entry counts: its image is in scope, its package and fix are what the filters ask for.
    const counts = (n: number): boolean => {
      const pi = h[n + 1];
      if (!scope[h[n]] || (narrowed && !narrowed.packages[pi])) return false;
      if (f.layer && index.packages[pi].layer !== f.layer) return false;
      if (f.from && (f.from === "base") !== (h[n + 4] === 1)) return false;
      return f.status === "fixable" ? h[n + 3] !== 0 : f.status === "nofix" ? h[n + 3] === 0 : true;
    };
    /** The images one vulnerability is in, in the order the index lists them. */
    const imagesOf = (vi: number): ImageRow[] => {
      const list: ImageRow[] = [];
      const seen = new Set<number>();
      for (let k = start[vi]; k < start[vi + 1]; k++) {
        const n = at[k];
        if (seen.has(h[n]) || !counts(n)) continue;
        seen.add(h[n]);
        list.push(rows[h[n]]!);
      }
      return list;
    };
    // For the vulnerability in hand (its number plus one): the images already counted, and each package's entry.
    const counted = new Uint32Array(index.keys.length);
    const known = new Uint32Array(index.packages.length);
    const entry: (ImageVulnRow["packages"][number] | undefined)[] = new Array(index.packages.length);
    const lastFix = new Int32Array(index.packages.length);
    for (let vi = 0; vi < index.vulns.length; vi++) {
      const v = index.vulns[vi];
      if (RANK[v.severity] < min || (f.status === "exploited" && !v.kev) || narrowed?.without[vi] || start[vi] === start[vi + 1]) continue;
      if ((read += start[vi + 1] - start[vi]) >= CHECK_EVERY) {
        read = 0;
        const wait = pause();
        if (wait) await wait;
      }
      let r: VulnAll | undefined;
      let images = 0;
      for (let k = start[vi]; k < start[vi + 1]; k++) {
        const n = at[k];
        if (!counts(n)) continue;
        if (!r) {
          // The first entry that counts: the vulnerability joins the list, or what another account's index said of it.
          r = out.get(v.id);
          if (!r)
            out.set(
              v.id,
              (r = {
                ...v,
                epss: v.epss ?? null,
                percentile: v.percentile ?? null,
                exploits: v.exploits ?? [],
                packages: new Map(),
                packageCount: 0,
                from: [],
                imageCount: 0,
                base: true,
                use: "stored",
                text: `${v.id} ${v.title}`.toLowerCase(),
              }),
            );
          if (RANK[v.severity] > RANK[r.severity]) r.severity = v.severity;
          r.cvss = Math.max(r.cvss ?? 0, v.cvss ?? 0) || null;
          r.kev ||= v.kev;
          // Another account's index may be from a day the scores differed, or from before there were any: the most known is kept.
          if (v.epss !== undefined && (r.epss === null || v.epss > r.epss)) {
            r.epss = v.epss;
            r.percentile = v.percentile ?? r.percentile;
          }
          if (v.exploits?.some((x) => !r!.exploits.includes(x))) r.exploits = mergeExploitation(r, v).exploits;
          r.from.push(() => imagesOf(vi));
        }
        const image = h[n];
        const pi = h[n + 1];
        const fix = h[n + 3];
        if (h[n + 4] !== 1) r.base = false;
        if (known[pi] !== vi + 1) {
          known[pi] = vi + 1;
          const fixedIn = index.fixes[fix] || null;
          let p = r.packages.get(pkgKeys[pi]);
          if (p) p.fixedIn = older(p.fixedIn, fixedIn);
          else {
            const pkg = index.packages[pi];
            r.packages.set(pkgKeys[pi], (p = { name: pkg.name, version: pkg.version, type: pkg.type, layer: pkg.layer, fixedIn }));
          }
          entry[pi] = p;
          lastFix[pi] = fix;
        } else if (lastFix[pi] !== fix) {
          // The same package fixed in another version in another image: the earliest version that fixes it is kept.
          lastFix[pi] = fix;
          const p = entry[pi]!;
          p.fixedIn = older(p.fixedIn, index.fixes[fix] || null);
        }
        if (counted[image] !== vi + 1) {
          counted[image] = vi + 1;
          images++;
          if (scope[image] > usageRank(r.use) + 1) r.use = USES[scope[image] - 1];
        }
      }
      if (r) r.imageCount += images;
    }
  }
  // How likely is asked of the vulnerability as every account's index left it, so one that an older index says nothing of still counts whole.
  const rows = f.likely ? [...out.values()].filter((r) => matchesLikelihood(r, f.likely)) : [...out.values()];
  return rows.sort(orderOf(f));
}

/**
 * The vulnerabilities that match, most urgent first. A search doesn't go through every image again: a vulnerability
 * whose own ID or title matches is taken as the list without the search has it, and only the others are looked up
 * again, in the packages whose name matches. On a real registry that took a search from a second to a few milliseconds.
 */
async function vulnRows(repo: Repo, view: View, f: ImageFilters, signal?: AbortSignal): Promise<VulnAll[]> {
  const { keys: _k, q, ...shape } = f;
  // The list without the search is what every search starts from, so it is made once whoever asks, and never dropped
  // half made: a search typed while it is made waits for the same work.
  const all = await keptLater(view, `vulns|${JSON.stringify(shape)}`, () => gatherVulns(repo, view, shape), true);
  if (signal?.aborted) throw new Abandoned();
  const needle = q?.toLowerCase();
  if (!needle) return all;
  return keptLater(view, `vulns|${JSON.stringify(shape)}|${needle}`, async () => {
    const named = all.filter((r) => r.text.includes(needle));
    const ids = new Set(named.map((r) => r.id));
    const inPackages = await gatherVulns(
      repo,
      view,
      shape,
      (part) => {
        const names = (part.loaded.names ??= part.index.packages.map((p) => p.name.toLowerCase()));
        const packages = names.map((name) => name.includes(needle));
        if (!packages.includes(true)) return null;
        return { packages, without: part.index.vulns.map((v) => ids.has(v.id)) };
      },
      signal,
    );
    return merged(named, inPackages, orderOf(shape));
  });
}

export async function vulnPage(
  repo: Repo,
  view: View,
  f: ImageFilters,
  offset: number,
  limit: number,
  full = false,
  signal?: AbortSignal,
): Promise<ImageList<ImageVulnRow>> {
  const keys = f.keys?.length ? new Set(f.keys) : null;
  const all = await vulnRows(repo, view, f, signal);
  const out = page(keys ? all.filter((r) => keys.has(r.id)) : all, offset, limit);
  return {
    total: out.total,
    rows: out.rows.map(({ from, packages, text: _text, ...r }) => {
      const images = mostExposed(imagesIn({ from }));
      return {
        ...r,
        packages: full ? [...packages.values()] : [...packages.values()].slice(0, SHOWN),
        packageCount: packages.size,
        images: full ? images : images.slice(0, SHOWN),
        imageCount: images.length,
      };
    }),
  };
}

interface ComponentAll extends Omit<ComponentRow, "images" | "imageCount"> {
  /** How many images hold it. */
  count: number;
  /** Where those images are read from, one per index that lists it (see `imagesIn`). */
  from: (() => ImageRow[])[];
  /** What a search reads of the component, in lowercase. */
  text: string;
}

/**
 * Every component in view at every version: packages from the indexes, operating systems and runtimes from each
 * image's summary. A search only picks rows from the list without it, which is made once: whether a component matches
 * depends on the component alone, not on the images it is in.
 */
function componentRows(repo: Repo, view: View, f: ImageFilters): ComponentAll[] {
  const { keys: _k, q, ...shape } = f;
  const all = componentsFor(repo, view, shape);
  const needle = q?.toLowerCase();
  return needle ? kept(view, `components|${JSON.stringify(shape)}|${needle}`, () => all.filter((c) => c.text.includes(needle))) : all;
}

function componentsFor(repo: Repo, view: View, f: ImageFilters): ComponentAll[] {
  return kept(view, `components|${JSON.stringify(f)}`, () => {
    const out = new Map<string, ComponentAll>();
    const wants = (kind: ComponentKind) => !f.kind || f.kind === kind;
    const start = (key: string, c: Omit<ComponentAll, "from" | "count" | "use" | "base">): ComponentAll => {
      const made: ComponentAll = { ...c, count: 0, use: "stored", base: true, from: [] };
      out.set(key, made);
      return made;
    };
    // Packages: an index is gone through one package at a time, counting the images in scope that hold it. Nothing is
    // made per image, and the images are named only for the rows a page shows.
    for (const part of partsOf(repo, view)) {
      const { index, rows, loaded } = part;
      const vulnsOf = packageVulnsOf(loaded);
      const pkgKeys = pkgKeysOf(loaded);
      const { start: first, at } = (loaded.hasByPackage ??= groupsOf(index.has, HAS_WIDTH, 1, index.packages.length));
      const scope = inScope(part, f);
      const has = index.has;
      for (let pi = 0; pi < index.packages.length; pi++) {
        const p = index.packages[pi];
        const kind: ComponentKind = p.layer === "os" ? "os-package" : "app-package";
        if (!wants(kind) || (f.type && p.type !== f.type)) continue;
        let count = 0;
        let most = 0;
        let base = true;
        for (let k = first[pi]; k < first[pi + 1]; k++) {
          const n = at[k];
          const use = scope[has[n]];
          if (!use) continue;
          count++;
          if (use > most) most = use;
          if (has[n + 2] !== 1) base = false;
        }
        if (!count) continue;
        const key = pkgKeys[pi];
        const found = vulnsOf[pi];
        const c =
          out.get(key) ??
          start(key, {
            key,
            kind,
            name: p.name,
            version: p.version,
            type: p.type,
            licenses: p.licenses,
            vulns: found?.vulns ?? { ...NO_VULNS },
            worst: found?.worst ?? null,
            kev: found?.kev ?? false,
            fixedIn: found?.fixedIn ?? null,
            eol: null,
            text: `${p.name} ${p.type}`.toLowerCase(),
          });
        c.count += count;
        c.base &&= base;
        c.use = moreInUse(c.use, USES[most - 1]);
        c.from.push(() => {
          const list: ImageRow[] = [];
          for (let k = first[pi]; k < first[pi + 1]; k++) if (scope[has[at[k]]]) list.push(rows[has[at[k]]]!);
          return list;
        });
      }
    }
    // The operating system an image is built on and the runtime it is built around are components too, though no package list names them.
    const plain = { licenses: [], vulns: { ...NO_VULNS }, worst: null, kev: false };
    const holders = new Map<ComponentAll, Set<ImageRow>>();
    const add = (key: string, row: ImageRow, make: () => Omit<ComponentAll, "from" | "count" | "use" | "base">) => {
      const c = out.get(key) ?? start(key, make());
      let held = holders.get(c);
      if (!held) {
        holders.set(c, (held = new Set()));
        const images = held;
        c.from.push(() => [...images]);
      }
      if (held.has(row)) return;
      held.add(row);
      c.count++;
      c.use = moreInUse(c.use, row.use);
    };
    for (const row of view.images) {
      const s = row.summary;
      if (!s || !usedEnough(row, f.use) || (f.image && row.id !== f.image)) continue;
      const [family, ...release] = (s.os ?? "").split(" ");
      if (family && wants("os") && (!f.type || f.type === family))
        add(`os|${s.os}`, row, () => ({
          ...plain,
          key: `os|${s.os}`,
          kind: "os",
          name: family,
          version: release.join(" "),
          type: family,
          fixedIn: null,
          eol: s.eol,
          text: s.os!.toLowerCase(),
        }));
      if (wants("runtime") && (!f.type || f.type === "runtime"))
        for (const r of s.runtimes ?? [])
          add(`runtime|${r.name}|${r.version}`, row, () => ({
            ...plain,
            key: `runtime|${r.name}|${r.version}`,
            kind: "runtime",
            name: r.name,
            version: r.version,
            type: "runtime",
            fixedIn: r.latest,
            eol: r.eol,
            text: `${r.name} ${r.version}`.toLowerCase(),
          }));
    }
    const risk = (c: ComponentAll) => (c.kev ? 100 : 0) + (c.eol ? 10 : 0) + (c.worst ? RANK[c.worst] : -1);
    return [...out.values()]
      .filter((c) => (!f.vulnerable || !!c.worst) && (!f.eol || c.eol === true))
      .sort(
        (a, b) =>
          risk(b) - risk(a) ||
          b.count - a.count ||
          a.name.localeCompare(b.name) ||
          VERSIONS.compare(a.version, b.version) ||
          (a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
      );
  });
}

export function componentPage(repo: Repo, view: View, f: ImageFilters, offset: number, limit: number, full = false): ImageList<ComponentRow> {
  const keys = f.keys?.length ? new Set(f.keys) : null;
  const all = componentRows(repo, view, f);
  const out = page(keys ? all.filter((r) => keys.has(r.key)) : all, offset, limit);
  return {
    total: out.total,
    rows: out.rows.map(({ from, text: _text, count, ...c }) => {
      const images = mostExposed(imagesIn({ from }));
      return { ...c, images: full ? images : images.slice(0, SHOWN), imageCount: count };
    }),
  };
}

/** The package types among the components in view, for the filter. */
export function componentTypes(repo: Repo, view: View): string[] {
  return kept(view, "types", () => [...new Set(partsOf(repo, view).flatMap((p) => p.index.packages.map((x) => x.type)))].sort());
}

export function imagesSummary(repo: Repo, view: View): ImagesSummary | null {
  const { images, workloads, snapshots } = view;
  if (!snapshots.length && !workloads.length) return null;
  const scanned = images.filter((i) => i.summary);
  const uses: Record<ImageUse, number> = { internet: 0, running: 0, pulled: 0, stored: 0 };
  for (const i of images) uses[i.use]++;
  const exploited = scanned.filter((i) => i.summary!.exploited.length);
  const components = componentRows(repo, view, {});
  return {
    images: images.length,
    scanned: scanned.length,
    repositories: snapshots.reduce((n, s) => n + s.repositories, 0),
    waiting: snapshots.reduce((n, s) => n + s.waiting, 0),
    behind: snapshots.reduce((n, s) => n + (s.behind ?? 0), 0),
    uses,
    fixable: scanned.filter((i) => i.summary!.fixable.critical + i.summary!.fixable.high > 0).length,
    exploited: exploited.length,
    exploitedInternet: exploited.filter((i) => i.use === "internet").length,
    secrets: scanned.filter((i) => i.summary!.secrets > 0).length,
    eol: scanned.filter(endOfLife).length,
    components: components.length,
    componentsAtRisk: components.filter((c) => c.worst || c.eol).length,
    workloads: workloads.length,
    workloadsInternet: workloads.filter((w) => w.internet === true).length,
    workloadsUnscanned: workloads.filter((w) => w.containers.some((c) => !c.imageId)).length,
    pulled: snapshots.some((s) => s.pulled != null) ? snapshots.reduce((n, s) => n + (s.pulled ?? 0), 0) : null,
    checked: snapshots.some((s) => s.checked != null) ? snapshots.reduce((n, s) => n + (s.checked ?? 0), 0) : null,
    trivy: snapshots.map((s) => s.trivy).find(Boolean) ?? null,
    dbUpdated: snapshots.map((s) => s.dbUpdated).find(Boolean) ?? null,
  };
}

export const registriesIn = (view: View): RegistryKind[] => [...new Set(view.images.map((i) => i.kind))];

/** A vulnerability in a package of one image, as its account's index has it. */
export interface ImageVulnHit extends Exploitation {
  id: string;
  severity: VulnSeverity;
  kev: boolean;
  pkg: string;
  version: string;
  fixedIn: string | null;
  url: string | null;
}

/**
 * The vulnerabilities of one image that `counts` keeps, each once (in the first package that has it), from the index
 * its account's scan made: nothing is read from the image's own stored result. Null when the view doesn't list the
 * image or no index holds it. What an attack path says of the image a workload runs (src/server/attack-paths.ts).
 */
export function imageVulns(repo: Repo, view: View, imageId: string, counts: (v: ImageVulnHit) => boolean): ImageVulnHit[] | null {
  const row = view.byId.get(imageId);
  if (!row?.summary) return null;
  const part = partFor(repo, view, row.accountId);
  if (!part) return null;
  part.places ??= new Map(part.rows.flatMap((r, n) => (r ? [[r.id, n] as const] : [])));
  const image = part.places.get(imageId);
  if (image === undefined) return null;
  const { index, loaded } = part;
  const { start, at } = (loaded.hitsByImage ??= groupsOf(index.hits, HIT_WIDTH, 0, index.keys.length));
  const h = index.hits;
  const seen = new Set<number>();
  const out: ImageVulnHit[] = [];
  for (let k = start[image]; k < start[image + 1]; k++) {
    const n = at[k];
    if (seen.has(h[n + 2])) continue;
    const v = index.vulns[h[n + 2]];
    const p = index.packages[h[n + 1]];
    const hit: ImageVulnHit = {
      id: v.id,
      severity: v.severity,
      kev: v.kev,
      pkg: p.name,
      version: p.version,
      fixedIn: index.fixes[h[n + 3]] || null,
      url: v.url,
      epss: v.epss ?? null,
      percentile: v.percentile ?? null,
      exploits: v.exploits ?? [],
    };
    if (!counts(hit)) continue;
    seen.add(h[n + 2]);
    out.push(hit);
  }
  return out;
}

/** One line per vulnerability, package and image, for a spreadsheet. */
export function vulnCsv(repo: Repo, view: View, f: ImageFilters): unknown[][] {
  const out: unknown[][] = [
    [
      "vulnerability",
      "severity",
      "cvss",
      "known exploited",
      "epss",
      "epss percentile",
      "public exploit",
      "package",
      "version",
      "fixed in",
      "from",
      "came with",
      "image",
      "tag",
      "in use",
      "runs in",
      "built by",
      "link",
    ],
  ];
  const q = f.q?.toLowerCase();
  const min = f.severity ? (RANK[f.severity as VulnSeverity] ?? 0) : 0;
  for (const { index, rows } of partsOf(repo, view)) {
    const h = index.hits;
    for (let n = 0; n < h.length; n += 5) {
      const row = rows[h[n]];
      const v = index.vulns[h[n + 2]];
      const p = index.packages[h[n + 1]];
      const fixedIn = index.fixes[h[n + 3]];
      const base = h[n + 4] === 1;
      if (!row || RANK[v.severity] < min || !usedEnough(row, f.use) || (f.image && row.id !== f.image)) continue;
      if ((f.layer && p.layer !== f.layer) || (f.from && (f.from === "base") !== base)) continue;
      if (f.status === "exploited" ? !v.kev : f.status === "fixable" ? !fixedIn : f.status === "nofix" ? !!fixedIn : false) continue;
      if (q && !`${v.id} ${p.name} ${v.title}`.toLowerCase().includes(q)) continue;
      if (!matchesLikelihood(v, f.likely)) continue;
      out.push([
        v.id,
        v.severity,
        v.cvss ?? "",
        v.kev ? "yes" : "",
        v.epss ?? "",
        v.percentile ?? "",
        (v.exploits ?? []).map((x) => EXPLOIT_SOURCES[x].label).join("; "),
        p.name,
        p.version,
        fixedIn,
        p.layer === "os" ? "operating system" : "application",
        base ? "the base image" : "the image's own build",
        imageName(row),
        row.tags[0] ?? "",
        row.use,
        [...new Set(row.workloads.map((w) => `${w.kind} ${w.name}`))].join("; "),
        row.builtBy.map((b) => b.repo).join("; "),
        v.url ?? "",
      ]);
    }
  }
  return out;
}

/** The inventory: one line per component at each version, with how many images hold it. */
export function componentCsv(repo: Repo, view: View, f: ImageFilters): unknown[][] {
  return [
    [
      "component",
      "version",
      "kind",
      "type",
      "images",
      "most exposed",
      "critical",
      "high",
      "medium",
      "low",
      "known exploited",
      "past end of life",
      "upgrade to",
      "came with the base image",
      "licenses",
    ],
    ...componentRows(repo, view, f).map((c) => [
      c.name,
      c.version,
      c.kind,
      c.type,
      c.count,
      c.use,
      c.vulns.critical,
      c.vulns.high,
      c.vulns.medium,
      c.vulns.low,
      c.kev ? "yes" : "",
      c.eol == null ? "" : c.eol ? "yes" : "no",
      c.fixedIn ?? "",
      c.base ? "yes" : "",
      c.licenses.join(" "),
    ]),
  ];
}

/** Trivy's package types by the ecosystem Keelson's dependency view names. */
const ECOSYSTEM: Record<string, string> = {
  npm: "npm",
  "node-pkg": "npm",
  yarn: "npm",
  pnpm: "npm",
  bun: "npm",
  pip: "PyPI",
  pipenv: "PyPI",
  poetry: "PyPI",
  uv: "PyPI",
  "python-pkg": "PyPI",
  gomod: "Go",
  gobinary: "Go",
  jar: "Maven",
  pom: "Maven",
  gradle: "Maven",
  sbt: "Maven",
  bundler: "RubyGems",
  gemspec: "RubyGems",
  cargo: "crates.io",
  rustbinary: "crates.io",
  composer: "Packagist",
  "composer-vendor": "Packagist",
  nuget: "NuGet",
  "dotnet-core": "NuGet",
  "packages-props": "NuGet",
  hex: "Hex",
  pub: "pub",
  swift: "Swift",
  cocoapods: "CocoaPods",
  conan: "Conan",
};

/** Go versions carry a "v" in lock files and not always in images; Python names differ in case and separators. */
const sameName = (a: string, b: string) => a.toLowerCase().replace(/[._]/g, "-") === b.toLowerCase().replace(/[._]/g, "-");
const bare = (v: string) => v.replace(/^v/i, "");

/**
 * Where each vulnerability of an image is fixed. A package in a layer the base image brought is the base image's: a
 * newer base fixes it. One the image's own build added is looked up in the dependencies of the repository that builds
 * the image: still vulnerable there means the code needs the upgrade, already fixed there means the image is behind
 * its code, and absent there (an operating system package the Dockerfile installs, a tool it downloads) means the build
 * step that adds it. `baseKnown` says the build history showed where the base image ends; when it didn't, an operating
 * system package is taken to be the base image's.
 */
export function fixPlaces(vulns: ImageVuln[], deps: RepoDependencies[], baseKnown = false): ImageVulnDetail[] {
  const packages = deps.flatMap((d) => d.packages ?? []);
  const read = deps.some((d) => d.packages);
  return vulns.map((v): ImageVulnDetail => {
    if (v.base || (v.layer === "os" && !baseKnown)) return { ...v, where: "base", inCode: null };
    if (v.layer === "os") return { ...v, where: "build", inCode: null };
    if (!read) return { ...v, where: "app", inCode: null };
    const eco = ECOSYSTEM[v.type];
    const mine = packages.filter((p) => sameName(p.name, v.pkg) && (!eco || (p.ecosystem || ecosystemOfType(p.type)) === eco));
    if (!mine.length) return { ...v, where: "build", inCode: null };
    const affected = mine.find((p) => bare(p.version) === bare(v.version) || p.vulns.some((x) => x.id === v.id || x.aliases.includes(v.id)));
    return affected ? { ...v, where: "code", inCode: affected.version } : { ...v, where: "rebuild", inCode: mine[0].version };
  });
}

/** An image's full result, as its account's cache holds it; null when it wasn't scanned or the result is gone. */
export function scanOf(repo: Repo, image: ImageRow): ImageScan | null {
  return image.summary ? upgradeScan(repo.cache.get<ImageScan>(image.accountId, image.key)) : null;
}

/** The dependencies of the repositories that build an image, from their GitHub account's latest scan, in the image's own entity. */
function builderDependencies(repo: Repo, image: ImageRow): RepoDependencies[] {
  const entity = repo.accounts.get(image.accountId)?.entityId;
  return image.builtBy.flatMap((b) => {
    const account = b.accountId ? repo.accounts.get(b.accountId) : null;
    if (!account || account.entityId !== entity) return [];
    // The cache names a repository as GitHub spells it; the link is lowercase.
    const stored = repo.cache.get<{ dependencies: RepoDependencies }>(account.id, `deps:${b.name ?? b.repo.split("/")[1]}`);
    return stored?.dependencies ? [stored.dependencies] : [];
  });
}

/** What an image is built on: what it says itself, what the Dockerfiles of its repository say, and another scanned image its layers start with. */
function baseOf(repo: Repo, view: View, image: ImageRow, scan: ImageScan, deps: RepoDependencies[]): ImageBase {
  const dockerfile = [...new Set(deps.flatMap((d) => d.parts.flatMap((p) => p.images ?? [])))];
  // An image built on another starts with every one of that image's layers, in order.
  let on: ImageRow | null = null;
  let depth = 0;
  if (scan.layers.length > 1)
    for (const { accountId, index, rows } of partsOf(repo, view)) {
      void accountId;
      for (let n = 0; n < index.keys.length; n++) {
        const other = rows[n];
        const layers = index.layers?.[n];
        if (!other || !layers?.length || other.id === image.id || imageName(other) === imageName(image)) continue;
        if (layers.length > depth && layers.length < scan.layers.length && layers.every((l, i) => l === scan.layers[i])) {
          on = other;
          depth = layers.length;
        }
      }
    }
  const fromBase = scan.vulns.filter((v) => v.base);
  // What the build itself says it pulled comes before the Dockerfiles as they are now: every stage's image, the base among them.
  const attested = (image.provenance?.images ?? []).map((i) => i.name);
  return {
    names: scan.baseName ? [scan.baseName] : attested.length ? attested : dockerfile,
    from: scan.baseName ? "label" : attested.length ? "attestation" : dockerfile.length ? "dockerfile" : null,
    image: on ? brief(on) : null,
    layers: scan.layers.length,
    baseLayers: scan.baseLayers ?? (depth || null),
    packages: scan.packages.filter((p) => p.base).length,
    vulns: countVulns(fromBase),
  };
}

/** One image with everything about it; null when no image in view has this id. */
export function imageDetail(repo: Repo, view: View, id: string): ImageDetailResponse | null {
  const row = view.byId.get(id);
  if (!row) return null;
  const image = imagePage(repo, view, { keys: [id] }, 0, 1, true).rows[0] ?? row;
  const scan = scanOf(repo, image);
  const deps = builderDependencies(repo, image);
  const vulns = scan ? fixPlaces(scan.vulns, deps, scan.baseLayers != null) : [];
  const places: Record<FixPlace, number> = { base: 0, code: 0, rebuild: 0, build: 0, app: 0 };
  for (const v of vulns) places[v.where]++;
  const { vulns: _v, format: _f, layers: _l, ...rest } = scan ?? ({} as ImageScan);
  return {
    image,
    scan: scan ? { ...rest, vulns } : null,
    places,
    base: scan ? baseOf(repo, view, image, scan, deps) : null,
    siblings: view.images
      .filter((i) => i.id !== id && i.accountId === image.accountId && imageName(i) === imageName(image))
      .sort((a, b) => (b.pushedAt ?? "").localeCompare(a.pushedAt ?? ""))
      .slice(0, 20)
      .map((i) => ({ id: i.id, tags: i.tags, digest: i.digest, pushedAt: i.pushedAt, vulns: i.summary?.vulns ?? null, use: i.use })),
  };
}

/** The images a repository builds, for its page: each with what was found in it and where it runs. */
export function imagesBuiltBy(view: View, repoFullName: string): ImageRow[] {
  const name = repoFullName.toLowerCase();
  return view.images.filter((i) => i.builtBy.some((b) => b.repo === name)).map((i) => ({ ...i, workloads: i.workloads.slice(0, SHOWN) }));
}

export type { VulnCounts };
export { SEVERITIES };
