// The projectors of the tables for images and workloads: pure functions from
// what the control store holds to rows of those tables, which the writer writes
// through its sink. src/data/project/index.ts puts every module's set together.
//
// Three passes, as the writer runs them:
// - the account's own tables, from its latest scan's snapshot: its images with their tags,
//   runtimes and what their build attestations say they pulled, and its workloads with the
//   load balancers and target groups in front of them and the resource row that lists each;
// - one unit per scanned image: its packages, vulnerabilities and credentials, from
//   its stored result in the account's cache (`img:…`), one image at a time;
// - the entity pass: how much each image is in use, who builds it, and the hostnames
//   and images of each workload, joined inside the entity by buildImagesView, exactly as
//   the Images page joins them, so nothing crosses entities.

import { createHash } from "node:crypto";
import { upgradeScan, usageOf } from "../../core/images.ts";
import { buildImagesView, DNS_LISTS, hostsByTarget } from "../../server/images.ts";
import type { ResourceRow, ScanSnapshot } from "../../shared/api.ts";
import { EXPLOIT_SOURCE_IDS, likelyExploited, mergeExploitation, type MaybeExploitation } from "../../shared/exploitation.ts";
import { workloadRowFinder } from "../../shared/finder.ts";
import { type ImageEntry, type ImageScan, type ImageUse, registryKind, type VulnSeverity, type WorkloadLink } from "../../shared/images.ts";
import type { ProviderId } from "../../shared/providers.ts";
import type { DoneScan } from "../../store/scans.ts";
import { absent, applies, couldntRead, coverageOf, day, failingLabels, iso, memoByScan, NOT_SCANNED, output, type TableStatus, uniqueBy } from "./code.ts";
import { ecosystemOfTrivyType } from "./ecosystems.ts";
import { byAccount, entityScope, withScans } from "./entity.ts";
import { resourceKeys } from "./keys.ts";
import type {
  AccountInput,
  AccountProjector,
  Cell,
  EntityInput,
  EntityProjector,
  ProjectorSet,
  Row,
  TableOutput,
  UnitInput,
  UnitOutput,
  UnitProjector,
} from "./types.ts";

/**
 * `image_key`: 16 hex characters of the SHA-256 of an image's stored result key ("img:<registry>/<repository>@<digest>",
 * or ":<tag>" without a digest). The same while the image is the same, and the same in every table that names it.
 */
export function imageKeyOf(key: string): string {
  return createHash("sha256").update(key, "utf8").digest("hex").slice(0, 16);
}

/** `workload_key`: <location>|<kind>|<group>|<name>, unique within an account. */
export const workloadKeyOf = (w: Pick<WorkloadLink, "region" | "kind" | "group" | "name">): string => `${w.region}|${w.kind}|${w.group ?? ""}|${w.name}`;

/** Every table about images: the account's own, the units' and the entity pass's. */
const IMAGE_TABLES = [
  "images",
  "image_tags",
  "image_builders",
  "image_build_inputs",
  "image_components",
  "image_vulnerabilities",
  "image_secrets",
  "image_runtimes",
] as const;
/** The tables that hold what Trivy's database said: partial while old builds keep an older database's answer (ImagesSnapshot.behind). */
const DATABASE_TABLES: ReadonlySet<string> = new Set(["images", "image_vulnerabilities"]);
/** The tables replaced per image (TableDef.unit "image"). */
export const IMAGE_UNIT_TABLES = ["image_components", "image_vulnerabilities", "image_secrets"] as const;

/** The links list each platform publishes its workloads in. */
export const WORKLOADS = { aws: "awsWorkloads", alibaba: "alibabaWorkloads", gcp: "gcpWorkloads" } as const;

const workloadsOf = (provider: ProviderId, snap: Partial<ScanSnapshot>): WorkloadLink[] | undefined => {
  const key = WORKLOADS[provider as keyof typeof WORKLOADS];
  return key ? snap.links?.[key] : undefined;
};

/**
 * Each image table's status for an account's scan, from its snapshot; null means read. Images a scan had no
 * time for, or couldn't read, leave every image table partial: their packages and vulnerabilities aren't there.
 * Old builds the background hasn't checked against a newer database leave the tables that hold its answer partial:
 * their vulnerabilities are an older database's, as the Images page says under its tabs.
 */
export const imageStatuses = memoByScan((scan: DoneScan): ReadonlyMap<string, TableStatus | null> => {
  const snap = scan.snap;
  const out = new Map<string, TableStatus | null>();
  for (const table of IMAGE_TABLES) {
    const labels = failingLabels(snap, coverageOf(table));
    const list = snap.images;
    if (!list) out.set(table, absent(labels));
    // No image, and a registry or the scanner couldn't be read: the list isn't there, which isn't the same as no images.
    else if (!list.images.length && labels.length) out.set(table, absent(labels));
    else if (labels.length) out.set(table, couldntRead(labels));
    else {
      const waiting = Number(list.waiting) || 0;
      const failed = list.images.filter((e) => e.error).length;
      const behind = DATABASE_TABLES.has(table) ? Number(list.behind) || 0 : 0;
      const reasons = [
        ...(waiting ? [`${waiting} ${waiting === 1 ? "image" : "images"} not read yet`] : []),
        ...(failed ? [`${failed} ${failed === 1 ? "image" : "images"} couldn't be read`] : []),
        ...(behind ? [`${behind} older builds' vulnerabilities are an older database's until the background checks them`] : []),
      ];
      out.set(table, reasons.length ? { state: "partial", reason: reasons.join("; ") } : null);
    }
  }
  return out;
});

/**
 * A workload table's status for an account's scan. A scan leaves its workload list out when it couldn't read all
 * of it, which a region that refused the credential also does: that is said, rather than an older scan blamed.
 */
export function workloadStatus(provider: ProviderId, scan: DoneScan | null, table: string): TableStatus | null {
  if (!scan) return NOT_SCANNED;
  const labels = failingLabels(scan.snap, coverageOf(table));
  if (!workloadsOf(provider, scan.snap)) {
    const skipped = scan.snap.resources?.skippedRegions?.length ?? 0;
    return absent(labels, skipped ? [`${skipped} regions refused the credential`] : []);
  }
  return labels.length ? couldntRead(labels) : null;
}

/** An image table's status for an account's scan, and "Not scanned yet" without one. */
const imageStatus = (scan: DoneScan | null, table: string): TableStatus | null => (scan ? (imageStatuses(scan).get(table) ?? null) : NOT_SCANNED);

/** The image's reference: by digest when the registry gave one, else by its first tag. */
const imageRef = (e: ImageEntry): string => `${e.registry.toLowerCase()}/${e.repository}${e.digest ? `@${e.digest}` : `:${e.tags?.[0] ?? "latest"}`}`;

const text = (v: string | null | undefined): string | null => (v ? v : null);
const num = (v: number | null | undefined): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** The images a scan lists, each once by its key. */
function entriesOf(snap: Partial<ScanSnapshot>): ImageEntry[] {
  const byKey = new Map<string, ImageEntry>();
  for (const e of snap.images?.images ?? []) if (e.key && !byKey.has(e.key)) byKey.set(e.key, e);
  return [...byKey.values()];
}

/** An account's images, their tags, runtimes and build inputs, from its snapshot. `use` is what the image's row held
 *  before (else what its own scan says) until the entity pass works it out again. */
export function imageRows(
  snap: Partial<ScanSnapshot>,
  previousUse: ReadonlyMap<string, string>,
  now: number,
): { images: Row[]; image_tags: Row[]; image_runtimes: Row[]; image_build_inputs: Row[] } {
  const images: Row[] = [];
  const tags: Row[] = [];
  const runtimes: Row[] = [];
  const inputs: Row[] = [];
  for (const e of entriesOf(snap)) {
    const image_key = imageKeyOf(e.key);
    const s = e.summary;
    images.push({
      image_key,
      image_ref: imageRef(e),
      registry: e.registry.toLowerCase(),
      registry_kind: registryKind(e.registry),
      image_repository: e.repository,
      location: e.region ?? null,
      digest: text(e.digest),
      pushed_at: iso(e.pushedAt),
      pulled_at: iso(e.pulledAt),
      is_public: e.public ?? null,
      own_registry: !!e.own,
      linked_repo: text(e.linkedRepo),
      platforms: e.platforms ? [...e.platforms] : null,
      picked_because: [...(e.why ?? [])],
      // An image new to the account is pulled or stored by when it was last pulled, until the entity pass joins its workloads.
      use: (previousUse.get(image_key) as ImageUse | undefined) ?? usageOf(e, [], now),
      scanned: !!s,
      error: text(e.error),
      os: s ? text(s.os) : null,
      os_eol: s ? !!s.eol : null,
      built_at: s ? iso(s.created) : null,
      size: s ? num(s.size) : null,
      packages: s ? num(s.packages) : null,
      vulns_critical: s ? num(s.vulns?.critical) : null,
      vulns_high: s ? num(s.vulns?.high) : null,
      vulns_medium: s ? num(s.vulns?.medium) : null,
      vulns_low: s ? num(s.vulns?.low) : null,
      vulns_unknown: s ? num(s.vulns?.unknown) : null,
      fixable_critical: s ? num(s.fixable?.critical) : null,
      fixable_high: s ? num(s.fixable?.high) : null,
      fixable_medium: s ? num(s.fixable?.medium) : null,
      fixable_low: s ? num(s.fixable?.low) : null,
      exploited: s ? [...(s.exploited ?? [])] : null,
      secrets: s ? num(s.secrets) : null,
      source_url: s ? text(s.source) : null,
      revision: s ? text(s.revision) : null,
      // The build attestation is read whether or not the image was, and is kept only as these three facts.
      attested_source_url: text(e.provenance?.source),
      attested_revision: text(e.provenance?.revision),
      scanned_at: s ? iso(s.scannedAt) : null,
      vulns_as_of: s ? iso(s.dbUpdated) : null,
      base_name: s ? text(s.baseName) : null,
      base_packages: s?.fromBase ? num(s.fromBase.packages) : null,
      base_vulns: s?.fromBase ? num(s.fromBase.vulns) : null,
    });
    for (const tag of new Set(e.tags ?? [])) if (tag) tags.push({ image_key, tag });
    for (const r of s?.runtimes ?? [])
      runtimes.push({ image_key, name: r.name, version: r.version, eol: r.eol ?? null, supported_until: day(r.until), latest: text(r.latest) });
    for (const i of e.provenance?.images ?? []) if (i.name) inputs.push({ image_key, input_image: i.name, input_digest: text(i.digest) });
  }
  return {
    images: uniqueBy(images, ["image_key"]),
    image_tags: tags,
    image_runtimes: uniqueBy(runtimes, ["image_key", "name", "version"]),
    image_build_inputs: uniqueBy(inputs, ["image_key", "input_image"]),
  };
}

/** The workload kinds whose scans name the target groups they register in (WorkloadLink.targetGroups). */
const TARGET_GROUP_KINDS: ReadonlySet<string> = new Set(["ECS service"]);

/**
 * workload_target_groups' status beyond workloadStatus: a scan from before Keelson kept target groups lists services
 * in front of a load balancer without them, so their groups aren't there.
 */
export function targetGroupStatus(list: readonly WorkloadLink[]): TableStatus | null {
  const unnamed = list.some((w) => TARGET_GROUP_KINDS.has(w.kind) && (w.loadBalancers ?? []).length > 0 && w.targetGroups === undefined);
  return unnamed ? { state: "partial", reason: "Scanned before target groups were kept" } : null;
}

/**
 * workloads' status beyond workloadStatus: a scan from before its platform kept resource rows (AWS before 2026-12-05)
 * lists workloads with no rows to match them to, so resource_key is NULL for every one of them and says nothing.
 */
export function resourceRowStatus(list: readonly WorkloadLink[], snap: Partial<ScanSnapshot>): TableStatus | null {
  return list.length > 0 && !snap.resources ? { state: "partial", reason: "Scanned before Keelson kept resource rows" } : null;
}

/**
 * An account's workloads, the load balancers in front of them and the target groups they register in, from the list
 * its scan published. A workload a resource row lists (the Resource finder's rule, workloadRowFinder) names that row's
 * key, as the resources table gives it from the same scan's rows.
 */
export function workloadRows(
  list: readonly WorkloadLink[],
  resources: readonly ResourceRow[] = [],
): { workloads: Row[]; workload_load_balancers: Row[]; workload_target_groups: Row[] } {
  const workloads: Row[] = [];
  const balancers: Row[] = [];
  const groups: Row[] = [];
  const keys = resourceKeys(resources);
  const rowOf = workloadRowFinder(resources);
  for (const w of list) {
    const workload_key = workloadKeyOf(w);
    const at = rowOf(w);
    workloads.push({
      workload_key,
      kind: w.kind,
      name: w.name,
      workload_group: text(w.group),
      location: w.region,
      link: text(w.link),
      running: num(w.running),
      internet_facing: w.internet ?? null,
      via: [...(w.via ?? [])],
      resource_key: at >= 0 ? keys[at] : null,
    });
    for (const dns_name of w.loadBalancers ?? []) if (dns_name) balancers.push({ workload_key, dns_name });
    for (const target_group of w.targetGroups ?? []) if (target_group) groups.push({ workload_key, target_group });
  }
  return {
    workloads: uniqueBy(workloads, ["workload_key"]),
    workload_load_balancers: uniqueBy(balancers, ["workload_key", "dns_name"]),
    workload_target_groups: uniqueBy(groups, ["workload_key", "target_group"]),
  };
}

const RANK: Record<VulnSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

/** A vulnerability's exploitation cells: what FIRST and the exploit collections say of it, and the Images page's "likely". */
function exploitationCells(v: MaybeExploitation): Record<"epss" | "epss_percentile" | "public_exploits" | "likely_exploited", Cell> {
  return {
    epss: num(v.epss),
    epss_percentile: num(v.percentile),
    // A stored result keeps no empty list (applyExploitation): none named and never read look the same, and both are NULL.
    public_exploits: v.exploits?.length ? EXPLOIT_SOURCE_IDS.filter((x) => v.exploits?.includes(x)) : null,
    likely_exploited: likelyExploited(v),
  };
}

/** A row's exploitation and another copy's, as one, as mergeExploitation puts two answers together. */
const mergedExploitation = (row: Record<string, Cell>, v: MaybeExploitation): MaybeExploitation =>
  mergeExploitation(
    {
      epss: row.epss as number | null,
      percentile: row.epss_percentile as number | null,
      exploits: (row.public_exploits as MaybeExploitation["exploits"] | null) ?? [],
    },
    v,
  );
/** The smaller of two fixing versions, a fix anywhere winning over none (as the Images page merges them). */
const older = (a: string | null, b: string | null): string | null => (!a ? b : !b ? a : a.localeCompare(b, undefined, { numeric: true }) <= 0 ? a : b);

/**
 * One image's rows in its unit tables, from its stored result. A package found twice (two lock files) is one component,
 * as the Images page counts it; whether it came with the base image is NULL when the base's layers can't be told apart.
 */
export function imageUnitRows(image_key: string, scan: ImageScan): Record<(typeof IMAGE_UNIT_TABLES)[number], Row[]> {
  const known = !!scan.baseLayers;
  const components = new Map<string, Record<string, Cell>>();
  const component = (kind: string, package_type: string, name: string, version: string, licenses: readonly string[] | null, base: boolean | null) => {
    const k = JSON.stringify([kind, package_type, name, version]);
    const prev = components.get(k);
    if (!prev) {
      components.set(k, {
        image_key,
        kind,
        name,
        version,
        package_type,
        ecosystem: kind === "app-package" ? ecosystemOfTrivyType(package_type) : null,
        licenses: licenses?.length ? [...licenses] : null,
        in_base: base,
      });
    } else if (!prev.licenses && licenses?.length) prev.licenses = [...licenses];
  };
  for (const p of scan.packages ?? [])
    component(p.layer === "os" ? "os-package" : "app-package", p.type, p.name, p.version, p.licenses ?? null, known ? p.base === true : null);
  // A package only a vulnerability names is in the image too.
  for (const v of scan.vulns ?? []) component(v.layer === "os" ? "os-package" : "app-package", v.type, v.pkg, v.version, null, known ? v.base === true : null);
  // The operating system and the runtimes, which no package list names. Both come with the base image, as the page shows them.
  if (scan.os?.family) component("os", "", scan.os.family, scan.os.name ?? "", null, known ? true : null);
  for (const r of scan.runtimes ?? []) component("runtime", "", r.name, r.version, null, known ? true : null);

  const vulns = new Map<string, Record<string, Cell>>();
  for (const v of scan.vulns ?? []) {
    const k = JSON.stringify([v.id, v.type, v.pkg, v.version]);
    const prev = vulns.get(k);
    const base = known ? v.base === true : null;
    if (!prev) {
      vulns.set(k, {
        image_key,
        vuln_id: v.id,
        cve: v.id.startsWith("CVE-") ? v.id : null,
        package_name: v.pkg,
        package_version: v.version,
        package_type: v.type,
        ecosystem: ecosystemOfTrivyType(v.type),
        severity: v.severity,
        cvss: num(v.cvss),
        kev: !!v.kev,
        title: text(v.title),
        url: text(v.url),
        fixed_in: text(v.fixedIn),
        fix_status: v.status,
        in_base: base,
        ...exploitationCells(v),
      });
      continue;
    }
    // The same vulnerability in two copies of a package: the worst of what they say.
    if ((RANK[v.severity] ?? 0) > (RANK[prev.severity as VulnSeverity] ?? 0)) prev.severity = v.severity;
    const cvss = num(v.cvss);
    if (cvss !== null && (prev.cvss === null || cvss > (prev.cvss as number))) prev.cvss = cvss;
    prev.kev = prev.kev === true || !!v.kev;
    prev.title ??= text(v.title);
    prev.url ??= text(v.url);
    prev.fixed_in = older(prev.fixed_in as string | null, text(v.fixedIn));
    if (v.status === "fixed") prev.fix_status = "fixed";
    if (prev.in_base !== null) prev.in_base = prev.in_base === true && base === true;
    // The highest score and percentile of the copies, and every collection any of them names.
    Object.assign(prev, exploitationCells(mergedExploitation(prev, v)));
  }

  const secrets = new Map<string, Record<string, Cell>>();
  for (const s of scan.secrets ?? []) {
    const k = JSON.stringify([s.kind, s.where]);
    const prev = secrets.get(k);
    if (prev) prev.likely = prev.likely === true && !!s.likely;
    else secrets.set(k, { image_key, kind: s.kind, place: s.where, likely: !!s.likely });
  }
  return { image_components: [...components.values()], image_vulnerabilities: [...vulns.values()], image_secrets: [...secrets.values()] };
}

/** An account's images, their tags and runtimes (the account's own tables). */
const IMAGE_ACCOUNT_TABLES = ["images", "image_tags", "image_runtimes", "image_build_inputs"] as const;
const imageAccount: AccountProjector = {
  group: "images",
  tables: IMAGE_ACCOUNT_TABLES,
  *project({ account, scan, previousUse, now }: AccountInput): Iterable<TableOutput> {
    if (!applies("images", account.provider)) return;
    const rows = scan ? imageRows(scan.snap, previousUse, now) : { images: [], image_tags: [], image_runtimes: [], image_build_inputs: [] };
    for (const table of IMAGE_ACCOUNT_TABLES) yield output(table, rows[table], imageStatus(scan, table));
  },
};

/** An account's workloads and the load balancers in front of them (the account's own tables). */
const WORKLOAD_ACCOUNT_TABLES = ["workloads", "workload_load_balancers", "workload_target_groups"] as const;
const workloadAccount: AccountProjector = {
  group: "images",
  tables: WORKLOAD_ACCOUNT_TABLES,
  *project({ account, scan }: AccountInput): Iterable<TableOutput> {
    if (!applies("workloads", account.provider)) return;
    const list = scan ? workloadsOf(account.provider, scan.snap) : undefined;
    const rows = list ? workloadRows(list, scan?.snap.resources?.rows ?? []) : { workloads: [], workload_load_balancers: [], workload_target_groups: [] };
    for (const table of WORKLOAD_ACCOUNT_TABLES) {
      const status = workloadStatus(account.provider, scan, table);
      const older =
        !list || !scan
          ? null
          : table === "workload_target_groups"
            ? targetGroupStatus(list)
            : table === "workloads"
              ? resourceRowStatus(list, scan.snap)
              : null;
      yield output(table, rows[table], status ?? older);
    }
  },
};

/** Each scanned image is a unit; its rows come from its stored result, read once. */
const images: UnitProjector = {
  kind: "image",
  group: "images",
  tables: IMAGE_UNIT_TABLES,
  // Only images with a summary were read; an image without one has no stored result to give rows, on the page or here.
  units: (scan) => entriesOf(scan.snap).flatMap((e) => (e.summary ? [e.key] : [])),
  project: ({ repo, account, scan, unit }: UnitInput): UnitOutput => {
    const result = upgradeScan(repo.cache.get<ImageScan>(account.id, unit));
    const rows = result ? imageUnitRows(imageKeyOf(unit), result) : null;
    const statuses = imageStatuses(scan);
    return { unit, outputs: IMAGE_UNIT_TABLES.map((table) => output(table, rows?.[table] ?? [], statuses.get(table))) };
  },
  statuses: imageStatuses,
};

/** A status that says the account's list isn't there: such a table gets no rows, whatever a join would give. */
const unknown = (status: TableStatus | null): boolean => status?.state === "unknown";

/**
 * What one account's rows can't say alone: how much each image is in use, who builds it, the hostnames that reach
 * each workload and the images its containers run. buildImagesView joins them inside the entity, as the Images page
 * does, so a workload of the entity's AWS account and a repository of its GitHub organization meet here and nowhere else.
 */
const imageEntity: EntityProjector = {
  tables: ["image_builders", "workload_hosts", "workload_containers"],
  columns: { images: ["use"] },
  *project({ repo, entity, accounts, scans, now }: EntityInput): Iterable<TableOutput & { accountId: string }> {
    const view = buildImagesView(withScans(repo, scans), entityScope(entity, accounts), now);
    const imagesOf = byAccount(view.images);
    const workloadsOf = byAccount(view.workloads);
    // Every hostname that reaches a load balancer, from the same scans' DNS: the page's rows hold only the first ten.
    const hostsOf = hostsByTarget(accounts.flatMap((a) => DNS_LISTS.flatMap((k) => scans.get(a.id)?.snap.links?.[k] ?? [])));

    for (const account of accounts) {
      const accountId = account.id;
      const scan = scans.get(accountId) ?? null;
      // An account the writer has no done scan of has no rows here, even if one finished since: its status says so.
      if (!scan) {
        for (const table of imageEntity.tables) if (applies(table, account.provider)) yield { accountId, ...output(table, [], NOT_SCANNED) };
        continue;
      }
      if (applies("images", account.provider)) {
        const status = imageStatus(scan, "image_builders");
        // Without the account's list of images it has no images rows to update, and no builders.
        const listed = !unknown(imageStatus(scan, "images"));
        const use: Row[] = [];
        const builders: Row[] = [];
        for (const i of imagesOf.get(accountId) ?? []) {
          const image_key = imageKeyOf(i.key);
          if (listed) use.push({ image_key, use: i.use });
          if (unknown(status)) continue;
          for (const b of i.builtBy)
            builders.push({
              image_key,
              builder_full_name: b.repo,
              // The name the builder's account knows it by: GitHub spells it, GitLab's is its path below the group.
              builder_repository: b.name ?? b.repo.slice(b.repo.indexOf("/") + 1),
              builder_account_id: b.accountId ?? null,
              how: b.how,
              workflow: text(b.workflow),
              revision: text(b.revision),
            });
        }
        yield { accountId, table: "images", rows: uniqueBy(use, ["image_key"]) };
        yield { accountId, ...output("image_builders", uniqueBy(builders, ["image_key", "builder_full_name"]), status) };
      }
      if (applies("workloads", account.provider)) {
        const hostsStatus = workloadStatus(account.provider, scan, "workload_hosts");
        const containersStatus = workloadStatus(account.provider, scan, "workload_containers");
        const hosts: Row[] = [];
        const containers: Row[] = [];
        for (const w of workloadsOf.get(accountId) ?? []) {
          const workload_key = workloadKeyOf(w);
          if (!unknown(hostsStatus)) for (const hostname of new Set((w.loadBalancers ?? []).flatMap(hostsOf))) hosts.push({ workload_key, hostname });
          if (!unknown(containersStatus))
            for (const c of w.containers) {
              // A scanned image is named "<account>~<img: key>": the account whose images row it is, and that row's key.
              const at = c.imageId ? c.imageId.indexOf("~") : -1;
              containers.push({
                workload_key,
                container: c.name,
                image_ref: c.image,
                image_account_id: at > 0 ? c.imageId!.slice(0, at) : null,
                image_key: at > 0 ? imageKeyOf(c.imageId!.slice(at + 1)) : null,
                unscanned: text(c.unscanned),
              });
            }
        }
        yield { accountId, ...output("workload_hosts", uniqueBy(hosts, ["workload_key", "hostname"]), hostsStatus) };
        yield { accountId, ...output("workload_containers", uniqueBy(containers, ["workload_key", "container"]), containersStatus) };
      }
    }
  },
};

export const projectors: ProjectorSet = { account: [imageAccount, workloadAccount], unit: [images], entity: [imageEntity] };
