// The projectors of the tables for code and dependencies: pure functions from
// what the control store holds to rows of those tables, which the writer writes
// through its sink. src/data/project/index.ts puts every module's set together.
//
// A repository is a unit: its rows come from its dependency view in the account's
// cache (`deps:<repo>`, what the Dependencies page reads), one repository at a time, so
// a scan that changed nothing in a repository writes nothing for it. Pages sites come
// from the scan's own links. A table's table_status is worked out from the
// snapshot alone, so it is the same whichever repository's rows carry it.
//
// The helpers for statuses and cells at the top are shared with images.ts.

import type { ScanSnapshot } from "../../shared/api.ts";
import { TABLE_BY_NAME } from "../../shared/data/catalog.ts";
import { type DepPackage, type DepUsage, type DepVuln, languageOf, type RepoDependencies } from "../../shared/dependencies.ts";
import type { ProviderId } from "../../shared/providers.ts";
import type { DoneScan } from "../../store/scans.ts";
import type { AccountInput, AccountProjector, ProjectorSet, Row, TableOutput, UnitInput, UnitOutput, UnitProjector } from "./types.ts";

export type TableStatus = NonNullable<TableOutput["status"]>;

/** Every table's table_status for an account without a done scan; the writer says the same. */
export const NOT_SCANNED: TableStatus = { state: "unknown", reason: "Not scanned yet" };

/** Whether a table applies to a platform (TableDef.platforms): a table that doesn't has no rows, status or physical table for it. */
export function applies(table: string, provider: ProviderId): boolean {
  const platforms = TABLE_BY_NAME.get(table)?.platforms;
  return platforms === "all" || !!platforms?.includes(provider);
}

/** The coverage sources whose gaps make a table partial or unknown (TableDef.coverage). */
export const coverageOf = (table: string): readonly string[] => TABLE_BY_NAME.get(table)?.coverage ?? [];

/** The labels of the sources among `keys` that the scan couldn't read, each once, in the scan's order. */
export function failingLabels(snap: Partial<ScanSnapshot>, keys: readonly string[]): string[] {
  const out: string[] = [];
  for (const c of snap.coverage ?? []) if (!c.ok && c.key && keys.includes(c.key) && !out.includes(c.label)) out.push(c.label);
  return out;
}

/**
 * A table whose list the latest scan doesn't hold, so it has no rows and is unknown: what couldn't be read, or a scan older
 * than the list when nothing failed. `more` adds what else left the list out (regions that refused the credential).
 */
export function absent(labels: readonly string[], more: readonly string[] = []): TableStatus {
  const why = [...labels, ...more];
  return { state: "unknown", reason: why.length ? `The latest scan couldn't read all of it: ${why.join(", ")}` : "Scanned before Keelson kept this" };
}

/** Some of a table's sources couldn't be read: its rows are what the rest gave. */
export const couldntRead = (labels: readonly string[]): TableStatus => ({ state: "partial", reason: `Couldn't read: ${labels.join(", ")}` });

/** A table's output, with its status when it isn't read. */
export const output = (table: string, rows: readonly Row[], status: TableStatus | null | undefined): TableOutput =>
  status ? { table, rows, status } : { table, rows };

/** A timestamp as the SQL data stores it: ISO in UTC, or NULL when it can't be read. */
export function iso(value: string | number | null | undefined): string | null {
  if (value == null || value === "") return null;
  const t = typeof value === "number" ? value : Date.parse(value);
  return Number.isFinite(t) && Math.abs(t) <= 8.64e15 ? new Date(t).toISOString() : null;
}

/** A date as YYYY-MM-DD, or NULL when it isn't one. */
export function day(value: string | null | undefined): string | null {
  const m = /^(\d{4}-\d{2}-\d{2})/.exec(value ?? "");
  return m && !Number.isNaN(Date.parse(m[1])) ? m[1] : null;
}

/** Rows with their key's columns joined, each key once: the first row with a key is kept, as the key says. */
export function uniqueBy(rows: Row[], key: readonly string[]): Row[] {
  const seen = new Set<string>();
  return rows.filter((r) => {
    const k = JSON.stringify(key.map((c) => r[c]));
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** Statuses worked out once per scan object: every unit of an account's item shares them. */
export function memoByScan<T>(make: (scan: DoneScan) => T): (scan: DoneScan) => T {
  const kept = new WeakMap<DoneScan, T>();
  return (scan) => {
    let v = kept.get(scan);
    if (v === undefined) kept.set(scan, (v = make(scan)));
    return v;
  };
}

const RANK: Record<DepVuln["severity"], number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

/** The tables made from each package; the status for packages Syft didn't read covers them. */
const PACKAGE_TABLES = ["dependencies", "dependency_usages", "dependency_vulnerabilities", "dependency_vulnerability_aliases", "dependency_licenses"] as const;
/** Every table replaced per repository (TableDef.unit "repository"). */
export const REPOSITORY_TABLES = [...PACKAGE_TABLES, "repository_parts", "repository_actions", "image_builds"] as const;

/** A repository's unit, replaced on its own: "repo:<name>", as __kd_x_units names it. */
export const REPOSITORY_UNIT = "repo:";
export const repositoryUnit = (name: string): string => `${REPOSITORY_UNIT}${name}`;
export const repositoryOfUnit = (unit: string): string => (unit.startsWith(REPOSITORY_UNIT) ? unit.slice(REPOSITORY_UNIT.length) : unit);

/** `package_key`: unique within a repository. */
export const packageKey = (p: Pick<DepPackage, "type" | "name" | "version">): string => `${p.type}|${p.name}|${p.version}`;

/** What the account's cache holds for a repository (saveDependencyViews in src/core/sbom/index.ts). */
interface StoredView {
  dependencies?: RepoDependencies | null;
}

/**
 * Each repository table's status for an account's scan, from its snapshot; null means read. The rows come from
 * the cache, so whether a repository was read is told by its line on the Repositories page (`snap.repos[].dependencies`),
 * which the same scan wrote from the same view.
 */
export const repositoryStatuses = memoByScan((scan: DoneScan): ReadonlyMap<string, TableStatus | null> => {
  const snap = scan.snap;
  const out = new Map<string, TableStatus | null>();
  for (const table of REPOSITORY_TABLES) {
    const labels = failingLabels(snap, coverageOf(table));
    const repos = snap.repos;
    if (!repos) {
      out.set(table, absent(labels));
      continue;
    }
    const read = repos.filter((r) => r.dependencies);
    // Nothing was read because the repositories' files couldn't be listed: the list isn't there, which isn't the same
    // as no dependencies. Only `manifests` decides that; Syft, Grype or Grant missing where no repository has dependency
    // files leaves a list that was read and is empty, which the rules below make partial.
    if (!read.length && failingLabels(snap, ["manifests"]).length) {
      out.set(table, absent(labels));
      continue;
    }
    if ((PACKAGE_TABLES as readonly string[]).includes(table)) {
      const unread = read.filter((r) => r.dependencies?.packages === null).length;
      if (unread) {
        out.set(table, { state: unread === read.length ? "unknown" : "partial", reason: `Dependencies weren't read for ${unread} repositories` });
        continue;
      }
    }
    if (labels.length) out.set(table, couldntRead(labels));
    else if (table === "dependencies" && read.some((r) => r.dependencies?.partial))
      out.set(table, { state: "partial", reason: "Some files were too large or too many to read" });
    else out.set(table, null);
  }
  return out;
});

/** Packages that share a key are one, their lists joined: a lock file read twice in one part is one package. */
function mergePackages(list: readonly DepPackage[]): DepPackage[] {
  const by = new Map<string, DepPackage>();
  for (const p of list) {
    const k = packageKey(p);
    const prev = by.get(k);
    if (!prev) {
      by.set(k, {
        ...p,
        locations: [...(p.locations ?? [])],
        licenses: [...(p.licenses ?? [])],
        usedBy: (p.usedBy ?? []).map((u) => ({ ...u })),
        vulns: [...(p.vulns ?? [])],
      });
      continue;
    }
    prev.locations = [...new Set([...prev.locations, ...(p.locations ?? [])])];
    prev.licenses = [...new Set([...prev.licenses, ...(p.licenses ?? [])])];
    for (const u of p.usedBy ?? []) {
      const same = prev.usedBy.find((x) => x.part === u.part);
      if (same) {
        same.direct ||= u.direct;
        same.dev &&= u.dev;
      } else prev.usedBy.push({ ...u });
    }
    for (const v of p.vulns ?? []) if (!prev.vulns.some((x) => x.id === v.id)) prev.vulns.push(v);
    prev.devOnly &&= p.devOnly;
    prev.licenseRisk ??= p.licenseRisk;
    prev.purl ??= p.purl;
  }
  return [...by.values()];
}

/** Each part once: a part named twice keeps whether it is direct or for development anywhere. */
function usages(list: readonly DepUsage[]): DepUsage[] {
  const by = new Map<string, DepUsage>();
  for (const u of list) {
    const prev = by.get(u.part);
    by.set(u.part, prev ? { part: u.part, direct: prev.direct || u.direct, dev: prev.dev && u.dev } : { part: u.part, direct: !!u.direct, dev: !!u.dev });
  }
  return [...by.values()];
}

const worstOf = (vulns: readonly DepVuln[]): DepVuln["severity"] | null =>
  vulns.reduce<DepVuln["severity"] | null>((w, v) => (w === null || (RANK[v.severity] ?? 0) > RANK[w] ? v.severity : w), null);

const text = (v: string | null | undefined): string | null => (v ? v : null);
const num = (v: number | null | undefined): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** A repository's rows in every repository table, from its dependency view; each table's rows have unique keys. */
export function repositoryRows(repository: string, d: RepoDependencies): Record<(typeof REPOSITORY_TABLES)[number], Row[]> {
  const packages = mergePackages(d.packages ?? []);
  const deps: Row[] = [];
  const used: Row[] = [];
  const vulns: Row[] = [];
  const aliases: Row[] = [];
  const licenses: Row[] = [];
  for (const p of packages) {
    const package_key = packageKey(p);
    // Each vulnerability once: mergeAliases already made an advisory and its CVE one.
    const mine = [...new Map(p.vulns.map((v) => [v.id, v] as const)).values()];
    deps.push({
      repository,
      package_key,
      name: p.name,
      version: p.version,
      package_type: p.type,
      ecosystem: p.ecosystem,
      language: p.ecosystem ? languageOf(p.ecosystem) : null,
      purl: text(p.purl),
      locations: [...p.locations],
      licenses: [...p.licenses],
      license_risk: p.licenseRisk ?? null,
      direct: p.usedBy.some((u) => u.direct),
      dev_only: !!p.devOnly,
      vulns: mine.length,
      worst_severity: worstOf(mine),
      kev: mine.some((v) => v.kev),
      // As src/core/dependency-checks.ts names a package's findings: join findings.resource where findings.location = repository.
      finding_resource: `${p.name} (${p.ecosystem})`,
    });
    for (const u of usages(p.usedBy)) used.push({ repository, package_key, part: u.part, direct: u.direct, dev: u.dev });
    for (const v of mine) {
      const others = [...new Set(v.aliases ?? [])].filter((a) => a && a !== v.id);
      vulns.push({
        repository,
        package_key,
        vuln_id: v.id,
        cve: [v.id, ...others].find((id) => id.startsWith("CVE-")) ?? null,
        severity: v.severity,
        cvss: num(v.cvss),
        epss: num(v.epss),
        epss_percentile: num(v.percentile),
        kev: !!v.kev,
        ransomware: !!v.ransomware,
        fixed_in: text(v.fixedIn),
        state: v.state ?? "unknown",
        summary: v.summary ?? "",
        url: text(v.url),
        risk: num(v.risk) ?? 0,
        cpe_only: !!v.cpeOnly,
      });
      for (const alias of others) aliases.push({ repository, package_key, vuln_id: v.id, alias });
    }
    for (const license of new Set(p.licenses)) if (license) licenses.push({ repository, package_key, license });
  }
  const parts = (d.parts ?? []).map(
    (p): Row => ({
      repository,
      path: p.path,
      name: text(p.name),
      ecosystems: [...(p.ecosystems ?? [])],
      files: [...(p.files ?? [])],
      lockfile: text(p.lockfile),
      unpinned: [...(p.unpinned ?? [])],
      images: [...(p.images ?? [])],
      dev_only: !!p.devOnly,
      workflows: p.workflows === true,
    }),
  );
  const actions = (d.actions ?? []).map((a): Row => ({ repository, action: a.action, ref: a.ref, workflow: a.workflow }));
  const builds = (d.builds ?? []).map(
    (b): Row => ({ repository, registry: text(b.registry), registry_kind: b.kind ?? null, image_repository: b.repository, workflow: b.workflow }),
  );
  return {
    dependencies: deps,
    dependency_usages: used,
    dependency_vulnerabilities: vulns,
    dependency_vulnerability_aliases: uniqueBy(aliases, ["package_key", "vuln_id", "alias"]),
    dependency_licenses: licenses,
    repository_parts: uniqueBy(parts, ["path"]),
    repository_actions: uniqueBy(actions, ["workflow", "action", "ref"]),
    // One workflow pushing one image repository to two registries is one row: the first build it lists.
    image_builds: uniqueBy(builds, ["workflow", "image_repository"]),
  };
}

/** Each repository of a code host account is a unit; its rows come from its `deps:<repo>` view, read once. */
const repositories: UnitProjector = {
  kind: "repository",
  group: "code",
  tables: REPOSITORY_TABLES,
  units: (scan) => [...new Set((scan.snap.repos ?? []).map((r) => r.name))].map(repositoryUnit),
  project: ({ repo, account, scan, unit }: UnitInput): UnitOutput => {
    const name = repositoryOfUnit(unit);
    const view = repo.cache.get<StoredView>(account.id, `deps:${name}`)?.dependencies ?? null;
    const rows = view ? repositoryRows(name, view) : null;
    const statuses = repositoryStatuses(scan);
    return { unit, outputs: REPOSITORY_TABLES.map((table) => output(table, rows?.[table] ?? [], statuses.get(table))) };
  },
  statuses: repositoryStatuses,
};

/** The links list of each platform's Pages sites, and whether a site names its project by its full path (GitLab's),
 *  where repositories.name is its path below the group. */
const PAGES = {
  github: { list: "githubPages", fullPath: false },
  gitlab: { list: "gitlabPages", fullPath: true },
} as const;

/** GitHub and GitLab Pages sites with the repository each comes from, as `repositories.name` names it. */
export function pagesRows(provider: ProviderId, snap: Partial<ScanSnapshot>): Row[] | null {
  const pages = PAGES[provider as keyof typeof PAGES];
  const list = pages ? snap.links?.[pages.list] : undefined;
  if (!list) return null;
  // A full path is the project's path below the group: GitLab's group is its first part.
  const names = new Map((snap.repos ?? []).map((r) => [`${r.owner ?? snap.links?.githubOrgs?.[0] ?? ""}/${r.name}`.toLowerCase(), r.name]));
  const group = snap.links?.gitlabGroups?.[0]?.group ?? null;
  const nameOf = (repo: string): string => {
    if (!pages?.fullPath) return repo;
    const known = names.get(repo.toLowerCase());
    if (known) return known;
    return group && repo.toLowerCase().startsWith(`${group}/`) ? repo.slice(group.length + 1) : repo;
  };
  const rows = list
    .filter((s) => s.host)
    .map((s): Row => ({ hostname: s.host.toLowerCase().replace(/\.$/, ""), repository: nameOf(s.repo) }))
    .sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)) || String(a.repository).localeCompare(String(b.repository)));
  return uniqueBy(rows, ["hostname"]);
}

const pagesSites: AccountProjector = {
  group: "code",
  tables: ["pages_sites"],
  *project({ account, scan }: AccountInput): Iterable<TableOutput> {
    if (!applies("pages_sites", account.provider)) return;
    if (!scan) {
      yield output("pages_sites", [], NOT_SCANNED);
      return;
    }
    const rows = pagesRows(account.provider, scan.snap);
    const labels = failingLabels(scan.snap, coverageOf("pages_sites"));
    yield output("pages_sites", rows ?? [], !rows ? absent(labels) : labels.length ? couldntRead(labels) : null);
  },
};

export const projectors: ProjectorSet = { account: [pagesSites], unit: [repositories] };
