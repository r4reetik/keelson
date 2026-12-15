// The projectors of code and dependencies, images and workloads (src/data/project/), run as the
// writer runs them on the scanned full mock. Every row has exactly its table's columns,
// of their types, with a unique key; the rows say what the Dependencies, Repositories and
// Images pages say for the same data (src/server/sbom.ts, src/server/images.ts and the
// index it reads); a list a scan couldn't read gives no rows and `unknown`, never an
// empty table (docs/data.md, "NULL, unknown and partial"); NULL means what the catalog's
// descriptions say; and projectors only read, so they give the same rows on a read-only
// store, as the writer opens it.

import assert from "node:assert/strict";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { usageOf } from "../src/core/images.ts";
import {
  applies,
  NOT_SCANNED,
  packageKey,
  projectors as codeProjectors,
  repositoryRows,
  repositoryStatuses,
  repositoryUnit,
  type TableStatus,
} from "../src/data/project/code.ts";
import { ecosystemOfTrivyType, TRIVY_TYPES } from "../src/data/project/ecosystems.ts";
import { imageKeyOf, imageStatuses, projectors as imageProjectors, workloadKeyOf } from "../src/data/project/images.ts";
import type { AccountInput, AccountProjector, Cell, Row } from "../src/data/project/types.ts";
import type { ScanSnapshot } from "../src/shared/api.ts";
import { TABLE_BY_NAME, TABLES } from "../src/shared/data/catalog.ts";
import type { ColumnDef, TableGroup } from "../src/shared/data/types.ts";
import { type DepPackage, languageOf, type RepoDependencies } from "../src/shared/dependencies.ts";
import type { ImageScan, ImageVuln } from "../src/shared/images.ts";
import type { ProviderId } from "../src/shared/providers.ts";
import {
  buildImagesView,
  componentPage,
  DNS_LISTS,
  hostsByTarget,
  fixPlaces,
  imagePage,
  imagesView,
  scanOf,
  vulnPage as imageVulnPage,
  workloadPage,
} from "../src/server/images.ts";
import { latestScans, repos as repoRows } from "../src/server/scope.ts";
import { licensePage, packagePage, sbomSummary, vulnPage as dependencyVulnPage } from "../src/server/sbom.ts";
import { Store } from "../src/store/db.ts";
import { type Account, Repo } from "../src/store/repo.ts";
import type { DoneScan } from "../src/store/scans.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

type Status = TableStatus | null;

/** What the writer would write for the two groups: rows and statuses by table and account. */
interface Projected {
  rows: Map<string, Map<string, Row[]>>;
  status: Map<string, Map<string, Status>>;
  /** image_key → use, by account: the entity pass's update of images.use. */
  use: Map<string, Map<string, string>>;
  /** Each account's units, by "<account>|<kind>". */
  units: Map<string, readonly string[]>;
}

const GROUPS = { code: codeProjectors, images: imageProjectors } as const;
const ACCOUNT = Object.values(GROUPS).flatMap((s) => s.account ?? []);
const UNIT = Object.values(GROUPS).flatMap((s) => s.unit ?? []);
const ENTITY = Object.values(GROUPS).flatMap((s) => s.entity ?? []);
/** Where the writer reads a unit table's status when a scan names no unit of its kind. */
const UNIT_STATUS = { image: imageStatuses, repository: repositoryStatuses } as const;
const OWN_TABLES = TABLES.filter((t) => t.group === "code" || t.group === "images");
const CODE: readonly ProviderId[] = ["github", "gitlab", "gitea"];
const IMAGE_TABLES = ["images", "image_tags", "image_builders", "image_components", "image_vulnerabilities", "image_secrets", "image_runtimes"];
const WORKLOAD_TABLES = ["workloads", "workload_load_balancers", "workload_hosts", "workload_containers"];
const PACKAGE_TABLES = ["dependencies", "dependency_usages", "dependency_vulnerabilities", "dependency_vulnerability_aliases", "dependency_licenses"];
const REPOSITORY_TABLES = [...PACKAGE_TABLES, "repository_parts", "repository_actions", "image_builds"];

const NOW = Date.now();
const TODAY = new Date(NOW).toISOString().slice(0, 10);

function put(p: Projected, table: string, accountId: string, rows: Iterable<Row>, status: Status): void {
  const byAccount = p.rows.get(table) ?? new Map<string, Row[]>();
  p.rows.set(table, byAccount);
  byAccount.set(accountId, [...(byAccount.get(accountId) ?? []), ...rows]);
  const statuses = p.status.get(table) ?? new Map<string, Status>();
  p.status.set(table, statuses);
  // Every unit of an account's scan carries its tables' statuses, so they must agree.
  if (statuses.has(accountId)) assert.deepEqual(statuses.get(accountId), status, `${table}: every output for ${accountId} gives one status`);
  else statuses.set(accountId, status);
}

function inputOf(repo: Repo, account: Account, scan: DoneScan | null, previousUse: ReadonlyMap<string, string> = new Map()): AccountInput {
  const settings = repo.settings.get();
  return {
    repo,
    account,
    entity: repo.entities.list().find((e) => e.id === account.entityId)!,
    entityAccounts: repo.accounts.list().filter((a) => a.entityId === account.entityId),
    scan,
    findings: scan ? repo.findings.forScan(scan.id, settings.slaDays) : [],
    previous: null,
    previousUse,
    book: repo.addresses.book(account.entityId),
    settings,
    today: TODAY,
    now: NOW,
  };
}

/**
 * Runs every projector of the two groups as the writer does: each account's own tables, then each unit its
 * scan names, then each entity's pass. `scans` replaces accounts' latest scans (null: none yet), in every pass: the
 * entity pass joins the scans it is given, as the writer gives it the scans it projected.
 */
function project(
  repo: Repo,
  o: { scans?: ReadonlyMap<string, DoneScan | null>; previousUse?: ReadonlyMap<string, ReadonlyMap<string, string>> } = {},
): Projected {
  const out: Projected = { rows: new Map(), status: new Map(), use: new Map(), units: new Map() };
  for (const entity of repo.entities.list()) {
    const accounts = repo.accounts.list().filter((a) => a.entityId === entity.id);
    const scans = new Map<string, DoneScan>();
    for (const account of accounts) {
      const scan = o.scans?.has(account.id) ? (o.scans.get(account.id) ?? null) : repo.scans.latest(account.id);
      if (scan) scans.set(account.id, scan);
      for (const p of ACCOUNT)
        for (const t of p.project(inputOf(repo, account, scan, o.previousUse?.get(account.id)))) put(out, t.table, account.id, t.rows, t.status ?? null);
      if (!scan) continue;
      for (const p of UNIT) {
        if (!p.tables.every((t) => applies(t, account.provider))) continue;
        const units = p.units(scan);
        out.units.set(`${account.id}|${p.kind}`, units);
        for (const unit of units) {
          const r = p.project({ repo, account, scan, unit, today: TODAY, now: NOW });
          assert.equal(r.unit, unit);
          assert.deepEqual(r.outputs.map((t) => t.table).sort(), [...p.tables].sort(), `a ${p.kind} unit gives every table of its kind`);
          for (const t of r.outputs) put(out, t.table, account.id, t.rows, t.status ?? null);
        }
        if (!units.length) for (const t of p.tables) put(out, t, account.id, [], UNIT_STATUS[p.kind](scan).get(t) ?? null);
      }
    }
    for (const p of ENTITY)
      for (const t of p.project({
        repo,
        entity,
        accounts,
        scans,
        book: repo.addresses.book(entity.id),
        settings: repo.settings.get(),
        today: TODAY,
        now: NOW,
      })) {
        if (!p.columns?.[t.table]) {
          put(out, t.table, t.accountId, t.rows, t.status ?? null);
          continue;
        }
        // An update of columns of a table the pass doesn't own: the key and those columns, and no status of its own.
        assert.equal(t.status, undefined);
        const use = out.use.get(t.accountId) ?? new Map<string, string>();
        out.use.set(t.accountId, use);
        for (const row of t.rows) {
          assert.deepEqual(Object.keys(row).sort(), ["image_key", ...p.columns[t.table]].sort());
          use.set(String(row.image_key), String(row.use));
        }
      }
  }
  return out;
}

const rowsOf = (p: Projected, table: string, accountId?: string): Row[] =>
  accountId ? (p.rows.get(table)?.get(accountId) ?? []) : [...(p.rows.get(table)?.values() ?? [])].flat();
const withAccount = (p: Projected, table: string): [string, Row][] =>
  [...(p.rows.get(table) ?? [])].flatMap(([accountId, rows]) => rows.map((r): [string, Row] => [accountId, r]));
const statusOf = (p: Projected, table: string, accountId: string): Status | undefined => p.status.get(table)?.get(accountId);
const sorted = (values: Iterable<string>): string[] => [...values].sort();
const coverageOfTable = (table: string): readonly string[] => TABLE_BY_NAME.get(table)?.coverage ?? [];
const accountOn = (repo: Repo, provider: ProviderId): Account => repo.accounts.list().find((a) => a.provider === provider)!;

/** A copy of an account's latest scan, changed by `edit`: the gaps a real scan would have. */
function changed(repo: Repo, accountId: string, edit: (snap: Partial<ScanSnapshot>) => void): DoneScan {
  const scan = repo.scans.latest(accountId)!;
  const copy: DoneScan = { ...scan, snap: structuredClone(scan.snap) };
  edit(copy.snap);
  return copy;
}

/** Marks a coverage source unreadable in a snapshot, and gives its label. */
function failing(snap: Partial<ScanSnapshot>, key: string): string {
  const c = snap.coverage?.find((x) => x.key === key);
  assert.ok(c, `the scan reads ${key}`);
  c.ok = false;
  return c.label;
}

/** A package with nothing but its name, version and type. */
const depPackage = (): DepPackage => ({
  name: "left-pad",
  version: "1.0.0",
  type: "npm",
  ecosystem: "npm",
  purl: null,
  locations: [],
  licenses: [],
  licenseRisk: null,
  usedBy: [],
  devOnly: false,
  vulns: [],
});

function checkCell(table: string, c: ColumnDef, v: Cell | undefined): void {
  const at = `${table}.${c.name}`;
  if (v === null || v === undefined) {
    assert.ok(c.nullable && v === null, `${at} isn't NULL`);
    return;
  }
  switch (c.type) {
    case "integer":
      assert.ok(typeof v === "bigint" || Number.isSafeInteger(v), `${at} is an integer`);
      break;
    case "real":
      assert.ok(typeof v === "number" && Number.isFinite(v), `${at} is a number`);
      break;
    case "boolean":
      assert.equal(typeof v, "boolean", `${at} is a boolean`);
      break;
    case "timestamp":
      assert.ok(typeof v === "string" && new Date(v).toISOString() === v, `${at} is an ISO timestamp`);
      break;
    case "date":
      assert.ok(typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v), `${at} is a date`);
      break;
    case "json":
      assert.ok(typeof v === "object", `${at} is an array or an object`);
      break;
    default:
      assert.equal(typeof v, "string", `${at} is text`);
  }
  if (c.values) assert.ok(c.values.includes(String(v)), `${at}: ${String(v)} is one of its values`);
}

describe("the projectors of code, dependencies, images and workloads", () => {
  let mock: Awaited<ReturnType<typeof scannedMock>>;
  let repo: Repo;
  let projected: Projected;
  before(async () => {
    mock = await scannedMock({ entities: "full" });
    repo = mock.repo;
    projected = project(repo);
  });
  after(() => mock.cleanup());

  test("write exactly the catalog's tables of their groups, each once, in the pass the catalog gives each", () => {
    for (const [group, set] of Object.entries(GROUPS) as [TableGroup, (typeof GROUPS)[keyof typeof GROUPS]][]) {
      const written = [...(set.account ?? []), ...(set.unit ?? []), ...(set.entity ?? [])].flatMap((p) => [...p.tables]);
      assert.deepEqual(sorted(written), sorted(TABLES.filter((t) => t.group === group).map((t) => t.name)), `${group}: every table, once`);
      for (const p of set.account ?? []) {
        assert.equal(p.group, group);
        for (const t of p.tables) assert.ok(!TABLE_BY_NAME.get(t)!.unit && !TABLE_BY_NAME.get(t)!.entityPass, `${t} is an account's own table`);
      }
      for (const p of set.unit ?? []) {
        assert.equal(p.group, group);
        for (const t of p.tables) assert.equal(TABLE_BY_NAME.get(t)!.unit, p.kind, `${t} is replaced per ${p.kind}`);
      }
      for (const p of set.entity ?? []) for (const t of p.tables) assert.equal(TABLE_BY_NAME.get(t)!.entityPass, true, `${t} is the entity pass's`);
    }
    assert.deepEqual(imageProjectors.entity?.[0].columns, { images: ["use"] });
  });

  test("give rows with exactly their table's own columns, of their types, each key once in an account", () => {
    let rows = 0;
    for (const [table, byAccount] of projected.rows) {
      const t = TABLE_BY_NAME.get(table)!;
      const names = sorted(t.columns.map((c) => c.name));
      for (const [accountId, list] of byAccount) {
        const keys = new Set<string>();
        for (const row of list) {
          assert.deepEqual(sorted(Object.keys(row)), names, `${table}: a row has the table's own columns`);
          for (const c of t.columns) checkCell(table, c, row[c.name]);
          const key = JSON.stringify(t.key.map((c) => row[c]));
          assert.ok(!keys.has(key), `${table}: ${key} is in ${accountId} once`);
          keys.add(key);
          rows++;
        }
      }
    }
    assert.ok(rows > 100, "the mock gives rows to check");
    for (const t of OWN_TABLES) assert.ok(rowsOf(projected, t.name).length > 0, `the mock gives ${t.name} rows`);
  });

  test("give a status for every table that applies to a scanned account, and nothing where a table doesn't apply", () => {
    for (const account of repo.accounts.list()) {
      for (const t of OWN_TABLES) {
        const status = statusOf(projected, t.name, account.id);
        if (!applies(t.name, account.provider)) {
          assert.equal(status, undefined, `${t.name} doesn't apply to ${account.provider}`);
          assert.equal(projected.rows.get(t.name)?.has(account.id) ?? false, false);
          continue;
        }
        assert.notEqual(status, undefined, `${t.name} has a status for ${account.id}`);
        if (status) assert.ok(["partial", "unknown"].includes(status.state) && status.reason.length > 0);
      }
    }
  });

  test("say what the mock's scans read: images a scan had no time for or couldn't read leave the image tables partial", () => {
    const expect = (provider: ProviderId, tables: readonly string[], status: Status) => {
      const id = accountOn(repo, provider).id;
      for (const t of tables) assert.deepEqual(statusOf(projected, t, id), status, `${provider} ${t}`);
    };
    expect("aws", IMAGE_TABLES, { state: "partial", reason: "2 images not read yet, 5 couldn't be read" });
    expect("github", IMAGE_TABLES, { state: "partial", reason: "1 images not read yet, 1 couldn't be read" });
    expect("gitlab", IMAGE_TABLES, { state: "partial", reason: "0 images not read yet, 2 couldn't be read" });
    for (const p of ["alibaba", "gcp"] as const) expect(p, IMAGE_TABLES, null);
    for (const p of ["aws", "alibaba", "gcp"] as const) expect(p, WORKLOAD_TABLES, null);
    for (const p of CODE) expect(p, REPOSITORY_TABLES, null);
    for (const p of ["github", "gitlab"] as const) expect(p, ["pages_sites"], null);
    // A table's status says it isn't read; read is no status at all, as the writer records NULL.
    const aws = accountOn(repo, "aws");
    const outputs = ACCOUNT.flatMap((p) => [...p.project(inputOf(repo, aws, repo.scans.latest(aws.id)))]);
    const workloads = outputs.filter((o) => o.table === "workloads");
    assert.equal(workloads.length, 1);
    assert.equal("status" in workloads[0], false);
    assert.equal(outputs.filter((o) => o.table === "images")[0].status?.state, "partial");
  });

  test("dependencies are the packages the Dependencies page lists, repository by repository", () => {
    const scans = latestScans(repo, repo.resolveScope("e:1", null)!);
    const page = packagePage(repo, scans, {}, "name", 0, 1_000_000);
    const mine = new Map<string, Row>();
    for (const [accountId, r] of withAccount(projected, "dependencies")) mine.set(`${accountId}|${r.repository}|${r.ecosystem}|${r.name}|${r.version}`, r);
    assert.equal(mine.size, rowsOf(projected, "dependencies").length, "a package is one row in its repository");
    const uses = page.rows.flatMap((p) => p.uses.map((u) => ({ p, u, key: `${u.accountId}|${u.repo}|${p.ecosystem}|${p.name}|${p.version}` })));
    assert.ok(uses.length > 0);
    assert.deepEqual(sorted(mine.keys()), sorted(uses.map((x) => x.key)));
    for (const { p, u, key } of uses) {
      const r = mine.get(key)!;
      assert.equal(r.direct, u.direct, `${key}: direct`);
      assert.equal(r.dev_only, u.devOnly, `${key}: dev_only`);
      assert.deepEqual(r.locations, u.locations, `${key}: locations`);
      assert.equal(r.language, languageOf(p.ecosystem), `${key}: the language the page's filter gives it`);
      assert.equal(r.package_key, packageKey(p));
      // The page shows a package's own facts from the first repository that uses it, so they are this one's when it is the only one.
      if (p.uses.length === 1) {
        assert.deepEqual(r.licenses, p.licenses);
        assert.equal(r.license_risk, p.licenseRisk ?? null);
        assert.equal(r.purl, p.purl || null);
        assert.equal(r.vulns, p.vulns.length);
        assert.equal(r.worst_severity, p.worst);
        assert.equal(r.kev, p.kev);
      }
      const usages = rowsOf(projected, "dependency_usages", u.accountId).filter((x) => x.repository === u.repo && x.package_key === r.package_key);
      assert.deepEqual(sorted(usages.map((x) => `${x.direct}|${x.dev}`)), sorted(u.parts.map((x) => `${x.direct}|${x.dev}`)), `${key}: where it is used`);
    }

    // The summary the page opens with: unique packages, uses, languages and ecosystems.
    const summary = sbomSummary(repo, scans)!;
    const unique = new Map<string, Row>();
    for (const r of mine.values()) if (!unique.has(`${r.ecosystem}|${r.name}|${r.version}`)) unique.set(`${r.ecosystem}|${r.name}|${r.version}`, r);
    assert.equal(summary.packages, unique.size);
    assert.equal(summary.uses, mine.size);
    assert.equal(summary.vulnerable, [...unique.values()].filter((r) => Number(r.vulns) > 0).length);
    assert.equal(summary.exploited, [...unique.values()].filter((r) => r.kev === true).length);
    const tally = (of: (r: Row) => string) => {
      const n = new Map<string, number>();
      for (const r of unique.values()) n.set(of(r), (n.get(of(r)) ?? 0) + 1);
      return sorted([...n].map(([name, packages]) => `${name}=${packages}`));
    };
    assert.deepEqual(
      tally((r) => String(r.language)),
      sorted(summary.languages.map((l) => `${l.name}=${l.packages}`)),
    );
    assert.deepEqual(
      tally((r) => String(r.ecosystem)),
      sorted(summary.ecosystems.map((l) => `${l.name}=${l.packages}`)),
    );
  });

  test("dependency vulnerabilities, their aliases and licenses are what the Dependencies page's tabs list", () => {
    const scans = latestScans(repo, repo.resolveScope("e:1", null)!);
    const packages = new Map(withAccount(projected, "dependencies").map(([a, r]) => [`${a}|${r.repository}|${r.package_key}`, r]));
    const vulns = new Map<string, { packages: Set<string>; repos: Set<string>; aliases: Set<string>; severities: Set<string>; kev: boolean }>();
    for (const [a, v] of withAccount(projected, "dependency_vulnerabilities")) {
      const p = packages.get(`${a}|${v.repository}|${v.package_key}`);
      assert.ok(p, "a vulnerability is of a package in its repository");
      const e = vulns.get(String(v.vuln_id)) ?? { packages: new Set(), repos: new Set(), aliases: new Set(), severities: new Set(), kev: false };
      e.packages.add(`${p.ecosystem}|${p.name}|${p.version}`);
      e.repos.add(`${a}/${v.repository}`);
      e.severities.add(String(v.severity));
      e.kev ||= v.kev === true;
      vulns.set(String(v.vuln_id), e);
    }
    for (const [a, x] of withAccount(projected, "dependency_vulnerability_aliases")) {
      assert.notEqual(x.alias, x.vuln_id, "an alias is another ID");
      const of = rowsOf(projected, "dependency_vulnerabilities", a).some(
        (v) => v.repository === x.repository && v.package_key === x.package_key && v.vuln_id === x.vuln_id,
      );
      assert.ok(of, "an alias is of a vulnerability of the same package");
      vulns.get(String(x.vuln_id))!.aliases.add(String(x.alias));
    }
    const page = dependencyVulnPage(repo, scans, {}, 0, 1_000_000);
    assert.ok(page.rows.length > 0);
    assert.deepEqual(sorted(vulns.keys()), sorted(page.rows.map((v) => v.id)));
    for (const v of page.rows) {
      const e = vulns.get(v.id)!;
      assert.deepEqual(sorted(e.packages), sorted(new Set(v.packages.map((p) => `${p.ecosystem}|${p.name}|${p.version}`))), `${v.id}: its packages`);
      assert.equal(e.repos.size, v.repos, `${v.id}: its repositories`);
      for (const alias of v.aliases) if (alias !== v.id) assert.ok(e.aliases.has(alias), `${v.id}: found by ${alias}`);
      assert.ok(e.severities.has(v.severity), `${v.id}: its severity`);
      if (v.kev) assert.ok(e.kev, `${v.id}: known exploited`);
    }

    const licenses = licensePage(repo, scans, {}, 0, 1_000_000);
    const byLicense = new Map<string, Set<string>>();
    for (const [a, r] of withAccount(projected, "dependencies")) {
      const license = (r.licenses as string[]).join(" AND ");
      byLicense.set(license, (byLicense.get(license) ?? new Set()).add(`${r.ecosystem}|${r.name}|${r.version}`));
      const own = rowsOf(projected, "dependency_licenses", a).filter((l) => l.repository === r.repository && l.package_key === r.package_key);
      assert.deepEqual(sorted(own.map((l) => String(l.license))), sorted(new Set((r.licenses as string[]).filter(Boolean))), "a row per license it states");
    }
    assert.deepEqual(sorted(byLicense.keys()), sorted(licenses.rows.map((l) => l.license)));
    for (const l of licenses.rows) assert.equal(byLicense.get(l.license)!.size, l.packages, `${l.license || "no license"}: its packages`);
  });

  test("a repository's rows add up to its line on the Repositories page, and name its dependency findings", () => {
    const scans = latestScans(repo, repo.resolveScope("e:1", null)!).filter((s) => CODE.includes(s.account.provider));
    let lines = 0;
    for (const r of repoRows(scans) ?? []) {
      const d = r.dependencies;
      if (!d) continue;
      lines++;
      const accountId = r.accountId;
      assert.ok(accountId);
      const of = (table: string) => rowsOf(projected, table, accountId).filter((x) => x.repository === r.name);
      const code = of("repository_parts").filter((p) => p.workflows === false);
      assert.equal(code.length, d.parts, `${r.name}: parts`);
      assert.equal(code.filter((p) => (p.unpinned as string[]).length > 0).length, d.unlocked, `${r.name}: unlocked parts`);
      if (d.packages !== null) assert.equal(of("dependencies").length, d.packages, `${r.name}: packages`);
      if (d.vulnerable !== null) assert.equal(of("dependencies").filter((p) => Number(p.vulns) > 0).length, d.vulnerable, `${r.name}: vulnerable`);
      if (d.exploited !== null) assert.equal(of("dependency_vulnerabilities").filter((v) => v.kev === true).length, d.exploited, `${r.name}: exploited`);
      if (d.copyleft !== null) assert.equal(of("dependencies").filter((p) => p.license_risk === "strong").length, d.copyleft, `${r.name}: copyleft`);
      if (d.vulns)
        for (const s of ["critical", "high", "medium", "low"] as const)
          assert.equal(of("dependency_vulnerabilities").filter((v) => v.severity === s).length, d.vulns[s], `${r.name}: ${s}`);
    }
    assert.ok(lines >= 6);

    // A package's findings name it as finding_resource, in the repository that is their location.
    let findings = 0;
    for (const { account, scan } of scans)
      for (const f of repo.findings.forScan(scan.id, repo.settings.get().slaDays)) {
        if (!/^(GDP|GLD|TED)-00[123]$/.test(f.checkId)) continue;
        findings++;
        const named = rowsOf(projected, "dependencies", account.id).filter((r) => r.repository === f.zone && r.finding_resource === f.resource);
        assert.ok(named.length > 0, `${f.checkId} on ${f.resource} joins its package`);
      }
    assert.ok(findings > 0, "the mock has dependency findings to join");
  });

  test("repositories are units, and each repository's parts, actions and builds are its dependency view's", () => {
    for (const provider of CODE) {
      const account = accountOn(repo, provider);
      const scan = repo.scans.latest(account.id)!;
      const names = (scan.snap.repos ?? []).map((r) => r.name);
      assert.deepEqual(projected.units.get(`${account.id}|repository`), names.map(repositoryUnit));
      for (const name of names) {
        const view = repo.cache.get<{ dependencies: RepoDependencies }>(account.id, `deps:${name}`)?.dependencies;
        const of = (table: string) => rowsOf(projected, table, account.id).filter((x) => x.repository === name);
        if (!view) {
          for (const t of REPOSITORY_TABLES) assert.equal(of(t).length, 0, `${name} has no view, so no ${t}`);
          continue;
        }
        assert.deepEqual(sorted(of("repository_parts").map((p) => String(p.path))), sorted(view.parts.map((p) => p.path)));
        for (const p of view.parts) {
          const row = of("repository_parts").find((x) => x.path === p.path)!;
          assert.deepEqual(row.files, p.files);
          assert.deepEqual(row.ecosystems, p.ecosystems);
          assert.equal(row.lockfile, p.lockfile || null);
          assert.equal(row.workflows, p.workflows === true);
        }
        assert.deepEqual(
          sorted(of("repository_actions").map((x) => `${x.workflow}|${x.action}|${x.ref}`)),
          sorted(new Set(view.actions.map((x) => `${x.workflow}|${x.action}|${x.ref}`))),
        );
      }
    }
    // What GitHub publishes for the Images page is its repositories' image_builds.
    const github = accountOn(repo, "github");
    const builds = repo.scans.latest(github.id)!.snap.links?.githubImageBuilds ?? [];
    assert.ok(builds.length > 0);
    assert.deepEqual(
      sorted(
        rowsOf(projected, "image_builds", github.id).map(
          (r) => `${String(r.repository).toLowerCase()}|${r.registry}|${r.registry_kind}|${r.image_repository}|${r.workflow}`,
        ),
      ),
      sorted(builds.map((b) => `${b.repo.split("/")[1]}|${b.registry}|${b.kind}|${b.repository}|${b.workflow}`)),
    );
  });

  test("pages sites name the repository as repositories.name does, GitLab's by its path below the group", () => {
    const github = accountOn(repo, "github");
    const gitlab = accountOn(repo, "gitlab");
    assert.deepEqual(rowsOf(projected, "pages_sites", github.id), [{ hostname: "docs.mock.example", repository: "web" }]);
    // GitLab names the project "mock-labs/web".
    assert.equal(repo.scans.latest(gitlab.id)!.snap.links?.gitlabPages?.[0].repo, "mock-labs/web");
    assert.deepEqual(rowsOf(projected, "pages_sites", gitlab.id), [{ hostname: "handbook.mock-group.example", repository: "web" }]);
    for (const account of [github, gitlab]) {
      const names = new Set((repo.scans.latest(account.id)!.snap.repos ?? []).map((r) => r.name));
      for (const r of rowsOf(projected, "pages_sites", account.id)) assert.ok(names.has(String(r.repository)));
    }
    assert.equal(repo.scans.latest(github.id)!.snap.repos?.find((r) => r.name === "web")?.pages, "docs.mock.example");
  });

  test("images are the Images page's images, with use joined in the entity as the page joins it", () => {
    const view = buildImagesView(repo, repo.resolveScope("e:1", null)!, NOW);
    assert.equal(imagePage(repo, view, {}, 0, 10_000, true).total, view.images.length);
    assert.deepEqual(
      sorted(withAccount(projected, "images").map(([a, r]) => `${a}|${r.image_key}`)),
      sorted(view.images.map((i) => `${i.accountId}|${imageKeyOf(i.key)}`)),
    );
    let joined = 0;
    for (const i of view.images) {
      const image_key = imageKeyOf(i.key);
      const r = rowsOf(projected, "images", i.accountId).find((x) => x.image_key === image_key)!;
      const s = i.summary;
      assert.equal(projected.use.get(i.accountId)?.get(image_key), i.use, `${i.id}: use`);
      if (r.use !== i.use) joined++;
      assert.equal(r.registry, i.registry.toLowerCase());
      assert.equal(r.registry_kind, i.kind);
      assert.equal(r.image_repository, i.repository);
      assert.equal(r.image_ref, `${i.registry.toLowerCase()}/${i.repository}${i.digest ? `@${i.digest}` : `:${i.tags[0] ?? "latest"}`}`);
      assert.equal(r.location, i.region ?? null);
      assert.equal(r.digest, i.digest || null);
      assert.equal(r.own_registry, i.own);
      assert.equal(r.is_public, i.public ?? null);
      assert.equal(r.linked_repo, i.linkedRepo || null);
      assert.deepEqual(r.picked_because, i.why);
      assert.equal(r.error, i.error || null);
      assert.equal(r.scanned, !!s);
      assert.equal(r.packages, s ? s.packages : null);
      assert.equal(r.os, s ? s.os || null : null);
      assert.equal(r.os_eol, s ? s.eol : null);
      assert.equal(r.secrets, s ? s.secrets : null);
      assert.deepEqual(r.exploited, s ? s.exploited : null);
      for (const sev of ["critical", "high", "medium", "low"] as const) {
        assert.equal(r[`vulns_${sev}`], s ? s.vulns[sev] : null);
        assert.equal(r[`fixable_${sev}`], s ? s.fixable[sev] : null);
      }
      assert.equal(r.base_packages, s?.fromBase ? s.fromBase.packages : null);
      assert.deepEqual(
        sorted(rowsOf(projected, "image_tags", i.accountId).flatMap((t) => (t.image_key === image_key ? [String(t.tag)] : []))),
        sorted(new Set(i.tags)),
      );
      assert.deepEqual(
        sorted(
          rowsOf(projected, "image_runtimes", i.accountId).flatMap((t) => (t.image_key === image_key ? [`${t.name}|${t.version}|${t.eol}|${t.latest}`] : [])),
        ),
        sorted((s?.runtimes ?? []).map((t) => `${t.name}|${t.version}|${t.eol}|${t.latest}`)),
      );
      const builders = rowsOf(projected, "image_builders", i.accountId).filter((b) => b.image_key === image_key);
      assert.deepEqual(
        sorted(builders.map((b) => `${b.builder_full_name}|${b.builder_account_id}|${b.how}|${b.workflow}|${b.revision}`)),
        sorted(i.builtBy.map((b) => `${b.repo}|${b.accountId}|${b.how}|${b.workflow}|${b.revision}`)),
        `${i.id}: who builds it`,
      );
    }
    assert.ok(joined > 0, "the entity pass changes the use of images its workloads run");
    assert.ok(rowsOf(projected, "image_builders").length > 0);
    for (const b of rowsOf(projected, "image_builders")) {
      assert.equal(b.builder_full_name, String(b.builder_full_name).toLowerCase(), "as the Images page shows it");
      if (b.builder_account_id) {
        const names = (repo.scans.latest(String(b.builder_account_id))!.snap.repos ?? []).map((r) => r.name);
        assert.ok(names.includes(String(b.builder_repository)), `${b.builder_repository} joins repositories.name in its account`);
      }
    }
  });

  test("workloads, their hostnames, containers and load balancers are the Images page's Running tab", () => {
    const view = buildImagesView(repo, repo.resolveScope("e:1", null)!, NOW);
    assert.equal(workloadPage(view, {}, 0, 10_000).total, view.workloads.length);
    assert.deepEqual(
      sorted(withAccount(projected, "workloads").map(([a, r]) => `${a}|${r.workload_key}`)),
      sorted(view.workloads.map((w) => `${w.accountId}|${workloadKeyOf(w)}`)),
    );
    let scannedContainers = 0;
    for (const w of view.workloads) {
      const workload_key = workloadKeyOf(w);
      assert.equal(workload_key, `${w.region}|${w.kind}|${w.group ?? ""}|${w.name}`);
      const of = (table: string) => rowsOf(projected, table, w.accountId).filter((x) => x.workload_key === workload_key);
      const [r] = of("workloads");
      assert.deepEqual(r, {
        workload_key,
        kind: w.kind,
        name: w.name,
        workload_group: w.group || null,
        location: w.region,
        link: w.link || null,
        running: w.running,
        internet_facing: w.internet,
        via: w.via,
        // The resource row that lists it: test/data-project-images.test.ts checks it against the Resource finder's rule.
        resource_key: r.resource_key,
      });
      assert.deepEqual(sorted(of("workload_hosts").map((h) => String(h.hostname))), sorted(w.hosts));
      assert.deepEqual(sorted(of("workload_load_balancers").map((h) => String(h.dns_name))), sorted(new Set(w.loadBalancers)));
      const containers = of("workload_containers");
      assert.equal(containers.length, w.containers.length);
      for (const c of w.containers) {
        const row = containers.find((x) => x.container === c.name)!;
        assert.equal(row.image_ref, c.image);
        assert.equal(row.unscanned, c.unscanned || null);
        if (!c.imageId) {
          assert.equal(row.image_account_id, null);
          assert.equal(row.image_key, null);
          continue;
        }
        scannedContainers++;
        const at = c.imageId.indexOf("~");
        assert.equal(row.image_account_id, c.imageId.slice(0, at));
        assert.equal(row.image_key, imageKeyOf(c.imageId.slice(at + 1)));
        assert.ok(
          rowsOf(projected, "images", String(row.image_account_id)).some((i) => i.image_key === row.image_key),
          "it joins its images row",
        );
      }
    }
    assert.ok(scannedContainers > 0);
    assert.ok(rowsOf(projected, "workload_hosts").length > 0);
    for (const h of rowsOf(projected, "workload_hosts")) assert.equal(h.hostname, String(h.hostname).toLowerCase());
  });

  test("images are units, and each one's packages, vulnerabilities and credentials are its stored result's, as the Images page lists them", async () => {
    const view = buildImagesView(repo, repo.resolveScope("e:1", null)!, NOW);
    for (const provider of ["aws", "alibaba", "gcp", "github", "gitlab"] as const) {
      const account = accountOn(repo, provider);
      const entries = repo.scans.latest(account.id)!.snap.images?.images ?? [];
      assert.deepEqual(
        projected.units.get(`${account.id}|image`),
        entries.filter((e) => e.summary).map((e) => e.key),
      );
    }
    // The page names an image "<account>~<key>".
    const idOf = new Map(view.images.map((i) => [`${i.accountId}|${imageKeyOf(i.key)}`, i.id]));
    for (const i of view.images) {
      const scan = scanOf(repo, i);
      const image_key = imageKeyOf(i.key);
      const of = (table: string) => rowsOf(projected, table, i.accountId).filter((x) => x.image_key === image_key);
      if (!scan) {
        for (const t of ["image_components", "image_vulnerabilities", "image_secrets"]) assert.equal(of(t).length, 0, `${i.id} wasn't read, so no ${t}`);
        continue;
      }
      assert.deepEqual(
        sorted(of("image_vulnerabilities").map((v) => `${v.vuln_id}|${v.package_type}|${v.package_name}|${v.package_version}`)),
        sorted(new Set(scan.vulns.map((v) => `${v.id}|${v.type}|${v.pkg}|${v.version}`))),
      );
      assert.deepEqual(sorted(of("image_secrets").map((x) => `${x.kind}|${x.place}`)), sorted(new Set(scan.secrets.map((x) => `${x.kind}|${x.where}`))));
      const packages = new Set([...scan.packages.map((p) => `${p.type}|${p.name}|${p.version}`), ...scan.vulns.map((v) => `${v.type}|${v.pkg}|${v.version}`)]);
      assert.deepEqual(
        sorted(of("image_components").flatMap((c) => (String(c.kind).endsWith("package") ? [`${c.package_type}|${c.name}|${c.version}`] : []))),
        sorted(packages),
      );
    }

    // Components: the page's key for each row, and the images each is in.
    const pageKey = (r: Row): string =>
      r.kind === "os"
        ? `os|${[r.name, r.version].filter(Boolean).join(" ")}`
        : r.kind === "runtime"
          ? `runtime|${r.name}|${r.version}`
          : `${r.package_type}|${r.name}|${r.version}`;
    const inImages = new Map<string, { ids: Set<string>; base: (boolean | null)[] }>();
    for (const [a, c] of withAccount(projected, "image_components")) {
      const e = inImages.get(pageKey(c)) ?? { ids: new Set<string>(), base: [] };
      e.ids.add(idOf.get(`${a}|${c.image_key}`)!);
      e.base.push(c.in_base as boolean | null);
      inImages.set(pageKey(c), e);
    }
    const components = componentPage(repo, view, {}, 0, 100_000, true);
    assert.deepEqual(sorted(inImages.keys()), sorted(components.rows.map((c) => c.key)));
    for (const c of components.rows) {
      const e = inImages.get(c.key)!;
      assert.deepEqual(sorted(e.ids), sorted(c.images.map((i) => i.id)), `${c.key}: its images`);
      assert.equal(e.ids.size, c.imageCount);
      if (!e.base.includes(null))
        assert.equal(
          c.base,
          e.base.every((b) => b === true),
          `${c.key}: whether the base image brought it`,
        );
    }

    // Vulnerabilities: the images and packages each is in, whether it is exploited, and each package's fix.
    const older = (a: string | null, b: string | null) => (!a ? b : !b ? a : a.localeCompare(b, undefined, { numeric: true }) <= 0 ? a : b);
    const byVuln = new Map<string, { ids: Set<string>; fixes: Map<string, string | null>; kev: boolean }>();
    for (const [a, v] of withAccount(projected, "image_vulnerabilities")) {
      const e = byVuln.get(String(v.vuln_id)) ?? { ids: new Set<string>(), fixes: new Map<string, string | null>(), kev: false };
      e.ids.add(idOf.get(`${a}|${v.image_key}`)!);
      const pkg = `${v.package_type}|${v.package_name}|${v.package_version}`;
      e.fixes.set(pkg, e.fixes.has(pkg) ? older(e.fixes.get(pkg)!, v.fixed_in as string | null) : (v.fixed_in as string | null));
      e.kev ||= v.kev === true;
      byVuln.set(String(v.vuln_id), e);
    }
    const vulns = await imageVulnPage(repo, view, {}, 0, 100_000, true);
    assert.ok(vulns.rows.length > 0);
    assert.deepEqual(sorted(byVuln.keys()), sorted(vulns.rows.map((v) => v.id)));
    for (const v of vulns.rows) {
      const e = byVuln.get(v.id)!;
      assert.deepEqual(sorted(e.ids), sorted(v.images.map((i) => i.id)), `${v.id}: its images`);
      assert.deepEqual(
        sorted([...e.fixes].map(([k, f]) => `${k}|${f}`)),
        sorted(v.packages.map((p) => `${p.type}|${p.name}|${p.version}|${p.fixedIn}`)),
        `${v.id}: its packages`,
      );
      assert.equal(e.kev, v.kev, `${v.id}: known exploited`);
    }
  });

  test("NULL means what each column's description says", () => {
    const summaryColumns = ["os", "os_eol", "built_at", "size", "packages", "exploited", "secrets", "source_url", "revision", "scanned_at", "base_name"];
    let unread = 0;
    let baseKnown = 0;
    let baseUnknown = 0;
    for (const provider of ["aws", "alibaba", "gcp", "github", "gitlab"] as const) {
      const account = accountOn(repo, provider);
      for (const e of repo.scans.latest(account.id)!.snap.images?.images ?? []) {
        const image_key = imageKeyOf(e.key);
        const r = rowsOf(projected, "images", account.id).find((x) => x.image_key === image_key)!;
        assert.equal(r.location === null, e.region === null, "location: NULL for a registry without regions");
        if (!e.summary) {
          unread++;
          for (const c of [...summaryColumns, "vulns_critical", "fixable_high", "base_packages", "base_vulns"])
            assert.equal(r[c], null, `${c}: NULL when not scanned`);
          continue;
        }
        assert.equal(typeof r.packages, "number");
        assert.ok(Array.isArray(r.exploited));
        assert.equal(r.base_packages === null, !e.summary.fromBase, "base_packages: NULL when the base's layers can't be told apart");
        const scan = repo.cache.get<ImageScan>(account.id, e.key)!;
        const units = ["image_components", "image_vulnerabilities"].flatMap((t) => rowsOf(projected, t, account.id).filter((x) => x.image_key === image_key));
        assert.ok(units.length > 0);
        if (scan.baseLayers) baseKnown++;
        else baseUnknown++;
        for (const x of units) assert.equal(x.in_base === null, !scan.baseLayers, "in_base: NULL when the base's layers can't be told apart");
      }
    }
    assert.ok(unread > 0 && baseKnown > 0 && baseUnknown > 0, "the mock has each case");
    for (const c of rowsOf(projected, "image_components")) {
      assert.ok(c.licenses === null || (c.licenses as unknown[]).length > 0, "licenses: NULL, never [], when Trivy gave none");
      if (c.kind !== "app-package") assert.equal(c.ecosystem, null, "ecosystem: NULL for the OS, its packages and runtimes");
      if (c.kind === "os" || c.kind === "runtime") assert.equal(c.package_type, "");
    }
    for (const v of rowsOf(projected, "image_vulnerabilities")) assert.equal(v.cve, String(v.vuln_id).startsWith("CVE-") ? v.vuln_id : null);
    for (const d of rowsOf(projected, "dependencies")) {
      assert.equal(d.worst_severity === null, d.vulns === 0, "worst_severity: NULL without vulnerabilities");
      // language: languageOf, as the Dependencies page's filter gives it, so an ecosystem Keelson doesn't map is its own.
      assert.equal(d.language, d.ecosystem ? languageOf(String(d.ecosystem)) : null, "language: NULL only without an ecosystem");
    }
    assert.equal(repositoryRows("x", { packages: [{ ...depPackage(), ecosystem: "made-up" }] } as RepoDependencies).dependencies[0].language, "made-up");
    assert.equal(repositoryRows("x", { packages: [{ ...depPackage(), ecosystem: "" }] } as RepoDependencies).dependencies[0].language, null);
    // cve: the first CVE among the ID and its aliases, from the views the rows come from.
    for (const provider of CODE) {
      const account = accountOn(repo, provider);
      for (const name of (repo.scans.latest(account.id)!.snap.repos ?? []).map((r) => r.name)) {
        const view = repo.cache.get<{ dependencies: RepoDependencies }>(account.id, `deps:${name}`)?.dependencies;
        for (const p of view?.packages ?? [])
          for (const v of p.vulns) {
            const row = rowsOf(projected, "dependency_vulnerabilities", account.id).find(
              (x) => x.repository === name && x.package_key === packageKey(p) && x.vuln_id === v.id,
            )!;
            assert.equal(row.cve, [v.id, ...v.aliases].find((id) => id.startsWith("CVE-")) ?? null);
            assert.equal(row.fixed_in, v.fixedIn || null, "fixed_in: NULL with no fix yet");
          }
      }
    }
    for (const c of rowsOf(projected, "workload_containers"))
      assert.equal(c.image_account_id === null, c.image_key === null, "a scanned image names its account and key");
    // builder_account_id: a code host account of the image's own entity, or NULL when the builder's isn't connected.
    for (const [accountId, b] of withAccount(projected, "image_builders")) {
      if (b.builder_account_id === null) continue;
      const builder = repo.accounts.get(String(b.builder_account_id))!;
      assert.ok(CODE.includes(builder.provider) && builder.entityId === repo.accounts.get(accountId)!.entityId);
    }
  });

  test("a list a scan couldn't read gives no rows and unknown, never an empty table", () => {
    const aws = accountOn(repo, "aws");
    const github = accountOn(repo, "github");
    const unknown = (reason: string): Status => ({ state: "unknown", reason });
    const check = (scan: DoneScan, tables: readonly string[], status: Status, rows: readonly string[] = tables) => {
      const p = project(repo, { scans: new Map([[scan.account_id, scan]]) });
      for (const t of tables) assert.deepEqual(statusOf(p, t, scan.account_id), status, `${t}`);
      for (const t of rows) assert.deepEqual(rowsOf(p, t, scan.account_id), [], `${t} has no rows`);
      return p;
    };

    // A scan older than the list: nothing failed, so it says so.
    check(
      changed(repo, aws.id, (s) => delete s.images),
      IMAGE_TABLES,
      unknown("Scanned before Keelson kept this"),
    );
    // No image and the registry couldn't be read: the list isn't there.
    let label = "";
    check(
      changed(repo, aws.id, (s) => {
        s.images!.images = [];
        label = failing(s, "ecrImages");
      }),
      IMAGE_TABLES,
      unknown(`The latest scan couldn't read all of it: ${label}`),
    );
    // A workload list left out by a scan that couldn't read all of it, or by regions that refused the credential.
    const workloads = ["workloads", "workload_load_balancers", "workload_hosts", "workload_containers"];
    check(
      changed(repo, aws.id, (s) => delete s.links!.awsWorkloads),
      workloads,
      unknown("Scanned before Keelson kept this"),
    );
    check(
      changed(repo, aws.id, (s) => {
        delete s.links!.awsWorkloads;
        label = failing(s, "ecs");
      }),
      workloads,
      unknown(`The latest scan couldn't read all of it: ${label}`),
    );
    check(
      changed(repo, aws.id, (s) => {
        delete s.links!.awsWorkloads;
        s.resources = { ...s.resources!, skippedRegions: ["ap-east-1", "me-south-1"] };
      }),
      workloads,
      unknown("The latest scan couldn't read all of it: 2 regions refused the credential"),
    );
    // Pages sites and every repository table.
    check(
      changed(repo, github.id, (s) => delete s.links!.githubPages),
      ["pages_sites"],
      unknown("Scanned before Keelson kept this"),
    );
    check(
      changed(repo, github.id, (s) => {
        delete s.links!.githubPages;
        label = failing(s, "pages");
      }),
      ["pages_sites"],
      unknown(`The latest scan couldn't read all of it: ${label}`),
    );
    const before = changed(repo, github.id, (s) => delete s.repos);
    assert.deepEqual(codeProjectors.unit![0].units(before), []);
    check(before, REPOSITORY_TABLES, unknown("Scanned before Keelson kept this"));
    const unread = changed(repo, github.id, (s) => {
      for (const r of s.repos ?? []) r.dependencies = null;
      label = failing(s, "manifests");
    });
    for (const t of REPOSITORY_TABLES) assert.deepEqual(repositoryStatuses(unread).get(t), unknown(`The latest scan couldn't read all of it: ${label}`), t);

    // An account without a done scan.
    const none = project(repo, { scans: new Map([[aws.id, null]]) });
    for (const t of [...IMAGE_TABLES, ...workloads].filter((t) => !TABLE_BY_NAME.get(t)!.unit)) {
      assert.deepEqual(statusOf(none, t, aws.id), NOT_SCANNED, t);
      assert.deepEqual(rowsOf(none, t, aws.id), [], `${t} has no rows`);
    }
  });

  test("some of a table's sources unread leave it partial, with the rows the rest gave", () => {
    const aws = accountOn(repo, "aws");
    const github = accountOn(repo, "github");
    const partial = (reason: string): Status => ({ state: "partial", reason });
    let label = "";
    // imageStatuses' order: a coverage gap is said before images waiting or failed.
    const kev = changed(repo, aws.id, (s) => (label = failing(s, "kev")));
    let p = project(repo, { scans: new Map([[aws.id, kev]]) });
    for (const t of IMAGE_TABLES) assert.deepEqual(statusOf(p, t, aws.id), partial(`Couldn't read: ${label}`), t);
    assert.deepEqual(rowsOf(p, "images", aws.id), rowsOf(projected, "images", aws.id));
    for (const t of WORKLOAD_TABLES) assert.equal(statusOf(p, t, aws.id), null, `${t} doesn't depend on ${label}`);

    const eks = changed(repo, aws.id, (s) => (label = failing(s, "eks")));
    p = project(repo, { scans: new Map([[aws.id, eks]]) });
    for (const t of WORKLOAD_TABLES) assert.deepEqual(statusOf(p, t, aws.id), partial(`Couldn't read: ${label}`), t);
    assert.deepEqual(rowsOf(p, "workloads", aws.id), rowsOf(projected, "workloads", aws.id));

    const pages = changed(repo, github.id, (s) => (label = failing(s, "pages")));
    p = project(repo, { scans: new Map([[github.id, pages]]) });
    assert.deepEqual(statusOf(p, "pages_sites", github.id), partial(`Couldn't read: ${label}`));
    assert.equal(rowsOf(p, "pages_sites", github.id).length, 1);

    // Grype unread: the tables made from packages, not the parts, actions or builds.
    const grype = changed(repo, github.id, (s) => (label = failing(s, "grype")));
    for (const t of REPOSITORY_TABLES)
      assert.deepEqual(repositoryStatuses(grype).get(t), PACKAGE_TABLES.includes(t) ? partial(`Couldn't read: ${label}`) : null, t);
    const syft = changed(repo, github.id, (s) => (label = failing(s, "syft")));
    assert.deepEqual(repositoryStatuses(syft).get("repository_parts"), partial(`Couldn't read: ${label}`));
    assert.equal(repositoryStatuses(syft).get("repository_actions"), null);

    // Syft didn't run for some repositories, or for every one.
    const read = (repo.scans.latest(github.id)!.snap.repos ?? []).filter((r) => r.dependencies);
    const some = changed(repo, github.id, (s) => (s.repos!.find((r) => r.dependencies)!.dependencies!.packages = null));
    const all = changed(repo, github.id, (s) => {
      for (const r of s.repos!) if (r.dependencies) r.dependencies.packages = null;
    });
    for (const t of REPOSITORY_TABLES) {
      assert.deepEqual(repositoryStatuses(some).get(t), PACKAGE_TABLES.includes(t) ? partial("Dependencies weren't read for 1 repositories") : null, t);
      assert.deepEqual(
        repositoryStatuses(all).get(t),
        PACKAGE_TABLES.includes(t) ? { state: "unknown", reason: `Dependencies weren't read for ${read.length} repositories` } : null,
        t,
      );
    }
    // Files too large or too many: the packages are what was read.
    const cut = changed(repo, github.id, (s) => (s.repos!.find((r) => r.dependencies)!.dependencies!.partial = true));
    for (const t of REPOSITORY_TABLES)
      assert.deepEqual(repositoryStatuses(cut).get(t), t === "dependencies" ? partial("Some files were too large or too many to read") : null, t);
    // Every unit of the scan carries the same statuses, which the writer records once.
    p = project(repo, { scans: new Map([[github.id, cut]]) });
    assert.deepEqual(statusOf(p, "dependencies", github.id), partial("Some files were too large or too many to read"));
  });

  test("repositories without dependency files and a missing Grype or Grant are partial, not unknown: their list was read", () => {
    const github = accountOn(repo, "github");
    const partial = (reason: string): Status => ({ state: "partial", reason });
    for (const key of ["grant", "grype", "syft"]) {
      let label = "";
      const scan = changed(repo, github.id, (s) => {
        for (const r of s.repos ?? []) r.dependencies = null;
        label = failing(s, key);
      });
      for (const t of REPOSITORY_TABLES) {
        const status = repositoryStatuses(scan).get(t);
        if (coverageOfTable(t).includes(key)) assert.deepEqual(status, partial(`Couldn't read: ${label}`), `${t} without ${key}`);
        else assert.equal(status, null, `${t} doesn't depend on ${key}`);
      }
    }
    // The files couldn't be listed: nothing was read, which is unknown, whatever else failed beside it.
    let labels: string[] = [];
    const unlisted = changed(repo, github.id, (s) => {
      for (const r of s.repos ?? []) r.dependencies = null;
      labels = [failing(s, "manifests"), failing(s, "grant")];
    });
    for (const t of REPOSITORY_TABLES) {
      const mine = labels.filter((_, i) => coverageOfTable(t).includes(["manifests", "grant"][i]));
      assert.deepEqual(repositoryStatuses(unlisted).get(t), { state: "unknown", reason: `The latest scan couldn't read all of it: ${mine.join(", ")}` }, t);
    }
  });

  test("workload_hosts holds every hostname that reaches a workload, not the ten the page shows", () => {
    const aws = accountOn(repo, "aws");
    const cloudflare = repo.accounts.list().find((a) => a.provider === "cloudflare" && a.entityId === aws.entityId)!;
    assert.ok(cloudflare, "the AWS account's entity has a Cloudflare account");
    const w = repo.scans.latest(aws.id)!.snap.links!.awsWorkloads!.find((x) => x.loadBalancers.length)!;
    assert.ok(w, "a workload behind a load balancer");
    const added = Array.from({ length: 25 }, (_, i) => `h${String(i).padStart(2, "0")}.many.example`);
    const dns = changed(repo, cloudflare.id, (s) => {
      s.links!.cloudflareDns = [
        ...(s.links!.cloudflareDns ?? []),
        ...added.map((host) => ({ host, zone: "many.example", type: "CNAME", target: w.loadBalancers[0], proxied: false })),
      ];
    });
    const p = project(repo, { scans: new Map([[cloudflare.id, dns]]) });
    const hosts = rowsOf(p, "workload_hosts", aws.id)
      .filter((h) => h.workload_key === workloadKeyOf(w))
      .map((h) => String(h.hostname));
    assert.ok(hosts.length > 25, `${hosts.length} hostnames`);
    for (const h of added) assert.ok(hosts.includes(h), `${h} reaches the workload`);
    assert.equal(new Set(hosts).size, hosts.length, "each hostname once");
    assert.equal(statusOf(p, "workload_hosts", aws.id), null, "read in full");
    // Every one the page's join finds, which the page shows the first ten of.
    const entityOnly = hostsByTarget(
      repo.accounts
        .list()
        .filter((a) => a.entityId === aws.entityId)
        .flatMap((a) => DNS_LISTS.flatMap((k) => (a.id === cloudflare.id ? dns : repo.scans.latest(a.id))?.snap.links?.[k] ?? [])),
    );
    assert.deepEqual(sorted(hosts), sorted(new Set(w.loadBalancers.flatMap(entityOnly))));
  });

  test("the entity pass joins the scans the writer gives it, not one that finished since", () => {
    const aws = accountOn(repo, "aws");
    const latest = repo.scans.latest(aws.id)!;
    // An older scan of the account: its workloads and images had other names.
    const older = changed(repo, aws.id, (s) => {
      for (const w of s.links!.awsWorkloads!) w.name = `old-${w.name}`;
      for (const e of s.images!.images) e.key = `${e.key}-old`;
    });
    const p = project(repo, { scans: new Map([[aws.id, older]]) });
    const workloadKeys = new Set(older.snap.links!.awsWorkloads!.map(workloadKeyOf));
    const imageKeys = new Set(older.snap.images!.images.map((e) => imageKeyOf(e.key)));
    const newer = new Set(latest.snap.images!.images.map((e) => imageKeyOf(e.key)));
    for (const t of ["workload_hosts", "workload_containers"]) {
      assert.ok(rowsOf(p, t, aws.id).length > 0, `${t} has rows`);
      for (const r of rowsOf(p, t, aws.id)) assert.ok(workloadKeys.has(String(r.workload_key)), `${t}: ${String(r.workload_key)} is the older scan's`);
    }
    assert.ok(rowsOf(p, "image_builders", aws.id).length > 0);
    for (const r of rowsOf(p, "image_builders", aws.id)) assert.ok(imageKeys.has(String(r.image_key)), "image_builders: the older scan's images");
    const use = p.use.get(aws.id)!;
    assert.deepEqual(sorted(use.keys()), sorted(rowsOf(p, "images", aws.id).map((r) => String(r.image_key))), "use updates the images rows written");
    for (const k of use.keys()) assert.ok(!newer.has(k));
    // Containers name the images rows of the scans the pass was given.
    for (const c of rowsOf(p, "workload_containers"))
      if (c.image_account_id === aws.id) assert.ok(imageKeys.has(String(c.image_key)), "a container's image is the older scan's");
  });

  test("an image's use is the one stored until the entity pass joins its workloads", () => {
    const aws = accountOn(repo, "aws");
    const scan = repo.scans.latest(aws.id)!;
    const entries = scan.snap.images!.images;
    const images: AccountProjector = imageProjectors.account!.find((p) => p.tables.includes("images"))!;
    const first = imageKeyOf(entries[0].key);
    const out = [...images.project(inputOf(repo, aws, scan, new Map([[first, "internet"]])))].find((t) => t.table === "images")!;
    const rows = [...out.rows];
    assert.equal(rows.find((r) => r.image_key === first)!.use, "internet");
    // An image new to the account is pulled or stored, by when it was last pulled.
    for (const e of entries.slice(1)) assert.equal(rows.find((r) => r.image_key === imageKeyOf(e.key))!.use, usageOf(e, [], NOW));
    assert.ok(rows.some((r) => r.use === "pulled") && rows.some((r) => r.use === "stored"));

    assert.match(first, /^[0-9a-f]{16}$/);
    assert.equal(imageKeyOf(entries[0].key), first, "the same while the image is the same");
    assert.notEqual(imageKeyOf(entries[1].key), first);
  });

  test("Trivy's package types map to the ecosystems the Images page finds a fix in the code by", () => {
    const vuln = (type: string): ImageVuln => ({
      id: "CVE-2026-0001",
      pkg: "left-pad",
      version: "1.0.0",
      type,
      layer: "app",
      path: null,
      fixedIn: "1.0.1",
      status: "fixed",
      severity: "high",
      cvss: 7.5,
      kev: false,
      title: "",
      url: null,
      base: false,
    });
    const code = (ecosystem: string): RepoDependencies => ({
      repo: "web",
      generatedAt: 0,
      languages: null,
      parts: [],
      actions: [],
      partial: false,
      packages: [
        {
          name: "left-pad",
          version: "1.0.0",
          type: "x-unmapped",
          ecosystem,
          purl: null,
          locations: [],
          licenses: [],
          licenseRisk: null,
          usedBy: [],
          devOnly: false,
          vulns: [],
        },
      ],
    });
    assert.ok(TRIVY_TYPES.length >= 20);
    for (const type of TRIVY_TYPES) {
      const ecosystem = ecosystemOfTrivyType(type);
      assert.ok(ecosystem, type);
      assert.equal(fixPlaces([vuln(type)], [code(ecosystem)])[0].where, "code", `${type} is ${ecosystem} on the Images page too`);
      assert.equal(fixPlaces([vuln(type)], [code("Nowhere")])[0].where, "build", `the Images page looks for ${type} only in ${ecosystem}`);
    }
    for (const type of ["debian", "alpine", "rpm", "conda-pkg", "julia", "constructor", "toString"]) {
      assert.equal(ecosystemOfTrivyType(type), null, type);
      if (!["constructor", "toString"].includes(type))
        assert.equal(fixPlaces([vuln(type)], [code("Nowhere")])[0].where, "code", `the Images page doesn't map ${type} either`);
    }
  });

  test("buildImagesView makes the Images page's view afresh and keeps nothing; imagesView still keeps its own", () => {
    const scope = repo.resolveScope("e:1", null)!;
    const kept = imagesView(repo, scope, NOW);
    assert.equal(imagesView(repo, scope, NOW), kept);
    const a = buildImagesView(repo, scope, NOW);
    const b = buildImagesView(repo, scope, NOW);
    assert.notEqual(a, b);
    assert.notEqual(a, kept);
    assert.equal(imagesView(repo, scope, NOW), kept, "building a view doesn't replace the kept one");
    assert.equal(a.signature, kept.signature);
    assert.deepEqual(
      a.images.map((i) => `${i.id}|${i.use}`),
      kept.images.map((i) => `${i.id}|${i.use}`),
    );
    assert.deepEqual(
      a.workloads.map((w) => `${w.accountId}|${workloadKeyOf(w)}|${w.hosts.join(",")}`),
      kept.workloads.map((w) => `${w.accountId}|${workloadKeyOf(w)}|${w.hosts.join(",")}`),
    );
  });

  test("projectors only read: on a read-only store, as the writer opens it, they give the same rows", () => {
    const readOnly = new Repo(Store.openReadOnly(join(mock.dataDir, "keelson.db")));
    try {
      assert.throws(() => readOnly.cache.put(accountOn(repo, "github").id, "probe", { x: 1 }), "the store refuses writes");
      const again = project(readOnly);
      assert.deepEqual(again.rows, projected.rows);
      assert.deepEqual(again.status, projected.status);
      assert.deepEqual(again.use, projected.use);
    } finally {
      readOnly.store.close();
    }
  });
});
