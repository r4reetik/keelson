// What runs inside the account's EC2 instances, from AWS's own views of them:
// Amazon Inspector's package vulnerability findings, where Inspector scans the
// instance, and otherwise Systems Manager's inventory of installed packages, which
// Keelson matches with Grype against the distribution's own security data, so a
// backported fix counts as fixed. Every read is in SecurityAudit: Inspector's
// BatchGetAccountStatus, ListCoverage and ListFindings, and Systems Manager's
// DescribeInstanceInformation and ListInventoryEntries. Nothing that starts a scan
// or an export is ever sent.
//
// Only conclusions are kept: each vulnerability's ID, the package and version it
// is in, the fixed version, and the installed versions of network software
// (SERVICE_PACKAGES), which Sonar compares with what Shodan saw from outside. An
// instance's inventory is kept in the account's cache and read again only when
// Systems Manager captured a newer one.

import type { AwsClient, Json } from "./client.ts";
import { AwsError } from "./client.ts";
import type { AwsHost, AwsInventory, AwsRegion } from "./types.ts";
import { matchInstalled } from "../../core/sbom/index.ts";
import { AnchoreError, anchore } from "../../core/anchore.ts";
import { kev } from "../../core/kev.ts";
import { applyExploitation, exploitData } from "../../core/exploit-data.ts";
import { byEpss, byLikely } from "../../shared/exploitation.ts";
import type { ProgressEvent } from "../../core/types.ts";
import type { AccountCache } from "../../store/repo.ts";
import type { DepVuln } from "../../shared/dependencies.ts";
import { servicePackageOf, type HostPackage, type HostVuln, type HostVulnSeverity } from "../../shared/hosts.ts";
import { notInstalled } from "../../shared/tools.ts";

/** At most this many instances a region have their inventory read. */
const MAX_INSTANCES = 200;
/** Inspector's findings a region, the worst first: past it, every instance there is `truncated`. */
const MAX_FINDINGS = 10_000;
/** Pages of one instance's inventory (50 packages each). */
const MAX_INVENTORY_PAGES = 100;
const CONCURRENCY = 6;
const INVENTORY_KEY = "ssminv:";

type Family = "deb" | "rpm";
/** Systems Manager's platform names, as Syft (and so Grype) names the distribution, and the purl namespace of its packages. */
const DISTROS: [RegExp, string, Family, string][] = [
  [/^ubuntu/i, "ubuntu", "deb", "ubuntu"],
  [/^debian/i, "debian", "deb", "debian"],
  [/^amazon linux/i, "amzn", "rpm", "amazon"],
  [/^red hat/i, "rhel", "rpm", "redhat"],
  [/^centos/i, "centos", "rpm", "centos"],
  [/^rocky/i, "rocky", "rpm", "rocky"],
  [/^alma/i, "almalinux", "rpm", "almalinux"],
  [/^oracle/i, "ol", "rpm", "oracle"],
  [/^(sles|suse)/i, "sles", "rpm", "suse"],
];

export interface Distro {
  id: string;
  versionID: string;
  family: Family;
  namespace: string;
}

/** The distribution Grype should judge an instance's packages by, from Systems Manager's platform name and version; null when it can't. */
export function distroOf(name: string | null, version: string | null): Distro | null {
  const hit = DISTROS.find(([re]) => re.test(name ?? ""));
  if (!hit || !version) return null;
  const [, id, family, namespace] = hit;
  // Ubuntu, SUSE and Amazon Linux 1 are named by their version as it is; the rest by their major version.
  const versionID = id === "ubuntu" || id === "sles" || /^20\d\d\.\d\d$/.test(version) ? version : version.split(".")[0];
  return { id, versionID, family, namespace };
}

/** An installed package as Systems Manager lists it: dpkg's or RPM's version with its epoch and release. */
interface Installed {
  name: string;
  version: string;
  arch: string;
}

/** One instance's inventory, as kept in the cache. */
interface Inventory {
  at: string;
  packages: Installed[];
  partial: boolean;
}

/** The version a package manager compares: "1:8.9p1-3ubuntu0.6", "8.7p1-38.amzn2023.0.4". */
export function fullVersion(e: { Version?: unknown; Release?: unknown; Epoch?: unknown }): string {
  const version = String(e.Version ?? "");
  const release = String(e.Release ?? "");
  const epoch = String(e.Epoch ?? "");
  const withRelease = release && !version.endsWith(`-${release}`) ? `${version}-${release}` : version;
  return epoch && epoch !== "0" && !withRelease.includes(":") ? `${epoch}:${withRelease}` : withRelease;
}

/** A Syft-shaped artifact for Grype. A network service's package names its source package, which distributions' security data is keyed by. */
export function artifactOf(p: Installed, d: Distro): Json {
  const service = servicePackageOf(p.name);
  const source = service?.source(p.name, d.family) ?? null;
  const qualifiers = `arch=${encodeURIComponent(p.arch || "noarch")}&distro=${d.id}-${d.versionID}`;
  const base = { name: p.name, version: p.version, foundBy: "keelson-inventory", locations: [], licenses: [], language: "", cpes: [] };
  if (d.family === "deb")
    return {
      ...base,
      type: "deb",
      purl: `pkg:deb/${d.namespace}/${encodeURIComponent(p.name)}@${encodeURIComponent(p.version)}?${qualifiers}`,
      metadataType: "dpkg-db-entry",
      metadata: { package: p.name, source: source ?? "", version: p.version, sourceVersion: "", architecture: p.arch },
    };
  const [epoch, rest] = p.version.includes(":") ? [p.version.split(":")[0], p.version.slice(p.version.indexOf(":") + 1)] : [null, p.version];
  const dash = rest.lastIndexOf("-");
  const version = dash > 0 ? rest.slice(0, dash) : rest;
  const release = dash > 0 ? rest.slice(dash + 1) : "";
  return {
    ...base,
    type: "rpm",
    purl: `pkg:rpm/${d.namespace}/${encodeURIComponent(p.name)}@${encodeURIComponent(p.version)}?${qualifiers}`,
    metadataType: "rpm-db-entry",
    metadata: {
      name: p.name,
      version,
      epoch: epoch ? Number(epoch) : null,
      architecture: p.arch,
      release,
      sourceRpm: source ? `${source}-${version}-${release}.src.rpm` : "",
    },
  };
}

const arr = (v: unknown): Json[] => (Array.isArray(v) ? v : []);
const when = (v: unknown): string | null => {
  if (typeof v === "number" && Number.isFinite(v)) return new Date(v * 1000).toISOString();
  if (typeof v === "string" && v && Number.isFinite(Date.parse(v))) return new Date(v).toISOString();
  return null;
};
const RANK: Record<HostVulnSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
const severityOf = (s: unknown): HostVulnSeverity => {
  const v = String(s ?? "").toLowerCase();
  return v === "critical" || v === "high" || v === "medium" || v === "low" ? v : v === "informational" ? "low" : "unknown";
};
/** Known exploited first, then the ones likely to be (a public exploit, or EPSS of 10% or more), then the worst, by EPSS within a severity, then by ID. */
const ordered = (list: HostVuln[]) =>
  list.sort((a, b) => Number(b.kev) - Number(a.kev) || byLikely(a, b) || RANK[b.severity] - RANK[a.severity] || byEpss(a, b) || a.id.localeCompare(b.id));

/** The network software among an inventory's packages, as `software`. */
const softwareOf = (packages: Installed[]): HostPackage[] =>
  packages.filter((p) => servicePackageOf(p.name)).map((p) => ({ name: p.name, version: p.version }));

/** What Inspector says about a region's instances: which it scans and its findings for each. Null when it couldn't be read. */
interface InspectorView {
  covered: Map<string, { scannedAt: string | null; os: string | null }>;
  findings: Map<string, HostVuln[]>;
  truncated: boolean;
}

async function readInspector(client: AwsClient, region: string, accountId: string, cves: Set<string> | null): Promise<InspectorView | null> {
  const off: InspectorView = { covered: new Map(), findings: new Map(), truncated: false };
  try {
    const status = await client.restPost("inspector2", region, "BatchGetAccountStatus", { accountIds: [accountId] });
    const failed = arr(status?.failedAccounts).find((f) => f?.errorCode === "ACCESS_DENIED");
    if (failed) throw new AwsError(403, "AccessDeniedException", String(failed.errorMessage ?? "Inspector refused to say whether it scans this account"));
    // Inspector off, or turning on or off: nothing it says about instances is current.
    if (arr(status?.accounts)[0]?.resourceState?.ec2?.status !== "ENABLED") {
      client.note("inspector", true);
      return off;
    }
    const view: InspectorView = { covered: new Map(), findings: new Map(), truncated: false };
    const ec2 = [{ comparison: "EQUALS", value: "AWS_EC2_INSTANCE" }];
    let token: string | undefined;
    for (let page = 0; page < 100; page++) {
      const body = await client.restPost("inspector2", region, "ListCoverage", { maxResults: 200, filterCriteria: { resourceType: ec2 }, nextToken: token });
      for (const c of arr(body?.coveredResources)) {
        if (c?.scanType && c.scanType !== "PACKAGE") continue;
        if (c?.scanStatus?.statusCode !== "ACTIVE" || typeof c.resourceId !== "string") continue;
        const platform = c.resourceMetadata?.ec2?.platform;
        view.covered.set(c.resourceId, { scannedAt: when(c.lastScannedAt), os: typeof platform === "string" ? platform : null });
      }
      token = body?.nextToken || undefined;
      if (!token) break;
    }
    if (view.covered.size) {
      let read = 0;
      token = undefined;
      const filterCriteria = {
        resourceType: ec2,
        findingType: [{ comparison: "EQUALS", value: "PACKAGE_VULNERABILITY" }],
        findingStatus: [{ comparison: "EQUALS", value: "ACTIVE" }],
      };
      do {
        const body = await client.restPost("inspector2", region, "ListFindings", {
          maxResults: 100,
          filterCriteria,
          sortCriteria: { field: "SEVERITY", sortOrder: "DESC" },
          nextToken: token,
        });
        for (const f of arr(body?.findings)) {
          read++;
          const d = f?.packageVulnerabilityDetails;
          if (!d?.vulnerabilityId) continue;
          const id = String(d.vulnerabilityId);
          const aliases = arr(d.relatedVulnerabilities)
            .map(String)
            .filter((a) => a && a !== id);
          for (const r of arr(f.resources)) {
            if (r?.type !== "AWS_EC2_INSTANCE" || typeof r.id !== "string") continue;
            const list = view.findings.get(r.id) ?? [];
            for (const p of arr(d.vulnerablePackages)) {
              if (!p?.name) continue;
              const fixed = String(p.fixedInVersion ?? "");
              list.push({
                id,
                aliases,
                pkg: String(p.name),
                version: fullVersion({ Version: p.version, Release: p.release, Epoch: p.epoch }),
                fixedIn: fixed && fixed !== "NotAvailable" ? fixed : null,
                severity: severityOf(f.severity),
                kev: !!cves && [id, ...aliases].some((x) => cves.has(x)),
              });
            }
            view.findings.set(r.id, list);
          }
        }
        token = body?.nextToken || undefined;
        if (token && read >= MAX_FINDINGS) view.truncated = true;
      } while (token && !view.truncated);
    }
    client.note("inspector", true);
    return view;
  } catch (e) {
    // Inspector isn't offered in this region: there is nothing it could say.
    if (e instanceof AwsError && e.noEndpoint) return off;
    client.note("inspector", false, e);
    return null;
  }
}

/** The instances Systems Manager manages in a region, with their operating system. Null when it couldn't be read. */
async function readManaged(client: AwsClient, region: string): Promise<Map<string, { name: string | null; version: string | null; linux: boolean }> | null> {
  const out = new Map<string, { name: string | null; version: string | null; linux: boolean }>();
  try {
    let token: string | undefined;
    for (let page = 0; page < 50; page++) {
      const body = await client.rpc("ssm", region, "DescribeInstanceInformation", { MaxResults: 50, NextToken: token });
      for (const i of arr(body?.InstanceInformationList)) {
        if (typeof i?.InstanceId !== "string" || (i.ResourceType && i.ResourceType !== "EC2Instance")) continue;
        out.set(i.InstanceId, {
          name: typeof i.PlatformName === "string" ? i.PlatformName : null,
          version: typeof i.PlatformVersion === "string" ? i.PlatformVersion : null,
          linux: i.PlatformType === "Linux",
        });
      }
      token = body?.NextToken || undefined;
      if (!token) break;
    }
    return out;
  } catch (e) {
    if (e instanceof AwsError && e.noEndpoint) return out;
    client.note("ssmInventory", false, e);
    return null;
  }
}

/**
 * One instance's installed packages (AWS:Application), from the cache when Systems Manager hasn't captured a newer
 * inventory: its first page says when the inventory was captured. Null when it has none; throws when it can't be read.
 */
async function readInventory(client: AwsClient, region: string, id: string, cache: AccountCache): Promise<Inventory | null> {
  const key = `${INVENTORY_KEY}${region}/${id}`;
  const kept = cache.get<Inventory>(key);
  const packages: Installed[] = [];
  let at: string | null = null;
  let token: string | undefined;
  let partial = false;
  for (let page = 0; ; page++) {
    if (page >= MAX_INVENTORY_PAGES) {
      partial = true;
      break;
    }
    const body = await client.rpc("ssm", region, "ListInventoryEntries", { InstanceId: id, TypeName: "AWS:Application", MaxResults: 50, NextToken: token });
    at ??= when(body?.CaptureTime);
    if (page === 0 && kept && at && kept.at === at) return kept;
    for (const e of arr(body?.Entries))
      if (e?.Name && e.Version) packages.push({ name: String(e.Name), version: fullVersion(e), arch: String(e.Architecture ?? "") });
    token = body?.NextToken || undefined;
    if (!token) break;
  }
  if (!at || !packages.length) {
    cache.delete(key);
    return null;
  }
  const inventory = { at, packages, partial };
  cache.put(key, inventory);
  return inventory;
}

async function pool<T>(items: T[], fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(CONCURRENCY, items.length) }, async () => {
      while (next < items.length) await fn(items[next++]);
    }),
  );
}

const fromGrype = (v: DepVuln, p: Installed, cves: Set<string> | null): HostVuln => ({
  id: v.id,
  aliases: v.aliases,
  pkg: p.name,
  version: p.version,
  fixedIn: v.fixedIn,
  severity: v.severity,
  kev: v.kev || (!!cves && [v.id, ...v.aliases].some((x) => cves.has(x))),
  // Grype's database carries FIRST's score too: it stands until FIRST's own file, which is newer, is applied.
  ...(v.epss != null ? { epss: v.epss, ...(v.percentile != null ? { percentile: v.percentile } : {}) } : {}),
});

/** What a region's instances hold, as far as Inspector and Systems Manager say. */
async function readRegion(
  client: AwsClient,
  inv: AwsInventory,
  r: AwsRegion,
  o: { cache: AccountCache; cves: Set<string> | null },
): Promise<{ hosts: AwsHost[]; matching: { host: AwsHost; distro: Distro; packages: Installed[] }[] }> {
  const running = new Set((r.instances ?? []).filter((i) => i.running).map((i) => i.id));
  const [inspector, managed] = await Promise.all([readInspector(client, r.name, inv.accountId, o.cves), readManaged(client, r.name)]);
  const inventories = new Map<string, Inventory | null>();
  let inventoryFailed = false;
  if (managed) {
    const linux = [...managed].filter(([id, m]) => running.has(id) && m.linux).slice(0, MAX_INSTANCES);
    await pool(linux, async ([id]) => {
      try {
        inventories.set(id, await readInventory(client, r.name, id, o.cache));
      } catch (e) {
        inventoryFailed = true;
        client.note("ssmInventory", false, e);
      }
    });
    if (!inventoryFailed) client.note("ssmInventory", true);
    // Inventories of instances Systems Manager no longer manages here are dropped.
    for (const key of o.cache.keys(`${INVENTORY_KEY}${r.name}/`)) if (!managed.has(key.slice(`${INVENTORY_KEY}${r.name}/`.length))) o.cache.delete(key);
  }

  const hosts: AwsHost[] = [];
  const matching: { host: AwsHost; distro: Distro; packages: Installed[] }[] = [];
  for (const id of running) {
    const m = managed?.get(id);
    const os = m?.name ? [m.name, m.version].filter(Boolean).join(" ") : null;
    const inventory = inventories.get(id) ?? null;
    const covered = inspector?.covered.get(id);
    if (covered && inspector) {
      hosts.push({
        id,
        region: r.name,
        via: "scanner",
        scannedAt: covered.scannedAt,
        os: os ?? covered.os,
        software: inventory ? softwareOf(inventory.packages) : null,
        vulns: dedupe(inspector.findings.get(id) ?? []),
        truncated: inspector.truncated,
      });
      continue;
    }
    const distro = m ? distroOf(m.name, m.version) : null;
    if (!inventory || !distro) continue;
    const host: AwsHost = {
      id,
      region: r.name,
      via: "inventory",
      scannedAt: inventory.at,
      os,
      software: softwareOf(inventory.packages),
      vulns: [],
      truncated: inventory.partial,
    };
    matching.push({ host, distro, packages: inventory.packages });
  }
  return { hosts, matching };
}

/** One entry per vulnerability and package: Inspector lists a finding per vulnerability, which can name several packages. */
function dedupe(list: HostVuln[]): HostVuln[] {
  const seen = new Map<string, HostVuln>();
  for (const v of list) if (!seen.has(`${v.id}|${v.pkg}`)) seen.set(`${v.id}|${v.pkg}`, v);
  return ordered([...seen.values()]);
}

/**
 * Reads what the running instances hold and records it on the inventory (`inv.hosts`) for the checks and for Sonar.
 * Instances Inspector scans get its findings; Linux instances with an inventory and no Inspector are matched with Grype,
 * once per distribution for every instance on it. An instance whose inside couldn't be read isn't listed.
 */
export async function scanAwsHosts(
  client: AwsClient,
  inv: AwsInventory,
  o: { cache: AccountCache; toolDir: string | null; onProgress: (p: ProgressEvent) => void },
): Promise<void> {
  const regions = inv.regions.filter((r) => r.instances?.some((i) => i.running));
  if (!regions.length) {
    inv.hosts = [];
    return;
  }
  o.onProgress({ phase: "Reading what Amazon Inspector and Systems Manager know about instances" });
  let cves: Set<string> | null = null;
  try {
    cves = await kev.load(o.toolDir);
    client.note("kev", true);
  } catch (e) {
    client.note("kev", false, e);
  }
  const read = await Promise.all(regions.map((r) => readRegion(client, inv, r, { cache: o.cache, cves })));
  const hosts = read.flatMap((x) => x.hosts);
  const matching = read.flatMap((x) => x.matching);
  if (matching.length) {
    const bin = anchore.path("grype");
    if (!bin) client.note("grype", false, new AnchoreError(notInstalled("Grype")));
    else {
      o.onProgress({ phase: "Matching instances' packages with Grype" });
      // One Grype run per distribution, over the packages every instance on it has.
      const groups = new Map<string, { distro: Distro; items: typeof matching }>();
      for (const m of matching) {
        const key = `${m.distro.id}|${m.distro.versionID}`;
        const g = groups.get(key) ?? { distro: m.distro, items: [] };
        g.items.push(m);
        groups.set(key, g);
      }
      try {
        for (const { distro, items } of groups.values()) {
          const artifacts = new Map<string, Json>();
          for (const m of items)
            for (const p of m.packages) {
              const a = artifactOf(p, distro);
              artifacts.set(a.purl, a);
            }
          const { vulns } = await matchInstalled(bin, [...artifacts.values()], distro, o.toolDir);
          for (const m of items) {
            const found: HostVuln[] = [];
            for (const p of m.packages) for (const v of vulns.get(artifactOf(p, distro).purl) ?? []) found.push(fromGrype(v, p, cves));
            m.host.vulns = dedupe(found);
            hosts.push(m.host);
          }
        }
        client.note("grype", true);
      } catch (e) {
        client.note("grype", false, e);
      }
    }
  }
  // How likely each is to be exploited: FIRST's EPSS and the public exploits, by any ID the vulnerability goes by. A
  // server's vulnerabilities are made anew by every scan, so with the reads turned off there is nothing kept to clear,
  // and what Grype's own database says stays.
  const likely = hosts.some((h) => h.vulns.length) ? await exploitData.load(o.toolDir).catch(() => null) : null;
  if (likely && !Object.values(likely.sources).every((x) => x === "off"))
    for (const h of hosts) {
      let moved = false;
      for (const v of h.vulns) if (applyExploitation(v, [v.id, ...v.aliases], likely)) moved = true;
      if (moved) ordered(h.vulns);
    }
  inv.hosts = hosts;
  inv.unreadable = [...client.coverage.values()].filter((c) => !c.ok).map((c) => c.key);
}
