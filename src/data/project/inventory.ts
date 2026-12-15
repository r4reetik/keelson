// The projectors of the inventory tables: pure functions from an account's latest
// done scan to the rows of its resources (with the ranges they let in, the findings that
// name them and the regions that hold them), what a cloud resource runs as and what guards
// it, what the clouds read inside their servers, AWS's regions, Cloudflare's zones and audit
// log, Vercel's projects, repositories, Workspace's users and groups, and what other
// platforms recognise the account by. Rows are what the pages show for the same scan
// (src/server/scope.ts), and each projector says when a table isn't read in full,
// since only it knows which part of the snapshot a table comes from. network.ts shares the
// helpers exported here. src/data/project/index.ts puts every module's set together.

import { namedBy, namedById, type ScanSnapshot } from "../../shared/api.ts";
import { TABLE_BY_NAME } from "../../shared/data/catalog.ts";
import type { TableDef, TableGroup } from "../../shared/data/types.ts";
import { formatAddress, parseAddress } from "../../shared/cidr.ts";
import { likelyExploited } from "../../shared/exploitation.ts";
import { HOST_VULN_LINKS, type HostVulnLink, MAX_HOST_VULNS } from "../../shared/hosts.ts";
import type { ProviderId } from "../../shared/providers.ts";
import type { StoredFinding } from "../../store/findings.ts";
import { resourceKeyFinder, resourceKeys } from "./keys.ts";
import type { AccountInput, AccountProjector, ProjectorSet, Row, TableOutput } from "./types.ts";

export type Snap = Partial<ScanSnapshot>;
export type Status = NonNullable<TableOutput["status"]>;

/** Where a finding without a location is: the Map pools findings by `zone ?? "Global"`, as resource rows name it. */
const GLOBAL = "Global";

// ── Shared with network.ts ──────────────────────────────────────────────────────────

/** The table's definition in the catalog. */
export function tableDef(name: string): TableDef {
  const t = TABLE_BY_NAME.get(name);
  if (!t) throw new Error(`The catalog has no table named ${name}.`);
  return t;
}

/** Whether a table applies to a platform (TableDef.platforms): one that doesn't has no rows and no table_status there. */
export const appliesTo = (t: TableDef, platform: ProviderId): boolean => t.platforms === "all" || t.platforms.includes(platform);

export const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** What an account without a done scan has in every table. */
export const NOT_SCANNED: Status = { state: "unknown", reason: "Not scanned yet" };

/** Labels of the sources behind a table (TableDef.coverage) that the scan couldn't read, once each, in the scan's order. */
export function coverageGaps(snap: Snap, t: TableDef): string[] {
  const keys = new Set(t.coverage ?? []);
  const out: string[] = [];
  for (const c of snap.coverage ?? []) if (!c.ok && c.key && keys.has(c.key) && !out.includes(c.label)) out.push(c.label);
  return out;
}

/** Regions that refused the credential, as the resource view and AWS's Regions page record them. */
export function refusedRegions(snap: Snap): string[] {
  return [...new Set([...(snap.resources?.skippedRegions ?? []), ...(snap.regions ?? []).filter((r) => r.skipped).map((r) => r.name)])];
}

/**
 * Why a cloud left a list out when its coverage is fine: AWS and Alibaba Cloud publish their addresses, origins,
 * endpoints and load balancers only when every region could be read (`complete` in their views). Null without one.
 */
export function refusedCause(snap: Snap): string | null {
  const n = refusedRegions(snap).length;
  return n ? `${plural(n, "region", "regions")} refused the credential` : null;
}

/** The table_status of a table whose list the snapshot doesn't hold: the coverage it lacks, else `cause`, else a scan older than the list. */
export function absent(snap: Snap, t: TableDef, cause: string | null = null): Status {
  const gaps = coverageGaps(snap, t);
  const why = gaps.length ? gaps.join(", ") : cause;
  return { state: "unknown", reason: why ? `The latest scan couldn't read all of it: ${why}` : "Scanned before Keelson kept this" };
}

/** The table_status of a table whose list is there: partial for a coverage gap, or, with `regions`, for regions that refused; else read. */
export function present(snap: Snap, t: TableDef, o: { regions?: boolean } = {}): Status | undefined {
  const gaps = coverageGaps(snap, t);
  if (gaps.length) return { state: "partial", reason: `Couldn't read: ${gaps.join(", ")}` };
  const n = o.regions ? refusedRegions(snap).length : 0;
  return n ? { state: "partial", reason: `${plural(n, "region", "regions")} refused the credential` } : undefined;
}

/** A table's rows, keeping the first of each key: a key is unique in an account, and the store refuses a second. */
export class Keyed {
  readonly def: TableDef;
  readonly rows: Row[] = [];
  readonly #seen = new Set<string>();
  constructor(table: string) {
    this.def = tableDef(table);
  }
  /** False when a row with the same key came first. */
  add(row: Row): boolean {
    const key = JSON.stringify(this.def.key.map((c) => row[c] ?? null));
    if (this.#seen.has(key)) return false;
    this.#seen.add(key);
    this.rows.push(row);
    return true;
  }
}

/** A table's output: its rows, and its status when it isn't read in full. */
export const out = (t: Keyed, status?: Status): TableOutput => (status ? { table: t.def.name, rows: t.rows, status } : { table: t.def.name, rows: t.rows });

/** A table whose list the scan left out: no rows, and `unknown` with why, never an empty table. */
export const missing = (t: Keyed, status: Status): TableOutput => ({ table: t.def.name, rows: [], status });

/**
 * A projector of tables that apply to the same platforms. `build` runs for an account with a done scan on one of them
 * and gives each table's rows and status; an account without a scan gets "Not scanned yet" in each, and one on another
 * platform gets nothing.
 */
export function projector(group: TableGroup, tables: readonly string[], build: (input: AccountInput, snap: Snap) => TableOutput[]): AccountProjector {
  const defs = tables.map(tableDef);
  return {
    group,
    tables,
    project(input) {
      const applies = new Set(defs.filter((t) => appliesTo(t, input.account.provider)).map((t) => t.name));
      if (!applies.size) return [];
      if (!input.scan) return [...applies].map((table) => ({ table, rows: [], status: NOT_SCANNED }));
      return build(input, input.scan.snap).filter((o) => applies.has(o.table));
    },
  };
}

/** An address as the tables keep inet values: canonical (src/shared/cidr.ts), or null when it isn't one. */
export function canonicalIp(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const a = parseAddress(value);
  return a ? formatAddress(a.n, a.v6) : null;
}

/** A DNS name as the tables keep it: lowercase, without the root's dot. */
export const host = (name: string): string => name.trim().toLowerCase().replace(/\.$/, "");

/** A time as the tables keep timestamps: ISO in UTC, a time without a zone read as UTC; null when it isn't one. */
export function isoTime(value: unknown): string | null {
  if (typeof value === "number") return Number.isFinite(value) ? new Date(value).toISOString() : null;
  if (typeof value !== "string") return null;
  let text = value.trim();
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(text)) text = `${text.replace(" ", "T")}Z`;
  const ms = Date.parse(text);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

// KeyMaker lives in keys.ts, beside the resource keys; network.ts and the tests import it from here too.
export { KeyMaker } from "./keys.ts";

// ── Resources ───────────────────────────────────────────────────────────────────────

/** Every text an ID or a name could equal in namedBy or namedById: the whole, what each pair of brackets holds, and what is before and after each space. */
function candidates(text: string): Set<string> {
  const found = new Set([text]);
  const opens: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === " ") {
      found.add(text.slice(0, i));
      found.add(text.slice(i + 1));
    } else if (c === "(") opens.push(i);
    else if (c === ")") for (const o of opens) found.add(text.slice(o + 1, i));
  }
  return found;
}

/**
 * An account's current findings by location, under every text a resource row's ID or name could equal in the Map's
 * rule (`matched` in mapView, src/server/map.ts). A row looks up its ID and name and keeps the candidates the rule
 * itself accepts, so it gets exactly the findings the Map gives it without testing every finding of its location.
 */
export class FindingIndex {
  readonly #findings: readonly StoredFinding[];
  readonly #places = new Map<string, Map<string, number[]>>();
  constructor(findings: readonly StoredFinding[], accountId: string) {
    this.#findings = findings;
    findings.forEach((f, i) => {
      if (f.accountId !== accountId) return;
      const place = f.zone ?? GLOBAL;
      let texts = this.#places.get(place);
      if (!texts) this.#places.set(place, (texts = new Map()));
      for (const text of candidates(f.resource ?? "")) {
        const at = texts.get(text);
        if (at) at.push(i);
        else texts.set(text, [i]);
      }
    });
  }
  /** Fingerprints of the findings in `place` that name the row, in the findings' order: by its ID alone when `byId`, else by its ID or name. */
  naming(place: string, id: string, name: string, byId: boolean): string[] {
    const texts = this.#places.get(place);
    if (!texts) return [];
    const hits = new Set([...(texts.get(id) ?? []), ...(byId ? [] : (texts.get(name) ?? []))]);
    const out: string[] = [];
    for (const i of [...hits].sort((a, b) => a - b)) {
      const f = this.#findings[i];
      const text = f.resource ?? "";
      if ((byId ? namedById(text, id) : namedBy(text, id, name)) && !out.includes(f.fingerprint)) out.push(f.fingerprint);
    }
    return out;
  }
}

const RESOURCE_TABLES = ["resources", "resource_ranges", "resource_findings", "resource_regions"] as const;

const resources = projector("inventory", RESOURCE_TABLES, (input, snap) => {
  const [rows, ranges, named, regions] = RESOURCE_TABLES.map((t) => new Keyed(t));
  const view = snap.resources;
  if (!view) return [rows, ranges, named, regions].map((t) => missing(t, absent(snap, t.def)));
  const keys = resourceKeys(view.rows);
  const index = new FindingIndex(input.findings, input.account.id);
  for (const [i, r] of view.rows.entries()) {
    const key = keys[i];
    // The Map and the page treat an empty exposure as none.
    const exposure = r.exposure || null;
    const admits = input.book.admits(r.ranges);
    rows.add({
      resource_key: key,
      kind: r.kind,
      resource_group: r.group,
      resource_id: r.id,
      name: r.name,
      location: r.region,
      exposure,
      internet_facing: exposure !== null,
      facts: r.facts ?? [],
      link: r.link || null,
      by_id: r.byId === true,
      lets_in: admits?.labels ?? null,
      identity_kind: r.identity?.kind ?? null,
      identity_name: r.identity?.name ?? null,
      identity_admin: r.identity ? r.identity.admin === true : null,
      identity_escalates: r.identity ? r.identity.escalates === true : null,
      identity_limited_by: r.identity?.limit ?? null,
    });
    for (const x of admits?.ranges ?? []) ranges.add({ resource_key: key, cidr: x.range, labels: x.labels, whole: x.whole });
    for (const fingerprint of index.naming(r.region, r.id, r.name, r.byId === true)) named.add({ resource_key: key, fingerprint });
  }
  // view.emptyRegions isn't carried: TableOutput.status takes only partial or unknown, and a table read in full has no
  // reason, so naming the empty regions there would mark the whole table partial.
  const skipped = new Set(view.skippedRegions ?? []);
  for (const g of view.regions ?? [])
    regions.add({ location: g.name, label: g.label ?? null, resources: skipped.has(g.name) ? null : g.resources, skipped: skipped.has(g.name) });
  for (const name of skipped) regions.add({ location: name, label: null, resources: null, skipped: true });
  return [
    out(rows, present(snap, rows.def, { regions: true })),
    out(ranges, present(snap, ranges.def)),
    out(named, present(snap, named.def)),
    out(regions, present(snap, regions.def, { regions: true })),
  ];
});

// ── What a cloud resource runs as, what guards it, and what is inside its servers ────

const CLOUD_TABLES = ["resource_identity_data", "resource_guards", "servers", "server_addresses", "server_vulnerabilities"] as const;

/** The kind of row a security group is, which a guard's own row is found by (AWS's resource view). */
const SECURITY_GROUP = "Security group";

/**
 * The source each platform's scans note from the release that kept identities and guards on resource rows: a scan
 * without it was made before, so a row without them says nothing, and the two tables are unknown rather than empty.
 * AWS's organization source is read by every scan since (`readOptional`, noted whether it was read or not).
 */
const IDENTITIES_KEPT_WITH: Partial<Record<ProviderId, string>> = { aws: "organization" };

/** Whether a scan predates identities and guards on its resource rows. */
function beforeIdentities(snap: Snap, platform: ProviderId): boolean {
  const mark = IDENTITIES_KEPT_WITH[platform];
  return !!mark && !(snap.coverage ?? []).some((c) => c.key === mark);
}

/** A server's key: its location and its ID in its cloud. */
const serverKeyOf = (link: Pick<HostVulnLink, "region" | "resource">): string => `${link.region}|${link.resource}`;

/**
 * Why server_vulnerabilities may not hold all of a server's vulnerabilities, or null: its inside view is incomplete, or
 * it published as many as are kept.
 */
function serversShort(lists: readonly HostVulnLink[]): string | null {
  const truncated = new Set<string>();
  const capped = new Set<string>();
  for (const h of lists) {
    if (h.truncated) truncated.add(serverKeyOf(h));
    // At the cap, a server can't be told from one with more: `ids` is by ID while the list is by ID and package, so a
    // CVE cut off for one package can still be published for another.
    if (h.vulns.length >= MAX_HOST_VULNS) capped.add(serverKeyOf(h));
  }
  const why: string[] = [];
  if (truncated.size) why.push(`${plural(truncated.size, "server's", "servers'")} inside couldn't be read in full`);
  if (capped.size)
    why.push(`${plural(capped.size, "server has", "servers have")} at least ${MAX_HOST_VULNS} vulnerabilities, of which the first ${MAX_HOST_VULNS} are kept`);
  return why.length ? why.join("; ") : null;
}

const clouds = projector("inventory", CLOUD_TABLES, (input, snap) => {
  const [identity, guards, servers, addresses, vulns] = CLOUD_TABLES.map((t) => new Keyed(t));
  // A platform Keelson doesn't fill these on yet: no rows, and the writer says why (TableDef.filledBy).
  const filled = (t: Keyed) => !t.def.filledBy || t.def.filledBy.includes(input.account.provider);
  const outputs: TableOutput[] = [];

  const view = snap.resources;
  if (!view || beforeIdentities(snap, input.account.provider))
    outputs.push(...[identity, guards].map((t) => (filled(t) ? missing(t, absent(snap, t.def)) : out(t))));
  else {
    const keys = resourceKeys(view.rows);
    const finder = resourceKeyFinder(view.rows);
    for (const [i, r] of view.rows.entries()) {
      for (const d of r.identity?.data ?? [])
        identity.add({ resource_key: keys[i], data_kind: d.kind, every_one: d.all === true, names: [...(d.names ?? [])], more_names: d.more ?? 0 });
      for (const id of r.guardedBy ?? []) guards.add({ resource_key: keys[i], guard_id: id, guard_key: finder.find(r.region, id, SECURITY_GROUP) });
    }
    outputs.push(...[identity, guards].map((t) => out(t, filled(t) ? present(snap, t.def, { regions: true }) : undefined)));
  }

  // Every list of what a cloud read inside its servers; another cloud joins by naming its list in HOST_VULN_LINKS.
  const lists = HOST_VULN_LINKS.map((k) => snap.links?.[k]).filter((l): l is HostVulnLink[] => Array.isArray(l));
  const serverTables = [servers, addresses, vulns];
  if (!lists.length) outputs.push(...serverTables.map((t) => (filled(t) ? missing(t, absent(snap, t.def)) : out(t))));
  else {
    const hosts = lists.flat();
    const finder = resourceKeyFinder(view?.rows ?? []);
    for (const h of hosts) {
      const key = serverKeyOf(h);
      servers.add({
        server_key: key,
        location: h.region,
        resource_id: h.resource,
        resource_key: finder.find(h.region, h.resource),
        read_by: h.via,
        source: h.source,
        scanned_at: isoTime(h.scannedAt),
        os: h.os || null,
        software: h.software ? h.software.map((p) => ({ name: p.name, version: p.version })) : null,
        vuln_ids: [...h.ids],
        truncated: h.truncated === true,
      });
      const ip = canonicalIp(h.ip);
      if (ip) addresses.add({ ip, server_key: key });
      for (const v of h.vulns)
        vulns.add({
          server_key: key,
          vuln_id: v.id,
          cve: v.id.startsWith("CVE-") ? v.id : null,
          package_name: v.pkg,
          package_version: v.version,
          aliases: [...v.aliases],
          fixed_in: v.fixedIn || null,
          severity: v.severity,
          kev: v.kev === true,
          epss: v.epss ?? null,
          epss_percentile: v.percentile ?? null,
          // Absent or empty alike: a read that found nothing drops the field, so NULL is "none names it" as on images.
          public_exploits: v.exploits?.length ? [...v.exploits] : null,
          likely_exploited: likelyExploited(v),
        });
    }
    const short = serversShort(hosts);
    const status = (t: Keyed, extra?: Status): Status | undefined => (filled(t) ? (present(snap, t.def, { regions: true }) ?? extra) : undefined);
    outputs.push(
      out(servers, status(servers)),
      out(addresses, status(addresses)),
      out(vulns, status(vulns, short ? { state: "partial", reason: short } : undefined)),
    );
  }
  return outputs;
});

const awsRegions = projector("inventory", ["aws_regions"], (_input, snap) => {
  const regions = new Keyed("aws_regions");
  if (!snap.regions) return [missing(regions, absent(snap, regions.def))];
  for (const r of snap.regions)
    regions.add({
      location: r.name,
      guard_duty: r.guardDuty ?? null,
      skipped: r.skipped === true,
      resources: (r.resources ?? []).map((x) => ({ label: x.label, count: x.count })),
    });
  return [out(regions, present(snap, regions.def, { regions: true }))];
});

// ── Cloudflare ──────────────────────────────────────────────────────────────────────

/** A managed ruleset's state as the Zones page reads it: true, false, or "n/a" when the plan doesn't have it. */
const onOff = (v: boolean | "n/a" | null | undefined): string | null => (v === true ? "on" : v === false ? "off" : v === "n/a" ? "n/a" : null);

const cloudflare = projector("inventory", ["cloudflare_zones", "cloudflare_audit_events"], (_input, snap) => {
  const zones = new Keyed("cloudflare_zones");
  const events = new Keyed("cloudflare_audit_events");
  const outputs: TableOutput[] = [];
  if (!snap.zones) outputs.push(missing(zones, absent(snap, zones.def)));
  else {
    for (const z of snap.zones)
      zones.add({
        name: z.name,
        plan: z.plan ?? "",
        plan_name: z.planName ?? "",
        status: z.status ?? "",
        paused: z.paused === true,
        proxied_zone: z.proxiedZone === true,
        records: z.records ?? 0,
        proxied: z.proxied ?? 0,
        ssl: z.ssl ?? null,
        min_tls: z.minTls ?? null,
        always_https: z.alwaysHttps ?? null,
        tls13: z.tls13 ?? null,
        dnssec: z.dnssec ?? null,
        ai_bots: z.aiBots ?? null,
        security_level: z.securityLevel ?? null,
        hsts: z.hsts ?? null,
        bot_protection: z.botProtection ?? null,
        page_shield: z.pageShield ?? null,
        leaked_credentials: z.leakedCredentials ?? null,
        caa: z.caa ?? null,
        waf_managed: onOff(z.wafManaged),
        owasp: onOff(z.owasp),
        rate_limit_rules: z.rateLimitRules ?? null,
        requests_30d: z.traffic ? z.traffic.requests : null,
        cached_requests_30d: z.traffic ? z.traffic.cachedRequests : null,
        threats_30d: z.traffic ? z.traffic.threats : null,
        bytes_30d: z.traffic ? z.traffic.bytes : null,
      });
    outputs.push(out(zones, present(snap, zones.def)));
  }
  // The audit log couldn't be read when the view says it isn't available: its empty list isn't "no changes".
  const activity = snap.activity;
  if (!activity?.available) outputs.push(missing(events, absent(snap, events.def)));
  else {
    activity.events.forEach((e, i) => {
      const happenedAt = isoTime(e.when);
      if (!happenedAt) return;
      events.add({
        event_no: i,
        happened_at: happenedAt,
        actor: e.actor ?? "",
        actor_type: e.actorType ?? null,
        ip: canonicalIp(e.ip),
        event_type: e.type ?? "",
        info: e.info ?? "",
        ok: e.ok === true,
        resource: e.resource ?? "",
        location: e.zone ?? null,
        event_category: e.category ?? "",
        routine: e.routine === true,
        destructive: e.destructive === true,
      });
    });
    // A scan keeps at most 500 events of its window (activityView); the rest were read but not kept.
    const total = Math.max(activity.total ?? 0, activity.events.length);
    const kept: Status | undefined =
      events.rows.length < total ? { state: "partial", reason: `The latest scan kept ${events.rows.length} of the ${total} events in its window` } : undefined;
    outputs.push(out(events, present(snap, events.def) ?? kept));
  }
  return outputs;
});

// ── Vercel ──────────────────────────────────────────────────────────────────────────

const vercel = projector("inventory", ["vercel_projects", "vercel_project_domains"], (_input, snap) => {
  const projects = new Keyed("vercel_projects");
  const domains = new Keyed("vercel_project_domains");
  if (!snap.projects) return [missing(projects, absent(snap, projects.def)), missing(domains, absent(snap, domains.def))];
  // Vercel's links leave the list out when a project's domains couldn't be read; the projects' own lists are then empty.
  const published = snap.links?.vercelDomains;
  const protects = new Map((published ?? []).map((d) => [`${d.projectId}|${d.host.toLowerCase()}`, d.protectsDeploymentUrls]));
  for (const p of snap.projects) {
    projects.add({
      project_id: p.id,
      name: p.name,
      framework: p.framework ?? null,
      node_version: p.nodeVersion ?? null,
      git: p.git ?? null,
      previews: p.previews ?? "",
      production_urls: p.productionUrls ?? "",
      firewall: p.firewall ?? null,
      managed_rules: p.managedRules ?? null,
      env_vars: p.envVars ?? null,
      sensitive_env_vars: p.sensitiveEnvVars ?? null,
      git_fork_protection: p.gitForkProtection ?? null,
    });
    for (const d of p.domains ?? []) domains.add({ project_id: p.id, domain: d, protects_deployment_urls: protects.get(`${p.id}|${d.toLowerCase()}`) ?? null });
  }
  const unread: Status | undefined = published ? undefined : { state: "partial", reason: "The latest scan couldn't read every project's domains" };
  return [out(projects, present(snap, projects.def)), out(domains, present(snap, domains.def) ?? unread)];
});

// ── Repositories ────────────────────────────────────────────────────────────────────

const repositories = projector("inventory", ["repositories"], (_input, snap) => {
  const repos = new Keyed("repositories");
  if (!snap.repos) return [missing(repos, absent(snap, repos.def))];
  const links = snap.links ?? {};
  // As the Repositories page names the owner: the row's own, else the GitHub organization the scan shares.
  const org = links.githubOrgs?.[0] ?? null;
  // Whether a change needs a reviewed pull or merge request is published as "<owner>/<name>", lowercase.
  const reviewed = new Map<string, boolean>();
  for (const r of links.githubRepos ?? []) reviewed.set(r.repo.toLowerCase(), r.reviewed);
  for (const p of links.gitlabProjects ?? []) reviewed.set(p.repo.toLowerCase(), p.reviewed);
  for (const r of snap.repos) {
    const owner = r.owner ?? org;
    const d = r.dependencies ?? null;
    repos.add({
      name: r.name,
      owner,
      url: r.url ?? null,
      visibility: r.visibility,
      archived: r.archived === true,
      default_branch: r.defaultBranch ?? "",
      protection: r.protection ?? null,
      secret_scanning: r.secretScanning ?? null,
      push_protection: r.pushProtection ?? null,
      secret_alerts: r.alerts?.secrets ?? null,
      dependabot_alerts: r.alerts?.dependabot ?? null,
      code_scanning_alerts: r.alerts?.codeScanning ?? null,
      pages: r.pages ?? null,
      reviewed: owner ? (reviewed.get(`${owner}/${r.name}`.toLowerCase()) ?? null) : null,
      sbom_generated_at: d ? isoTime(d.generatedAt) : null,
      languages: d?.languages ?? null,
      ecosystems: d?.ecosystems ?? null,
      parts: d?.parts ?? null,
      packages: d?.packages ?? null,
      vulnerable_packages: d?.vulnerable ?? null,
      exploited: d?.exploited ?? null,
      copyleft: d?.copyleft ?? null,
      vulns_critical: d?.vulns?.critical ?? null,
      vulns_high: d?.vulns?.high ?? null,
      vulns_medium: d?.vulns?.medium ?? null,
      vulns_low: d?.vulns?.low ?? null,
      unlocked: d?.unlocked ?? null,
      dependencies_partial: d?.partial ?? null,
    });
  }
  return [out(repos, present(snap, repos.def))];
});

// ── Google Workspace ────────────────────────────────────────────────────────────────

const workspace = projector("inventory", ["workspace_users", "workspace_groups"], (_input, snap) => {
  const users = new Keyed("workspace_users");
  const groups = new Keyed("workspace_groups");
  const outputs: TableOutput[] = [];
  const userList = snap.links?.workspaceUsers;
  if (!userList) outputs.push(missing(users, absent(snap, users.def)));
  else {
    for (const u of userList)
      users.add({
        email: u.email,
        admin_role: u.admin ?? "none",
        two_step: u.twoSv === true,
        two_step_enforced: u.enforced === true,
        suspended: u.suspended === true,
        last_login_at: u.lastLogin ? isoTime(u.lastLogin) : null,
      });
    outputs.push(out(users, present(snap, users.def)));
  }
  // Workspace leaves the groups out when any group's members weren't all read (workspaceLinks): its outsiders would be a guess.
  const groupList = snap.links?.workspaceGroups;
  if (!groupList) outputs.push(missing(groups, absent(snap, groups.def, "not every group's members were read")));
  else {
    for (const g of groupList) groups.add({ email: g.email, members: g.members, outsiders: g.outsiders });
    outputs.push(out(groups, present(snap, groups.def)));
  }
  return outputs;
});

// ── What other platforms recognise an account by ────────────────────────────────────

type IdentifierKind =
  | "aws_account"
  | "alibaba_account"
  | "gcp_project_id"
  | "gcp_project_number"
  | "github_org"
  | "gitlab_group"
  | "workspace_domain"
  | "workspace_customer"
  | "owned_domain";

/** Each platform's lists, as other platforms' checks read them: undefined where the snapshot doesn't hold one. */
const IDENTIFIERS: Partial<Record<ProviderId, (snap: Snap) => [IdentifierKind, string[] | undefined][]>> = {
  aws: (s) => [
    ["aws_account", s.links?.awsAccounts],
    ["owned_domain", s.ownedDomains],
  ],
  alibaba: (s) => [
    ["alibaba_account", s.links?.alibabaAccounts],
    ["owned_domain", s.ownedDomains],
  ],
  gcp: (s) => [
    ["gcp_project_id", s.links?.gcpProjects?.map((p) => p.id)],
    ["gcp_project_number", s.links?.gcpProjects?.map((p) => p.number)],
    ["owned_domain", s.ownedDomains],
  ],
  github: (s) => [["github_org", s.links?.githubOrgs]],
  gitlab: (s) => [["gitlab_group", s.links?.gitlabGroups?.map((g) => `${g.host}/${g.group}`)]],
  googleworkspace: (s) => [
    ["workspace_customer", s.links?.workspaceCustomers],
    ["workspace_domain", s.links?.workspaceDomains],
    ["owned_domain", s.ownedDomains],
  ],
};

/** A Workspace customer ID is compared as Google writes it; everything else other platforms compare lowercase. */
const asCompared = (kind: IdentifierKind, value: string): string => (kind === "workspace_customer" ? value.trim() : value.trim().toLowerCase());

const identifiers = projector("inventory", ["account_identifiers"], (input, snap) => {
  const ids = new Keyed("account_identifiers");
  const lists = IDENTIFIERS[input.account.provider]?.(snap) ?? [];
  const unread = lists.filter(([, values]) => !values).length;
  if (!lists.length || unread === lists.length) return [missing(ids, absent(snap, ids.def))];
  for (const [kind, values] of lists) for (const value of values ?? []) if (value.trim()) ids.add({ kind, value: asCompared(kind, value) });
  const gaps = coverageGaps(snap, ids.def);
  const some: Status | undefined = unread
    ? { state: "partial", reason: gaps.length ? `Couldn't read: ${gaps.join(", ")}` : "Scanned before Keelson kept all of this" }
    : present(snap, ids.def);
  return [out(ids, some)];
});

export const projectors: ProjectorSet = {
  account: [resources, clouds, awsRegions, cloudflare, vercel, repositories, workspace, identifiers],
};
