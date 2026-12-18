// The projectors of the inventory and network tables, run on the mock's
// scanned accounts: every row holds exactly its table's columns in their logical types,
// rows are what the Resources, Zones, Projects, Regions, Repositories, Activity and Attack
// surface pages answer for the same scans, resource_findings follows the Map's rule, and a
// list a scan couldn't read gives no rows and `unknown`, never an empty table.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { actionText } from "../src/providers/internet/checks/routing.ts";
import { actionOf, holderOf, projectors as network, targetOf } from "../src/data/project/network.ts";
import { KeyMaker, projectors as inventory } from "../src/data/project/inventory.ts";
import type { AccountInput, AccountProjector, Row, TableOutput } from "../src/data/project/types.ts";
import { type AwsRouteLink, namedBy, namedById, type ScanSnapshot } from "../src/shared/api.ts";
import { formatAddress, parseAddress, parseCidr } from "../src/shared/cidr.ts";
import { columnsOf, standardColumns, TABLE_BY_NAME } from "../src/shared/data/catalog.ts";
import type { ColumnDef, TableDef } from "../src/shared/data/types.ts";
import { BUILT_IN } from "../src/shared/known-addresses.ts";
import { PROVIDERS } from "../src/shared/providers.ts";
import { activity, type AccountScan, projects, regions, repos, resources, surface, zones } from "../src/server/scope.ts";
import type { Account, Repo } from "../src/store/repo.ts";
import type { DoneScan } from "../src/store/scans.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

const PROJECTORS: readonly AccountProjector[] = [...(inventory.account ?? []), ...(network.account ?? [])];

let mock: Awaited<ReturnType<typeof scannedMock>>;
let repo: Repo;

before(async () => {
  mock = await scannedMock({ entities: "full" });
  repo = mock.repo;
});
after(() => mock?.cleanup());

/** What the writer gives a projector for an account, with its latest done scan unless `scan` says otherwise. */
function inputFor(account: Account, scan: DoneScan | null | undefined = undefined): AccountInput {
  const entity = repo.entities.list().find((e) => e.id === account.entityId)!;
  const settings = repo.settings.get();
  const done = scan === undefined ? repo.scans.latest(account.id) : scan;
  return {
    repo,
    account,
    entity,
    entityAccounts: repo.accounts.list().filter((a) => a.entityId === entity.id),
    scan: done,
    findings: done ? repo.findings.forScan(done.id, settings.slaDays) : [],
    previous: null,
    previousUse: new Map(),
    book: repo.addresses.book(entity.id),
    settings,
    today: "2026-12-06",
    now: Date.parse("2026-12-06T12:00:00.000Z"),
  };
}

/** Every table output of every projector for one input, by table, with rows as arrays. */
function project(input: AccountInput): Map<string, TableOutput & { rows: Row[] }> {
  const out = new Map<string, TableOutput & { rows: Row[] }>();
  for (const p of PROJECTORS)
    for (const o of p.project(input)) {
      assert.ok(!out.has(o.table), `${o.table} is written twice`);
      assert.ok(p.tables.includes(o.table), `${o.table} isn't among its projector's tables`);
      out.set(o.table, { ...o, rows: [...o.rows] });
    }
  return out;
}

const accounts = (provider?: string): Account[] => repo.accounts.list().filter((a) => !provider || a.provider === provider);
const one = (provider: string): Account => {
  const a = accounts(provider)[0];
  assert.ok(a, `the mock has a ${provider} account`);
  return a;
};
const tableOf = (input: AccountInput, table: string) => {
  const o = project(input).get(table);
  assert.ok(o, `${table} is written for ${input.account.provider}`);
  return o;
};
const rowsOf = (input: AccountInput, table: string): Row[] => tableOf(input, table).rows;
const scanOf = (account: Account): AccountScan[] => {
  const scan = repo.scans.latest(account.id);
  assert.ok(scan, `${account.id} was scanned`);
  return [{ account, entity: repo.entities.list().find((e) => e.id === account.entityId) ?? null, scan }];
};
const bookFor = (id: number) => repo.addresses.book(id);

/** The account's latest scan with its snapshot changed. */
function withSnap(account: Account, change: (snap: Partial<ScanSnapshot>) => Partial<ScanSnapshot>): DoneScan {
  const scan = repo.scans.latest(account.id)!;
  return { ...scan, snap: change(structuredClone(scan.snap)) };
}

// ── Rows hold their columns, in their types ──────────────────────────────────────────

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/** Why a cell doesn't fit its column, or null. */
function misfit(cell: unknown, c: ColumnDef): string | null {
  if (cell === null) return c.nullable ? null : "is null";
  if (cell === undefined) return "is missing";
  switch (c.type) {
    case "text":
      if (typeof cell !== "string") return "isn't text";
      return c.values && !c.values.includes(cell) ? `holds ${JSON.stringify(cell)}, not one of its values` : null;
    case "integer":
      return (typeof cell === "number" && Number.isInteger(cell)) || typeof cell === "bigint" ? null : "isn't an integer";
    case "real":
      return typeof cell === "number" ? null : "isn't a number";
    case "boolean":
      return typeof cell === "boolean" ? null : "isn't a boolean";
    case "timestamp":
      return typeof cell === "string" && ISO.test(cell) ? null : "isn't an ISO timestamp";
    case "date":
      return typeof cell === "string" && /^\d{4}-\d{2}-\d{2}$/.test(cell) ? null : "isn't a date";
    case "json":
      return typeof cell === "object" ? null : "isn't a list or an object";
    case "cidr":
      return typeof cell === "string" && parseCidr(cell)?.text === cell ? null : "isn't a canonical range";
    case "inet": {
      const a = typeof cell === "string" ? parseAddress(cell) : null;
      return a && formatAddress(a.n, a.v6) === cell ? null : "isn't a canonical address";
    }
  }
}

describe("rows and their columns", () => {
  test("each projector names catalog tables of its own group, and every inventory and network table has one projector", () => {
    const seen = new Set<string>();
    for (const p of PROJECTORS)
      for (const name of p.tables) {
        const t = TABLE_BY_NAME.get(name);
        assert.ok(t, `${name} is in the catalog`);
        assert.equal(t.group, p.group, `${name} is in the ${p.group} group`);
        assert.equal(t.scope, "account", `${name} is an account table`);
        assert.ok(!seen.has(name), `${name} has one projector`);
        seen.add(name);
      }
    // own_addresses joins the entity's accounts: the entity pass writes it.
    for (const p of network.entity ?? [])
      for (const name of p.tables) {
        assert.ok(TABLE_BY_NAME.get(name)?.entityPass && !seen.has(name), `${name} is the entity pass's alone`);
        seen.add(name);
      }
    // What the writer keeps itself belongs to no projector.
    const owned = [...TABLE_BY_NAME.values()].filter((t) => (t.group === "inventory" || t.group === "network") && t.name !== "table_status");
    assert.deepEqual(
      owned.map((t) => t.name).filter((n) => !seen.has(n)),
      [],
    );
  });

  test("every row of every account holds exactly its table's own columns, in their logical types, and keys are unique", () => {
    let checked = 0;
    for (const account of accounts()) {
      for (const [table, o] of project(inputFor(account))) {
        const t = TABLE_BY_NAME.get(table) as TableDef;
        const standard = new Set(standardColumns(t).map((c) => c.name));
        const own = columnsOf(t).filter((c) => !standard.has(c.name));
        const keys = new Set<string>();
        for (const row of o.rows) {
          assert.deepEqual(Object.keys(row).sort(), own.map((c) => c.name).sort(), `${table}'s columns`);
          for (const c of own) {
            const why = misfit(row[c.name], c);
            assert.equal(why, null, `${table}.${c.name} on ${account.provider} ${why}`);
          }
          const key = JSON.stringify(t.key.map((k) => row[k]));
          assert.ok(!keys.has(key), `${table} has one row for ${key}`);
          keys.add(key);
          checked++;
        }
      }
    }
    assert.ok(checked > 400, `rows were checked (${checked})`);
  });

  test("an account gets every table that applies to its platform once, and none that doesn't", () => {
    const names = PROJECTORS.flatMap((p) => p.tables);
    for (const account of accounts()) {
      const got = [...project(inputFor(account)).keys()].sort();
      const want = names.filter((n) => {
        const p = TABLE_BY_NAME.get(n)!.platforms;
        return p === "all" || p.includes(account.provider);
      });
      assert.deepEqual(got, want.sort(), `tables for ${account.provider}`);
    }
  });

  test("every platform's tables are written by the mock, so none of these checks passes on nothing", () => {
    const filled = new Set<string>();
    for (const account of accounts()) for (const [table, o] of project(inputFor(account))) if (o.rows.length) filled.add(table);
    const empty = PROJECTORS.flatMap((p) => p.tables).filter((t) => !filled.has(t));
    assert.deepEqual(empty, []);
  });

  test("projecting is pure: the same input gives the same rows", () => {
    for (const account of accounts()) {
      const a = [...project(inputFor(account))];
      const b = [...project(inputFor(account))];
      assert.deepEqual(a, b);
    }
  });

  test("an account without a done scan has no rows and is 'Not scanned yet' in each of its tables", () => {
    for (const provider of PROVIDERS) {
      const account = accounts(provider)[0];
      if (!account) continue;
      const out = project(inputFor(account, null));
      for (const [table, o] of out) {
        assert.equal(o.rows.length, 0, table);
        assert.deepEqual(o.status, { state: "unknown", reason: "Not scanned yet" }, table);
      }
    }
  });
});

// ── The same rows as the pages ───────────────────────────────────────────────────────

describe("resources", () => {
  for (const provider of ["aws", "alibaba", "gcp", "googleworkspace"]) {
    test(`${provider}: rows, ranges and regions are what /api/resources answers`, () => {
      const account = one(provider);
      const input = inputFor(account);
      const page = resources(scanOf(account), bookFor)!;
      const rows = rowsOf(input, "resources");
      assert.equal(rows.length, page.rows.length);
      const ranges = rowsOf(input, "resource_ranges");
      page.rows.forEach((r, i) => {
        const row = rows[i];
        assert.equal(row.kind, r.kind);
        assert.equal(row.resource_group, r.group);
        assert.equal(row.resource_id, r.id);
        assert.equal(row.name, r.name);
        assert.equal(row.location, r.region);
        assert.equal(row.exposure, r.exposure || null);
        assert.equal(row.internet_facing, !!r.exposure);
        assert.deepEqual(row.facts, r.facts ?? []);
        assert.equal(row.link, r.link || null);
        assert.equal(row.by_id, r.byId === true);
        assert.deepEqual(row.lets_in, r.admits?.labels ?? null);
        const mine = ranges.filter((x) => x.resource_key === row.resource_key).map((x) => ({ range: x.cidr, labels: x.labels, whole: x.whole }));
        // The page also names what holds the entity's own addresses: own_addresses has that.
        assert.deepEqual(
          mine,
          (r.admits?.ranges ?? []).map(({ range, labels, whole }) => ({ range, labels, whole })),
        );
      });
      const regions = rowsOf(input, "resource_regions");
      const skipped = new Set(page.skippedRegions);
      assert.deepEqual(
        regions.filter((g) => !g.skipped).map((g) => [g.location, g.label, g.resources]),
        page.regions.filter((g) => !skipped.has(g.name)).map((g) => [g.name, g.label, g.resources]),
      );
      assert.deepEqual(
        regions
          .filter((g) => g.skipped)
          .map((g) => g.location)
          .sort(),
        [...skipped].sort(),
      );
    });
  }

  test("resource keys are <location>|<kind>|<id>, a later duplicate numbered", () => {
    const keys = new KeyMaker();
    assert.equal(keys.key("Global|IAM user|ci"), "Global|IAM user|ci");
    assert.equal(keys.key("Global|IAM user|ci"), "Global|IAM user|ci#2");
    assert.equal(keys.key("Global|IAM user|ci#2"), "Global|IAM user|ci#2#2");
    assert.equal(keys.key("Global|IAM user|ci"), "Global|IAM user|ci#3");
    for (const account of accounts().filter((a) => ["aws", "alibaba", "gcp", "googleworkspace"].includes(a.provider)))
      for (const r of rowsOf(inputFor(account), "resources")) assert.ok(String(r.resource_key).startsWith(`${r.location}|${r.kind}|${r.resource_id}`));
  });

  test("resource_findings holds the account's findings in the row's location that name it, by the Map's rule", () => {
    let pairs = 0;
    for (const provider of ["aws", "alibaba", "gcp", "googleworkspace"]) {
      const account = one(provider);
      const input = inputFor(account);
      const rows = rowsOf(input, "resources");
      const got = rowsOf(input, "resource_findings").map((x) => `${x.resource_key} ${x.fingerprint}`);
      // The rule as the Map applies it to each row, over every finding of the scan (triaged ones too: findings joins for status).
      const want: string[] = [];
      for (const r of rows)
        for (const f of input.findings) {
          if (f.accountId !== account.id || (f.zone ?? "Global") !== r.location) continue;
          const id = String(r.resource_id);
          const hit = r.by_id ? namedById(f.resource, id) : namedBy(f.resource, id, String(r.name));
          if (hit) want.push(`${r.resource_key} ${f.fingerprint}`);
        }
      assert.deepEqual(got.sort(), [...new Set(want)].sort(), provider);
      pairs += got.length;
    }
    assert.ok(pairs > 50, `findings were matched (${pairs})`);
  });

  test("a row whose findings name it by ID doesn't take another thing's findings by its name", () => {
    const account = one("aws");
    const input = inputFor(account);
    const rows = rowsOf(input, "resources");
    const findings = new Map(input.findings.map((f) => [f.fingerprint, f]));
    for (const x of rowsOf(input, "resource_findings")) {
      const row = rows.find((r) => r.resource_key === x.resource_key)!;
      if (row.by_id) assert.ok(namedById(findings.get(String(x.fingerprint))!.resource, String(row.resource_id)), `${x.fingerprint} names ${row.resource_id}`);
    }
    // Every AWS row says its findings carry its ID (AGENTS.md: AWS, as built).
    assert.ok(rows.every((r) => r.by_id === true));
  });

  test("AWS's Regions page is aws_regions", () => {
    const account = one("aws");
    const page = regions(scanOf(account))!;
    const rows = rowsOf(inputFor(account), "aws_regions");
    assert.deepEqual(
      rows.map((r) => [r.location, r.guard_duty, r.skipped, r.resources]),
      page.map((r) => [r.name, r.guardDuty, r.skipped, r.resources]),
    );
  });

  test("regions that refused the credential make resources partial and are rows of their own", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => ({ ...s, resources: { ...s.resources!, skippedRegions: ["ap-east-1"] } }));
    const out = project(inputFor(account, scan));
    assert.deepEqual(out.get("resources")!.status, { state: "partial", reason: "1 region refused the credential" });
    assert.deepEqual(out.get("resource_regions")!.status, { state: "partial", reason: "1 region refused the credential" });
    assert.equal(out.get("resource_ranges")!.status, undefined);
    const skipped = out.get("resource_regions")!.rows.find((r) => r.location === "ap-east-1");
    assert.deepEqual(skipped, { location: "ap-east-1", label: null, resources: null, skipped: true });
  });

  test("a snapshot from before resources were kept has no rows and is unknown, not empty", () => {
    const account = one("aws");
    const out = project(
      inputFor(
        account,
        withSnap(account, ({ resources: _, ...s }) => s),
      ),
    );
    for (const t of ["resources", "resource_ranges", "resource_findings", "resource_regions"]) {
      assert.equal(out.get(t)!.rows.length, 0);
      assert.deepEqual(out.get(t)!.status, { state: "unknown", reason: "Scanned before Keelson kept this" });
    }
  });

  test("a coverage gap behind a table makes it partial with the source's label, or names it when the list is absent", () => {
    const account = one("aws");
    const key = TABLE_BY_NAME.get("resources")!.coverage![0];
    const gap = { key, label: "Test source", ok: false };
    const partial = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, coverage: [...(s.coverage ?? []), gap] })),
      ),
    );
    assert.deepEqual(partial.get("resources")!.status, { state: "partial", reason: "Couldn't read: Test source" });
    assert.ok(partial.get("resources")!.rows.length > 0);
    const absent = project(
      inputFor(
        account,
        withSnap(account, ({ resources: _, ...s }) => ({ ...s, coverage: [...(s.coverage ?? []), gap] })),
      ),
    );
    assert.deepEqual(absent.get("resources")!.status, { state: "unknown", reason: "The latest scan couldn't read all of it: Test source" });
  });

  test("a row's labels come from its own entity's known addresses, never another entity's", () => {
    const account = one("aws");
    const before = rowsOf(inputFor(account), "resource_ranges");
    const range = before.find((r) => Array.isArray(r.labels) && (r.labels as string[]).includes(BUILT_IN.unknown));
    assert.ok(range, "a resource lets in a public range nobody named");
    const other = repo.entities.list().find((e) => e.id !== account.entityId)!;
    const id = repo.addresses.put({ cidr: String(range.cidr), entityId: other.id, tags: ["other-entity-tag"], note: null }, "test");
    try {
      const rows = rowsOf(inputFor(account), "resources");
      assert.ok(!JSON.stringify(rows).includes("other-entity-tag"));
      const own = repo.addresses.put({ cidr: String(range.cidr), entityId: account.entityId, tags: ["own-entity-tag"], note: null }, "test");
      try {
        const now = rowsOf(inputFor(account), "resources").find((r) => r.resource_key === range.resource_key)!;
        assert.ok((now.lets_in as string[]).includes("own-entity-tag"));
        const ranges = rowsOf(inputFor(account), "resource_ranges").find((r) => r.resource_key === range.resource_key && r.cidr === range.cidr)!;
        assert.deepEqual(ranges.labels, ["own-entity-tag"]);
        assert.equal(ranges.whole, true);
      } finally {
        repo.addresses.remove([own]);
      }
    } finally {
      repo.addresses.remove([id]);
    }
  });
});

describe("Cloudflare, Vercel, repositories and Workspace", () => {
  test("cloudflare_zones is the Zones page", () => {
    for (const account of accounts("cloudflare")) {
      const page = zones(scanOf(account))!;
      const rows = rowsOf(inputFor(account), "cloudflare_zones");
      assert.equal(rows.length, page.length);
      page.forEach((z, i) => {
        const r = rows[i];
        assert.deepEqual(
          [r.name, r.plan, r.plan_name, r.status, r.paused, r.proxied_zone, r.records, r.proxied, r.ssl, r.min_tls, r.hsts, r.dnssec, r.caa],
          [z.name, z.plan, z.planName, z.status, z.paused, z.proxiedZone, z.records, z.proxied, z.ssl, z.minTls, z.hsts, z.dnssec, z.caa],
        );
        const onOff = (v: unknown) => (v === true ? "on" : v === false ? "off" : v === "n/a" ? "n/a" : null);
        assert.equal(r.waf_managed, onOff(z.wafManaged));
        assert.equal(r.owasp, onOff(z.owasp));
        assert.equal(r.requests_30d, z.traffic ? z.traffic.requests : null);
        assert.equal(r.threats_30d, z.traffic ? z.traffic.threats : null);
      });
    }
  });

  test("cloudflare_audit_events is the Activity page's list, in the scan's order", () => {
    const account = one("cloudflare");
    const page = activity(scanOf(account))!;
    const rows = rowsOf(inputFor(account), "cloudflare_audit_events");
    assert.ok(page.available);
    assert.equal(rows.length, page.events.length);
    rows.forEach((r, i) => {
      const e = page.events[i];
      assert.equal(r.event_no, i);
      assert.equal(r.happened_at, new Date(e.when).toISOString());
      assert.deepEqual(
        [r.actor, r.actor_type, r.event_type, r.info, r.ok, r.resource, r.location, r.event_category, r.routine, r.destructive],
        [e.actor, e.actorType, e.type, e.info, e.ok, e.resource, e.zone, e.category, e.routine, e.destructive],
      );
    });
  });

  test("an audit log that couldn't be read is unknown, and one the scan kept part of is partial", () => {
    const account = one("cloudflare");
    const off = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, activity: { ...s.activity!, available: false, events: [] } })),
      ),
    );
    assert.equal(off.get("cloudflare_audit_events")!.rows.length, 0);
    assert.equal(off.get("cloudflare_audit_events")!.status?.state, "unknown");
    const part = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, activity: { ...s.activity!, total: 900 } })),
      ),
    );
    assert.equal(part.get("cloudflare_audit_events")!.status?.state, "partial");
    assert.match(part.get("cloudflare_audit_events")!.status!.reason, /kept 1 of the 900 events/);
  });

  test("vercel_projects and their domains are the Projects page", () => {
    for (const account of accounts("vercel")) {
      const page = projects(scanOf(account))!;
      const input = inputFor(account);
      const rows = rowsOf(input, "vercel_projects");
      assert.deepEqual(
        rows.map((r) => [r.project_id, r.name, r.framework, r.node_version, r.git, r.previews, r.production_urls, r.firewall, r.managed_rules, r.env_vars]),
        page.map((p) => [p.id, p.name, p.framework, p.nodeVersion, p.git, p.previews, p.productionUrls, p.firewall, p.managedRules, p.envVars]),
      );
      const domains = rowsOf(input, "vercel_project_domains");
      assert.deepEqual(
        domains.map((d) => `${d.project_id} ${d.domain}`),
        page.flatMap((p) => p.domains.map((d) => `${p.id} ${d}`)),
      );
      const published = input.scan!.snap.links?.vercelDomains ?? [];
      for (const d of domains) {
        const link = published.find((l) => l.projectId === d.project_id && l.host.toLowerCase() === String(d.domain).toLowerCase());
        assert.equal(d.protects_deployment_urls, link ? link.protectsDeploymentUrls : null);
      }
    }
  });

  test("Vercel domains whose protection wasn't published are partial, with no protection claimed", () => {
    const account = one("vercel");
    const out = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, links: { ...s.links, vercelDomains: undefined } })),
      ),
    );
    assert.equal(out.get("vercel_project_domains")!.status?.state, "partial");
    assert.ok(out.get("vercel_project_domains")!.rows.every((d) => d.protects_deployment_urls === null));
  });

  test("repositories is the Repositories page, owner included, on every platform that hosts code", () => {
    for (const provider of ["github", "gitlab", "gitea"]) {
      const account = one(provider);
      const page = repos(scanOf(account))!;
      const rows = rowsOf(inputFor(account), "repositories");
      assert.equal(rows.length, page.length, provider);
      page.forEach((p, i) => {
        const r = rows[i];
        assert.deepEqual(
          [r.name, r.owner, r.url, r.visibility, r.archived, r.default_branch, r.protection, r.secret_scanning, r.pages],
          [p.name, p.owner ?? null, p.url ?? null, p.visibility, p.archived, p.defaultBranch, p.protection, p.secretScanning, p.pages],
        );
        assert.equal(r.dependabot_alerts, p.alerts.dependabot);
        assert.equal(r.packages, p.dependencies?.packages ?? null);
        assert.equal(r.vulns_critical, p.dependencies?.vulns?.critical ?? null);
      });
    }
  });

  test("whether a repository needs a reviewed change comes from what its platform publishes", () => {
    const account = one("github");
    const input = inputFor(account);
    const published = input.scan!.snap.links!.githubRepos!;
    const rows = rowsOf(input, "repositories");
    let known = 0;
    for (const r of rows) {
      const link = published.find((p) => p.repo.toLowerCase() === `${r.owner}/${r.name}`.toLowerCase());
      assert.equal(r.reviewed, link ? link.reviewed : null);
      if (link) known++;
    }
    assert.ok(known > 0);
    // Gitea publishes no such list: unknown, never false.
    assert.ok(rowsOf(inputFor(one("gitea")), "repositories").every((r) => r.reviewed === null));
  });

  test("Workspace users and groups are the scan's lists, and groups left out are unknown", () => {
    const account = one("googleworkspace");
    const input = inputFor(account);
    const users = input.scan!.snap.links!.workspaceUsers!;
    assert.deepEqual(
      rowsOf(input, "workspace_users").map((u) => [u.email, u.admin_role, u.two_step, u.suspended, u.last_login_at]),
      users.map((u) => [u.email, u.admin ?? "none", u.twoSv, u.suspended, u.lastLogin ? new Date(u.lastLogin).toISOString() : null]),
    );
    assert.equal(rowsOf(input, "workspace_groups").length, input.scan!.snap.links!.workspaceGroups!.length);
    const out = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, links: { ...s.links, workspaceGroups: undefined } })),
      ),
    );
    assert.equal(out.get("workspace_groups")!.rows.length, 0);
    assert.deepEqual(out.get("workspace_groups")!.status, {
      state: "unknown",
      reason: "The latest scan couldn't read all of it: not every group's members were read",
    });
  });

  test("account_identifiers holds what other platforms recognise each account by", () => {
    const ids = (provider: string) => rowsOf(inputFor(one(provider)), "account_identifiers").map((r) => `${r.kind} ${r.value}`);
    assert.ok(ids("aws").includes(`aws_account ${one("aws").id}`));
    assert.ok(ids("alibaba").includes(`alibaba_account ${one("alibaba").id}`));
    assert.ok(ids("gcp").includes(`gcp_project_number ${one("gcp").id.replace(/^gcp_/, "")}`));
    assert.ok(ids("github").some((v) => v.startsWith("github_org ")));
    assert.ok(ids("gitlab").some((v) => /^gitlab_group [^/ ]+\/\S+$/.test(v)));
    const workspace = ids("googleworkspace");
    assert.ok(workspace.includes(`workspace_customer ${one("googleworkspace").id.replace(/^gws_/, "")}`));
    assert.ok(workspace.some((v) => v.startsWith("workspace_domain ")));
    for (const r of rowsOf(inputFor(one("github")), "account_identifiers")) assert.equal(r.value, String(r.value).toLowerCase());
  });

  test("identifiers are partial when one of an account's lists is left out, and unknown when all are", () => {
    const account = one("gcp");
    const some = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, ownedDomains: undefined })),
      ),
    );
    assert.equal(some.get("account_identifiers")!.status?.state, "partial");
    assert.ok(some.get("account_identifiers")!.rows.length > 0);
    const none = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, ownedDomains: undefined, links: { ...s.links, gcpProjects: undefined } })),
      ),
    );
    assert.equal(none.get("account_identifiers")!.rows.length, 0);
    assert.equal(none.get("account_identifiers")!.status?.state, "unknown");
  });
});

// ── Network, DNS and Sonar ───────────────────────────────────────────────────────────

describe("DNS", () => {
  test("every platform that serves DNS gives its zones and host records, lowercase, with the service that holds them", () => {
    const services: Record<string, string> = { cloudflare: "cloudflare", aws: "route53", alibaba: "alidns", gcp: "clouddns" };
    const lists: Record<string, ["cloudflareDns" | "route53Dns" | "alidnsDns" | "gcpDns", "cloudflareZones" | "route53Zones" | "alidnsZones" | "gcpDnsZones"]> =
      {
        cloudflare: ["cloudflareDns", "cloudflareZones"],
        aws: ["route53Dns", "route53Zones"],
        alibaba: ["alidnsDns", "alidnsZones"],
        gcp: ["gcpDns", "gcpDnsZones"],
      };
    for (const [provider, service] of Object.entries(services)) {
      const input = inputFor(one(provider));
      const records = rowsOf(input, "dns_records");
      const zones = rowsOf(input, "dns_zones");
      assert.ok(records.length > 0 && zones.length > 0, provider);
      assert.ok(records.every((r) => r.dns_service === service && r.hostname === String(r.hostname).toLowerCase()));
      assert.deepEqual(
        zones.map((z) => z.zone),
        input.scan!.snap.links![lists[provider][1]]!.map((z) => z.toLowerCase()),
      );
      const hostTypes = input.scan!.snap.links![lists[provider][0]]!.filter((r) => ["A", "AAAA", "CNAME", "ALIAS"].includes(r.type.toUpperCase()));
      assert.equal(records.length, new Set(hostTypes.map((r) => `${r.host.toLowerCase()} ${r.type} ${r.target.toLowerCase()}`)).size);
    }
  });

  test("records say which platform's endpoint they point at, with the matchers the checks that span platforms use", () => {
    const all = accounts().flatMap((a) => (project(inputFor(a)).get("dns_records")?.rows ?? []) as Row[]);
    const platforms = new Set(all.map((r) => r.target_platform).filter(Boolean));
    for (const p of ["vercel", "aws"]) assert.ok(platforms.has(p), `a record points at ${p}`);
    for (const r of all) {
      const to = targetOf(String(r.record_type), String(r.hostname), String(r.target));
      assert.equal(r.target_platform, to?.platform ?? null);
      assert.equal(r.target_kind, to?.kind ?? null);
      assert.equal(r.target_name, to?.name ?? null);
      // A platform is never named without a kind, nor a kind without a platform.
      assert.equal(r.target_platform === null, r.target_kind === null);
    }
    assert.deepEqual(targetOf("CNAME", "app.example.com", "cname.vercel-dns.com"), { platform: "vercel", kind: "vercel", name: null });
    assert.deepEqual(targetOf("CNAME", "docs.example.com", "example.github.io"), { platform: "github", kind: "pages", name: null });
    assert.equal(targetOf("CNAME", "www.example.com", "example.net"), null);
    assert.equal(targetOf("TXT", "www.example.com", "cname.vercel-dns.com")?.platform ?? null, null);
  });

  test("a DNS list a scan left out gives no rows and unknown", () => {
    const account = one("cloudflare");
    const out = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, links: { ...s.links, cloudflareDns: undefined } })),
      ),
    );
    assert.equal(out.get("dns_records")!.rows.length, 0);
    assert.equal(out.get("dns_records")!.status?.state, "unknown");
    assert.ok(out.get("dns_zones")!.rows.length > 0);
  });
});

describe("what clouds hold", () => {
  test("public addresses are every address an account holds, with what has each and who its rules let in", () => {
    for (const [provider, list, exposure] of [
      ["aws", "awsAddresses", "awsExposure"],
      ["alibaba", "alibabaAddresses", "alibabaExposure"],
      ["gcp", "gcpAddresses", "gcpExposure"],
    ] as const) {
      const account = one(provider);
      const input = inputFor(account);
      const links = input.scan!.snap.links!;
      const rows = rowsOf(input, "public_addresses");
      const ips = new Set([...links[list]!, ...links[exposure]!.map((e) => e.ip)]);
      assert.equal(rows.length, ips.size, provider);
      for (const r of rows) {
        const e = links[exposure]!.find((x) => x.ip === r.ip);
        if (!e) {
          // Held, but not in the exposure list: what has it and its rules are unknown, never "none".
          assert.deepEqual([r.location, r.resource, r.rules_read, r.lets_in], [null, null, false, null]);
          continue;
        }
        assert.deepEqual([r.location, r.resource, r.rules_read], [e.region, e.resource, Array.isArray(e.open)]);
        assert.deepEqual(r.lets_in, input.book.admits(e.ranges)?.labels ?? null);
      }
      const rules = rowsOf(input, "address_open_rules");
      assert.equal(
        rules.length,
        links[exposure]!.reduce((n, e) => n + (e.open?.length ?? 0), 0),
      );
      for (const x of rules) assert.ok(x.from_port === null || typeof x.from_port === "number");
    }
  });

  test("origins and endpoints are the lists the checks read, and released addresses are kept with when", () => {
    const account = one("aws");
    const input = inputFor(account);
    const links = input.scan!.snap.links!;
    assert.deepEqual(
      rowsOf(input, "origins").map((o) => [o.origin_kind, o.name, o.web]),
      links.awsOrigins!.map((o) => [o.kind, o.name.toLowerCase(), o.web]),
    );
    assert.deepEqual(
      rowsOf(input, "endpoints").map((e) => `${e.endpoint_kind} ${e.name}`),
      links.awsEndpoints!.map((e) => `${e.kind} ${e.name.toLowerCase()}`),
    );
    assert.deepEqual(
      rowsOf(input, "released_addresses").map((r) => r.ip),
      links.awsReleased!.map((r) => r.ip),
    );
    const others = rowsOf(input, "origin_ranges");
    for (const o of links.awsOrigins!) {
      const mine = others.filter((x) => x.name === o.name.toLowerCase() && x.origin_kind === o.kind).map((x) => x.cidr);
      assert.deepEqual(mine, input.book.admits(o.others)?.ranges.map((r) => r.range) ?? []);
    }
  });

  test("lists AWS leaves out when a region refused are unknown, saying so; one it didn't publish for a coverage gap names the gap", () => {
    const account = one("aws");
    const refused = withSnap(account, (s) => ({
      ...s,
      resources: { ...s.resources!, skippedRegions: ["ap-east-1"] },
      links: { ...s.links, awsAddresses: undefined, awsExposure: undefined, awsOrigins: undefined, awsEndpoints: undefined, awsLoadBalancers: undefined },
    }));
    const out = project(inputFor(account, refused));
    for (const t of ["public_addresses", "address_open_rules", "address_ranges", "origins", "origin_ranges", "endpoints", "load_balancers", "lb_targets"]) {
      assert.equal(out.get(t)!.rows.length, 0, t);
      assert.deepEqual(out.get(t)!.status, { state: "unknown", reason: "The latest scan couldn't read all of it: 1 region refused the credential" }, t);
    }
    // Released addresses come from the account's own history, which a refused region doesn't stop.
    assert.equal(out.get("released_addresses")!.status, undefined);
    const noExposure = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, links: { ...s.links, awsExposure: undefined } })),
      ),
    );
    assert.equal(noExposure.get("public_addresses")!.status?.state, "partial");
    assert.ok(noExposure.get("public_addresses")!.rows.every((r) => r.rules_read === false && r.lets_in === null));
    assert.equal(noExposure.get("address_open_rules")!.status?.state, "unknown");
  });
});

describe("load balancers", () => {
  for (const [provider, list] of [
    ["aws", "awsLoadBalancers"],
    ["alibaba", "alibabaLoadBalancers"],
  ] as const) {
    test(`${provider}: load balancers, listeners, routes and targets are the routing the scan read`, () => {
      const input = inputFor(one(provider));
      const lbs = input.scan!.snap.links![list]!;
      const rows = rowsOf(input, "load_balancers");
      assert.deepEqual(
        rows.map((r) => [r.lb_key, r.name, r.location, r.lb_type, r.internet_facing]),
        lbs.map((l) => [`${l.region}|${l.name}`, l.name, l.region, l.type, l.internetFacing]),
      );
      assert.equal(
        rowsOf(input, "lb_listeners").length,
        lbs.reduce((n, l) => n + l.listeners.length, 0),
      );
      const routes = lbs.flatMap((l) => l.listeners.flatMap((x) => x.routes ?? []));
      assert.equal(rowsOf(input, "lb_routes").length, routes.length);
      assert.equal(
        rowsOf(input, "lb_targets").length,
        routes.reduce((n, r) => n + (r.targets?.length ?? 0), 0),
      );
      // The default route is the last a listener tries.
      for (const l of rowsOf(input, "lb_listeners")) {
        const mine = rowsOf(input, "lb_routes").filter((r) => r.lb_key === l.lb_key && r.listener_no === l.listener_no);
        const at = mine.findIndex((r) => r.rule === "default");
        assert.ok(at === -1 || at === mine.length - 1);
      }
    });
  }

  test("routes and targets that couldn't be read are false, and the tables say so", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => {
      const lbs = s.links!.awsLoadBalancers!;
      lbs[0].listeners[0].routes = null;
      const r = lbs.flatMap((l) => l.listeners.flatMap((x) => x.routes ?? []))[0];
      r.targets = null;
      return s;
    });
    const out = project(inputFor(account, scan));
    assert.equal(out.get("lb_listeners")!.rows[0].routes_read, false);
    assert.ok(out.get("lb_routes")!.rows.some((r) => r.targets_read === false));
    assert.equal(out.get("lb_routes")!.status?.reason, "The routes of 1 listener couldn't be read");
    assert.equal(out.get("lb_targets")!.status?.reason, "The routes of 1 listener and the targets of 1 route couldn't be read");
  });
});

describe("Sonar", () => {
  const sonar = () => one("internet");

  test("domains, hostnames, addresses and load balancer names are the Attack surface page", () => {
    const account = sonar();
    const input = inputFor(account);
    const page = surface(scanOf(account), bookFor)!;
    assert.deepEqual(
      rowsOf(input, "surface_domains").map((d) => [d.domain, d.dns_platform, d.certificates, d.caa]),
      page.domains.map((d) => [d.name.toLowerCase(), d.dns, d.certificates, d.caa]),
    );
    const hosts = rowsOf(input, "surface_hostnames");
    assert.deepEqual(
      hosts.map((h) => [h.hostname, h.domain, h.points, h.served_by, h.load_balancer]),
      page.hosts.map((h) => [h.name.toLowerCase(), h.domain.toLowerCase(), h.points, h.servedBy, h.route?.loadBalancer ?? null]),
    );
    const addresses = rowsOf(input, "surface_addresses");
    assert.deepEqual(
      addresses.map((a) => [a.ip, a.held_by, a.is_origin, a.shodan_seen, a.lets_in, a.known_tags]),
      page.addresses.map((a) => [a.ip, a.heldBy, a.origin, a.shodan ? a.shodan.seen : null, a.admits?.labels ?? null, a.known ?? []]),
    );
    assert.deepEqual(
      rowsOf(input, "surface_address_hosts").map((x) => `${x.ip} ${x.hostname}`),
      page.addresses.flatMap((a) => a.hosts.map((h) => `${a.ip} ${h.toLowerCase()}`)),
    );
    const lbHosts = rowsOf(input, "surface_lb_hosts");
    assert.deepEqual(
      lbHosts.map((x) => `${x.lb_name} ${x.location} ${x.hostname} ${x.unpointed}`).sort(),
      (page.loadBalancers ?? [])
        .flatMap((l) => [...l.hosts.map((h) => `${l.name} ${l.region} ${h} false`), ...l.unpointed.map((h) => `${l.name} ${l.region} ${h} true`)])
        .sort(),
    );
  });

  test("a load balancer's hostnames name the cloud account in the entity that holds it, and its key there", () => {
    const input = inputFor(sonar());
    const rows = rowsOf(input, "surface_lb_hosts");
    const held = rows.filter((r) => r.lb_account_id !== null);
    assert.ok(held.length > 0);
    for (const r of held) {
      const holder = input.entityAccounts.find((a) => a.id === r.lb_account_id)!;
      assert.ok(holder, "the holder is one of the entity's accounts");
      const keys = rowsOf(inputFor(holder), "load_balancers").map((l) => l.lb_key);
      assert.ok(keys.includes(r.lb_key), `${r.lb_key} is a load balancer of ${holder.provider}`);
    }
    for (const r of rows) assert.equal(r.lb_key === null, r.lb_account_id === null);
  });

  test("where a request for each hostname can go is the routes that match it, down to their targets", () => {
    const input = inputFor(sonar());
    const page = surface(scanOf(sonar()))!;
    const targets = rowsOf(input, "surface_host_targets");
    assert.ok(targets.length > 0);
    for (const h of page.hosts) {
      const mine = targets.filter((t) => t.hostname === h.name.toLowerCase());
      if (!h.route?.loadBalancer) {
        assert.equal(mine.length, 0, h.name);
        continue;
      }
      const want = h.route.listeners.flatMap((l) =>
        (l.routes ?? []).flatMap((r) => (r.targets?.length ? r.targets.map((t) => [r.rule, r.match, t.label]) : [[r.rule, r.match, null]])),
      );
      assert.deepEqual(
        mine.map((t) => [t.rule, t.match, t.target]),
        want,
        h.name,
      );
      assert.deepEqual(
        mine.map((t) => t.target_no),
        mine.map((_, i) => i),
      );
    }
  });

  test("a route's kind and sign-in are read back from the words Sonar keeps, for every action", () => {
    const route = (r: Partial<AwsRouteLink>): AwsRouteLink =>
      ({ rule: "1", hosts: [], paths: [], conditions: [], action: "forward", authenticates: false, detail: null, targets: [], ...r }) as AwsRouteLink;
    const target = { kind: "instance", id: "i-1", name: null, group: "admin", port: 80, health: null, publicIp: null, openOnPort: null } as never;
    const cases: [AwsRouteLink, ReturnType<typeof actionOf>][] = [
      [route({ action: "forward" }), { kind: "forward", authenticates: false }],
      [route({ action: "forward", targets: [target] }), { kind: "forward", authenticates: false }],
      [route({ action: "forward", authenticates: true, targets: [target] }), { kind: "forward", authenticates: true }],
      [route({ action: "forward", authenticates: true }), { kind: "forward", authenticates: true }],
      [route({ action: "redirect", detail: "https://example.com/" }), { kind: "redirect", authenticates: false }],
      [route({ action: "redirect" }), { kind: "redirect", authenticates: false }],
      [route({ action: "fixed-response", detail: "503" }), { kind: "fixed-response", authenticates: false }],
      [route({ action: "fixed-response" }), { kind: "fixed-response", authenticates: false }],
      [route({ action: "other" }), { kind: "other", authenticates: false }],
    ];
    for (const [r, want] of cases) assert.deepEqual(actionOf(actionText(r)), want, actionText(r));
    // The mock's own routes read back as the load balancer's.
    const kinds = new Set(rowsOf(inputFor(sonar()), "surface_host_targets").map((t) => t.action_kind));
    assert.ok(kinds.has("forward"));
  });

  test("the holder of a load balancer is found by ID, then name, then display name, and a tie is no answer", () => {
    const base = { tokenId: "t", tokenKind: null, scheduled: true, position: 0, addedAt: "2026-01-01T00:00:00.000Z", entityId: 1 };
    const list: Account[] = [
      { ...base, id: "111122223333", provider: "aws", name: "prod", alias: null },
      { ...base, id: "444455556666", provider: "aws", name: "staging", alias: "Staging AWS" },
      { ...base, id: "777788889999", provider: "aws", name: "twin", alias: null },
      { ...base, id: "000011112222", provider: "aws", name: "twin", alias: null },
      { ...base, id: "5000000000000001", provider: "alibaba", name: "prod", alias: null },
    ];
    assert.equal(holderOf(list, "aws", "111122223333"), "111122223333");
    assert.equal(holderOf(list, "aws", "prod"), "111122223333");
    assert.equal(holderOf(list, "alibaba", "prod"), "5000000000000001");
    assert.equal(holderOf(list, "aws", "Staging AWS"), "444455556666");
    assert.equal(holderOf(list, "aws", "twin"), null);
    assert.equal(holderOf(list, "aws", "nobody"), null);
  });

  test("Sonar's views from before it followed hostnames are partial, and their targets unknown", () => {
    const account = sonar();
    const out = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, surface: { ...s.surface!, hosts: s.surface!.hosts.map(({ route: _, ...h }) => h), loadBalancers: undefined } })),
      ),
    );
    assert.equal(out.get("surface_hostnames")!.status?.state, "partial");
    assert.equal(out.get("surface_host_targets")!.rows.length, 0);
    assert.equal(out.get("surface_host_targets")!.status?.state, "unknown");
    assert.equal(out.get("surface_lb_hosts")!.status?.state, "unknown");
    assert.ok(out.get("surface_hostnames")!.rows.every((h) => h.load_balancer === null && h.via === null && h.address === null));
  });

  test("an address Shodan couldn't be asked about is unknown in every Shodan column, not unseen", () => {
    const account = sonar();
    const out = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, surface: { ...s.surface!, addresses: s.surface!.addresses.map((a) => ({ ...a, shodan: null })) } })),
      ),
    );
    for (const a of out.get("surface_addresses")!.rows)
      assert.deepEqual([a.shodan_seen, a.shodan_ports, a.shodan_products, a.shodan_vulns, a.shodan_last_seen], [null, null, null, null, null]);
  });
});
