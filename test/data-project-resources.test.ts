// The tables of what a cloud resource runs as, what guards it and what its clouds read
// inside its servers, run on the mock's scanned accounts: resources' identity columns and
// resource_identity_data are each row's IdentityReach, resource_guards its guardedBy with the
// group's own row, and servers, server_addresses and server_vulnerabilities what the scan
// published in every list HOST_VULN_LINKS names. Only AWS fills them today; the other clouds
// get the tables with no rows, and the writer says why (TableDef.filledBy).

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { projectors as inventory } from "../src/data/project/inventory.ts";
import type { AccountInput, Row, TableOutput } from "../src/data/project/types.ts";
import type { ResourceRow, ScanSnapshot } from "../src/shared/api.ts";
import { TABLE_BY_NAME } from "../src/shared/data/catalog.ts";
import { likelyExploited } from "../src/shared/exploitation.ts";
import { HOST_VULN_LINKS, type HostVulnLink, MAX_HOST_VULNS } from "../src/shared/hosts.ts";
import { resources } from "../src/server/scope.ts";
import type { Account, Repo } from "../src/store/repo.ts";
import type { DoneScan } from "../src/store/scans.ts";
import { MOCK_AWS_IP } from "../dev/mock/aws.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

const CLOUD_TABLES = ["resource_identity_data", "resource_guards", "servers", "server_addresses", "server_vulnerabilities"];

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

/** Every inventory table output for one input, by table. */
function project(input: AccountInput): Map<string, TableOutput & { rows: Row[] }> {
  const out = new Map<string, TableOutput & { rows: Row[] }>();
  for (const p of inventory.account ?? []) for (const o of p.project(input)) out.set(o.table, { ...o, rows: [...o.rows] });
  return out;
}

const one = (provider: string): Account => {
  const a = repo.accounts.list().find((x) => x.provider === provider);
  assert.ok(a, `the mock has a ${provider} account`);
  return a;
};

const tableOf = (input: AccountInput, table: string) => {
  const o = project(input).get(table);
  assert.ok(o, `${table} is written for ${input.account.provider}`);
  return o;
};

/** The account's latest scan with its snapshot changed. */
function withSnap(account: Account, change: (snap: Partial<ScanSnapshot>) => Partial<ScanSnapshot>): DoneScan {
  const scan = repo.scans.latest(account.id)!;
  return { ...scan, snap: change(structuredClone(scan.snap)) };
}

const snapRows = (account: Account): ResourceRow[] => repo.scans.latest(account.id)!.snap.resources!.rows;

/** Every server list the account's latest scan published. */
function hostLists(account: Account): HostVulnLink[] {
  const links = repo.scans.latest(account.id)!.snap.links ?? {};
  return HOST_VULN_LINKS.flatMap((k) => links[k] ?? []);
}

describe("which platforms' resource rows reach the tables", () => {
  test("every account whose scan holds resource rows gets them in resources: its platform is one the table is for", () => {
    const resourcesTable = TABLE_BY_NAME.get("resources")!;
    const held = new Set<string>();
    for (const account of repo.accounts.list()) {
      const rows = repo.scans.latest(account.id)?.snap?.resources?.rows ?? [];
      if (!rows.length) continue;
      held.add(account.provider);
      assert.ok(
        resourcesTable.platforms === "all" || resourcesTable.platforms.includes(account.provider),
        `${account.provider}'s scans keep resource rows, but resources isn't for ${account.provider}: add it to the table's platforms`,
      );
      assert.equal(project(inputFor(account)).get("resources")?.rows.length, rows.length, `${account.provider}'s resource rows don't all reach resources`);
    }
    assert.ok(held.size >= 3, "the mock should have several platforms with resource rows, so this test doesn't pass on nothing");
  });
});

describe("what a resource runs as", () => {
  test("resources' identity columns are each row's identity, as /api/resources gives it", () => {
    const account = one("aws");
    const input = inputFor(account);
    const rows = tableOf(input, "resources").rows;
    const scan = repo.scans.latest(account.id)!;
    const entity = repo.entities.list().find((e) => e.id === account.entityId) ?? null;
    const page = resources([{ account, entity, scan }], (id) => repo.addresses.book(id))!;
    assert.equal(rows.length, page.rows.length);
    let known = 0;
    page.rows.forEach((r, i) => {
      const row = rows[i];
      const id = r.identity;
      assert.equal(row.identity_kind, id?.kind ?? null, r.id);
      assert.equal(row.identity_name, id?.name ?? null, r.id);
      assert.equal(row.identity_admin, id ? id.admin : null, r.id);
      assert.equal(row.identity_escalates, id ? id.escalates : null, r.id);
      assert.equal(row.identity_limited_by, id ? id.limit : null, r.id);
      if (id) known++;
    });
    assert.ok(known > 0, "some mock resource runs as an identity");
    // Rows without an identity (a bucket, a security group) have NULL in every identity column.
    assert.ok(rows.some((r) => r.identity_kind === null && r.identity_admin === null && r.identity_escalates === null));
  });

  test("resource_identity_data is each identity's data, by kind", () => {
    const account = one("aws");
    const input = inputFor(account);
    const keys = tableOf(input, "resources").rows.map((r) => String(r.resource_key));
    const want = snapRows(account).flatMap((r, i) => (r.identity?.data ?? []).map((d) => JSON.stringify([keys[i], d.kind, d.all, d.names, d.more])));
    const got = tableOf(input, "resource_identity_data").rows.map((x) => JSON.stringify([x.resource_key, x.data_kind, x.every_one, x.names, x.more_names]));
    assert.ok(want.length > 0, "the mock's identities reach some data");
    assert.deepEqual(got.sort(), want.sort());
    assert.equal(tableOf(input, "resource_identity_data").status, undefined);
  });

  test("a snapshot whose rows carry no identity gives NULLs and no identity rows", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => ({
      ...s,
      resources: { ...s.resources!, rows: s.resources!.rows.map(({ identity: _, ...r }) => r) },
    }));
    const out = project(inputFor(account, scan));
    for (const r of out.get("resources")!.rows) {
      assert.equal(r.identity_kind, null);
      assert.equal(r.identity_name, null);
      assert.equal(r.identity_admin, null);
      assert.equal(r.identity_escalates, null);
      assert.equal(r.identity_limited_by, null);
    }
    assert.deepEqual(out.get("resource_identity_data")!.rows, []);
  });

  test("an AWS scan made before identities and guards were kept gives unknown for both, not empty", () => {
    const account = one("aws");
    // As a scan from before 2026-12-08 has it: no identity or guards on rows, and no organization source noted.
    const scan = withSnap(account, (s) => ({
      ...s,
      coverage: (s.coverage ?? []).filter((c) => c.key !== "organization" && c.key !== "iamManagedPolicies"),
      resources: { ...s.resources!, rows: s.resources!.rows.map(({ identity: _, guardedBy: __, ...r }) => r) },
    }));
    const out = project(inputFor(account, scan));
    for (const t of ["resource_identity_data", "resource_guards"]) {
      assert.deepEqual(out.get(t)!.rows, [], t);
      assert.deepEqual(out.get(t)!.status, { state: "unknown", reason: "Scanned before Keelson kept this" }, t);
    }
    // The resources themselves are still read.
    assert.ok(out.get("resources")!.rows.length > 0);
    assert.equal(out.get("resources")!.status, undefined);
  });
});

describe("what guards a resource", () => {
  test("resource_guards is each row's guardedBy, and a guard's own row is a security group in the same place", () => {
    const account = one("aws");
    const input = inputFor(account);
    const resourceRows = tableOf(input, "resources").rows;
    const keys = resourceRows.map((r) => String(r.resource_key));
    const want = snapRows(account).flatMap((r, i) => (r.guardedBy ?? []).map((g) => `${keys[i]} ${g}`));
    const guards = tableOf(input, "resource_guards").rows;
    assert.ok(want.length > 0, "the mock's instances and services are guarded");
    assert.deepEqual(guards.map((g) => `${g.resource_key} ${g.guard_id}`).sort(), [...new Set(want)].sort());
    const byKey = new Map(resourceRows.map((r) => [r.resource_key, r]));
    let found = 0;
    for (const g of guards) {
      if (g.guard_key === null) continue;
      const group = byKey.get(g.guard_key);
      assert.ok(group, `${g.guard_key} is a resource row`);
      assert.equal(group.kind, "Security group");
      assert.equal(group.resource_id, g.guard_id);
      assert.equal(group.location, byKey.get(g.resource_key)!.location);
      found++;
    }
    assert.ok(found > 0, "some guard has its own row");
  });
});

describe("what is inside servers", () => {
  test("servers, server_addresses and server_vulnerabilities are every published server list", () => {
    const account = one("aws");
    const input = inputFor(account);
    const lists = hostLists(account);
    assert.ok(
      lists.some((h) => h.ip === MOCK_AWS_IP && h.via === "scanner"),
      "the mock publishes the instance Inspector reads",
    );
    const keys = tableOf(input, "resources").rows;
    const servers = tableOf(input, "servers").rows;
    assert.equal(servers.length, new Set(lists.map((h) => `${h.region}|${h.resource}`)).size);
    for (const h of lists) {
      const s = servers.find((x) => x.server_key === `${h.region}|${h.resource}`);
      assert.ok(s, `${h.resource} is a server`);
      assert.equal(s.location, h.region);
      assert.equal(s.resource_id, h.resource);
      assert.equal(s.read_by, h.via);
      assert.equal(s.source, h.source);
      assert.equal(s.os, h.os);
      assert.deepEqual(s.software, h.software);
      assert.deepEqual(s.vuln_ids, h.ids);
      assert.equal(s.truncated, h.truncated);
      assert.equal(s.scanned_at, h.scannedAt === null ? null : new Date(h.scannedAt).toISOString());
      const row = keys.find((r) => r.resource_key === s.resource_key);
      assert.ok(row, `${h.resource} has a resource row`);
      assert.equal(row.resource_id, h.resource);
      assert.equal(row.location, h.region);
    }
    assert.deepEqual(
      tableOf(input, "server_addresses")
        .rows.map((a) => `${a.ip} ${a.server_key}`)
        .sort(),
      lists.map((h) => `${h.ip} ${h.region}|${h.resource}`).sort(),
    );
    const vulns = tableOf(input, "server_vulnerabilities").rows;
    const want = lists.flatMap((h) =>
      h.vulns.map((v) =>
        JSON.stringify([
          `${h.region}|${h.resource}`,
          v.id,
          v.id.startsWith("CVE-") ? v.id : null,
          v.pkg,
          v.version,
          v.aliases,
          v.fixedIn,
          v.severity,
          v.kev,
          v.epss ?? null,
          v.percentile ?? null,
          v.exploits ?? null,
          likelyExploited(v),
        ]),
      ),
    );
    assert.ok(want.length > 0, "the mock's servers have vulnerabilities");
    assert.deepEqual(
      vulns
        .map((v) =>
          JSON.stringify([
            v.server_key,
            v.vuln_id,
            v.cve,
            v.package_name,
            v.package_version,
            v.aliases,
            v.fixed_in,
            v.severity,
            v.kev,
            v.epss,
            v.epss_percentile,
            v.public_exploits,
            v.likely_exploited,
          ]),
        )
        .sort(),
      want.sort(),
    );
    for (const t of ["servers", "server_addresses", "server_vulnerabilities"]) assert.equal(tableOf(input, t).status, undefined, t);
  });

  test("how likely a vulnerability is to be exploited is kept as the list carries it", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => {
      const h = s.links!.awsHostVulns![0];
      h.vulns = [
        { ...h.vulns[0], id: "CVE-2099-0001", aliases: ["GHSA-test"], epss: 0.42, percentile: 0.97, exploits: ["metasploit"] },
        { ...h.vulns[0], id: "DSA-0000-1", aliases: [], epss: undefined, percentile: undefined, exploits: undefined },
        { ...h.vulns[0], id: "DSA-0000-2", aliases: [], epss: 0.01, percentile: 0.2, exploits: [] },
      ];
      return s;
    });
    const vulns = project(inputFor(account, scan)).get("server_vulnerabilities")!.rows;
    const scored = vulns.find((v) => v.vuln_id === "CVE-2099-0001")!;
    assert.equal(scored.cve, "CVE-2099-0001");
    assert.equal(scored.epss, 0.42);
    assert.equal(scored.epss_percentile, 0.97);
    assert.deepEqual(scored.public_exploits, ["metasploit"]);
    assert.equal(scored.likely_exploited, true);
    const unread = vulns.find((v) => v.vuln_id === "DSA-0000-1")!;
    assert.equal(unread.cve, null);
    assert.equal(unread.epss, null);
    assert.equal(unread.public_exploits, null);
    assert.equal(unread.likely_exploited, false);
    assert.equal(vulns.find((v) => v.vuln_id === "DSA-0000-2")!.public_exploits, null, "none named is NULL, never an empty list");
    // NULL says the same on servers as on images: none of the collections names it, or they weren't read.
    const said = (table: string) => TABLE_BY_NAME.get(table)!.columns.find((c) => c.name === "public_exploits")!.description;
    assert.equal(said("server_vulnerabilities"), said("image_vulnerabilities"));
  });

  test("a server whose inside is incomplete, or that published as many as are kept, makes server_vulnerabilities partial", () => {
    const account = one("aws");
    const truncated = project(
      inputFor(
        account,
        withSnap(account, (s) => {
          s.links!.awsHostVulns![0].truncated = true;
          return s;
        }),
      ),
    );
    assert.deepEqual(truncated.get("server_vulnerabilities")!.status, { state: "partial", reason: "1 server's inside couldn't be read in full" });
    assert.equal(truncated.get("servers")!.status, undefined);
    assert.equal(truncated.get("servers")!.rows.find((s) => s.truncated === true)?.truncated, true);

    const capped = project(
      inputFor(
        account,
        withSnap(account, (s) => {
          const h = s.links!.awsHostVulns![0];
          const base = h.vulns[0];
          h.vulns = Array.from({ length: MAX_HOST_VULNS }, (_, i) => ({ ...base, id: `CVE-2099-${1000 + i}`, aliases: [] }));
          h.ids = [...h.vulns.map((v) => v.id), "CVE-2099-9999"].sort();
          return s;
        }),
      ),
    );
    const atCap = {
      state: "partial",
      reason: `1 server has at least ${MAX_HOST_VULNS} vulnerabilities, of which the first ${MAX_HOST_VULNS} are kept`,
    };
    assert.deepEqual(capped.get("server_vulnerabilities")!.status, atCap);

    // At the cap with every ID published, entries may still be cut off: ids is by ID, the list by ID and package, so a
    // CVE left out for one package can be published for another.
    const sameIds = project(
      inputFor(
        account,
        withSnap(account, (s) => {
          const h = s.links!.awsHostVulns![0];
          const base = h.vulns[0];
          h.vulns = Array.from({ length: MAX_HOST_VULNS }, (_, i) => ({
            ...base,
            id: `CVE-2099-${1000 + (i % 100)}`,
            pkg: i < 100 ? "openssl" : "libssl3",
            aliases: [],
          }));
          h.ids = [...new Set(h.vulns.map((v) => v.id))].sort();
          return s;
        }),
      ),
    );
    assert.deepEqual(sameIds.get("server_vulnerabilities")!.status, atCap);

    // Under the cap is the whole list.
    const full = project(
      inputFor(
        account,
        withSnap(account, (s) => {
          const h = s.links!.awsHostVulns![0];
          const base = h.vulns[0];
          h.vulns = Array.from({ length: MAX_HOST_VULNS - 1 }, (_, i) => ({ ...base, id: `CVE-2099-${1000 + i}`, aliases: [] }));
          h.ids = h.vulns.map((v) => v.id).sort();
          return s;
        }),
      ),
    );
    assert.equal(full.get("server_vulnerabilities")!.status, undefined);
  });

  test("a scan that published no server list gives no rows and unknown, not empty", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => {
      const { awsHostVulns: _, ...links } = s.links!;
      return { ...s, links };
    });
    const out = project(inputFor(account, scan));
    for (const t of ["servers", "server_addresses", "server_vulnerabilities"]) {
      assert.deepEqual(out.get(t)!.rows, [], t);
      assert.equal(out.get(t)!.status?.state, "unknown", t);
    }
  });
});

describe("the other clouds and the catalog", () => {
  test("Alibaba Cloud and Google Cloud accounts get the five tables with no rows, and the writer says Keelson doesn't fill them yet", () => {
    for (const provider of ["alibaba", "gcp"]) {
      const out = project(inputFor(one(provider)));
      for (const t of CLOUD_TABLES) {
        const o = out.get(t);
        assert.ok(o, `${t} is written for ${provider}`);
        assert.deepEqual(o.rows, [], `${t} on ${provider}`);
        // The status is the writer's (filledBy), so the projector gives none.
        assert.equal(o.status, undefined, `${t} on ${provider}`);
        const def = TABLE_BY_NAME.get(t)!;
        assert.deepEqual(def.filledBy, ["aws"], t);
        assert.deepEqual(def.platforms, ["aws", "alibaba", "gcp"], t);
      }
    }
    // Google Workspace keeps resource rows but isn't a cloud these tables are for.
    const workspace = project(inputFor(one("googleworkspace")));
    for (const t of CLOUD_TABLES) assert.equal(workspace.has(t), false, t);
  });

  test("resources' coverage names what stands in front of a resource after its earlier keys", () => {
    for (const name of ["resources", "resource_ranges", "resource_findings"]) {
      const coverage = TABLE_BY_NAME.get(name)!.coverage!;
      assert.equal(coverage[0], "instances", name);
      assert.deepEqual(coverage.slice(-4), ["apiGateway", "networkAcls", "cloudFirewall", "firewallPolicies"], name);
    }
    // The organization's and IAM's reads make only resource_identity_data partial, not every resource.
    const resources = TABLE_BY_NAME.get("resources")!.coverage!;
    assert.ok(!resources.includes("organization") && !resources.includes("iamManagedPolicies"));
    assert.ok(TABLE_BY_NAME.get("resource_identity_data")!.coverage!.includes("organization"));
  });
});
