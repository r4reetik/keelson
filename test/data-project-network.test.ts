// The network projectors' newer tables and columns, run in process on the mock's scanned
// accounts: API gateways' APIs, custom domains and routes are the lists the scans publish
// (awsApis), with partial where routes weren't read; a listener nobody outside gets through
// to says so; Sonar's addresses carry the tags of people's entries only, never a vendor's
// label, and each port with what answered there; and the network tables' coverage names
// what narrows a rule to the ranges that get through.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { API_LISTS, projectors as network } from "../src/data/project/network.ts";
import { projectors as inventory } from "../src/data/project/inventory.ts";
import { resourceKeys } from "../src/data/project/keys.ts";
import type { AccountInput, Row, TableOutput } from "../src/data/project/types.ts";
import type { AwsApiLink, ScanSnapshot } from "../src/shared/api.ts";
import { TABLE_BY_NAME } from "../src/shared/data/catalog.ts";
import { PUBLIC_LIST_BY_ID } from "../src/shared/public-ranges.ts";
import type { Account, Repo } from "../src/store/repo.ts";
import type { DoneScan } from "../src/store/scans.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

const PROJECTORS = [...(inventory.account ?? []), ...(network.account ?? [])];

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

/** Every table output of every projector for one input, by table. */
function project(input: AccountInput): Map<string, TableOutput & { rows: Row[] }> {
  const out = new Map<string, TableOutput & { rows: Row[] }>();
  for (const p of PROJECTORS) for (const o of p.project(input)) out.set(o.table, { ...o, rows: [...o.rows] });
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
const rowsOf = (input: AccountInput, table: string): Row[] => tableOf(input, table).rows;

/** The account's latest scan with its snapshot changed; the stored snapshot is never touched. */
function withSnap(account: Account, change: (snap: Partial<ScanSnapshot>) => Partial<ScanSnapshot>): DoneScan {
  const scan = repo.scans.latest(account.id)!;
  return { ...scan, snap: change(structuredClone(scan.snap)) };
}

const apisOf = (account: Account): AwsApiLink[] => {
  const links = repo.scans.latest(account.id)!.snap.links ?? {};
  return API_LISTS.flatMap((key) => (links[key] as AwsApiLink[] | undefined) ?? []);
};

describe("API gateways", () => {
  test("apis, api_domains and api_routes are the APIs the scan published, with each API's resources row", () => {
    const account = one("aws");
    const input = inputFor(account);
    const published = apisOf(account);
    assert.ok(published.length > 0, "the mock publishes APIs");
    assert.ok(
      published.every((a) => a.routesRead === true),
      "the mock's APIs were read in full",
    );

    assert.deepEqual(
      rowsOf(input, "apis").map((r) => [r.api_id, r.name, r.kind, r.location, r.endpoint, r.routes_read]),
      published.map((a) => [a.id, a.name, a.kind, a.region, a.endpoint, true]),
    );
    // Each API's row on the Resources page, by the key the resources table gave it.
    const view = repo.scans.latest(account.id)!.snap.resources!;
    const keys = resourceKeys(view.rows);
    for (const r of rowsOf(input, "apis")) {
      const at = view.rows.findIndex((x) => x.region === r.location && x.kind === r.kind && x.id === r.api_id);
      assert.ok(at >= 0, `${r.api_id} is a resources row`);
      assert.equal(r.resource_key, keys[at]);
    }
    const resourceKeysWritten = new Set(rowsOf(input, "resources").map((r) => r.resource_key));
    for (const r of rowsOf(input, "apis")) assert.ok(resourceKeysWritten.has(r.resource_key), `${r.resource_key} is in resources`);

    assert.deepEqual(
      rowsOf(input, "api_domains").map((r) => [r.api_id, r.domain, r.base_path]),
      published.flatMap((a) => a.domains.map((d) => [a.id, d.name.toLowerCase(), d.path])),
    );
    assert.ok(rowsOf(input, "api_domains").length > 0, "the mock maps a custom domain");

    const routes = rowsOf(input, "api_routes");
    assert.deepEqual(
      routes.map((r) => [r.api_id, r.target_kind, r.target_id, r.route, r.open]),
      published.flatMap((a) =>
        a.targets.flatMap((t) => t.routes.map((x) => [a.id, t.kind === "loadBalancer" ? "load_balancer" : t.kind, t.id, x.route, x.open])),
      ),
    );
    assert.ok(new Set(routes.map((r) => r.target_kind)).size > 1, "the mock's routes lead to more than one kind of target");
    assert.ok(
      routes.every((r) => !/^arn:|\/.*\?|^https?:/.test(String(r.target_id))),
      "a target is a name or a host, never an ARN, a path or a query",
    );
    for (const t of ["apis", "api_domains", "api_routes"]) assert.equal(tableOf(input, t).status, undefined, `${t} is read`);
  });

  test("Alibaba Cloud and Google Cloud accounts get the API tables with no rows", () => {
    for (const provider of ["alibaba", "gcp"]) {
      const out = project(inputFor(one(provider)));
      for (const t of ["apis", "api_domains", "api_routes"]) {
        assert.ok(out.has(t), `${t} applies to ${provider}`);
        assert.equal(out.get(t)!.rows.length, 0, `${t} on ${provider}`);
      }
    }
    // The writer, not the projector, says those platforms aren't filled yet.
    for (const t of ["apis", "api_domains", "api_routes"]) assert.deepEqual(TABLE_BY_NAME.get(t)!.filledBy, ["aws"]);
  });

  test("an API whose routes weren't read makes api_routes partial, and its routes_read false", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => {
      const api = s.links!.awsApis![0];
      api.routesRead = false;
      api.targets = [];
      return s;
    });
    const out = project(inputFor(account, scan));
    const first = apisOf(account)[0];
    assert.equal(out.get("apis")!.rows.find((r) => r.api_id === first.id)!.routes_read, false);
    assert.equal(out.get("apis")!.status, undefined);
    assert.deepEqual(out.get("api_routes")!.status, {
      state: "partial",
      reason: "The routes of 1 API weren't read: past the first 200 APIs of a region",
    });
  });

  test("a scan from before Keelson said whether routes were read has routes_read NULL", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => {
      for (const a of s.links!.awsApis!) delete a.routesRead;
      return s;
    });
    const out = project(inputFor(account, scan));
    assert.ok(out.get("apis")!.rows.every((r) => r.routes_read === null));
    assert.equal(out.get("api_routes")!.status, undefined);
  });

  test("a second API of the same ID is dropped, with its domains and routes, and every API table is partial", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => {
      const list = s.links!.awsApis!;
      list.push({ ...list[0], name: "a twin", domains: [{ name: "twin.example", path: "v9" }] });
      return s;
    });
    const out = project(inputFor(account, scan));
    assert.equal(out.get("apis")!.rows.length, apisOf(account).length);
    assert.ok(!out.get("apis")!.rows.some((r) => r.name === "a twin"));
    assert.ok(!out.get("api_domains")!.rows.some((r) => r.domain === "twin.example"));
    for (const t of ["apis", "api_domains", "api_routes"])
      assert.deepEqual(out.get(t)!.status, { state: "partial", reason: "1 API shares an ID with one listed before; only the first is kept" }, t);
  });

  test("a scan that published no API list gives no rows and unknown, never empty tables", () => {
    const account = one("aws");
    const scan = withSnap(account, (s) => {
      delete s.links!.awsApis;
      return s;
    });
    const out = project(inputFor(account, scan));
    for (const t of ["apis", "api_domains", "api_routes"]) {
      assert.equal(out.get(t)!.rows.length, 0);
      assert.equal(out.get(t)!.status?.state, "unknown", t);
    }
  });
});

describe("load balancer listeners", () => {
  test("blocked is the listener's own: true or false where the scan says, NULL where it doesn't know, never false for unknown", () => {
    for (const [provider, key] of [
      ["aws", "awsLoadBalancers"],
      ["alibaba", "alibabaLoadBalancers"],
    ] as const) {
      const account = one(provider);
      const scan = withSnap(account, (s) => {
        const listeners = s.links![key]!.flatMap((l) => l.listeners);
        listeners[0].blocked = true;
        if (listeners[1]) listeners[1].blocked = false;
        // As a scan made before ACLs were read, or one that couldn't read them, leaves it.
        if (listeners[2]) delete listeners[2].blocked;
        return s;
      });
      const lbs = scan.snap.links![key]!;
      const rows = rowsOf(inputFor(account, scan), "lb_listeners");
      const expected = lbs.flatMap((l) => l.listeners.map((x) => x.blocked ?? null));
      assert.deepEqual(
        rows.map((r) => r.blocked),
        expected,
        provider,
      );
      assert.ok(rows.some((r) => r.blocked === true) && rows.some((r) => r.blocked === null), provider);
      // And the scan as stored: the mock says what it knows, so a stored row is NULL only where its scan said nothing.
      const stored = repo.scans.latest(account.id)!.snap.links![key]!;
      assert.deepEqual(
        rowsOf(inputFor(account), "lb_listeners").map((r) => r.blocked),
        stored.flatMap((l) => l.listeners.map((x) => x.blocked ?? null)),
      );
      // The scan says false where it read that the internet gets through, not only true.
      assert.ok(
        stored.some((l) => l.listeners.some((x) => x.blocked === false)),
        `${provider}: a listener the internet reaches`,
      );
    }
  });
});

describe("Sonar's addresses", () => {
  const sonar = () => one("internet");

  test("known_tags are the tags of people's entries that hold the address, never a vendor's label", () => {
    const account = sonar();
    const addresses = repo.scans.latest(account.id)!.snap.surface!.addresses;
    assert.ok(addresses.length > 1);
    // One that no account of the entity holds: an address of its own reads as its own, not as the vendor's.
    const own = new Set(repo.addresses.ownAddresses(account.entityId).map((h) => h.ip));
    const vendorIp = addresses.find((a) => !own.has(a.ip))!.ip;
    const taggedIp = addresses.find((a) => a.ip !== vendorIp)!.ip;
    const one = (ip: string) => `${ip}/${ip.includes(":") ? 128 : 32}`;
    const list = PUBLIC_LIST_BY_ID["github-hooks"];
    const id = repo.addresses.put({ cidr: one(taggedIp), entityId: account.entityId, tags: ["Head office"], note: "" }, null);
    try {
      // The vendor's list holds the first address; and the second, under the entry, so both labels meet there.
      repo.addresses.setPublished([{ id: list.id, ranges: [one(vendorIp), one(taggedIp)] }], []);
      const input = inputFor(account);
      assert.ok(input.book.tagsOf(vendorIp).includes(list.label), "the book labels the address with the vendor's list");
      const rows = rowsOf(input, "surface_addresses");
      for (const r of rows) {
        assert.deepEqual(r.known_tags, input.book.ownTagsOf(String(r.ip)), String(r.ip));
        assert.ok(!(r.known_tags as string[]).includes(list.label), `${r.ip} never carries ${list.label}`);
      }
      assert.deepEqual(rows.find((r) => r.ip === vendorIp)!.known_tags, []);
      assert.ok((rows.find((r) => r.ip === taggedIp)!.known_tags as string[]).includes("Head office"));
    } finally {
      repo.addresses.setPublished([], []);
      repo.addresses.remove([id]);
    }
  });

  test("each port Shodan reported is a row with what answered there, and shodan_via says which Shodan answered", () => {
    const account = sonar();
    const input = inputFor(account);
    const addresses = repo.scans.latest(account.id)!.snap.surface!.addresses;
    const services = rowsOf(input, "surface_address_services");
    assert.ok(services.length > 0, "the mock's Shodan named services");
    assert.deepEqual(
      services.map((r) => [r.ip, r.port, r.transport, r.product]),
      addresses.flatMap((a) =>
        (a.shodan?.services ?? []).map((s) => [a.ip, s.port, s.transport === "tcp" || s.transport === "udp" ? s.transport : "unknown", s.product ?? null]),
      ),
    );
    assert.deepEqual(
      rowsOf(input, "surface_addresses").map((r) => [r.ip, r.shodan_via]),
      addresses.map((a) => [a.ip, a.shodan?.via ?? null]),
    );
    assert.ok(rowsOf(input, "surface_addresses").some((r) => r.shodan_via !== null));
    assert.equal(tableOf(input, "surface_address_services").status, undefined);
  });

  test("a repeated port and transport keeps its first product, and a missing transport is unknown", () => {
    const account = sonar();
    const scan = withSnap(account, (s) => {
      const a = s.surface!.addresses.find((x) => x.shodan)!;
      a.shodan!.services = [
        { port: 22, transport: "TCP", product: "OpenSSH 8.9p1" },
        { port: 22, transport: "tcp", product: "Dropbear" },
        { port: 22, transport: "udp", product: null },
        { port: 8443, transport: null, product: "" },
      ];
      return s;
    });
    const ip = scan.snap.surface!.addresses.find((x) => x.shodan)!.ip;
    const rows = rowsOf(inputFor(account, scan), "surface_address_services").filter((r) => r.ip === ip);
    assert.deepEqual(
      rows.map((r) => [r.port, r.transport, r.product]),
      [
        [22, "tcp", "OpenSSH 8.9p1"],
        [22, "udp", null],
        [8443, "unknown", null],
      ],
    );
  });

  test("a scan from before Keelson kept each port's service has no via, and its services table is partial", () => {
    const account = sonar();
    const scan = withSnap(account, (s) => {
      for (const a of s.surface!.addresses)
        if (a.shodan) {
          delete a.shodan.services;
          delete a.shodan.via;
        }
      return s;
    });
    const out = project(inputFor(account, scan));
    assert.ok(out.get("surface_addresses")!.rows.every((r) => r.shodan_via === null));
    assert.equal(out.get("surface_address_services")!.rows.length, 0);
    assert.deepEqual(out.get("surface_address_services")!.status, {
      state: "partial",
      reason: "Scanned before Keelson kept what answered on each port",
    });
  });
});

describe("coverage", () => {
  const coverage = (t: string) => TABLE_BY_NAME.get(t)!.coverage ?? [];

  test("the address, rule and origin tables name what narrows a rule, after their earlier keys", () => {
    const earlier: Record<string, string[]> = {
      public_addresses: ["regions", "networkInterfaces", "instances", "addresses", "loadBalancers", "securityGroups", "firewalls"],
      address_open_rules: ["regions", "networkInterfaces", "instances", "securityGroups", "prefixLists", "firewalls"],
      address_ranges: ["regions", "networkInterfaces", "instances", "securityGroups", "prefixLists", "firewalls"],
      origins: ["regions", "securityGroups", "prefixLists", "loadBalancers", "networkInterfaces", "instances", "firewalls"],
      origin_ranges: ["regions", "securityGroups", "prefixLists", "loadBalancers", "networkInterfaces", "instances", "firewalls"],
    };
    for (const [t, keys] of Object.entries(earlier)) assert.deepEqual(coverage(t), [...keys, "networkAcls", "cloudFirewall", "firewallPolicies"], t);
  });

  test("the load balancer tables name AWS's and Alibaba Cloud's narrowing, and never Google Cloud's firewall policies", () => {
    const earlier: Record<string, string[]> = {
      load_balancers: ["regions", "loadBalancers", "securityGroups", "prefixLists", "waf"],
      lb_listeners: ["regions", "loadBalancers", "lbAccess"],
      lb_targets: ["regions", "loadBalancers", "lbRouting", "instances", "networkInterfaces", "securityGroups"],
      lb_ranges: ["regions", "loadBalancers", "securityGroups", "prefixLists"],
    };
    for (const [t, keys] of Object.entries(earlier)) assert.deepEqual(coverage(t), [...keys, "networkAcls", "cloudFirewall"], t);
    assert.deepEqual(coverage("lb_routes"), ["regions", "loadBalancers", "lbRouting"]);
  });

  test("the API tables name the regions, the APIs and the custom domains", () => {
    for (const t of ["apis", "api_domains", "api_routes"]) assert.deepEqual(coverage(t), ["regions", "apiGateway", "apiDomains"], t);
    assert.deepEqual(coverage("surface_address_services"), ["related", "dns", "shodan"]);
  });

  test("own_addresses is unknown for a scan from before holders were kept, and partial when NAT gateways couldn't be read", () => {
    const account = one("aws");
    const { entityAccounts, ...input } = inputFor(account);
    const scans = new Map(
      entityAccounts.flatMap((a) => {
        const scan = repo.scans.latest(a.id);
        return scan ? [[a.id, scan] as const] : [];
      }),
    );
    const pass = (scan: DoneScan | null) => {
      const read = new Map(scans);
      if (scan) read.set(account.id, scan);
      else read.delete(account.id);
      return new Map(
        [...network.entity![0].project({ ...input, accounts: entityAccounts, scans: read })].map((o) => [o.accountId, { ...o, rows: [...o.rows] }]),
      );
    };
    const status = (change: (s: Partial<ScanSnapshot>) => Partial<ScanSnapshot>) => pass(withSnap(account, change)).get(account.id)!;
    const before = status(({ addressHolders: _, ...s }) => s);
    assert.equal(before.rows.length, 0);
    assert.deepEqual(before.status, { state: "unknown", reason: "Scanned before Keelson kept this" });
    const gap = { key: "natGateways", label: "NAT gateways", ok: false };
    const partial = status((s) => ({ ...s, coverage: [...(s.coverage ?? []), gap] }));
    assert.ok(partial.rows.length > 0, "what was read is kept");
    assert.deepEqual(partial.status, { state: "partial", reason: "Couldn't read: NAT gateways" });
    assert.deepEqual(pass(null).get(account.id), {
      accountId: account.id,
      table: "own_addresses",
      rows: [],
      status: { state: "unknown", reason: "Not scanned yet" },
    });
    // Platforms without addresses of the entity's own have no row in table_status to read as "none".
    const out = pass(scans.get(account.id)!);
    for (const a of entityAccounts) assert.equal(out.has(a.id), !["googleworkspace", "internet"].includes(a.provider), a.provider);
    const own = TABLE_BY_NAME.get("own_addresses")!;
    for (const o of out.values()) for (const r of o.rows) assert.deepEqual(Object.keys(r).sort(), own.columns.map((c) => c.name).sort());
  });

  test("a network ACL that couldn't be read makes the address tables partial, naming it", () => {
    const account = one("aws");
    const gap = { key: "networkAcls", label: "Network ACLs", ok: false };
    const out = project(
      inputFor(
        account,
        withSnap(account, (s) => ({ ...s, coverage: [...(s.coverage ?? []), gap] })),
      ),
    );
    for (const t of ["public_addresses", "address_ranges", "origins", "lb_listeners"])
      assert.deepEqual(out.get(t)!.status, { state: "partial", reason: "Couldn't read: Network ACLs" }, t);
    assert.equal(out.get("lb_routes")!.status, undefined);
  });
});
