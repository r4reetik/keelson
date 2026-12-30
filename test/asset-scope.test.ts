// The asset scope people paste into a tool that tests every line it is given: only
// what the entity's accounts show is theirs may be in it, whatever else is said why,
// and one entity's list never holds another's (src/server/asset-scope.ts).

import { test, describe, after, before } from "node:test";
import assert from "node:assert/strict";
import { assetScope, type ScopeAccount } from "../src/server/asset-scope.ts";
import { assetScopeText, type AssetScope } from "../src/shared/asset-scope.ts";
import type { AddressHolder } from "../src/shared/known-addresses.ts";
import type { ZoneRow } from "../src/shared/api.ts";
import { parseCidr } from "../src/shared/cidr.ts";
import { installMocks, seedTwoEntities } from "../dev/mock/seed.ts";
import { mockAws } from "../dev/mock/aws.ts";
import { unpaced } from "./helpers/mock-repo.ts";
import { makeApp } from "./helpers/app.ts";

const zone = (name: string, status = "active") => ({ name, status }) as ZoneRow;
const holder = (ip: string, o: Partial<AddressHolder> = {}): AddressHolder => ({ ip, what: "instance web", region: "eu-west-1", kind: "address", ...o });
const cloudflare = (...zones: ZoneRow[]): ScopeAccount => ({ name: "Edge", provider: "cloudflare", snap: { zones, links: {} } });
const aws = (o: { zones?: string[]; held?: AddressHolder[] } = {}): ScopeAccount => ({
  name: "Prod",
  provider: "aws",
  snap: { links: { route53Zones: o.zones ?? [], awsAddresses: [] }, addressHolders: o.held ?? [] },
});
const why = (s: Pick<AssetScope, "leftOut">, name: string) => s.leftOut.find((l) => l.name === name)?.why ?? null;

describe("what is an entity's own", () => {
  test("its DNS zones, verified domains and the addresses its clouds hold, one per line and nothing else", () => {
    const s = assetScope(
      [
        cloudflare(zone("Shop.example")),
        aws({ zones: ["corp.example.", "shop.example", "brand.co.uk"], held: [holder("203.0.113.10"), holder("203.0.113.9", { kind: "nat" })] }),
        { name: "Mail", provider: "googleworkspace", snap: { links: { workspaceDomains: ["mail.example", "shop.example"] } } },
      ],
      ["shop.example"],
    );
    assert.deepEqual(s.leftOut, []);
    assert.equal(assetScopeText(s), "brand.co.uk\ncorp.example\nmail.example\nshop.example\n203.0.113.9\n203.0.113.10");
  });

  test("a domain something only serves, a zone that isn't active and an email domain are named, not listed", () => {
    const vercel: ScopeAccount = {
      name: "Team",
      provider: "vercel",
      snap: {
        links: {
          vercelDomains: ["www.shop.example", "store.customer.example", "shop.vercel.app"].map((host) => ({
            host,
            project: "store",
            projectId: "prj_1",
            protectsDeploymentUrls: true,
          })),
        },
      },
    };
    const s = assetScope([cloudflare(zone("shop.example"), zone("wanted.example", "pending")), vercel], ["agency.example"]);
    assert.deepEqual(s.domains, ["shop.example"]);
    assert.match(why(s, "store.customer.example")!, /customer's/);
    assert.match(why(s, "wanted.example")!, /isn't active/);
    assert.match(why(s, "agency.example")!, /email domain/);
    // Covered by a listed domain, or the platform's own name: nothing to say.
    assert.deepEqual(s.leftOut.map((l) => l.name).sort(), ["agency.example", "store.customer.example", "wanted.example"]);
  });

  test("a subdomain's zone doesn't put its parent in scope, unless the parent is the entity's", () => {
    const alone = assetScope([aws({ zones: ["dev.partner.example"] })], []);
    assert.deepEqual(alone.domains, []);
    assert.match(why(alone, "dev.partner.example")!, /all of partner\.example/);
    const both = assetScope([aws({ zones: ["dev.shop.example"] }), cloudflare(zone("shop.example"))], []);
    assert.deepEqual(both, { domains: ["shop.example"], addresses: [], leftOut: [] });
  });

  test("reverse zones, private names and names a platform gives every customer never appear", () => {
    const workspace: ScopeAccount = { name: "Mail", provider: "googleworkspace", snap: { links: { workspaceDomains: ["shop.example.test-google-a.com"] } } };
    const s = assetScope([aws({ zones: ["113.0.203.in-addr.arpa", "corp.internal", "office.local"] }), workspace], []);
    assert.deepEqual(s, { domains: [], addresses: [], leftOut: [] });
  });

  test("an address something was only seen at, or where the platform runs the machine, isn't listed", () => {
    const s = assetScope(
      [
        aws({ held: [holder("203.0.113.10"), holder("198.51.100.7", { seen: true })] }),
        { name: "Org", provider: "github", snap: { links: {}, addressHolders: [holder("192.0.2.0/28", { kind: "runner" })] } },
        { name: "Edge", provider: "cloudflare", snap: { zones: [], links: {}, addressHolders: [holder("192.0.2.50", { kind: "egress" })] } },
      ],
      [],
    );
    assert.deepEqual(s.addresses, ["203.0.113.10"]);
  });

  test("an account that wasn't read in full is said, so a short list isn't taken for all of it", () => {
    const partial: ScopeAccount = { name: "Partial", provider: "aws", snap: { links: { route53Zones: [] }, addressHolders: [holder("203.0.113.10")] } };
    const s = assetScope([partial, { name: "New", provider: "gcp", snap: null }, { name: "Old", provider: "alibaba", snap: {} }], []);
    assert.deepEqual(s.addresses, ["203.0.113.10"]);
    assert.match(why(s, "Partial")!, /all of its addresses/);
    assert.match(why(s, "New")!, /Not scanned/);
    assert.match(why(s, "Old")!, /all of its domains and addresses/);
  });
});

describe("GET /api/export/asset-scope", () => {
  let app: ReturnType<typeof makeApp>;
  before(async () => {
    app = makeApp();
    const restore = installMocks();
    const pace = unpaced();
    try {
      await seedTwoEntities(app.repo, app.vault, app.scanner, { withOther: true });
    } finally {
      pace();
      restore();
    }
  });
  after(() => app.cleanup());

  const ask = async (path = "?scope=all", as: Pick<typeof app, "json"> = app) => (await as.json(`/api/export/asset-scope${path}`)).entities as AssetScope[];

  test("gives each entity its own list, and only the ones the user may see", async () => {
    const [group, other, ...rest] = await ask();
    assert.deepEqual(rest, []);
    assert.deepEqual([group.entity, other.entity], ["Mock Group", "Other Ltd"]);
    assert.ok(group.domains.includes("mock.example") && group.addresses.length > 0 && group.scannedAt);
    assert.deepEqual(other.domains, ["other.example"]);
    assert.ok(!assetScopeText(group).includes("other.example"));
    assert.deepEqual(
      other.addresses.filter((a) => group.addresses.includes(a)),
      [],
    );

    const limited = app.limitedAs("viewer", [other.entityId]);
    assert.deepEqual(await ask("?scope=all", limited), [other]);
    assert.equal((await limited.call(`/api/export/asset-scope?scope=e:${group.entityId}`)).status, 404);
  });

  test("follows the view, and every line is a domain or an address", async () => {
    const [group] = await ask();
    const [narrow] = await ask(`?scope=e:${group.entityId}@aws`);
    assert.deepEqual(narrow.addresses, group.addresses, "only the AWS account holds addresses here");
    assert.ok(!narrow.domains.includes("mock.example"), "Cloudflare's zone isn't in this view");
    for (const line of assetScopeText(group).split("\n")) assert.ok(parseCidr(line) || /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(line), line);
  });

  test("an address an account let go leaves the list with the next scan", async () => {
    const [had] = await ask();
    const id = app.repo.accounts.list().find((a) => a.provider === "aws")!.id;
    const restore = installMocks();
    mockAws.released = true;
    try {
      await app.scanner.start("test", [id]).done;
    } finally {
      mockAws.released = false;
      restore();
    }
    const released = (app.repo.scans.latest(id)?.snap.links?.awsReleased ?? []).map((r) => r.ip);
    assert.ok(released.length && released.every((ip) => had.addresses.includes(ip)), "the mock account gave up an address it held");
    const [group] = await ask();
    for (const ip of released) assert.ok(!group.addresses.includes(ip), ip);
  });
});
