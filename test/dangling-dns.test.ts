// Dangling DNS on every DNS service (src/core/dangling-dns.ts and
// ./dangling-dns-checks.ts): what is looked up and how a failed lookup is read,
// how a target or a delegation is rated, the one rule that leaves a record to
// another check, and each mock platform's scan finding its dangling records
// through public DNS answers its own mock gives, without the network.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  cnameRisk,
  delegationHealth,
  delegationRisk,
  entityZones,
  familyOf,
  hostedDnsOf,
  judgedElsewhere,
  lookupDangling,
  TAKEOVER_PRONE,
  type Ask,
  type DanglingLookups,
} from "../src/core/dangling-dns.ts";
import { reportDangling } from "../src/core/dangling-dns-checks.ts";
import type { EvalInput } from "../src/core/checks/define.ts";
import { NO_RELATED, type Related } from "../src/core/types.ts";
import type { DohAnswer } from "../src/core/cloudflare.ts";
import type { Provider } from "../src/providers/types.ts";
import { Repo } from "../src/store/repo.ts";
import { Store } from "../src/store/db.ts";
import { aws } from "../src/providers/aws/index.ts";
import { alibaba } from "../src/providers/alibaba/index.ts";
import { gcp } from "../src/providers/gcp/index.ts";
import { vercel } from "../src/providers/vercel/index.ts";
import { installMockAws, MOCK_AWS_ACCOUNT, MOCK_AWS_TOKEN } from "../dev/mock/aws.ts";
import { installMockAlibaba, MOCK_ALIBABA_ACCOUNT, MOCK_ALIBABA_TOKEN } from "../dev/mock/alibaba.ts";
import { installMockGcp, MOCK_GCP_ACCOUNT, MOCK_GCP_DOMAIN, MOCK_GCP_TOKEN } from "../dev/mock/gcp.ts";
import { installMockVercel, MOCK_VERCEL_TEAM, MOCK_VERCEL_TOKEN } from "../dev/mock/vercel.ts";

const related = (o: Partial<Related> = {}): Related => ({ ...NO_RELATED, unknown: [], ...o });
const answer = (status: number): DohAnswer => ({ status, answers: [] });
/** Public DNS as a table: a name's status for every type, SOA apart; anything else fails to answer (-1). */
const askFrom =
  (table: Record<string, number>, soa: Record<string, number> = {}, asked: string[] = []): Ask =>
  async (name, type) => {
    asked.push(`${name} ${type}`);
    if (type === "SOA" && name in soa) return answer(soa[name]);
    return answer(table[name] ?? -1);
  };

test("each CNAME target is looked up once; names that never resolve, underscores and bad names aren't", async () => {
  const asked: string[] = [];
  const records = [
    { name: "a.example.com", type: "CNAME", value: "App.Example.net." },
    { name: "b.example.com", type: "CNAME", value: "app.example.net" },
    { name: "_acme.example.com", type: "CNAME", value: "x.example.net" },
    { name: "cert.example.com", type: "CNAME", value: "_x.acm-validations.aws" },
    { name: "tun.example.com", type: "CNAME", value: "6f1c3a2e-1111-4222-8333-944455556666.cfargotunnel.com" },
    { name: "bad.example.com", type: "CNAME", value: "not a host" },
    { name: "*.example.com", type: "CNAME", value: "wild.example.net" },
    { name: "apex.example.com", type: "A", value: "192.0.2.1" },
    { name: "example.com", type: "ALIAS", value: "edge.example.net" },
  ];
  const { lookups, error } = await lookupDangling([{ name: "example.com", records }], askFrom({ "app.example.net": 0, "edge.example.net": 3 }, {}, asked));
  assert.deepEqual(asked.sort(), ["app.example.net A", "edge.example.net A"]);
  assert.deepEqual(lookups.targets, { "app.example.net": 0, "edge.example.net": 3 });
  assert.equal(error, null);
});

test("a lookup that failed is left out, never read as NXDOMAIN, and too many failures mark the lookups broken", async () => {
  const records = ["a", "b", "c", "d", "e"].map((n) => ({ name: `${n}.example.com`, type: "CNAME", value: `${n}.example.net` }));
  const { lookups, error } = await lookupDangling(
    [{ name: "example.com", records }],
    askFrom({ "a.example.net": 0, "b.example.net": 0, "c.example.net": 3, "d.example.net": 0 }),
  );
  assert.deepEqual(lookups.targets, { "a.example.net": 0, "b.example.net": 0, "c.example.net": 3, "d.example.net": 0 });
  assert.match(String(error?.message), /1 of 5 lookups to cloudflare-dns\.com failed/);
  const fine = await lookupDangling(
    [{ name: "example.com", records: records.slice(0, 4) }],
    askFrom({ "a.example.net": 0, "b.example.net": 0, "c.example.net": 3, "d.example.net": 0 }),
  );
  assert.equal(fine.error, null);
});

test("NS records below the apex are delegations, judged by whether their nameservers serve the name", async () => {
  const records = [
    { name: "example.com", type: "NS", value: "ns1.example.net" },
    { name: "lab.example.com", type: "NS", value: "ns-cloud-a1.googledomains.com." },
    { name: "lab.example.com", type: "NS", value: "ns-cloud-a2.googledomains.com" },
    { name: "gone.example.com", type: "NS", value: "ns1.lapsed.example" },
    { name: "fine.example.com", type: "NS", value: "ns1.example.net" },
  ];
  const ask = askFrom(
    { "ns-cloud-a1.googledomains.com": 0, "ns-cloud-a2.googledomains.com": 0, "ns1.lapsed.example": 3, "ns1.example.net": 0 },
    { "lab.example.com": 2, "fine.example.com": 0 },
  );
  const { lookups } = await lookupDangling([{ name: "example.com", records }], ask);
  assert.deepEqual(Object.keys(lookups.delegations).sort(), ["fine.example.com", "gone.example.com", "lab.example.com"]);
  assert.equal(lookups.delegations["lab.example.com"].status, "lame");
  assert.deepEqual(lookups.delegations["lab.example.com"].ns, ["ns-cloud-a1.googledomains.com", "ns-cloud-a2.googledomains.com"]);
  assert.equal(lookups.delegations["gone.example.com"].status, "unresolvable");
  assert.equal(lookups.delegations["fine.example.com"].status, "ok");
  // Nameservers that couldn't be looked up aren't "missing", and a SOA lookup that failed isn't lame.
  assert.equal((await delegationHealth("x.example.com", ["ns1.example.net"], askFrom({}))).status, "ok");
  assert.equal((await delegationHealth("x.example.com", ["ns1.example.net"], askFrom({ "ns1.example.net": 0 }, { "x.example.com": 5 }))).status, "lame");
});

test("the Azure names Microsoft lists as claimable are takeover-prone", () => {
  for (const t of ["x.azurefd.net", "x.azurecontainer.io", "x.azure-api.net", "x.azurewebsites.net", "x.cloudapp.azure.com"])
    assert.ok(TAKEOVER_PRONE.test(t), t);
  assert.ok(!TAKEOVER_PRONE.test("app.example.net"));
});

test("a record is left to another check only when that check can judge it", () => {
  // Route 53's own AWS check has the account's list, unless another AWS account's is unknown.
  assert.equal(judgedElsewhere("route53", "aws", related()), true);
  assert.equal(judgedElsewhere("route53", "aws", related({ unknown: ["awsEndpoints"] })), false);
  // A check that compares with another platform needs that platform's list.
  assert.equal(judgedElsewhere("route53", "alibaba", related()), false);
  assert.equal(judgedElsewhere("route53", "alibaba", related({ alibabaEndpoints: [] })), true);
  assert.equal(judgedElsewhere("alidns", "githubPages", related({ githubPages: [] })), true);
  // Route 53 has no GitHub Pages check, and nothing else reads Vercel DNS.
  assert.equal(judgedElsewhere("route53", "githubPages", related({ githubPages: [] })), false);
  assert.equal(judgedElsewhere("vercel", "vercel", related({ vercelDomains: [] })), false);
  assert.equal(judgedElsewhere("clouddns", null, related()), false);
  assert.equal(familyOf("a.example.com", "d1abc.cloudfront.net"), "aws");
  assert.equal(familyOf("a.example.com", "c.storage.googleapis.com"), "gcs");
  assert.equal(familyOf("a.example.com", "app.azurewebsites.net"), null);
});

test("a missing target is rated by what the name is: an endpoint by its own rules, a provider's name high, anything else medium", () => {
  assert.equal(cnameRisk("a.example.com", "d1abc.cloudfront.net").severity, "high");
  assert.equal(cnameRisk("a.example.com", "old-123.eu-west-1.elb.amazonaws.com").severity, "low");
  assert.equal(cnameRisk("a.example.com", "bucket.oss-cn-hangzhou.aliyuncs.com").severity, "medium");
  assert.equal(cnameRisk("a.example.com", "app.azurewebsites.net").severity, "high");
  assert.equal(cnameRisk("a.example.com", "host.example.net").severity, "medium");
});

test("a lame delegation is high only at a service where anyone can create the zone and no connected account has it", () => {
  const lame = { ns: ["ns-1.awsdns-01.org"], status: "lame" as const, detail: "Delegated nameservers answer SERVFAIL for lab.example.com." };
  assert.equal(hostedDnsOf(lame.ns), "Amazon Route 53");
  assert.equal(delegationRisk("lab.example.com", lame, new Set()).severity, "high");
  assert.equal(delegationRisk("lab.example.com", lame, new Set(["lab.example.com"])).severity, "medium");
  assert.equal(delegationRisk("lab.example.com", lame, null).severity, "medium");
  assert.equal(delegationRisk("lab.example.com", { ...lame, ns: ["ns1.example.net"] }, new Set()).severity, "low");
  assert.equal(delegationRisk("lab.example.com", { ...lame, status: "unresolvable" }, new Set(["lab.example.com"])).severity, "high");
  // The entity's zones, from every DNS platform; unknown while one of its accounts hasn't shared them.
  assert.deepEqual([...entityZones(["example.com"], related({ route53Zones: ["Lab.example.com."] }))!].sort(), ["example.com", "lab.example.com"]);
  assert.equal(entityZones(["example.com"], related({ unknown: ["gcpDnsZones"] })), null);
});

test("the shared checks report a record once, and a delegation in the closest zone", () => {
  const lookups: DanglingLookups = {
    targets: { "d1gone.cloudfront.net": 3, "old.azurewebsites.net": 3, "live.example.net": 0 },
    delegations: {
      "lab.sub.example.com": { ns: ["ns1.digitalocean.com"], status: "lame", detail: "Delegated nameservers answer REFUSED for lab.sub.example.com." },
    },
  };
  const zones = [
    {
      name: "example.com",
      link: null,
      records: [
        { name: "cdn.example.com", type: "CNAME", value: "d1gone.cloudfront.net" },
        { name: "app.example.com", type: "CNAME", value: "old.azurewebsites.net" },
        { name: "www.example.com", type: "CNAME", value: "live.example.net" },
        { name: "new.example.com", type: "CNAME", value: "unasked.example.net" },
        { name: "bad.example.com", type: "CNAME", value: "no spaces allowed" },
      ],
    },
    { name: "sub.example.com", link: "https://dns.example/sub", records: [] },
  ];
  const run = (r: Related) => {
    const out: (EvalInput & { id: string })[] = [];
    reportDangling(
      { cname: "C", delegation: "D" },
      { service: "route53", zones, lookups, related: r, zone: "Global" },
      { service: "Route 53", where: "Route 53", docs: { cname: "", delegation: "" } },
      (id, e) => out.push({ id, ...e }),
    );
    return out;
  };
  const out = run(related());
  const failing = out.filter((e) => !e.pass).map((e) => `${e.id} ${e.resource} ${e.severity}`);
  // The CloudFront name is ADN-001's to judge; the unasked target says nothing.
  assert.deepEqual(failing.sort(), ["C app.example.com high", "C bad.example.com medium", "D lab.sub.example.com high"]);
  assert.ok(out.some((e) => e.pass && e.resource === "www.example.com"));
  assert.equal(out.find((e) => e.id === "D")!.link, "https://dns.example/sub");
  assert.match(out.find((e) => e.resource === "app.example.com")!.detail!, /doesn't exist \(NXDOMAIN\)/);
  // With another AWS account's list unknown, ADN-001 can't judge it, so the lookup does.
  assert.ok(run(related({ unknown: ["awsEndpoints"] })).some((e) => !e.pass && e.resource === "cdn.example.com" && e.severity === "high"));
});

// ---- Each mock platform's scan, with public DNS answered by its own mock

/** Fails any lookup a platform's mock didn't answer, so a scan never reaches the network for one. */
function guard(): { unanswered: string[]; restore: () => void } {
  const real = globalThis.fetch;
  const unanswered: string[] = [];
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    if (url.hostname === "cloudflare-dns.com") unanswered.push(`${url.searchParams.get("name")} ${url.searchParams.get("type")}`);
    return new Response("{}", { status: 404 });
  }) as typeof fetch;
  return { unanswered, restore: () => void (globalThis.fetch = real) };
}

async function scanMock(provider: Provider, id: string, token: string) {
  const repo = new Repo(new Store(":memory:"));
  const entity = repo.entities.create("Mock");
  repo.accounts.add({ id, provider: provider.info.id, name: null, entityId: entity.id, tokenId: "t", tokenKind: "user" });
  const account = repo.accounts.get(id)!;
  const out = await provider.scan({
    token,
    account,
    engine: { orgDomains: [], disabledChecks: new Set(), severityOverrides: {} },
    probeTakeovers: false,
    previous: null,
    cache: repo.cache.for(account.id),
    toolDir: null,
    onProgress: () => {},
  });
  const results = out.evaluation.results.map((r) => `${r.checkId} ${r.resource} ${r.pass ? "pass" : r.severity}`);
  return { results, coverage: out.coverage };
}

const platforms = [
  {
    name: "Route 53",
    install: installMockAws,
    provider: aws,
    id: MOCK_AWS_ACCOUNT,
    token: MOCK_AWS_TOKEN,
    expect: [
      "ADN-004 retired.mock-aws.example high",
      "ADN-004 help.mock-aws.example pass",
      "ADN-004 docs.mock-aws.example pass",
      "ADN-005 lab.mock-aws.example high",
    ],
    // ADN-001 judges the deleted CloudFront distribution and load balancer.
    never: ["ADN-004 old-shop.mock-aws.example", "ADN-004 gone-lb.mock-aws.example"],
  },
  {
    name: "Alibaba Cloud DNS",
    install: installMockAlibaba,
    provider: alibaba,
    id: MOCK_ALIBABA_ACCOUNT,
    token: MOCK_ALIBABA_TOKEN,
    // No AWS account in the entity: the missing CloudFront name is judged by its lookup.
    expect: [
      "LDN-003 retired.mock-alibaba.example high",
      "LDN-003 media.mock-alibaba.example high",
      "LDN-003 promo.mock-alibaba.example pass",
      "LDN-004 lab.mock-alibaba.example high",
    ],
    never: ["LDN-003 files.mock-alibaba.example", "LDN-003 api.mock-alibaba.example"],
  },
  {
    name: "Cloud DNS",
    install: installMockGcp,
    provider: gcp,
    id: MOCK_GCP_ACCOUNT,
    token: MOCK_GCP_TOKEN,
    expect: [`GCZ-006 partners.${MOCK_GCP_DOMAIN} high`, `GCZ-006 eu.${MOCK_GCP_DOMAIN} pass`],
    never: [`GCZ-006 ${MOCK_GCP_DOMAIN}`, `GCZ-005 old-assets.${MOCK_GCP_DOMAIN}`],
  },
  {
    name: "Vercel DNS",
    install: installMockVercel,
    provider: vercel,
    id: MOCK_VERCEL_TEAM,
    token: MOCK_VERCEL_TOKEN,
    expect: ["VDM-004 blog.mock-web.dev high", "VDM-004 www.mock-web.dev pass", "VDM-004 mock-web.dev pass"],
    never: [],
  },
];

for (const p of platforms)
  test(`a ${p.name} scan finds its dangling records with only its own mock's DNS answers`, async () => {
    const g = guard();
    const restore = p.install();
    try {
      const { results, coverage } = await scanMock(p.provider, p.id, p.token);
      assert.deepEqual(g.unanswered, [], "every name the scan looks up is in its mock's table");
      for (const e of p.expect) assert.ok(results.includes(e), `${e} in ${results.filter((r) => /^(ADN|LDN|GCZ|VDM)-00[3-6]/.test(r)).join("; ")}`);
      for (const n of p.never) assert.ok(!results.some((r) => r.startsWith(`${n} `)), `${n} is another check's`);
      assert.ok(
        coverage.some((c) => c.key === "doh" && c.ok),
        "public DNS was read",
      );
    } finally {
      restore();
      g.restore();
    }
  });
