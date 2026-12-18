// The map (src/shared/map.ts): what a scan decides (src/server/map.ts), who each
// thing lets in and its open findings joined when it is read, how it is laid out
// (src/shared/map-layout.ts), and the route, with entities staying apart. Fixtures
// are made-up names and documentation addresses (203.0.113.0/24, 198.51.100.0/24,
// 192.0.2.0/24).

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { findingNames, guardedThings, mapStructure, mapView, thingsOf } from "../src/server/map.ts";
import { pathText, reachGraph, reachOf, routeText, type RouteMap } from "../src/shared/reach.ts";
import { layoutRoutes, ROUTE_SIZE, routeColumnX } from "../src/shared/route-layout.ts";
import type { EntityScan } from "../src/server/locate.ts";
import { AddressBook, BUILT_IN, type HeldAddress, type KnownAddressRow } from "../src/shared/known-addresses.ts";
import {
  FOLD_OVER,
  groupKey,
  layoutMap,
  MAX_TAG_RAILS,
  OTHER_TAGS,
  OWN_ADDRESSES,
  pathThrough,
  railIndex,
  railsOf,
  shownIds,
  type MapFilter,
} from "../src/shared/map-layout.ts";
import type { MapEdge, MapNode, MapResponse, MapSource, MapView } from "../src/shared/map.ts";
import { emptyCounts, totalScored } from "../src/shared/severity.ts";
import { namedById, type Finding, type ProjectRow, type RepoRow, type ResourceRow } from "../src/shared/api.ts";
import type { WorkloadRow } from "../src/shared/images.ts";
import { makeApp } from "./helpers/app.ts";
import { installMockCloudflare, MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_TOKEN, MOCK_TOKEN_2 } from "../dev/mock/cloudflare.ts";
import { installMockAws, MOCK_AWS_ACCOUNT, MOCK_AWS_TOKEN } from "../dev/mock/aws.ts";
import { seedAccount, seedAws } from "../dev/mock/accounts.ts";
import { seedKnownAddresses } from "../dev/mock/addresses.ts";

const LB = "web-alb-123.eu-west-1.elb.amazonaws.com";
const CDN = "d111abcdef8.cloudfront.net";
const WEB_IP = "203.0.113.10";
const API_IP = "203.0.113.20";
const OFFICE = "198.51.100.0/24";
const STRANGER = "192.0.2.0/24";
const AWS = "111122223333";
const ALI = "5000000000000001";

const record = (name: string, type: string, target: string, proxied = false) => ({ host: `${name}.example.com`, zone: "example.com", type, target, proxied });

const dns: EntityScan = {
  provider: "cloudflare",
  accountId: "cf1",
  account: "Example DNS",
  snap: {
    links: {
      cloudflareDns: [
        record("app", "CNAME", LB, true),
        record("www", "CNAME", "app.example.com"),
        record("direct", "A", WEB_IP),
        record("mail", "CNAME", "mx.vendor.example"),
        record("_acme-challenge", "CNAME", "token.vendor.example"),
        record("static", "CNAME", CDN),
        record("site", "CNAME", "cname.hosting.example"),
      ],
    },
  },
};

const aws: EntityScan = {
  provider: "aws",
  accountId: AWS,
  account: "example-aws",
  snap: {
    links: {
      awsLoadBalancers: [
        {
          name: "web-alb",
          dnsName: LB,
          account: "example-aws",
          region: "eu-west-1",
          type: "application",
          internetFacing: true,
          web: "open",
          waf: false,
          ranges: ["0.0.0.0/0"],
          listeners: [
            {
              port: 443,
              protocol: "HTTPS",
              routes: [
                {
                  rule: "default",
                  hosts: [],
                  paths: [],
                  conditions: [],
                  action: "forward",
                  authenticates: false,
                  detail: null,
                  targets: [
                    { kind: "instance", id: "i-0aaa", name: "web-1", group: "web", port: 8080, health: "healthy", publicIp: WEB_IP, openOnPort: true },
                    { kind: "instance", id: "i-0bbb", name: "web-2", group: "web", port: 8080, health: "healthy", publicIp: null, openOnPort: null },
                  ],
                },
                // Listed after the default, which other tests read first. An API path goes to the ECS service's target group: its tasks are the workload, not things of their own.
                {
                  rule: "1",
                  hosts: ["api.example.com"],
                  paths: ["/v1/*"],
                  conditions: [],
                  action: "forward",
                  authenticates: false,
                  detail: null,
                  targets: [{ kind: "ip", id: "10.0.1.5", name: null, group: "checkout", port: 3000, health: "healthy", publicIp: null, openOnPort: null }],
                },
              ],
            },
          ],
        },
      ],
      awsExposure: [
        {
          ip: WEB_IP,
          account: "example-aws",
          region: "eu-west-1",
          resource: "instance web-1 (i-0aaa)",
          open: [{ protocol: "tcp", from: 22, to: 22, groups: ["sg-1"] }],
          ranges: ["0.0.0.0/0", OFFICE, STRANGER, "10.0.0.0/8"],
        },
        { ip: "203.0.113.30", account: "example-aws", region: "eu-west-1", resource: "NAT gateway eni-1", open: [], ranges: [] },
      ],
      awsEndpoints: [
        { kind: "cloudfront", name: CDN },
        { kind: "s3", name: "example-assets" },
      ],
    },
  },
};

const row = (o: Partial<ResourceRow> & Pick<ResourceRow, "kind" | "group" | "id" | "name">): ResourceRow => ({
  region: "cn-hangzhou",
  exposure: null,
  facts: [],
  link: null,
  findings: emptyCounts(),
  ...o,
});

const alibaba: EntityScan = {
  provider: "alibaba",
  accountId: ALI,
  account: "example-alibaba",
  snap: {
    resources: {
      regions: [{ name: "cn-hangzhou", label: "China (Hangzhou)", resources: 5 }],
      emptyRegions: 0,
      skippedRegions: [],
      rows: [
        row({ kind: "ECS instance", group: "Compute", id: "i-ali1", name: "api-1", exposure: `Public address ${API_IP}`, ranges: [OFFICE] }),
        // Its group lets anyone in, but it has no public address: nobody outside reaches it.
        row({ kind: "ECS instance", group: "Compute", id: "i-ali2", name: "batch-1", ranges: ["0.0.0.0/0"] }),
        row({ kind: "RDS", group: "Databases", id: "rm-1", name: "orders", exposure: "Public endpoint", ranges: [STRANGER] }),
        row({ kind: "OSS bucket", group: "Storage", id: "example-public", name: "example-public", region: "Global", exposure: "Anyone can read it" }),
        row({ kind: "Security group", group: "Networking", id: "sg-ali", name: "web", ranges: ["0.0.0.0/0"] }),
        row({ kind: "RAM user", group: "Identity", id: "u-1", name: "deploy", region: "Global" }),
      ],
    } as EntityScan["snap"]["resources"],
  },
};

const github: EntityScan = {
  provider: "github",
  accountId: "gh_1",
  account: "example-org",
  snap: {
    links: { githubOrgs: ["example-org"] },
    repos: [
      { name: "web", owner: "example-org", url: "https://code.example/example-org/web", visibility: "private", archived: false },
      { name: "unused", owner: "example-org", url: "https://code.example/example-org/unused", visibility: "private", archived: false },
    ] as unknown as RepoRow[],
  },
};

const hosting: EntityScan = {
  provider: "vercel",
  accountId: "team_1",
  account: "Example Web",
  snap: {
    projects: [
      {
        id: "prj_1",
        name: "site",
        domains: ["site.example.com"],
        productionUrls: "Public",
        previews: "Protected",
        framework: "nextjs",
        firewall: true,
        git: "example-org/web",
      },
    ] as unknown as ProjectRow[],
  },
};

const workloads = [
  {
    provider: "aws",
    kind: "ECS service",
    name: "checkout",
    group: "main",
    account: "example-aws",
    accountId: AWS,
    region: "eu-west-1",
    link: null,
    running: 2,
    internet: true,
    via: ["load balancer web-alb"],
    loadBalancers: [LB],
    targetGroups: ["checkout"],
    hosts: [],
    containers: [
      {
        name: "app",
        image: "registry.example/checkout@sha256:abc",
        imageId: "img1",
        unscanned: null,
        vulns: { critical: 2, high: 3, medium: 1, low: 0 },
        exploited: 1,
      },
    ],
  },
] as unknown as WorkloadRow[];

const scans = [dns, aws, alibaba, github, hosting];
const structure = () =>
  mapStructure({
    scans,
    workloads,
    buildersOf: (id) => (id === "img1" ? [{ repo: "example-org/web", accountId: "gh_1", how: "workflow", workflow: "build.yml", revision: null }] : []),
  });

const entry = (cidr: string, tags: string[]): KnownAddressRow => ({
  id: 1,
  cidr,
  tags,
  note: null,
  entityId: null,
  updatedAt: "2026-12-01T00:00:00Z",
  updatedBy: null,
});
const NOBODY = new AddressBook([]);
const OFFICE_KNOWN = new AddressBook([entry(OFFICE, ["Office"])]);

const finding = (o: Partial<Finding>): Finding =>
  ({ fingerprint: `fp-${o.checkId}-${o.accountId}-${o.resource}`, settled: false, severity: "medium", title: o.checkId, zone: null, ...o }) as Finding;
const FINDINGS = [
  finding({ checkId: "ANW-001", accountId: AWS, zone: "eu-west-1", resource: "web-1 (i-0aaa)", severity: "low", title: "Something small" }),
  finding({ checkId: "ANW-002", accountId: AWS, zone: "eu-west-1", resource: "web-1 (i-0aaa)", severity: "critical", title: "SSH open to anyone" }),
  finding({ checkId: "ANW-003", accountId: AWS, zone: "eu-west-1", resource: "web-1 (i-0aaa)", severity: "high", settled: true }),
  // The same name in another account is another thing.
  finding({ checkId: "LNW-001", accountId: ALI, zone: "cn-hangzhou", resource: "web-1 (i-0aaa)", severity: "high" }),
  finding({ checkId: "DNS-001", accountId: "cf1", zone: "example.com", resource: "app.example.com CNAME", severity: "high" }),
  finding({ checkId: "GBR-001", accountId: "gh_1", zone: "web", resource: "main", severity: "medium" }),
  finding({ checkId: "VFW-001", accountId: "team_1", zone: "site", resource: "site", severity: "low" }),
];

const view = (book = OFFICE_KNOWN, inView: Set<string> | null = null) => mapView(structure(), book, FINDINGS, inView);
const by = (v: MapView, name: string, kind?: string) => {
  const found = v.nodes.filter((n) => n.name === name && (!kind || n.kind === kind));
  assert.equal(found.length, 1, `one ${kind ?? "thing"} named ${name}, found ${found.length}`);
  return found[0];
};
const edge = (v: MapView, from: MapNode, to: MapNode) => v.edges.find((e) => e.from === from.id && e.to === to.id);
const names = (v: MapView) => v.nodes.map((n) => n.name).sort();
const graphOf = (v: MapView) => reachGraph(v);
const sourcesOf = (n: MapNode) => n.reach.map((r) => r.source);

describe("what a scan decides", () => {
  test("a name is followed to what serves it: a load balancer, through another name, an address, a distribution, a project", () => {
    const v = view();
    const lb = by(v, "web-alb");
    assert.equal(lb.column, "edge");
    assert.equal(lb.kind, "Application load balancer");
    assert.deepEqual(edge(v, by(v, "app.example.com"), lb), { from: "host:app.example.com", to: lb.id, kind: "dns", label: "CNAME record", proxied: true });
    const through = edge(v, by(v, "www.example.com"), lb)!;
    assert.equal(through.label, "CNAME record, through app.example.com");
    assert.equal(through.proxied, true, "what it goes through is proxied, so it is");
    assert.equal(edge(v, by(v, "direct.example.com"), by(v, "web-1"))?.label, "A record");
    assert.equal(edge(v, by(v, "static.example.com"), by(v, CDN))?.kind, "dns");
    assert.equal(edge(v, by(v, "site.example.com"), by(v, "site", "Project"))?.label, "Served by the project");

    const mail = by(v, "mail.example.com");
    assert.equal(mail.outside, true, "it leads to nothing in the connected accounts");
    assert.ok(!v.edges.some((e) => e.from === mail.id));
    assert.ok(!names(v).some((n) => n.startsWith("_")), "a certificate validation record isn't a hostname");
    assert.ok(v.nodes.filter((n) => n.column === "names").every((n) => n.section === "zone:example.com" && n.sectionLabel === "example.com"));
  });

  test("a load balancer forwards to its targets, and one with an open public address can be reached past it", () => {
    const v = view();
    const lb = by(v, "web-alb");
    const web1 = by(v, "web-1");
    assert.equal(web1.kind, "EC2 instance");
    assert.equal(web1.detail, "i-0aaa", "the address list and the target group name one instance, drawn once");
    assert.deepEqual(edge(v, lb, web1), {
      from: lb.id,
      to: web1.id,
      kind: "route",
      label: "443 HTTPS to port 8080",
      bypass: true,
      groups: ["web"],
      legs: [{ label: "443 HTTPS to port 8080", rule: null, group: "web" }],
    });
    const web2 = by(v, "web-2");
    assert.equal(edge(v, lb, web2)?.bypass, undefined);
    assert.deepEqual(web2.reach, [], "only the load balancer reaches it");
    assert.ok(!names(v).some((n) => /NAT gateway/.test(n)), "a NAT gateway takes nothing in");
    assert.ok(lb.facts.includes("Listens on 443 HTTPS") && lb.facts.includes("No WAF web ACL"));
  });

  test("a cloud's rows are things, except identities, networks and rules; a row keeps its region's name for people", () => {
    const v = view();
    assert.equal(by(v, "api-1").sectionLabel, "example-alibaba · China (Hangzhou)");
    assert.equal(by(v, "orders").column, "data");
    assert.equal(by(v, "example-public").column, "data");
    assert.ok(!v.nodes.some((n) => n.kind === "Security group" || n.kind === "RAM user"));
    assert.match(v.notes.join(" "), /^AWS: the map shows what has a public address/, "a cloud without rows says what it leaves out");
    assert.equal(v.notes.length, 1);
  });

  test("a workload is drawn with what its images hold and the repository that builds it; a repository nothing is built from isn't", () => {
    const v = view();
    const checkout = by(v, "checkout");
    assert.deepEqual(checkout.vulns, { images: 1, scanned: 1, critical: 2, high: 3, exploited: 1 });
    assert.deepEqual(checkout.reach, [], "it is reached through its load balancer, not on its own");
    assert.equal(edge(v, by(v, "web-alb"), checkout)?.kind, "route");
    const repo = by(v, "web", "Repository");
    assert.equal(repo.column, "code");
    assert.equal(repo.page, "/repositories/gh_1/web");
    assert.equal(edge(v, checkout, repo)?.label, "Built from");
    assert.equal(edge(v, by(v, "site", "Project"), repo)?.label, "Deploys from");
    assert.ok(!names(v).includes("unused"));
  });
});

describe("a cloud that lists its resources row by row and also publishes them for other platforms' checks", () => {
  const WEB_IP_2 = "203.0.113.11";
  const DB_IP = "203.0.113.40";
  const INTERNAL = "internal-legacy-elb-9.eu-west-1.elb.amazonaws.com";
  const at = (o: Partial<ResourceRow> & Pick<ResourceRow, "kind" | "group" | "id" | "name">) => row({ region: "eu-west-1", ...o });
  const rows: ResourceRow[] = [
    at({ kind: "S3 bucket", group: "Storage", id: "example-assets", name: "example-assets" }),
    at({ kind: "S3 bucket", group: "Storage", id: "example-private", name: "example-private" }),
    at({ kind: "CloudFront distribution", group: "Edge", id: "E1EXAMPLE", name: CDN, region: "Global", exposure: "Serves HTTPS" }),
    // Two public addresses, one instance.
    at({
      kind: "EC2 instance",
      group: "Compute",
      id: "i-0aaa",
      name: "web-1",
      exposure: `Public address ${WEB_IP}, ${WEB_IP_2}`,
      ranges: ["0.0.0.0/0", OFFICE],
    }),
    at({ kind: "EC2 instance", group: "Compute", id: "i-0bbb", name: "web-2" }),
    // Nothing outside reaches these: only a row says they exist.
    at({ kind: "EC2 instance", group: "Compute", id: "i-0ccc", name: "batch-9", ranges: ["0.0.0.0/0"] }),
    at({ kind: "RDS instance", group: "Databases", id: "ledger-db", name: "ledger-db", facts: ["postgres"] }),
    at({ kind: "DynamoDB table", group: "Databases", id: "sessions", name: "sessions" }),
    at({
      kind: "Application load balancer",
      group: "Networking",
      id: "web-alb",
      name: "web-alb",
      exposure: `Internet-facing at ${LB}`,
      facts: ["Listens on HTTPS 443"],
    }),
    at({ kind: "Classic load balancer", group: "Networking", id: "legacy-elb", name: "legacy-elb", facts: ["Listens on TCP 8443"] }),
    // A public database whose interface the scan could name, and one it couldn't.
    at({ kind: "RDS instance", group: "Databases", id: "orders-db", name: "orders-db", exposure: `Public address ${DB_IP}`, ranges: ["0.0.0.0/0", STRANGER] }),
    at({ kind: "RDS instance", group: "Databases", id: "reports-db", name: "reports-db", exposure: "Public endpoint", ranges: [OFFICE] }),
    at({ kind: "Lambda function", group: "Compute", id: "resize", name: "resize" }),
    // A service of one name in each of two clusters.
    at({ kind: "ECS service", group: "Compute", id: "main/checkout", name: "checkout", facts: ["Cluster main", "2 running"] }),
    at({ kind: "ECS service", group: "Compute", id: "spare/checkout", name: "checkout", facts: ["Cluster spare"] }),
    at({ kind: "EKS cluster", group: "Compute", id: "prod", name: "prod", exposure: "Public endpoint, 1 allowed range", ranges: [OFFICE] }),
    at({ kind: "Security group", group: "Networking", id: "sg-1", name: "web", ranges: ["0.0.0.0/0"] }),
  ];
  const links = aws.snap.links!;
  const target = (kind: string, id: string) => ({ kind, id, name: null, group: "web", port: null, health: null, publicIp: null, openOnPort: null });
  const both: EntityScan = {
    ...aws,
    snap: {
      resources: { rows, regions: [{ name: "eu-west-1", label: null, resources: rows.length }], emptyRegions: 0, skippedRegions: [] },
      links: {
        ...links,
        awsLoadBalancers: [
          {
            ...links.awsLoadBalancers![0],
            listeners: [
              {
                ...links.awsLoadBalancers![0].listeners[0],
                routes: [
                  {
                    ...links.awsLoadBalancers![0].listeners[0].routes![0],
                    targets: [...links.awsLoadBalancers![0].listeners[0].routes![0].targets!, target("lambda", "resize")],
                  },
                ],
              },
            ],
          },
          {
            ...links.awsLoadBalancers![0],
            name: "legacy-elb",
            dnsName: INTERNAL,
            type: "classic",
            internetFacing: false,
            web: null,
            waf: null,
            ranges: [],
            listeners: [
              { port: 8443, protocol: "TCP", routes: [{ ...links.awsLoadBalancers![0].listeners[0].routes![0], targets: [target("instance", "i-0bbb")] }] },
            ],
          },
        ],
        awsExposure: [
          ...links.awsExposure!,
          { ip: WEB_IP_2, account: "example-aws", region: "eu-west-1", resource: "instance web-1 (i-0aaa)", open: [], ranges: [] },
          {
            ip: DB_IP,
            account: "example-aws",
            region: "eu-west-1",
            resource: "database eni-0db1",
            open: [{ protocol: "tcp", from: 5432, to: 5432, groups: ["sg-2"] }],
            ranges: ["0.0.0.0/0"],
          },
          {
            ip: "203.0.113.41",
            account: "example-aws",
            region: "eu-west-1",
            resource: "database eni-0db2",
            open: [{ protocol: "tcp", from: 5432, to: 5432, groups: ["sg-2"] }],
            ranges: ["0.0.0.0/0"],
          },
        ],
        awsEndpoints: [...links.awsEndpoints!, { kind: "elb", name: LB }, { kind: "s3", name: "example-private" }],
      } as EntityScan["snap"]["links"],
    },
  };
  const cloudflare: EntityScan = {
    ...dns,
    snap: { links: { cloudflareDns: [...dns.snap.links!.cloudflareDns!, record("assets", "CNAME", "example-assets.s3.eu-west-1.amazonaws.com")] } },
  };
  const drawn = (inView: Set<string> | null = null) =>
    mapView(mapStructure({ scans: [cloudflare, both, alibaba, github, hosting], workloads, buildersOf: () => [] }), OFFICE_KNOWN, FINDINGS, inView);

  test("each thing is drawn once: a row is also the load balancer, address, endpoint, target and workload its scan publishes", () => {
    const v = drawn();
    const own = v.nodes.filter((n) => n.accountId === AWS);
    assert.deepEqual(
      own.filter((n) => !n.id.startsWith("res:")).map((n) => `${n.kind} ${n.name}`),
      [],
      "everything of the account comes from a row",
    );
    assert.deepEqual(
      own.map((n) => `${n.kind} ${n.name}${n.detail ? ` (${n.detail})` : ""}`).sort(),
      rows
        .filter((r) => r.kind !== "Security group")
        .map((r) => `${r.kind} ${r.name}${r.id !== r.name ? ` (${r.id})` : ""}`)
        .sort(),
    );
    assert.deepEqual(v.notes, [], "a cloud with rows leaves nothing out to explain");

    // The load balancer's row carries what its routing says, and leads to the rows it forwards to.
    const lb = by(v, "web-alb");
    assert.equal(lb.kind, "Application load balancer");
    assert.deepEqual(lb.facts, ["Listens on 443 HTTPS", "No WAF web ACL"], "the routing's own words for its listeners replace the row's");
    assert.deepEqual(lb.reach, [{ source: BUILT_IN.internet, how: ["443 HTTPS"] }]);
    const web1 = by(v, "web-1");
    assert.equal(edge(v, lb, web1)?.bypass, true);
    assert.equal(edge(v, lb, by(v, "web-2"))?.kind, "route");
    assert.equal(edge(v, lb, by(v, "resize"))?.kind, "route", "a function it forwards to is the function's row");
    const internal = by(v, "legacy-elb");
    assert.ok(internal.facts.includes("Internal: answers only inside its network"), "found by its name and region, having no public name");
    assert.deepEqual(internal.reach, []);
    assert.equal(edge(v, internal, by(v, "web-2"))?.label, "8443 TCP");

    // An instance with two addresses is one instance, open where its addresses are.
    assert.deepEqual(web1.open, ["tcp 22"]);
    assert.deepEqual(sourcesOf(web1), ["Office", BUILT_IN.internet]);
    assert.equal(edge(v, by(v, "direct.example.com"), web1)?.label, "A record");

    // Names lead to the rows: the distribution by its domain name, the bucket by its own.
    assert.equal(edge(v, by(v, "static.example.com"), by(v, CDN))?.kind, "dns");
    assert.equal(by(v, CDN).detail, "E1EXAMPLE");
    assert.equal(edge(v, by(v, "assets.example.com"), by(v, "example-assets"))?.label, "CNAME record");

    // A workload is the service's row in its own cluster, with what its images hold.
    const [main, spare] = ["main/checkout", "spare/checkout"].map((id) => v.nodes.find((n) => n.detail === id)!);
    assert.deepEqual(main.vulns, { images: 1, scanned: 1, critical: 2, high: 3, exploited: 1 });
    assert.ok(!spare.vulns, "the other cluster's service of the same name runs something else");
    assert.deepEqual(main.facts, ["Cluster main", "2 running", "Runs checkout"]);
    assert.equal(edge(v, lb, main)?.kind, "route");
    assert.equal(edge(v, lb, spare), undefined);
  });

  test("what nothing outside reaches is drawn too, and a public database once, with who its own groups let in", () => {
    const v = drawn();
    const batch = by(v, "batch-9");
    assert.equal(batch.column, "compute");
    assert.deepEqual(batch.reach, [], "a rule open to anyone on an instance without a public address lets nobody in");
    for (const name of ["ledger-db", "sessions", "example-private"]) {
      assert.equal(by(v, name).column, "data");
      assert.deepEqual(by(v, name).reach, []);
    }
    const orders = by(v, "orders-db");
    assert.deepEqual(orders.open, ["tcp 5432"], "its interface's address is the database's");
    assert.deepEqual(orders.reach, [
      { source: BUILT_IN.unknown, how: [STRANGER] },
      { source: BUILT_IN.internet, how: ["tcp 5432"] },
    ]);
    assert.deepEqual(sourcesOf(by(v, "reports-db")), ["Office"]);
    assert.ok(!v.nodes.some((n) => /^database /.test(n.name)), "an interface the scan couldn't name isn't a thing of its own");
    assert.deepEqual(sourcesOf(by(v, "prod")), ["Office"], "a cluster's API is reached from the ranges it allows");

    // Findings are found on a row as on anything else, and the link filters to it.
    assert.equal(totalScored(by(v, "web-1").findings), 2);
    assert.equal(by(v, "web-1").findingsHref, `/findings?account=${AWS}&zone=eu-west-1&q=i-0aaa`);
  });

  test("a row whose platform's findings carry its ID is found by that ID alone; one that doesn't say so, by its name too", () => {
    const named = (byId: boolean): EntityScan => ({
      ...aws,
      snap: {
        resources: {
          rows: [
            at({ kind: "ECS service", group: "Compute", id: "main/web", name: "web" }),
            at({ kind: "EC2 instance", group: "Compute", id: "i-0aaa", name: "web" }),
            at({ kind: "DynamoDB table", group: "Databases", id: "orders", name: "orders" }),
          ].map((r) => (byId ? { ...r, byId: true as const } : r)),
          regions: [],
          emptyRegions: 0,
          skippedRegions: [],
        },
      },
    });
    const here = (checkId: string, resource: string) => finding({ checkId, accountId: AWS, zone: "eu-west-1", resource });
    const found = [
      // An image repository, a security group and a key: none of them is the service, the instance or the table.
      here("AIM-001", "web"),
      here("ANW-001", "web (sg-1)"),
      here("ASC-004", "orders data (k-1)"),
      // The instance's and the table's own.
      here("AEC-001", "web (i-0aaa)"),
      here("ADB-013", "orders"),
    ];
    const on = (byId: boolean) => {
      const v = mapView(mapStructure({ scans: [named(byId)], workloads: [], buildersOf: () => [] }), NOBODY, found);
      return [by(v, "web", "ECS service"), by(v, "web", "EC2 instance"), by(v, "orders")];
    };
    const checks = (nodes: MapNode[]) => nodes.map((n) => n.top.map((f) => f.checkId).sort());
    const [service, instance, table] = on(true);
    assert.deepEqual(checks([service, instance, table]), [[], ["AEC-001"], ["ADB-013"]]);
    assert.equal(service.findingsHref, null, "nothing of its own to open");
    assert.equal(instance.findingsHref, `/findings?account=${AWS}&zone=eu-west-1&q=i-0aaa`);
    // A platform whose findings name a thing by its name alone leaves the mark off, and every way of naming it counts.
    assert.deepEqual(checks(on(false)), [
      ["AEC-001", "AIM-001", "ANW-001"],
      ["AEC-001", "AIM-001", "ANW-001"],
      ["ADB-013", "ASC-004"],
    ]);
  });

  test("a view of the account alone draws its rows with what leads to them", () => {
    const v = drawn(new Set([AWS]));
    assert.ok(names(v).includes("batch-9") && names(v).includes("ledger-db"), "what stands alone is still the account's");
    assert.ok(names(v).includes("static.example.com") && !names(v).includes("api-1"));
  });
});

describe("who can reach it, and what is wrong with it", () => {
  test("a thing lets in whoever its ranges name, by the known addresses: the internet, a tag, and public ranges nobody named", () => {
    const v = view();
    const web1 = by(v, "web-1");
    assert.deepEqual(web1.reach, [
      { source: "Office", how: [OFFICE] },
      { source: BUILT_IN.unknown, how: [STRANGER] },
      { source: BUILT_IN.internet, how: ["tcp 22"] },
    ]);
    assert.deepEqual(web1.open, ["tcp 22"]);
    assert.ok(!sourcesOf(web1).includes(BUILT_IN.private), "private ranges aren't a way in from outside");
    assert.deepEqual(by(v, "web-alb").reach, [{ source: BUILT_IN.internet, how: ["443 HTTPS"] }]);
    assert.deepEqual(sourcesOf(by(v, "api-1")), ["Office"], "a public address with only the office's range in its group isn't open to the internet");
    assert.deepEqual(sourcesOf(by(v, "orders")), [BUILT_IN.unknown]);
    assert.deepEqual(by(v, "example-public").reach, [{ source: BUILT_IN.internet, how: ["Anyone can read it"] }]);
    const batch = by(v, "batch-1");
    assert.deepEqual(batch.reach, [], "a rule open to anyone on something without a public address lets nobody in");
    assert.deepEqual(batch.open, []);

    assert.deepEqual(v.sources, [
      { label: BUILT_IN.internet, kind: "internet", reaches: 5 },
      { label: "Office", kind: "known", reaches: 2 },
      { label: BUILT_IN.unknown, kind: "unknown", reaches: 2 },
    ] satisfies MapSource[]);
  });

  test("what the entity's own addresses alone can reach isn't reached from outside; beside someone else it still is", () => {
    const nat = (ip: string): HeldAddress => ({
      ...{ ip, what: "NAT gateway nat-1", region: "eu-west-1", kind: "nat" },
      ...{ accountId: "example-aws", account: "example-aws" },
    });
    // The office's range, seen as 256 of the entity's own addresses.
    const mine = new AddressBook(
      [],
      [],
      Array.from({ length: 256 }, (_, i) => nat(`198.51.100.${i}`)),
    );
    const v = view(mine);
    assert.deepEqual(by(v, "api-1").reach, [{ source: BUILT_IN.nat, how: [OFFICE], own: true }]);
    const g = graphOf(v);
    const api = reachOf(g, by(v, "api-1").id)!;
    assert.equal(api.verdict, "internal");
    assert.equal(api.summary, "Nothing outside reaches it: only machines behind your own NAT gateways can.");
    assert.equal(reachOf(g, by(v, "web-1").id)!.verdict, "internet", "open to anyone as well");
    // With a tag on the same range, it is still only the entity's own: both labels say so.
    const tagged = new AddressBook(
      [entry(OFFICE, ["Egress"])],
      [],
      Array.from({ length: 256 }, (_, i) => nat(`198.51.100.${i}`)),
    );
    const t = view(tagged);
    assert.deepEqual(
      by(t, "api-1").reach.map((r) => [r.source, r.own]),
      [
        ["Egress", true],
        [BUILT_IN.nat, true],
      ],
    );
    assert.equal(reachOf(graphOf(t), by(t, "api-1").id)!.verdict, "internal");
    // One address of it: the rest of the range is whoever it was.
    const some = view(new AddressBook([], [], [nat("198.51.100.4")]));
    assert.deepEqual(sourcesOf(by(some, "api-1")), [BUILT_IN.nat, BUILT_IN.unknown]);
    const mixed = reachOf(graphOf(some), by(some, "api-1").id)!;
    assert.equal(mixed.verdict, "restricted");
    assert.equal(mixed.summary, "Only some addresses can reach it: addresses nobody named.");
    // Where a runner was only seen connecting from, others may be too: named, and still from outside.
    const seen = view(new AddressBook([], [], [{ ...nat(OFFICE), what: "CI runner desk-1", kind: "runner", seen: true }]));
    assert.deepEqual(by(seen, "api-1").reach, [{ source: BUILT_IN.runner, how: [OFFICE] }]);
    assert.deepEqual(
      seen.sources.find((s) => s.label === BUILT_IN.runner),
      { label: BUILT_IN.runner, kind: "own", reaches: 2, shared: true },
    );
    const desk = reachOf(graphOf(seen), by(seen, "api-1").id)!;
    assert.equal(desk.verdict, "restricted");
    assert.equal(desk.summary, "Only some addresses can reach it: your own CI runners.");
  });

  test("the known addresses are joined when the map is read: the same structure reads differently as the list changes", () => {
    const s = structure();
    const before = mapView(s, NOBODY, []);
    assert.deepEqual(sourcesOf(by(before, "api-1")), [BUILT_IN.unknown]);
    assert.ok(!before.sources.some((x) => x.kind === "known"));
    const after = mapView(s, new AddressBook([entry(OFFICE, ["Office", "VPN"]), entry(STRANGER, ["Partner"])]), []);
    assert.deepEqual(sourcesOf(by(after, "api-1")), ["Office", "VPN"]);
    assert.deepEqual(sourcesOf(by(after, "orders")), ["Partner"]);
    assert.ok(!after.sources.some((x) => x.kind === "unknown"), "every public range has a name now");
    assert.deepEqual(sourcesOf(by(mapView(s, NOBODY, []), "api-1")), [BUILT_IN.unknown], "nothing of a reading stays in the structure");
  });

  test("open findings are found by the thing's ID in its account and location, a hostname's by its name, a project's or repository's by its location", () => {
    const v = view();
    const web1 = by(v, "web-1");
    assert.equal(totalScored(web1.findings), 2, "the settled one and the other account's aren't its");
    assert.deepEqual(
      web1.top.map((f) => [f.severity, f.title]),
      [
        ["critical", "SSH open to anyone"],
        ["low", "Something small"],
      ],
    );
    assert.equal(web1.findingsHref, `/findings?account=${AWS}&zone=eu-west-1&q=i-0aaa`);
    const app = by(v, "app.example.com");
    assert.equal(app.findings.high, 1);
    assert.equal(app.findingsHref, "/findings?q=app.example.com");
    assert.equal(by(v, "web", "Repository").findingsHref, "/findings?account=gh_1&zone=web");
    assert.equal(by(v, "site", "Project").findings.low, 1);
    const clean = by(v, "web-2");
    assert.equal(totalScored(clean.findings), 0);
    assert.equal(clean.findingsHref, null);
    assert.deepEqual(clean.top, []);
    assert.equal(totalScored(by(mapView(structure(), NOBODY, []), "web-1").findings), 0);
  });

  test("a view of some accounts draws what they hold, what leads to it and what it leads to, and nothing that only shares a repository with it", () => {
    const v = view(OFFICE_KNOWN, new Set([AWS]));
    assert.deepEqual(
      names(v),
      [
        CDN,
        "app.example.com",
        "checkout",
        "direct.example.com",
        "example-assets",
        "static.example.com",
        "web",
        "web-1",
        "web-2",
        "web-alb",
        "www.example.com",
      ].sort(),
    );
    assert.ok(v.edges.every((e) => v.nodes.some((n) => n.id === e.from) && v.nodes.some((n) => n.id === e.to)));
    assert.deepEqual(
      v.sources.map((s) => `${s.label} ${s.reaches}`),
      ["Internet 3", "Office 1", "Unknown 1"],
      "sources count what is drawn",
    );
    assert.deepEqual(names(view(OFFICE_KNOWN, new Set(["team_1"]))), ["site", "site.example.com", "web"]);
  });
});

describe("how the map is laid out", () => {
  const source = (label: string, reaches: number, kind: MapSource["kind"] = "known"): MapSource => ({ label, kind, reaches });
  const NONE: MapFilter = { q: "", from: null, issues: false, outside: false };

  test("each source has a line of its own, in an order no count changes; tags past the fourth share one", () => {
    const rails = railsOf([
      source("Internet", 9, "internet"),
      source("Zed", 5),
      source("Alpha", 1),
      source("Unknown", 2, "unknown"),
      source("Cloudflare", 1, "cloudflare"),
    ]);
    assert.deepEqual(
      rails.map((r) => [r.label, r.slot]),
      [
        ["Internet", null],
        ["Cloudflare", null],
        ["Alpha", 0],
        ["Zed", 1],
        ["Unknown", null],
      ],
    );
    const many = railsOf([source("B", 5), source("A", 5), source("C", 4), source("D", 3), source("F", 1), source("E", 2), source("Internet", 1, "internet")]);
    assert.deepEqual(
      many.map((r) => r.label),
      ["Internet", "A", "B", "C", "D", OTHER_TAGS],
    );
    assert.equal(many.filter((r) => r.slot != null).length, MAX_TAG_RAILS);
    assert.deepEqual(many.at(-1), { label: OTHER_TAGS, kind: "known", slot: null, reaches: 3, folded: ["E", "F"] });
    assert.equal(railIndex(many, "F"), 5, "a tag without a line of its own is on the shared one");
    assert.equal(railIndex(many, "Nobody"), -1);
    // The entity's own addresses share one line, before the ones nobody named, whichever labels they carry.
    const own = railsOf([source("Unknown", 2, "unknown"), source(BUILT_IN.nat, 3, "own"), source(BUILT_IN.own, 1, "own"), source("Alpha", 1)]);
    assert.deepEqual(
      own.map((r) => [r.label, r.kind, r.reaches, r.slot]),
      [
        ["Alpha", "known", 1, 0],
        [OWN_ADDRESSES, "own", 4, null],
        ["Unknown", "unknown", 2, null],
      ],
    );
    assert.equal(railIndex(own, BUILT_IN.nat), 1);
    assert.equal(railIndex(own, BUILT_IN.own), 1);
    assert.deepEqual(
      railsOf([source(BUILT_IN.nat, 3, "own")]).map((r) => r.label),
      [BUILT_IN.nat],
      "one label alone keeps its name",
    );
  });

  test("a filter leaves what matches with what leads to it and what it leads to, and nothing that only shares a target", () => {
    const v = view();
    const shown = (f: Partial<MapFilter>) =>
      [...(shownIds(v, { ...NONE, ...f }) ?? v.nodes.map((n) => n.id))].map((id) => v.nodes.find((n) => n.id === id)!.name).sort();
    assert.ok(!shown({}).includes("mail.example.com"), "names that lead elsewhere are left out until asked for");
    assert.equal(shownIds(v, { ...NONE, outside: true }), null, "nothing narrows it");
    // web-alb, the name that points at it and the service behind it match; direct.example.com only shares web-1 with them.
    assert.deepEqual(shown({ q: "web-alb" }), ["app.example.com", "checkout", "web", "web-1", "web-2", "web-alb", "www.example.com"]);
    assert.deepEqual(shown({ q: "nothing-is-called-this" }), []);
    assert.deepEqual(shown({ from: "Office" }), ["api-1", "app.example.com", "direct.example.com", "web-1", "web-alb", "www.example.com"]);
    assert.deepEqual(shown({ from: "Office", q: "api" }), ["api-1"]);
    const withIssues = shown({ issues: true });
    for (const name of ["web-1", "checkout", "app.example.com", "site"]) assert.ok(withIssues.includes(name), name);
    assert.ok(!withIssues.includes("api-1") && !withIssues.includes("orders"));
  });

  // Eight hostnames that lead to one load balancer, which forwards to seven servers of one kind.
  const thing = (o: Partial<MapNode> & Pick<MapNode, "id" | "column" | "kind" | "name" | "section">): MapNode => ({
    detail: null,
    provider: null,
    accountId: "a1",
    account: "Example",
    sectionLabel: o.section,
    link: null,
    page: null,
    exposure: null,
    open: [],
    reach: [],
    facts: [],
    findings: emptyCounts(),
    top: [],
    findingsHref: null,
    ...o,
  });
  const many = (): MapView => {
    const hosts = Array.from({ length: 8 }, (_, i) =>
      thing({ id: `h${i}`, column: "names", kind: "Hostname", name: `h${i}.example.com`, section: "zone:example.com" }),
    );
    const lb = thing({ id: "lb", column: "edge", kind: "Load balancer", name: "front", section: "a1|r1", reach: [{ source: "Internet", how: ["443 HTTPS"] }] });
    const servers = Array.from({ length: 7 }, (_, i) =>
      thing({
        id: `s${i}`,
        column: "compute",
        kind: "Server",
        name: `server-${i}`,
        section: "a1|r1",
        reach: i === 0 ? [{ source: "Office", how: [OFFICE] }] : [],
        findings: { ...emptyCounts(), high: i === 0 ? 2 : 0, low: 1 },
      }),
    );
    return {
      sources: [source("Internet", 1, "internet"), source("Office", 1)],
      nodes: [...hosts, lb, ...servers],
      edges: [
        ...hosts.map((h, i) => ({ from: h.id, to: "lb", kind: "dns" as const, label: "CNAME record", ...(i < 3 ? { proxied: true } : {}) })),
        ...servers.map((s, i) => ({ from: "lb", to: s.id, kind: "route" as const, label: "443 HTTPS", ...(i === 0 ? { bypass: true } : {}) })),
      ],
      notes: [],
    };
  };

  test("more than a few things of one kind in one place fold into one box, with their findings, reach and lines added up", () => {
    const v = many();
    const rails = railsOf(v.sources);
    const folded = layoutMap(v, rails, new Set(), null);
    assert.equal(folded.things, 16);
    assert.deepEqual(
      folded.cells.map((c) => c.id).sort(),
      [`group:${groupKey("a1|r1", "compute", "Server")}`, `group:${groupKey("zone:example.com", "names", "Hostname")}`, "lb"].sort(),
    );
    const servers = folded.cells.find((c) => c.kind === "Server")!;
    assert.equal(servers.node, null);
    assert.equal(servers.members.length, 7);
    assert.ok(servers.members.length > FOLD_OVER);
    assert.equal(servers.members[0].name, "server-0", "what is reached from outside and has the worst findings comes first");
    assert.deepEqual([servers.findings.high, servers.findings.low], [2, 7]);
    assert.deepEqual(servers.reach, [{ rail: railIndex(rails, "Office"), members: 1 }]);
    assert.deepEqual(
      folded.wires.map((w) => [w.from, w.to, w.kind, w.count, w.bypass]),
      [
        [`group:${groupKey("zone:example.com", "names", "Hostname")}`, "lb", "dns", 8, false],
        ["lb", servers.id, "route", 7, true],
      ],
    );
    assert.equal(folded.wires[0].proxied, false, "dashed only when every link it stands for goes through the proxy");
    assert.deepEqual(folded.heads, []);

    const one = layoutMap(v, rails, new Set([servers.group!]), null);
    assert.equal(one.cells.filter((c) => c.kind === "Server").length, 7);
    assert.deepEqual(
      one.heads.map((h) => h.group),
      [servers.group],
      "an opened group has a strip that folds it again",
    );
    assert.equal(one.cells.filter((c) => c.kind === "Hostname").length, 1, "the other group stays folded");
    const all = layoutMap(v, rails, "all", null);
    assert.equal(all.cells.length, 16);
    assert.equal(all.wires.length, 15);
    assert.equal(layoutMap(v, rails, "all", new Set(["lb", "s0", "s1"])).cells.length, 3, "a filter's things only");
  });

  test("the same map always draws the same picture: boxes inside their sections, none on another, every line and arrow with both ends", () => {
    for (const v of [view(), many()]) {
      const rails = railsOf(v.sources);
      for (const opened of [new Set<string>(), "all"] as const) {
        const l = layoutMap(v, rails, opened, null);
        assert.deepEqual(layoutMap(v, rails, opened, null), l);
        const ids = new Set(l.cells.map((c) => c.id));
        assert.equal(ids.size, l.cells.length);
        for (const [i, a] of l.cells.entries()) {
          assert.ok(a.x >= 0 && a.y >= 0 && a.x + a.w <= l.width && a.y + a.h <= l.height, `${a.id} is on the map`);
          const s = l.sections.find((x) => x.id === `${a.column}|${a.section}`)!;
          assert.ok(a.x >= s.x && a.x + a.w <= s.x + s.w && a.y >= s.y && a.y + a.h <= s.y + s.h, `${a.id} is inside its section`);
          for (const b of l.cells.slice(i + 1))
            assert.ok(a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y, `${a.id} and ${b.id} overlap`);
        }
        for (const w of l.wires) assert.ok(ids.has(w.from) && ids.has(w.to) && w.d.startsWith("M"), w.id);
        assert.equal(l.rails.length, rails.length, "every source keeps its line, reached or not");
        for (const r of l.rails)
          for (const d of r.drops)
            for (const stub of d.stubs) {
              const cell = l.cells.find((c) => c.id === stub.cell)!;
              assert.ok(
                cell.reach.some((x) => x.rail === r.index),
                `${r.source.label} has an arrow into ${stub.cell}`,
              );
              assert.ok(stub.y > cell.y && stub.y < cell.y + cell.h && d.x < cell.x, "the arrow enters the box from its left");
            }
        const reached = l.cells.reduce((n, c) => n + c.reach.length, 0);
        assert.equal(
          l.rails.reduce((n, r) => n + r.drops.reduce((m, d) => m + d.stubs.length, 0), 0),
          reached,
          "one arrow for each source a box lets in",
        );
      }
    }
  });

  test("a thing's path is what leads to it, what it leads to, and whoever reaches it or anything on the way", () => {
    const v = view();
    const rails = railsOf(v.sources);
    const l = layoutMap(v, rails, "all", shownIds(v, NONE));
    const id = (name: string, kind?: string) => by(v, name, kind).id;
    const path = pathThrough(l, { cell: id("web-2") });
    assert.deepEqual([...path.cells].sort(), [id("web-2"), id("web-alb"), id("app.example.com"), id("www.example.com")].sort());
    assert.equal(path.wires.size, 3);
    assert.deepEqual([...path.rails], [railIndex(rails, "Internet")], "nobody reaches it directly; the internet reaches the load balancer in front");

    const through = pathThrough(l, { cell: id("web-alb") });
    for (const name of ["app.example.com", "www.example.com", "web-1", "web-2", "checkout"]) assert.ok(through.cells.has(id(name)), name);
    assert.ok(through.cells.has(id("web", "Repository")), "and on to the repository the service is built from");
    assert.ok(!through.cells.has(id("direct.example.com")) && !through.cells.has(id("api-1")));

    const office = pathThrough(l, { rail: railIndex(rails, "Office") });
    assert.deepEqual([...office.cells].sort(), [id("api-1"), id("web-1")].sort());
    assert.deepEqual([...office.rails], [railIndex(rails, "Office")]);
    assert.equal(office.wires.size, 0);
  });
});

describe("how a thing is reached, and where it leads", () => {
  test("a workload is reached through the name, the load balancer, its rule and its target group, and is built from its repository", () => {
    const v = view();
    const g = graphOf(v);
    const checkout = by(v, "checkout");
    const lb = by(v, "web-alb");
    // The tasks behind the target group are the service, not things of their own.
    assert.ok(!v.nodes.some((n) => n.name === "10.0.1.5"), "a task's private address isn't drawn");
    const e = edge(v, lb, checkout)!;
    assert.deepEqual(e.groups, ["checkout"]);
    assert.deepEqual(e.rules, ["api.example.com /v1/*"]);
    assert.equal(e.label, "443 HTTPS to port 3000");

    const r = reachOf(g, checkout.id)!;
    assert.equal(r.verdict, "internet");
    assert.equal(r.paths.length, 1);
    const [p] = r.paths;
    assert.ok(p.open);
    assert.deepEqual(
      p.hops.map((h) => h.name),
      ["web-alb", "checkout"],
    );
    assert.deepEqual(
      p.names.map((n) => [n.name, n.proxied]),
      [
        ["app.example.com", true],
        ["www.example.com", true],
      ],
      "the names that resolve to the load balancer: app, proxied by Cloudflare, and www, which points at app",
    );
    assert.match(p.names[1].via ?? "", /app\.example\.com/, "www says it goes through app");
    assert.deepEqual(p.from, [{ source: BUILT_IN.internet, how: ["443 HTTPS"] }]);
    assert.deepEqual(p.hops[1].groups, ["checkout"]);
    assert.deepEqual(p.hops[1].rules, ["api.example.com /v1/*"]);
    assert.equal(p.hops[1].via, "443 HTTPS to port 3000");
    assert.equal(pathText(p), "app.example.com (and 1 more name) → web-alb, through Cloudflare's proxy");
    assert.equal(r.summary, "Anyone on the internet can reach it by 3 routes, through app.example.com and www.example.com, and directly at web-alb.");
    assert.deepEqual(
      r.builtFrom.map((h) => [h.kind, h.name]),
      [["Repository", "web"]],
    );

    // What the image runs in, and where a task's address leads, for the pages that start from them.
    const s = structure();
    assert.deepEqual(s.images.get("img1"), [checkout.id]);
    assert.equal(s.addresses.get("10.0.1.5"), checkout.id);
    assert.equal(s.addresses.get(WEB_IP), by(v, "web-1").id);
  });

  test("findings are placed by looking their resource up, with the answers of asking every thing about every finding", () => {
    // The fixture's things, some matched by their ID alone, and some guarded by a security group.
    const marked: EntityScan = {
      ...aws,
      snap: {
        ...aws.snap,
        resources: {
          regions: [],
          emptyRegions: 0,
          skippedRegions: [],
          rows: [
            row({ region: "eu-west-1", kind: "ECS service", group: "Compute", id: "main/web", name: "web", byId: true, guardedBy: ["sg-1", "sg-2"] }),
            row({ region: "eu-west-1", kind: "EC2 instance", group: "Compute", id: "i-0ccc", name: "web", byId: true, guardedBy: ["sg-1"] }),
            row({ region: "eu-west-1", kind: "DynamoDB table", group: "Databases", id: "orders", name: "orders data", guardedBy: ["sg-2"] }),
            row({ region: "eu-west-1", kind: "Lambda function", group: "Compute", id: "web (old)", name: "web (old)" }),
          ],
        },
      },
    };
    const s = mapStructure({ scans: scans.map((x) => (x === aws ? marked : x)), workloads, buildersOf: () => [] });

    // Every way a resource can be written around a thing's ID, its name and its guards, and some that only look like one.
    const words = new Set(["", " ", "(", ")", "()", "a (b) (c)", "web (sg-1)", "sg-1", "sg-1 (web)", "x (sg-2) y", "sg-1x", "(sg-1", "web (sg-1) (sg-2)"]);
    const around = (a: string, b: string) => [
      a,
      `${a} (${b})`,
      `${b} (${a})`,
      `x (${a}) y`,
      `(${a})`,
      `${a} (`,
      `${a} x`,
      `x ${a}`,
      `${a}-x`,
      `x-${a}`,
      ` ${a}`,
      `${a} `,
      a.toUpperCase(),
    ];
    for (const { match } of s.drafts) {
      if (!match) continue;
      if (match.by === "host") for (const w of [match.host, match.host.toUpperCase(), `${match.host} CNAME`, `x.${match.host}`, `${match.host}.`]) words.add(w);
      if (match.by === "resource") for (const w of [...around(match.id, match.name), ...around(match.name, match.id)]) words.add(w);
    }
    const placed = s.drafts.flatMap((d) => (d.match && d.match.by !== "host" ? [d.match] : []));
    const accounts = [...new Set(placed.map((m) => m.accountId)), "nobody"];
    const zones = [...new Set(placed.flatMap((m) => (m.zone ? [m.zone] : []))), null, "nowhere"];
    const asked: Finding[] = [];
    for (const accountId of accounts)
      for (const zone of zones)
        for (const resource of words) asked.push(finding({ checkId: `T-${asked.length}`, accountId, zone, resource, severity: "high" }));

    // Each thing's own count, as the map shows it.
    const v = mapView(s, NOBODY, asked);
    let named = 0;
    for (const d of s.drafts) {
      const mine = asked.filter((f) => findingNames(d.match, f));
      assert.equal(v.nodes.find((n) => n.id === d.node.id)!.findings.high, mine.length, `${d.node.kind} ${d.node.name}`);
      named += mine.length;
    }
    assert.ok(named > 500 && s.drafts.filter((d) => d.match).length > 15, `${named} placed`);

    // Each finding's things, as attack paths and a finding's own page ask: the ones it names first, in the map's order.
    let guarded = 0;
    for (const f of asked) {
      const mine = s.drafts.filter((d) => findingNames(d.match, f)).map((d) => d.node.id);
      assert.deepEqual(thingsOf(s, f).slice(0, mine.length), mine, `${f.accountId} ${f.zone} "${f.resource}"`);
      // And what a rule it names guards, in its own account and place.
      const behind = s.drafts
        .filter(
          (d) =>
            d.match?.by === "resource" &&
            d.match.zone != null &&
            d.match.accountId === f.accountId &&
            d.match.zone === (f.zone ?? "Global") &&
            (d.guardedBy ?? []).some((g) => namedById(f.resource, g)),
        )
        .map((d) => d.node.id);
      assert.deepEqual(guardedThings(s, f), behind, `guards: "${f.resource}"`);
      guarded += behind.length;
    }
    assert.ok(guarded >= 10, `${guarded} guarded`);
  });

  test("a finding that names an address is about what holds it, in any account; a private one only in its own", () => {
    const s = mapStructure({ scans, workloads, buildersOf: () => [] });
    const web1 = by(mapView(s, OFFICE_KNOWN, FINDINGS), "web-1");
    const pub = [...s.addresses].find(([ip, id]) => id === web1.id && !ip.startsWith("10."))?.[0];
    assert.ok(pub, "web-1 has a public address");
    assert.deepEqual(thingsOf(s, { accountId: "ext_1", zone: "example.com", resource: pub }), [web1.id]);
    assert.deepEqual(thingsOf(s, { accountId: "ext_1", zone: null, resource: `${pub} (tcp 22)` }), [web1.id]);
    const checkout = by(mapView(s, OFFICE_KNOWN, FINDINGS), "checkout");
    assert.equal(s.addresses.get("10.0.1.5"), checkout.id);
    assert.deepEqual(thingsOf(s, { accountId: "ext_1", zone: null, resource: "10.0.1.5" }), []);
    assert.deepEqual(thingsOf(s, { accountId: checkout.accountId!, zone: "nowhere", resource: "10.0.1.5" }), [checkout.id]);
  });

  test("an instance in a target group a service registers in (ECS on EC2) keeps its own line, and the service's says which group", () => {
    const shared = [{ ...workloads[0], targetGroups: ["checkout", "web"] }] as unknown as WorkloadRow[];
    const v = mapView(mapStructure({ scans, workloads: shared, buildersOf: () => [] }), OFFICE_KNOWN, FINDINGS);
    const lb = by(v, "web-alb");
    const toWeb1 = edge(v, lb, by(v, "web-1"))!;
    assert.deepEqual(toWeb1.groups, ["web"]);
    assert.equal(toWeb1.bypass, true);
    assert.ok(edge(v, lb, by(v, "web-2")), "every instance in the group");
    assert.deepEqual(edge(v, lb, by(v, "checkout"))!.groups?.sort(), ["checkout", "web"]);
  });

  test("a server behind a load balancer that anyone can also reach on its own address has both ways, the direct one marked", () => {
    const v = view();
    const r = reachOf(graphOf(v), by(v, "web-1").id)!;
    assert.equal(r.verdict, "internet");
    const through = r.paths.find((p) => p.hops.length === 2)!;
    const direct = r.paths.find((p) => p.hops.length === 1)!;
    assert.ok(through && direct);
    assert.equal(through.hops[1].bypass, true, "the load balancer can be skipped");
    assert.deepEqual(through.hops[1].groups, ["web"]);
    assert.deepEqual(through.hops[1].rules, [], "the default rule has no conditions");
    assert.deepEqual(
      direct.names.map((n) => n.name),
      ["direct.example.com"],
    );
    assert.deepEqual(direct.from.map((f) => f.source).sort(), ["Office", BUILT_IN.internet, BUILT_IN.unknown].sort());
    assert.equal(
      r.summary,
      "Anyone on the internet can reach it by 5 routes, through direct.example.com, app.example.com and www.example.com, and directly at web-1 and web-alb.",
    );
    assert.deepEqual(r.thing.open, ["tcp 22"]);
  });

  test("a name leads to what serves it, as a tree; what only some addresses reach, or nothing outside, says so", () => {
    const v = view();
    const g = graphOf(v);
    const app = reachOf(g, by(v, "app.example.com").id)!;
    assert.equal(app.verdict, "internet");
    assert.deepEqual(app.paths, [], "a name is where a request starts");
    assert.equal(app.leadsTo[0].hop.name, "web-alb");
    assert.equal(app.leadsTo[0].hop.proxied, true);
    assert.deepEqual(app.leadsTo[0].next.map((b) => b.hop.name).sort(), ["checkout", "web-1", "web-2"]);
    assert.equal(app.summary, "Anyone on the internet can follow it to web-alb.");
    // Through another name, followed to the end, saying which.
    const www = reachOf(g, by(v, "www.example.com").id)!;
    assert.equal(www.leadsTo[0].hop.name, "web-alb");
    assert.match(www.leadsTo[0].hop.via ?? "", /app\.example\.com/);

    const api = reachOf(g, by(v, "api-1").id)!;
    assert.equal(api.verdict, "restricted");
    assert.equal(api.summary, "Only some addresses can reach it: Office.");
    const orders = reachOf(g, by(v, "orders").id)!;
    assert.equal(orders.verdict, "restricted");
    assert.match(orders.summary, /addresses nobody named/);
    const batch = reachOf(g, by(v, "batch-1").id)!;
    assert.equal(batch.verdict, "internal");
    assert.deepEqual(batch.paths, []);
    assert.equal(reachOf(g, by(v, "mail.example.com").id)!.verdict, "none", "a name that leads outside the connected accounts");
    assert.equal(reachOf(g, by(v, "web", "Repository").id)!.verdict, "none");
    assert.equal(reachOf(g, "nothing"), null);
  });

  test("every route is listed one by one and drawn: each source, each name, the first step's own address, each target group", () => {
    const v = view();
    const g = reachGraph(v);
    const texts = (r: RouteMap) => r.routes.map((x) => routeText(r, x));

    const checkout = reachOf(g, by(v, "checkout").id)!.routes;
    assert.deepEqual(texts(checkout), [
      "The internet → web-alb → target group checkout → checkout",
      "The internet → app.example.com → web-alb → target group checkout → checkout",
      "The internet → www.example.com → web-alb → target group checkout → checkout",
    ]);
    assert.ok(checkout.routes.every((r) => r.open));
    assert.match(
      checkout.routes[0].warning ?? "",
      /^Skips Cloudflare: web-alb lets anyone connect to it directly/,
      "past Cloudflare first: it is the one to fix",
    );
    assert.equal(checkout.routes[1].warning, null);
    const line = (m: RouteMap, from: string, to: string) => m.edges.find((e) => e.from === from && e.to === to);
    const lb = by(v, "web-alb").id;
    const group = checkout.nodes.find((n) => n.role === "group")!;
    assert.equal(group.name, "checkout");
    assert.deepEqual(group.lines, ["443 HTTPS when api.example.com /v1/*"], "the group says which listener and rule send to it");
    assert.equal(line(checkout, "src:Internet", "host:app.example.com")?.source, BUILT_IN.internet);
    assert.equal(line(checkout, "host:app.example.com", lb)?.style, "proxied");
    assert.equal(line(checkout, "src:Internet", lb)?.style, "skips");
    assert.equal(line(checkout, lb, group.id)?.label, "443 HTTPS");
    assert.equal(line(checkout, group.id, by(v, "checkout").id)?.label, "port 3000");
    assert.ok(checkout.nodes.find((n) => n.id === by(v, "checkout").id)?.focus);

    const web1 = reachOf(g, by(v, "web-1").id)!.routes;
    assert.equal(web1.routes.length, 9, "the internet, Office and addresses nobody named, by its name and its own address, and through web-alb");
    assert.equal(web1.routes.filter((r) => r.open).length, 5);
    assert.equal(texts(web1)[0], "The internet → web-1");
    assert.match(web1.routes[0].warning ?? "", /^Skips web-alb: web-1 answers anyone on its own address/);
    assert.ok(texts(web1).includes("Office → direct.example.com → web-1"));
    assert.ok(!web1.routes.find((r) => routeText(web1, r) === "Office → web-1")!.open);

    // A step in the middle: every route through it, on to what it forwards to.
    const alb = texts(reachOf(g, lb)!.routes);
    assert.ok(alb.includes("The internet → app.example.com → web-alb → target group web → web-2"));
    assert.ok(alb.includes("The internet → www.example.com → web-alb → target group checkout → checkout"));
    // A name: onward only.
    const app = texts(reachOf(g, by(v, "app.example.com").id)!.routes);
    assert.equal(app.length, 3);
    assert.ok(app.every((t) => t.startsWith("The internet → app.example.com → web-alb → target group")));
  });

  test("a name that leads somewhere nobody outside can connect to is drawn without a route", () => {
    const node = (id: string, column: MapNode["column"], reach: MapNode["reach"] = []): MapNode => ({
      id,
      column,
      kind: column === "names" ? "Hostname" : "Thing",
      name: id,
      detail: null,
      provider: null,
      accountId: null,
      account: null,
      section: "s",
      sectionLabel: "s",
      link: null,
      page: null,
      exposure: null,
      open: [],
      reach,
      facts: [],
      findings: emptyCounts(),
      top: [],
      findingsHref: null,
    });
    const edges: MapEdge[] = [
      { from: "intranet.example.com", to: "lb", kind: "dns", label: "CNAME record" },
      { from: "lb", to: "app", kind: "route", label: "80 HTTP to port 8080", legs: [{ label: "80 HTTP to port 8080", rule: null, group: "app-tg" }] },
    ];
    const g = reachGraph({ nodes: [node("intranet.example.com", "names"), node("lb", "edge"), node("app", "compute")], edges });
    const r = reachOf(g, "app")!;
    assert.equal(r.verdict, "internal");
    assert.deepEqual(r.routes.routes, []);
    assert.equal(r.routes.edges.find((e) => e.from === "intranet.example.com")?.style, "idle");
    assert.deepEqual(r.routes.nodes.map((n) => n.id).sort(), ["app", "intranet.example.com", "lb", "tg:lb|app-tg"]);
  });

  test("the route diagram reads left to right: sources, names, each step, the thing; no two boxes of a column overlap", () => {
    const v = view();
    const routes = reachOf(reachGraph(v), by(v, "web-1").id)!.routes;
    const l = layoutRoutes(routes);
    const box = new Map(l.boxes.map((b) => [b.id, b]));
    const role = new Map(routes.nodes.map((n) => [n.id, n.role]));
    assert.equal(l.boxes.length, routes.nodes.length);
    assert.equal(l.wires.length, routes.edges.length);
    for (const b of l.boxes) {
      if (role.get(b.id) === "source") assert.equal(b.col, 0);
      if (role.get(b.id) === "name") assert.equal(b.col, 1);
      assert.ok(b.x >= 0 && b.y >= 0 && b.x + b.w <= l.width && b.y + b.h <= l.height);
    }
    const focus = box.get(by(v, "web-1").id)!;
    assert.equal(focus.col, Math.max(...l.boxes.map((b) => b.col)), "the thing is last: nothing outside goes past it");
    for (const e of routes.edges) assert.ok(box.get(e.to)!.col > box.get(e.from)!.col, "every line goes right");
    for (const a of l.boxes)
      for (const b of l.boxes) if (a !== b && a.col === b.col) assert.ok(a.y + a.h <= b.y || b.y + b.h <= a.y, `${a.id} and ${b.id} overlap`);
    // The internet straight to web-1 crosses the columns between in lanes of its own, never under a box.
    const direct = l.wires.find((w) => w.from === "src:Internet" && w.to === focus.id)!;
    const lanes = [...direct.d.matchAll(/L(-?[\d.]+),(-?[\d.]+)/g)].map((m) => ({ x: Number(m[1]), y: Number(m[2]) }));
    assert.equal(lanes.length, focus.col - 1);
    for (const p of lanes)
      for (const b of l.boxes) assert.ok(!(p.x > b.x && p.x <= b.x + b.w + 0.01 && p.y > b.y && p.y < b.y + b.h), `the line runs under ${b.id}`);
    assert.equal(l.width, routeColumnX(focus.col) + ROUTE_SIZE.w + ROUTE_SIZE.pad);
    // Lines meet a box far enough apart for their labels; a source's lines are labelled where they leave it.
    for (const b of l.boxes) {
      const ends = l.wires
        .filter((w) => w.to === b.id && w.at === "end")
        .map((w) => w.ly)
        .sort((x, y) => x - y);
      for (let i = 1; i < ends.length; i++) assert.ok(ends[i] - ends[i - 1] >= ROUTE_SIZE.spacing - 0.01, `lines into ${b.id} are too close`);
    }
    assert.ok(l.wires.filter((w) => w.from.startsWith("src:")).every((w) => w.at === "start"));
    assert.deepEqual(layoutRoutes(routes), l, "the same routes are always drawn the same way");
  });

  test("a finding is placed on the map by what it names: its thing's ID in its account and place, a hostname by its name", () => {
    const s = structure();
    const v = view();
    assert.deepEqual(thingsOf(s, { accountId: AWS, zone: "eu-west-1", resource: "web-1 (i-0aaa)" }), [by(v, "web-1").id]);
    assert.deepEqual(thingsOf(s, { accountId: "cf1", zone: "example.com", resource: "app.example.com CNAME" }), [by(v, "app.example.com").id]);
    assert.deepEqual(thingsOf(s, { accountId: ALI, zone: "cn-hangzhou", resource: "web-1 (i-0aaa)" }), [], "the same name in another account is another thing");
    assert.deepEqual(thingsOf(s, { accountId: AWS, zone: "Global", resource: "root account" }), []);
  });
});

describe("API Gateway: a custom domain leads to its API, and the API's routes to what serves them", () => {
  const EXEC = "a1b2c3d4e5.execute-api.eu-west-1.amazonaws.com";
  const REGIONAL = "d-abc123.execute-api.eu-west-1.amazonaws.com";
  const at = (o: Partial<ResourceRow> & Pick<ResourceRow, "kind" | "group" | "id" | "name">) => row({ region: "eu-west-1", byId: true, ...o });
  const rows: ResourceRow[] = [
    at({ kind: "API Gateway custom domain", group: "Edge", id: "api.example.com", name: "api.example.com", exposure: `Internet-facing at ${REGIONAL}` }),
    at({ kind: "REST API", group: "Edge", id: "a1b2c3d4e5", name: "orders-api", exposure: `Internet-facing at ${EXEC}`, ranges: ["0.0.0.0/0"] }),
    // An API that answers only the office, at its own endpoint.
    at({
      kind: "REST API",
      group: "Edge",
      id: "r3p0rtsap1",
      name: "reports",
      exposure: "Internet-facing at r3p0rtsap1.execute-api.eu-west-1.amazonaws.com",
      ranges: [OFFICE],
    }),
    at({ kind: "Lambda function", group: "Compute", id: "orders", name: "orders" }),
    at({ kind: "Application load balancer", group: "Networking", id: "web-alb", name: "web-alb", exposure: `Internet-facing at ${LB}` }),
  ];
  const scan: EntityScan = {
    provider: "aws",
    accountId: AWS,
    account: "example-aws",
    snap: {
      resources: { rows, regions: [{ name: "eu-west-1", label: null, resources: rows.length }], emptyRegions: 0, skippedRegions: [] },
      links: {
        awsLoadBalancers: aws.snap.links!.awsLoadBalancers,
        awsApis: [
          {
            id: "a1b2c3d4e5",
            name: "orders-api",
            kind: "REST API",
            account: "example-aws",
            region: "eu-west-1",
            endpoint: EXEC,
            domains: [{ name: "api.example.com", path: "v1" }],
            targets: [
              {
                kind: "lambda",
                id: "orders",
                routes: [
                  { route: "POST /orders", open: true },
                  { route: "GET /orders", open: false },
                ],
              },
              { kind: "http", id: LB, routes: [{ route: "ANY /{proxy+}", open: true }] },
              // A function no row lists is drawn by its name.
              { kind: "lambda", id: "legacy-hook", routes: [{ route: "POST /hook", open: true }] },
            ],
          },
          {
            id: "r3p0rtsap1",
            name: "reports",
            kind: "REST API",
            account: "example-aws",
            region: "eu-west-1",
            endpoint: "r3p0rtsap1.execute-api.eu-west-1.amazonaws.com",
            domains: [],
            targets: [{ kind: "lambda", id: "orders", routes: [{ route: "GET /reports", open: true }] }],
          },
        ],
      } as EntityScan["snap"]["links"],
    },
  };
  const proxied: EntityScan = { ...dns, snap: { links: { cloudflareDns: [record("api", "CNAME", REGIONAL, true)] } } };
  const drawn = () => mapView(mapStructure({ scans: [proxied, scan], workloads: [], buildersOf: () => [] }), OFFICE_KNOWN, []);

  test("each API is its row, a domain leads to it under its path, and its routes lead to functions and load balancers", () => {
    const v = drawn();
    const api = by(v, "orders-api", "REST API");
    const domain = by(v, "api.example.com", "API Gateway custom domain");
    const fn = by(v, "orders", "Lambda function");
    assert.equal(api.column, "edge");
    assert.equal(v.nodes.filter((n) => n.name === "orders-api").length, 1, "the row and the published API are one box");

    const into = edge(v, domain, api)!;
    assert.equal(into.kind, "route");
    assert.deepEqual(into.rules, ["/v1/*"]);
    assert.equal(into.bypass, true, "the API also answers at its own endpoint, around the domain");
    const toFn = edge(v, api, fn)!;
    assert.deepEqual(
      toFn.legs?.map((l) => l.rule),
      ["POST /orders", "GET /orders (callers authorized first)"],
    );
    assert.ok(edge(v, api, by(v, "web-alb")), "an HTTP integration to the load balancer's name leads to the load balancer");
    assert.ok(edge(v, api, by(v, "legacy-hook", "Lambda function")));
    assert.ok(edge(v, by(v, "api.example.com", "Hostname"), domain), "the name in DNS leads to the custom domain");
    assert.deepEqual(sourcesOf(by(v, "reports", "REST API")), ["Office"], "an API its policy narrows is reached by those ranges only");
  });

  test("a function behind an API is reached through the proxied name and the domain, and around both at the API's own endpoint", () => {
    const v = drawn();
    const g = reachGraph(v);
    const r = reachOf(g, by(v, "orders", "Lambda function").id)!;
    assert.equal(r.verdict, "internet");
    const hops = r.paths.map((p) => p.hops.map((h) => h.name).join(" → ")).sort();
    assert.ok(hops.includes("api.example.com → orders-api → orders"), hops.join("; "));
    assert.ok(hops.includes("orders-api → orders"), "straight to the API's own endpoint");
    const viaDomain = r.paths.find((p) => p.hops[0].name === "api.example.com")!;
    assert.ok(viaDomain.names.some((n) => n.name === "api.example.com" && n.proxied));
    assert.ok(
      r.routes.routes.some((x) => x.warning?.startsWith("Skips")),
      "the route straight to the API is marked as skipping what is in front of it",
    );
  });
});

describe("GET /api/map", () => {
  /** Mock Group (a Cloudflare and an AWS account) and Other Ltd (a Cloudflare account), all scanned. */
  async function twoEntities() {
    const restore = [installMockCloudflare(), installMockAws()];
    const t = makeApp({ configured: true });
    const other = seedAccount(t.repo, t.vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
    seedAws(t.repo, t.vault, { entity: "Mock Group" });
    await t.scanner.start("manual").done;
    const own = t.repo.accounts.get(MOCK_ACCOUNT)!.entityId;
    const done = () => {
      t.cleanup();
      for (const r of restore) r();
    };
    return { t, own, other: other.entityId, done };
  }
  const OTHER = /Other Ltd|other\.example/;

  test("one entity is drawn, with names followed across its accounts, labels and triage joined when read, and no credential", async () => {
    const { t, own, other, done } = await twoEntities();
    try {
      const res = await t.call("/api/map?scope=all");
      assert.equal(res.status, 200);
      const body = await res.text();
      for (const secret of [MOCK_TOKEN, MOCK_TOKEN_2, ...MOCK_AWS_TOKEN.split(":")]) assert.ok(!body.includes(secret));
      const r = JSON.parse(body) as MapResponse;
      assert.deepEqual(r.entities.map((e) => e.id).sort(), [own, other].sort());
      assert.equal(r.entityId, own);
      assert.doesNotMatch(JSON.stringify(r.map), OTHER, "nothing of another entity is on it");
      const map = r.map!;
      const at = new Map(map.nodes.map((n) => [n.id, n]));
      assert.ok(map.edges.every((e) => at.has(e.from) && at.has(e.to)));
      const crossing = map.edges.filter((e) => e.kind === "dns" && at.get(e.from)!.accountId === MOCK_ACCOUNT && at.get(e.to)!.accountId === MOCK_AWS_ACCOUNT);
      assert.ok(crossing.length > 0, "a Cloudflare record is followed into the AWS account");
      assert.ok(map.edges.some((e) => e.kind === "route"));
      assert.ok(
        map.edges.some((e) => e.bypass),
        "the mock has a target that can be reached past its load balancer",
      );
      assert.ok(
        map.nodes.some((n) => n.column === "names" && n.outside),
        "and names that lead elsewhere",
      );
      assert.equal(map.sources[0].label, BUILT_IN.internet);
      assert.ok(!map.sources.some((s) => s.kind === "known"), "nobody has named an address yet");
      assert.ok(r.coverage.length > 0 && r.scan);

      // The known addresses change: the map says so at once, without a scan.
      seedKnownAddresses(t.repo);
      const named = ((await t.json("/api/map?scope=all")) as MapResponse).map!;
      const tags = named.sources.filter((s) => s.kind === "known").map((s) => s.label);
      assert.ok(tags.includes("Netskope") && tags.includes("Head office"), tags.join(", "));
      assert.ok(!tags.includes("Other Ltd office"), "another entity's entry labels nothing here");
      assert.deepEqual(
        named.nodes.map((n) => n.id),
        map.nodes.map((n) => n.id),
      );

      // So does triage.
      const flagged = named.nodes.find((n) => n.top.length > 0)!;
      const count = totalScored(flagged.findings);
      await t.json(`/api/triage/${flagged.top[0].fingerprint}`, "PUT", { status: "false_positive" });
      const after = ((await t.json("/api/map?scope=all")) as MapResponse).map!.nodes.find((n) => n.id === flagged.id)!;
      assert.equal(totalScored(after.findings), count - 1);
      assert.ok(!after.top.some((f) => f.fingerprint === flagged.top[0].fingerprint));

      // One account's view: what it holds, with what leads to it from the entity's other accounts.
      const narrow = ((await t.json(`/api/map?scope=a:${MOCK_AWS_ACCOUNT}`)) as MapResponse).map!;
      assert.ok(narrow.nodes.length < map.nodes.length);
      assert.ok(
        narrow.nodes.some((n) => n.accountId === MOCK_ACCOUNT && n.column === "names"),
        "the names that lead into it",
      );
      assert.ok(
        narrow.nodes.every((n) => !n.outside || n.accountId === MOCK_AWS_ACCOUNT),
        "and none of another account that lead nowhere in it",
      );

      // A new name for an account is on its things at once.
      await t.json(`/api/accounts/${MOCK_AWS_ACCOUNT}`, "PATCH", { alias: "Renamed AWS" });
      const renamed = ((await t.json("/api/map?scope=all")) as MapResponse).map!;
      assert.ok(renamed.nodes.some((n) => n.account === "Renamed AWS") && !renamed.nodes.some((n) => n.account === "mock-aws"));
    } finally {
      done();
    }
  });

  test("entities stay apart: the entity asked for is one in view, and another is unknown to someone limited to theirs", async () => {
    const { t, own, other, done } = await twoEntities();
    try {
      const theirs = (await t.json(`/api/map?scope=all&entity=${other}`)) as MapResponse;
      assert.equal(theirs.entityId, other);
      assert.match(JSON.stringify(theirs.map), /other\.example/);
      assert.doesNotMatch(JSON.stringify(theirs.map), /mock\.example|mock-aws/);
      assert.equal(((await t.json(`/api/map?scope=e:${own}&entity=${other}`)) as MapResponse).entityId, own, "an entity outside the view isn't drawn");
      assert.equal(((await t.json("/api/map?scope=all&entity=nope")) as MapResponse).entityId, own);

      // An entity kept out of All accounts is drawn only from its own view.
      await t.json(`/api/entities/${other}`, "PATCH", { includeInAll: false });
      const all = (await t.json(`/api/map?scope=all&entity=${other}`)) as MapResponse;
      assert.deepEqual(
        all.entities.map((e) => e.id),
        [own],
      );
      assert.equal(all.entityId, own);
      assert.equal(((await t.json(`/api/map?scope=e:${other}`)) as MapResponse).entityId, other);
      await t.json(`/api/entities/${other}`, "PATCH", { includeInAll: true });

      const as = t.limitedAs("viewer", [own]);
      const mine = await as.call(`/api/map?scope=all&entity=${other}`);
      const text = await mine.text();
      assert.equal((JSON.parse(text) as MapResponse).entityId, own);
      assert.doesNotMatch(text, OTHER);
      assert.equal((await as.call(`/api/map?scope=e:${other}`)).status, 404);
      assert.equal((await as.call(`/api/map?scope=a:${MOCK_ACCOUNT_2}`)).status, 404);

      assert.equal((await t.call("/api/map?scope=all", { anonymous: true })).status, 401);
      assert.equal((await t.as("viewer").call("/api/map?scope=all")).status, 200, "every role reads it");
    } finally {
      done();
    }
  });

  test("with nothing scanned there is nothing to draw, and with nothing connected it answers as every view does", async () => {
    const restore = installMockCloudflare();
    const t = makeApp({ configured: true });
    try {
      const r = (await t.json("/api/map?scope=all")) as MapResponse;
      assert.equal(r.map?.nodes.length ?? 0, 0);
      assert.equal(r.scan, null);
      const empty = makeApp();
      const none = await empty.call("/api/map?scope=all");
      assert.equal(none.status, 409);
      assert.equal(((await none.json()) as { code: string }).code, "setup");
      empty.cleanup();
    } finally {
      t.cleanup();
      restore();
    }
  });
});
