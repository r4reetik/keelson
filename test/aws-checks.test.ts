// The rules every AWS check follows, as the other providers' checks do: each
// fails on its case, the well-configured fixture passes everything, and an
// unreadable source skips its checks instead of passing them. Then the judgement
// calls that make AWS findings worth reading.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { secretsInText, secretsInVariables } from "../src/core/secret-patterns.ts";
import { readdirSync, readFileSync } from "node:fs";
import { evaluateAws } from "../src/providers/aws/engine.ts";
import { AWS_CHECKS } from "../src/providers/aws/catalog.ts";
import { AWS_MODULES } from "../src/providers/aws/checks/index.ts";
import { AWS_SOURCES } from "../src/providers/aws/sources.ts";
import { DEPRECATED_RUNTIMES } from "../src/providers/aws/checks/compute.ts";
import { expiryOf } from "../src/providers/aws/governance.ts";
import { parseXml } from "../src/core/xml.ts";
import { grantsEverything, trustOf } from "../src/providers/aws/inventory.ts";
import { addressHistory, ownEndpoints, awsLinks, hostVulnLinks } from "../src/providers/aws/views.ts";
import { awsEndpointOf } from "../src/core/links.ts";
import { CATEGORIES } from "../src/core/categories.ts";
import { providerOfUrl } from "../src/shared/providers.ts";
import { AWS_CASE_OPTS, AWS_CASES, awsInventory, host, hostVuln, OIDC_JOB, region, role } from "./aws-cases.ts";
import { artifactOf, distroOf, fullVersion } from "../src/providers/aws/hosts.ts";
import { inPrefixes, toPrefixes } from "../src/core/aws-ranges.ts";
import { secretInUserData } from "../src/providers/aws/inventory.ts";
import { accountOf } from "../src/providers/aws/checks/define.ts";
import { opts } from "./fixtures/inventory.ts";
import type { AwsAccessFinding, AwsInventory } from "../src/providers/aws/types.ts";

const run = (inv = awsInventory(), o = {}) => evaluateAws(inv, opts(o));
const by = (r: ReturnType<typeof run>, id: string) => r.results.filter((x) => x.checkId === id);

test("credentials in configuration are found by their format, else by a secret-looking name with a literal value", () => {
  const bearer = `Bearer ${"mockBearer".repeat(3)}`;
  assert.deepEqual(secretsInText(JSON.stringify({ Headers: { Authorization: bearer } }), "definition"), [
    { where: "definition", kind: "a bearer token", likely: false },
  ]);
  const template = [
    "Properties:",
    "  MasterUserPassword: mock-literal-password",
    "  SecretName: prod/db",
    "  Password: !Ref DbPassword",
    "  ApiToken: '{{resolve:ssm:/prod/token}}'",
  ].join("\n");
  assert.deepEqual(secretsInText(template, "template"), [{ where: "template: MasterUserPassword", kind: "a secret-looking value", likely: true }]);
  assert.deepEqual(
    secretsInText(JSON.stringify({ "ApiKey.$": "$.input.key", SecretId: "prod/api-key" }), "definition"),
    [],
    "a path, a name or an ID isn't a secret",
  );
  assert.deepEqual(
    secretsInVariables(
      { DB_SECRET_ARN: "arn:aws:secretsmanager:eu-west-1:111122223333:secret:db", "db-password": "mock-literal", PORT: "8080", GH: `ghp_${"M".repeat(36)}` },
      (n) => `var ${n}`,
    ),
    [
      { where: "var db-password", kind: "a secret-looking value", likely: true },
      { where: "var GH", kind: "a GitHub token", likely: false },
    ],
  );
});

test("every AWS check fails on its case", () => {
  const missing = AWS_CHECKS.filter((c) => !AWS_CASES[c.id]).map((c) => c.id);
  assert.deepEqual(missing, []);
  const silent = AWS_CHECKS.filter((c) => !run(AWS_CASES[c.id](), AWS_CASE_OPTS[c.id]).findings.some((f) => f.checkId === c.id)).map((c) => c.id);
  assert.deepEqual(silent, [], "these cases don't make their check fail");
});

test("the well-configured AWS account passes every check it evaluates", () => {
  const failing = run(awsInventory(), { related: { vercelDomains: [] } }).findings.map((f) => `${f.checkId} ${f.resource}`);
  assert.deepEqual(failing, []);
});

test("an AWS check whose source was unreadable reports nothing, even on its failing case", () => {
  const leaked: string[] = [];
  for (const c of AWS_CHECKS)
    for (const source of c.requires ?? []) {
      const inv = { ...AWS_CASES[c.id](), unreadable: [source] };
      if (run(inv, AWS_CASE_OPTS[c.id]).results.some((r) => r.checkId === c.id)) leaked.push(`${c.id} (${source})`);
    }
  assert.deepEqual(leaked, []);
});

test("AWS check metadata: shared categories, AWS docs, known sources, and every module file registered", () => {
  for (const c of AWS_CHECKS) {
    assert.match(c.id, /^(A[A-Z0-9]{2}|XP)-\d{3}$/, c.id);
    assert.ok((CATEGORIES as readonly string[]).includes(c.category), c.id);
    assert.ok(c.title && c.why && c.fix, c.id);
    assert.ok(!c.docs || providerOfUrl(c.docs) === (c.id.startsWith("XP-") ? providerOfUrl(c.docs) : "aws"), `${c.id} links AWS's docs`);
    for (const s of c.requires ?? []) assert.ok(s in AWS_SOURCES, `${c.id} requires a known source: ${s}`);
  }
  const dir = new URL("../src/providers/aws/checks/", import.meta.url);
  const files = readdirSync(dir).filter((f) => /^export default defineChecks\(/m.test(readFileSync(new URL(f, dir), "utf8")));
  assert.equal(files.length, AWS_MODULES.length, `modules on disk: ${files.join(", ")}`);
});

test("a bucket is public only when neither its own nor the account's block stops it", () => {
  const open = { name: "b", region: "eu-west-1", block: null, policyPublic: true, aclPublic: [] };
  const blocked = { blockPublicAcls: true, ignorePublicAcls: true, blockPublicPolicy: true, restrictPublicBuckets: true };
  assert.equal(by(run(awsInventory({ s3Block: null, buckets: [open] })), "AS3-002")[0].pass, false);
  assert.equal(by(run(awsInventory({ s3Block: blocked, buckets: [open] })), "AS3-002")[0].pass, true, "the account's block restricts a public policy");
  assert.equal(by(run(awsInventory({ s3Block: null, buckets: [{ ...open, block: blocked }] })), "AS3-002")[0].pass, true, "so does the bucket's own");
  const acl = { ...open, policyPublic: null, aclPublic: ["everyone"] };
  assert.match(
    run(awsInventory({ s3Block: null, buckets: [acl] })).findings.find((f) => f.checkId === "AS3-002")!.detail,
    /ACL that grants access to everyone/,
  );
  // A bucket whose settings couldn't be read is left out, not passed.
  const unread = { name: "b", region: "eu-west-1", block: undefined, policyPublic: undefined, aclPublic: undefined };
  assert.equal(by(run(awsInventory({ buckets: [unread] })), "AS3-002").length, 0);
});

test("an open admin port is judged by what the group is attached to: public, private, or nothing", () => {
  const rule = [{ protocol: "tcp", from: 22, to: 22, cidr: "0.0.0.0/0" }];
  const group = { id: "sg-web", name: "web", vpcId: "vpc-1", open: rule };
  const finding = (id: string) =>
    run(awsInventory({ regions: [region({ securityGroups: [{ ...group, id }] })] })).findings.find((f) => f.checkId === "ANW-001")!;
  // On the instance's interface, which has a public address.
  assert.equal(finding("sg-web").severity, "high");
  assert.match(finding("sg-web").detail, /reachable on 1 public address: web \(i-1\)/);
  assert.ok(finding("sg-web").evidence?.chain?.some((s) => s.label === "Reachable from the internet"));
  // On the database's interface, which has none.
  assert.equal(finding("sg-db").severity, "medium");
  assert.match(finding("sg-db").detail, /attached to 1 network interface, none with a public address/);
  // On nothing at all.
  assert.equal(finding("sg-unused").severity, "low");
  assert.match(finding("sg-unused").detail, /not attached to anything/);
  // An all-traffic rule is one finding (ANW-003), not three.
  const all = run(awsInventory({ regions: [region({ securityGroups: [{ ...group, open: [{ protocol: "-1", from: null, to: null, cidr: "::/0" }] }] })] }));
  assert.deepEqual([...new Set(all.findings.map((f) => f.checkId))], ["ANW-003"]);
});

test("a public address is a way in only when its subnet's network ACL and route table let the internet through", () => {
  const anyone = [{ protocol: "tcp", from: 22, to: 22, cidr: "0.0.0.0/0" }];
  const ssh = { id: "sg-web", name: "web", vpcId: "vpc-1", open: anyone, inbound: anyone };
  const office = "192.0.2.128/28";
  const deny = (protocol: string, cidr: string) => ({ action: "deny" as const, protocol, from: null, to: null, cidr });
  const allow = (protocol: string, cidr: string, from: number | null = null, to = from) => ({ action: "allow" as const, protocol, from, to, cidr });
  const base = region({ securityGroups: [ssh] });
  const at = (o: { inbound?: ReturnType<typeof allow>[]; outbound?: ReturnType<typeof allow>[]; route?: "internet" | "no" | "maybe" }) => {
    const r = {
      ...base,
      instances: base.instances!.map((i) => ({ ...i, subnetId: "subnet-1" })),
      interfaces: base.interfaces!.map((i) => ({ ...i, subnetId: "subnet-1" })),
      networkAcls: [
        {
          id: "acl-1",
          vpcId: "vpc-1",
          subnets: ["subnet-1"],
          inbound: [...(o.inbound ?? [allow("all", "0.0.0.0/0")]), deny("all", "0.0.0.0/0")],
          outbound: [...(o.outbound ?? [allow("all", "0.0.0.0/0")]), deny("all", "0.0.0.0/0")],
        },
      ],
      routeTables: [{ id: "rtb-1", vpcId: "vpc-1", main: true, subnets: [], routes: [{ cidr: "0.0.0.0/0", to: o.route ?? "internet" }] }],
    };
    return run(awsInventory({ regions: [r] })).findings.find((f) => f.checkId === "ANW-001")!;
  };

  const open = at({});
  assert.equal(open.severity, "high", "the ACL and the route let it through");
  assert.deepEqual(open.evidence?.admits, ["0.0.0.0/0"]);

  const officeOnly = at({ inbound: [allow("tcp", office, 22)] });
  assert.equal(officeOnly.severity, "medium", "one step lower: the ACL lets only the office in");
  assert.match(officeOnly.detail, /network ACL acl-1 lets only some addresses in on tcp 22/);
  assert.deepEqual(officeOnly.evidence?.admits, [office], "who it really lets in");

  const noRoute = at({ route: "no" });
  assert.equal(noRoute.severity, "medium");
  assert.match(noRoute.detail, /route table rtb-1 has no route to an internet gateway/);
  assert.ok(!noRoute.evidence?.admits?.includes("0.0.0.0/0"));

  const noReplies = at({ outbound: [allow("tcp", "0.0.0.0/0", 443)] });
  assert.equal(noReplies.severity, "medium", "replies can't leave: ACLs are stateless");
  assert.match(noReplies.detail, /doesn't let replies out on ports 1024-65535/);

  const someReplies = at({ outbound: [allow("tcp", "0.0.0.0/0", 32768, 65535)] });
  assert.equal(someReplies.severity, "high", "kept when Keelson can't tell which ports clients pick");
  assert.match(someReplies.detail, /Keelson can't tell whether replies get back: network ACL acl-1 lets replies out on only some of ports 1024-65535/);

  const firewall = at({ route: "maybe" });
  assert.equal(firewall.severity, "high", "a route through a firewall endpoint is kept, not passed");
  assert.ok(firewall.evidence?.chain?.some((c) => c.label === "Keelson can't tell"));
});

test("a public database whose subnets keep the internet out is one step lower, with the reason", () => {
  const db = { ...region().databases![0], public: true, subnets: ["subnet-1", "subnet-2"] };
  const open = { id: "sg-db", name: "db", vpcId: "vpc-1", open: [{ protocol: "tcp", from: 5432, to: 5432, cidr: "0.0.0.0/0" }] };
  const acl = (id: string, subnet: string, action: "allow" | "deny") => ({
    id,
    vpcId: "vpc-1",
    subnets: [subnet],
    inbound: [
      { action, protocol: "tcp", from: 5432, to: 5432, cidr: "0.0.0.0/0" },
      { action: "allow" as const, protocol: "all", from: null, to: null, cidr: "0.0.0.0/0" },
    ],
    outbound: [{ action: "allow" as const, protocol: "all", from: null, to: null, cidr: "0.0.0.0/0" }],
  });
  const judge = (second: "allow" | "deny") =>
    run(
      awsInventory({
        regions: [
          region({
            databases: [db],
            securityGroups: [open],
            networkAcls: [acl("acl-1", "subnet-1", "deny"), acl("acl-2", "subnet-2", second)],
            routeTables: [],
          }),
        ],
      }),
    ).findings.find((f) => f.checkId === "ADB-001")!;
  assert.equal(judge("allow").severity, "critical", "reached through the subnet whose ACL lets it in");
  const kept = judge("deny");
  assert.equal(kept.severity, "medium");
  assert.match(kept.detail, /its subnets keep the internet out: network ACL acl-1 denies tcp 5432; network ACL acl-2 denies tcp 5432/);
});

test("a public database behind a group that opens its port is critical, with the chain", () => {
  const db = { ...region().databases![0], public: true };
  const quiet = run(awsInventory({ regions: [region({ databases: [db] })] })).findings.find((f) => f.checkId === "ADB-001")!;
  assert.equal(quiet.severity, "medium", "a public address behind closed groups needs one more mistake");
  const open = { id: "sg-db", name: "db", vpcId: "vpc-1", open: [{ protocol: "tcp", from: 5432, to: 5432, cidr: "0.0.0.0/0" }] };
  const exposed = run(awsInventory({ regions: [region({ databases: [db], securityGroups: [open] })] })).findings.find((f) => f.checkId === "ADB-001")!;
  assert.equal(exposed.severity, "critical");
  assert.equal(exposed.evidence?.chain?.length, 2);
  // A read replica has no backups of its own.
  const replica = run(awsInventory({ regions: [region({ databases: [{ ...region().databases![0], backupDays: 0, replica: true }] })] }));
  assert.equal(by(replica, "ADB-003").length, 0);
});

test("per-region settings are judged only where something runs", () => {
  const idle = region({ instances: [], databases: [], loadBalancers: [], functions: [], guardDuty: false, ebsEncryptionByDefault: false });
  const r = run(awsInventory({ regions: [idle] }));
  for (const id of ["AMO-001", "AMO-002", "AEC-002"]) assert.equal(by(r, id).length, 0, id);
});

test("an administrator without keys passes, and one with a key is reported with how they are an administrator", () => {
  assert.equal(by(run(), "AID-008")[0].pass, true);
  const f = run(AWS_CASES["AID-008"]()).findings.find((x) => x.checkId === "AID-008")!;
  assert.match(f.detail, /through the AdministratorAccess policy, with 1 active access key/);
  // The password policy only matters when someone has a console password.
  const noConsole = awsInventory({ passwordPolicy: null, users: [awsInventory().users![1]] });
  assert.equal(by(run(noConsole), "AID-007").length, 0);
});

test("policy documents: full administrator access and who may assume a role", () => {
  assert.ok(grantsEverything([{ Effect: "Allow", Action: "*", Resource: "*" }]));
  assert.ok(grantsEverything([{ Effect: "Allow", Action: ["s3:Get*", "*"], Resource: ["*"] }]));
  assert.ok(!grantsEverything([{ Effect: "Allow", Action: "s3:*", Resource: "*" }]));
  assert.ok(!grantsEverything([{ Effect: "Deny", Action: "*", Resource: "*" }]));
  assert.ok(!grantsEverything([{ Effect: "Allow", Action: "*", Resource: "*", Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } } }]));
  assert.deepEqual(trustOf([{ Effect: "Allow", Principal: "*" }]), [{ principal: "*", kind: "anyone", conditional: false }]);
  assert.deepEqual(
    trustOf([{ Effect: "Allow", Principal: { AWS: ["arn:aws:iam::111122223333:root", "*"] }, Condition: { StringEquals: { "sts:ExternalId": "x" } } }]),
    [
      { principal: "arn:aws:iam::111122223333:root", kind: "account", conditional: true },
      { principal: "*", kind: "anyone", conditional: true },
    ],
  );
  // A wildcard with a condition (an external ID, an organization) isn't "anyone".
  const guarded = awsInventory({ roles: [role({ name: "r", trust: [{ principal: "*", kind: "anyone", conditional: true }] })] });
  assert.equal(by(run(guarded), "AID-009")[0].pass, true);
});

test("Route 53 records are compared with this account's endpoints and the entity's other AWS accounts", () => {
  const dangling = AWS_CASES["ADN-001"]();
  assert.equal(by(run(dangling), "ADN-001")[0].pass, false);
  const sibling = { related: { awsEndpoints: [{ kind: "cloudfront" as const, name: "d9gone.cloudfront.net" }] } };
  assert.equal(by(run(dangling, sibling), "ADN-001")[0].pass, true, "another AWS account in the entity has it");
  // An alias to S3's website endpoint names the bucket by the record's own name.
  const site = (buckets: string[]) =>
    awsInventory({
      buckets: buckets.map((name) => ({ name, region: "eu-west-1", block: null, policyPublic: null, aclPublic: [] })),
      s3Block: { blockPublicAcls: true, ignorePublicAcls: true, blockPublicPolicy: true, restrictPublicBuckets: true },
      hostedZones: [
        {
          id: "Z1",
          name: "example.com",
          private: false,
          records: [{ name: "static.example.com", type: "A", targets: ["s3-website-eu-west-1.amazonaws.com"], alias: true }],
        },
      ],
    });
  assert.equal(by(run(site(["static.example.com"])), "ADN-001")[0].pass, true);
  assert.equal(by(run(site([])), "ADN-001")[0].pass, false);
  // A load balancer in a region that refused the scan can't be judged, and incomplete endpoints aren't shared.
  const lb = awsInventory({
    skippedRegions: ["ap-south-1"],
    hostedZones: [
      {
        id: "Z1",
        name: "example.com",
        private: false,
        records: [{ name: "api.example.com", type: "A", targets: ["x-1.ap-south-1.elb.amazonaws.com"], alias: true }],
      },
    ],
  });
  assert.equal(by(run(lb), "ADN-001").length, 0);
  assert.deepEqual(
    awsLinks(lb),
    {
      awsAccounts: ["111122223333"],
      awsReleased: [],
      // Route 53 is global, so a region that couldn't be read doesn't make its records incomplete.
      route53Zones: ["example.com"],
      route53Dns: [{ host: "api.example.com", zone: "example.com", type: "ALIAS", target: "x-1.ap-south-1.elb.amazonaws.com", proxied: false }],
      // What is known from inside is per instance: an instance in a region that wasn't read is unknown, never clean.
      awsHostVulns: hostVulnLinks(lb),
    },
    "only the account's ID, its DNS and what is known inside its instances are shared when a region couldn't be read",
  );
  assert.equal(awsLinks(awsInventory({ hostedZones: null })).route53Dns, undefined, "DNS that couldn't be read isn't shared as empty");
  assert.equal(ownEndpoints(awsInventory({ distributions: null })), null);
  // XP-005 is skipped, not passed, when the entity has no scanned Vercel account.
  assert.equal(by(run(AWS_CASES["XP-005"]()), "XP-005").length, 0);
});

test("AWS endpoints are recognised by name", () => {
  assert.deepEqual(awsEndpointOf("d111111abcdef8.cloudfront.net."), { kind: "cloudfront", name: "d111111abcdef8.cloudfront.net" });
  assert.deepEqual(awsEndpointOf("dualstack.my-lb-1.eu-west-1.elb.amazonaws.com"), { kind: "elb", name: "my-lb-1.eu-west-1.elb.amazonaws.com" });
  assert.deepEqual(
    awsEndpointOf("my-nlb-0123456789abcdef.elb.ap-south-1.amazonaws.com"),
    { kind: "elb", name: "my-nlb-0123456789abcdef.elb.ap-south-1.amazonaws.com" },
    "a network load balancer's name puts the region after elb",
  );
  assert.deepEqual(awsEndpointOf("my.bucket.s3-website-eu-west-1.amazonaws.com"), { kind: "s3", name: "my.bucket" });
  assert.deepEqual(awsEndpointOf("assets.s3.eu-west-1.amazonaws.com"), { kind: "s3", name: "assets" });
  assert.deepEqual(awsEndpointOf("assets.s3.amazonaws.com"), { kind: "s3", name: "assets" });
  for (const other of ["cname.vercel-dns.com", "ec2-203-0-113-9.compute-1.amazonaws.com", "example.com"]) assert.equal(awsEndpointOf(other), null, other);
});

test("deprecated Lambda runtimes are flagged and current ones aren't", () => {
  for (const r of [
    "nodejs",
    "nodejs8.10",
    "nodejs16.x",
    "nodejs18.x",
    "python2.7",
    "python3.8",
    "ruby2.7",
    "java8",
    "go1.x",
    "dotnetcore3.1",
    "dotnet6",
    "provided",
  ])
    assert.ok(DEPRECATED_RUNTIMES.test(r), r);
  for (const r of ["nodejs22.x", "python3.12", "python3.13", "java21", "java8.al2", "provided.al2023", "dotnet8", "ruby3.3"])
    assert.ok(!DEPRECATED_RUNTIMES.test(r), r);
});

test("an internet-facing instance with an administrator's role is critical while IMDSv1 is allowed", () => {
  const exposed = (extra: object) =>
    awsInventory({ roles: [role({ admin: true })], regions: [region({ instances: [{ ...region().instances![0], ...extra }] })] });
  const v2 = run(exposed({})).findings.find((f) => f.checkId === "AEC-007")!;
  assert.equal(v2.severity, "high");
  assert.equal(v2.evidence?.chain?.length, 4);
  assert.equal(run(exposed({ imdsV2: false })).findings.find((f) => f.checkId === "AEC-007")!.severity, "critical");
  // Not reachable, or no role: nothing to report, pass or fail.
  assert.equal(by(run(exposed({ publicIp: null })), "AEC-007").length, 0);
  assert.equal(by(run(exposed({ profile: null })), "AEC-007").length, 0);
  // A least-privilege role on a reachable instance passes.
  assert.equal(by(run(), "AEC-007")[0].pass, true);
});

test("the people and functions that hold administrator access raise their findings", () => {
  const noMfa = awsInventory({ users: [{ ...awsInventory().users![0], mfa: false }] });
  const admin = run(noMfa).findings.find((f) => f.checkId === "AID-003")!;
  assert.equal(admin.severity, "critical", "dana is an administrator");
  assert.match(admin.detail, /Administrator through the group Admins/);
  assert.equal(run({ ...noMfa, admins: [] }).findings.find((f) => f.checkId === "AID-003")!.severity, "high");
  const fn = (admin: boolean) =>
    awsInventory({
      roles: [role({ admin })],
      regions: [region({ functions: [{ name: "fn", runtime: "nodejs22.x", role: "app", urls: [{ authType: "NONE" }] }] })],
    });
  assert.equal(run(fn(true)).findings.find((f) => f.checkId === "AEC-006")!.severity, "high");
  assert.equal(run(fn(false)).findings.find((f) => f.checkId === "AEC-006")!.severity, "medium");
});

test("a role is only an outside trust when the account isn't in the entity and nothing conditions it", () => {
  const vendor = AWS_CASES["AID-011"]();
  assert.match(
    run(vendor).findings.find((f) => f.checkId === "AID-011")!.detail,
    /999988887777 can assume it without a condition.*Not used in the last 400 days/,
  );
  // The same account, once it is one of the entity's own.
  assert.equal(by(run(vendor, { related: { awsAccounts: ["999988887777"] } }), "AID-011")[0].pass, true);
  // With an external ID.
  const conditioned = awsInventory({ roles: [role({ trust: [{ principal: "999988887777", kind: "account", conditional: true }] })] });
  assert.equal(by(run(conditioned), "AID-011")[0].pass, true);
  // While another AWS account in the entity hasn't been scanned, nobody can say who is outside it.
  assert.equal(by(run(vendor, { related: { unknown: ["awsAccounts"] } }), "AID-011").length, 0);
  assert.equal(accountOf("arn:aws:iam::111122223333:role/x"), "111122223333");
  assert.equal(accountOf("111122223333"), "111122223333");
  assert.equal(accountOf("ec2.amazonaws.com"), null);
});

test("a Cloudflare-proxied hostname's origin must refuse everyone else", () => {
  const lbDns = region().loadBalancers![0].dnsName;
  const viaLb = { related: { toAws: [{ host: "shop.example.com", zone: "example.com", target: lbDns, kind: "elb" as const, name: lbDns, proxied: true }] } };
  const open = run(awsInventory(), viaLb).findings.find((f) => f.checkId === "XP-006")!;
  assert.equal(open.resource, "alb");
  assert.match(open.detail, /shop.example.com is proxied through Cloudflare to this load balancer/);
  // Locked to Cloudflare (no rule for the whole internet): passes.
  const locked = awsInventory({ regions: [region({ securityGroups: [{ id: "sg-web", name: "web", vpcId: "vpc-1", open: [] }] })] });
  assert.equal(by(run(locked, viaLb), "XP-006")[0].pass, true);
  // By address: a proxied A record to the instance.
  const viaIp = { related: { dnsAddresses: [{ host: "api.example.com", zone: "example.com", ip: "198.51.100.9", proxied: true }] } };
  assert.equal(run(awsInventory(), viaIp).findings.find((f) => f.checkId === "XP-006")!.resource, "web (i-1)");
  // A record that isn't proxied isn't behind Cloudflare, and without Cloudflare in the entity nothing is judged.
  const grey = { related: { dnsAddresses: [{ host: "api.example.com", zone: "example.com", ip: "198.51.100.9", proxied: false }] } };
  assert.equal(by(run(awsInventory(), grey), "XP-006").length, 0);
  assert.equal(by(run(), "XP-006").length, 0);
});

test("an address is dangling when Keelson saw it leave the entity, and only noted when nobody here ever held it", () => {
  const released = AWS_CASES["ADN-002"]();
  const f = run(released).findings.find((x) => x.checkId === "ADN-002")!;
  assert.equal(f.severity, "high");
  assert.match(f.detail, /left this entity's AWS accounts on 2026-05-20/);
  assert.equal(by(run(released), "ADN-003").length, 0, "a released address is one finding, not two");
  assert.equal(by(run(released, { related: { awsAddresses: ["198.51.100.77"] } }), "ADN-002")[0].pass, true, "another AWS account in the entity holds it now");
  assert.equal(by(run(released, { related: { unknown: ["awsAddresses"] } }), "ADN-002").length, 0, "an unscanned sibling could hold it");
  // Another account in the entity saw it leave.
  const sibling = { related: { awsReleased: [{ ip: "198.51.100.77", at: "2026-05-01T00:00:00.000Z" }] } };
  assert.equal(by(run(AWS_CASES["ADN-003"](), sibling), "ADN-002")[0].pass, false);

  // Never held here: low, and worded as a question rather than a takeover.
  const outside = run(AWS_CASES["ADN-003"]()).findings.find((x) => x.checkId === "ADN-003")!;
  assert.equal(outside.severity, "low");
  assert.equal(by(run(AWS_CASES["ADN-003"]()), "ADN-002").length, 0, "nothing is known about it, so the released check says nothing");
  // An address outside AWS's range isn't AWS's to give away.
  assert.equal(by(run({ ...AWS_CASES["ADN-003"](), ec2Prefixes: toPrefixes(["192.0.2.0/24"]) }), "ADN-003").length, 0);
  assert.equal(by(run(), "ADN-002")[0].pass, true, "the fixture's own instance address");

  // The history itself: what was held and isn't now was released; it is forgotten when held again or after six months.
  const day = 86_400_000;
  const t0 = Date.parse("2026-06-01T00:00:00Z");
  const first = addressHistory(null, ["a", "b"], t0);
  assert.deepEqual(first, { held: ["a", "b"], released: [] });
  const second = addressHistory(first, ["a"], t0 + day);
  assert.deepEqual(second.released, [{ ip: "b", at: new Date(t0 + day).toISOString() }]);
  assert.deepEqual(addressHistory(second, null, t0 + 2 * day), second, "a scan that couldn't read every region changes nothing");
  assert.deepEqual(addressHistory(second, ["a", "b"], t0 + 3 * day).released, [], "held again");
  assert.deepEqual(addressHistory(second, ["a"], t0 + 200 * day).released, [], "forgotten after six months");
  assert.equal(addressHistory(second, ["a"], t0 + 9 * day).released[0].at, second.released[0].at, "the first date is kept");

  // A missing bucket or CloudFront alias can be claimed; a load balancer's name can't.
  const lbRecord = awsInventory({
    hostedZones: [
      {
        id: "Z1",
        name: "example.com",
        private: false,
        records: [{ name: "x.example.com", type: "CNAME", targets: ["gone-1.eu-west-1.elb.amazonaws.com"], alias: false }],
      },
    ],
  });
  const lb = run(lbRecord).findings.find((x) => x.checkId === "ADN-001")!;
  assert.equal(lb.severity, "low");
  assert.match(lb.detail, /can't be reused, so this isn't a takeover/);
  assert.equal(run(AWS_CASES["ADN-001"]()).findings.find((x) => x.checkId === "ADN-001")!.severity, "high");
  // An API Gateway domain's distribution isn't in the account's list, but it is the account's.
  const gw = awsInventory({
    regions: [region({ apiDomains: ["d5gw.cloudfront.net"] })],
    hostedZones: [
      { id: "Z1", name: "example.com", private: false, records: [{ name: "api.example.com", type: "CNAME", targets: ["d5gw.cloudfront.net"], alias: false }] },
    ],
  });
  assert.equal(by(run(gw), "ADN-001")[0].pass, true);
});

test("a public bucket that CloudFront serves is reported with the way to make it private", () => {
  const b = { name: "site", region: "eu-west-1", block: null, policyPublic: true, aclPublic: [] };
  const dist = {
    ...awsInventory().distributions![0],
    origins: [{ domain: "site.s3.eu-west-1.amazonaws.com", protocolPolicy: null, s3: true, restricted: false }],
  };
  const f = run(awsInventory({ s3Block: null, buckets: [b], distributions: [dist] })).findings.find((x) => x.checkId === "AS3-002")!;
  assert.equal(f.severity, "high");
  assert.match(f.detail, /CloudFront distribution www.example.com serves it/);
  // A distribution with only S3 origins isn't asked for a web ACL.
  assert.equal(by(run(awsInventory({ distributions: [{ ...dist, waf: false }] })), "AED-003").length, 0);
});

test("address ranges and start-up scripts", () => {
  const p = toPrefixes(["198.51.100.0/24", "203.0.113.128/25", "10.0.0.0/8"]);
  for (const ip of ["198.51.100.0", "198.51.100.255", "203.0.113.200", "10.200.3.4"]) assert.ok(inPrefixes(ip, p), ip);
  for (const ip of ["198.51.101.0", "203.0.113.5", "11.0.0.1", "not-an-ip", "::1"]) assert.ok(!inPrefixes(ip, p), ip);
  const b64 = (s: string) => Buffer.from(s).toString("base64");
  assert.equal(secretInUserData(b64("#!/bin/bash\nexport AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n")), "an AWS access key");
  assert.equal(secretInUserData(b64("-----BEGIN RSA PRIVATE KEY-----\nabc")), "a private key");
  assert.equal(secretInUserData(b64("#!/bin/bash\naws s3 cp s3://bucket/app . && TOKEN=$(aws ssm get-parameter --name t)\n")), null);
  assert.equal(secretInUserData(null), null);
});

test("roles GitHub Actions can assume are judged by the subjects their trust policy allows", () => {
  const provider = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com";
  // Only the sub condition is kept, lowercase; the audience and negated operators don't narrow who gets in.
  assert.deepEqual(
    trustOf([
      {
        Effect: "Allow",
        Principal: { Federated: provider },
        Condition: {
          StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
          StringLike: { "token.actions.githubusercontent.com:sub": ["repo:Example/App:ref:refs/heads/main", "repo:example/site:*"] },
          StringNotLike: { "token.actions.githubusercontent.com:sub": "repo:example/legacy:*" },
        },
      },
    ]),
    [{ principal: provider, kind: "federated", conditional: true, github: ["repo:example/app:ref:refs/heads/main", "repo:example/site:*"] }],
  );
  assert.deepEqual(trustOf([{ Effect: "Allow", Principal: { Federated: provider } }])[0].github, [], "no condition: any repository");

  const roleWith = (github: string[], admin = false) =>
    awsInventory({ roles: [role({ name: "deploy", admin, trust: [{ principal: provider, kind: "federated", conditional: true, github }], profiles: [] })] });
  const entity = (reviewed: boolean) => ({
    related: { githubOrgs: ["example"], githubRepos: [{ repo: "example/app", defaultBranch: "main", reviewed }] },
  });
  const verdict = (github: string[], o: object, id: string) => by(run(roleWith(github), o), id).map((r) => r.pass);

  assert.deepEqual(verdict(["repo:*"], {}, "AID-012"), [false], "any owner");
  assert.deepEqual(verdict(["repo:example/app:*"], {}, "AID-012"), [true]);
  assert.deepEqual(verdict(["repo:example/app:ref:refs/heads/main"], entity(true), "XP-011"), [true], "only the reviewed default branch");
  assert.deepEqual(verdict(["repo:example/app:ref:refs/heads/main"], entity(false), "XP-011"), [false], "a default branch anyone with write can push to");
  assert.deepEqual(verdict(["repo:example/*"], entity(true), "XP-011"), [false], "any branch, however the default one is protected");
  assert.deepEqual(verdict(["repo:example/app:pull_request"], entity(true), "XP-011"), [false]);
  assert.deepEqual(verdict(["repo:example/app:environment:production"], entity(false), "XP-011"), [], "an environment isn't judged without its rules");
  assert.deepEqual(verdict(["repo:example/app:*"], {}, "XP-011"), [], "skipped without a GitHub organization in the entity");
  assert.deepEqual(verdict(["repo:example/app:*", "repo:vendor/tool:*"], entity(true), "XP-010"), [false]);
  assert.equal(by(run(roleWith(["repo:example/*"], true), entity(true)), "XP-011")[0].severity, "critical", "an administrator role");

  // XP-052: the entity's jobs that outsiders can start, against the subjects the role trusts.
  const jobs = (extra: Partial<typeof OIDC_JOB> = {}) => ({ related: { ...entity(true).related, githubOidcJobs: [{ ...OIDC_JOB, ...extra }] } });
  assert.deepEqual(verdict(["repo:example/app:ref:refs/heads/main"], entity(true), "XP-052"), [], "skipped while the workflows aren't known");
  assert.deepEqual(verdict(["repo:example/app:ref:refs/heads/main"], jobs(), "XP-052"), [false]);
  assert.deepEqual(verdict(["repo:example/app:environment:production"], jobs({ assumes: [] }), "XP-052"), [true], "the job's token doesn't carry that subject");
  // The job names this role, which trusts another subject of the repository: GitHub's subject may not be the one Keelson reads.
  assert.deepEqual(verdict(["repo:example/app:environment:production"], jobs(), "XP-052"), [false]);
  assert.deepEqual(
    verdict(["repo:example/app:environment:production"], jobs({ assumes: [{ cloud: "aws", id: "arn:aws:iam::999988887777:role/deploy" }] }), "XP-052"),
    [true],
    "another account's role",
  );
  assert.equal(by(run(roleWith(["repo:example/*"]), jobs()), "XP-052")[0].severity, "critical");
  assert.equal(by(run(roleWith(["repo:example/*"]), jobs({ gated: true })), "XP-052")[0].severity, "high", "only after a label or an environment's approval");
  assert.equal(by(run(roleWith(["repo:example/*"]), jobs({ public: false })), "XP-052")[0].severity, "high", "a private repository");
  assert.deepEqual(
    by(run(roleWith(["repo:example/*"]), jobs({ repo: "example/other", subjects: ["repo:example/other:pull_request"] })), "XP-052").map((r) => r.pass),
    [false],
  );
  assert.deepEqual(
    verdict(["repo:example/app:ref:refs/heads/main"], jobs({ repo: "example/other", subjects: ["repo:example/other:pull_request"], assumes: [] }), "XP-052"),
    [true],
  );
});

test("vulnerabilities inside an instance are rated by how the internet reaches it, and only what was read is judged", () => {
  const kev = hostVuln({ severity: "critical", kev: true });
  const high = hostVuln({ id: "CVE-2026-0002", severity: "high" });
  const critical = hostVuln({ id: "CVE-2026-0003", severity: "critical" });
  const judged = (inv: ReturnType<typeof awsInventory>, id: string) =>
    by(run(inv), id).map((r) => `${r.pass ? "pass" : r.severity}${r.confidence ? ` ${r.confidence}` : ""}`);
  const internet = (vulns: (typeof kev)[]) => awsInventory({ hosts: [host({ vulns })] });
  // The fixture's instance has a public address that sg-web opens on 443.
  assert.deepEqual(judged(internet([kev]), "AEC-016"), ["critical"]);
  assert.deepEqual(judged(internet([high]), "AEC-017"), ["medium"], "high vulnerabilities alone");
  assert.deepEqual(judged(internet([critical, high]), "AEC-017"), ["high"]);
  // Without the open group, and with no load balancer forwarding to it, it is inside the network: one step lower.
  const inside = (vulns: (typeof kev)[]) =>
    awsInventory({ regions: [region({ securityGroups: [{ id: "sg-web", name: "sg-web", vpcId: "vpc-1", open: [] }] })], hosts: [host({ vulns })] });
  assert.deepEqual(judged(inside([kev]), "AEC-016"), ["high"]);
  assert.deepEqual(judged(inside([critical]), "AEC-017"), ["medium"]);
  // An internet-facing load balancer whose rule forwards to a target group the instance is in reaches it too.
  const behind = inside([kev]);
  const r = behind.regions[0];
  const lb = r.loadBalancers![0];
  r.targetGroups = [{ arn: "tg-1", name: "web", protocol: "HTTPS", port: 443, type: "instance", targets: [{ id: "i-1", port: 443, health: "healthy" }] }];
  r.loadBalancers = [
    {
      ...lb,
      internetFacing: true,
      listeners: [
        {
          port: 443,
          protocol: "HTTPS",
          sslPolicy: null,
          redirects: false,
          rules: [{ priority: "default", hosts: [], paths: [], conditions: [], action: "forward", authenticates: false, detail: null, targetGroups: ["tg-1"] }],
        },
      ],
    },
  ];
  assert.deepEqual(judged(behind, "AEC-016"), ["critical"]);
  assert.match(by(run(behind), "AEC-016")[0].detail, new RegExp(`load balancer ${lb.name}`));
  // Grype's matches of a package list are "likely"; a fix that isn't out yet isn't counted.
  assert.deepEqual(judged(awsInventory({ hosts: [host({ via: "inventory", vulns: [high] })] }), "AEC-017"), ["medium likely"]);
  assert.deepEqual(judged(internet([hostVuln({ severity: "critical", fixedIn: null })]), "AEC-017"), ["pass"]);
  // A view read in part can fail, never pass; an instance whose inside wasn't read isn't judged at all.
  assert.deepEqual(judged(awsInventory({ hosts: [host({ truncated: true })] }), "AEC-016"), []);
  assert.deepEqual(judged(awsInventory({ hosts: [host({ truncated: true, vulns: [kev] })] }), "AEC-016"), ["critical"]);
  assert.deepEqual(judged(awsInventory({ hosts: [] }), "AEC-016"), []);
  assert.deepEqual(judged(awsInventory({ hosts: undefined }), "AEC-017"), []);
});

test("an instance's packages are handed to Grype the way its distribution names them", () => {
  assert.deepEqual(distroOf("Ubuntu", "22.04"), { id: "ubuntu", versionID: "22.04", family: "deb", namespace: "ubuntu" });
  assert.deepEqual(distroOf("Amazon Linux", "2023"), { id: "amzn", versionID: "2023", family: "rpm", namespace: "amazon" });
  assert.equal(distroOf("CentOS Linux", "7.9.2009")?.versionID, "7");
  assert.equal(distroOf("Microsoft Windows Server 2022 Datacenter", "10.0.20348"), null);
  assert.equal(fullVersion({ Version: "8.7p1", Release: "38.amzn2023.0.4", Epoch: "" }), "8.7p1-38.amzn2023.0.4");
  assert.equal(fullVersion({ Version: "1.0.2k", Release: "24.amzn2.0.4", Epoch: "1" }), "1:1.0.2k-24.amzn2.0.4");
  assert.equal(fullVersion({ Version: "1:8.9p1-3ubuntu0.6" }), "1:8.9p1-3ubuntu0.6");
  const ubuntu = distroOf("Ubuntu", "22.04")!;
  // A network service's package names its source package, which Ubuntu's security data is keyed by.
  const ssh = artifactOf({ name: "openssh-server", version: "1:8.9p1-3ubuntu0.6", arch: "amd64" }, ubuntu);
  assert.equal(ssh.type, "deb");
  assert.equal(ssh.metadata.source, "openssh");
  assert.equal(ssh.purl, "pkg:deb/ubuntu/openssh-server@1%3A8.9p1-3ubuntu0.6?arch=amd64&distro=ubuntu-22.04");
  const amzn = artifactOf({ name: "httpd", version: "2.4.58-1.amzn2023", arch: "x86_64" }, distroOf("Amazon Linux", "2023")!);
  assert.deepEqual(
    [amzn.type, amzn.metadata.version, amzn.metadata.release, amzn.metadata.sourceRpm],
    ["rpm", "2.4.58", "1.amzn2023", "httpd-2.4.58-1.amzn2023.src.rpm"],
  );
});

describe("AWS's own detectors", () => {
  const analyzer = (findings: AwsAccessFinding[], complete = true) => ({
    analyzers: [{ name: "account", kind: "external" as const, organization: false, complete }],
    findings,
  });
  const publicBucket = { name: "b", region: "eu-west-1", block: null, policyPublic: true, aclPublic: [] };

  test("a detector that reports what a check of Keelson's found is shown on that finding, not listed again", () => {
    const inv = awsInventory({
      s3Block: null,
      buckets: [publicBucket],
      regions: [
        region({
          accessAnalysis: analyzer([
            { analyzer: "account", kind: "external", resourceType: "AWS::S3::Bucket", resource: "b", public: true, conditioned: false, actions: [] },
          ]),
          threats: [
            {
              type: "Policy:S3/BucketAnonymousAccessGranted",
              severity: 7,
              title: "Amazon S3 Public Anonymous Access was granted for the S3 bucket b",
              kind: "S3Bucket",
              resource: "b",
              count: 1,
              firstSeen: null,
              lastSeen: null,
            },
          ],
        }),
      ],
    });
    const out = run(inv);
    const bucket = out.findings.find((f) => f.checkId === "AS3-002")!;
    assert.deepEqual(bucket.alsoReported, [
      { by: "guardduty", what: "Policy:S3/BucketAnonymousAccessGranted" },
      { by: "access_analyzer", what: "public access" },
    ]);
    assert.equal(bucket.evidence?.notReported, undefined, "an analyzer that reports it isn't silent about it");
    assert.deepEqual(
      out.findings.filter((f) => f.source !== "custom"),
      [],
      "neither detector's finding is listed again",
    );
    assert.equal(out.securityCenter.corroborated, 1);
    assert.equal(out.securityCenter.total, 2);
  });

  test("an analyzer that read the region and says nothing about what Keelson calls public is noted, and the finding stays", () => {
    const key = { ...region().keys![0], publicPolicy: true };
    const silent = run(withRegion({ keys: [key], accessAnalysis: analyzer([]) }));
    const f = silent.findings.find((x) => x.checkId === "ASC-004")!;
    assert.equal(f.pass, false);
    assert.deepEqual(f.evidence?.notReported, [{ by: "access_analyzer", where: "the analyzer account in eu-west-1" }]);
    const partly = run(withRegion({ keys: [key], accessAnalysis: analyzer([], false) }));
    assert.equal(partly.findings.find((x) => x.checkId === "ASC-004")!.evidence?.notReported, undefined, "an analyzer not read in full says nothing");
    assert.equal(run(withRegion({ keys: [key] })).findings.find((x) => x.checkId === "ASC-004")!.evidence?.notReported, undefined);
  });

  test("detectors' findings are listed with their own title and severity, and never scored", () => {
    const quiet = run(awsInventory());
    const loud = run(AWS_CASES["AMO-008"]());
    const threat = loud.findings.find((f) => f.checkId === "AMO-008")!;
    assert.equal(threat.source, "guardduty");
    assert.equal(threat.title, "EC2 instance i-0abc is communicating with a disallowed IP address");
    assert.equal(threat.severity, "high");
    assert.equal(threat.resource, "i-0abc (UnauthorizedAccess:EC2/MaliciousIPCaller.Custom)");
    assert.deepEqual(loud.categories, quiet.categories, "a detector's finding doesn't move the score");
    assert.equal(
      loud.results.some((r) => r.checkId === "AMO-008"),
      false,
    );
    const role = run(AWS_CASES["AID-018"]()).findings.find((f) => f.checkId === "AID-018")!;
    assert.equal(role.source, "access_analyzer");
    assert.equal(role.zone, "Global");
  });

  test("unused keys and passwords only confirm Keelson's own checks, and access within the entity isn't outside", () => {
    const unusedKey = (inv: AwsInventory) => {
      inv.regions[0].accessAnalysis = {
        analyzers: [{ name: "unused", kind: "unused", organization: false, complete: true }],
        findings: [{ analyzer: "unused", kind: "unusedKey", resourceType: "AWS::IAM::User", resource: inv.users?.[0]?.name ?? "deploy" }],
      };
      return inv;
    };
    const idle = run(unusedKey(AWS_CASES["AID-005"]()));
    assert.deepEqual(idle.findings.find((f) => f.checkId === "AID-005")!.alsoReported, [{ by: "access_analyzer", what: "unused access key" }]);
    assert.deepEqual(
      run(unusedKey(awsInventory())).findings.filter((f) => f.source !== "custom"),
      [],
      "the analyzer's own threshold isn't Keelson's: alone it lists nothing",
    );
    const sibling = withRegion({
      accessAnalysis: analyzer([
        { analyzer: "account", kind: "external", resourceType: "AWS::IAM::Role", resource: "audit", accounts: ["444455556666"], conditioned: false },
      ]),
    });
    assert.deepEqual(by2(run(sibling, { related: { awsAccounts: ["444455556666"] } }), "AID-017"), []);
    assert.deepEqual(
      by2(run(sibling, { related: { awsAccounts: [] } }), "AID-017").map((f) => [f.zone, f.resource, f.severity]),
      [["Global", "audit", "medium"]],
    );
  });
});

const by2 = (r: ReturnType<typeof run>, id: string) => r.findings.filter((x) => x.checkId === id);
const withRegion = (extra: Parameters<typeof region>[0]) => awsInventory({ regions: [region(extra)] });

test("databases in one Availability Zone are one finding per region, with clusters judged by their instances' zones", () => {
  const db = region().databases![0];
  const judge = (databases: (typeof db)[]) => by(run(awsInventory({ regions: [region({ databases })] })), "ADB-015");
  const member = (id: string, zone: string | null) => ({ ...db, id, cluster: "shop", engine: "aurora-postgresql", multiAz: false, zone });
  assert.equal(judge([db])[0].pass, true);
  assert.equal(judge([member("a", "eu-west-1a"), member("b", "eu-west-1b")])[0].pass, true, "an Aurora cluster across two zones");
  const mixed = judge([{ ...db, id: "one", multiAz: false }, { ...db, id: "two", multiAz: false }, db, member("a", "eu-west-1a")]);
  assert.equal(mixed.length, 1, "one finding for the region");
  assert.equal(mixed[0].detail, "In one Availability Zone: one, two, shop (a cluster with one instance)");
  assert.match(judge([member("a", "eu-west-1a"), member("b", "eu-west-1a")])[0].detail!, /shop \(a cluster with every instance in eu-west-1a\)/);
  // Nothing to say: only a replica, RDS Custom, no databases, or what AWS didn't say.
  assert.equal(judge([]).length, 0);
  assert.equal(judge([{ ...db, replica: true, multiAz: false }]).length, 0);
  assert.equal(judge([{ ...db, engine: "custom-oracle-ee", multiAz: false }]).length, 0);
  assert.equal(judge([db, { ...db, id: "unknown", multiAz: null }]).length, 0, "a database AWS said nothing about never passes");
  assert.equal(judge([member("a", "eu-west-1a"), member("b", null)]).length, 0);
});

test("a Bedrock agent passes with its own guardrail or one enforced for every model, and isn't judged when that is unknown", () => {
  const judge = (guardrail: boolean | null, enforced: "all" | "some" | "none" | null) =>
    by(
      run(
        awsInventory({
          regions: [region({ bedrock: { uses: ["1 agent"], logging: true, agents: [{ id: "A", name: "bot", guardrail }] }, guardrails: { enforced } })],
        }),
      ),
      "AAI-002",
    ).map((r) => r.pass);
  assert.deepEqual(judge(true, "none"), [true]);
  assert.deepEqual(judge(true, null), [true]);
  assert.deepEqual(judge(false, "all"), [true]);
  assert.deepEqual(judge(null, "all"), [true]);
  assert.deepEqual(judge(false, "none"), [false]);
  assert.deepEqual(judge(null, "none"), []);
  assert.deepEqual(judge(false, "some"), []);
  assert.deepEqual(judge(false, null), []);
  // Logging is judged only where something is set up.
  const idle = run(awsInventory({ regions: [region({ bedrock: { uses: [], logging: null, agents: [] } })] }));
  assert.equal(by(idle, "AAI-001").length, 0);
});

test("a lifecycle rule counts against a trail only when it deletes that trail's logs", () => {
  const now = Date.parse("2026-06-01T00:00:00Z");
  const rule = (inner: string, status = "Enabled") => `<Rule>${inner}<Status>${status}</Status></Rule>`;
  const expiry = (rules: string, trail: { prefix?: string | null; organization?: boolean } = {}) =>
    expiryOf(parseXml(`<LifecycleConfiguration>${rules}</LifecycleConfiguration>`), { prefix: null, organization: false, ...trail }, "111122223333", now);
  const days = (n: number) => `<Expiration><Days>${n}</Days></Expiration>`;
  assert.deepEqual(expiry(rule(`<Filter></Filter>${days(90)}`)), { days: 90, date: null }, "the whole bucket");
  assert.deepEqual(expiry(rule(`<Prefix></Prefix>${days(400)}`) + rule(`<Filter><Prefix>AWSLogs/</Prefix></Filter>${days(30)}`)), { days: 30, date: null });
  assert.deepEqual(expiry(rule(`<Filter><Prefix>AWSLogs/111122223333/CloudTrail/eu-west-1/</Prefix></Filter>${days(30)}`)), { days: 30, date: null });
  assert.deepEqual(expiry(rule(`<Filter><Prefix>audit/</Prefix></Filter>${days(30)}`), { prefix: "audit" }), { days: 30, date: null });
  for (const [what, rules] of Object.entries({
    disabled: rule(days(30), "Disabled"),
    "another prefix": rule(`<Filter><Prefix>tmp/</Prefix></Filter>${days(30)}`),
    "digests only": rule(`<Filter><Prefix>AWSLogs/111122223333/CloudTrail-Digest/</Prefix></Filter>${days(30)}`),
    "tagged objects": rule(`<Filter><Tag><Key>k</Key><Value>v</Value></Tag></Filter>${days(30)}`),
    "older versions only": rule("<Filter></Filter><NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration>"),
    "a move to colder storage": rule("<Filter></Filter><Transition><Days>30</Days><StorageClass>GLACIER</StorageClass></Transition>"),
    "delete markers": rule("<Filter></Filter><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>"),
  }))
    assert.equal(expiry(rules), null, what);
  assert.deepEqual(expiry(rule("<Filter></Filter><Expiration><Date>2026-01-01T00:00:00.000Z</Date></Expiration>")), { days: 0, date: "2026-01-01" });
  assert.equal(expiry(rule(`<Filter><ObjectSizeGreaterThan>500</ObjectSizeGreaterThan></Filter>${days(30)}`)), undefined, "by size: can't tell");
  // An organization's trail writes below the organization's ID, then each account's.
  const org = (prefix: string) => expiry(rule(`<Filter><Prefix>${prefix}</Prefix></Filter>${days(30)}`), { organization: true });
  for (const prefix of [
    "AWSLogs/",
    "AWSLogs/o-abc123",
    "AWSLogs/o-abc123/",
    "AWSLogs/o-abc123/1111",
    "AWSLogs/o-abc123/111122223333/",
    "AWSLogs/o-abc123/111122223333/CloudTrail/eu-west-1/",
  ])
    assert.deepEqual(org(prefix), { days: 30, date: null }, prefix);
  for (const prefix of ["AWSLogs/o-abc123/111122223333/CloudTrail-Digest/", "AWSLogs/o-abc123/111122223333/Config/"]) assert.equal(org(prefix), null, prefix);
  // A trail whose bucket is another account's isn't judged.
  const trail = { ...region().trails![0], expiry: undefined };
  assert.equal(by(run(awsInventory({ regions: [region({ trails: [trail] })] })), "AMO-009").length, 0);
});
