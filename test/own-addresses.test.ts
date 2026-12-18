// An entity's own public addresses: what each platform's scan says of them (a
// cloud's NAT gateways, instances and load balancers, CI runners, dedicated
// egress), how known addresses label a range that names one, and what that changes: private machines behind your own NAT gateway
// aren't the internet on the map, in how a thing is reached, or on attack paths.
// Never across entities, and the SQL data says what the pages say.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { BACKENDS, type DataApp, fullMockApp, rows, scoped, seeding } from "./helpers/data.ts";
import { makeApp } from "./helpers/app.ts";
import { holdersOf } from "../src/core/addresses.ts";
import { parseXml, type XmlNode } from "../src/core/xml.ts";
import { addressHolders as awsHolders, machines as awsMachines, toElasticIp, toNatGateway } from "../src/providers/aws/holders.ts";
import { toRouteTable } from "../src/providers/aws/inventory.ts";
import { addressHolders as alibabaHolders } from "../src/providers/alibaba/holders.ts";
import { addressHolders as gcpHolders } from "../src/providers/gcp/holders.ts";
import { addressHolders as cloudflareHolders } from "../src/core/holders.ts";
import { addressHolders as vercelHolders } from "../src/providers/vercel/holders.ts";
import { addressHolders as githubHolders, runnerNames as githubRunners } from "../src/providers/github/runners.ts";
import { addressHolders as gitlabHolders, runnerNames as gitlabRunners } from "../src/providers/gitlab/runners.ts";
import type { FinderResponse } from "../src/shared/finder.ts";
import { joinOwn } from "../src/store/own-addresses.ts";
import { parseCidr } from "../src/shared/cidr.ts";
import type { Inventory } from "../src/core/types.ts";
import type { VercelInventory } from "../src/providers/vercel/types.ts";
import type { GithubInventory } from "../src/providers/github/types.ts";
import type { GitlabInventory } from "../src/providers/gitlab/types.ts";
import type { AwsInventory, AwsRegion } from "../src/providers/aws/types.ts";
import type { AlibabaInventory, AlibabaRegion } from "../src/providers/alibaba/types.ts";
import type { GcpInventory } from "../src/providers/gcp/types.ts";
import {
  AddressBook,
  admitsText,
  BUILT_IN,
  onlyOwn,
  OWN_LABELS,
  publishedEntries,
  tagProblem,
  type AddressHolder,
  type CloudMachine,
  type HeldAddress,
  type KnownAddressesResponse,
} from "../src/shared/known-addresses.ts";
import type { AttackPathsResponse } from "../src/shared/attack.ts";
import type { MapResponse } from "../src/shared/map.ts";
import type { FindingsResponse } from "../src/shared/api.ts";
import { mockAws, MOCK_AWS_ACCOUNT } from "../dev/mock/aws.ts";
import { MOCK_ALIBABA_ACCOUNT, MOCK_ALIBABA_IP } from "../dev/mock/alibaba.ts";
import { MOCK_GCP_ACCOUNT } from "../dev/mock/gcp.ts";
import { MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_TOKEN_2 } from "../dev/mock/cloudflare.ts";
import { MOCK_GITEA_ACCOUNT, MOCK_GITEA_RUNNER } from "../dev/mock/gitea.ts";
import { MOCK_GITHUB_ACCOUNT } from "../dev/mock/github.ts";
import { MOCK_GITLAB_ACCOUNT } from "../dev/mock/gitlab.ts";
import { MOCK_VERCEL_TEAM } from "../dev/mock/vercel.ts";
import { MOCK_AWS_NAT_IP, MOCK_OWN } from "../dev/mock/addresses.ts";
import { seedAccount } from "../dev/mock/accounts.ts";

const item = (xml: string): XmlNode => parseXml(`<item>${xml}</item>`);

describe("what holds each public address", () => {
  test("AWS: a NAT gateway by its name, a regional one without an interface, and none that is gone or private", () => {
    const gateway = (state: string, addresses: string) =>
      toNatGateway(
        item(
          `<natGatewayId>nat-1</natGatewayId><state>${state}</state><natGatewayAddressSet>${addresses}</natGatewayAddressSet><tagSet><item><key>Name</key><value>egress</value></item></tagSet>`,
        ),
      );
    const two = "<item><publicIp>203.0.113.1</publicIp></item><item><publicIp>203.0.113.2</publicIp></item>";
    assert.deepEqual(gateway("available", two), { id: "nat-1", name: "egress", publicIps: ["203.0.113.1", "203.0.113.2"] });
    assert.equal(gateway("deleted", two), null);
    assert.equal(gateway("failed", two), null);
    assert.equal(gateway("available", "<item><privateIp>10.0.0.4</privateIp></item>"), null, "a private NAT gateway has no public address");
    assert.equal(toElasticIp(item("<publicIp>203.0.113.3</publicIp><serviceManaged>rnat</serviceManaged>"))?.managedBy, "rnat");
  });

  const region = (o: Partial<AwsRegion>): AwsInventory => ({ regions: [{ name: "eu-west-1", ...o }] }) as unknown as AwsInventory;
  const held = (inv: AwsInventory) => Object.fromEntries(awsHolders(inv).map((h) => [h.ip, [h.what, h.kind]]));

  test("AWS: interfaces, Elastic IPs and instances say what holds an address, and a NAT gateway wins", () => {
    const inv = region({
      natGateways: [{ id: "nat-1", name: "egress", publicIps: ["203.0.113.1"] }],
      instances: [{ id: "i-1", name: "web-1", publicIp: "203.0.113.5" }] as AwsRegion["instances"],
      interfaces: [
        { id: "eni-nat", kind: "NAT gateway", owner: "Interface for NAT Gateway nat-1", publicIp: "203.0.113.1" },
        // The gateway's own list couldn't be read: the interface still says what it is.
        { id: "eni-nat2", kind: "NAT gateway", owner: "Interface for NAT Gateway nat-2", publicIp: "203.0.113.2" },
        { id: "eni-web", kind: "instance", owner: "i-1", publicIp: "203.0.113.5" },
        { id: "eni-lb", kind: "load balancer", owner: "ELB app/web-alb/0001", publicIp: "203.0.113.6" },
      ] as AwsRegion["interfaces"],
      elasticIps: [
        { ip: "203.0.113.7", name: null, interfaceId: "eni-web", instanceId: "i-1", managedBy: null },
        { ip: "203.0.113.8", name: "spare", interfaceId: null, instanceId: null, managedBy: null },
        { ip: "203.0.113.9", name: null, interfaceId: null, instanceId: null, managedBy: "rnat" },
      ],
    });
    assert.deepEqual(held(inv), {
      "203.0.113.1": ["NAT gateway egress (nat-1)", "nat"],
      "203.0.113.2": ["NAT gateway nat-2", "nat"],
      "203.0.113.5": ["instance web-1 (i-1)", "address"],
      "203.0.113.6": ["load balancer web-alb", "address"],
      "203.0.113.7": ["instance web-1 (i-1)", "address"],
      "203.0.113.8": ["Elastic IP spare that nothing uses", "address"],
      "203.0.113.9": ["NAT gateway", "nat"],
    });
    assert.deepEqual(awsHolders(region({ natGateways: null, interfaces: null, elasticIps: null, instances: null })), [], "what wasn't read adds nothing");
  });

  test("AWS: an instance a subnet's default route points at is a NAT instance", () => {
    const table = (route: string) => toRouteTable(item(`<routeTableId>rtb-1</routeTableId><vpcId>vpc-1</vpcId><routeSet><item>${route}</item></routeSet>`));
    const through = table(
      "<destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><instanceId>i-1</instanceId><networkInterfaceId>eni-1</networkInterfaceId><state>active</state>",
    );
    assert.deepEqual(through.forwarders, ["i-1", "eni-1"]);
    assert.deepEqual(table("<destinationCidrBlock>10.9.0.0/16</destinationCidrBlock><instanceId>i-1</instanceId><state>active</state>").forwarders, []);
    const instances = [{ id: "i-1", name: "nat", publicIp: "203.0.113.5" }] as AwsRegion["instances"];
    assert.deepEqual(held(region({ instances, routeTables: [through] })), { "203.0.113.5": ["instance nat (i-1)", "nat"] });
    assert.deepEqual(held(region({ instances, routeTables: [] })), { "203.0.113.5": ["instance nat (i-1)", "address"] });
  });

  test("Alibaba Cloud: an EIP's binding says whether it is a NAT gateway's", () => {
    const inv = {
      regions: [
        {
          name: "cn-hangzhou",
          instances: [{ id: "i-1", name: "web-1", publicIp: null }],
          interfaces: [],
          loadBalancers: [{ id: "lb-1", name: "shop", address: "203.0.113.4", internetFacing: true }],
          eips: [
            { ip: "203.0.113.1", name: null, boundTo: { type: "Nat", id: "ngw-1" } },
            { ip: "203.0.113.2", name: null, boundTo: { type: "EcsInstance", id: "i-1" } },
            { ip: "203.0.113.3", name: "spare", boundTo: null },
          ],
        } as unknown as AlibabaRegion,
      ],
    } as AlibabaInventory;
    assert.deepEqual(
      alibabaHolders(inv).map((h) => [h.ip, h.what, h.kind]),
      [
        ["203.0.113.1", "NAT gateway ngw-1", "nat"],
        ["203.0.113.2", "instance web-1 (i-1)", "address"],
        ["203.0.113.3", "EIP spare that nothing uses", "address"],
        ["203.0.113.4", "load balancer shop", "address"],
      ],
    );
  });

  test("Google Cloud: Cloud NAT's addresses, reserved by itself or given to its router, and what uses the rest", () => {
    const address = (name: string, ip: string, o: object = {}) => ({
      name,
      address: ip,
      type: "EXTERNAL",
      status: "IN_USE",
      region: "us-central1",
      users: [],
      ...o,
    });
    const inv = {
      addresses: [
        address("nat-auto-1", "203.0.113.1", { natAuto: true }),
        address("egress", "203.0.113.2", { natRouter: "nat-router" }),
        address("web-ip", "203.0.113.3"),
        address("spare", "203.0.113.4", { status: "RESERVED" }),
        address("inside", "10.0.0.9", { type: "INTERNAL" }),
        address("six", "2001:db8::9"),
      ],
      instances: [{ name: "web-1", region: "us-central1", publicIps: ["203.0.113.3"] }],
      loadBalancers: null,
    } as unknown as GcpInventory;
    assert.deepEqual(
      gcpHolders(inv).map((h) => [h.ip, h.what, h.kind]),
      [
        ["203.0.113.1", "Cloud NAT", "nat"],
        ["203.0.113.2", "Cloud NAT on router nat-router", "nat"],
        ["203.0.113.3", "instance web-1", "address"],
        ["203.0.113.4", "address spare that nothing uses", "address"],
      ],
    );
  });

  test("one entry per address: a NAT gateway's word wins, then whoever spoke first", () => {
    const h = (ip: string, what: string, nat = false): AddressHolder => ({ ip, what, region: "r", kind: nat ? "nat" : "address" });
    assert.deepEqual(holdersOf([h("203.0.113.10", "first"), null, h("203.0.113.10", "second"), h("203.0.113.9", "a"), h("203.0.113.9", "gateway", true)]), [
      h("203.0.113.9", "gateway", true),
      h("203.0.113.10", "first"),
    ]);
    // However a platform writes it, and never one that can't come from the internet, or Cloudflare's own in front of a runner.
    const seen = (ip: string): AddressHolder => ({ ip, what: "CI runner a", region: "", kind: "runner", seen: true });
    assert.deepEqual(
      holdersOf([h("203.0.113.10/32", "one"), h("203.0.113.16/30", "range"), h("10.0.0.4", "private"), h("not an address", "x"), seen("104.16.0.9")]).map(
        (x) => x.ip,
      ),
      ["203.0.113.10", "203.0.113.16/30"],
    );
  });

  const unseen = (list: AddressHolder[]) => list.map((h) => [h.ip, h.what, h.kind, h.seen ?? false]);

  test("AWS: what EC2 doesn't list, and each instance by the names a runner on it could have, with its way out", () => {
    const table = { id: "rtb-1", vpcId: "vpc-1", main: false, subnets: ["subnet-private"], natGateway: "nat-1", routes: [] } as unknown as NonNullable<
      AwsRegion["routeTables"]
    >[number];
    const inv = {
      ...region({
        lightsail: [{ what: "Lightsail instance blog", ip: "203.0.113.20" }],
        natGateways: [{ id: "nat-1", name: null, publicIps: ["203.0.113.1", "203.0.113.2"] }],
        routeTables: [table],
        instances: [
          { id: "i-0aaaaaaaa", name: "web-1", publicIp: "203.0.113.5", subnetId: "subnet-public", vpcId: "vpc-1", privateIp: "10.0.0.4" },
          { id: "i-0bbbbbbbb", name: "Build-1", publicIp: null, subnetId: "subnet-private", vpcId: "vpc-1", privateIp: "10.0.1.4" },
          { id: "i-0cccccccc", name: null, publicIp: null, subnetId: "subnet-closed", vpcId: "vpc-1", privateIp: null },
        ] as AwsRegion["instances"],
      }),
      accelerators: [{ name: "shop", ips: ["203.0.113.30"] }],
    } as AwsInventory;
    const list = Object.fromEntries(awsHolders(inv).map((h) => [h.ip, [h.what, h.region]]));
    assert.deepEqual(list["203.0.113.20"], ["Lightsail instance blog", "eu-west-1"]);
    assert.deepEqual(list["203.0.113.30"], ["accelerator shop", "global"]);
    assert.deepEqual(
      awsMachines(inv).map((m) => [m.names, m.ips]),
      [
        [["i-0aaaaaaaa", "web-1", "ip-10-0-0-4"], ["203.0.113.5"]],
        [
          ["i-0bbbbbbbb", "build-1", "ip-10-0-1-4"],
          ["203.0.113.1", "203.0.113.2"],
        ],
        [["i-0cccccccc"], []],
      ],
    );
  });

  test("GitHub: a larger runner's static ranges, and self-hosted runners by name only", () => {
    const inv = {
      hostedRunners: [
        { name: "linux-large", ranges: ["203.0.113.16/30"] },
        { name: "linux-arm", ranges: [] },
      ],
      runners: [{ name: "build-1" }],
      repos: [{ runners: [{ name: "docs-1" }] }, { runners: null }],
    } as unknown as GithubInventory;
    assert.deepEqual(unseen(githubHolders(inv)), [["203.0.113.16/30", "GitHub-hosted runner linux-large", "runner", false]]);
    assert.deepEqual(githubRunners(inv), ["build-1", "docs-1"]);
    assert.deepEqual(githubHolders({ ...inv, hostedRunners: null }), [], "what wasn't read adds nothing");
  });

  test("GitLab: where a runner was seen connecting from is named, and never held", () => {
    const inv = {
      runners: [
        { name: "desk-1", ips: ["203.0.113.40"] },
        { name: "desk-2", ips: ["203.0.113.40"] },
        { name: "lan-1", ips: ["10.4.0.9"] },
        { name: "idle-1", ips: [] },
      ],
    } as unknown as GitlabInventory;
    assert.deepEqual(unseen(gitlabHolders(inv)), [["203.0.113.40", "CI runners desk-1, desk-2", "runner", true]]);
    assert.deepEqual(gitlabRunners(inv), ["lan-1", "idle-1"], "the others are looked for by name");
  });

  test("Cloudflare: dedicated egress is held; a connector's and an office's address is only where they connect from", () => {
    const inv = {
      gatewayEgress: [{ ipv4: "203.0.113.50", ipv6_cidr: "2001:db8:50::/64", ipv4_colo_name: "Singapore" }],
      tunnels: [
        { name: "prod", connections: [{ origin_ip: "203.0.113.51" }, { origin_ip: "203.0.113.52", is_pending_reconnect: true }, {}] },
        { name: "lan", connections: [{ origin_ip: "192.168.1.4" }] },
      ],
      gatewayLocations: [
        { name: "Branch", networks: [{ network: "203.0.113.56/29" }] },
        { name: "Empty", networks: null },
      ],
    } as unknown as Inventory;
    assert.deepEqual(
      unseen(cloudflareHolders(inv)).sort((a, b) => String(a[0]).localeCompare(String(b[0]))),
      [
        ["2001:db8:50::/64", "Cloudflare Gateway's dedicated egress", "egress", false],
        ["203.0.113.50", "Cloudflare Gateway's dedicated egress", "egress", false],
        ["203.0.113.51", "connector of tunnel prod", "network", true],
        ["203.0.113.56/29", "Gateway location Branch", "network", true],
      ],
    );
  });

  test("Vercel: a Secure Compute network's egress addresses", () => {
    const inv = { networks: [{ name: "payments", region: "iad1", egressIps: ["203.0.113.60"] }] } as unknown as VercelInventory;
    assert.deepEqual(unseen(vercelHolders(inv)), [["203.0.113.60", "Vercel Secure Compute network payments", "egress", false]]);
    assert.deepEqual(vercelHolders({ ...inv, networks: null }), []);
  });
});

describe("a runner that is only named, among the entity's machines", () => {
  const machine = (names: string[], ips: string[]): CloudMachine => ({ names, what: `instance ${names.at(-1)}`, region: "eu-west-1", ips });
  const join = (runners: string[], ...machines: CloudMachine[]) =>
    joinOwn([
      { id: "cloud", name: "Production", parts: { machines } },
      { id: "code", name: "Code", parts: { runners } },
    ]);

  test("is found by the machine's name, hostname or ID, at the addresses it goes out through", () => {
    const build = machine(["i-0aaaaaaaa1", "build-1", "ip-10-0-1-4"], ["203.0.113.1"]);
    for (const name of ["build-1", "BUILD-1", "ip-10-0-1-4.eu-west-1.compute.internal", "linux-x64-i-0aaaaaaaa1", "i-0aaaaaaaa1"])
      assert.deepEqual(
        join([name], build).map((h) => [h.ip, h.kind, h.accountId, h.region, h.seen]),
        [["203.0.113.1", "runner", "code", "eu-west-1", undefined]],
        name,
      );
    assert.equal(join(["build-1"], build)[0].what, "CI runner build-1 on instance ip-10-0-1-4");
    for (const name of ["build-10", "xi-0aaaaaaaa1x", "ip-10-0-1-45", "other"]) assert.deepEqual(join([name], build), [], name);
  });

  test("isn't guessed: two machines of one name count only when both go out the same way", () => {
    assert.deepEqual(join(["build"], machine(["build"], ["203.0.113.1"]), machine(["build"], ["203.0.113.2"])), []);
    assert.deepEqual(join(["build"], machine(["build"], ["203.0.113.1"]), machine(["build"], [])), [], "the other's way out isn't known");
    assert.equal(join(["build"], machine(["build"], ["203.0.113.1"]), machine(["build"], ["203.0.113.1"])).length, 1);
  });

  test("several behind one NAT gateway are one row", () => {
    const fleet = Array.from({ length: 5 }, (_, i) => machine([`build-${i}`], ["203.0.113.1"]));
    const [row, ...rest] = join(
      fleet.map((m) => m.names[0]),
      ...fleet,
    );
    assert.equal(rest.length, 0);
    assert.equal(row.what, "CI runners build-0, build-1, build-2 and 2 more");
  });
});

describe("labels", () => {
  const mine = (ip: string, nat: boolean, what = nat ? "NAT gateway egress (nat-1)" : "instance web-1 (i-1)"): HeldAddress => ({
    ip,
    what,
    region: "eu-west-1",
    kind: nat ? "nat" : "address",
    accountId: "prod",
    account: "Production",
  });
  const held = [mine("203.0.113.1", true), mine("203.0.113.5", false), mine("192.0.2.7", true)];
  const book = new AddressBook([{ cidr: "192.0.2.0/28", tags: ["Office"] }], publishedEntries([{ id: "aws", ranges: ["203.0.113.0/24"] }]), held);

  test("an address of the entity's own reads as that, not as the cloud it is rented from, and says what holds it", () => {
    assert.deepEqual(book.match("203.0.113.1/32"), { range: "203.0.113.1/32", labels: [BUILT_IN.nat], whole: true, own: true, held: [held[0]] });
    assert.deepEqual(book.match("203.0.113.5")?.labels, [BUILT_IN.own]);
    assert.equal(admitsText([BUILT_IN.nat]), "machines behind your own NAT gateways");
  });

  test("a wider range holds others too: the labels say both, and it isn't the entity's own alone", () => {
    const wide = book.match("203.0.113.0/29")!;
    assert.ok(wide.labels.includes(BUILT_IN.nat) && wide.labels.includes(BUILT_IN.own));
    assert.ok(wide.labels.length > 2, `somebody else's addresses are in it: ${wide.labels.join(", ")}`);
    assert.equal(wide.own, undefined);
    assert.deepEqual(wide.held, [held[0], held[1]], "NAT gateways first");
    // Both addresses of a /31 the entity holds: its own alone.
    const pair = new AddressBook([], [], [mine("203.0.113.8", false), mine("203.0.113.9", true)]).match("203.0.113.8/31")!;
    assert.deepEqual([pair.own, pair.whole], [true, true]);
  });

  test("the internet stays the internet, and a tag people gave is said beside the entity's own label", () => {
    assert.deepEqual(book.match("0.0.0.0/0"), { range: "0.0.0.0/0", labels: [BUILT_IN.internet], whole: true });
    assert.deepEqual(book.match("192.0.2.7")?.labels, ["Office", BUILT_IN.nat]);
    assert.deepEqual(book.match("192.0.2.3")?.labels, ["Office"]);
    assert.deepEqual(book.ownTagsOf("203.0.113.1"), [], "the tags people gave an address, none here");
    assert.deepEqual(book.ownTagsOf("192.0.2.7"), ["Office"]);
  });

  test("a range with many of them names the first few and counts the rest", () => {
    const many = new AddressBook(
      [],
      [],
      Array.from({ length: 40 }, (_, i) => mine(`203.0.113.${i + 1}`, i === 30)),
    ).match("203.0.113.0/24")!;
    assert.equal(many.held!.length + many.heldMore!, 40);
    assert.equal(many.held![0].ip, "203.0.113.31", "the NAT gateway first");
  });

  const as = (ip: string, kind: HeldAddress["kind"], seen = false): HeldAddress => ({
    ...mine(ip, false, `a ${kind}`),
    kind,
    ...(seen ? { seen: true as const } : {}),
  });

  test("an address with several uses carries each, and the plainest labels give way to the ones that say more", () => {
    const labels = (...held: HeldAddress[]) => new AddressBook([], [], held).match("203.0.113.1")!.labels;
    assert.deepEqual(labels(as("203.0.113.1", "nat"), as("203.0.113.1", "runner")), [BUILT_IN.nat, BUILT_IN.runner]);
    assert.deepEqual(labels(as("203.0.113.1", "address"), as("203.0.113.1", "runner")), [BUILT_IN.runner]);
    assert.deepEqual(labels(as("203.0.113.1", "address"), as("203.0.113.1", "network", true)), [BUILT_IN.own]);
    assert.equal(
      admitsText([BUILT_IN.runner, BUILT_IN.egress, BUILT_IN.network]),
      "your own CI runners, your own egress addresses and networks your own machines connect from",
    );
  });

  test("an address others may share is named beside whose it is, and isn't the entity's own unless something holds it", () => {
    const aws = publishedEntries([{ id: "aws", ranges: ["203.0.113.0/24"] }]);
    const shared = new AddressBook([], aws, [as("203.0.113.1", "runner", true)]).match("203.0.113.1")!;
    assert.deepEqual(shared.labels, ["AWS", BUILT_IN.runner]);
    assert.deepEqual([shared.own, shared.seen], [undefined, [BUILT_IN.runner]]);
    assert.equal(onlyOwn(shared, BUILT_IN.runner), false);
    const held = new AddressBook([], aws, [as("203.0.113.1", "runner", true), as("203.0.113.1", "nat")]).match("203.0.113.1")!;
    assert.deepEqual([held.own, held.seen, held.labels], [true, undefined, [BUILT_IN.nat, BUILT_IN.runner]]);
    // A whole range a platform gives the entity.
    const range = new AddressBook([], aws, [as("203.0.113.16/30", "runner")]);
    assert.deepEqual(range.match("203.0.113.16/30")?.labels, [BUILT_IN.runner]);
    assert.equal(range.match("203.0.113.18")?.own, true);
    assert.equal(range.match("203.0.113.16/29")?.own, undefined);
  });

  test("nobody can give an address these labels by hand", () => {
    for (const label of [...Object.values(OWN_LABELS), "own nat gateway"]) assert.ok(tagProblem(label), label);
  });
});

for (const backend of BACKENDS) {
  describe(`an entity's own addresses, on the pages and in the SQL data on ${backend.name}`, { skip: backend.skip }, () => {
    let app: DataApp;
    let scope: string;
    const labelsOf = (v: unknown): string[] => (typeof v === "string" ? (JSON.parse(v) as string[]) : (v as string[]));
    const whitelist = async () => {
      const f = ((await app.json(scoped("/api/findings", `a:${MOCK_ALIBABA_ACCOUNT}`))) as FindingsResponse).findings.find((x) => x.checkId === "LDB-001")!;
      const sql = await rows(app, "SELECT labels FROM finding_ranges WHERE fingerprint = :fp AND cidr = :cidr", scope, {
        fp: f.fingerprint,
        cidr: `${MOCK_AWS_NAT_IP}/32`,
      });
      return { page: f.admits!.ranges.find((r) => r.range === `${MOCK_AWS_NAT_IP}/32`)!, sql: labelsOf(sql.rows[0][0]) };
    };

    before(async () => {
      app = await fullMockApp({ backend: await backend.target() });
      scope = `e:${app.repo.accounts.get(MOCK_AWS_ACCOUNT)!.entityId}`;
    });
    after(async () => {
      mockAws.natGone = false;
      await app?.cleanup();
    });

    test("another cloud's whitelist names the AWS account's NAT gateway, and says so", async () => {
      const { page, sql } = await whitelist();
      assert.deepEqual(page.labels, [BUILT_IN.nat, BUILT_IN.runner]);
      assert.equal(page.own, true);
      assert.equal(page.held![0].what, "NAT gateway egress (nat-0mock000000000001)");
      assert.deepEqual(sql, page.labels);
    });

    test("own_addresses holds what the Known addresses page lists, and the page counts it", async () => {
      const listed = (await app.json("/api/addresses/own")).addresses as (HeldAddress & { entityId: number })[];
      const counts = ((await app.json("/api/addresses")) as KnownAddressesResponse).own;
      for (const [kind, label] of Object.entries(OWN_LABELS)) {
        assert.equal(counts[label], listed.filter((a) => a.kind === kind).length, label);
        assert.ok(counts[label] > 0, `the mock has one of each: ${label}`);
      }
      const line = (ip: unknown, what: unknown, where: unknown, kind: unknown, alone: unknown) => `${ip} ${what} ${where} ${kind} ${Boolean(alone)}`;
      for (const e of app.repo.entities.list()) {
        const sql = (await rows(app, "SELECT cidr, held_by, location, kind, exclusive, ip FROM own_addresses", `e:${e.id}`)).rows;
        const page = listed.filter((a) => a.entityId === e.id).map((a) => line(parseCidr(a.ip)!.text, a.what, a.region, a.kind, !a.seen));
        assert.deepEqual(sql.map((r) => line(r[0], r[1], r[2], r[3], r[4])).sort(), page.sort(), e.name);
        for (const r of sql) assert.equal(r[5], /\/(32|128)$/.test(String(r[0])) ? String(r[0]).replace(/\/\d+$/, "") : null);
      }
    });

    test("every platform that says where its traffic comes from is in it, and a runner is found on another platform's machine", async () => {
      const listed = (await app.json("/api/addresses/own")).addresses as HeldAddress[];
      const of = (ip: string) => listed.filter((a) => a.ip === ip).map((a) => [a.accountId, a.what, a.kind, a.seen ?? false]);
      assert.deepEqual(of(MOCK_OWN.githubRunners), [[MOCK_GITHUB_ACCOUNT, "GitHub-hosted runner linux-large", "runner", false]]);
      assert.deepEqual(of(MOCK_OWN.gitlabRunner), [[MOCK_GITLAB_ACCOUNT, "CI runner desk-runner", "runner", true]]);
      assert.deepEqual(of(MOCK_OWN.vercel), [[MOCK_VERCEL_TEAM, "Vercel Secure Compute network payments", "egress", false]]);
      assert.deepEqual(of(MOCK_OWN.gateway), [[MOCK_ACCOUNT, "Cloudflare Gateway's dedicated egress", "egress", false]]);
      assert.deepEqual(of(MOCK_OWN.branch), [[MOCK_ACCOUNT, "Gateway location Branch office", "network", true]]);
      assert.deepEqual(of(MOCK_OWN.accelerator), [[MOCK_AWS_ACCOUNT, "accelerator shop", "address", false]]);
      // Gitea only names its runner: that is the hostname of the Alibaba Cloud account's web server.
      const [instance, runner] = of(MOCK_ALIBABA_IP);
      assert.deepEqual(instance, [MOCK_ALIBABA_ACCOUNT, "instance web-1 (i-mockweb0001)", "address", false]);
      assert.deepEqual(runner, [MOCK_GITEA_ACCOUNT, `CI runner ${MOCK_GITEA_RUNNER} on instance web-1 (i-mockweb0001)`, "runner", false]);
      // The runners that match nothing, are off, or are only on a private network say nothing.
      assert.ok(!listed.some((a) => /mock-build-1|turned-off|paused-runner|web-docs|shared-runner/.test(a.what)));
    });

    test("the Resource finder says what each is for, and what lets it in isn't what holds it", async () => {
      const look = async (ip: string) => {
        const { lookup } = (await app.json(
          `/api/finder?scope=e:${app.repo.accounts.get(MOCK_AWS_ACCOUNT)!.entityId}&q=${encodeURIComponent(ip)}`,
        )) as FinderResponse;
        const [e] = lookup!.entities;
        return {
          status: e.status,
          summary: e.summary,
          of: (kind: string) => e.relations.filter((r) => r.kind === kind).map((r) => `${r.text} (${r.account})`),
        };
      };
      const nat = await look(MOCK_AWS_NAT_IP);
      assert.equal(nat.status, "found");
      assert.deepEqual(
        nat.of("holds").map((t) => t.split(" (")[0]),
        ["NAT gateway egress", "CI runner linux-i-0worker0000000001 on instance worker-1"],
      );
      assert.ok(
        nat.of("admits").some((t) => t.startsWith("Cloud SQL instance ledger-db")),
        "the database lets it in and doesn't hold it",
      );
      const vercel = await look(MOCK_OWN.vercel);
      assert.deepEqual([vercel.status, vercel.of("holds").length], ["found", 1]);
      assert.match(vercel.summary, /^Vercel Secure Compute network payments goes out through 198\.51\.100\.93/);
      assert.equal((await look("198.51.100.113")).status, "found", "one address of a runner's range");
      const desk = await look(MOCK_OWN.gitlabRunner);
      assert.deepEqual([desk.status, desk.of("holds")], ["outside", []]);
      assert.match(desk.summary, /^CI runner desk-runner connects from .*others may connect from it too$/);
    });

    test("a database only the entity's own addresses may reach isn't reachable from outside: on the map, in its routes and in SQL", async () => {
      const map = ((await app.json(scoped("/api/map", scope))) as MapResponse).map!;
      const ledger = map.nodes.find((n) => n.accountId === MOCK_GCP_ACCOUNT && n.name === "ledger-db")!;
      assert.deepEqual(ledger.reach, [
        { source: BUILT_IN.nat, how: [`${MOCK_AWS_NAT_IP}/32`], own: true },
        { source: BUILT_IN.runner, how: [`${MOCK_AWS_NAT_IP}/32`, MOCK_OWN.githubRunners], own: true },
        { source: BUILT_IN.egress, how: [`${MOCK_OWN.vercel}/32`], own: true },
      ]);
      assert.equal(map.sources.find((s) => s.label === BUILT_IN.nat)?.kind, "own");
      const reach = await app.json(`/api/reach?account=${MOCK_GCP_ACCOUNT}&node=${encodeURIComponent(ledger.id)}`);
      assert.equal(reach.things[0].verdict, "internal");
      assert.equal(
        reach.things[0].summary,
        "Nothing outside reaches it: only machines behind your own NAT gateways, your own CI runners and your own egress addresses can.",
      );
      assert.deepEqual(
        reach.things[0].routes.routes.map((r: { open: boolean; own?: true }) => [r.open, r.own]),
        [
          [false, true],
          [false, true],
          [false, true],
        ],
        "a route from each, as the entity's own",
      );
      const sql = await rows(app, "SELECT verdict, sources FROM thing_reach WHERE name = 'ledger-db'", scope);
      assert.equal(sql.rows[0][0], "internal");
      assert.deepEqual(labelsOf(sql.rows[0][1]), [BUILT_IN.nat, BUILT_IN.runner, BUILT_IN.egress]);
      // Where the internet is let in beside it, nothing about that changes.
      assert.ok(map.nodes.find((n) => n.name === "orders-db")!.reach.some((r) => r.source === BUILT_IN.internet));
    });

    test("no attack path starts at the entity's own addresses", async () => {
      const { paths } = (await app.json(scoped("/api/attack-paths", scope))) as AttackPathsResponse;
      assert.ok(paths.length > 0);
      for (const p of paths) assert.ok(!p.sources.some((s) => s === BUILT_IN.nat || s === BUILT_IN.egress || s === BUILT_IN.own), p.title);
    });

    test("when a scan no longer finds the gateway, the other cloud's whitelist stops being the entity's own, without a rescan of it", async () => {
      mockAws.natGone = true;
      await seeding(async () => {
        await app.scanner.start("manual", [MOCK_AWS_ACCOUNT]).done;
      });
      await app.idle(180_000);
      const { page, sql } = await whitelist();
      // Nor is the runner behind it found any more: its machine has no known way out.
      assert.ok(!page.labels.includes(BUILT_IN.nat) && !page.labels.includes(BUILT_IN.runner), page.labels.join(", "));
      assert.equal(page.own, undefined);
      assert.deepEqual(sql, page.labels);
      assert.equal((await rows(app, `SELECT cidr FROM own_addresses WHERE ip = '${MOCK_AWS_NAT_IP}'`, scope)).rows.length, 0);
    });
  });
}

describe("entities stay apart", () => {
  test("an address is only the entity's own inside it, and a limited user never sees another's", async () => {
    const t = makeApp({ configured: true });
    try {
      const other = seedAccount(t.repo, t.vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
      const own = t.repo.entities.list().find((e) => e.id !== other.entityId)!.id;
      const before = t.repo.addresses.book(other.entityId);
      assert.deepEqual(before.match("203.0.113.1")?.labels, [BUILT_IN.unknown]);
      const { id } = t.repo.scans.create(MOCK_ACCOUNT_2, "manual");
      const snapshot = { addressHolders: [{ ip: "203.0.113.1", what: "NAT gateway nat-1", region: "eu-west-1", kind: "nat" as const }] };
      t.repo.scans.complete(id, { findings: [], score: 100, counts: {}, categories: {}, snapshot, calls: 1 });
      assert.deepEqual(t.repo.addresses.book(other.entityId).match("203.0.113.1")?.labels, [BUILT_IN.nat]);
      assert.deepEqual(t.repo.addresses.book(own).match("203.0.113.1")?.labels, [BUILT_IN.unknown]);
      assert.deepEqual(t.repo.addresses.book(null).match("203.0.113.1")?.labels, [BUILT_IN.unknown]);
      const as = t.limitedAs("viewer", [own]);
      assert.deepEqual(await as.json("/api/addresses/own"), { addresses: [] });
      assert.deepEqual(((await as.json("/api/addresses")) as KnownAddressesResponse).own, Object.fromEntries(Object.values(OWN_LABELS).map((l) => [l, 0])));
      const everyone = (await t.json("/api/addresses/own")).addresses;
      assert.deepEqual(
        everyone.map((a: { ip: string; entityId: number }) => [a.ip, a.entityId]),
        [["203.0.113.1", other.entityId]],
      );
    } finally {
      t.cleanup();
    }
  });
});
