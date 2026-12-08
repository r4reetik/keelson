// The evaluation of a subnet's network ACL and route table (src/core/network-acl.ts)
// and the address set operations it is built on (src/shared/cidr.ts): first match
// wins, ranges are cut where rules start and end, IPv4 and IPv6 are judged apart,
// replies need the ACL's outbound rules, and the route back decides the rest.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { formatCidr, intersect, parseCidr, subtract, union, type Cidr } from "../src/shared/cidr.ts";
import { protocolName, throughAcl, throughRoutes, type AclRule, type NetworkAcl, type RouteRule } from "../src/core/network-acl.ts";
import { groupThrough, lbReachable, listenerReach, pathOf } from "../src/providers/aws/paths.ts";
import type { AwsLoadBalancer, AwsRegion, AwsSecurityGroup } from "../src/providers/aws/types.ts";

const c = (s: string) => parseCidr(s)!;
const text = (cs: Cidr[]) => cs.map(formatCidr);
const rule = (action: "allow" | "deny", protocol: string, cidr: string, from: number | null = null, to: number | null = from): AclRule => ({
  action,
  protocol,
  from,
  to,
  cidr,
});
const ALL_OUT = [rule("allow", "all", "0.0.0.0/0"), rule("allow", "all", "::/0")];
const acl = (inbound: AclRule[], outbound: AclRule[] = ALL_OUT): NetworkAcl => ({
  id: "acl-1",
  inbound: [...inbound, rule("deny", "all", "0.0.0.0/0"), rule("deny", "all", "::/0")],
  outbound: [...outbound, rule("deny", "all", "0.0.0.0/0"), rule("deny", "all", "::/0")],
});
const tcp = (port: number, cidr = "0.0.0.0/0", to = port) => ({ protocol: "tcp", from: port, to, cidr });
const kept = (n: ReturnType<typeof throughAcl>) => n.kept.map((k) => `${k.protocol} ${k.from}-${k.to} ${k.cidr}${k.anyone ? " (anyone)" : ""}`);

describe("address set operations", () => {
  test("union merges ranges that overlap or touch, by family", () => {
    assert.deepEqual(text(union([c("10.0.0.0/25"), c("10.0.0.128/25"), c("10.0.1.0/24")])), ["10.0.0.0/23"]);
    assert.deepEqual(text(union([c("2001:db8::/33"), c("2001:db8:8000::/33"), c("10.0.0.0/8")])), ["10.0.0.0/8", "2001:db8::/32"]);
  });

  test("intersect keeps what both hold, and IPv4 never meets IPv6", () => {
    assert.deepEqual(text(intersect([c("10.0.0.0/8")], [c("10.1.0.0/16"), c("192.0.2.0/24")])), ["10.1.0.0/16"]);
    assert.deepEqual(intersect([c("0.0.0.0/0")], [c("::/0")]), []);
  });

  test("subtract cuts a hole into the fewest CIDR ranges", () => {
    assert.deepEqual(text(subtract([c("192.0.2.0/24")], [c("192.0.2.0/25")])), ["192.0.2.128/25"]);
    assert.deepEqual(text(subtract([c("192.0.2.0/24")], [c("192.0.2.64/26")])), ["192.0.2.0/26", "192.0.2.128/25"]);
    assert.deepEqual(text(subtract([c("::/0")], [c("0.0.0.0/0")])), ["::/0"]);
  });
});

describe("a network ACL's inbound rules", () => {
  test("the first rule that matches decides, whatever comes after it", () => {
    const denied = throughAcl(acl([rule("deny", "tcp", "0.0.0.0/0", 22), rule("allow", "all", "0.0.0.0/0")]), tcp(22));
    assert.deepEqual(denied.kept, []);
    assert.deepEqual(denied.why, ["network ACL acl-1 denies tcp 22"]);

    const allowed = throughAcl(acl([rule("allow", "all", "0.0.0.0/0"), rule("deny", "tcp", "0.0.0.0/0", 22)]), tcp(22));
    assert.deepEqual(kept(allowed), ["tcp 22-22 0.0.0.0/0 (anyone)"]);
    assert.deepEqual(allowed.why, []);
  });

  test("a narrower allow before the default deny lets in only those addresses", () => {
    const n = throughAcl(acl([rule("allow", "tcp", "192.0.2.128/28", 22)]), tcp(22));
    assert.deepEqual(kept(n), ["tcp 22-22 192.0.2.128/28"]);
    assert.deepEqual(n.why, ["network ACL acl-1 lets only some addresses in on tcp 22"]);
  });

  test("a deny for part of the internet before an allow for all of it still lets anyone else in", () => {
    const n = throughAcl(acl([rule("deny", "all", "198.51.100.0/24"), rule("allow", "tcp", "0.0.0.0/0", 443)]), tcp(443));
    assert.deepEqual(kept(n), ["tcp 443-443 0.0.0.0/0 (anyone)"], "anyone the deny doesn't name");
  });

  test("a group's port range is cut where the ACL's rules start and end", () => {
    const n = throughAcl(acl([rule("allow", "tcp", "0.0.0.0/0", 8000, 8080)]), tcp(7000, "0.0.0.0/0", 9000));
    assert.deepEqual(kept(n), ["tcp 8000-8080 0.0.0.0/0 (anyone)"]);
    assert.deepEqual(n.why, ["network ACL acl-1 denies tcp 7000-7999 and tcp 8081-9000"]);
  });

  test("a group's narrow source is kept as it is when the ACL lets it all in, and cut when it doesn't", () => {
    const whole = throughAcl(acl([rule("allow", "tcp", "192.0.2.0/24", 22)]), tcp(22, "192.0.2.0/25"));
    assert.deepEqual(kept(whole), ["tcp 22-22 192.0.2.0/25"]);
    assert.deepEqual(whole.why, []);
    const part = throughAcl(acl([rule("allow", "tcp", "192.0.2.0/26", 22)]), tcp(22, "192.0.2.0/24"));
    assert.deepEqual(kept(part), ["tcp 22-22 192.0.2.0/26"]);
  });

  test("IPv4 and IPv6 are judged apart: an ACL that only lets IPv4 in keeps ::/0 out", () => {
    const a = acl([rule("allow", "tcp", "0.0.0.0/0", 443)]);
    assert.deepEqual(kept(throughAcl(a, tcp(443, "0.0.0.0/0"))), ["tcp 443-443 0.0.0.0/0 (anyone)"]);
    const v6 = throughAcl(a, tcp(443, "::/0"));
    assert.deepEqual(v6.kept, []);
    assert.deepEqual(v6.why, ["network ACL acl-1 denies tcp 443"]);
    assert.deepEqual(kept(throughAcl(acl([rule("allow", "tcp", "::/0", 443)]), tcp(443, "::/0"))), ["tcp 443-443 ::/0 (anyone)"]);
  });

  test("a rule for every protocol stays whole when the ACL doesn't tell protocols apart, and is split into TCP and UDP when it does", () => {
    const open = { protocol: "-1", from: null, to: null, cidr: "0.0.0.0/0" };
    assert.deepEqual(kept(throughAcl(acl([rule("allow", "all", "0.0.0.0/0")]), open)), ["-1 null-null 0.0.0.0/0 (anyone)"]);
    const split = throughAcl(acl([rule("allow", "tcp", "0.0.0.0/0", 443)]), open);
    assert.deepEqual(kept(split), ["tcp 443-443 0.0.0.0/0 (anyone)"]);
    assert.match(split.why[0], /^network ACL acl-1 denies tcp 0-442, tcp 444-65535 and udp$/);
  });

  test("protocols are named the same in ACL entries and security groups", () => {
    assert.deepEqual(["-1", "6", "17", "1", "58", "tcp", "47"].map(protocolName), ["all", "tcp", "udp", "icmp", "icmpv6", "tcp", "47"]);
  });
});

describe("a network ACL's outbound rules (replies)", () => {
  test("replies that can't leave on the ports clients pick make the rule unreachable", () => {
    const n = throughAcl(acl([rule("allow", "all", "0.0.0.0/0")], [rule("allow", "tcp", "0.0.0.0/0", 80, 443)]), tcp(22));
    assert.deepEqual(n.kept, []);
    assert.deepEqual(n.why, ["network ACL acl-1 doesn't let replies out on ports 1024-65535"]);
  });

  test("replies let out on only some of those ports are kept, and Keelson says it can't tell", () => {
    const n = throughAcl(acl([rule("allow", "all", "0.0.0.0/0")], [rule("allow", "tcp", "0.0.0.0/0", 32768, 65535)]), tcp(22));
    assert.deepEqual(kept(n), ["tcp 22-22 0.0.0.0/0 (anyone)"]);
    assert.deepEqual(n.unsure, ["network ACL acl-1 lets replies out on only some of ports 1024-65535"]);
  });

  test("replies are judged for the addresses let in: an outbound rule for the office alone answers the office", () => {
    const office = "192.0.2.128/28";
    const n = throughAcl(acl([rule("allow", "tcp", office, 22)], [rule("allow", "tcp", office, 1024, 65535)]), tcp(22));
    assert.deepEqual(kept(n), [`tcp 22-22 ${office}`]);
    assert.deepEqual(n.unsure, []);
  });
});

describe("a route table", () => {
  const igw: RouteRule[] = [
    { cidr: "10.0.0.0/16", to: "no" },
    { cidr: "0.0.0.0/0", to: "internet" },
  ];
  const nat: RouteRule[] = [
    { cidr: "10.0.0.0/16", to: "no" },
    { cidr: "0.0.0.0/0", to: "no" },
  ];
  const open = { ...tcp(22), anyone: true };

  test("a default route to an internet gateway answers anyone", () => {
    const n = throughRoutes(igw, open, "rtb-1");
    assert.deepEqual(n.kept, [open]);
    assert.deepEqual(n.why, []);
  });

  test("without a route to an internet gateway only private addresses are answered", () => {
    const n = throughRoutes(nat, open, "rtb-1");
    assert.ok(n.kept.every((k) => !k.anyone));
    assert.deepEqual(
      n.kept.map((k) => k.cidr),
      ["10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"],
      "never loopback or link-local addresses, which don't come from outside",
    );
    assert.deepEqual(n.why, ["route table rtb-1 has no route to an internet gateway"]);
    assert.deepEqual(throughRoutes(nat, { ...tcp(22, "::/0"), anyone: true }, "rtb-1").kept.length, 1, "IPv6's private range (fc00::/7) is still answered");
  });

  test("the most specific route decides: an office routed to the internet gateway is answered when the default isn't", () => {
    const routes: RouteRule[] = [...nat, { cidr: "192.0.2.0/24", to: "internet" }];
    const n = throughRoutes(routes, { ...tcp(22, "192.0.2.128/28"), anyone: false }, "rtb-1");
    assert.deepEqual(
      n.kept.map((k) => k.cidr),
      ["192.0.2.128/28"],
    );
    assert.deepEqual(n.why, []);
    const wide = throughRoutes(routes, open, "rtb-1");
    assert.ok(wide.kept.some((k) => k.cidr === "192.0.2.0/24"));
    assert.deepEqual(wide.why, ["route table rtb-1 leads to an internet gateway for only some addresses"]);
  });

  test("a route through something Keelson doesn't follow keeps the rule and says so", () => {
    const n = throughRoutes([{ cidr: "0.0.0.0/0", to: "maybe" }], open, "rtb-1");
    assert.deepEqual(n.kept, [open]);
    assert.deepEqual(n.unsure, ["route table rtb-1 sends traffic for the internet through something Keelson doesn't follow"]);
  });

  test("IPv6 takes IPv6's default route", () => {
    const routes: RouteRule[] = [...igw, { cidr: "::/0", to: "no" }];
    const n = throughRoutes(routes, { ...tcp(443, "::/0"), anyone: true }, "rtb-1");
    assert.ok(!n.kept.some((k) => k.anyone));
    assert.deepEqual(n.why, ["route table rtb-1 has no route to an internet gateway"]);
  });
});

describe("what an AWS subnet leaves of a security group (src/providers/aws/paths.ts)", () => {
  const vpc = "vpc-1";
  const region = (o: { acls?: boolean } = {}) =>
    ({
      name: "eu-west-1",
      networkAcls:
        o.acls === false
          ? null
          : [
              { ...acl([rule("allow", "all", "0.0.0.0/0")]), id: "acl-open", vpcId: vpc, subnets: ["subnet-a"] },
              { ...acl([rule("allow", "tcp", "0.0.0.0/0", 443)]), id: "acl-shut", vpcId: vpc, subnets: ["subnet-b"] },
            ],
      routeTables:
        o.acls === false
          ? null
          : [
              { id: "rtb-main", vpcId: vpc, main: true, subnets: [], routes: [{ cidr: "0.0.0.0/0", to: "internet" }] },
              { id: "rtb-nat", vpcId: vpc, main: false, subnets: ["subnet-c"], routes: [{ cidr: "0.0.0.0/0", to: "no" }] },
            ],
    }) as unknown as AwsRegion;
  const group: AwsSecurityGroup = { id: "sg-1", name: "ssh", vpcId: vpc, open: [tcp(22)], inbound: [tcp(22), tcp(22, "192.0.2.0/24")] };

  test("something in several subnets is reached through any of them", () => {
    const r = region();
    assert.deepEqual(groupThrough(r, ["subnet-b"], group).group.open, [], "the ACL lets only HTTPS in");
    assert.deepEqual(groupThrough(r, ["subnet-a", "subnet-b"], group).group.open, [tcp(22)], "the other subnet's ACL lets SSH in");
    assert.deepEqual(groupThrough(r, ["subnet-a", "subnet-b"], group).why, [], "no reason is given for what reaches through one subnet");
  });

  test("a subnet without a table of its own takes its VPC's main route table", () => {
    const r = region();
    assert.equal(pathOf(r, "subnet-a").routes?.id, "rtb-main");
    assert.equal(pathOf(r, "subnet-c").routes?.id, "rtb-nat");
  });

  test("without ACLs and route tables a group is judged by its own rules, as before", () => {
    const p = groupThrough(region({ acls: false }), ["subnet-b"], group);
    assert.equal(p.known, false);
    assert.equal(p.group, group);
  });

  test("a load balancer is unreachable only when no subnet lets anyone reach any listener", () => {
    const lb = (subnets: string[], port: number) =>
      ({
        name: "lb",
        dnsName: "",
        type: "application",
        internetFacing: true,
        vpcId: vpc,
        securityGroups: [],
        accessLogs: null,
        subnets,
        listeners: [{ port, protocol: "HTTPS" }],
      }) as unknown as AwsLoadBalancer;
    const r = region();
    assert.equal(listenerReach(r, lb(["subnet-b"], 8443), 8443, "HTTPS").reaches, false);
    assert.equal(lbReachable(r, lb(["subnet-b"], 8443)), false);
    assert.equal(lbReachable(r, lb(["subnet-b"], 443)), true);
    assert.equal(lbReachable(r, lb(["subnet-b", "subnet-a"], 8443)), true);
    assert.equal(listenerReach(region({ acls: false }), lb(["subnet-b"], 8443), 8443, "HTTPS").reaches, null, "unknown, never false, without the reads");
  });
});
