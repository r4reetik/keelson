// Google Cloud's firewalls evaluated in Google Cloud's order: the organization's
// and folders' hierarchical policies from the top down, then the VPC's rules and
// the network firewall policies in the order the network names, then the implied
// deny. These tests hold the evaluation to that order, and the checks, exposure
// lists and resource rows to what it concludes: a port a policy above takes back
// is lowered with the reason, and one a network firewall policy opens is a finding.

import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateGcp } from "../src/providers/gcp/engine.ts";
import { firewallsOf, openToAnyone } from "../src/providers/gcp/firewall.ts";
import { policiesOf } from "../src/providers/gcp/inventory.ts";
import { exposureLinks, ownOrigins, resourceView } from "../src/providers/gcp/views.ts";
import type { GcpEffectivePolicies, GcpFirewallPolicy, GcpInventory, GcpPolicyRule } from "../src/providers/gcp/types.ts";
import { formatCidr } from "../src/shared/cidr.ts";
import { DEFAULT_SA, gcpInventory, instance, policyRule, rule } from "./gcp-cases.ts";
import { opts } from "./fixtures/inventory.ts";

const R = instance().region;
const run = (inv: GcpInventory) => evaluateGcp(inv, opts({}));
const failing = (inv: GcpInventory, id: string) => run(inv).results.filter((x) => x.checkId === id && !x.pass);

const pRule = policyRule;
const policy = (kind: GcpFirewallPolicy["kind"], name: string, rules: GcpPolicyRule[]): GcpFirewallPolicy => ({ id: name, name, kind, priority: null, rules });
const inForce = (policies: GcpFirewallPolicy[], order: GcpEffectivePolicies["order"] = "after"): GcpEffectivePolicies[] => [
  { network: "prod", region: R, order, policies },
];

const ssh = rule({ name: "allow-ssh", rules: [{ protocol: "tcp", ports: ["22"] }] });
const noSsh = pRule({ priority: 100, name: "no-ssh", action: "deny" });

test("a deny in the organization's policy comes before the VPC's allow, and the finding is low with the reason", () => {
  const inv = gcpInventory({ firewalls: [ssh], firewallPolicies: inForce([policy("hierarchy", "org-baseline", [noSsh])]) });
  const v = firewallsOf(inv).verdict(instance(), "tcp", 22);
  assert.equal(openToAnyone(v), false);
  assert.equal(v.anyone.v4?.by.text, "rule 100 (no-ssh) of hierarchical firewall policy org-baseline");
  const row = resourceView(inv, []).rows.find((r) => r.kind === "Firewall rule" && r.name === "allow-ssh")!;
  assert.ok(row.facts?.includes("Kept out by rule 100 (no-ssh) of hierarchical firewall policy org-baseline"), "its row says so too");
  const f = failing(inv, "GCN-001").find((x) => x.resource === "allow-ssh")!;
  assert.equal(f.severity, "low", "only the organization's administrators can undo it");
  assert.match(f.detail, /Would reach web-1 \(203\.0\.113\.10\), but rule 100 \(no-ssh\) of hierarchical firewall policy org-baseline denies it/);
  // Without the policies, the VPC's rule is judged alone, as before.
  assert.equal(failing(gcpInventory({ firewalls: [ssh], firewallPolicies: null }), "GCN-001")[0].severity, "critical");
});

test("goto_next hands traffic on to the next level, and a deny below it only takes what is left", () => {
  // The organization hands an office range on and denies SSH from everywhere else.
  const office = "198.51.100.0/24";
  const org = policy("hierarchy", "org-baseline", [pRule({ priority: 100, action: "goto_next", sources: [office] }), pRule({ priority: 200, action: "deny" })]);
  const inv = gcpInventory({ firewalls: [ssh], firewallPolicies: inForce([org]) });
  const v = firewallsOf(inv).verdict(instance(), "tcp", 22);
  assert.deepEqual(v.allowed.map(formatCidr), [office]);
  assert.equal(openToAnyone(v), false);
  const f = failing(inv, "GCN-001")[0];
  assert.equal(f.severity, "low");
  assert.deepEqual(f.evidence?.admits, [office], "the range the rule still lets in");
  // goto_next for everything: the VPC's rule decides.
  const passOn = gcpInventory({
    firewalls: [ssh],
    firewallPolicies: inForce([policy("hierarchy", "org-baseline", [pRule({ priority: 100, action: "goto_next", rules: [{ protocol: "all", ports: [] }] })])]),
  });
  assert.equal(failing(passOn, "GCN-001")[0].severity, "critical");
});

test("the organization's policy comes before a folder's, each from the top down", () => {
  const org = policy("hierarchy", "org-baseline", [pRule({ priority: 500, action: "goto_next" })]);
  const folder = policy("hierarchy", "folder-prod", [pRule({ priority: 100, action: "deny" })]);
  const inv = gcpInventory({ firewalls: [ssh], firewallPolicies: inForce([org, folder]) });
  assert.match(failing(inv, "GCN-001")[0].detail, /rule 100 of hierarchical firewall policy folder-prod denies it/);
  // An allow in the organization's policy ends evaluation: the folder's deny is never reached.
  const allowAbove = gcpInventory({
    firewalls: [],
    firewallPolicies: inForce([policy("hierarchy", "org-baseline", [pRule({ priority: 500, name: "ssh-anywhere" })]), folder]),
  });
  const f = failing(allowAbove, "GCN-001")[0];
  assert.equal(f.resource, "org-baseline rule 500");
  assert.equal(f.severity, "critical");
});

test("a network firewall policy opens a port no VPC rule shows", () => {
  const redis = pRule({ priority: 1000, name: "redis-partners", rules: [{ protocol: "tcp", ports: ["6379"] }], sources: ["0.0.0.0/0"] });
  const inv = gcpInventory({ firewallPolicies: inForce([policy("network", "edge-policy", [redis])]) });
  const f = failing(inv, "GCN-003")[0];
  assert.equal(f.resource, "edge-policy rule 1000");
  assert.equal(f.severity, "high");
  assert.match(f.detail, /Redis \(6379\): tcp:6379 from 0\.0\.0\.0\/0 in rule 1000 \(redis-partners\) of network firewall policy edge-policy\. Reaches web-1/);
  assert.match(f.link ?? "", /firewall-policies/);
  assert.deepEqual(f.evidence?.admits, ["0.0.0.0/0"]);
  // The exposure list and the resource rows say the same.
  const open = exposureLinks(inv)![0].open!;
  assert.ok(open.some((o) => o.protocol === "tcp" && o.from === 6379 && o.groups.includes("edge-policy rule 1000")));
  const rows = resourceView(inv, []).rows;
  assert.ok(
    rows.some((r) => r.kind === "Network firewall policy rule" && r.id === "edge-policy rule 1000" && /Open to the internet: tcp:6379/.test(r.exposure ?? "")),
  );
  // A rule for another service account's instances reaches nothing here.
  const other = gcpInventory({ firewallPolicies: inForce([policy("network", "edge-policy", [{ ...redis, targetServiceAccounts: [DEFAULT_SA] }])]) });
  assert.equal(failing(other, "GCN-003")[0].severity, "low");
});

test("the network's enforcement order decides between its VPC rules and its network firewall policy", () => {
  const redis = pRule({ priority: 1000, rules: [{ protocol: "tcp", ports: ["6379"] }] });
  const denyRedis = rule({
    name: "deny-redis",
    action: "deny",
    priority: 1000,
    targetTags: [],
    sources: ["0.0.0.0/0", "::/0"],
    rules: [{ protocol: "tcp", ports: ["6379"] }],
  });
  const after = gcpInventory({ firewalls: [denyRedis], firewallPolicies: inForce([policy("network", "edge-policy", [redis])], "after") });
  const late = failing(after, "GCN-003")[0];
  assert.equal(late.severity, "medium", "the VPC's own deny comes first: one step lower");
  assert.match(late.detail, /firewall rule deny-redis denies it/);
  const before = gcpInventory({ firewalls: [denyRedis], firewallPolicies: inForce([policy("network", "edge-policy", [redis])], "before") });
  assert.equal(failing(before, "GCN-003")[0].severity, "high", "the policy comes first and lets the internet in");
  // Global network firewall policies come before regional ones.
  const regional = policy("regional", "edge-regional", [pRule({ priority: 10, action: "deny", rules: [{ protocol: "tcp", ports: ["6379"] }] })]);
  const both = gcpInventory({ firewalls: [], firewallPolicies: inForce([regional, policy("network", "edge-policy", [redis])]) });
  assert.equal(failing(both, "GCN-003").find((x) => x.resource === "edge-policy rule 1000")?.severity, "high");
});

test("among the VPC's own rules a deny beats an allow of the same priority", () => {
  const deny = rule({ name: "deny-ssh", action: "deny", priority: 1000, targetTags: [], rules: [{ protocol: "tcp", ports: ["22"] }] });
  const f = failing(gcpInventory({ firewalls: [ssh, deny] }), "GCN-001")[0];
  assert.equal(f.severity, "high", "one step lower: the project's own deny, which anyone in the project can undo");
  assert.match(f.detail, /firewall rule deny-ssh denies it/);
});

test("what Keelson can't match is named, never guessed", () => {
  // A deny by secure tag above may or may not apply: the finding stays as it is, and is only likely.
  const byTag = policy("hierarchy", "org-baseline", [{ ...noSsh, bySecureTags: true }]);
  const tagged = failing(gcpInventory({ firewalls: [ssh], firewallPolicies: inForce([byTag]) }), "GCN-001")[0];
  assert.equal(tagged.severity, "critical");
  assert.equal(tagged.confidence, "likely");
  assert.match(
    tagged.detail,
    /Keelson can't tell all of it: rule 100 \(no-ssh\) of hierarchical firewall policy org-baseline applies to instances by secure tag/,
  );
  // An allow by secure tag: which instances it reaches is unknown.
  const allowByTag = policy("network", "edge-policy", [pRule({ bySecureTags: true })]);
  const maybe = failing(gcpInventory({ firewalls: [], firewallPolicies: inForce([allowByTag]) }), "GCN-001")[0];
  assert.equal(maybe.severity, "critical");
  assert.equal(maybe.confidence, "likely");
  assert.match(maybe.detail, /Keelson can't tell which instances it reaches\. It may apply to web-1/);
  // A deny from countries is evaluated on its ranges, and the rest is named.
  const geo = policy("hierarchy", "org-baseline", [{ ...noSsh, sources: [], unresolved: ["countries KP"] }]);
  const g = failing(gcpInventory({ firewalls: [ssh], firewallPolicies: inForce([geo]) }), "GCN-001")[0];
  assert.equal(g.severity, "critical");
  assert.match(g.detail, /also matches countries KP, which Keelson can't turn into addresses/);
});

test("IPv4 and IPv6 are judged apart: a deny of one family leaves the other open, where the instance has an address in it", () => {
  const v4only = policy("hierarchy", "org-baseline", [{ ...noSsh, sources: ["0.0.0.0/0"] }]);
  const both = { firewalls: [{ ...ssh, sources: ["0.0.0.0/0", "::/0"] }], firewallPolicies: inForce([v4only]) };
  const v = firewallsOf(gcpInventory(both)).verdict(instance(), "tcp", 22);
  assert.equal(v.anyone.v4?.action, "deny");
  assert.equal(v.anyone.v6?.action, "allow");
  // web-1 has only an IPv4 address: the IPv6 allow reaches nothing of it.
  assert.equal(failing(gcpInventory(both), "GCN-001")[0].severity, "low");
  const dual = gcpInventory({ ...both, instances: [instance({ publicIps: ["203.0.113.10", "2001:db8::10"] })] });
  assert.equal(failing(dual, "GCN-001")[0].severity, "critical");
});

test("an origin a policy above locks to Cloudflare is locked, and one it opens is open", () => {
  const cloudflareOnly = policy("hierarchy", "org-baseline", [
    pRule({ priority: 100, action: "goto_next", sources: ["173.245.48.0/20"], rules: [{ protocol: "tcp", ports: ["443"] }] }),
    pRule({ priority: 200, action: "deny", rules: [{ protocol: "tcp", ports: ["80", "443"] }] }),
  ]);
  const locked = ownOrigins(gcpInventory({ firewallPolicies: inForce([cloudflareOnly]) }))!;
  assert.equal(locked[0].web, "cloudflare");
  assert.ok(
    locked[0].groups?.some((g) => g.id === "allow-https"),
    "the VPC rule that would let anyone in is named",
  );
  const openedAbove = ownOrigins(
    gcpInventory({ firewalls: [], firewallPolicies: inForce([policy("network", "edge-policy", [pRule({ rules: [{ protocol: "tcp", ports: ["443"] }] })])]) }),
  )!;
  assert.equal(openedAbove[0].web, "open");
  assert.deepEqual(openedAbove[0].groups, [{ id: "edge-policy rule 1000", name: "edge-policy rule 1000" }]);
});

test("getEffectiveFirewalls' answer is read as policies, without Google's own and without egress rules", () => {
  const policies = policiesOf({
    firewallPolicys: [
      {
        name: "804311200417",
        shortName: "org-baseline",
        type: "HIERARCHY",
        rules: [
          { priority: 10, direction: "INGRESS", action: "deny", match: { srcNetworkType: "INTERNET", layer4Configs: [{ ipProtocol: "tcp", ports: ["22"] }] } },
          { priority: 20, direction: "INGRESS", action: "allow", match: { srcNetworkType: "INTRA_VPC", layer4Configs: [{ ipProtocol: "all" }] } },
          {
            priority: 30,
            direction: "INGRESS",
            action: "allow",
            match: { srcIpRanges: ["0.0.0.0/0"], srcRegionCodes: ["US"], layer4Configs: [{ ipProtocol: "tcp" }] },
            targetSecureTags: [{ name: "tagValues/1", state: "INEFFECTIVE" }],
          },
          { priority: 40, direction: "EGRESS", action: "deny", match: { destIpRanges: ["0.0.0.0/0"], layer4Configs: [{ ipProtocol: "all" }] } },
        ],
      },
      { name: "edge", type: "NETWORK", rules: [{ priority: 1, action: "apply_security_profile_group", match: { srcIpRanges: ["0.0.0.0/0"] } }] },
      { name: "system", type: "SYSTEM_GLOBAL", rules: [{ priority: 1, action: "allow", match: { srcIpRanges: ["0.0.0.0/0"] } }] },
    ],
  });
  assert.deepEqual(
    policies.map((p) => [p.name, p.kind, p.rules.length]),
    [
      ["org-baseline", "hierarchy", 3],
      ["edge", "network", 1],
    ],
  );
  const [internet, intra, ineffective] = policies[0].rules;
  assert.deepEqual(internet.sources, ["0.0.0.0/0", "::/0"], "the internet, as a network type");
  assert.equal(intra.internalOnly, true);
  assert.equal(ineffective.disabled, true, "every target secure tag is gone, so Google Cloud ignores it");
  assert.deepEqual(ineffective.unresolved, ["countries US"]);
  assert.equal(policies[1].rules[0].action, "inspect");
});
