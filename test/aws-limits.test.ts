// The limits AWS puts on top of identity policies, and conditions on resource
// policies: what a condition does to "who" (an organization, an account, a network,
// named addresses, or nothing at all), permission boundaries, AWS managed policies'
// documents, and an organization's service control and resource control policies,
// read by the management account and applied to a member account in the same entity.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  allowsAnyone,
  anyoneFrom,
  conditionReach,
  DANGEROUS,
  orgOnly,
  reduce,
  reduceLimit,
  SINGLE,
  TAKEOVER,
  type Statement,
} from "../src/providers/aws/policy.ts";
import { judgePower, orgLimitsFor, withOrgLimits } from "../src/providers/aws/limits.ts";
import { collectAws } from "../src/providers/aws/inventory.ts";
import { readOrganization } from "../src/providers/aws/organization.ts";
import { AwsClient, AwsError, parseCredentials } from "../src/providers/aws/client.ts";
import { evaluateAws } from "../src/providers/aws/engine.ts";
import { awsLinks } from "../src/providers/aws/views.ts";
import { installMockAws, MOCK_AWS_ACCOUNT, MOCK_AWS_TOKEN } from "../dev/mock/aws.ts";
import { MOCK_AWS_MEMBER, MOCK_AWS_ORG } from "../dev/mock/aws-identity.ts";
import { NO_RELATED } from "../src/core/types.ts";
import type { AwsIdentityPower, AwsInventory } from "../src/providers/aws/types.ts";
import { opts } from "./fixtures/inventory.ts";

/** A list of conditions, typed as policies give them. */
const conditions = (cs: NonNullable<Statement["Condition"]>[]) => cs;

const anyone = (Condition?: Statement["Condition"]) =>
  JSON.stringify({ Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "*", Condition }] });

test("a condition narrows who a resource policy lets in only when it names who, or from where inside AWS", () => {
  // Narrowing: the organization, an account, a source, a network, a named address.
  for (const c of conditions([
    { StringEquals: { "aws:PrincipalOrgID": "o-example" } },
    { "ForAnyValue:StringLike": { "aws:PrincipalOrgPaths": ["o-example/r-ab12/ou-ab12-11111111/*"] } },
    { StringEquals: { "aws:SourceAccount": "123456789012" } },
    { ArnLike: { "aws:SourceArn": "arn:aws:sns:us-east-1:123456789012:alerts" } },
    { StringEquals: { "aws:SourceOwner": "123456789012" } },
    { StringEquals: { "aws:SourceVpc": "vpc-0example" } },
    { StringEquals: { "aws:SourceVpce": "vpce-0example" } },
    // A key Keelson doesn't know still counts as narrowing, as it always has.
    { StringEquals: { "s3:ExistingObjectTag/team": "web" } },
  ]))
    assert.equal(allowsAnyone(anyone(c)), false, JSON.stringify(c));
  // Not narrowing: only the request, a negated test, IfExists, a wildcard, every address.
  for (const c of conditions([
    { Bool: { "aws:SecureTransport": "true" } },
    { StringNotEquals: { "aws:PrincipalOrgID": "o-example" } },
    { StringEqualsIfExists: { "aws:SourceAccount": "123456789012" } },
    { StringLike: { "aws:PrincipalArn": "*" } },
    { IpAddress: { "aws:SourceIp": "0.0.0.0/0" } },
    { IpAddress: { "aws:SourceIp": ["203.0.113.0/24", "::/0"] } },
    { NotIpAddress: { "aws:SourceIp": "203.0.113.0/24" } },
  ]))
    assert.equal(allowsAnyone(anyone(c)), true, JSON.stringify(c));
  assert.equal(allowsAnyone(anyone()), true, "no condition at all");

  // aws:SourceIp narrows to the ranges it names, which are kept so the known addresses can say whose they are.
  assert.deepEqual(conditionReach({ IpAddress: { "aws:SourceIp": ["203.0.113.0/24", "198.51.100.7/32"] } }), {
    narrows: true,
    ranges: ["203.0.113.0/24", "198.51.100.7/32"],
  });
  assert.deepEqual(anyoneFrom(anyone({ IpAddress: { "aws:SourceIp": "203.0.113.0/24" } })), ["203.0.113.0/24"]);
  assert.deepEqual(anyoneFrom(anyone()), ["0.0.0.0/0"]);
  assert.equal(anyoneFrom(anyone({ StringEquals: { "aws:SourceVpce": "vpce-0example" } })), null, "a network endpoint isn't an address range");
  // An address range with another narrowing key is narrowed by that key, not only by address.
  assert.deepEqual(conditionReach({ IpAddress: { "aws:SourceIp": "203.0.113.0/24" }, StringEquals: { "aws:PrincipalOrgID": "o-example" } }), {
    narrows: true,
    ranges: null,
  });
});

test("policies reduce to what escalation and administrator access are made of, and limits only claim what holds for every request", () => {
  assert.deepEqual(reduce([{ Effect: "Allow", Action: "*", Resource: "*" }]), { full: true, allow: DANGEROUS, deny: [] });
  assert.equal(reduce([{ Effect: "Allow", Action: "iam:*", Resource: "*" }]).full, true, "all of IAM can grant itself the rest");
  // PowerUserAccess: everything but IAM, so no way to pass a role.
  const power = reduce([{ Effect: "Allow", NotAction: ["iam:*", "organizations:*"], Resource: "*" }]);
  assert.equal(power.full, false);
  assert.ok(power.allow.includes("ec2:RunInstances") && !power.allow.includes("iam:PassRole"));
  // A conditional Allow grants nothing for sure; a conditional Deny takes nothing away for sure.
  assert.deepEqual(
    reduce([{ Effect: "Allow", Action: "iam:PassRole", Resource: "*", Condition: { StringEquals: { "iam:PassedToService": "glue.amazonaws.com" } } }]).allow,
    [],
  );
  assert.deepEqual(reduce([{ Effect: "Deny", Action: "iam:*", Resource: "*", Condition: { Bool: { "aws:MultiFactorAuthPresent": "false" } } }]).deny, []);
  // As a limit, a conditional Allow still allows (the limit isn't claimed) and only an unconditional Deny refuses.
  const boundary = reduceLimit([
    { Effect: "Allow", Action: "lambda:*", Resource: "*" },
    { Effect: "Allow", Action: "iam:PassRole", Resource: "arn:aws:iam::123456789012:role/app-*" },
  ]);
  assert.ok(boundary.allow.includes("iam:PassRole") && boundary.allow.includes("lambda:CreateFunction") && !boundary.allow.includes("iam:AttachRolePolicy"));

  // A data perimeter closes a service to anyone outside the organization; one with an exception it can't vouch for doesn't.
  const perimeter: Statement = {
    Effect: "Deny",
    Principal: "*",
    Action: ["s3:*", "sts:AssumeRole"],
    Resource: "*",
    Condition: { StringNotEqualsIfExists: { "aws:PrincipalOrgID": "o-example" }, BoolIfExists: { "aws:PrincipalIsAWSService": "false" } },
  };
  assert.deepEqual(orgOnly([perimeter], ["s3:GetObject", "sts:AssumeRole", "kms:Decrypt"]), ["s3:GetObject", "sts:AssumeRole"]);
  const excepted = { ...perimeter, Condition: { ...perimeter.Condition, StringNotEquals: { "aws:ResourceTag/public": "true" } } };
  assert.deepEqual(orgOnly([excepted], ["s3:GetObject"]), []);
});

test("an identity's power is what its policies allow once its own Denies, its boundary and the organization's policies take their part", () => {
  const all = (via: string) => Object.fromEntries(DANGEROUS.map((a) => [a, [via]]));
  const admin: AwsIdentityPower = {
    kind: "role",
    name: "ops",
    adminVia: "the AdministratorAccess policy",
    grants: all("the AWS managed policy AdministratorAccess"),
    denies: {},
  };
  assert.equal(judgePower(admin, null).admin, true);

  // A boundary that allows no IAM takes administrator access and every path away.
  const bounded = judgePower({ ...admin, boundary: { name: "app-boundary", allow: ["lambda:CreateFunction", "ec2:RunInstances"], deny: [] } }, null);
  assert.deepEqual([bounded.admin, bounded.paths, bounded.limit], [false, [], "its permission boundary app-boundary"]);
  assert.equal(bounded.wouldHave, "administrator access through the AdministratorAccess policy");

  // A service control policy that denies changing IAM but not passing roles leaves the paths that run code as another role.
  const scp = Object.fromEntries(SINGLE.map((a) => [a, "deny-iam-changes"]));
  const partly = judgePower(admin, scp);
  assert.equal(partly.admin, false);
  assert.ok(partly.paths.every((p) => p.startsWith("iam:PassRole with ")) && partly.paths.length > 0);
  assert.equal(partly.limit, "the organization's policy deny-iam-changes");
  // Roles AWS made for its own services aren't limited by service control policies.
  assert.equal(judgePower({ ...admin, serviceLinked: true }, scp).admin, true);

  // A Deny in the identity's own policies is a limit too.
  const denied = judgePower({ ...admin, denies: { "iam:PassRole": ["the inline policy no-pass"] } }, null);
  assert.equal(denied.admin, false);
  assert.match(denied.limit ?? "", /a Deny in the inline policy no-pass/);
  assert.ok(denied.paths.includes("iam:AttachRolePolicy") && !denied.paths.some((p) => p.startsWith("iam:PassRole")));
});

test("AWS managed policies, permission boundaries and the organization's policies are read from the mock, and members get theirs from the management account", async () => {
  const restore = installMockAws();
  const real = globalThis.fetch;
  let versionReads = 0;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    if (String(input instanceof Request ? input.url : input).includes("Action=GetPolicyVersion")) versionReads++;
    return real(input, init);
  }) as typeof fetch;
  try {
    const kept = new Map<string, unknown>();
    const cache = {
      get: <T>(k: string) => (kept.get(k) as T) ?? null,
      put: (k: string, v: unknown) => void kept.set(k, v),
      keys: (p: string) => [...kept.keys()].filter((k) => k.startsWith(p)),
      delete: (k: string) => void kept.delete(k),
    };
    const scan = () => collectAws(new AwsClient(parseCredentials(MOCK_AWS_TOKEN)!, MOCK_AWS_ACCOUNT), () => {}, cache);
    const main = await scan();
    assert.ok(versionReads > 0 && [...kept.keys()].some((k) => k.startsWith("awsmanaged:arn:aws:iam::aws:policy/AdministratorAccess@")));
    const before = versionReads;
    await scan();
    assert.equal(versionReads, before, "a version of an AWS managed policy is read once, then kept");
    assert.ok(!JSON.stringify([...kept.values()]).includes("Statement"), "only what a policy amounts to is kept, never its document");

    const r = evaluateAws(main, opts());
    const aid013 = r.results.filter((f) => f.checkId === "AID-013");
    const pipeline = aid013.find((f) => f.resource === "data-pipeline")!;
    assert.equal(pipeline.pass, false, "an AWS managed policy's grant counts");
    assert.match(pipeline.detail, /iam:PassRole with glue:CreateJob.*through the AWS managed policy MockDataPipelineFullAccess/);
    const build = aid013.find((f) => f.resource === "build-runner")!;
    assert.equal(build.pass, true, "the boundary takes its paths away");
    assert.match(build.detail, /would give it .*iam:AttachRolePolicy.*but its permission boundary build-boundary takes that away/);
    assert.equal(aid013.find((f) => f.resource === "ci-runner")?.pass, false, "an inline policy's paths are still found");
    assert.ok(!aid013.some((f) => f.resource === "github-deploy"), "PowerUserAccess allows no IAM, so no way to pass a role");

    // The management account reads the organization, and neither kind of policy applies to it.
    assert.equal(main.organization?.id, MOCK_AWS_ORG);
    assert.equal(orgLimitsFor(main, {}), null);
    assert.equal(r.results.find((f) => f.checkId === "AID-009" && f.resource === "partner-access")?.pass, false);
    const published = awsLinks(main).awsOrgPolicies!;
    assert.deepEqual(
      published.map((e) => e.account),
      [MOCK_AWS_MEMBER],
      "member accounts only: not the management account, not a suspended one",
    );
    assert.deepEqual(new Set(published[0].scp.map((s) => s.action)), new Set(TAKEOVER), "the unit's policy takes every IAM change away");
    assert.ok(published[0].scp.every((s) => s.by === "deny-iam-changes"));
    assert.deepEqual(published[0].rcp.map((s) => s.service).sort(), ["kms", "s3", "secretsmanager", "sqs", "sts"]);
    assert.ok(!JSON.stringify(published).includes("Statement"));

    // A member account in the same entity: it can't read the policies, so it publishes an empty list and gets the
    // management account's through the merged links.
    const member: AwsInventory = {
      ...main,
      accountId: MOCK_AWS_MEMBER,
      organization: { id: MOCK_AWS_ORG, managementAccount: MOCK_AWS_ACCOUNT, policies: null },
    };
    assert.deepEqual(awsLinks(member).awsOrgPolicies, []);
    const related = { ...NO_RELATED, awsOrgPolicies: published, unknown: [] };
    const m = evaluateAws(member, opts({ related }));
    const of = (id: string, resource: string) => m.results.find((f) => f.checkId === id && f.resource === resource)!;
    assert.equal(of("AID-009", "partner-access").pass, true);
    assert.match(of("AID-009", "partner-access").detail, /resource control policy data-perimeter refuses anyone outside the organization/);
    assert.equal(of("AMQ-003", "jobs").pass, true, "aws:SecureTransport alone lets anyone in, but the perimeter doesn't");
    assert.equal(of("AID-013", "ci-runner").pass, true);
    assert.match(of("AID-013", "ci-runner").detail, /the organization's policy deny-iam-changes takes that away/);
    assert.equal(of("AEC-007", "web-1 (i-0web00000000000001)").pass, true, "the role isn't an administrator in this account");
    assert.match(of("AEC-007", "web-1 (i-0web00000000000001)").detail, /deny-iam-changes takes that away/);
    assert.ok(!m.results.some((f) => f.checkId === "AID-008" && !f.pass), "a user can't take over the account through their group either");

    // While the management account's list is unknown (not scanned since), nothing is passed on its account.
    const unknown = evaluateAws(member, opts({ related: { ...NO_RELATED, unknown: ["awsOrgPolicies"] } }));
    assert.equal(unknown.results.find((f) => f.checkId === "AID-009" && f.resource === "partner-access")?.pass, false);
    assert.equal(unknown.results.find((f) => f.checkId === "AID-013" && f.resource === "ci-runner")?.pass, false);
    // The judgement is the same whether the scan or the engine applies it.
    assert.deepEqual(withOrgLimits(withOrgLimits(member, related), related).escalations, withOrgLimits(member, related).escalations);
  } finally {
    globalThis.fetch = real;
    restore();
  }
});

test("a member account that may not list the organization is asked again only after a week, or for another organization", async () => {
  const sent: string[] = [];
  let orgId = MOCK_AWS_ORG;
  const client = {
    rpc: async (_service: string, _region: string, action: string) => {
      sent.push(action);
      if (action === "DescribeOrganization") return { Organization: { Id: orgId, MasterAccountId: MOCK_AWS_ACCOUNT } };
      throw new AwsError(400, "AccessDeniedException", "You don't have permissions to access this resource.");
    },
  } as unknown as AwsClient;
  const kept = new Map<string, unknown>();
  const cache = {
    get: <T>(k: string) => (kept.get(k) as T) ?? null,
    put: (k: string, v: unknown) => void kept.set(k, v),
    keys: (p: string) => [...kept.keys()].filter((k) => k.startsWith(p)),
    delete: (k: string) => void kept.delete(k),
  };
  const day = 24 * 60 * 60 * 1000;
  const t0 = Date.UTC(2026, 11, 8);
  const lists = () => sent.filter((a) => a === "ListRoots").length;

  assert.deepEqual(await readOrganization(client, MOCK_AWS_MEMBER, cache, t0), { id: MOCK_AWS_ORG, managementAccount: MOCK_AWS_ACCOUNT, policies: null });
  assert.equal(lists(), 1, "the first scan tries, in case the account is a delegated administrator");
  assert.equal((await readOrganization(client, MOCK_AWS_MEMBER, cache, t0 + day))?.policies, null);
  assert.equal(lists(), 1, "the next day's scan remembers the refusal and sends no ListRoots");
  await readOrganization(client, MOCK_AWS_MEMBER, cache, t0 + 8 * day);
  assert.equal(lists(), 2, "a week later it asks again");
  orgId = "o-mockother01";
  await readOrganization(client, MOCK_AWS_MEMBER, cache, t0 + 9 * day);
  assert.equal(lists(), 3, "another organization is asked at once");
  // The management account never remembers a refusal: for it, one is a coverage gap.
  await assert.rejects(readOrganization(client, MOCK_AWS_ACCOUNT, cache, t0 + 9 * day), AwsError);
});
