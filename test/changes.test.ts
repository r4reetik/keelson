// Who last changed the resource behind a finding (src/providers/aws/changes.ts,
// src/server/changes.ts): CloudTrail's event history is asked with LookupEvents
// only for failing resources it has no answer for, at most MAX_LOOKUPS per region
// a scan; each event is reduced as it is read, so its source address, request,
// user agent and full access key ID are never kept; a refusal is a coverage gap no
// check requires; and the answer is joined onto the finding, its CSV row and the
// owner suggestion when read. People and addresses are fictional.

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { howOf, lookupName, MAX_LOOKUPS, reduceEvent } from "../src/providers/aws/changes.ts";
import { changeLine, changeWho, personOf, type ResourceChange } from "../src/shared/changes.ts";
import { installMockAws, MOCK_AWS_ACCOUNT, TRAIL_EVENTS } from "../dev/mock/aws.ts";
import { seedAws } from "../dev/mock/accounts.ts";
import { makeApp } from "./helpers/app.ts";

const DB_SG = "sg-0db00000000000001";
/** What CloudTrail's events hold and Keelson must drop. */
const RAW = [
  "192.0.2.231",
  "192.0.2.177",
  "192.0.2.209",
  "ASIAMOCKJANE00001234",
  "ASIAMOCKTERRAFORM042",
  "ipPermissions",
  "bucketPolicy",
  "HashiCorp",
  "AWS Internal",
];

describe("reading an event", () => {
  test("keeps who, how and when, and drops the rest", () => {
    const [read, write] = TRAIL_EVENTS[DB_SG] as Record<string, unknown>[];
    assert.equal(reduceEvent(read, "eu-west-1"), null, "a read changes nothing");
    const c = reduceEvent(write, "eu-west-1")!;
    assert.deepEqual(
      { event: c.event, at: c.at, kind: c.kind, role: c.role, session: c.session, key: c.key, how: c.how },
      {
        event: "AuthorizeSecurityGroupIngress",
        at: "2026-11-20T09:14:00.000Z",
        kind: "role",
        role: "AWSReservedSSO_AdministratorAccess_0123abcd4567ef89",
        session: "jane@mock.example",
        key: "1234",
        how: "console",
      },
    );
    const tf = reduceEvent((TRAIL_EVENTS["mock-public-assets"] as Record<string, unknown>[])[0], "eu-west-1")!;
    assert.equal(tf.how, "terraform");
    const kept = JSON.stringify([c, tf]);
    for (const raw of RAW) assert.ok(!kept.includes(raw), `${raw} is not kept`);
  });

  test("says how a call was made from the user agent's kind", () => {
    assert.equal(howOf("aws-cli/2.17.0 md/awscrt#0.20 ua/2.0 os/linux", null, false).how, "cli");
    assert.equal(howOf("Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0", null, false).how, "sdk");
    assert.equal(howOf("aws-sdk-go-v2/1.32.6 os/linux", null, false).how, "sdk");
    assert.equal(howOf("cloudformation.amazonaws.com", "cloudformation.amazonaws.com", false).how, "cloudformation");
    assert.deepEqual(howOf("autoscaling.amazonaws.com", "autoscaling.amazonaws.com", false), { how: "service", service: "autoscaling.amazonaws.com" });
    assert.equal(howOf("Mozilla/5.0", null, true).how, "console");
    assert.equal(howOf(null, "not a service", false).how, "unknown");
  });

  test("asks about one thing CloudTrail names, never the account, a service or a DNS record", () => {
    assert.equal(lookupName(`database (${DB_SG})`), DB_SG);
    assert.equal(lookupName("i-0web00000000000001 (web-1)"), "i-0web00000000000001");
    assert.equal(lookupName("mock-public-assets"), "mock-public-assets");
    assert.equal(lookupName("alex"), "alex");
    for (const r of ["Account", "Password policy", "CloudTrail", "GuardDuty", "root", "old-shop.mock-aws.example"]) assert.equal(lookupName(r), null, r);
    assert.equal(
      lookupName("logs.mock.example", (n) => n === "logs.mock.example"),
      "logs.mock.example",
      "a bucket named like a domain",
    );
  });

  test("names a person only when the event does", () => {
    const base: ResourceChange = {
      event: "PutBucketAcl",
      at: "2026-11-01T00:00:00.000Z",
      region: "eu-west-1",
      kind: "role",
      user: null,
      role: null,
      session: null,
      key: null,
      how: "unknown",
      service: null,
      link: null,
    };
    const sso = { ...base, role: "AWSReservedSSO_ReadWrite_89abcdef01234567", session: "sam@mock.example", how: "console" as const };
    assert.equal(personOf(sso), "sam@mock.example");
    assert.equal(changeWho(sso), "sam@mock.example (IAM Identity Center, ReadWrite)");
    assert.equal(personOf({ ...base, role: "deployer", session: "run-42" }), null, "a machine's session isn't a person");
    assert.equal(changeWho({ ...base, role: "deployer", session: "run-42" }), "run-42, as role deployer");
    assert.equal(personOf({ ...base, kind: "user", user: "alex", key: "A1B2" }), "alex");
    assert.equal(changeWho({ ...base, kind: "user", user: "alex", key: "A1B2" }), "IAM user alex (access key …A1B2)");
    assert.equal(personOf({ ...base, kind: "service", service: "autoscaling.amazonaws.com" }), null);
    assert.equal(
      changeLine({ last: sso, name: "b", complete: true, days: 90 }, (iso) => iso.slice(0, 10)),
      "sam@mock.example (IAM Identity Center, ReadWrite) called PutBucketAcl in the console on 2026-11-01.",
    );
    assert.equal(changeLine({ last: null, name: "b", complete: true, days: 90 }, String), "No change to b found in the last 90 days of events.");
    assert.equal(changeLine({ last: null, name: "b", complete: false, days: 90 }, String), "No change to b found among the most recent events Keelson read.");
  });
});

describe("a scan against the mocked API", () => {
  let asked: { region: string; name: string }[] = [];
  let restore: () => void;
  before(() => {
    restore = installMockAws({
      onRequest: (u, init) => {
        if ((new Headers(init?.headers).get("x-amz-target") ?? "").endsWith(".LookupEvents"))
          asked.push({ region: u.hostname.split(".")[1], name: JSON.parse(String(init?.body)).LookupAttributes?.[0]?.AttributeValue });
      },
    });
  });
  after(() => restore());

  test("looks up failing resources, at most MAX_LOOKUPS a region, once, and joins the answer onto findings", async () => {
    const t = makeApp();
    try {
      seedAws(t.repo, t.vault);
      asked = [];
      await t.scanner.start("test", [MOCK_AWS_ACCOUNT]).done;
      const first = asked;
      assert.ok(first.some((a) => a.name === DB_SG) && first.some((a) => a.name === "mock-public-assets"));
      for (const region of new Set(first.map((a) => a.region)))
        assert.ok(first.filter((a) => a.region === region).length <= MAX_LOOKUPS, `${region} is asked at most ${MAX_LOOKUPS} times`);
      assert.ok(!first.some((a) => a.name === "CloudTrail" || a.name.split(".").length > 2), "neither a service nor a DNS record is looked up");
      const snap = t.repo.scans.latest(MOCK_AWS_ACCOUNT)!.snap!;
      const db = snap.changes!.resources.find((r) => r.name === DB_SG)!;
      assert.equal(db.last?.event, "AuthorizeSecurityGroupIngress");
      assert.equal(snap.changes!.days, 90);

      // The next scan asks only about what the first left waiting, never again about what it answered.
      asked = [];
      await t.scanner.start("test", [MOCK_AWS_ACCOUNT]).done;
      const again = new Set(first.map((a) => `${a.region}/${a.name}`));
      assert.deepEqual(
        asked.filter((a) => again.has(`${a.region}/${a.name}`)),
        [],
      );
      assert.ok(
        t.repo.scans.latest(MOCK_AWS_ACCOUNT)!.snap!.changes!.resources.some((r) => r.name === DB_SG),
        "the answer is kept",
      );

      // Joined onto the finding, its owner suggestion and its CSV row.
      const list = await t.json(`/api/findings?scope=a:${MOCK_AWS_ACCOUNT}`);
      const finding = list.findings.find((f: { resource: string; lastChange?: unknown }) => f.resource.includes(DB_SG) && f.lastChange);
      assert.ok(finding, "a finding on the database's security group says who last changed it");
      const one = await t.json(`/api/finding/${finding.fingerprint}`);
      assert.equal(one.finding.lastChange.person, "jane@mock.example");
      assert.match(one.finding.lastChange.last.link, /^https:\/\/eu-west-1\.console\.aws\.amazon\.com\/cloudtrailv2\//);
      const bucket = list.findings.find(
        (f: { resource: string; lastChange?: { person: string | null } }) => f.resource === "mock-public-assets" && f.lastChange,
      );
      assert.equal(bucket.lastChange.person, null, "a Terraform run isn't a person to suggest");
      const csv = await (await t.call(`/api/export/findings.csv?scope=a:${MOCK_AWS_ACCOUNT}`)).text();
      assert.match(csv.split("\r\n")[0], /,lastChange$/);
      assert.ok(
        csv.includes("jane@mock.example (IAM Identity Center, AdministratorAccess) called AuthorizeSecurityGroupIngress in the console on 2026-11-20."),
      );
      assert.ok(csv.includes("terraform-run-42, as role terraform-deployer called PutBucketPolicy with Terraform on 2026-10-02."));

      // Nothing raw from an event is stored or served.
      const stored = JSON.stringify({
        snap: t.repo.scans.latest(MOCK_AWS_ACCOUNT)!.snapshot,
        cache: t.repo.cache.keys(MOCK_AWS_ACCOUNT, "trail:").map((k) => t.repo.cache.get(MOCK_AWS_ACCOUNT, k)),
        list,
        one,
        csv,
      });
      for (const raw of RAW) assert.ok(!stored.includes(raw), `${raw} is never kept or served`);
    } finally {
      t.cleanup();
    }
  });
});

test("a policy without LookupEvents is a coverage gap no check requires, and findings stay the same", async () => {
  const counts: Record<string, string[]> = {};
  for (const deny of [false, true]) {
    const restore = installMockAws(deny ? { denyActions: ["LookupEvents"] } : {});
    const t = makeApp();
    try {
      seedAws(t.repo, t.vault);
      await t.scanner.start("test", [MOCK_AWS_ACCOUNT]).done;
      const scan = t.repo.scans.latest(MOCK_AWS_ACCOUNT)!;
      counts[String(deny)] = t.repo.findings
        .forScan(scan.id, t.repo.settings.get().slaDays)
        .map((f) => `${f.checkId} ${f.zone} ${f.resource} ${f.severity}`)
        .sort();
      const coverage = scan.snap!.coverage as { key: string; ok: boolean; skippedChecks?: string[] }[];
      const gap = coverage.find((c) => c.key === "cloudtrailEvents");
      if (!deny) assert.ok(gap?.ok, "read when allowed");
      if (deny) {
        assert.equal(gap?.ok, false, "the refusal is recorded");
        assert.deepEqual(gap?.skippedChecks, [], "no check requires it");
        assert.equal(scan.snap!.changes!.resources.length, 0);
        assert.ok(scan.snap!.changes!.waiting > 0);
      }
    } finally {
      t.cleanup();
      restore();
    }
  }
  assert.deepEqual(counts.true, counts.false);
});
