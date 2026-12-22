// Attack paths: what a role's policies reach once limits are applied, how a way in,
// the route to it and the identity it runs as are rated together, and the API over
// the mock entity: the paths, entities kept apart, a limited user, and triage taking
// a way in off a path at once.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { dataName, dataOf, reduceLimit } from "../src/providers/aws/policy.ts";
import { identityReach } from "../src/providers/aws/limits.ts";
import type { AwsIdentityPower } from "../src/providers/aws/types.ts";
import {
  attackTitle,
  FOOTHOLD_CHECKS,
  FOOTHOLD_VULNS,
  footholdHref,
  footholdPhrase,
  footholdStrength,
  identityLevel,
  impactsOf,
  rateAttack,
  worthAPath,
  type AttackChain,
  type AttackPathsResponse,
  type FindingPathsResponse,
  type Foothold,
  type FootholdKind,
  type IdentityReach,
} from "../src/shared/attack.ts";
import { CHECK_BY_ID, CHECKS } from "../src/providers/catalog.ts";
import { imageCheckMeta } from "../src/core/image-checks.ts";
import { IMAGE_PLATFORMS } from "../src/shared/images.ts";
import type { MapResponse } from "../src/shared/map.ts";
import type { OverviewData } from "../src/shared/api.ts";
import { makeApp } from "./helpers/app.ts";
import { installMockCloudflare, MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_TOKEN_2 } from "../dev/mock/cloudflare.ts";
import { installMockAws, mockAws, MOCK_AWS_TASK_TOKEN, MOCK_AWS_TOKEN } from "../dev/mock/aws.ts";
import { installMockGitlab, MOCK_GITLAB_ACCOUNT } from "../dev/mock/gitlab.ts";
import { MOCK_IMAGE_ENV_SECRET, MOCK_IMAGE_FILE_SECRET, MOCK_KEV, type MockTrivyOptions } from "../dev/mock/trivy.ts";
import { seedAccount, seedAws, seedGitlab } from "../dev/mock/accounts.ts";
import { seedKnownAddresses } from "../dev/mock/addresses.ts";

describe("what a role reaches", () => {
  test("policies reduce to the data they reach, by name or every one, and never by a conditional Allow", () => {
    assert.deepEqual(
      dataOf([
        { Effect: "Allow", Action: ["secretsmanager:GetSecretValue", "kms:Decrypt"], Resource: "*" },
        { Effect: "Allow", Action: "s3:GetObject", Resource: ["arn:aws:s3:::reports/*", "arn:aws:s3:::logs/2026/*"] },
        { Effect: "Allow", Action: "ssm:GetParameter", Resource: "*", Condition: { StringEquals: { "aws:ResourceTag/app": "web" } } },
      ]),
      { secrets: ["*"], keys: ["*"], objects: ["logs", "reports"] },
    );
    // Everything but IAM reaches every kind of data.
    const power = dataOf([{ Effect: "Allow", NotAction: ["iam:*", "organizations:*"], Resource: "*" }]);
    assert.ok(Object.values(power).every((names) => names?.[0] === "*") && Object.keys(power).length === 7);
    assert.equal(dataName("secrets", "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-??????"), "prod/db");
    assert.equal(dataName("secrets", "arn:aws:secretsmanager:*:*:secret:*"), "*");
    assert.equal(dataName("parameters", "arn:aws:ssm:eu-west-1:111122223333:parameter/app/*"), "/app/*");
    assert.equal(dataName("keys", "arn:aws:kms:*:111122223333:key/*"), "*");
    assert.equal(dataName("tables", "arn:aws:dynamodb:eu-west-1:111122223333:table/orders/index/by-date"), "orders");
    assert.equal(dataName("databases", "arn:aws:rds-db:eu-west-1:111122223333:dbuser:db-ABCDEF/app"), "db-ABCDEF/app");
    assert.equal(dataName("objects", "arn:aws:s3:::*"), "*");
    // A boundary is reduced for data too, so it can take data away.
    const boundary = reduceLimit([{ Effect: "Allow", Action: ["s3:GetObject", "lambda:*"], Resource: "*" }]);
    assert.ok(boundary.allow.includes("s3:GetObject") && !boundary.allow.includes("secretsmanager:GetSecretValue"));
  });

  test("every limit takes data away as it takes escalation away, and administrator access reaches all of it", () => {
    const role = (o: Partial<AwsIdentityPower>): AwsIdentityPower => ({
      kind: "role",
      name: "app",
      adminVia: null,
      grants: {},
      denies: {},
      boundary: null,
      data: { secrets: ["*"], objects: ["reports"], keys: ["*"] },
      ...o,
    });
    const plain = identityReach(role({}), null);
    assert.deepEqual(
      plain.data.map((d) => `${d.kind} ${d.all ? "all" : d.names.join(",")}`),
      ["secrets all", "keys all", "objects reports"],
    );
    assert.equal(identityLevel(plain), 2);
    assert.equal(plain.limit, null);

    const denied = identityReach(role({ denies: { "secretsmanager:GetSecretValue": ["the inline policy guard"] } }), null);
    assert.ok(!denied.data.some((d) => d.kind === "secrets"));
    assert.match(denied.limit!, /a Deny in the inline policy guard/);

    const bounded = identityReach(role({ boundary: { name: "app-boundary", allow: ["s3:GetObject"], deny: [] } }), null);
    assert.deepEqual(
      bounded.data.map((d) => d.kind),
      ["objects"],
    );
    assert.match(bounded.limit!, /permission boundary app-boundary/);

    const scp = identityReach(role({}), { "kms:Decrypt": "deny-kms" });
    assert.ok(!scp.data.some((d) => d.kind === "keys"));
    assert.match(scp.limit!, /organization's policy deny-kms/);

    const takeover = Object.fromEntries(
      [
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion",
        "iam:AttachUserPolicy",
        "iam:AttachGroupPolicy",
        "iam:AttachRolePolicy",
        "iam:PutUserPolicy",
        "iam:PutGroupPolicy",
        "iam:PutRolePolicy",
        "iam:AddUserToGroup",
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:UpdateLoginProfile",
        "iam:UpdateAssumeRolePolicy",
        "iam:PassRole",
      ].map((a) => [a, ["the AdministratorAccess policy"]]),
    );
    const admin = identityReach(role({ adminVia: "the AdministratorAccess policy", grants: takeover, data: {} }), null);
    assert.ok(admin.admin && admin.data.length === 7 && admin.data.every((d) => d.all));
    assert.deepEqual(
      impactsOf(admin).map((i) => i.kind),
      ["admin"],
    );
  });
});

describe("rating a path", () => {
  const hold = (kind: FootholdKind, o: Partial<Foothold> = {}): Foothold => ({
    kind,
    fingerprint: `fp-${kind}`,
    checkId: kind === "exploited" ? "AIM-001" : "ANW-001",
    title: kind,
    severity: "critical",
    confidence: "confirmed",
    on: null,
    resource: "web",
    detail: "",
    ...o,
  });
  const secrets: IdentityReach = {
    kind: "IAM role",
    name: "web-task",
    admin: false,
    escalates: false,
    limit: null,
    data: [{ kind: "secrets", all: true, names: [], more: 0 }],
  };
  const named: IdentityReach = { ...secrets, data: [{ kind: "objects", all: false, names: ["assets"], more: 0 }] };

  test("critical only when anyone reaches it, the way in is confirmed and the role reaches everything of a kind", () => {
    assert.equal(rateAttack(true, [hold("exploited")], secrets).rating, "critical");
    assert.equal(rateAttack(false, [hold("exploited")], secrets).rating, "high", "only some addresses reach it");
    assert.equal(rateAttack(true, [hold("exploited", { confidence: "likely" })], secrets).rating, "high", "a way in that isn't confirmed");
    assert.equal(rateAttack(true, [hold("remote")], secrets).rating, "high", "a port still needs a password");
    assert.equal(rateAttack(true, [hold("exploited")], named).rating, "high", "the role reaches one bucket");
    assert.equal(rateAttack(true, [hold("exploited")], null).rating, "medium", "nothing known beyond the thing itself");
    assert.equal(rateAttack(false, [hold("credential")], named).rating, "low");
    assert.equal(rateAttack(true, [hold("metadata", { confidence: "likely" })], secrets).confidence, "likely");
  });

  test("a way in with nothing behind it is its finding, not a path", () => {
    assert.equal(worthAPath([hold("remote")], null), false);
    assert.equal(worthAPath([hold("exploited")], null), true);
    assert.equal(worthAPath([], secrets), false);
    assert.equal(worthAPath([hold("credential")], named), true);
  });

  test("a public exploit for a vulnerability the scan confirmed makes the way in sure; an unconfirmed one stays as it was", () => {
    const exploit = { id: "CVE-2026-91010", exploits: ["nuclei" as const] };
    // Critical or high vulnerabilities with a fix: the finding is high at most, so the way in counted 1 until now.
    const fixable = (o: Partial<Foothold> = {}) => hold("vulnerable", { checkId: "AIM-002", severity: "high", ...o });
    assert.equal(footholdStrength(fixable()), 1);
    assert.equal(footholdStrength(fixable({ exploit })), 2);
    assert.equal(rateAttack(true, [fixable()], secrets).rating, "high");
    assert.equal(rateAttack(true, [fixable({ exploit })], secrets).rating, "critical", "anyone can use a public exploit");
    assert.equal(rateAttack(false, [fixable({ exploit })], secrets).rating, "high", "only some addresses reach it");
    assert.equal(rateAttack(true, [fixable({ exploit, confidence: "likely" })], secrets).rating, "high", "the scan only thinks the vulnerability is there");
    assert.equal(rateAttack(true, [fixable({ exploit, confidence: "likely" })], secrets).confidence, "likely");
    assert.equal(rateAttack(true, [hold("exploited", { exploit, confidence: "likely" })], secrets).rating, "high", "as for one attackers exploit");
    assert.equal(rateAttack(true, [hold("remote", { exploit })], secrets).rating, "high", "an exploit is for a vulnerability, not a port");
    assert.equal(rateAttack(true, [fixable({ exploit: null })], secrets).rating, "high");
    // Sure enough to be a path with no role behind it, as a known exploited vulnerability is.
    assert.equal(worthAPath([fixable()], null), false);
    assert.equal(worthAPath([fixable({ exploit })], null), true);
    assert.equal(rateAttack(true, [fixable({ exploit })], null).rating, "medium");
  });

  test("a title says who, what, the way in and as whom", () => {
    assert.equal(
      attackTitle({ open: true, sources: ["Internet"], thing: "web-api", footholds: [hold("remote"), hold("exploited")], identity: secrets }),
      "The internet can reach web-api, which runs an image with a vulnerability attackers are exploiting, as a role that can read every secret",
    );
    assert.equal(
      attackTitle({ open: false, sources: ["Head office"], thing: "reports-1", footholds: [hold("remote")], identity: named }),
      "Head office can reach reports-1, which has remote administration or a database open, as a role that can read the buckets assets",
    );
  });

  test("every check named a way in exists", () => {
    for (const id of Object.keys(FOOTHOLD_CHECKS)) assert.ok(CHECK_BY_ID[id], `${id} is a check`);
  });

  test("every platform's image checks are ways in, and read as an image's", () => {
    // The checks are defined once for every registry (src/core/image-checks.ts), so their titles find each platform's.
    const shared = imageCheckMeta("X", { images: [], kev: [] }, { scanning: "", secrets: "" });
    for (const [n, kind] of [
      ["001", "exploited"],
      ["002", "vulnerable"],
      ["004", "credential"],
    ] as const) {
      const ids = CHECKS.filter((c) => c.title === shared[`X-${n}`].title).map((c) => c.id);
      assert.equal(ids.length, IMAGE_PLATFORMS.length, ids.join(", "));
      for (const id of ids) {
        assert.equal(FOOTHOLD_CHECKS[id], kind, id);
        if (kind !== "credential") assert.match(footholdPhrase({ kind, checkId: id }), /^runs an image with/, id);
      }
    }
  });
});

describe("GET /api/attack-paths", () => {
  /** Mock Group (Cloudflare and AWS) and Other Ltd (Cloudflare), scanned, with the known addresses. */
  async function scanned() {
    const restore = [installMockCloudflare(), installMockAws()];
    const t = makeApp({ configured: true });
    const other = seedAccount(t.repo, t.vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
    seedAws(t.repo, t.vault, { entity: "Mock Group" });
    seedKnownAddresses(t.repo);
    await t.scanner.start("manual").done;
    const own = t.repo.accounts.get(MOCK_ACCOUNT)!.entityId;
    const done = () => {
      t.cleanup();
      for (const r of restore) r();
    };
    return { t, own, other: other.entityId, done };
  }

  test("the internet reaches the web service's exploited image as a role that reads every secret; the office alone reaches reports-1", async () => {
    const { t, own, other, done } = await scanned();
    try {
      const res = await t.call("/api/attack-paths?scope=all");
      assert.equal(res.status, 200);
      const text = await res.text();
      for (const secret of [MOCK_TOKEN_2, MOCK_AWS_TASK_TOKEN, ...MOCK_AWS_TOKEN.split(":")]) assert.ok(!text.includes(secret));
      assert.ok(!/"Statement"|"Effect"/.test(text), "no policy is in a path");
      const r = JSON.parse(text) as AttackPathsResponse;
      assert.ok(r.scan && r.all === r.paths.length && r.all >= 4);
      assert.ok(r.paths.every((p) => p.entityId === own));

      const web = r.paths.find((p) => p.thing.kind === "ECS service" && p.thing.name === "web")!;
      assert.ok(web, r.paths.map((p) => p.title).join("\n"));
      assert.equal(web.rating, "critical");
      assert.equal(web.confidence, "confirmed");
      assert.equal(
        web.title,
        "The internet can reach web, which runs an image with a vulnerability attackers are exploiting, as a role that can read every secret",
      );
      assert.equal(web.identity?.name, "web-task");
      assert.deepEqual(
        web.impacts.map((i) => i.text),
        ["Can read every secret", "Can decrypt with every key", "Can read the buckets mock-assets"],
      );
      assert.ok(web.footholds.some((f) => f.checkId === "AIM-001"));
      assert.deepEqual(
        web.steps.map((s) => s.role),
        ["source", "name", "step", "thing", "identity", "impact"],
      );

      // A way in that is a vulnerability says which, in the image the service runs: the ones of its kind, the worst
      // first, with the package and the version that fixes each, and where the app lists them.
      const exploited = web.footholds.find((f) => f.checkId === "AIM-001")!;
      assert.equal(exploited.resource, "web");
      assert.match(exploited.detail, new RegExp(MOCK_KEV));
      assert.equal(exploited.found?.length, 1, JSON.stringify(exploited.found));
      const inImage = exploited.found![0];
      assert.match(inImage.name, /^web[:@]/);
      assert.equal(inImage.scope, null, "the image's account is in view");
      assert.deepEqual(
        [inImage.total, inImage.vulns.map((v) => `${v.id} ${v.pkg} ${v.version} ${v.fixedIn} ${v.kev}`)],
        [1, [`${MOCK_KEV} mock-openssl 1.1.1d-0 1.1.1n-0 true`]],
        "only the vulnerability attackers are exploiting",
      );
      assert.equal(
        footholdHref(exploited),
        `/images?tab=vulnerabilities&status=exploited&image=${encodeURIComponent(inImage.image!)}`,
        "the badge leads to those vulnerabilities in that image",
      );
      const listed = await t.json(`/api/images/vulnerabilities?scope=all&status=exploited&image=${encodeURIComponent(inImage.image!)}`);
      assert.deepEqual(
        listed.rows.map((v: { id: string }) => v.id),
        inImage.vulns.map((v) => v.id),
        "and the Images page lists the same ones there",
      );
      const fixable = web.footholds.find((f) => f.checkId === "AIM-002")!;
      const withFix = fixable.found![0];
      assert.equal(withFix.image, inImage.image);
      assert.ok(withFix.total >= 2 && withFix.vulns.length === Math.min(withFix.total, FOOTHOLD_VULNS));
      assert.ok(
        withFix.vulns.every((v) => v.fixedIn && (v.severity === "critical" || v.severity === "high")),
        "critical and high ones with a fix, none without",
      );
      assert.equal(withFix.vulns[0].id, MOCK_KEV, "a known exploited one first");
      assert.match(footholdHref(fixable), /status=fixable&severity=high&image=/);
      const onFixable = await t.json(`/api/images/vulnerabilities?scope=all&status=fixable&severity=high&image=${encodeURIComponent(withFix.image!)}`);
      assert.equal(onFixable.total, withFix.total, "as many as the Images page lists under the same filters");
      // The chain's badge stands for the path's ways in of its kind, by their places in the list.
      const thing = web.steps.find((s) => s.role === "thing")!;
      assert.deepEqual(
        thing.footholds.map((b) => [b.kind, b.label, b.of.map((n) => web.footholds[n].checkId)]),
        [
          ["exploited", "Exploited vulnerability", ["AIM-001"]],
          ["vulnerable", "Vulnerability with a fix", ["AIM-002"]],
          ...thing.footholds.slice(2).map((b) => [b.kind, b.label, b.of.map((n) => web.footholds[n].checkId)]),
        ],
      );
      assert.ok(
        r.paths.every((p) => p.steps.every((s) => s.footholds.every((b) => b.of.length && b.of.every((n) => p.footholds[n]?.kind === b.kind)))),
        "every badge names ways in of its own kind",
      );
      // A way in that isn't a vulnerability says what its finding found, and leads to the finding.
      const remote = r.paths.flatMap((p) => p.footholds).find((f) => f.kind === "remote")!;
      assert.ok(remote.detail && !remote.found?.length);
      assert.equal(footholdHref(remote), `/findings/${remote.fingerprint}`);
      // A view of the service's account alone still names the image; nothing of another entity is ever joined.
      assert.ok(!text.includes(MOCK_IMAGE_FILE_SECRET) && !text.includes(MOCK_IMAGE_ENV_SECRET), "a path names vulnerabilities, never what an image holds");
      assert.ok(web.platforms.includes("cloudflare") && web.platforms.includes("aws"), "the name is in Cloudflare, the rest in AWS");
      assert.match(web.why, /web-alb/);

      // reports-1's role reads every bucket and its security group opens SSH and MySQL to anyone, but its subnet's
      // network ACL keeps the internet out: only the office's addresses reach it, so the path is theirs, and lower.
      const reports = r.paths.find((p) => p.thing.name === "reports-1")!;
      assert.ok(reports, "a path from the office");
      assert.equal(reports.open, false);
      assert.deepEqual(reports.sources, ["Head office"]);
      assert.equal(reports.rating, "medium");
      assert.ok(reports.footholds.every((f) => f.kind === "remote"));
      const map = (await t.json("/api/map?scope=all")) as MapResponse;
      assert.equal(map.map!.nodes.find((n) => n.name === "reports-1")!.identity?.data[0]?.kind, "objects", "the map carries what its role reaches");

      // Filters.
      const critical = (await t.json("/api/attack-paths?scope=all&rating=critical")) as AttackPathsResponse;
      assert.ok(critical.paths.length && critical.paths.every((p) => p.rating === "critical"));
      assert.equal(critical.counts.critical, r.counts.critical, "counts are of every path in view");
      const admin = (await t.json("/api/attack-paths?scope=all&impact=admin")) as AttackPathsResponse;
      assert.ok(admin.paths.length && admin.paths.every((p) => p.identity?.admin || p.identity?.escalates));
      const found = (await t.json("/api/attack-paths?scope=all&q=web-task")) as AttackPathsResponse;
      assert.deepEqual(
        found.paths.map((p) => p.key),
        [web.key],
      );
      assert.equal(((await t.json("/api/attack-paths?scope=all&platform=vercel")) as AttackPathsResponse).total, 0);

      // Another entity's view has none of these, and a limited user sees only their entity's.
      assert.equal(((await t.json(`/api/attack-paths?scope=e:${other}`)) as AttackPathsResponse).all, 0);
      const limited = t.limitedAs("viewer", [other]);
      assert.equal(((await limited.json("/api/attack-paths?scope=all")) as AttackPathsResponse).all, 0);
      const kev = web.footholds.find((f) => f.checkId === "AIM-001")!.fingerprint;
      assert.equal((await limited.call(`/api/attack-paths/finding?fp=${kev}`)).status, 404, "another entity's finding is unknown to them");

      // The other way round: an image's page asks which paths it is a way in on, from any view.
      const through = (await t.json(`/api/attack-paths/image?id=${encodeURIComponent(inImage.image!)}`)) as FindingPathsResponse;
      assert.ok(
        through.paths.some((p) => p.key === web.key),
        "the service that runs it",
      );
      assert.ok(
        through.paths.every((p) => p.footholds.some((f) => f.found?.some((x) => x.image === inImage.image))),
        "only paths a finding about this image is a way in on",
      );
      assert.ok(
        through.paths.flatMap((p) => p.footholds.flatMap((f) => f.found ?? [])).every((x) => !x.image || x.scope === `e:${own}`),
        "linked with the entity's view, whatever view the page is opened from",
      );
      assert.equal((await limited.call(`/api/attack-paths/image?id=${encodeURIComponent(inImage.image!)}`)).status, 404, "nor is its image");
      assert.equal((await t.call("/api/attack-paths/image?id=nothing")).status, 404);
      assert.deepEqual(await t.json(`/api/attack-paths/image?id=${encodeURIComponent(`${inImage.image!.split("~")[0]}~no/such@image`)}`), { paths: [] });
      assert.equal((await t.as("viewer").call("/api/attack-paths?scope=all")).status, 200, "every role reads them");
    } finally {
      done();
    }
  });

  test("an image in a GitLab project's registry is a way in on the service that runs it, in another account of the entity", async () => {
    // The instance is one its users host, so AWS can't tell the registry from any other: it lists the service's image
    // too, and the registry refuses it without a login. GitLab's account has the login, and what Trivy found.
    const image = "registry.mock-group.example/mock-labs/backend/api";
    const trivy: MockTrivyOptions = {
      published: [
        {
          image: /mock-labs\/backend\/api/,
          vuln: { id: MOCK_KEV, pkg: "mock-musl@1.2.5-r0", severity: "CRITICAL", fix: "1.2.5-r9", title: "A crafted request runs code." },
        },
      ],
    };
    const restore = [installMockCloudflare(), installMockAws({ trivy }), installMockGitlab({ trivy })];
    const t = makeApp({ configured: true });
    mockAws.webImage = `${image}:latest`;
    try {
      seedAws(t.repo, t.vault, { entity: "Mock Group" });
      seedGitlab(t.repo, t.vault, { entity: "Mock Group" });
      await t.scanner.start("manual").done;
      const { paths } = (await t.json("/api/attack-paths?scope=all")) as AttackPathsResponse;
      const web = paths.find((p) => p.thing.kind === "ECS service" && p.thing.name === "web")!;
      assert.ok(web, paths.map((p) => p.title).join("\n"));
      const ways = web.footholds.filter((f) => /^[A-Z]+M-/.test(f.checkId));
      assert.deepEqual(ways.map((f) => [f.checkId, f.kind]).sort(), [
        ["GLM-001", "exploited"],
        ["GLM-002", "vulnerable"],
      ]);
      assert.equal(web.rating, "critical");
      assert.match(web.title, /^The internet can reach web, which runs an image with a vulnerability attackers are exploiting, as a role that/);
      const found = ways.find((f) => f.checkId === "GLM-001")!.found!;
      assert.deepEqual(
        found.map((x) => [x.image?.split("~")[0], x.total, x.vulns.map((v) => v.id)]),
        [[MOCK_GITLAB_ACCOUNT, 1, [MOCK_KEV]]],
        "the vulnerability, in GitLab's copy of the image",
      );
      const through = (await t.json(`/api/attack-paths/image?id=${encodeURIComponent(found[0].image!)}`)) as FindingPathsResponse;
      assert.ok(through.paths.some((p) => p.key === web.key));
    } finally {
      mockAws.webImage = null;
      t.cleanup();
      for (const r of restore.reverse()) r();
    }
  });

  test("the Overview lists the page's worst paths, critical and high only, and triage takes them off at once", async () => {
    const { t, other, done } = await scanned();
    try {
      const page = (await t.json("/api/attack-paths?scope=all")) as AttackPathsResponse;
      const o = (await t.json("/api/overview?scope=all")) as OverviewData;
      assert.deepEqual(o.attackPathCounts, page.counts, "the same paths as the page");
      const urgent = page.paths.filter((p) => p.rating === "critical" || p.rating === "high");
      assert.ok(urgent.length > 0 && page.paths.some((p) => p.rating === "medium"), "the mock has paths on both sides of the line");
      assert.deepEqual(
        o.attackPaths.map((p) => p.key),
        urgent.slice(0, 5).map((p) => p.key),
        "worst first, as the page orders them",
      );
      assert.ok(!o.attackPaths.some((p) => p.thing.name === "reports-1"), "a medium path stays on the page");

      // Another entity's Overview, and a user limited to it, have none of them.
      assert.equal(((await t.json(`/api/overview?scope=e:${other}`)) as OverviewData).attackPaths.length, 0);
      const limited = t.limitedAs("viewer", [other]);
      assert.equal(((await limited.json("/api/overview?scope=all")) as OverviewData).attackPaths.length, 0);

      // Every way in on the web service's path triaged: it leaves the Overview with the page.
      const web = o.attackPaths.find((p) => p.thing.kind === "ECS service" && p.thing.name === "web")!;
      assert.ok(web);
      for (const f of web.footholds) await t.json(`/api/triage/${f.fingerprint}`, "PUT", { status: "false_positive" });
      const after = (await t.json("/api/overview?scope=all")) as OverviewData;
      assert.ok(!after.attackPaths.some((p) => p.key === web.key));
    } finally {
      done();
    }
  });

  test("a finding says which paths it is a way in on, and triage takes it off them at once", async () => {
    const { t, done } = await scanned();
    try {
      const r = (await t.json("/api/attack-paths?scope=all")) as AttackPathsResponse;
      const web = r.paths.find((p) => p.thing.kind === "ECS service" && p.thing.name === "web")!;
      const kev = web.footholds.find((f) => f.checkId === "AIM-001")!.fingerprint;
      const of = (await t.json(`/api/attack-paths/finding?fp=${kev}`)) as { paths: AttackChain[] };
      assert.ok(of.paths.some((p) => p.key === web.key));
      assert.ok(of.paths.every((p) => p.footholds.some((f) => f.fingerprint === kev)));

      // The exploited vulnerability accepted: the path stays on the other ways in, rated by them.
      await t.json(`/api/triage/${kev}`, "PUT", { status: "accepted" });
      const after = ((await t.json("/api/attack-paths?scope=all")) as AttackPathsResponse).paths.find((p) => p.key === web.key)!;
      assert.ok(!after.footholds.some((f) => f.fingerprint === kev));
      assert.equal(((await t.json(`/api/attack-paths/finding?fp=${kev}`)) as { paths: AttackChain[] }).paths.length, 0);

      // Every way in fixed, accepted or false: no path, though the role still reads every secret.
      for (const f of after.footholds) await t.json(`/api/triage/${f.fingerprint}`, "PUT", { status: "false_positive" });
      const gone = (await t.json("/api/attack-paths?scope=all")) as AttackPathsResponse;
      assert.ok(!gone.paths.some((p) => p.key === web.key), JSON.stringify(gone.paths.find((p) => p.key === web.key)?.footholds));
      assert.ok(gone.paths.every((p) => p.footholds.length && p.footholds.every((f) => !after.footholds.some((w) => w.fingerprint === f.fingerprint))));
    } finally {
      done();
    }
  });
});
