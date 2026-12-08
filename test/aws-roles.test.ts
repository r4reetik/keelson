// Signing in to AWS without an access key, and scanning accounts through a role,
// against the mocked AWS (dev/mock/aws.ts, dev/mock/aws-identity.ts): this machine's
// role (ECS, EC2, an EKS service account), a certificate through IAM Roles Anywhere,
// an OIDC token from a file or another cloud's metadata service, and a role in each
// account assumed with the entity's external ID. Sessions expire and are renewed;
// nothing secret is stored or sent where it shouldn't be.

import { test, describe, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { installMockAws } from "../dev/mock/aws.ts";
import {
  MOCK_AWS_MAIN,
  MOCK_AWS_MEMBER,
  MOCK_AWS_ROLE,
  MOCK_AWS_SUSPENDED,
  MOCK_OIDC_ROLE,
  MOCK_OIDC_TOKEN,
  mockIdentity,
  mockMachine,
} from "../dev/mock/aws-identity.ts";
import { MOCK_AWS_TOKEN } from "../dev/mock/aws.ts";
import { mockCertificate } from "../dev/mock/x509.ts";
import { seedAccount, testRepo } from "../dev/mock/accounts.ts";
import { Scanner } from "../src/scanner.ts";
import {
  bindAwsCredential,
  forgetSessions,
  machineEnv,
  parseAwsCredential,
  WRONG_EXTERNAL_ID,
  type AwsCredentialConfig,
} from "../src/providers/aws/credentials.ts";
import { awsMachineIdentity, awsTrust, clientFor, listAwsAccounts, verifyAws } from "../src/providers/aws/permissions.ts";
import { signSession, type RolesAnywhere } from "../src/providers/aws/rolesanywhere.ts";
import { Credentials } from "../src/providers/aws/session.ts";
import { AwsClient, REST_POSTS, restPostAction } from "../src/providers/aws/client.ts";
import { signGet } from "../src/providers/aws/sigv4.ts";
import { machineRequest } from "../src/core/net.ts";
import { maskToken } from "../src/config.ts";
import { credentialOf, PROVIDER_INFO, usesMachine } from "../src/shared/providers.ts";
import { AWS_READ_POLICY_ARN, awsRoleTemplate, awsTrustPolicy, EXTERNAL_ID_PATTERN } from "../src/shared/aws.ts";
import { makeApp } from "./helpers/app.ts";

const AWS = PROVIDER_INFO.aws;
const role = (parts: Record<string, string>, method = "machine") => JSON.stringify({ method, ...parts });
const EXTERNAL = `keelson-${"a".repeat(32)}`;
const config = (token: string): AwsCredentialConfig => {
  const c = parseAwsCredential(token);
  if (typeof c === "string") throw new Error(c);
  return c;
};

/** Every request to AWS, so tests can check how each was sent. */
const sent: { method: string; url: URL; headers: Headers; body: string }[] = [];
let restore: () => void;
const ENV = { vars: machineEnv.vars, timeoutMs: machineEnv.timeoutMs };

before(() => {
  restore = installMockAws({
    onRequest: (url, init) => sent.push({ method: init?.method || "GET", url, headers: new Headers(init?.headers), body: String(init?.body ?? "") }),
  });
});
after(() => restore());
beforeEach(() => {
  sent.length = 0;
  mockIdentity.assumed.length = 0;
  mockIdentity.lenient.clear();
  mockMachine.kind = "none";
  mockMachine.hopLimit = 2;
  machineEnv.vars = () => ({});
  machineEnv.timeoutMs = 50;
  forgetSessions();
});
after(() => {
  machineEnv.vars = ENV.vars;
  machineEnv.timeoutMs = ENV.timeoutMs;
});

describe("the credential", () => {
  test("an access key alone is stored as it always was; anything more is named parts", () => {
    assert.equal(credentialOf(AWS, "key", { accessKeyId: "AKIAMOCKMOCKMOCK0001", secretAccessKey: "s" }), "AKIAMOCKMOCKMOCK0001:s");
    assert.equal(credentialOf(AWS, "key", { accessKeyId: "AKIAMOCKMOCKMOCK0001" }), "", "a required part is missing");
    const withRole = JSON.parse(credentialOf(AWS, "key", { accessKeyId: "AKIAMOCKMOCKMOCK0001", secretAccessKey: "s", roleName: "KeelsonAudit" }));
    assert.deepEqual(withRole, { method: "key", accessKeyId: "AKIAMOCKMOCKMOCK0001", secretAccessKey: "s", roleName: "KeelsonAudit" });
    assert.deepEqual(JSON.parse(credentialOf(AWS, "machine", { accounts: "111122223333" })), { method: "machine" }, "accounts are asked only with a role");
    assert.deepEqual(JSON.parse(credentialOf(AWS, "oidc", { source: "google", tokenFile: "/x", audience: "a", roleArn: MOCK_OIDC_ROLE })), {
      method: "oidc",
      source: "google",
      audience: "a",
      roleArn: MOCK_OIDC_ROLE,
    });
  });

  test("is read with the reason it can't be used, in words for whoever typed it", () => {
    assert.equal(config(MOCK_AWS_TOKEN).signIn.method, "key");
    assert.match(String(parseAwsCredential("ASIAMOCKMOCKMOCK0001:secretsecretsecretsecretsecretsecret")), /Temporary keys/);
    assert.match(String(parseAwsCredential(role({ roleName: "Keelson Audit" }))), /isn't a role name/);
    assert.match(String(parseAwsCredential(role({ roleName: "KeelsonAudit", accounts: "1234, 111122223333" }))), /1234 isn't an AWS account ID/);
    assert.match(String(parseAwsCredential(role({ accounts: "111122223333" }))), /Name the role/);
    assert.match(String(parseAwsCredential(role({ source: "file", tokenFile: "relative/token", roleArn: MOCK_OIDC_ROLE }, "oidc"))), /full path/);
    assert.match(String(parseAwsCredential(role({ roleName: "KeelsonAudit", externalId: "chosen-by-me" }))), /isn't one Keelson made/);
    assert.match(String(parseAwsCredential(role({}, "password"))), /isn't a way/);
    const c = config(role({ roleName: "audit/KeelsonAudit", accounts: `${MOCK_AWS_MEMBER}\n${MOCK_AWS_MEMBER}, ${MOCK_AWS_MAIN}` }));
    assert.deepEqual(c.assume?.accounts, [MOCK_AWS_MEMBER, MOCK_AWS_MAIN], "one per line or comma, without repeats");
  });

  test("is bound to the entity's external ID by the server, whatever the browser put in it", () => {
    const bound = bindAwsCredential(role({ roleName: "KeelsonAudit", externalId: `keelson-${"b".repeat(32)}` }), EXTERNAL);
    assert.equal(config(bound).assume?.externalId, EXTERNAL);
    assert.equal(bindAwsCredential(MOCK_AWS_TOKEN, EXTERNAL), MOCK_AWS_TOKEN, "a credential that assumes no role is stored as it is");
    assert.equal(bindAwsCredential(role({}), EXTERNAL), role({}));
  });

  test("is shown on the Accounts page by how it signs in, never by a secret", () => {
    assert.equal(
      maskToken(role({ accessKeyId: "AKIAMOCKMOCKMOCK0001", secretAccessKey: "s3cr3t", roleName: "KeelsonAudit" }, "key"), "aws"),
      "Access key …0001 → KeelsonAudit",
    );
    assert.equal(maskToken(role({}), "aws"), "This machine's role");
    const cert = mockCertificate();
    const anywhere = maskToken(role({ certificate: cert.certificate, privateKey: cert.privateKey }, "rolesAnywhere"), "aws");
    assert.equal(anywhere, "Certificate (IAM Roles Anywhere)");
    assert.equal(maskToken(role({}), undefined), "Saved", "without its platform, nothing of it is shown");
  });

  test("the machine's own identity is for someone who isn't limited to some entities, unless it assumes their role", () => {
    assert.equal(usesMachine(AWS, role({})), true);
    assert.equal(usesMachine(AWS, role({ roleName: "KeelsonAudit" })), false);
    assert.equal(
      usesMachine(AWS, role({ source: "file", tokenFile: "/var/run/token", roleArn: MOCK_OIDC_ROLE, roleName: "KeelsonAudit" }, "oidc")),
      true,
      "a path on the machine",
    );
    assert.equal(usesMachine(AWS, role({ source: "google", roleArn: MOCK_OIDC_ROLE, roleName: "KeelsonAudit" }, "oidc")), false);
    assert.equal(usesMachine(AWS, MOCK_AWS_TOKEN), false);
  });
});

describe("sessions", () => {
  test("a session token is sent and signed with every request", () => {
    const h = signGet(
      { accessKeyId: "ASIAMOCK", secretAccessKey: "secret", sessionToken: "the-token" },
      { host: "sts.amazonaws.com", path: "/", query: { Action: "GetCallerIdentity" }, region: "us-east-1", service: "sts" },
    );
    assert.equal(h["x-amz-security-token"], "the-token");
    assert.match(h.Authorization, /SignedHeaders=host;x-amz-date;x-amz-security-token,/);
  });

  test("are renewed before they end, and once more when AWS says one ended", async () => {
    let asked = 0;
    const c = new Credentials("test", async () => ({
      accessKeyId: `A${++asked}`,
      secretAccessKey: "s",
      sessionToken: "t",
      expiration: Date.now() + 4 * 60_000,
    }));
    await Promise.all([c.get(), c.get(), c.get()]);
    assert.equal(asked, 1, "requests at once share one");
    await c.get();
    assert.equal(asked, 2, "four minutes left is too close: it is renewed");

    let n = 0;
    const flaky = new Credentials("flaky", async () => ({
      accessKeyId: n++ === 0 ? "ASIAEXPIRED" : "AKIAMOCKMOCKMOCK0001",
      secretAccessKey: "mockSecretMockSecretMockSecretMockSecret0",
      sessionToken: n === 1 ? "old" : undefined,
    }));
    const client = new AwsClient(flaky);
    // The mock refuses the first key; a real STS says ExpiredToken, which this stands in for.
    const realFetch = globalThis.fetch;
    let first = true;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      if (first) {
        first = false;
        return new Response(
          `<ErrorResponse><Error><Code>ExpiredToken</Code><Message>The security token included in the request is expired</Message></Error></ErrorResponse>`,
          { status: 400 },
        );
      }
      return realFetch(input as string, init);
    }) as typeof fetch;
    try {
      await client.query("sts", "us-east-1", "GetCallerIdentity");
    } finally {
      globalThis.fetch = realFetch;
    }
    assert.equal(n, 2, "the expired session was replaced and the request sent again");
  });
});

describe("this machine's role", () => {
  test("on ECS: the task role, named with its path for the trust policy", async () => {
    mockMachine.kind = "ecs";
    machineEnv.vars = () => ({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/mock" });
    const who = await awsMachineIdentity();
    assert.equal(who.found, true);
    assert.equal(who.label, "ECS task role");
    assert.match(who.identity!, /:assumed-role\/keelson-task\//);
    const trust = await awsTrust(role({}), EXTERNAL);
    assert.match(trust!.policy, new RegExp(`"AWS": "arn:aws:iam::${MOCK_AWS_MAIN}:role/service/keelson-task"`), "IAM was asked for the role's path");
    assert.match(trust!.policy, new RegExp(`"sts:ExternalId": "${EXTERNAL}"`));
    const info = await verifyAws(role({}), []);
    assert.deepEqual([info.valid, info.kind], [true, "role"]);
    assert.deepEqual(await listAwsAccounts(role({})), [{ id: MOCK_AWS_MAIN, name: "mock-aws" }]);
  });

  test("on EC2: IMDSv2, and a hop limit of 1 said plainly", async () => {
    mockMachine.kind = "ec2";
    assert.equal((await awsMachineIdentity()).label, "EC2 instance profile");
    assert.equal((await verifyAws(role({}), [])).valid, true);
    forgetSessions();
    mockMachine.hopLimit = 1;
    const info = await verifyAws(role({}), []);
    assert.equal(info.valid, false);
    assert.match(info.message!, /hop limit set to 2/);
  });

  test("on a laptop: nothing answers, and the message says so quickly", async () => {
    const started = Date.now();
    const who = await awsMachineIdentity();
    assert.equal(who.found, false);
    assert.match(who.message!, /isn't running with an AWS role/);
    assert.ok(Date.now() - started < 2000);
    machineEnv.vars = () => ({ AWS_EC2_METADATA_DISABLED: "true" });
    assert.match((await awsMachineIdentity()).message!, /AWS_EC2_METADATA_DISABLED/);
  });

  test("on EKS with a service account role (IRSA): the token file traded with STS, in a form body", async () => {
    const dir = mkdtempSync(join(tmpdir(), "keelson-irsa-"));
    try {
      writeFileSync(join(dir, "token"), MOCK_OIDC_TOKEN);
      machineEnv.vars = () => ({ AWS_WEB_IDENTITY_TOKEN_FILE: join(dir, "token"), AWS_ROLE_ARN: MOCK_OIDC_ROLE });
      const who = await awsMachineIdentity();
      assert.equal(who.label, "EKS service account role (IRSA)");
      assert.match(who.identity!, /assumed-role\/keelson-oidc\//);
      const web = sent.find((r) => r.url.hostname.startsWith("sts.") && r.method === "POST")!;
      assert.equal(web.url.search, "", "the token is never in the address");
      assert.ok(!web.headers.get("authorization"), "AssumeRoleWithWebIdentity is unsigned");
      assert.equal(new URLSearchParams(web.body).get("WebIdentityToken"), MOCK_OIDC_TOKEN);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a metadata request goes only to the machine's own metadata services", async () => {
    await assert.rejects(machineRequest("http://example.com/latest/api/token"), /isn't a metadata service on this machine/);
    await assert.rejects(machineRequest("https://169.254.169.254/latest/api/token"), /isn't a metadata service/);
  });
});

describe("an OIDC token from another platform", () => {
  test("from a file, checked to be a token before anything is sent", async () => {
    const dir = mkdtempSync(join(tmpdir(), "keelson-oidc-"));
    try {
      writeFileSync(join(dir, "token"), MOCK_OIDC_TOKEN);
      writeFileSync(join(dir, "not-a-token"), '{"tokens":{"a":{"token":"AKIA…"}}}');
      const ok = await verifyAws(role({ source: "file", tokenFile: join(dir, "token"), roleArn: MOCK_OIDC_ROLE }, "oidc"), []);
      assert.equal(ok.valid, true, ok.message ?? "");
      sent.length = 0;
      const bad = await verifyAws(role({ source: "file", tokenFile: join(dir, "not-a-token"), roleArn: MOCK_OIDC_ROLE }, "oidc"), []);
      assert.match(bad.message!, /doesn't hold an OIDC token/);
      assert.equal(sent.length, 0, "a file that isn't a token is never sent to STS");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("from Google Cloud's and Azure's metadata services", async () => {
    mockMachine.kind = "google";
    assert.equal((await verifyAws(role({ source: "google", audience: "sts.amazonaws.com", roleArn: MOCK_OIDC_ROLE }, "oidc"), [])).valid, true);
    forgetSessions();
    mockMachine.kind = "azure";
    assert.equal((await verifyAws(role({ source: "azure", audience: "api://keelson", roleArn: MOCK_OIDC_ROLE }, "oidc"), [])).valid, true);
    forgetSessions();
    mockMachine.kind = "none";
    assert.match((await verifyAws(role({ source: "google", audience: "a", roleArn: MOCK_OIDC_ROLE }, "oidc"), [])).message!, /must run on Google Cloud/);
  });
});

describe("IAM Roles Anywhere", () => {
  const anywhere = (kind: "rsa" | "ec") => {
    const cert = mockCertificate(kind);
    return {
      cert,
      token: role(
        {
          certificate: cert.certificate,
          // A one-line input drops the key's line breaks; it is rewrapped.
          privateKey: cert.privateKey.replace(/\n/g, " "),
          trustAnchorArn: `arn:aws:rolesanywhere:eu-west-1:${MOCK_AWS_MAIN}:trust-anchor/${"0".repeat(8)}-0000-0000-0000-${"0".repeat(12)}`,
          profileArn: `arn:aws:rolesanywhere:eu-west-1:${MOCK_AWS_MAIN}:profile/${"1".repeat(8)}-1111-1111-1111-${"1".repeat(12)}`,
          roleArn: `arn:aws:iam::${MOCK_AWS_MAIN}:role/keelson-anywhere`,
        },
        "rolesAnywhere",
      ),
    };
  };

  for (const kind of ["rsa", "ec"] as const)
    test(`a ${kind.toUpperCase()} certificate signs for a session, named by its serial number in decimal`, async () => {
      const { cert, token } = anywhere(kind);
      const info = await verifyAws(token, []);
      assert.equal(info.valid, true, info.message ?? "");
      const req = sent.find((r) => r.url.hostname === "rolesanywhere.eu-west-1.amazonaws.com")!;
      assert.equal(req.method, "POST");
      assert.match(req.headers.get("authorization")!, new RegExp(`^AWS4-X509-${kind === "rsa" ? "RSA" : "ECDSA"}-SHA256 Credential=${cert.serial}/`));
      assert.match(req.headers.get("authorization")!, /SignedHeaders=content-type;host;x-amz-date;x-amz-x509,/);
      assert.equal(JSON.parse(req.body).durationSeconds, 3600);
    });

  test("a key that isn't the certificate's is refused before anything is sent", () => {
    const { token } = anywhere("rsa");
    const other = mockCertificate("rsa");
    const swapped = JSON.stringify({ ...JSON.parse(token), privateKey: other.privateKey });
    assert.match(String(parseAwsCredential(swapped)), /doesn't belong to the certificate/);
    const signIn = config(token).signIn as RolesAnywhere;
    assert.throws(() => signSession({ ...signIn, privateKey: other.privateKey }, "{}"), /doesn't belong/);
  });
});

describe("a role in each account", () => {
  const machineRole = (parts: Record<string, string>) => bindAwsCredential(role({ roleName: MOCK_AWS_ROLE, ...parts }), EXTERNAL);
  beforeEach(() => {
    mockMachine.kind = "ecs";
    machineEnv.vars = () => ({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/mock" });
  });

  test("is assumed with the external ID, the session capped at SecurityAudit and the ECR pull actions", async () => {
    const t = machineRole({ accounts: MOCK_AWS_MEMBER });
    const client = clientFor(t, MOCK_AWS_MEMBER);
    await client.ready();
    const call = mockIdentity.assumed.find((a) => a.ok)!;
    assert.equal(call.role, `arn:aws:iam::${MOCK_AWS_MEMBER}:role/${MOCK_AWS_ROLE}`);
    assert.equal(call.externalId, EXTERNAL);
    assert.equal(call.policyArn, AWS_READ_POLICY_ARN);
    assert.deepEqual(JSON.parse(call.policy!).Statement[0].Action, ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]);
    assert.deepEqual(
      JSON.parse(call.policy!).Statement[1].Action,
      ["amplify:ListApps", "amplify:ListBranches"],
      "and the configuration reads SecurityAudit leaves out",
    );
    const req = sent.find((r) => r.url.searchParams.get("Action") === "AssumeRole")!;
    assert.equal(req.method, "GET");
    assert.equal(req.url.hostname, "sts.us-east-1.amazonaws.com", "a regional endpoint, whose sessions work in opt-in regions too");
    assert.equal(req.url.searchParams.get("DurationSeconds"), "3600");
  });

  test("a role that lets Keelson in without the external ID is refused", async () => {
    mockIdentity.lenient.add(MOCK_AWS_MEMBER);
    const info = await verifyAws(machineRole({ accounts: MOCK_AWS_MEMBER }), [MOCK_AWS_MEMBER]);
    assert.equal(info.valid, false);
    assert.match(info.message!, /without this entity's external ID/);
    assert.ok(
      mockIdentity.assumed.some((a) => a.externalId === WRONG_EXTERNAL_ID),
      "Keelson tried a wrong one, which names itself in CloudTrail",
    );
    mockIdentity.lenient.clear();
    assert.equal((await verifyAws(machineRole({ accounts: MOCK_AWS_MEMBER }), [MOCK_AWS_MEMBER])).valid, true);
  });

  test("lists an organization's active accounts and the ones typed in", async () => {
    const accounts = await listAwsAccounts(machineRole({ organization: MOCK_AWS_MAIN, accounts: "999900001111" }));
    assert.deepEqual(accounts.map((a) => a.id).sort(), [MOCK_AWS_MAIN, MOCK_AWS_MEMBER, "999900001111"].sort());
    assert.ok(!accounts.some((a) => a.id === MOCK_AWS_SUSPENDED), "a suspended account isn't offered");
    assert.equal(accounts.find((a) => a.id === MOCK_AWS_MEMBER)!.name, "mock-aws-staging", "named as the organization names it");
  });

  test("the trust policy and template name who Keelson is and the external ID", () => {
    const t = { identity: "arn:aws:sts::111122223333:assumed-role/keelson-task/i-0", account: MOCK_AWS_MAIN, arn: null, roleName: "keelson-task" };
    const policy = JSON.parse(awsTrustPolicy(t, EXTERNAL));
    assert.equal(policy.Statement[0].Principal.AWS, `arn:aws:iam::${MOCK_AWS_MAIN}:root`, "a role whose path isn't known is matched by name");
    assert.deepEqual(policy.Statement[0].Condition.ArnLike["aws:PrincipalArn"], [
      `arn:aws:iam::${MOCK_AWS_MAIN}:role/keelson-task`,
      `arn:aws:iam::${MOCK_AWS_MAIN}:role/*/keelson-task`,
    ]);
    const template = awsRoleTemplate(t, EXTERNAL);
    assert.match(template, /RoleName: KeelsonAudit/);
    assert.match(template, /MaxSessionDuration: 3600/);
    assert.match(template, new RegExp(`"sts:ExternalId": "${EXTERNAL}"`));
    assert.match(template, /arn:aws:iam::aws:policy\/SecurityAudit/);
    assert.doesNotMatch(template, /ecr:Put|ecr:Batch(Delete|Import)|\*:\*/, "nothing but reads");
  });

  test("a scan through the role reads the member account, checks the role once, and keeps no session secret", async () => {
    const { repo, vault } = testRepo();
    const { entityId } = seedAccount(repo, vault, { id: MOCK_AWS_MEMBER, token: machineRole({ accounts: MOCK_AWS_MEMBER }), name: "staging", provider: "aws" });
    const scanner = new Scanner(repo, vault, () => {});
    await scanner.start("test", [MOCK_AWS_MEMBER]).done;
    const scan = repo.scans.latest(MOCK_AWS_MEMBER)!;
    assert.ok(scan.snapshot, `scanned: ${scan.error ?? ""}`);
    assert.equal(mockIdentity.assumed.filter((a) => a.externalId === WRONG_EXTERNAL_ID).length, 1, "the role's trust was checked");
    await scanner.start("test", [MOCK_AWS_MEMBER]).done;
    assert.equal(mockIdentity.assumed.filter((a) => a.externalId === WRONG_EXTERNAL_ID).length, 1, "and not again on the next scan");
    const stored = JSON.stringify({ scans: repo.scans.latest(MOCK_AWS_MEMBER), findings: repo.findings.forScan(scan.id, repo.settings.get().slaDays) });
    assert.doesNotMatch(stored, /mock-session-token|mockSessionSecret|ASIAMOCK/, "a session never reaches storage");
    assert.ok(entityId);
  });

  test("a scan whose role lets anyone in fails, saying why", async () => {
    mockIdentity.lenient.add(MOCK_AWS_MEMBER);
    const { repo, vault } = testRepo();
    seedAccount(repo, vault, { id: MOCK_AWS_MEMBER, token: machineRole({ accounts: MOCK_AWS_MEMBER }), name: "staging", provider: "aws" });
    await new Scanner(repo, vault, () => {}).start("test", [MOCK_AWS_MEMBER]).done.catch(() => {});
    assert.match(repo.scans.lastFailed(MOCK_AWS_MEMBER)?.error ?? "", /without this entity's external ID/);
  });

  test("requests stay reads: STS is asked only who Keelson is and for sessions, and the only POSTs ask for one", async () => {
    const { repo, vault } = testRepo();
    seedAccount(repo, vault, { id: MOCK_AWS_MEMBER, token: machineRole({ accounts: MOCK_AWS_MEMBER }), name: "staging", provider: "aws" });
    await new Scanner(repo, vault, () => {}).start("test", [MOCK_AWS_MEMBER]).done;
    for (const r of sent) {
      if (r.url.hostname.startsWith("sts.")) assert.ok(["GetCallerIdentity", "AssumeRole"].includes(r.url.searchParams.get("Action") ?? ""), r.url.href);
      // A POST is a read action of a POST-only API: named in its target header (JSON APIs), or by its path (REST APIs).
      const restRead = Object.keys(REST_POSTS).some((service) => r.url.hostname.startsWith(`${service}.`) && restPostAction(service, r.url.pathname));
      if (r.method === "POST") assert.ok(r.headers.get("x-amz-target") || restRead, `a POST is a read action of a POST-only API: ${r.url.href}`);
    }
  });
});

describe("adding accounts through a role", () => {
  beforeEach(() => {
    mockMachine.kind = "ecs";
    machineEnv.vars = () => ({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/mock" });
  });

  test("the entity's external ID is Keelson's, shown with the trust policy, and replaces any the browser sends", async () => {
    const t = makeApp({ configured: true });
    const entityId = t.repo.entities.list()[0].id;
    const raw = role({ roleName: MOCK_AWS_ROLE, accounts: MOCK_AWS_MEMBER, externalId: `keelson-${"c".repeat(32)}` });
    const v = await t.json("/api/accounts/verify", "POST", { provider: "aws", token: raw, accountIds: [], entityId });
    assert.equal(v.token.valid, true, v.token.message);
    assert.match(v.trust.externalId, EXTERNAL_ID_PATTERN);
    assert.notEqual(v.trust.externalId, `keelson-${"c".repeat(32)}`);
    assert.match(v.trust.template, /AWS::IAM::Role/);
    assert.deepEqual(
      v.accounts.map((a: { id: string }) => a.id),
      [MOCK_AWS_MEMBER],
    );

    const added = await t.json("/api/accounts", "POST", { provider: "aws", token: raw, accountIds: [MOCK_AWS_MEMBER], entityId });
    assert.deepEqual(added.added, [MOCK_AWS_MEMBER], JSON.stringify(added));
    const stored = t.vault.get(t.repo.accounts.get(MOCK_AWS_MEMBER)!.tokenId)!.token;
    assert.equal(config(stored).assume?.externalId, v.trust.externalId, "bound to the entity's own ID");
    assert.equal(t.repo.accounts.get(MOCK_AWS_MEMBER)!.tokenKind, "role");
    const listed = await t.json("/api/accounts");
    const row = listed.entities
      .flatMap((e: { accounts: { id: string; tokenHint: string }[] }) => e.accounts)
      .find((a: { id: string }) => a.id === MOCK_AWS_MEMBER);
    assert.equal(row.tokenHint, "This machine's role → KeelsonAudit");
    await t.scanner.idle();
    t.cleanup();
  });

  test("a new entity keeps the external ID its roles were set up with", async () => {
    const t = makeApp();
    const raw = role({ roleName: MOCK_AWS_ROLE, accounts: MOCK_AWS_MEMBER });
    const v = await t.json("/api/accounts/verify", "POST", { provider: "aws", token: raw, accountIds: [MOCK_AWS_MEMBER] });
    const pending = v.trust.externalId;
    const again = await t.json("/api/accounts/verify", "POST", { provider: "aws", token: raw, accountIds: [], externalId: pending });
    assert.equal(again.trust.externalId, pending, "the same while choosing");
    const added = await t.json("/api/accounts", "POST", {
      provider: "aws",
      token: raw,
      accountIds: [MOCK_AWS_MEMBER],
      entityName: "Staging Co",
      externalId: pending,
    });
    assert.deepEqual(added.added, [MOCK_AWS_MEMBER], JSON.stringify(added));
    const v2 = await t.json("/api/accounts/verify", "POST", { provider: "aws", token: raw, accountIds: [], entityId: added.entityId });
    assert.equal(v2.trust.externalId, pending, "the new entity's external ID");
    // Another new entity can't take an ID that is already an entity's.
    const v3 = await t.json("/api/accounts/verify", "POST", { provider: "aws", token: raw, accountIds: [], externalId: pending });
    assert.notEqual(v3.trust.externalId, pending);
    await t.scanner.idle();
    t.cleanup();
  });

  test("a role that lets anyone in isn't added", async () => {
    mockIdentity.lenient.add(MOCK_AWS_MEMBER);
    const t = makeApp({ configured: true });
    const entityId = t.repo.entities.list()[0].id;
    const res = await t.call("/api/accounts", {
      method: "POST",
      body: JSON.stringify({ provider: "aws", token: role({ roleName: MOCK_AWS_ROLE, accounts: MOCK_AWS_MEMBER }), accountIds: [MOCK_AWS_MEMBER], entityId }),
    });
    assert.equal(res.status, 400);
    assert.match(((await res.json()) as { error: string }).error, /without this entity's external ID/);
    assert.equal(t.repo.accounts.get(MOCK_AWS_MEMBER), null);
    t.cleanup();
  });

  test("someone limited to some entities assumes their accounts' roles, but can't scan the machine's own account", async () => {
    const t = makeApp({ configured: true });
    const own = t.repo.entities.list()[0].id;
    const as = t.limitedAs("manager", [own]);
    const direct = await as.json("/api/accounts/verify", "POST", { provider: "aws", token: role({}), accountIds: [] });
    assert.equal(direct.token.valid, true);
    assert.deepEqual(direct.accounts, [], "the machine's own account isn't listed");
    assert.match(direct.token.message, /isn't one of your entities'/);
    assert.ok(direct.trust, "the trust policy is shown, to set up their own role");
    const refused = await as.call("/api/accounts", {
      method: "POST",
      body: JSON.stringify({ provider: "aws", token: role({}), accountIds: [MOCK_AWS_MAIN], entityId: own }),
    });
    assert.equal(refused.status, 403);

    const raw = role({ roleName: MOCK_AWS_ROLE, accounts: MOCK_AWS_MEMBER });
    const added = await as.json("/api/accounts", "POST", { provider: "aws", token: raw, accountIds: [MOCK_AWS_MEMBER] });
    assert.deepEqual(added.added, [MOCK_AWS_MEMBER], JSON.stringify(added));
    const stored = t.vault.get(t.repo.accounts.get(MOCK_AWS_MEMBER)!.tokenId)!.token;
    assert.equal(
      config(stored).assume?.externalId,
      (await t.json("/api/accounts/verify", "POST", { provider: "aws", token: raw, accountIds: [], entityId: own })).trust.externalId,
    );
    const file = await as.call("/api/accounts", {
      method: "POST",
      body: JSON.stringify({
        provider: "aws",
        token: role({ source: "file", tokenFile: "/data/credentials.json", roleArn: MOCK_OIDC_ROLE, roleName: MOCK_AWS_ROLE }, "oidc"),
        accountIds: [MOCK_AWS_MEMBER],
      }),
    });
    assert.equal(file.status, 403, "a path on the machine is an admin's to give");
    await t.scanner.idle();
    t.cleanup();
  });

  test("the machine's identity is answered for whoever adds accounts", async () => {
    const t = makeApp({ configured: true });
    const who = await t.json("/api/accounts/machine?provider=aws");
    assert.equal(who.found, true);
    assert.equal(who.label, "ECS task role");
    assert.equal((await t.json("/api/accounts/machine?provider=cloudflare")).found, false);
    assert.equal((await t.as("viewer").call("/api/accounts/machine?provider=aws")).status, 403);
    t.cleanup();
  });
});
