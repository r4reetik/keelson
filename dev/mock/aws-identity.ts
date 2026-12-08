// Who is signing in to the mock AWS (dev/mock/aws.ts): its access key, and the
// sessions it hands out. STS assumes the mock role KeelsonAudit in the mock
// accounts, trades a mock OIDC token for a role, and checks the session policy;
// IAM Roles Anywhere checks the certificate's signature for real; the machine's
// metadata services (ECS's agent, EC2's IMDSv2, Google Cloud's and Azure's) answer
// when mockMachine says Keelson runs there. Everything is fictional.

import { createVerify, X509Certificate } from "node:crypto";
import { canonicalRequest, sha256Hex } from "../../src/providers/aws/sigv4.ts";

/** The account the mock access key and the mock machine live in, and the management account of the mock organization. */
export const MOCK_AWS_MAIN = "111122223333";
/** A member account of the mock organization, where the mock role exists too. */
export const MOCK_AWS_MEMBER = "444455556666";
/** A member account that is suspended: the organization lists it, Keelson doesn't offer it. */
export const MOCK_AWS_SUSPENDED = "777788889999";
/** The role Keelson assumes in the mock accounts. */
export const MOCK_AWS_ROLE = "KeelsonAudit";
/** The role the mock machine (an ECS task) runs with, under a path a session ARN doesn't show. */
export const MOCK_AWS_TASK_ROLE = "keelson-task";
/** What the mock OIDC provider issues and STS accepts for the role below. */
export const MOCK_OIDC_TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6a2VlbHNvbjprZWVsc29uIn0.bW9jay1zaWduYXR1cmU";
export const MOCK_OIDC_ROLE = `arn:aws:iam::${MOCK_AWS_MAIN}:role/keelson-oidc`;

export const mockIdentity = {
  /** Accounts whose KeelsonAudit role lets Keelson in with any external ID: a trust policy without the condition. */
  lenient: new Set<string>(),
  /** Every AssumeRole the mock answered, for tests: who asked, for which role, with which external ID and session policy. */
  assumed: [] as { role: string; externalId: string | null; policyArn: string | null; policy: string | null; ok: boolean }[],
};

/**
 * Where the mock machine runs: nowhere (a laptop, so nothing answers), an ECS task, an EC2 instance, Google Cloud or
 * Azure. Tests and the mock dev server set it, and point machineEnv at the matching variables.
 */
export const mockMachine: { kind: "none" | "ecs" | "ec2" | "google" | "azure"; hopLimit: 1 | 2 } = { kind: "none", hopLimit: 2 };

interface Session {
  account: string;
  arn: string;
  token: string;
  /** The session's secret key, so a presigned request (EKS's token) can be checked for real. */
  secret?: string;
}
const sessions = new Map<string, Session>();
let next = 0;
const ago = (minutes: number) => new Date(Date.now() + minutes * 60_000).toISOString();

function issue(account: string, arn: string): { key: string; secret: string; token: string; expiration: string } {
  next++;
  const key = `ASIAMOCK${String(next).padStart(12, "0")}`;
  const token = `mock-session-token-${next}`;
  const secret = `mockSessionSecretMockSessionSecret${String(next).padStart(6, "0")}`;
  sessions.set(key, { account, arn, token, secret });
  return { key, secret, token, expiration: ago(60) };
}

/** A session the mock handed out, by its key ID: who it is, its secret and its token. */
export const sessionOf = (key: string): Session | null => sessions.get(key) ?? null;

/** The caller of a signed request, or null when its credential isn't one the mock knows (or its session token doesn't match). */
export function callerOf(auth: string, sessionToken: string | null, mainKey: string): Session | null {
  const key = /Credential=([A-Z0-9]+)\//.exec(auth)?.[1] ?? "";
  if (key === mainKey) return { account: MOCK_AWS_MAIN, arn: `arn:aws:iam::${MOCK_AWS_MAIN}:user/keelson`, token: "" };
  const s = sessions.get(key);
  return s && s.token === sessionToken ? s : null;
}

const x = (tag: string, ...children: (string | number | boolean)[]) => `<${tag}>${children.join("")}</${tag}>`;
const xml = (body: string, status = 200) => new Response(`<?xml version="1.0"?>${body}`, { status, headers: { "content-type": "text/xml" } });
const denied = (message: string) => xml(x("ErrorResponse", x("Error", x("Code", "AccessDenied"), x("Message", message))), 403);
const stsCreds = (c: ReturnType<typeof issue>) =>
  x("Credentials", x("AccessKeyId", c.key), x("SecretAccessKey", c.secret), x("SessionToken", c.token), x("Expiration", c.expiration));

/** GetCallerIdentity and AssumeRole, signed by `caller`. */
export function sts(q: URLSearchParams, caller: Session): Response {
  const action = q.get("Action");
  if (action === "GetCallerIdentity")
    return xml(x("GetCallerIdentityResponse", x("GetCallerIdentityResult", x("Arn", caller.arn), x("Account", caller.account), x("UserId", "AIDAMOCK"))));
  if (action === "AssumeRole") {
    const role = q.get("RoleArn") ?? "";
    const externalId = q.get("ExternalId");
    const m = /^arn:aws:iam::(\d{12}):role\/(.+)$/.exec(role);
    const exists = !!m && (m[1] === MOCK_AWS_MAIN || m[1] === MOCK_AWS_MEMBER) && m[2] === MOCK_AWS_ROLE;
    // The mock role trusts the mock key's user and the mock machine's roles, with an external ID Keelson made for an entity.
    const trusted = /:user\/keelson$|:assumed-role\/(keelson-task|keelson-oidc|keelson-anywhere)\//.test(caller.arn);
    const ok = exists && trusted && (mockIdentity.lenient.has(m![1]) || /^keelson-[0-9a-f]{32}$/.test(externalId ?? ""));
    mockIdentity.assumed.push({ role, externalId, policyArn: q.get("PolicyArns.member.1.arn"), policy: q.get("Policy"), ok });
    if (!ok) return denied(`User: ${caller.arn} is not authorized to perform: sts:AssumeRole on resource: ${role}`);
    const c = issue(m![1], `arn:aws:sts::${m![1]}:assumed-role/${MOCK_AWS_ROLE}/${q.get("RoleSessionName") ?? "session"}`);
    return xml(
      x("AssumeRoleResponse", x("AssumeRoleResult", stsCreds(c), x("AssumedRoleUser", x("Arn", `arn:aws:sts::${m![1]}:assumed-role/${MOCK_AWS_ROLE}`)))),
    );
  }
  return xml(x("ErrorResponse", x("Error", x("Code", "InvalidAction"), x("Message", `No mock for sts ${action}`))), 400);
}

/** AssumeRoleWithWebIdentity: unsigned, with the token in a form body. */
export function stsWebIdentity(body: string): Response | null {
  const q = new URLSearchParams(body);
  if (q.get("Action") !== "AssumeRoleWithWebIdentity") return null;
  if (q.get("WebIdentityToken") !== MOCK_OIDC_TOKEN || q.get("RoleArn") !== MOCK_OIDC_ROLE)
    return xml(x("ErrorResponse", x("Error", x("Code", "InvalidIdentityToken"), x("Message", "The token isn't one the provider trusts for this role."))), 400);
  const c = issue(MOCK_AWS_MAIN, `arn:aws:sts::${MOCK_AWS_MAIN}:assumed-role/keelson-oidc/keelson`);
  return xml(x("AssumeRoleWithWebIdentityResponse", x("AssumeRoleWithWebIdentityResult", stsCreds(c))));
}

/** IAM's GetRole for the mock machine's role, whose path a session ARN leaves out. */
export function getRole(q: URLSearchParams): string | null {
  const name = q.get("RoleName");
  if (name !== MOCK_AWS_TASK_ROLE) return null;
  return x("GetRoleResult", x("Role", x("RoleName", name), x("Arn", `arn:aws:iam::${MOCK_AWS_MAIN}:role/service/${name}`)));
}

/** The mock organization's accounts, for its management account only. */
/** The mock organization: the main account manages it, the member account is in its Production unit. */
export const MOCK_AWS_ORG = "o-mock0000001";
const ROOT = "r-mock";
const PROD = "ou-mock-prod";
const ORG_POLICIES: Record<string, { name: string; type: string; targets: string[]; content: unknown }> = {
  "p-FullAWSAccess": {
    name: "FullAWSAccess",
    type: "SERVICE_CONTROL_POLICY",
    targets: [ROOT, PROD, MOCK_AWS_MAIN, MOCK_AWS_MEMBER, MOCK_AWS_SUSPENDED],
    content: { Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] },
  },
  // Production accounts can't change IAM policies, keys or trust, or pass roles: only the pipeline that deploys them can.
  "p-mockdenyiam": {
    name: "deny-iam-changes",
    type: "SERVICE_CONTROL_POLICY",
    targets: [PROD],
    content: {
      Statement: [
        {
          Effect: "Deny",
          Action: [
            "iam:Attach*",
            "iam:Put*",
            "iam:Create*",
            "iam:SetDefaultPolicyVersion",
            "iam:UpdateLoginProfile",
            "iam:UpdateAssumeRolePolicy",
            "iam:AddUserToGroup",
            "iam:PassRole",
          ],
          Resource: "*",
        },
      ],
    },
  },
  "p-RCPFullAWSAccess": {
    name: "RCPFullAWSAccess",
    type: "RESOURCE_CONTROL_POLICY",
    targets: [ROOT],
    content: { Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }] },
  },
  // A data perimeter: nobody outside the organization reaches its buckets, queues, keys, secrets or roles.
  "p-mockperimeter": {
    name: "data-perimeter",
    type: "RESOURCE_CONTROL_POLICY",
    targets: [ROOT],
    content: {
      Statement: [
        {
          Effect: "Deny",
          Principal: "*",
          Action: ["s3:*", "sqs:*", "kms:*", "secretsmanager:*", "sts:AssumeRole"],
          Resource: "*",
          Condition: { StringNotEqualsIfExists: { "aws:PrincipalOrgID": MOCK_AWS_ORG }, BoolIfExists: { "aws:PrincipalIsAWSService": "false" } },
        },
      ],
    },
  },
};

/**
 * Organizations, by the action in X-Amz-Target: any account in the organization may describe it, and only the
 * management account may list its accounts, units and policies.
 */
export function organizations(caller: Session, target = "", body: Record<string, unknown> = {}): Response {
  const json = (out: unknown, status = 200) => new Response(JSON.stringify(out), { status, headers: { "content-type": "application/x-amz-json-1.1" } });
  const action = target.split(".").pop() || "ListAccounts";
  if (action === "DescribeOrganization")
    return json({
      Organization: {
        Id: MOCK_AWS_ORG,
        MasterAccountId: MOCK_AWS_MAIN,
        FeatureSet: "ALL",
        Arn: `arn:aws:organizations::${MOCK_AWS_MAIN}:organization/${MOCK_AWS_ORG}`,
      },
    });
  if (caller.account !== MOCK_AWS_MAIN) return json({ __type: "AccessDeniedException", Message: "You don't have permissions to access this resource." }, 400);
  const account = (Id: string, Name: string, State: string) => ({ Id, Name, State, Status: State });
  switch (action) {
    case "ListAccounts":
      return json({
        Accounts: [
          { Id: MOCK_AWS_MAIN, Name: "mock-aws", State: "ACTIVE", Status: "ACTIVE" },
          { Id: MOCK_AWS_MEMBER, Name: "mock-aws-staging", State: "ACTIVE" },
          { Id: MOCK_AWS_SUSPENDED, Name: "mock-aws-old", State: "SUSPENDED", Status: "SUSPENDED" },
        ],
      });
    case "ListRoots":
      return json({
        Roots: [
          {
            Id: ROOT,
            Name: "Root",
            PolicyTypes: [
              { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
              { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
            ],
          },
        ],
      });
    case "ListOrganizationalUnitsForParent":
      return json({ OrganizationalUnits: body.ParentId === ROOT ? [{ Id: PROD, Name: "Production" }] : [] });
    case "ListAccountsForParent":
      return json({
        Accounts:
          body.ParentId === ROOT
            ? [account(MOCK_AWS_MAIN, "mock-aws", "ACTIVE"), account(MOCK_AWS_SUSPENDED, "mock-aws-old", "SUSPENDED")]
            : body.ParentId === PROD
              ? [account(MOCK_AWS_MEMBER, "mock-aws-staging", "ACTIVE")]
              : [],
      });
    case "ListPolicies":
      return json({
        Policies: Object.entries(ORG_POLICIES)
          .filter(([, p]) => p.type === body.Filter)
          .map(([Id, p]) => ({ Id, Name: p.name, Type: p.type, AwsManaged: p.name.includes("FullAWSAccess") })),
      });
    case "DescribePolicy": {
      const p = ORG_POLICIES[String(body.PolicyId)];
      return p
        ? json({ Policy: { PolicySummary: { Id: body.PolicyId, Name: p.name, Type: p.type }, Content: JSON.stringify(p.content) } })
        : json({ __type: "PolicyNotFoundException" }, 400);
    }
    case "ListTargetsForPolicy": {
      const p = ORG_POLICIES[String(body.PolicyId)];
      const type = (id: string) => (id.startsWith("r-") ? "ROOT" : id.startsWith("ou-") ? "ORGANIZATIONAL_UNIT" : "ACCOUNT");
      return json({ Targets: (p?.targets ?? []).map((id) => ({ TargetId: id, Name: id, Type: type(id) })) });
    }
  }
  return json({ __type: "InvalidInputException", Message: `Not a mocked Organizations action: ${action}` }, 400);
}

/**
 * IAM Roles Anywhere's CreateSession, which checks the request's signature with the certificate it carries: the
 * canonical request is made again and verified with the certificate's public key, the credential named by its serial
 * number in decimal.
 */
export function createSession(url: URL, init: RequestInit | undefined): Response {
  const json = (body: unknown, status = 201) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const h = new Headers(init?.headers);
  const auth = h.get("authorization") ?? "";
  const m =
    /^(AWS4-X509-(?:RSA|ECDSA)-SHA256) Credential=(\d+)\/(\d{8})\/([a-z0-9-]+)\/rolesanywhere\/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]+)$/.exec(
      auth,
    );
  const fail = (message: string) => json({ message }, 403);
  if (!m || init?.method !== "POST" || url.pathname !== "/sessions") return fail("Not a signed CreateSession request");
  const cert = new X509Certificate(Buffer.from(h.get("x-amz-x509") ?? "", "base64"));
  if (BigInt(`0x${cert.serialNumber}`).toString(10) !== m[2]) return fail("The credential doesn't name the certificate's serial number");
  const body = String(init.body ?? "");
  const extra: Record<string, string> = {};
  for (const name of m[5].split(";")) if (name !== "host" && name !== "x-amz-date") extra[name] = h.get(name) ?? "";
  const amz = h.get("x-amz-date") ?? "";
  const now = new Date(`${amz.slice(0, 4)}-${amz.slice(4, 6)}-${amz.slice(6, 8)}T${amz.slice(9, 11)}:${amz.slice(11, 13)}:${amz.slice(13, 15)}Z`);
  const { canonical, scope } = canonicalRequest(
    { host: url.hostname, path: "/sessions", query: {}, region: m[4], service: "rolesanywhere", now },
    "POST",
    body,
    extra,
  );
  const toSign = [m[1], amz, scope, sha256Hex(canonical)].join("\n");
  if (!createVerify("sha256").update(toSign).verify(cert.publicKey, Buffer.from(m[6], "hex"))) return fail("Signature doesn't match");
  const req = JSON.parse(body) as { roleArn?: string; profileArn?: string; trustAnchorArn?: string };
  if (!req.roleArn || !req.profileArn || !req.trustAnchorArn) return json({ message: "Missing ARNs" }, 400);
  const c = issue(MOCK_AWS_MAIN, `arn:aws:sts::${MOCK_AWS_MAIN}:assumed-role/keelson-anywhere/${m[2]}`);
  return json({
    credentialSet: [
      {
        credentials: { accessKeyId: c.key, secretAccessKey: c.secret, sessionToken: c.token, expiration: c.expiration },
        roleArn: req.roleArn,
        assumedRoleUser: { arn: `arn:aws:sts::${MOCK_AWS_MAIN}:assumed-role/keelson-anywhere/${m[2]}` },
      },
    ],
    subjectArn: `arn:aws:rolesanywhere:eu-west-1:${MOCK_AWS_MAIN}:subject/mock`,
  });
}

/** The machine's metadata services, as the platform mockMachine names would answer. Null: not one of them. */
export async function machine(url: URL, init: RequestInit | undefined): Promise<Response | null> {
  const host = url.hostname;
  if (!["169.254.170.2", "169.254.169.254", "metadata.google.internal"].includes(host) || url.protocol !== "http:") return null;
  // Outside these platforms nothing answers the address: the request times out, as on a laptop.
  const silent = () => new Promise<Response>((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
  const json = (body: unknown) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const roleCreds = (role: string) => {
    const c = issue(MOCK_AWS_MAIN, `arn:aws:sts::${MOCK_AWS_MAIN}:assumed-role/${role}/i-0mock`);
    return { AccessKeyId: c.key, SecretAccessKey: c.secret, Token: c.token, Expiration: c.expiration };
  };
  const k = mockMachine.kind;
  if (host === "169.254.170.2") return k === "ecs" ? json({ ...roleCreds(MOCK_AWS_TASK_ROLE), RoleArn: "hidden" }) : silent();
  if (host === "metadata.google.internal") return k === "google" ? new Response(MOCK_OIDC_TOKEN) : silent();
  // 169.254.169.254 is EC2's, Google Cloud's and Azure's metadata address.
  if (k === "azure" && url.pathname === "/metadata/identity/oauth2/token")
    return new Headers(init?.headers).get("metadata") === "true" ? json({ access_token: MOCK_OIDC_TOKEN }) : new Response("", { status: 400 });
  if (k !== "ec2") return silent();
  const h = new Headers(init?.headers);
  if (url.pathname === "/latest/api/token")
    // A container behind one more network hop doesn't get the answer when the hop limit is 1.
    return init?.method === "PUT" && h.get("x-aws-ec2-metadata-token-ttl-seconds")
      ? mockMachine.hopLimit === 2
        ? new Response("mock-imds-token")
        : silent()
      : new Response("", { status: 405 });
  if (h.get("x-aws-ec2-metadata-token") !== "mock-imds-token") return new Response("", { status: 401 });
  if (url.pathname === "/latest/meta-data/iam/security-credentials/") return new Response(`${MOCK_AWS_TASK_ROLE}\n`);
  if (url.pathname === `/latest/meta-data/iam/security-credentials/${MOCK_AWS_TASK_ROLE}`) return json({ Code: "Success", ...roleCreds(MOCK_AWS_TASK_ROLE) });
  return new Response("", { status: 404 });
}
