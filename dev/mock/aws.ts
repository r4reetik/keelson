// A fetch replacement that serves a small, fictional AWS account, so AWS scans run
// end to end without network access (tests and `npm run dev -- --mock`). It chains
// onto whatever fetch is installed, so it works together with the other mocks.
//
// One access key reaches the account "mock-aws": IAM, S3, two regions (eu-west-1
// runs the workloads, us-east-1 is empty), CloudFront and Route 53, and the
// services read with a POST (CloudTrail, KMS, ECS…), which the mock answers only
// for the read actions Keelson names; Amazon Inspector scans one instance and
// Systems Manager lists both instances' packages. As with the other mocks, the data is
// deliberately imperfect so every check family has something to find, and dates
// are relative to now on the mocks' clock (./clock.ts). Answers are XML or JSON in
// the shapes of the AWS API references.

import { MOCK_AWS_NAT_IP, MOCK_KNOWN, MOCK_OWN } from "./addresses.ts";
import { installMockTrivy, MOCK_DIGEST, MOCK_KEV, type MockTrivyOptions } from "./trivy.ts";
import { installMockAnchore } from "./anchore.ts";
import { callerOf, createSession, getRole, machine, organizations, sessionOf, sts, stsWebIdentity } from "./aws-identity.ts";
import { installMockKubernetes, kubeAnswer, MOCK_EKS, MOCK_EKS_CA_DATA, mockKube, type KeyLookup } from "./kubernetes.ts";
import { mockNow } from "./clock.ts";
import { EXISTS, LAME, mockDoh, NXDOMAIN, type MockDoh } from "./dns.ts";
import { lookupPacing } from "../../src/providers/aws/changes.ts";
import { mockAwsRanges } from "./ranges.ts";
import { attestationManifest, digestOf, maxStatement } from "./provenance.ts";

const DAY = 86_400_000;
const ago = (days: number) => new Date(mockNow() - days * DAY).toISOString();

export const MOCK_AWS_ACCOUNT = "111122223333";
export const MOCK_AWS_KEY_ID = "AKIAMOCKMOCKMOCK0001";
/** The credential as the Accounts page sends it: key ID and secret, joined. */
export const MOCK_AWS_TOKEN = `${MOCK_AWS_KEY_ID}:mockSecretMockSecretMockSecretMockSecret0`;
/** A value the mock returns in a Lambda environment variable, so the scanner's job of dropping it is tested. */
export const MOCK_AWS_SECRET_VALUE = "mock-lambda-env-value-DO-NOT-STORE";
export const MOCK_AWS_CLOUDFRONT = "d1mockexample.cloudfront.net";
/** Credentials the mock hands out in places the scanner must scan without storing: an ECS task's environment, a CodeBuild source URL, an SNS endpoint. */
export const MOCK_AWS_TASK_TOKEN = "ghp_MOCKmockMOCKmockMOCKmockMOCKmock0001";
export const MOCK_AWS_BUILD_PASSWORD = "mock-build-password-0001";
export const MOCK_AWS_SNS_SECRET = "mock-sns-endpoint-secret";
/** The password of the registry login ECR hands out for Trivy: the only credential the image scanner may be given. */
export const MOCK_AWS_REGISTRY_PASSWORD = "mock-ecr-registry-password";
/**
 * Credentials the mock keeps in configuration the scanner reads and must not store: a CloudFormation parameter and template,
 * Elastic Beanstalk properties, a Batch job definition, a state machine, Glue arguments, Amplify variables and its basic-auth
 * credentials, and an App Runner service. Keys in formats GitHub's push protection recognises are joined from parts.
 */
export const MOCK_AWS_STACK_KEY = ["sk", "live", "MOCKmockStackKey0001"].join("_");
export const MOCK_AWS_TEMPLATE_PASSWORD = "mock-template-password-0001";
export const MOCK_AWS_BEANSTALK_TOKEN = "ghp_MOCKmockBEANSTALKmockMOCKmock0002";
export const MOCK_AWS_BEANSTALK_DB_PASSWORD = "mock-beanstalk-db-password";
export const MOCK_AWS_BATCH_TOKEN = ["xoxb", "MOCK0001", "mockBatchSlack"].join("-");
export const MOCK_AWS_BATCH_PASSWORD = "mock-batch-password-0001";
export const MOCK_AWS_STATES_BEARER = "mockBearerTokenStepFunctions0001";
export const MOCK_AWS_GLUE_PASSWORD = "mock-glue-password-0001";
export const MOCK_AWS_AMPLIFY_KEY = ["sk", "live", "MOCKmockAmplifyKey001"].join("_");
export const MOCK_AWS_AMPLIFY_BRANCH_TOKEN = "mock-amplify-branch-token-0001";
export const MOCK_AWS_AMPLIFY_BASIC_AUTH = "mock-amplify-basic-auth-0001";
export const MOCK_AWS_APPRUNNER_PASSWORD = "mock-apprunner-password-0001";
export const MOCK_AWS_APPRUNNER_COMMAND_TOKEN = "mockCommandLineToken0001";

interface MockOptions {
  onRequest?: (url: URL, init?: RequestInit) => void;
  /** Requests (regex on "host/path?query") that answer 403, to simulate a policy that doesn't allow them. */
  deny?: RegExp[];
  /** Read actions of POST-only APIs ("LookupEvents") that answer AccessDeniedException, as a policy that doesn't grant them. */
  denyActions?: string[];
  /** Extra enabled regions that refuse every request, like a region closed by a service control policy. */
  refuseRegions?: string[];
  /** Extra enabled regions that hold only what AWS puts in every region: a default VPC and its security group. */
  quietRegions?: string[];
  /** The account has a security contact, whose name, email address and phone number a scan must not keep. */
  securityContact?: boolean;
  /** Options for the mock Trivy (dev/mock/trivy.ts), installed with the API. */
  trivy?: MockTrivyOptions;
  /** Options for the mock Grype (dev/mock/anchore.ts), installed with the API. */
  anchore?: Parameters<typeof installMockAnchore>[0];
}

const x = (tag: string, ...children: (string | number | boolean)[]) => `<${tag}>${children.join("")}</${tag}>`;
const doc = (enc: object) => encodeURIComponent(JSON.stringify(enc));
const policy = (name: string) => x("PolicyName", name) + x("PolicyArn", `arn:aws:iam::aws:policy/${name}`);

const WORK = "eu-west-1";
const VPC = "vpc-0a1b2c3d4e5f60001";
const NAT = "nat-0mock000000000001";
const SG = {
  web: "sg-0web0000000000001",
  admin: "sg-0admin00000000001",
  db: "sg-0db00000000000001",
  legacy: "sg-0legacy0000000001",
  reports: "sg-0reports000000001",
  batch: "sg-0batch0000000001",
};
/**
 * The work VPC's subnets: web-1, the load balancer and the database in public ones (the VPC's default network ACL, the
 * main route table to the internet gateway), worker-1 and the ECS service behind a NAT gateway, reports-1 behind a
 * network ACL of its own, and batch-1 given a public address in a subnet that has no route to the internet gateway.
 */
const SUBNET = {
  public: "subnet-0public0000001",
  public2: "subnet-0public0000002",
  private: "subnet-0private000001",
  reports: "subnet-0reports000001",
  batch: "subnet-0batch00000001",
};

const AWS_MANAGED: Record<string, { version: string; doc: object }> = {
  AdministratorAccess: { version: "v1", doc: { Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] } },
  ReadOnlyAccess: {
    version: "v118",
    doc: { Statement: [{ Effect: "Allow", Action: ["ec2:Describe*", "iam:Get*", "iam:List*", "s3:Get*", "s3:List*"], Resource: "*" }] },
  },
  AmazonS3FullAccess: { version: "v2", doc: { Statement: [{ Effect: "Allow", Action: ["s3:*", "s3-object-lambda:*"], Resource: "*" }] } },
  PowerUserAccess: {
    version: "v5",
    doc: {
      Statement: [
        { Effect: "Allow", NotAction: ["iam:*", "organizations:*", "account:*"], Resource: "*" },
        {
          Effect: "Allow",
          Action: ["iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:ListRoles", "organizations:DescribeOrganization"],
          Resource: "*",
        },
      ],
    },
  },
  MockDataPipelineFullAccess: {
    version: "v3",
    doc: {
      Statement: [
        { Effect: "Allow", Action: ["glue:*", "s3:GetObject"], Resource: "*" },
        { Effect: "Allow", Action: "iam:PassRole", Resource: "*" },
      ],
    },
  },
};

const iam: Record<string, (q: URLSearchParams) => string | null> = {
  ListAccountAliases: () => x("ListAccountAliasesResult", x("AccountAliases", x("member", "mock-aws")), x("IsTruncated", false)),
  GetAccountSummary: () =>
    x(
      "GetAccountSummaryResult",
      x(
        "SummaryMap",
        ...Object.entries({ AccountMFAEnabled: 0, AccountAccessKeysPresent: 1, Users: 3 }).map(([k, v]) => x("entry", x("key", k), x("value", v))),
      ),
    ),
  // The account never set a password policy.
  GetAccountPasswordPolicy: () => null,
  ListUsers: () =>
    x(
      "ListUsersResult",
      x(
        "Users",
        x("member", x("UserName", "alex"), x("Arn", `arn:aws:iam::${MOCK_AWS_ACCOUNT}:user/alex`), x("CreateDate", ago(700)), x("PasswordLastUsed", ago(1))),
        x("member", x("UserName", "ci-deploy"), x("Arn", `arn:aws:iam::${MOCK_AWS_ACCOUNT}:user/ci-deploy`), x("CreateDate", ago(500))),
        x("member", x("UserName", "sam"), x("Arn", `arn:aws:iam::${MOCK_AWS_ACCOUNT}:user/sam`), x("CreateDate", ago(600)), x("PasswordLastUsed", ago(200))),
      ),
      x("IsTruncated", false),
    ),
  ListAccessKeys: (q) => {
    const keys: Record<string, [string, number][]> = { alex: [["AKIAMOCKALEX00000A1B2", 400]], "ci-deploy": [["AKIAMOCKCI0000000C3D4", 200]], sam: [] };
    return x(
      "ListAccessKeysResult",
      x(
        "AccessKeyMetadata",
        ...(keys[q.get("UserName") ?? ""] ?? []).map(([id, age]) => x("member", x("AccessKeyId", id), x("Status", "Active"), x("CreateDate", ago(age)))),
      ),
    );
  },
  GetAccessKeyLastUsed: (q) =>
    x(
      "GetAccessKeyLastUsedResult",
      x("AccessKeyLastUsed", q.get("AccessKeyId")?.endsWith("A1B2") ? x("LastUsedDate", ago(2)) : x("LastUsedDate", ago(150)), x("ServiceName", "s3")),
    ),
  ListMFADevices: (q) => x("ListMFADevicesResult", x("MFADevices", q.get("UserName") === "sam" ? x("member", x("SerialNumber", "mock-device")) : "")),
  // A certificate from before ACM, expired a month ago.
  ListServerCertificates: () =>
    x(
      "ListServerCertificatesResult",
      x("ServerCertificateMetadataList", x("member", x("ServerCertificateName", "old-shop-cert"), x("Expiration", ago(30)))),
      x("IsTruncated", false),
    ),
  // AWS managed policies the identities have attached, and their documents: shortened, with what the checks read kept.
  // MockDataPipelineFullAccess is made up: an AWS managed policy that lets a pipeline pass any role to the jobs it makes.
  ListPolicies: (q) =>
    q.get("Scope") === "AWS"
      ? x(
          "ListPoliciesResult",
          x(
            "Policies",
            ...Object.keys(AWS_MANAGED).map((name) =>
              x("member", x("PolicyName", name), x("Arn", `arn:aws:iam::aws:policy/${name}`), x("DefaultVersionId", AWS_MANAGED[name].version)),
            ),
          ),
          x("IsTruncated", false),
        )
      : null,
  GetPolicy: (q) => {
    const p = AWS_MANAGED[(q.get("PolicyArn") ?? "").split("/").pop() ?? ""];
    return p ? x("GetPolicyResult", x("Policy", x("DefaultVersionId", p.version))) : null;
  },
  GetPolicyVersion: (q) => {
    const p = AWS_MANAGED[(q.get("PolicyArn") ?? "").split("/").pop() ?? ""];
    return p && q.get("VersionId") === p.version ? x("GetPolicyVersionResult", x("PolicyVersion", x("Document", doc(p.doc)), x("VersionId", p.version))) : null;
  },
  // ci-deploy has no console password.
  GetLoginProfile: (q) => (q.get("UserName") === "ci-deploy" ? null : x("GetLoginProfileResult", x("LoginProfile", x("UserName", q.get("UserName") ?? "")))),
  GetAccountAuthorizationDetails: () =>
    x(
      "GetAccountAuthorizationDetailsResult",
      x("IsTruncated", false),
      x(
        "UserDetailList",
        x("member", x("UserName", "alex"), x("GroupList", x("member", "Admins")), x("AttachedManagedPolicies", ""), x("UserPolicyList", "")),
        x("member", x("UserName", "ci-deploy"), x("GroupList", ""), x("AttachedManagedPolicies", x("member", policy("AmazonS3FullAccess")))),
        x("member", x("UserName", "sam"), x("GroupList", ""), x("AttachedManagedPolicies", x("member", policy("ReadOnlyAccess")))),
      ),
      x("GroupDetailList", x("member", x("GroupName", "Admins"), x("AttachedManagedPolicies", x("member", policy("AdministratorAccess"))))),
      x(
        "RoleDetailList",
        x(
          "member",
          x("RoleName", "partner-access"),
          x("Path", "/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:AssumeRole" }] })),
          x("AttachedManagedPolicies", x("member", policy("AdministratorAccess"))),
        ),
        x(
          "member",
          x("RoleName", "app-server"),
          x("Path", "/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }] })),
          x("AttachedManagedPolicies", ""),
        ),
        x(
          "member",
          x("RoleName", "web-admin-role"),
          x("Path", "/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }] })),
          x("AttachedManagedPolicies", x("member", policy("AdministratorAccess"))),
          x("InstanceProfileList", x("member", x("InstanceProfileName", "web-admin"))),
        ),
        // The web service's tasks run as this role, which can read every secret and decrypt with every key: an attack path
        // from the internet, through the load balancer and the image's exploited vulnerability, to the secrets.
        x(
          "member",
          x("RoleName", "web-task"),
          x("Path", "/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { Service: "ecs-tasks.amazonaws.com" }, Action: "sts:AssumeRole" }] })),
          x("AttachedManagedPolicies", ""),
          x(
            "RolePolicyList",
            x(
              "member",
              x("PolicyName", "app"),
              x(
                "PolicyDocument",
                doc({
                  Statement: [
                    { Effect: "Allow", Action: ["secretsmanager:GetSecretValue", "kms:Decrypt"], Resource: "*" },
                    { Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::mock-assets/*" },
                  ],
                }),
              ),
            ),
          ),
          x("RoleLastUsed", x("LastUsedDate", ago(0))),
        ),
        // reports-1's role reads every bucket; its subnet's network ACL keeps the internet out, so only the office reaches it.
        x(
          "member",
          x("RoleName", "reports-reader"),
          x("Path", "/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }] })),
          x("AttachedManagedPolicies", ""),
          x(
            "RolePolicyList",
            x(
              "member",
              x("PolicyName", "read"),
              x("PolicyDocument", doc({ Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: "*" }] })),
            ),
          ),
          x("InstanceProfileList", x("member", x("InstanceProfileName", "reports"))),
          x("RoleLastUsed", x("LastUsedDate", ago(0))),
        ),
        // A vendor's account, trusted without an external ID, and not used for months.
        x(
          "member",
          x("RoleName", "vendor-monitoring"),
          x("Path", "/"),
          x(
            "AssumeRolePolicyDocument",
            doc({ Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::999988887777:root" }, Action: "sts:AssumeRole" }] }),
          ),
          x("AttachedManagedPolicies", x("member", policy("ReadOnlyAccess"))),
          x("RoleLastUsed", x("LastUsedDate", ago(200))),
        ),
        // GitHub Actions deploys from any branch of any repository in the mock GitHub organization (dev/mock/github.ts).
        x(
          "member",
          x("RoleName", "github-deploy"),
          x("Path", "/"),
          x(
            "AssumeRolePolicyDocument",
            doc({
              Statement: [
                {
                  Effect: "Allow",
                  Principal: { Federated: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:oidc-provider/token.actions.githubusercontent.com` },
                  Action: "sts:AssumeRoleWithWebIdentity",
                  Condition: {
                    StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
                    StringLike: { "token.actions.githubusercontent.com:sub": "repo:mock-org/*" },
                  },
                },
              ],
            }),
          ),
          x("AttachedManagedPolicies", x("member", policy("PowerUserAccess"))),
          x("RoleLastUsed", x("LastUsedDate", ago(1))),
        ),
        // An older role for GitHub Actions that names no repository at all.
        x(
          "member",
          x("RoleName", "github-legacy"),
          x("Path", "/"),
          x(
            "AssumeRolePolicyDocument",
            doc({
              Statement: [
                {
                  Effect: "Allow",
                  Principal: { Federated: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:oidc-provider/token.actions.githubusercontent.com` },
                  Action: "sts:AssumeRoleWithWebIdentity",
                  Condition: { StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" } },
                },
              ],
            }),
          ),
          x("AttachedManagedPolicies", x("member", policy("ReadOnlyAccess"))),
          x("RoleLastUsed", x("LastUsedDate", ago(300))),
        ),
        // A role for GitLab CI on gitlab.com that names no project at all.
        x(
          "member",
          x("RoleName", "gitlab-legacy"),
          x("Path", "/"),
          x(
            "AssumeRolePolicyDocument",
            doc({
              Statement: [
                {
                  Effect: "Allow",
                  Principal: { Federated: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:oidc-provider/gitlab.com` },
                  Action: "sts:AssumeRoleWithWebIdentity",
                  Condition: { StringEquals: { "gitlab.com:aud": "https://gitlab.com" } },
                },
              ],
            }),
          ),
          x("AttachedManagedPolicies", x("member", policy("ReadOnlyAccess"))),
          x("RoleLastUsed", x("LastUsedDate", ago(40))),
        ),
        // A deploy role for the entity's own GitLab: any branch of one project, and a project of another group.
        x(
          "member",
          x("RoleName", "gitlab-deploy"),
          x("Path", "/"),
          x(
            "AssumeRolePolicyDocument",
            doc({
              Statement: [
                {
                  Effect: "Allow",
                  Principal: { Federated: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:oidc-provider/gitlab.mock-group.example` },
                  Action: "sts:AssumeRoleWithWebIdentity",
                  Condition: {
                    StringLike: {
                      "gitlab.mock-group.example:sub": ["project_path:mock-labs/web:*", "project_path:other-group/tools:ref_type:branch:ref:main"],
                    },
                  },
                },
              ],
            }),
          ),
          x("AttachedManagedPolicies", x("member", policy("ReadOnlyAccess"))),
          x("RoleLastUsed", x("LastUsedDate", ago(2))),
        ),
        // A CI role that can start an instance with any role, including an administrator's.
        x(
          "member",
          x("RoleName", "ci-runner"),
          x("Path", "/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { Service: "codebuild.amazonaws.com" }, Action: "sts:AssumeRole" }] })),
          x("AttachedManagedPolicies", ""),
          x(
            "RolePolicyList",
            x(
              "member",
              x("PolicyName", "ci"),
              x("PolicyDocument", doc({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] })),
            ),
          ),
          x("RoleLastUsed", x("LastUsedDate", ago(3))),
        ),
        // A data pipeline's role: the AWS managed policy it was given lets it pass any role to a Glue job.
        x(
          "member",
          x("RoleName", "data-pipeline"),
          x("Path", "/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { Service: "glue.amazonaws.com" }, Action: "sts:AssumeRole" }] })),
          x("AttachedManagedPolicies", x("member", policy("MockDataPipelineFullAccess"))),
          x("RoleLastUsed", x("LastUsedDate", ago(5))),
        ),
        // A build role whose inline policy could escalate, held back by its permission boundary, which allows no IAM.
        x(
          "member",
          x("RoleName", "build-runner"),
          x("Path", "/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { Service: "codebuild.amazonaws.com" }, Action: "sts:AssumeRole" }] })),
          x("AttachedManagedPolicies", ""),
          x(
            "RolePolicyList",
            x(
              "member",
              x("PolicyName", "build"),
              x("PolicyDocument", doc({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "iam:AttachRolePolicy", "lambda:*"], Resource: "*" }] })),
            ),
          ),
          x(
            "PermissionsBoundary",
            x("PermissionsBoundaryType", "Policy"),
            x("PermissionsBoundaryArn", `arn:aws:iam::${MOCK_AWS_ACCOUNT}:policy/build-boundary`),
          ),
          x("RoleLastUsed", x("LastUsedDate", ago(1))),
        ),
        x(
          "member",
          x("RoleName", "AWSServiceRoleForSupport"),
          x("Path", "/aws-service-role/support.amazonaws.com/"),
          x("AssumeRolePolicyDocument", doc({ Statement: [{ Effect: "Allow", Principal: { Service: "support.amazonaws.com" }, Action: "sts:AssumeRole" }] })),
        ),
      ),
      x(
        "Policies",
        x(
          "member",
          x("PolicyName", "build-boundary"),
          x("Arn", `arn:aws:iam::${MOCK_AWS_ACCOUNT}:policy/build-boundary`),
          x("AttachmentCount", 0),
          x(
            "PolicyVersionList",
            x(
              "member",
              x("Document", doc({ Statement: [{ Effect: "Allow", Action: ["lambda:*", "s3:*", "logs:*"], Resource: "*" }] })),
              x("IsDefaultVersion", true),
            ),
          ),
        ),
        x(
          "member",
          x("PolicyName", "legacy-full-access"),
          x("Arn", `arn:aws:iam::${MOCK_AWS_ACCOUNT}:policy/legacy-full-access`),
          x("AttachmentCount", 2),
          x(
            "PolicyVersionList",
            x("member", x("Document", doc({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] })), x("IsDefaultVersion", true)),
          ),
        ),
      ),
    ),
};

const openRule = (protocol: string, from: number | null, to: number | null, cidr = "0.0.0.0/0") =>
  x("item", x("ipProtocol", protocol), from == null ? "" : x("fromPort", from) + x("toPort", to ?? from), x("ipRanges", x("item", x("cidrIp", cidr))));
const prefixRule = (from: number, prefixList: string) =>
  x("item", x("ipProtocol", "tcp"), x("fromPort", from), x("toPort", from), x("prefixListIds", x("item", x("prefixListId", prefixList))));
export const MOCK_AWS_PREFIX_LIST = "pl-0cloudflare000001";
const group = (id: string, name: string, vpc: string, ...rules: string[]) =>
  x("item", x("groupId", id), x("groupName", name), x("vpcId", vpc), x("ipPermissions", ...rules));
/** Addresses in the mock's "EC2 range" (TEST-NET-2), which the mock ip-ranges file publishes. */
export const MOCK_AWS_IP = "198.51.100.50";
/** An Elastic IP the account gives up when `mockAws.released` is set, as when an old server is deleted between two scans. */
export const MOCK_AWS_OLD_IP = "198.51.100.99";
/**
 * `cloudflareOnly`: the web security group admits HTTPS only from a managed prefix list of Cloudflare's ranges instead
 * of from anywhere, as after following XP-006's fix, so Cloudflare's ATS-001 can tell a locked origin from an open one.
 */
export const mockAws = {
  released: false,
  cloudflareOnly: false,
  /** The NAT gateway was deleted and its address given back: the allowlists that still name it let in whoever gets it next. */
  natGone: false,
  /** The web repository's build before the current one was pulled two days ago: something still runs it that Keelson can't see. */
  oldBuildPulled: false,
  /**
   * A registry bigger than one page: this many more repositories in eu-west-1 ("bulk-0"…), the first holding this many
   * images, half of them untagged and none pulled, the rest one each. ECR answers a thousand images a page.
   */
  registry: null as { repositories: number; images: number } | null,
  /** The image the web service's container runs instead of the one in the account's own registry, such as one in GitLab's. */
  webImage: null as string | null,
};
/**
 * The web image's build attestation: what BuildKit says built it, with everything `mode=max` records. Its build pulled
 * an official Node.js image, which the image itself doesn't name in a label.
 */
export const MOCK_AWS_PROVENANCE = {
  repo: "mock-org/web",
  revision: "0123456789abcdef0123456789abcdef01234567",
  images: [{ purl: "node@18-buster-slim", digest: `sha256:${"1e".repeat(32)}` }],
  subject: MOCK_DIGEST.webArm,
};
const WEB_STATEMENT = maxStatement(MOCK_AWS_PROVENANCE);
/** The layer that holds the statement: the only one ECR is ever asked a download link for. */
export const MOCK_AWS_STATEMENT_LAYER = digestOf(WEB_STATEMENT);
/** The signature in the link ECR hands out for it: the link is fetched as it is, with nothing of Keelson's added. */
const LAYER_SIGNATURE = "mock-presigned-layer-signature";
const LAYER_HOST = /^prod-[a-z0-9-]+-starport-layer-bucket\.s3\.[a-z0-9-]+\.amazonaws\.com$/;
const LB_IP = "198.51.100.60";
/** The public database's address: Shodan has seen PostgreSQL answering there (dev/mock/internet.ts). */
export const MOCK_AWS_DB_IP = "198.51.100.70";
const DB_IP = MOCK_AWS_DB_IP;
const WEB = "i-0web00000000000001";
const WORKER = "i-0worker0000000001";
/** reports-1: its group lets anyone reach SSH and MySQL, but its subnet's network ACL lets only the office reach SSH and denies MySQL. */
export const MOCK_AWS_REPORTS_IP = "198.51.100.81";
const REPORTS = "i-0reports000000001";
/** batch-1: its group lets anyone reach RDP, but its subnet's route table sends replies to a NAT gateway, not the internet. */
export const MOCK_AWS_BATCH_IP = "198.51.100.82";
const BATCH = "i-0batch0000000001";

/** When Systems Manager captured the instances' inventories: fixed, so a second scan finds them unchanged and reads only one page. */
const INVENTORY_CAPTURED = new Date(mockNow() - 2 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
/**
 * What Systems Manager's inventory lists on each instance (AWS:Application), more than a page of it. web-1 runs PostgreSQL
 * 14.2 from Ubuntu, whose build Shodan's banner guess can't tell from upstream's; worker-1 isn't scanned by Inspector,
 * so Keelson matches its packages with Grype (dev/mock/anchore.ts knows two of them).
 */
const INVENTORY: Record<string, Record<string, string>[]> = {
  [WEB]: [
    { Name: "openssh-server", Version: "1:8.9p1-3ubuntu0.6", Architecture: "amd64" },
    { Name: "nginx-core", Version: "1.18.0-6ubuntu14.4", Architecture: "amd64" },
    { Name: "postgresql-14", Version: "14.2-1ubuntu1", Architecture: "amd64" },
    { Name: "openssl", Version: "3.0.2-0ubuntu1.10", Architecture: "amd64" },
    { Name: "libssl3", Version: "3.0.2-0ubuntu1.10", Architecture: "amd64" },
    ...Array.from({ length: 60 }, (_, n) => ({ Name: `mock-lib${n}`, Version: "1.0-1", Architecture: "amd64" })),
  ],
  [WORKER]: [
    { Name: "openssh-server", Version: "8.7p1", Release: "38.amzn2023.0.4", Architecture: "x86_64" },
    { Name: "curl", Version: "8.3.0", Release: "1.amzn2023.0.1", Architecture: "x86_64" },
    { Name: "system-release", Version: "2023.2.20231002", Release: "0.amzn2023", Architecture: "noarch" },
  ],
};

/** A vulnerability Inspector finds and Shodan also guesses from web-1's PostgreSQL banner, and one only Shodan guesses. */
export const MOCK_HOST_CVE = { both: "CVE-2026-93001", shodanOnly: "CVE-2026-93002" };

// A JSON request body, as GuardDuty and Access Analyzer send it.
type Json = any;

// GuardDuty, suspended in the region that runs the workloads (so AMO-001 fails) after finding what it keeps. Its findings
// are fictional, and one names an access key's full ID in its title and details, which Keelson must cut to the last four.
const DETECTOR = "mockdetector0000000000000000000a";
export const MOCK_AWS_EXFIL_KEY = ["ASIA", "MOCKEXFIL0000077"].join("");
const EXFIL_KEY = MOCK_AWS_EXFIL_KEY;
const GUARDDUTY_FINDINGS = [
  {
    id: "gd-exfil",
    type: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
    severity: 8,
    title: `Credentials for the EC2 instance role app-server (${EXFIL_KEY}) were used from a remote address`,
    resource: {
      resourceType: "AccessKey",
      accessKeyDetails: { accessKeyId: EXFIL_KEY, userName: "app-server", userType: "AssumedRole", principalId: "AROAMOCK:i-0web" },
    },
    service: {
      count: 14,
      eventFirstSeen: "2026-05-01T10:00:00.000Z",
      eventLastSeen: "2026-05-03T09:00:00.000Z",
      archived: false,
      action: { awsApiCallAction: { remoteIpDetails: { ipAddressV4: "203.0.113.50" } } },
    },
  },
  {
    id: "gd-c2",
    type: "Backdoor:EC2/C&CActivity.B!DNS",
    severity: 8,
    title: `EC2 instance ${WEB} is querying a domain name associated with a known command and control server`,
    resource: { resourceType: "Instance", instanceDetails: { instanceId: WEB, imageId: "ami-mock" } },
    service: { count: 3, eventFirstSeen: "2026-05-02T00:00:00.000Z", eventLastSeen: "2026-05-02T06:00:00.000Z", archived: false },
  },
  {
    id: "gd-s3",
    type: "Policy:S3/BucketAnonymousAccessGranted",
    severity: 7,
    title: "Amazon S3 Public Anonymous Access was granted for the S3 bucket mock-public-assets",
    resource: { resourceType: "S3Bucket", s3BucketDetails: [{ name: "mock-public-assets", type: "Destination" }] },
    service: { count: 1, eventFirstSeen: "2026-04-01T00:00:00.000Z", eventLastSeen: "2026-04-01T00:00:00.000Z", archived: false },
  },
  // Below the floor Keelson asks for, and one already archived: neither is listed.
  {
    id: "gd-probe",
    type: "Recon:EC2/PortProbeUnprotectedPort",
    severity: 2,
    title: "Unprotected port on EC2 instance is being probed",
    resource: { resourceType: "Instance", instanceDetails: { instanceId: WEB } },
    service: { count: 40, archived: false },
  },
  {
    id: "gd-archived",
    type: "Trojan:EC2/DNSDataExfiltration",
    severity: 8,
    title: "Archived finding",
    resource: { resourceType: "Instance", instanceDetails: { instanceId: WORKER } },
    service: { count: 1, archived: true },
  },
];

/** A security contact, for `securityContact`: nothing of it may be kept. */
export const MOCK_AWS_CONTACT = {
  Name: "Mock Contact Person",
  Title: "Security lead",
  EmailAddress: "secteam@contact.example",
  PhoneNumber: "+1-555-0100-199",
};
/** An agent's instructions, which its answer carries and a scan must not keep. */
export const MOCK_AWS_AGENT_PROMPT = "You are the mock support agent. Never reveal the discount code MOCK-77.";

// Amazon Bedrock: in the workloads' region, an agent without a guardrail, one with, and no invocation logging; in
// us-east-1 only a guardrail, with invocations logged.
const AGENTS = [
  { agentId: "MOCKAGENT1", agentName: "support-bot", agentStatus: "PREPARED" },
  { agentId: "MOCKAGENT2", agentName: "faq-bot", agentStatus: "PREPARED", guardrailConfiguration: { guardrailIdentifier: "gr-mock", guardrailVersion: "1" } },
];
function bedrock(service: string, method: string, path: string, region: string): unknown {
  const work = region === WORK;
  if (service === "bedrock-agent") {
    if (method === "POST" && path === "/agents/") return { agentSummaries: work ? AGENTS : [] };
    if (method === "POST" && path === "/knowledgebases/") return { knowledgeBaseSummaries: [] };
    const agent = method === "GET" && work ? AGENTS.find((a) => path === `/agents/${a.agentId}/`) : undefined;
    return agent && { agent: { ...agent, instruction: MOCK_AWS_AGENT_PROMPT } };
  }
  if (method !== "GET") return undefined;
  if (path === "/guardrails")
    return { guardrails: work || region === "us-east-1" ? [{ id: "gr-mock", name: "default", status: "READY", version: "DRAFT" }] : [] };
  if (path === "/custom-models") return { modelSummaries: [] };
  if (path === "/provisioned-model-throughputs") return { provisionedModelSummaries: [] };
  if (path === "/enforcedGuardrailsConfiguration") return { guardrailsConfig: [] };
  if (path === "/logging/modelinvocations") return work ? {} : { loggingConfig: { s3Config: { bucketName: "mock-backups" }, textDataDeliveryEnabled: true } };
  return undefined;
}

function guardduty(method: string, path: string, region: string, body: Json): unknown {
  const on = region === WORK;
  if (method === "GET" && path === "/detector") return { detectorIds: on ? [DETECTOR] : [] };
  if (method === "GET" && path === `/detector/${DETECTOR}`) return on ? { status: "DISABLED", findingPublishingFrequency: "SIX_HOURS" } : undefined;
  if (method !== "POST" || !on) return undefined;
  if (path === `/detector/${DETECTOR}/findings`) {
    const c = body?.findingCriteria?.criterion ?? {};
    const floor = Number(c.severity?.greaterThanOrEqual ?? c.severity?.gte ?? 0);
    const archived = c["service.archived"]?.eq?.[0];
    const ids = GUARDDUTY_FINDINGS.filter((f) => f.severity >= floor && (archived === undefined || String(f.service.archived) === archived)).map((f) => f.id);
    return { findingIds: ids };
  }
  if (path === `/detector/${DETECTOR}/findings/get`) {
    const wanted = new Set<string>(body?.findingIds ?? []);
    return {
      findings: GUARDDUTY_FINDINGS.filter((f) => wanted.has(f.id)).map((f) => ({
        ...f,
        accountId: MOCK_AWS_ACCOUNT,
        region,
        createdAt: "2026-04-01T00:00:00.000Z",
        updatedAt: "2026-05-03T09:00:00.000Z",
      })),
    };
  }
  return undefined;
}

// IAM Access Analyzer: an analyzer of the account (external access) and one for unused access, in the workloads' region.
// One finding confirms Keelson's public bucket; the file system shared with another company stands on its own; another
// account's resource (the organization's) is that account's to report.
const ANALYZERS = {
  external: `arn:aws:access-analyzer:${WORK}:${MOCK_AWS_ACCOUNT}:analyzer/mock-account`,
  unused: `arn:aws:access-analyzer:${WORK}:${MOCK_AWS_ACCOUNT}:analyzer/mock-unused`,
};
function accessAnalyzer(method: string, path: string, region: string, body: Json, account: string): unknown {
  const on = region === WORK;
  if (method === "GET" && path === "/analyzer")
    return {
      analyzers: on
        ? [
            { arn: ANALYZERS.external, name: "mock-account", type: "ACCOUNT", status: "ACTIVE", createdAt: "2026-01-01T00:00:00Z" },
            { arn: ANALYZERS.unused, name: "mock-unused", type: "ACCOUNT_UNUSED_ACCESS", status: "ACTIVE", createdAt: "2026-01-01T00:00:00Z" },
          ]
        : [],
    };
  if (method !== "POST") return undefined;
  if (path === "/finding" && body?.analyzerArn === ANALYZERS.external)
    return {
      findings: [
        {
          id: "aa-bucket",
          resource: "arn:aws:s3:::mock-public-assets",
          resourceType: "AWS::S3::Bucket",
          resourceOwnerAccount: account,
          principal: { AWS: "*" },
          action: ["s3:GetObject"],
          condition: {},
          isPublic: true,
          status: "ACTIVE",
        },
        {
          id: "aa-efs",
          resource: `arn:aws:elasticfilesystem:${WORK}:${account}:file-system/fs-0mockshared000001`,
          resourceType: "AWS::EFS::FileSystem",
          resourceOwnerAccount: account,
          principal: { AWS: "arn:aws:iam::999988887777:root" },
          action: ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"],
          condition: {},
          isPublic: false,
          status: "ACTIVE",
        },
        {
          id: "aa-other",
          resource: "arn:aws:s3:::someone-elses-bucket",
          resourceType: "AWS::S3::Bucket",
          resourceOwnerAccount: "444455556666",
          principal: { AWS: "*" },
          action: ["s3:GetObject"],
          isPublic: true,
          status: "ACTIVE",
        },
      ],
    };
  if (path === "/findingv2" && body?.analyzerArn === ANALYZERS.unused)
    return {
      findings: [
        {
          id: "aa-role",
          resource: `arn:aws:iam::${account}:role/vendor-monitoring`,
          resourceType: "AWS::IAM::Role",
          findingType: "UnusedIAMRole",
          resourceOwnerAccount: account,
          status: "ACTIVE",
        },
        {
          id: "aa-pass",
          resource: `arn:aws:iam::${account}:user/sam`,
          resourceType: "AWS::IAM::User",
          findingType: "UnusedIAMUserPassword",
          resourceOwnerAccount: account,
          status: "ACTIVE",
        },
      ],
    };
  if (path === "/finding" || path === "/findingv2") return { findings: [] };
  return undefined;
}

/** Amazon Inspector (REST-JSON, every call a POST): on in eu-west-1, scanning web-1 and not worker-1, which a tag excludes. */
function inspector(path: string, region: string): unknown {
  const on = region === WORK || region === "us-east-1";
  if (path === "/status/batch/get")
    return {
      accounts: [
        {
          accountId: MOCK_AWS_ACCOUNT,
          state: { status: on ? "ENABLED" : "DISABLED" },
          resourceState: { ec2: { status: on ? "ENABLED" : "DISABLED" }, ecr: { status: "DISABLED" }, lambda: { status: "DISABLED" } },
        },
      ],
      failedAccounts: [],
    };
  const work = region === WORK;
  if (path === "/coverage/list")
    return {
      coveredResources: work
        ? [
            {
              resourceId: WEB,
              resourceType: "AWS_EC2_INSTANCE",
              scanType: "PACKAGE",
              scanMode: "EC2_SSM_AGENT_BASED",
              scanStatus: { statusCode: "ACTIVE", reason: "SUCCESSFUL" },
              lastScannedAt: Math.floor((mockNow() - DAY) / 1000),
              resourceMetadata: { ec2: { platform: "UBUNTU_22_04", amiId: "ami-0mock00000000001" } },
            },
            {
              resourceId: WORKER,
              resourceType: "AWS_EC2_INSTANCE",
              scanType: "PACKAGE",
              scanStatus: { statusCode: "INACTIVE", reason: "EXCLUDED_BY_TAG" },
            },
          ]
        : [],
    };
  if (path === "/findings/list") {
    const finding = (id: string, severity: string, pkg: string, version: string, release: string, fixed: string, related: string[] = []) => ({
      type: "PACKAGE_VULNERABILITY",
      status: "ACTIVE",
      severity,
      fixAvailable: "YES",
      packageVulnerabilityDetails: {
        vulnerabilityId: id,
        source: "UBUNTU_CVE",
        relatedVulnerabilities: related,
        vulnerablePackages: [{ name: pkg, version, release, epoch: 0, arch: "X86_64", packageManager: "OS", fixedInVersion: fixed }],
      },
      resources: [{ type: "AWS_EC2_INSTANCE", id: WEB, region: WORK }],
    });
    return {
      findings: work
        ? [
            finding(MOCK_KEV, "CRITICAL", "openssl", "3.0.2", "0ubuntu1.10", "0:3.0.2-0ubuntu1.12", ["USN-9301-1"]),
            finding(MOCK_HOST_CVE.both, "HIGH", "postgresql-14", "14.2", "1ubuntu1", "0:14.2-1ubuntu1.1"),
          ]
        : [],
    };
  }
  return undefined;
}

const instance = (
  id: string,
  name: string,
  o: { ip?: string; sg: string[]; tokens: string; profile?: string; cluster?: string; hops?: number; subnet?: string },
) =>
  x(
    "item",
    x(
      "instancesSet",
      x(
        "item",
        x("instanceId", id),
        x("instanceState", x("name", "running")),
        x("vpcId", VPC),
        x("subnetId", o.subnet ?? SUBNET.public),
        o.ip ? x("ipAddress", o.ip) : "",
        x("groupSet", ...o.sg.map((g) => x("item", x("groupId", g)))),
        o.profile ? x("iamInstanceProfile", x("arn", `arn:aws:iam::${MOCK_AWS_ACCOUNT}:instance-profile/${o.profile}`)) : "",
        x("metadataOptions", x("httpTokens", o.tokens), x("httpEndpoint", "enabled"), o.hops ? x("httpPutResponseHopLimit", o.hops) : ""),
        x("tagSet", x("item", x("key", "Name"), x("value", name)), o.cluster ? x("item", x("key", "eks:cluster-name"), x("value", o.cluster)) : ""),
      ),
    ),
  );

const eni = (id: string, groups: string[], o: { ip?: string; privateIp?: string; instance?: string; description?: string; subnet?: string; type?: string }) =>
  x(
    "item",
    x("networkInterfaceId", id),
    x("subnetId", o.subnet ?? SUBNET.public),
    x("description", o.description ?? ""),
    x("interfaceType", o.type ?? "interface"),
    x("groupSet", ...groups.map((g) => x("item", x("groupId", g)))),
    o.privateIp ? x("privateIpAddress", o.privateIp) : "",
    o.ip ? x("association", x("publicIp", o.ip)) : "",
    o.instance ? x("attachment", x("instanceId", o.instance)) : "",
  );

/** A network ACL entry: the default `*` rule (32767, deny everything) is added to each direction by networkAcl(). */
const aclEntry = (n: number, egress: boolean, action: "allow" | "deny", protocol: string, cidr: string, port?: number) =>
  x(
    "item",
    x("ruleNumber", n),
    x("protocol", protocol),
    x("ruleAction", action),
    x("egress", egress),
    x(cidr.includes(":") ? "ipv6CidrBlock" : "cidrBlock", cidr),
    port ? x("portRange", x("from", port), x("to", port)) : "",
  );
const networkAcl = (id: string, isDefault: boolean, subnets: string[], entries: string[]) =>
  x(
    "item",
    x("networkAclId", id),
    x("vpcId", VPC),
    x("default", isDefault),
    x("entrySet", ...entries, aclEntry(32767, false, "deny", "-1", "0.0.0.0/0"), aclEntry(32767, true, "deny", "-1", "0.0.0.0/0")),
    x("associationSet", ...subnets.map((s, n) => x("item", x("networkAclAssociationId", `aclassoc-0mock${n}`), x("networkAclId", id), x("subnetId", s)))),
  );
const route = (cidr: string, kind: string, target: string) =>
  x("item", x(cidr.includes(":") ? "destinationIpv6CidrBlock" : "destinationCidrBlock", cidr), x(kind, target), x("state", "active"));
const routeTable = (id: string, main: boolean, subnets: string[], routes: string[]) =>
  x(
    "item",
    x("routeTableId", id),
    x("vpcId", VPC),
    x("routeSet", ...routes),
    x(
      "associationSet",
      main ? x("item", x("routeTableAssociationId", `rtbassoc-0main`), x("routeTableId", id), x("main", true)) : "",
      ...subnets.map((s, n) => x("item", x("routeTableAssociationId", `rtbassoc-0mock${n}`), x("routeTableId", id), x("subnetId", s), x("main", false))),
    ),
  );

/** The web instance's start-up script exports a credential; the mock returns it so the scanner's job of not keeping it is tested. */
export const MOCK_AWS_USER_DATA_KEY = "AKIAMOCKUSERDATA0001";
const USER_DATA = Buffer.from(`#!/bin/bash\nexport AWS_ACCESS_KEY_ID=${MOCK_AWS_USER_DATA_KEY}\nsystemctl start web\n`).toString("base64");

const ec2: Record<string, (region: string) => string> = {
  DescribeVpcs: (r) =>
    x("vpcSet", r === WORK ? x("item", x("vpcId", VPC), x("isDefault", false)) : x("item", x("vpcId", "vpc-0default000000001"), x("isDefault", true))),
  DescribeFlowLogs: () => x("flowLogSet", ""),
  DescribeSecurityGroups: (r) =>
    x(
      "securityGroupInfo",
      ...(r === WORK
        ? [
            group(
              SG.web,
              "web",
              VPC,
              ...(mockAws.cloudflareOnly
                ? [prefixRule(443, MOCK_AWS_PREFIX_LIST)]
                : [openRule("tcp", 443, 443), openRule("tcp", 443, 443, MOCK_KNOWN.netskope)]),
            ),
            // Beside the internet, the ranges known addresses name (dev/mock/addresses.ts): Netskope and the office on SSH,
            // the partner bank and an address nobody in Mock Group named on the database.
            group(
              SG.admin,
              "admin-access",
              VPC,
              openRule("tcp", 22, 22),
              openRule("tcp", 22, 22, MOCK_KNOWN.netskope),
              openRule("tcp", 22, 22, MOCK_KNOWN.office),
            ),
            group(
              SG.db,
              "database",
              VPC,
              openRule("tcp", 5432, 5432),
              openRule("tcp", 5432, 5432, MOCK_KNOWN.bank),
              openRule("tcp", 5432, 5432, MOCK_KNOWN.otherOffice),
            ),
            group(SG.legacy, "legacy-open", VPC, openRule("-1", null, null)),
            group(SG.reports, "reports", VPC, openRule("tcp", 22, 22), openRule("tcp", 3306, 3306)),
            group(SG.batch, "batch", VPC, openRule("tcp", 3389, 3389)),
          ]
        : [group("sg-0default000000001", "default", "vpc-0default000000001")]),
    ),
  DescribeInstances: (r) =>
    x(
      "reservationSet",
      ...(r === WORK
        ? [
            // Public, reachable on SSH and HTTPS, IMDSv1 allowed, and running as an administrator.
            instance(WEB, "web-1", { ip: MOCK_AWS_IP, sg: [SG.admin, SG.web], tokens: "optional", profile: "web-admin" }),
            // A node of the EKS cluster "prod", whose metadata service its pods reach (a hop limit of 2).
            instance("i-0worker0000000001", "worker-1", { sg: [SG.web], tokens: "required", cluster: "prod", hops: 2, subnet: SUBNET.private }),
            instance(REPORTS, "reports-1", { ip: MOCK_AWS_REPORTS_IP, sg: [SG.reports], tokens: "required", profile: "reports", subnet: SUBNET.reports }),
            instance(BATCH, "batch-1", { ip: MOCK_AWS_BATCH_IP, sg: [SG.batch], tokens: "required", subnet: SUBNET.batch }),
          ]
        : []),
    ),
  // What each group is attached to: the web instance, the load balancer and the database have public addresses.
  DescribeNetworkInterfaces: (r) =>
    x(
      "networkInterfaceSet",
      ...(r === WORK
        ? [
            eni("eni-0web0000000000001", [SG.admin, SG.web], { ip: MOCK_AWS_IP, privateIp: "10.0.1.10", instance: WEB }),
            eni("eni-0worker00000000001", [SG.web], { instance: "i-0worker0000000001", subnet: SUBNET.private }),
            mockAws.natGone
              ? ""
              : eni("eni-0nat0000000000001", [], {
                  ip: MOCK_AWS_NAT_IP,
                  privateIp: "10.0.1.20",
                  description: `Interface for NAT Gateway ${NAT}`,
                  type: "nat_gateway",
                }),
            eni("eni-0alb0000000000001", [SG.web], { ip: LB_IP, description: "ELB app/web-alb/0001" }),
            eni("eni-0rds0000000000001", [SG.db], { ip: DB_IP, description: "RDSNetworkInterface" }),
            eni("eni-0reports0000000001", [SG.reports], { ip: MOCK_AWS_REPORTS_IP, privateIp: "10.0.3.10", instance: REPORTS, subnet: SUBNET.reports }),
            eni("eni-0batch000000000001", [SG.batch], { ip: MOCK_AWS_BATCH_IP, privateIp: "10.0.4.10", instance: BATCH, subnet: SUBNET.batch }),
          ]
        : []),
    ),
  // The VPC's default ACL lets everything in and out; reports-1's lets anyone reach HTTPS, only the office SSH, and denies MySQL.
  DescribeNetworkAcls: (r) =>
    x(
      "networkAclSet",
      r === WORK
        ? networkAcl(
            "acl-0default00000001",
            true,
            [SUBNET.public, SUBNET.public2, SUBNET.private, SUBNET.batch],
            [
              aclEntry(100, false, "allow", "-1", "0.0.0.0/0"),
              aclEntry(101, false, "allow", "-1", "::/0"),
              aclEntry(100, true, "allow", "-1", "0.0.0.0/0"),
              aclEntry(101, true, "allow", "-1", "::/0"),
            ],
          ) +
            networkAcl(
              "acl-0reports00000001",
              false,
              [SUBNET.reports],
              [
                aclEntry(100, false, "allow", "6", MOCK_KNOWN.office, 22),
                aclEntry(110, false, "deny", "6", "0.0.0.0/0", 3306),
                aclEntry(120, false, "allow", "6", "0.0.0.0/0", 443),
                aclEntry(100, true, "allow", "-1", "0.0.0.0/0"),
              ],
            )
        : "",
    ),
  // The main table reaches the internet gateway; the private one, which batch-1's subnet uses too, only a NAT gateway.
  DescribeRouteTables: (r) =>
    x(
      "routeTableSet",
      r === WORK
        ? routeTable(
            "rtb-0main00000000001",
            true,
            [],
            [
              route("10.0.0.0/16", "gatewayId", "local"),
              route("0.0.0.0/0", "gatewayId", "igw-0mock000000000001"),
              route("::/0", "gatewayId", "igw-0mock000000000001"),
            ],
          ) +
            routeTable(
              "rtb-0private000000001",
              false,
              [SUBNET.private, SUBNET.batch],
              [route("10.0.0.0/16", "gatewayId", "local"), route("0.0.0.0/0", "natGatewayId", NAT)],
            )
        : "",
    ),
  // The private subnets' way out, whose address other clouds' allowlists name; and one being deleted, which holds nothing.
  DescribeNatGateways: (r) =>
    x(
      "natGatewaySet",
      r === WORK
        ? x(
            "item",
            x("natGatewayId", NAT),
            x("state", mockAws.natGone ? "deleted" : "available"),
            x("connectivityType", "public"),
            x("vpcId", VPC),
            x("natGatewayAddressSet", x("item", x("publicIp", MOCK_AWS_NAT_IP), x("networkInterfaceId", "eni-0nat0000000000001"), x("privateIp", "10.0.1.20"))),
            x("tagSet", x("item", x("key", "Name"), x("value", "egress"))),
          ) + x("item", x("natGatewayId", "nat-0mock000000000009"), x("state", "deleted"), x("natGatewayAddressSet", x("item", x("publicIp", "198.51.100.91"))))
        : "",
    ),
  // The second Elastic IP is there until `mockAws.released` is set: then DNS that points at it is left dangling.
  DescribeAddresses: (r) =>
    x(
      "addressesSet",
      r === WORK
        ? x("item", x("publicIp", MOCK_AWS_IP), x("allocationId", "eipalloc-0mock0001"), x("networkInterfaceId", "eni-0web0000000000001")) +
            (mockAws.natGone
              ? ""
              : x("item", x("publicIp", MOCK_AWS_NAT_IP), x("allocationId", "eipalloc-0mock0003"), x("networkInterfaceId", "eni-0nat0000000000001"))) +
            (mockAws.released ? "" : x("item", x("publicIp", MOCK_AWS_OLD_IP), x("allocationId", "eipalloc-0mock0002")))
        : "",
    ),
  // The customer-managed list the web group uses when `mockAws.cloudflareOnly` is set: two of Cloudflare's ranges.
  GetManagedPrefixListEntries: () =>
    x(
      "entrySet",
      x("item", x("cidr", "173.245.48.0/20"), x("description", "Cloudflare")),
      x("item", x("cidr", "2606:4700::/32"), x("description", "Cloudflare")),
    ),
  GetEbsEncryptionByDefault: () => x("ebsEncryptionByDefault", false),
  DescribeSnapshots: (r) => x("snapshotSet", r === WORK ? x("item", x("snapshotId", "snap-0mock0000000001")) : ""),
  DescribeImages: (r) => x("imagesSet", r === WORK ? x("item", x("imageId", "ami-0mock00000000001"), x("name", "legacy-base")) : ""),
  // The Auto Scaling group's template: IMDSv1 allowed, and the same start-up script as the web instance.
  DescribeLaunchTemplateVersions: (r) =>
    x(
      "launchTemplateVersionSet",
      r === WORK
        ? x(
            "item",
            x("launchTemplateId", "lt-0mock000000000001"),
            x("launchTemplateName", "web-asg"),
            x("defaultVersion", true),
            x("launchTemplateData", x("metadataOptions", x("httpTokens", "optional"), x("httpEndpoint", "enabled")), x("userData", USER_DATA)),
          )
        : "",
    ),
  DescribeVolumes: (r) =>
    x(
      "volumeSet",
      r === WORK
        ? x("item", x("volumeId", "vol-0mock000000000001"), x("encrypted", false), x("status", "in-use"), x("attachmentSet", x("item", x("instanceId", WEB))))
        : "",
    ),
  GetSnapshotBlockPublicAccessState: () => x("state", "unblocked"),
  GetImageBlockPublicAccessState: () => x("imageBlockPublicAccessState", "unblocked"),
  DescribeTransitGateways: (r) =>
    x(
      "transitGatewaySet",
      r === WORK
        ? x(
            "item",
            x("transitGatewayId", "tgw-0mock000000000001"),
            x("ownerId", MOCK_AWS_ACCOUNT),
            x("state", "available"),
            x("options", x("autoAcceptSharedAttachments", "enable")),
          )
        : "",
    ),
};

const ELB_DNS = `web-alb-1234567890.${WORK}.elb.amazonaws.com`;
const CLASSIC_DNS = `internal-legacy-elb-123456789.${WORK}.elb.amazonaws.com`;
export const MOCK_AWS_API_DOMAIN = "d5apigwmockexample.cloudfront.net";
export const MOCK_AWS_ELB = ELB_DNS;
const ELB_ARN = `arn:aws:elasticloadbalancing:${WORK}:${MOCK_AWS_ACCOUNT}:loadbalancer/app/web-alb/0001`;
const TG = (name: string, n: string) => `arn:aws:elasticloadbalancing:${WORK}:${MOCK_AWS_ACCOUNT}:targetgroup/${name}/${n}`;
const TG_WEB = TG("web", "0001");
const TG_ADMIN = TG("admin", "0002");
const listenerArn = (port: number) => `arn:aws:elasticloadbalancing:${WORK}:${MOCK_AWS_ACCOUNT}:listener/app/web-alb/0001/${port}`;
const listener = (port: number, protocol: string, extra = "") =>
  x(
    "member",
    x("ListenerArn", listenerArn(port)),
    x("Port", port),
    x("Protocol", protocol),
    extra,
    x("DefaultActions", x("member", x("Type", "forward"), x("TargetGroupArn", TG_WEB))),
  );
const forward = (arn: string, order = 1) => x("member", x("Type", "forward"), x("Order", order), x("TargetGroupArn", arn));
const condition = (field: string, config: string, ...values: string[]) =>
  x("member", x("Field", field), x(config, x("Values", ...values.map((v) => x("member", v)))));
/**
 * The web load balancer's routing on 443: /admin on api.mock-aws.example signs visitors in first, beta.mock-aws.example
 * is routed though no DNS record points at it, other names need a secret header, and the rest goes to the web group. Both groups hold web-1,
 * whose public address and open 443 let anyone skip the load balancer.
 */
const rules = (listener: string) =>
  x(
    "Rules",
    ...(listener === listenerArn(443)
      ? [
          x(
            "member",
            x("Priority", "10"),
            x("Conditions", condition("host-header", "HostHeaderConfig", "api.mock-aws.example"), condition("path-pattern", "PathPatternConfig", "/admin/*")),
            x("Actions", x("member", x("Type", "authenticate-oidc"), x("Order", 1)), forward(TG_ADMIN, 2)),
          ),
          x(
            "member",
            x("Priority", "20"),
            x("Conditions", condition("host-header", "HostHeaderConfig", "beta.mock-aws.example")),
            x("Actions", forward(TG_WEB)),
          ),
          x(
            "member",
            x("Priority", "30"),
            x(
              "Conditions",
              condition("host-header", "HostHeaderConfig", "*.mock-aws.example"),
              // A header condition's value can be a shared secret: Keelson keeps the header's name only.
              x(
                "member",
                x("Field", "http-header"),
                x("HttpHeaderConfig", x("HttpHeaderName", "X-Mock-Verify"), x("Values", x("member", "mock-secret-value"))),
              ),
            ),
            x("Actions", forward(TG_WEB)),
          ),
        ]
      : []),
    x("member", x("Priority", "default"), x("IsDefault", true), x("Conditions", ""), x("Actions", forward(TG_WEB))),
  );
const targetGroups = () =>
  x(
    "TargetGroups",
    ...[
      [TG_WEB, "web"],
      [TG_ADMIN, "admin"],
    ].map(([arn, name]) =>
      x(
        "member",
        x("TargetGroupArn", arn),
        x("TargetGroupName", name),
        x("Protocol", "HTTPS"),
        x("Port", 443),
        x("TargetType", "instance"),
        x("LoadBalancerArns", x("member", ELB_ARN)),
      ),
    ),
  );
const targetHealth = (group: string) =>
  x(
    "TargetHealthDescriptions",
    ...(group === TG_WEB ? [WEB, "i-0worker0000000001"] : [WEB]).map((id) =>
      x("member", x("Target", x("Id", id), x("Port", 443)), x("TargetHealth", x("State", "healthy"))),
    ),
  );

const BUCKETS: Record<string, { region: string; block: boolean; public: boolean; policy?: object }> = {
  "mock-backups": { region: "us-east-1", block: true, public: false },
  // A former partner's account can still write logs here.
  "mock-logs": {
    region: WORK,
    block: false,
    public: false,
    policy: {
      Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::999988887777:root" }, Action: "s3:PutObject", Resource: "arn:aws:s3:::mock-logs/*" }],
    },
  },
  "mock-public-assets": { region: WORK, block: false, public: true },
};
const blockXml = () =>
  x("PublicAccessBlockConfiguration", ...["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"].map((k) => x(k, true)));

function s3(path: string, q: URLSearchParams): string | null {
  if (path === "/")
    return x("ListAllMyBucketsResult", x("Buckets", ...Object.entries(BUCKETS).map(([n, b]) => x("Bucket", x("Name", n), x("BucketRegion", b.region)))));
  const b = BUCKETS[path.slice(1)];
  if (!b) return NO_BUCKET;
  if (q.has("publicAccessBlock")) return b.block ? blockXml() : null;
  if (q.has("lifecycle"))
    return path === "/mock-logs"
      ? x("LifecycleConfiguration", x("Rule", x("ID", "expire"), x("Filter", x("Prefix", "AWSLogs/")), x("Status", "Enabled"), x("Expiration", x("Days", 90))))
      : null;
  if (q.has("location")) return x("LocationConstraint", b.region === "us-east-1" ? "" : b.region);
  if (q.has("policyStatus")) return b.public ? x("PolicyStatus", x("IsPublic", "TRUE")) : null;
  if (q.has("acl")) return x("AccessControlPolicy", x("AccessControlList", x("Grant", x("Grantee", x("ID", "owner")), x("Permission", "FULL_CONTROL"))));
  return null;
}

/** S3's answer for a bucket nobody owns. */
const NO_BUCKET = "NoSuchBucket";

const cloudfront = () =>
  x(
    "DistributionList",
    x("IsTruncated", false),
    x(
      "Items",
      x(
        "DistributionSummary",
        x("Id", "E1MOCKDIST00001"),
        x("DomainName", MOCK_AWS_CLOUDFRONT),
        x("Enabled", true),
        x("Aliases", x("Quantity", 1), x("Items", x("CNAME", "cdn.mock.example"))),
        x(
          "Origins",
          x(
            "Items",
            x("Origin", x("DomainName", "origin.mock.example"), x("CustomOriginConfig", x("OriginProtocolPolicy", "http-only"))),
            // A bucket that was deleted: anyone could create it again.
            x("Origin", x("DomainName", "mock-old-assets.s3.amazonaws.com"), x("S3OriginConfig", x("OriginAccessIdentity", ""))),
          ),
        ),
        x("DefaultCacheBehavior", x("ViewerProtocolPolicy", "allow-all")),
        x("CacheBehaviors", x("Quantity", 0)),
        x("ViewerCertificate", x("CloudFrontDefaultCertificate", false), x("MinimumProtocolVersion", "TLSv1_2016")),
        x("WebACLId", ""),
      ),
      // In front of the storefront API, with a web ACL: the API still answers at its own endpoint (AAG-002).
      x(
        "DistributionSummary",
        x("Id", "E2MOCKDIST00002"),
        x("DomainName", "d2mockstore.cloudfront.net"),
        x("Enabled", true),
        x("Aliases", x("Quantity", 1), x("Items", x("CNAME", "store.mock-aws.example"))),
        x(
          "Origins",
          x(
            "Items",
            x(
              "Origin",
              x("DomainName", `${MOCK_API.storefront}.execute-api.${WORK}.amazonaws.com`),
              x("CustomOriginConfig", x("OriginProtocolPolicy", "https-only")),
            ),
          ),
        ),
        x("DefaultCacheBehavior", x("ViewerProtocolPolicy", "redirect-to-https")),
        x("CacheBehaviors", x("Quantity", 0)),
        x("ViewerCertificate", x("CloudFrontDefaultCertificate", false), x("MinimumProtocolVersion", "TLSv1.2_2021")),
        x("WebACLId", `arn:aws:wafv2:us-east-1:${MOCK_AWS_ACCOUNT}:global/webacl/storefront/0001`),
      ),
    ),
  );

// ---- API Gateway: four REST APIs and an HTTP API, and two custom domains.

/** The mock's APIs, by ID. */
export const MOCK_API = {
  /** Anyone can POST to it, and every other path goes to a function (AAG-001, AAG-005). */
  orders: "a1b2c3d4e5",
  /** Behind the distribution with a web ACL, and still answering at its own endpoint (AAG-002), at a domain with TLS 1.0 (AAG-004). */
  storefront: "s7f8r0nt01",
  /** Private, with a resource policy that lets anyone in (AAG-003). */
  internal: "pr1v4teap1",
  /** Open routes, but a resource policy that lets in only the office. */
  reports: "r3p0rtsap1",
  /** An HTTP API whose routes take a JWT, behind Cloudflare, at a regional domain AWS also answers at (XP-055). */
  partners: "h7t7p9api1",
} as const;
export const MOCK_API_REGIONAL = `d-p4rtn3rs00.execute-api.${WORK}.amazonaws.com`;
const lambdaUri = (name: string) =>
  `arn:aws:apigateway:${WORK}:lambda:path/2015-03-31/functions/arn:aws:lambda:${WORK}:${MOCK_AWS_ACCOUNT}:function:${name}/invocations`;
const method = (auth: string, integration: Record<string, unknown>) => ({ authorizationType: auth, apiKeyRequired: false, methodIntegration: integration });
const toLambda = (name: string) => ({ type: "AWS_PROXY", uri: lambdaUri(name), connectionType: "INTERNET" });
/** A resource policy as API Gateway returns it: JSON with its quotes escaped. */
const escaped = (statements: unknown[]) => JSON.stringify({ Version: "2012-10-17", Statement: statements }).replace(/"/g, '\\"');
const invoke = { Principal: "*", Action: "execute-api:Invoke", Resource: "execute-api:/*" };

function apigateway(path: string, region: string): unknown {
  const here = region === WORK;
  const v1 = (item: unknown[]) => ({ item: here ? item : [] });
  const v2 = (items: unknown[]) => ({ items: here ? items : [] });
  if (path === "/restapis")
    return v1([
      { id: MOCK_API.orders, name: "orders-api", endpointConfiguration: { types: ["REGIONAL"] } },
      { id: MOCK_API.storefront, name: "storefront", endpointConfiguration: { types: ["REGIONAL"] } },
      {
        id: MOCK_API.internal,
        name: "internal-admin",
        endpointConfiguration: { types: ["PRIVATE"] },
        policy: escaped([{ Effect: "Allow", ...invoke }]),
      },
      {
        id: MOCK_API.reports,
        name: "reports",
        endpointConfiguration: { types: ["REGIONAL"] },
        policy: escaped([
          { Effect: "Allow", ...invoke },
          { Effect: "Deny", ...invoke, Condition: { NotIpAddress: { "aws:SourceIp": [MOCK_KNOWN.office] } } },
        ]),
      },
    ]);
  const rest = /^\/restapis\/([^/]+)\/(resources|stages)$/.exec(path);
  if (rest) {
    const [, id, what] = rest;
    if (what === "stages") return { item: [{ stageName: id === MOCK_API.storefront ? "live" : "prod" }] };
    const resources: Record<string, unknown[]> = {
      [MOCK_API.orders]: [
        { id: "r0", path: "/" },
        {
          id: "r1",
          path: "/orders",
          resourceMethods: { POST: method("NONE", toLambda("thumbnailer")), OPTIONS: method("NONE", { type: "MOCK" }) },
        },
        { id: "r2", path: "/{proxy+}", resourceMethods: { ANY: method("NONE", toLambda("thumbnailer")) } },
      ],
      [MOCK_API.storefront]: [
        {
          id: "s1",
          path: "/products",
          resourceMethods: { GET: method("NONE", { type: "HTTP_PROXY", uri: `https://${ELB_DNS}/products`, connectionType: "INTERNET" }) },
        },
      ],
      [MOCK_API.internal]: [{ id: "p1", path: "/{proxy+}", resourceMethods: { ANY: method("AWS_IAM", toLambda("billing-export")) } }],
      [MOCK_API.reports]: [{ id: "q1", path: "/reports", resourceMethods: { GET: method("NONE", toLambda("billing-export")) } }],
    };
    return { item: resources[id] ?? [] };
  }
  if (path === "/vpclinks") return v1([]);
  if (path === "/domainnames")
    return v1([
      // An edge-optimised custom domain: its CloudFront distribution belongs to AWS, not to the account.
      {
        domainName: "gateway.mock-aws.example",
        distributionDomainName: MOCK_AWS_API_DOMAIN,
        endpointConfiguration: { types: ["EDGE"] },
        securityPolicy: "TLS_1_0",
      },
      {
        domainName: "partners.mock-aws.example",
        regionalDomainName: MOCK_API_REGIONAL,
        endpointConfiguration: { types: ["REGIONAL"] },
        securityPolicy: "TLS_1_2",
      },
    ]);
  const mappings = /^\/(v2\/)?domainnames\/([^/]+)\/(basepathmappings|apimappings)$/.exec(path);
  if (mappings) {
    const [, version, name] = mappings;
    if (name === "gateway.mock-aws.example" && !version) return v1([{ basePath: "(none)", restApiId: MOCK_API.storefront, stage: "live" }]);
    if (name === "partners.mock-aws.example" && version) return v2([{ apiId: MOCK_API.partners, apiMappingKey: "", stage: "$default" }]);
    return version ? v2([]) : v1([]);
  }
  if (path === "/v2/apis")
    return v2([
      {
        apiId: MOCK_API.partners,
        name: "partners",
        protocolType: "HTTP",
        disableExecuteApiEndpoint: true,
        apiEndpoint: `https://${MOCK_API.partners}.execute-api.${WORK}.amazonaws.com`,
      },
    ]);
  const v2api = /^\/v2\/apis\/([^/]+)\/(routes|integrations|stages)$/.exec(path);
  if (v2api) {
    const [, , what] = v2api;
    if (what === "stages") return v2([{ stageName: "$default" }]);
    if (what === "integrations")
      return v2([
        {
          integrationId: "int1",
          integrationType: "HTTP_PROXY",
          connectionType: "VPC_LINK",
          connectionId: "vl1",
          integrationUri: ELB_ARN.replace(":loadbalancer/", ":listener/") + "/443",
        },
      ]);
    return v2([
      { routeId: "rt1", routeKey: "GET /v1/status", authorizationType: "JWT", target: "integrations/int1" },
      { routeId: "rt2", routeKey: "POST /v1/orders", authorizationType: "JWT", target: "integrations/int1" },
    ]);
  }
  return null;
}

const ZONE = "Z0MOCKZONE000001";
/** What public DNS says about the names the zone's CNAMEs point at (dev/mock/dns.ts). */
const DOH: MockDoh = {
  "d9gonemockexample.cloudfront.net": NXDOMAIN,
  [CLASSIC_DNS]: EXISTS,
  [MOCK_AWS_API_DOMAIN]: EXISTS,
  [`gone-lb-987654321.${WORK}.elb.amazonaws.com`]: NXDOMAIN,
  "cname.vercel-dns.com": EXISTS,
  "mock-retired-shop.azurewebsites.net": NXDOMAIN,
  "mock-help.zendesk.com": EXISTS,
  "ns-1234.awsdns-12.org": EXISTS,
  "lab.mock-aws.example": LAME,
};
const record = (name: string, type: string, target: string, alias = false) =>
  x(
    "ResourceRecordSet",
    x("Name", `${name}.`),
    x("Type", type),
    alias ? x("AliasTarget", x("DNSName", `${target}.`)) : x("ResourceRecords", x("ResourceRecord", x("Value", target))),
  );
function route53(path: string): string | null {
  if (path === "/2013-04-01/hostedzone")
    return x(
      "ListHostedZonesResponse",
      x("HostedZones", x("HostedZone", x("Id", `/hostedzone/${ZONE}`), x("Name", "mock-aws.example."), x("Config", x("PrivateZone", false)))),
      x("IsTruncated", false),
    );
  if (path === `/2013-04-01/hostedzone/${ZONE}/rrset`)
    return x(
      "ListResourceRecordSetsResponse",
      x(
        "ResourceRecordSets",
        record("www.mock-aws.example", "A", MOCK_AWS_CLOUDFRONT, true),
        record("api.mock-aws.example", "A", `dualstack.${ELB_DNS}`, true),
        // The distribution and the bucket behind these two are gone.
        record("old-shop.mock-aws.example", "CNAME", "d9gonemockexample.cloudfront.net"),
        record("static.mock-aws.example", "A", `s3-website-${WORK}.amazonaws.com`, true),
        // A classic load balancer, an API Gateway domain and the web instance's address: all still there.
        record("legacy.mock-aws.example", "CNAME", CLASSIC_DNS),
        record("gateway.mock-aws.example", "CNAME", MOCK_AWS_API_DOMAIN),
        record("vm.mock-aws.example", "A", MOCK_AWS_IP),
        // The Elastic IP the account gives up (see mockAws.released), an address that was never the account's,
        // and a load balancer that was deleted.
        record("old-vm.mock-aws.example", "A", MOCK_AWS_OLD_IP),
        record("partner.mock-aws.example", "A", "198.51.100.200"),
        record("gone-lb.mock-aws.example", "CNAME", `gone-lb-987654321.${WORK}.elb.amazonaws.com`),
        // No Vercel project serves this one.
        record("docs.mock-aws.example", "CNAME", "cname.vercel-dns.com"),
        // An Azure web app that was deleted, whose name anyone can create again (ADN-004), and a help centre that is still there.
        record("retired.mock-aws.example", "CNAME", "mock-retired-shop.azurewebsites.net"),
        record("help.mock-aws.example", "CNAME", "mock-help.zendesk.com"),
        // A subdomain delegated to a Route 53 zone that was deleted: its nameservers don't serve it (ADN-005).
        record("lab.mock-aws.example", "NS", "ns-1234.awsdns-12.org"),
      ),
      x("IsTruncated", false),
    );
  return null;
}

function lambda(path: string, region: string): unknown {
  if (region !== WORK) return path.endsWith("/urls") ? { FunctionUrlConfigs: [] } : { Functions: [] };
  if (path === "/2015-03-31/functions/")
    return {
      Functions: [
        {
          FunctionName: "thumbnailer",
          Runtime: "nodejs16.x",
          Role: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:role/web-admin-role`,
          Environment: { Variables: { UPLOAD_API_KEY: MOCK_AWS_SECRET_VALUE } },
        },
        { FunctionName: "billing-export", Runtime: "python3.13" },
      ],
    };
  // The thumbnailer can be invoked by anyone; the other function has no resource policy.
  const withPolicy = /^\/2015-03-31\/functions\/([^/]+)\/policy$/.exec(path)?.[1];
  if (withPolicy)
    return withPolicy === "thumbnailer"
      ? { Policy: JSON.stringify({ Statement: [{ Effect: "Allow", Principal: "*", Action: "lambda:InvokeFunction", Resource: "*" }] }) }
      : null;
  const name = /^\/2021-10-31\/functions\/([^/]+)\/urls$/.exec(path)?.[1];
  return name ? { FunctionUrlConfigs: [{ AuthType: name === "thumbnailer" ? "NONE" : "AWS_IAM" }] } : null;
}

const sec = (daysAgo: number) => Math.floor((mockNow() - daysAgo * DAY) / 1000);
const ECR = `${MOCK_AWS_ACCOUNT}.dkr.ecr.${WORK}.amazonaws.com`;
const ARN = (service: string, resource: string) => `arn:aws:${service}:${WORK}:${MOCK_AWS_ACCOUNT}:${resource}`;
/** A resource policy that lets anyone in. */
const OPEN_POLICY = (action: string) => JSON.stringify({ Statement: [{ Effect: "Allow", Principal: { AWS: "*" }, Action: action, Resource: "*" }] });
const notFound = (type: string) =>
  new Response(JSON.stringify({ __type: type, message: "Not found" }), { status: 400, headers: { "content-type": "application/json" } });

/**
 * CloudTrail's event history (LookupEvents), newest first, as AWS returns it: the event itself is a JSON string, with
 * the source address, the request and the full access key ID that Keelson must drop. Fictional people and addresses.
 */
const trailEvent = (id: string, name: string, at: string, readOnly: boolean, key: string, raw: Record<string, unknown>) => ({
  EventId: id,
  EventName: name,
  ReadOnly: String(readOnly),
  AccessKeyId: key,
  EventTime: Date.parse(at) / 1000,
  EventSource: `${String(raw.eventSource ?? "ec2.amazonaws.com")}`,
  Username: (raw.userIdentity as { userName?: string } | undefined)?.userName,
  Resources: [],
  CloudTrailEvent: JSON.stringify({ eventVersion: "1.09", eventTime: at, eventName: name, readOnly, eventID: id, awsRegion: WORK, ...raw }),
});
const JANE = {
  type: "AssumedRole",
  principalId: "AROAMOCKJANE:jane@mock.example",
  arn: `arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_AdministratorAccess_0123abcd4567ef89/jane@mock.example`,
  accountId: "111122223333",
  accessKeyId: "ASIAMOCKJANE00001234",
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      userName: "AWSReservedSSO_AdministratorAccess_0123abcd4567ef89",
      arn: "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0123abcd4567ef89",
    },
    attributes: { creationDate: "2026-11-20T08:00:00Z", mfaAuthenticated: "false" },
  },
};
export const TRAIL_EVENTS: Record<string, unknown[]> = {
  [SG.db]: [
    trailEvent("0f000000-0000-4000-8000-000000000001", "DescribeSecurityGroups", "2026-11-28T10:00:00Z", true, "ASIAMOCKREADER000001", {
      eventSource: "ec2.amazonaws.com",
      userIdentity: { type: "AssumedRole", arn: "arn:aws:sts::111122223333:assumed-role/keelson-reader/keelson" },
      sourceIPAddress: "192.0.2.209",
      userAgent: "keelson",
    }),
    trailEvent("0f000000-0000-4000-8000-000000000002", "AuthorizeSecurityGroupIngress", "2026-11-20T09:14:00Z", false, "ASIAMOCKJANE00001234", {
      eventSource: "ec2.amazonaws.com",
      userIdentity: JANE,
      sessionCredentialFromConsole: "true",
      sourceIPAddress: "192.0.2.231",
      userAgent: "AWS Internal",
      requestParameters: {
        groupId: SG.db,
        ipPermissions: { items: [{ ipProtocol: "tcp", fromPort: 5432, toPort: 5432, ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] } }] },
      },
      responseElements: { _return: true },
    }),
  ],
  "mock-public-assets": [
    trailEvent("0f000000-0000-4000-8000-000000000003", "PutBucketPolicy", "2026-10-02T16:40:00Z", false, "ASIAMOCKTERRAFORM042", {
      eventSource: "s3.amazonaws.com",
      userIdentity: {
        type: "AssumedRole",
        arn: "arn:aws:sts::111122223333:assumed-role/terraform-deployer/terraform-run-42",
        accessKeyId: "ASIAMOCKTERRAFORM042",
        sessionContext: { sessionIssuer: { type: "Role", userName: "terraform-deployer" } },
      },
      sourceIPAddress: "192.0.2.177",
      userAgent: "APN/1.0 HashiCorp/1.0 Terraform/1.9.8 (+https://www.terraform.io) terraform-provider-aws/5.80.0 aws-sdk-go-v2/1.32.6",
      requestParameters: { bucketName: "mock-public-assets", bucketPolicy: { Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject" }] } },
    }),
  ],
};

/**
 * The read actions of POST-only APIs. eu-west-1 holds one failing example for each check; every other region answers
 * empty lists. undefined: an action the mock doesn't know, which a real API would refuse too.
 */
function rpc(service: string, action: string, body: Record<string, unknown>, region: string): unknown {
  const work = region === WORK;
  const list = (key: string, items: unknown[]) => ({ [key]: work ? items : [] });
  const key = `${service}:${action}`;
  switch (key) {
    // Two trails, in eu-west-1 only: us-east-1 isn't recorded. The first has no log file validation, and its bucket deletes
    // its logs after 90 days; the second's bucket has no lifecycle rules.
    case "cloudtrail:DescribeTrails":
      return list("trailList", [
        {
          Name: "ops",
          TrailARN: ARN("cloudtrail", "trail/ops"),
          HomeRegion: WORK,
          IsMultiRegionTrail: false,
          LogFileValidationEnabled: false,
          S3BucketName: "mock-logs",
        },
        {
          Name: "archive",
          TrailARN: ARN("cloudtrail", "trail/archive"),
          HomeRegion: WORK,
          IsMultiRegionTrail: false,
          LogFileValidationEnabled: true,
          S3BucketName: "mock-backups",
        },
      ]);
    case "cloudtrail:GetTrailStatus":
      return { IsLogging: true };
    // What EC2 doesn't list: a Lightsail instance (its answer names its key and user, which a scan must not keep) and an
    // accelerator, at Global Accelerator's one endpoint.
    case "lightsail:GetInstances":
      return list("instances", [{ name: "old-blog", publicIpAddress: "198.51.100.97", username: "bitnami", sshKeyName: "mock-lightsail-key" }]);
    case "lightsail:GetStaticIps":
      return list("staticIps", [{ name: "old-blog-ip", ipAddress: "198.51.100.97", isAttached: true, attachedTo: "old-blog" }]);
    case "globalaccelerator:ListAccelerators":
      return { Accelerators: [{ Name: "shop", Status: "DEPLOYED", IpSets: [{ IpFamily: "IPv4", IpAddresses: [MOCK_OWN.accelerator] }] }] };
    // CloudTrail's event history: who last changed the database's security group and the public bucket.
    case "cloudtrail:LookupEvents": {
      const name = String((body.LookupAttributes as { AttributeValue?: string }[] | undefined)?.[0]?.AttributeValue ?? "");
      return { Events: work ? (TRAIL_EVENTS[name] ?? []) : [] };
    }
    case "config:DescribeConfigurationRecorderStatus":
      return { ConfigurationRecordersStatus: [] };
    // A key anyone may use, without rotation; one scheduled for deletion; and one AWS manages.
    case "kms:ListKeys":
      return { ...list("Keys", [{ KeyId: "k-open" }, { KeyId: "k-old" }, { KeyId: "k-aws" }]), Truncated: false };
    case "kms:DescribeKey": {
      const id = String(body.KeyId);
      const base = { KeyId: id, KeySpec: "SYMMETRIC_DEFAULT", Origin: "AWS_KMS", KeyUsage: "ENCRYPT_DECRYPT" };
      if (id === "k-aws") return { KeyMetadata: { ...base, KeyManager: "AWS", KeyState: "Enabled" } };
      if (id === "k-old")
        return { KeyMetadata: { ...base, KeyManager: "CUSTOMER", KeyState: "PendingDeletion", DeletionDate: sec(-6), Description: "old exports" } };
      return { KeyMetadata: { ...base, KeyManager: "CUSTOMER", KeyState: "Enabled", Description: "orders data" } };
    }
    case "kms:GetKeyRotationStatus":
      return { KeyRotationEnabled: false };
    case "kms:GetKeyPolicy":
      return {
        Policy:
          body.KeyId === "k-open"
            ? OPEN_POLICY("kms:*")
            : JSON.stringify({ Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:root` }, Action: "kms:*", Resource: "*" }] }),
      };
    // An imported certificate on the load balancer, expiring in ten days.
    case "acm:ListCertificates":
      return list("CertificateSummaryList", [
        {
          CertificateArn: ARN("acm", "certificate/c-0mock"),
          DomainName: "legacy.mock-aws.example",
          Type: "IMPORTED",
          Status: "ISSUED",
          InUse: true,
          NotAfter: sec(-10),
        },
      ]);
    // An API key nobody has changed or read for a long time, readable by anyone.
    case "secretsmanager:ListSecrets":
      return list("SecretList", [
        {
          ARN: ARN("secretsmanager", "secret:old-api-key-AbCdEf"),
          Name: "old-api-key",
          CreatedDate: sec(800),
          LastChangedDate: sec(700),
          LastAccessedDate: sec(200),
          RotationEnabled: false,
        },
      ]);
    case "secretsmanager:GetResourcePolicy":
      return { ResourcePolicy: OPEN_POLICY("secretsmanager:GetSecretValue") };
    // "web" is public and runs behind the load balancer; "api" runs a worker inside the network; nothing runs "tools".
    case "ecr:DescribeRepositories":
      return list("repositories", [
        { repositoryName: "web", imageTagMutability: "MUTABLE", imageScanningConfiguration: { scanOnPush: false } },
        { repositoryName: "api", imageTagMutability: "IMMUTABLE", imageScanningConfiguration: { scanOnPush: true } },
        { repositoryName: "tools", imageTagMutability: "IMMUTABLE", imageScanningConfiguration: { scanOnPush: true } },
        ...Array.from({ length: mockAws.registry?.repositories ?? 0 }, (_, n) => ({
          repositoryName: `bulk-${n}`,
          imageTagMutability: "IMMUTABLE",
          imageScanningConfiguration: { scanOnPush: true },
        })),
      ]);
    case "ecr:GetRepositoryPolicy":
      return body.repositoryName === "web" ? { policyText: OPEN_POLICY("ecr:BatchGetImage") } : notFound("RepositoryPolicyNotFoundException");
    case "ecr:GetRegistryScanningConfiguration":
      return { scanningConfiguration: { scanType: "BASIC", rules: [] } };
    case "ecr:DescribeImages": {
      const image = (digest: string, tags: string[], pushed: number, pulled: number | null, index = false) => ({
        imageDigest: digest,
        imageTags: tags,
        imagePushedAt: sec(pushed),
        ...(pulled == null ? {} : { lastRecordedPullTime: sec(pulled) }),
        imageSizeInBytes: 80_000_000,
        imageManifestMediaType: index ? "application/vnd.oci.image.index.v1+json" : "application/vnd.oci.image.manifest.v1+json",
      });
      const bulk = /^bulk-(\d+)$/.exec(String(body.repositoryName));
      if (bulk && work && mockAws.registry) {
        const repo = Number(bulk[1]);
        const total = repo === 0 ? mockAws.registry.images : 1;
        const from = Number(body.nextToken ?? 0);
        const page = Array.from({ length: Math.max(0, Math.min(1000, total - from)) }, (_, i) => {
          const n = from + i;
          return image(`sha256:${repo.toString(16).padStart(8, "0")}${n.toString(16).padStart(56, "0")}`, n % 2 ? [] : [`b${n}`], 30 + (n % 300), null);
        });
        return { imageDetails: page, ...(from + 1000 < total ? { nextToken: String(from + 1000) } : {}) };
      }
      const images: Record<string, unknown[]> = {
        web: [
          // Pushed as an index, as BuildKit does: the arm64 image and its build attestation are listed beside it, untagged.
          image(MOCK_DIGEST.web, ["1.4.2", "latest"], 20, 0, true),
          image(MOCK_DIGEST.webArm, [], 20, 0),
          image(MOCK_DIGEST.webAttestation, [], 20, 0),
          image(MOCK_DIGEST.webOld, ["1.4.1"], 60, mockAws.oldBuildPulled ? 2 : 45),
          // Left behind by a build: untagged and never pulled.
          image(MOCK_DIGEST.webLeftover, [], 90, null),
        ],
        api: [image(MOCK_DIGEST.api, ["2026.11.1"], 6, 0)],
        tools: [image(MOCK_DIGEST.tools, ["latest"], 420, 300)],
      };
      return { imageDetails: work ? (images[String(body.repositoryName)] ?? []) : [] };
    }
    // An index's manifest: which images it lists and for which platform. Never a layer.
    case "ecr:BatchGetImage":
      // The attestation's own manifest names its layers: an SBOM and the provenance statement.
      if ((body.imageIds as { imageDigest: string }[]).some((i) => i.imageDigest === MOCK_DIGEST.webAttestation))
        return {
          images: [
            {
              imageId: { imageDigest: MOCK_DIGEST.webAttestation },
              imageManifestMediaType: "application/vnd.oci.image.manifest.v1+json",
              imageManifest: JSON.stringify(attestationManifest(WEB_STATEMENT, "https://slsa.dev/provenance/v1")),
            },
          ],
        };
      return {
        images: (body.imageIds as { imageDigest: string }[])
          .filter((i) => i.imageDigest === MOCK_DIGEST.web)
          .map((i) => ({
            imageId: i,
            imageManifestMediaType: "application/vnd.oci.image.index.v1+json",
            imageManifest: JSON.stringify({
              schemaVersion: 2,
              mediaType: "application/vnd.oci.image.index.v1+json",
              manifests: [
                { mediaType: "application/vnd.oci.image.manifest.v1+json", digest: MOCK_DIGEST.webArm, platform: { architecture: "arm64", os: "linux" } },
                {
                  mediaType: "application/vnd.oci.image.manifest.v1+json",
                  digest: MOCK_DIGEST.webAttestation,
                  platform: { architecture: "unknown", os: "unknown" },
                  annotations: { "vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": MOCK_DIGEST.webArm },
                },
              ],
            }),
          })),
      };
    // A link to one layer in ECR's own storage, signed in its query. Only the provenance statement's is given here.
    case "ecr:GetDownloadUrlForLayer":
      return body.repositoryName === "web" && body.layerDigest === MOCK_AWS_STATEMENT_LAYER
        ? {
            layerDigest: body.layerDigest,
            downloadUrl: `https://prod-${region}-starport-layer-bucket.s3.${region}.amazonaws.com/mock/${body.layerDigest}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=${LAYER_SIGNATURE}`,
          }
        : notFound("LayersNotFoundException");
    // A registry login, as ECR hands it out: "AWS:<password>" in base64. It is not the access key.
    case "ecr:GetAuthorizationToken":
      return {
        authorizationData: [
          {
            authorizationToken: Buffer.from(`AWS:${MOCK_AWS_REGISTRY_PASSWORD}`).toString("base64"),
            // A login, so it expires on the real clock (./clock.ts), twelve hours from now.
            expiresAt: Math.floor((Date.now() + DAY / 2) / 1000),
            proxyEndpoint: `https://${MOCK_AWS_ACCOUNT}.dkr.ecr.${region}.amazonaws.com`,
          },
        ],
      };
    // The web service runs a privileged container on the host's network, with a GitHub token in its environment, behind
    // the internet-facing load balancer. The worker runs inside the network, pinned to a digest.
    case "ecs:ListClusters":
      return list("clusterArns", [ARN("ecs", "cluster/main")]);
    case "ecs:ListServices":
      return { serviceArns: [ARN("ecs", "service/main/web"), ARN("ecs", "service/main/worker")] };
    case "ecs:DescribeServices":
      return {
        services: [
          {
            serviceName: "web",
            taskDefinition: ARN("ecs", "task-definition/web:7"),
            launchType: "EC2",
            runningCount: 2,
            loadBalancers: [{ targetGroupArn: TG_WEB, containerName: "web", containerPort: 8080 }],
          },
          {
            serviceName: "worker",
            taskDefinition: ARN("ecs", "task-definition/worker:3"),
            launchType: "FARGATE",
            runningCount: 1,
            networkConfiguration: { awsvpcConfiguration: { assignPublicIp: "DISABLED", securityGroups: [SG.db], subnets: [SUBNET.private] } },
          },
        ],
      };
    case "ecs:DescribeTaskDefinition":
      if (String(body.taskDefinition).includes("worker"))
        return {
          taskDefinition: {
            family: "worker",
            revision: 3,
            networkMode: "awsvpc",
            containerDefinitions: [{ name: "worker", image: `${ECR}/api@${MOCK_DIGEST.api}`, environment: [{ name: "QUEUE", value: "orders" }] }],
          },
        };
      return {
        taskDefinition: {
          family: "web",
          revision: 7,
          networkMode: "host",
          taskRoleArn: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:role/web-task`,
          containerDefinitions: [
            {
              name: "web",
              image: mockAws.webImage ?? `${ECR}/web:1.4.2`,
              privileged: true,
              environment: [
                { name: "GITHUB_TOKEN", value: MOCK_AWS_TASK_TOKEN },
                { name: "PORT", value: "8080" },
              ],
            },
            // A sidecar pulled from Docker Hub.
            { name: "logs", image: "mock/log-shipper:2.1" },
          ],
        },
      };
    case "dynamodb:ListTables":
      return list("TableNames", ["orders"]);
    case "dynamodb:DescribeContinuousBackups":
      return { ContinuousBackupsDescription: { PointInTimeRecoveryDescription: { PointInTimeRecoveryStatus: "DISABLED" } } };
    // Customers sign in with a password alone; guests get the administrator role.
    case "cognito-idp:ListUserPools":
      return list("UserPools", [{ Id: `${WORK}_mockpool`, Name: "customers" }]);
    case "cognito-idp:DescribeUserPool":
      return { UserPool: { Id: body.UserPoolId, MfaConfiguration: "OFF" } };
    case "cognito-identity:ListIdentityPools":
      return list("IdentityPools", [{ IdentityPoolId: `${WORK}:mock-pool`, IdentityPoolName: "app" }]);
    case "cognito-identity:DescribeIdentityPool":
      return { IdentityPoolId: body.IdentityPoolId, AllowUnauthenticatedIdentities: true };
    case "cognito-identity:GetIdentityPoolRoles":
      return { Roles: { unauthenticated: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:role/partner-access` } };
    // A web ACL with no rules and no logging, on another load balancer than web-alb.
    case "wafv2:ListWebACLs":
      return body.Scope === "REGIONAL"
        ? list("WebACLs", [{ Name: "empty-acl", Id: "acl-1", ARN: ARN("wafv2", "regional/webacl/empty-acl/acl-1") }])
        : { WebACLs: [] };
    case "wafv2:GetWebACL":
      return { WebACL: { Name: "empty-acl", Rules: [] } };
    case "wafv2:GetLoggingConfiguration":
      return notFound("WAFNonexistentItemException");
    case "wafv2:ListResourcesForWebACL":
      return { ResourceArns: [ARN("elasticloadbalancing", "loadbalancer/app/admin-alb/0002")] };
    case "ssm:ListDocuments":
      return list("DocumentIdentifiers", [{ Name: "bootstrap-hosts", Owner: MOCK_AWS_ACCOUNT }]);
    case "ssm:DescribeDocumentPermission":
      return { AccountIds: ["all"] };
    // Both instances are managed: web-1 runs Ubuntu, worker-1 Amazon Linux 2023.
    case "ssm:DescribeInstanceInformation":
      return list("InstanceInformationList", [
        { InstanceId: WEB, PingStatus: "Online", PlatformType: "Linux", PlatformName: "Ubuntu", PlatformVersion: "22.04", ResourceType: "EC2Instance" },
        {
          InstanceId: WORKER,
          PingStatus: "Online",
          PlatformType: "Linux",
          PlatformName: "Amazon Linux",
          PlatformVersion: "2023",
          ResourceType: "EC2Instance",
        },
      ]);
    case "ssm:ListInventoryEntries": {
      const entries = work ? (INVENTORY[String(body.InstanceId)] ?? []) : [];
      const from = Number(body.NextToken ?? 0);
      const size = Number(body.MaxResults ?? 50);
      const next = from + size < entries.length ? String(from + size) : undefined;
      return {
        InstanceId: body.InstanceId,
        TypeName: "AWS:Application",
        ...(entries.length ? { CaptureTime: INVENTORY_CAPTURED, SchemaVersion: "1.1" } : {}),
        Entries: entries.slice(from, from + size),
        ...(next ? { NextToken: next } : {}),
      };
    }
    // A public build whose source URL carries a password.
    case "codebuild:ListProjects":
      return list("projects", ["site-build"]);
    case "codebuild:BatchGetProjects":
      return {
        projects: [
          {
            name: "site-build",
            projectVisibility: "PUBLIC_READ",
            source: { type: "GIT", location: `https://deploy:${MOCK_AWS_BUILD_PASSWORD}@git.mock.example/site.git` },
            environment: { environmentVariables: [{ name: "NODE_ENV", value: "production", type: "PLAINTEXT" }] },
          },
        ],
      };
    // Parameter Store: one parameter named like a secret kept as plain text, one kept as a SecureString, one that isn't a secret.
    // Only names and types: DescribeParameters never returns a value, and the mock answers no GetParameter.
    case "ssm:DescribeParameters":
      return list("Parameters", [
        { Name: "/billing/prod/db-password", Type: "String", Version: 3 },
        { Name: "/billing/prod/api-token", Type: "SecureString", KeyId: "alias/aws/ssm", Version: 1 },
        { Name: "/billing/prod/log-level", Type: "String", Version: 1 },
      ]);
    // A state machine whose HTTP task carries a bearer token, and one that reads its key from Secrets Manager at run time.
    case "states:ListStateMachines":
      return list("stateMachines", [
        { name: "order-flow", stateMachineArn: ARN("states", "stateMachine:order-flow"), type: "STANDARD" },
        { name: "cleanup-flow", stateMachineArn: ARN("states", "stateMachine:cleanup-flow"), type: "STANDARD" },
      ]);
    case "states:DescribeStateMachine": {
      const order = String(body.stateMachineArn ?? "").endsWith(":order-flow");
      const definition = order
        ? {
            StartAt: "Notify",
            States: {
              Notify: {
                Type: "Task",
                Resource: "arn:aws:states:::http:invoke",
                Parameters: {
                  ApiEndpoint: "https://hooks.mock.example/orders",
                  Method: "POST",
                  Headers: { Authorization: `Bearer ${MOCK_AWS_STATES_BEARER}` },
                },
                End: true,
              },
            },
          }
        : {
            StartAt: "Key",
            States: {
              Key: {
                Type: "Task",
                Resource: "arn:aws:states:::aws-sdk:secretsmanager:getSecretValue",
                Parameters: { SecretId: "cleanup/api-key", "ApiKey.$": "$.input.key" },
                End: true,
              },
            },
          };
      return { name: order ? "order-flow" : "cleanup-flow", stateMachineArn: body.stateMachineArn, definition: JSON.stringify(definition) };
    }
    // A Glue job with a database password in its arguments, and one that names the secret it reads.
    case "glue:GetJobs":
      return list("Jobs", [
        {
          Name: "etl-orders",
          DefaultArguments: { "--job-language": "python", "--db-password": MOCK_AWS_GLUE_PASSWORD },
          NonOverridableArguments: { "--source-url": `postgres://etl:${MOCK_AWS_GLUE_PASSWORD}@db.mock.example/orders` },
        },
        { Name: "etl-clean", DefaultArguments: { "--job-language": "python", "--secret-id": "billing/db" } },
      ]);
    // An App Runner service with a password in a variable and a token on its start command, and one with neither.
    case "apprunner:ListServices":
      return list("ServiceSummaryList", [
        { ServiceName: "billing-api", ServiceArn: ARN("apprunner", "service/billing-api/0mock0000000001") },
        { ServiceName: "status-page", ServiceArn: ARN("apprunner", "service/status-page/0mock0000000002") },
      ]);
    case "apprunner:DescribeService": {
      const billing = String(body.ServiceArn ?? "").includes("/billing-api/");
      return {
        Service: {
          ServiceName: billing ? "billing-api" : "status-page",
          ServiceArn: body.ServiceArn,
          SourceConfiguration: {
            ImageRepository: {
              ImageIdentifier: `${MOCK_AWS_ACCOUNT}.dkr.ecr.${WORK}.amazonaws.com/web:latest`,
              ImageConfiguration: billing
                ? {
                    Port: "8080",
                    RuntimeEnvironmentVariables: {
                      NODE_ENV: "production",
                      DATABASE_URL: `postgres://app:${MOCK_AWS_APPRUNNER_PASSWORD}@db.mock.example/billing`,
                    },
                    RuntimeEnvironmentSecrets: { API_KEY: ARN("secretsmanager", "secret:billing/api-key") },
                    StartCommand: `node server.js --token ${MOCK_AWS_APPRUNNER_COMMAND_TOKEN}`,
                  }
                : { Port: "8080", RuntimeEnvironmentVariables: { PORT: "8080" } },
            },
          },
        },
      };
    }
    case "events:ListEventBuses":
      return { EventBuses: [{ Name: "default", Policy: work ? OPEN_POLICY("events:PutEvents") : undefined }] };
    case "sagemaker:ListNotebookInstances":
      return list("NotebookInstances", [{ NotebookInstanceName: "research" }]);
    case "sagemaker:DescribeNotebookInstance":
      return { NotebookInstanceName: "research", DirectInternetAccess: "Enabled" };
    case "sqs:ListQueues":
      return work ? { QueueUrls: [`https://sqs.${WORK}.amazonaws.com/${MOCK_AWS_ACCOUNT}/jobs`] } : {};
    case "sqs:GetQueueAttributes":
      return {
        Attributes: {
          Policy: JSON.stringify({
            Statement: [
              { Effect: "Allow", Principal: "*", Action: "sqs:SendMessage", Resource: "*", Condition: { Bool: { "aws:SecureTransport": "true" } } },
              { Effect: "Allow", Principal: "*", Action: "sqs:*", Resource: "*", Condition: { ArnEquals: { "aws:SourceArn": ARN("sns", "alerts") } } },
            ],
          }),
        },
      };
  }
  return undefined;
}

/**
 * EKS: the cluster "prod" in eu-west-1, which Keelson can read inside (dev/mock/kubernetes.ts); "legacy" in us-east-1,
 * empty and still authenticating through the aws-auth ConfigMap; and with mockKube.privateCluster "internal" there
 * too, whose endpoint is private. null: not found.
 */
function eks(path: string, region: string): unknown {
  const prod = region === WORK;
  const clusters = prod ? [MOCK_EKS.prod] : region === MOCK_EKS.legacy.region ? [MOCK_EKS.legacy, ...(mockKube.privateCluster ? [MOCK_EKS.internal] : [])] : [];
  if (path === "/clusters") return { clusters: clusters.map((c) => c.name) };
  if (path === "/cluster-versions")
    return {
      clusterVersions: [
        { clusterVersion: "1.29", versionStatus: "EXTENDED_SUPPORT" },
        { clusterVersion: "1.33", versionStatus: "STANDARD_SUPPORT" },
      ],
    };
  const here = clusters.find((c) => path === `/clusters/${c.name}` || path.startsWith(`/clusters/${c.name}/`));
  if (!here) return null;
  const rest = path.slice(`/clusters/${here.name}`.length);
  const open = here !== MOCK_EKS.internal;
  if (rest === "")
    return {
      cluster: {
        name: here.name,
        status: "ACTIVE",
        version: prod ? "1.29" : "1.33",
        endpoint: `https://${here.host}`,
        certificateAuthority: { data: MOCK_EKS_CA_DATA },
        accessConfig: { authenticationMode: prod ? "API_AND_CONFIG_MAP" : "CONFIG_MAP" },
        resourcesVpcConfig: prod
          ? { endpointPublicAccess: true, endpointPrivateAccess: false, publicAccessCidrs: ["0.0.0.0/0"] }
          : open
            ? { endpointPublicAccess: true, endpointPrivateAccess: true, publicAccessCidrs: ["203.0.113.0/24"] }
            : { endpointPublicAccess: false, endpointPrivateAccess: true },
        logging: {
          clusterLogging: prod
            ? [
                { types: ["api"], enabled: true },
                { types: ["audit", "authenticator"], enabled: false },
              ]
            : [{ types: ["api", "audit", "authenticator"], enabled: true }],
        },
      },
    };
  const admins = `arn:aws:iam::${MOCK_AWS_ACCOUNT}:role/platform-admins`;
  const nodes = `arn:aws:iam::${MOCK_AWS_ACCOUNT}:role/eks-node-role`;
  if (rest === "/access-entries") return prod ? { accessEntries: [admins, nodes] } : null;
  if (rest === `/access-entries/${admins}`) return { accessEntry: { principalArn: admins, type: "STANDARD", kubernetesGroups: [] } };
  if (rest === `/access-entries/${nodes}`) return { accessEntry: { principalArn: nodes, type: "EC2_LINUX", kubernetesGroups: ["system:nodes"] } };
  if (rest === `/access-entries/${admins}/access-policies`)
    return {
      associatedAccessPolicies: [
        { policyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", accessScope: { type: "cluster", namespaces: [] } },
      ],
    };
  if (rest === `/access-entries/${nodes}/access-policies`) return { associatedAccessPolicies: [] };
  if (rest === "/pod-identity-associations")
    return { associations: prod ? [{ associationId: "a-0mock0000000001", namespace: "monitoring", serviceAccount: "node-agent" }] : [] };
  if (rest === "/pod-identity-associations/a-0mock0000000001")
    return { association: { namespace: "monitoring", serviceAccount: "node-agent", roleArn: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:role/app-server` } };
  return null;
}

/** Who signed a presigned request (EKS's token): the mock key's user, or a session the mock handed out. */
const keyLookup: KeyLookup = (keyId) => {
  if (keyId === MOCK_AWS_KEY_ID)
    return { secret: MOCK_AWS_TOKEN.slice(MOCK_AWS_TOKEN.indexOf(":") + 1), token: null, arn: `arn:aws:iam::${MOCK_AWS_ACCOUNT}:user/keelson` };
  const s = sessionOf(keyId);
  return s?.secret ? { secret: s.secret, token: s.token, arn: s.arn } : null;
};

/** REST-JSON services read with GET: EKS, OpenSearch, MQ, MSK, EFS. undefined: not one of them; null: not found. */
function restJson(service: string, path: string, region: string): unknown {
  const work = region === WORK;
  if (service === "eks") return eks(decodeURIComponent(path), region);
  if (service === "es") {
    if (path === "/2021-01-01/domain") return { DomainNames: work ? [{ DomainName: "logs" }] : [] };
    if (path === "/2021-01-01/opensearch/domain/logs")
      return {
        DomainStatus: {
          DomainName: "logs",
          AccessPolicies: OPEN_POLICY("es:*"),
          EncryptionAtRestOptions: { Enabled: false },
          NodeToNodeEncryptionOptions: { Enabled: false },
          DomainEndpointOptions: { EnforceHTTPS: false, TLSSecurityPolicy: "Policy-Min-TLS-1-0-2019-07" },
          AdvancedSecurityOptions: { Enabled: false },
        },
      };
    return null;
  }
  if (service === "mq") {
    if (path === "/v1/brokers") return { brokerSummaries: work ? [{ brokerId: "b-mock", brokerName: "events", engineType: "RABBITMQ" }] : [] };
    if (path === "/v1/brokers/b-mock") return { brokerName: "events", engineType: "RABBITMQ", publiclyAccessible: true };
    return null;
  }
  if (service === "kafka" && path === "/api/v2/clusters")
    return {
      clusterInfoList: work
        ? [
            {
              clusterName: "stream",
              clusterType: "PROVISIONED",
              provisioned: {
                brokerNodeGroupInfo: { connectivityInfo: { publicAccess: { type: "SERVICE_PROVIDED_EIPS" } } },
                clientAuthentication: { unauthenticated: { enabled: true } },
                encryptionInfo: { encryptionInTransit: { clientBroker: "TLS_PLAINTEXT" } },
              },
            },
          ]
        : [],
    };
  // Amplify: an app with a live Stripe key in its variables and basic auth on (whose credentials the scanner never reads), a
  // branch with a token, and an app with neither.
  if (service === "amplify") {
    if (path === "/apps")
      return {
        apps: work
          ? [
              {
                appId: "d0mockapp0001",
                name: "storefront",
                environmentVariables: { NEXT_PUBLIC_SITE: "https://shop.mock.example", STRIPE_SECRET_KEY: MOCK_AWS_AMPLIFY_KEY },
                enableBasicAuth: true,
                basicAuthCredentials: Buffer.from(`preview:${MOCK_AWS_AMPLIFY_BASIC_AUTH}`).toString("base64"),
              },
              { appId: "d0mockapp0002", name: "docs", environmentVariables: { NODE_ENV: "production" }, enableBasicAuth: false },
            ]
          : [],
      };
    if (path === "/apps/d0mockapp0001/branches")
      return {
        branches: [
          { branchName: "main", environmentVariables: { API_TOKEN: MOCK_AWS_AMPLIFY_BRANCH_TOKEN } },
          {
            branchName: "preview",
            environmentVariables: {},
            enableBasicAuth: true,
            basicAuthCredentials: Buffer.from(`preview:${MOCK_AWS_AMPLIFY_BASIC_AUTH}`).toString("base64"),
          },
        ],
      };
    if (path === "/apps/d0mockapp0002/branches") return { branches: [{ branchName: "main", environmentVariables: {} }] };
    return null;
  }
  if (service === "elasticfilesystem" && path === "/2015-02-01/file-systems")
    return { FileSystems: work ? [{ FileSystemId: "fs-0mock0001", Name: "shared", Encrypted: false, LifeCycleState: "available" }] : [] };
  return undefined;
}

/** The billing-api stack's template: a database password written in, and another resolved from Secrets Manager. */
const BILLING_TEMPLATE = [
  "Resources:",
  "  Database:",
  "    Type: AWS::RDS::DBInstance",
  "    Properties:",
  "      MasterUsername: billing",
  `      MasterUserPassword: ${MOCK_AWS_TEMPLATE_PASSWORD}`,
  "  Replica:",
  "    Type: AWS::RDS::DBInstance",
  "    Properties:",
  "      MasterUserPassword: '{{resolve:secretsmanager:billing/db:SecretString:password}}'",
].join("\n");
const NETWORK_TEMPLATE = ["Parameters:", "  DbPassword:", "    Type: String", "    NoEcho: true", "Resources:", "  Vpc:", "    Type: AWS::EC2::VPC"].join("\n");
const option = (namespace: string, name: string, value: string) => x("member", x("Namespace", namespace), x("OptionName", name), x("Value", value));
const BEANSTALK_OPTIONS_FOR = (env: string) =>
  env === "billing-web"
    ? [
        option("aws:elasticbeanstalk:application:environment", "NODE_ENV", "production"),
        option("aws:elasticbeanstalk:application:environment", "GITHUB_TOKEN", MOCK_AWS_BEANSTALK_TOKEN),
        option("aws:rds:dbinstance", "DBPassword", MOCK_AWS_BEANSTALK_DB_PASSWORD),
        option("aws:autoscaling:launchconfiguration", "InstanceType", "t3.small"),
      ]
    : [
        option("aws:elasticbeanstalk:application:environment", "NODE_ENV", "production"),
        option("aws:elasticbeanstalk:application:environment", "DB_SECRET_ARN", ARN("secretsmanager", "secret:billing/db")),
      ];

/** Batch: a job definition whose newest revision carries a Slack token and an older one a password, and one with neither. */
const BATCH_JOBS = [
  {
    jobDefinitionName: "nightly-report",
    jobDefinitionArn: ARN("batch", "job-definition/nightly-report:2"),
    revision: 2,
    status: "ACTIVE",
    type: "container",
    containerProperties: { image: "busybox", environment: [{ name: "SLACK_TOKEN", value: MOCK_AWS_BATCH_TOKEN }] },
  },
  {
    jobDefinitionName: "nightly-report",
    jobDefinitionArn: ARN("batch", "job-definition/nightly-report:1"),
    revision: 1,
    status: "ACTIVE",
    type: "container",
    containerProperties: { image: "busybox", environment: [{ name: "REPORT_PASSWORD", value: MOCK_AWS_BATCH_PASSWORD }] },
  },
  {
    jobDefinitionName: "cleanup",
    jobDefinitionArn: ARN("batch", "job-definition/cleanup:1"),
    revision: 1,
    status: "ACTIVE",
    type: "container",
    containerProperties: { image: "busybox", environment: [{ name: "LOG_LEVEL", value: "info" }] },
  },
];

/** CloudFormation and Elastic Beanstalk, whose answers depend on the stack or environment asked about. */
function storedMock(service: string, action: string, q: URLSearchParams, region: string): string | null {
  const work = region === WORK;
  switch (`${service}:${action}`) {
    // A stack with a live Stripe key in a parameter and a password in its template, and one that keeps its password NoEcho and
    // resolves it from Secrets Manager.
    case "cloudformation:DescribeStacks":
      return x(
        "Stacks",
        work
          ? x(
              "member",
              x("StackName", "billing-api"),
              x("StackId", ARN("cloudformation", "stack/billing-api/0mock-0000-0001")),
              x("StackStatus", "UPDATE_COMPLETE"),
              x(
                "Parameters",
                x("member", x("ParameterKey", "Environment"), x("ParameterValue", "production")),
                x("member", x("ParameterKey", "StripeKey"), x("ParameterValue", MOCK_AWS_STACK_KEY)),
                x("member", x("ParameterKey", "DbPassword"), x("ParameterValue", "****")),
              ),
              x("Outputs", x("member", x("OutputKey", "ApiUrl"), x("OutputValue", "https://api.mock.example"))),
            ) +
              x(
                "member",
                x("StackName", "network"),
                x("StackId", ARN("cloudformation", "stack/network/0mock-0000-0002")),
                x("StackStatus", "CREATE_COMPLETE"),
                x(
                  "Parameters",
                  x("member", x("ParameterKey", "VpcCidr"), x("ParameterValue", "10.0.0.0/16")),
                  x("member", x("ParameterKey", "DbPassword"), x("ParameterValue", "****")),
                ),
              )
          : "",
      );
    case "cloudformation:GetTemplate":
      return x("TemplateBody", String(q.get("StackName")).includes("/billing-api/") ? BILLING_TEMPLATE : NETWORK_TEMPLATE);
    // An environment with a GitHub token in its properties and the database password Elastic Beanstalk keeps, and one with
    // neither.
    case "elasticbeanstalk:DescribeEnvironments":
      return x(
        "Environments",
        work
          ? x("member", x("EnvironmentName", "billing-web"), x("EnvironmentId", "e-mock000001"), x("ApplicationName", "billing"), x("Status", "Ready")) +
              x("member", x("EnvironmentName", "billing-worker"), x("EnvironmentId", "e-mock000002"), x("ApplicationName", "billing"), x("Status", "Ready")) +
              x("member", x("EnvironmentName", "billing-old"), x("EnvironmentId", "e-mock000003"), x("ApplicationName", "billing"), x("Status", "Terminated"))
          : "",
      );
    case "elasticbeanstalk:DescribeConfigurationSettings":
      return x("ConfigurationSettings", x("member", x("OptionSettings", ...BEANSTALK_OPTIONS_FOR(q.get("EnvironmentName") ?? ""))));
  }
  return null;
}

/** Query services beyond the core ones: ElastiCache, Redshift, SNS. The result element's content, or null. */
function queryMock(service: string, action: string, region: string): string | null {
  const work = region === WORK;
  switch (`${service}:${action}`) {
    case "elasticache:DescribeReplicationGroups":
      return x(
        "ReplicationGroups",
        work
          ? x(
              "ReplicationGroup",
              x("ReplicationGroupId", "sessions"),
              x("Engine", "redis"),
              x("TransitEncryptionEnabled", false),
              x("AtRestEncryptionEnabled", false),
            )
          : "",
      );
    case "elasticache:DescribeCacheClusters":
      return x("CacheClusters", "");
    // A public warehouse in the group that lets anyone in on every port.
    case "redshift:DescribeClusters":
      return x(
        "Clusters",
        work
          ? x(
              "Cluster",
              x("ClusterIdentifier", "analytics"),
              x("PubliclyAccessible", true),
              x("Encrypted", false),
              x("Endpoint", x("Address", `analytics.mock.${WORK}.redshift.amazonaws.com`), x("Port", 5439)),
              x("VpcSecurityGroups", x("VpcSecurityGroup", x("VpcSecurityGroupId", SG.legacy), x("Status", "active"))),
            )
          : "",
      );
    case "sns:ListTopics":
      return x("Topics", work ? x("member", x("TopicArn", ARN("sns", "alerts"))) : "");
    case "sns:GetTopicAttributes":
      return x("Attributes", x("entry", x("key", "Policy"), x("value", OPEN_POLICY("sns:Publish"))));
    // A webhook subscription over plain HTTP, with a secret in its query string.
    case "sns:ListSubscriptions":
      return x(
        "Subscriptions",
        work
          ? x("member", x("Protocol", "http"), x("Endpoint", `http://hooks.mock.example/sns?token=${MOCK_AWS_SNS_SECRET}`), x("TopicArn", ARN("sns", "alerts")))
          : "",
      );
  }
  return null;
}

/** RDS actions beyond listing instances: a public manual snapshot, and a parameter group that doesn't require TLS. */
function rdsMock(action: string, q: URLSearchParams, region: string): string | null {
  const work = region === WORK;
  switch (action) {
    case "DescribeDBSnapshots":
      return x("DBSnapshots", work ? x("DBSnapshot", x("DBSnapshotIdentifier", "orders-before-migration")) : "");
    case "DescribeDBSnapshotAttributes":
      return x(
        "DBSnapshotAttributesResult",
        x("DBSnapshotIdentifier", q.get("DBSnapshotIdentifier") ?? ""),
        x("DBSnapshotAttributes", x("DBSnapshotAttribute", x("AttributeName", "restore"), x("AttributeValues", x("AttributeValue", "all")))),
      );
    case "DescribeDBClusterSnapshots":
      return x("DBClusterSnapshots", "");
    case "DescribeDBClusters":
      return x("DBClusters", "");
    case "DescribeDBParameters":
      return x(
        "Parameters",
        x("Parameter", x("ParameterName", "rds.force_ssl"), x("ParameterValue", 0)),
        x("Parameter", x("ParameterName", "max_connections")),
      );
  }
  return null;
}

export function installMockAws(o: MockOptions = {}): () => void {
  const real = globalThis.fetch;
  const restoreTrivy = installMockTrivy(o.trivy);
  // Grype matches the packages of instances Inspector doesn't scan.
  const restoreAnchore = installMockAnchore(o.anchore);
  const restoreKube = installMockKubernetes(keyLookup);
  const regions = ["us-east-1", WORK, ...(o.quietRegions ?? []), ...(o.refuseRegions ?? [])];
  // CloudTrail's event history allows two lookups a second; the mock has no limit, so scans don't wait.
  const pacing = lookupPacing.ms;
  lookupPacing.ms = 0;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    // The metadata services of the machine Keelson runs on, when the mock says it runs on a cloud.
    const local = await machine(url, init);
    if (local) return local;
    const doh = mockDoh(url, DOH);
    if (doh) return doh;
    if (!url.hostname.endsWith(".amazonaws.com")) return real(input as string, init);
    // A cluster's Kubernetes API, reached here when a mock network sends it on with fetch.
    if (url.hostname.endsWith(".eks.amazonaws.com")) {
      const answer = kubeAnswer(url, init, keyLookup);
      if (answer) return answer;
    }
    o.onRequest?.(url, init);
    const xml = (body: string, status = 200) => new Response(`<?xml version="1.0"?>${body}`, { status, headers: { "content-type": "text/xml" } });
    const fail = (status: number, code: string, message: string) => xml(x("ErrorResponse", x("Error", x("Code", code), x("Message", message))), status);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const missing = () => fail(404, "NoSuchEntity", "Not found");

    // AWS's published address ranges: a public file, read without a credential.
    if (url.hostname === "ip-ranges.amazonaws.com") return json(mockAwsRanges());
    const auth = String(new Headers(init?.headers).get("authorization") ?? "");
    const method = init?.method || "GET";
    // ECR's layer storage, by the link ECR signed: the signature is in the address, and S3 refuses a request that also
    // carries an Authorization header.
    if (LAYER_HOST.test(url.hostname)) {
      if (method !== "GET" || auth) return fail(400, "InvalidArgument", "Only one auth mechanism allowed");
      if (url.searchParams.get("X-Amz-Signature") !== LAYER_SIGNATURE || url.pathname !== `/mock/${MOCK_AWS_STATEMENT_LAYER}`)
        return fail(403, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided.");
      return new Response(WEB_STATEMENT, { headers: { "content-type": "application/octet-stream" } });
    }
    // A certificate's session (IAM Roles Anywhere) and a web identity's (STS) are asked for without an access key.
    if (url.hostname.startsWith("rolesanywhere.")) return createSession(url, init);
    if (url.hostname.startsWith("sts.") && method === "POST")
      return stsWebIdentity(String(init?.body ?? "")) ?? fail(400, "InvalidAction", "Not a mocked STS call");
    const caller = callerOf(auth, new Headers(init?.headers).get("x-amz-security-token"), MOCK_AWS_KEY_ID);
    if (!caller) return fail(403, "InvalidClientTokenId", "The security token included in the request is invalid.");
    // api.ecr.<region> and api.sagemaker.<region> put "api." first.
    const [service, second] = url.hostname.replace(/^api\./, "").split(".");
    const region = /^[a-z]{2}-[a-z]+-\d$/.test(second) ? second : "us-east-1";
    const q = url.searchParams;
    const action = q.get("Action") ?? "";
    if (o.deny?.some((re) => re.test(`${url.hostname}${url.pathname}${url.search}`)) || o.refuseRegions?.includes(region))
      return fail(403, "UnauthorizedOperation", "You are not authorized to perform this operation.");

    if (service === "sts") return sts(q, caller);
    if (service === "organizations")
      return organizations(caller, String(new Headers(init?.headers).get("x-amz-target") ?? ""), JSON.parse(String(init?.body ?? "{}") || "{}"));
    if (service === "iam") {
      const body = action === "GetRole" ? getRole(q) : iam[action]?.(q);
      return body ? xml(x(`${action}Response`, body)) : missing();
    }
    if (service === "ec2") {
      if (action === "DescribeRegions") return xml(x("DescribeRegionsResponse", x("regionInfo", ...regions.map((r) => x("item", x("regionName", r))))));
      if (action === "DescribeInstanceAttribute")
        return xml(
          x(
            "DescribeInstanceAttributeResponse",
            x("instanceId", q.get("InstanceId") ?? ""),
            x("userData", q.get("InstanceId") === WEB ? x("value", USER_DATA) : ""),
          ),
        );
      const body = ec2[action]?.(region);
      return body ? xml(x(`${action}Response`, body)) : missing();
    }
    // GuardDuty and IAM Access Analyzer are REST-JSON: lists are GETs, their findings POSTs named by their paths.
    if (service === "guardduty" || service === "access-analyzer") {
      const body = method === "POST" ? JSON.parse(String(init?.body ?? "{}") || "{}") : null;
      const answer =
        service === "guardduty" ? guardduty(method, url.pathname, region, body) : accessAnalyzer(method, url.pathname, region, body, caller.account);
      return answer === undefined ? json({ message: `No mock for ${method} ${url.pathname}` }, 404) : json(answer);
    }
    // Bedrock's REST-JSON APIs: agents' lists are POSTs, everything else a GET.
    if (service === "bedrock" || service === "bedrock-agent") {
      const answer = bedrock(service, method, url.pathname, region);
      return answer === undefined ? json({ message: `No mock for ${method} ${url.pathname}` }, 404) : json(answer);
    }
    // Account Management: this account has no security contact, unless the mock is told it has.
    if (service === "account") {
      if (method !== "POST" || url.pathname !== "/getAlternateContact") return json({ message: `No mock for ${method} ${url.pathname}` }, 404);
      if (o.securityContact) return json({ AlternateContact: { ...MOCK_AWS_CONTACT, AlternateContactType: "SECURITY" } });
      return new Response(JSON.stringify({ message: "No contact of the inputted alternate contact type found." }), {
        status: 404,
        headers: { "content-type": "application/json", "x-amzn-errortype": "ResourceNotFoundException" },
      });
    }
    // Amazon Inspector's REST-JSON API: every read is a POST, named by its path.
    if (service === "inspector2") {
      const answer = method === "POST" ? inspector(url.pathname, region) : undefined;
      return answer === undefined ? json({ message: `No mock for ${method} ${url.pathname}` }, 404) : json(answer);
    }
    // AWS Batch's REST-JSON API: DescribeJobDefinitions is a POST to its own path.
    if (service === "batch") {
      if (method !== "POST" || url.pathname !== "/v1/describejobdefinitions") return json({ message: `No mock for ${method} ${url.pathname}` }, 404);
      return json({ jobDefinitions: region === WORK ? BATCH_JOBS : [] });
    }
    // Read actions of POST-only APIs: the action is in X-Amz-Target and its parameters in the body.
    const target = String(new Headers(init?.headers).get("x-amz-target") ?? "");
    if (method === "POST") {
      if (o.denyActions?.includes(target.split(".").pop() ?? ""))
        return json({ __type: "AccessDeniedException", message: `User is not authorized to perform: ${service}:${target.split(".").pop()}` }, 400);
      const answer = rpc(service, target.split(".").pop() ?? "", JSON.parse(String(init?.body ?? "{}")), region);
      if (answer === undefined) return json({ __type: "UnknownOperationException", message: `No mock for ${service} ${target}` }, 400);
      if (answer instanceof Response) return answer;
      return json(answer);
    }
    // Amazon MQ refuses a page size outside 5 to 100 (ListBrokers in its API reference), as a malformed request.
    const mqPage = service === "mq" ? url.searchParams.get("maxResults") : null;
    if (mqPage !== null && !(Number(mqPage) >= 5 && Number(mqPage) <= 100))
      return json({ __type: "BadRequestException", message: "maxResults must be an integer from 5 to 100" }, 400);
    const rest = restJson(service, url.pathname, region);
    if (rest !== undefined) return rest === null ? json({ message: "Not found" }, 404) : json(rest);
    if (service === "cloudformation" || service === "elasticbeanstalk") {
      const body = storedMock(service, action, q, region);
      return body ? xml(x(`${action}Response`, x(`${action}Result`, body))) : missing();
    }
    if (service === "elasticache" || service === "redshift" || service === "sns") {
      const body = queryMock(service, action, region);
      return body ? xml(x(`${action}Response`, x(`${action}Result`, body))) : missing();
    }
    if (service === "rds" && action !== "DescribeDBInstances") {
      const body = rdsMock(action, q, region);
      return body ? xml(x(`${action}Response`, x(`${action}Result`, body))) : missing();
    }
    if (service === "rds")
      return xml(
        x(
          "DescribeDBInstancesResponse",
          x(
            "DescribeDBInstancesResult",
            x(
              "DBInstances",
              region === WORK
                ? x(
                    "DBInstance",
                    x("DBInstanceIdentifier", "orders-db"),
                    x("Engine", "postgres"),
                    x("PubliclyAccessible", true),
                    x("StorageEncrypted", false),
                    x("BackupRetentionPeriod", 0),
                    x("MultiAZ", false),
                    x("AvailabilityZone", `${WORK}a`),
                    x(
                      "DBSubnetGroup",
                      x("VpcId", VPC),
                      x("Subnets", x("Subnet", x("SubnetIdentifier", SUBNET.public)), x("Subnet", x("SubnetIdentifier", SUBNET.public2))),
                    ),
                    x("VpcSecurityGroups", x("VpcSecurityGroupMembership", x("VpcSecurityGroupId", SG.db))),
                    x("Endpoint", x("Port", 5432)),
                    x("DBParameterGroups", x("DBParameterGroup", x("DBParameterGroupName", "orders-pg"))),
                  )
                : "",
            ),
          ),
        ),
      );
    if (service === "elasticloadbalancing") {
      // The older API version lists classic load balancers: one, which a Route 53 record still uses.
      if (q.get("Version") === "2012-06-01") {
        if (action === "DescribeLoadBalancerAttributes")
          return xml(x("DescribeLoadBalancerAttributesResponse", x("LoadBalancerAttributes", x("AccessLog", x("Enabled", true)))));
        const classic = x(
          "member",
          x("LoadBalancerName", "legacy-elb"),
          x("DNSName", CLASSIC_DNS),
          x("Scheme", "internal"),
          x("VPCId", VPC),
          x("SecurityGroups", x("member", SG.web)),
          x("ListenerDescriptions", x("member", x("Listener", x("Protocol", "TCP"), x("LoadBalancerPort", 8443), x("InstancePort", 8443)))),
          x("Instances", x("member", x("InstanceId", "i-0worker0000000001"))),
        );
        return xml(x("DescribeLoadBalancersResponse", x("LoadBalancerDescriptions", region === WORK ? classic : "")));
      }
      if (action === "DescribeLoadBalancerAttributes")
        return xml(
          x(
            "DescribeLoadBalancerAttributesResponse",
            x(
              "Attributes",
              x("member", x("Key", "access_logs.s3.enabled"), x("Value", false)),
              x("member", x("Key", "routing.http.desync_mitigation_mode"), x("Value", "monitor")),
            ),
          ),
        );
      if (action === "DescribeListeners")
        return xml(x("DescribeListenersResponse", x("Listeners", listener(80, "HTTP"), listener(443, "HTTPS", x("SslPolicy", "ELBSecurityPolicy-2016-08")))));
      if (action === "DescribeRules") return xml(x("DescribeRulesResponse", rules(q.get("ListenerArn") ?? "")));
      if (action === "DescribeTargetGroups") return xml(x("DescribeTargetGroupsResponse", region === WORK ? targetGroups() : x("TargetGroups", "")));
      if (action === "DescribeTargetHealth") return xml(x("DescribeTargetHealthResponse", targetHealth(q.get("TargetGroupArn") ?? "")));
      const lb = x(
        "member",
        x("LoadBalancerArn", ELB_ARN),
        x("LoadBalancerName", "web-alb"),
        x("DNSName", ELB_DNS),
        x("Scheme", "internet-facing"),
        x("Type", "application"),
        x("VpcId", VPC),
        x(
          "AvailabilityZones",
          x("member", x("ZoneName", `${WORK}a`), x("SubnetId", SUBNET.public)),
          x("member", x("ZoneName", `${WORK}b`), x("SubnetId", SUBNET.public2)),
        ),
        x("SecurityGroups", x("member", SG.web)),
      );
      return xml(x("DescribeLoadBalancersResponse", x("LoadBalancers", region === WORK ? lb : "")));
    }
    if (service === "apigateway") {
      const body = apigateway(url.pathname, region);
      return body ? json(body) : json({ message: "Not found" }, 404);
    }
    if (service === "lambda") {
      const body = lambda(url.pathname, region);
      return body ? json(body) : json({ Message: "Not found" }, 404);
    }
    if (service === "cloudfront") return xml(cloudfront());
    if (service === "route53") {
      const body = route53(url.pathname);
      return body ? xml(body) : missing();
    }
    // S3's account-level API is addressed as <account>.s3-control.<region>; this account never set its block.
    if (second === "s3-control") return fail(404, "NoSuchPublicAccessBlockConfiguration", "The public access block configuration was not found");
    if (service === "s3") {
      if (q.has("policy")) {
        const policy = BUCKETS[url.pathname.slice(1)]?.policy;
        return policy ? json(policy) : fail(404, "NoSuchBucketPolicy", "The bucket policy does not exist");
      }
      const body = s3(url.pathname, q);
      if (body === NO_BUCKET) return fail(404, "NoSuchBucket", "The specified bucket does not exist");
      return body ? xml(body) : fail(404, "NoSuchConfiguration", "Not found");
    }
    return fail(404, "UnknownOperation", `No mock for ${url.hostname}${url.pathname}`);
  }) as typeof fetch;
  return () => {
    globalThis.fetch = real;
    lookupPacing.ms = pacing;
    restoreTrivy();
    restoreAnchore();
    restoreKube();
  };
}
