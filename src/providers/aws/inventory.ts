// One AWS scan's reads: who the access key is, IAM (the root user, the password
// policy, users with their keys and MFA, roles and policies, server certificates),
// S3, every enabled region (security groups, instances, EBS, VPCs, databases, load
// balancers, functions, GuardDuty, and the services in services.ts), CloudFront
// and Route 53.
//
// Secrets never enter the inventory: policy documents are reduced to what they
// allow, Lambda's environment variables are scanned for credentials and dropped
// with the rest of the payload (only a variable's name and the kind found are
// kept), and only the last four characters of an access key ID are kept.

import { gunzipSync } from "node:zlib";
import { AwsError, type AwsClient, type Json } from "./client.ts";
import { AWS_SOURCES, AWS_SOURCE_KEYS, HOME_REGION, type AwsSourceKey } from "./sources.ts";
import { at, bool, find, items, text, time, type XmlNode } from "../../core/xml.ts";
import type {
  AwsAdmin,
  AwsBucket,
  AwsDatabase,
  AwsDistribution,
  AwsEscalation,
  AwsFunction,
  AwsHostedZone,
  AwsInstance,
  AwsInterface,
  AwsInventory,
  AwsLoadBalancer,
  AwsRule,
  AwsTargetGroup,
  AwsPolicy,
  AwsRecord,
  AwsRegion,
  AwsRole,
  AwsSecurityGroup,
  AwsTrust,
  AwsUser,
  PublicAccessBlock,
} from "./types.ts";
import type { ProgressEvent } from "../../core/types.ts";
import { fetchEc2Prefixes } from "../../core/aws-ranges.ts";
import { inCloudflare, isInternal } from "../../core/cloudflare-ranges.ts";
import { secretInVariables, secretKindIn } from "../../core/secret-patterns.ts";
import { allowsAnyone, deniesPlainHttp, escalationPaths, list, otherAccounts, type Statement } from "./policy.ts";
import { readServices } from "./services.ts";
import { noteKubernetes } from "./kubernetes.ts";

const REGION_CONCURRENCY = 4;
const ITEM_CONCURRENCY = 6;
const MAX_PAGES = 50;
const MAX_USERS = 1000;
const MAX_BUCKETS = 1000;
const MAX_ZONES = 200;
/** Function URLs cost a request per function, so they're read only up to this many functions in a region. */
const MAX_FUNCTION_URLS = 150;
/** Start-up scripts cost a request per instance, so they're scanned only up to this many running instances in a region. */
const MAX_USER_DATA = 400;
/** AWS policies that amount to full control: IAMFullAccess can grant itself everything else. */
const ADMIN_POLICY = /:policy\/(AdministratorAccess|IAMFullAccess)$/;

export async function collectAws(client: AwsClient, onProgress: (p: ProgressEvent) => void = () => {}): Promise<AwsInventory> {
  onProgress({ phase: "Reading the account" });
  const identity = await client.query("sts", HOME_REGION, "GetCallerIdentity");
  client.note("identity", true);
  const accountId = text(find(identity, "Account")) ?? "";
  client.accountId = accountId;
  const callerArn = text(find(identity, "Arn")) ?? "";
  const rootKey = /:root$/.test(callerArn);
  const identityArn = await iamArnOf(client, callerArn);
  // The alias is only a display name: an account without one, or a key that can't read it, shows its ID.
  const accountName = await client
    .query("iam", HOME_REGION, "ListAccountAliases")
    .then((d) => text(find(d, "AccountAliases"), "member"))
    .catch(() => null);

  onProgress({ phase: "Reading IAM" });
  const [root, passwordPolicy, users, details, serverCertificates] = await Promise.all([
    client.read("iamSummary", () => client.query("iam", HOME_REGION, "GetAccountSummary")).then((d) => (d ? toRoot(d) : null)),
    client.readOptional("passwordPolicy", () => client.query("iam", HOME_REGION, "GetAccountPasswordPolicy")).then((d) => (d ? toPasswordPolicy(d) : d)),
    readUsers(client),
    client.read("iamDetails", () => readDetails(client)),
    client.read("serverCertificates", async () =>
      (await queryAll(client, "iam", HOME_REGION, "ListServerCertificates", "ServerCertificateMetadataList", IAM_PAGE)).map((c) => ({
        name: text(c, "ServerCertificateName") ?? "",
        expiresAt: time(c, "Expiration"),
      })),
    ),
  ]);

  onProgress({ phase: "Reading S3" });
  const [s3Block, buckets] = await Promise.all([
    client.readOptional("s3Account", () => client.s3Control("/v20180820/configuration/publicAccessBlock")).then((d) => (d ? toBlock(d) : d)),
    readBuckets(client),
  ]);

  onProgress({ phase: "Reading regions" });
  const regionDoc = await client.read("regions", () => client.query("ec2", HOME_REGION, "DescribeRegions"));
  const names = regionDoc ? items(find(regionDoc, "regionInfo")).flatMap((r) => text(r, "regionName") ?? []) : [HOME_REGION];
  const regions: AwsRegion[] = [];
  const skippedRegions: string[] = [];
  let refusal: unknown = null;
  let done = 0;
  await pool(names, REGION_CONCURRENCY, async (name) => {
    try {
      regions.push(await readRegion(client, name));
    } catch (e) {
      skippedRegions.push(name);
      refusal ??= e;
    }
    onProgress({ phase: "Reading regions", done: ++done, total: names.length });
  });
  regions.sort((a, b) => a.name.localeCompare(b.name));
  // Every region refused: that is a permission problem, not a quiet account.
  if (!regions.length && refusal) for (const k of AWS_SOURCE_KEYS) if (AWS_SOURCES[k].regional) client.note(k, false, refusal);
  noteKubernetes(client, regions, identityArn);

  onProgress({ phase: "Reading CloudFront and Route 53" });
  const [distributions, hostedZones, ec2Prefixes] = await Promise.all([
    client.read("cloudfront", async () => checkOriginBuckets(client, await readDistributions(client), buckets)),
    client.read("route53", () => readZones(client)),
    client.read("ipRanges", fetchEc2Prefixes),
  ]);

  return {
    accountId,
    accountName,
    now: Date.now(),
    unreadable: [...client.coverage.values()].filter((c) => !c.ok).map((c) => c.key),
    identityArn,
    rootKey,
    root,
    passwordPolicy,
    users,
    admins: details?.admins ?? null,
    roles: details?.roles ?? null,
    policies: details?.policies ?? null,
    escalations: details?.escalations ?? null,
    serverCertificates,
    s3Block,
    buckets,
    regions,
    skippedRegions: skippedRegions.sort(),
    distributions,
    hostedZones,
    released: [],
    ec2Prefixes,
  };
}

// ---- paging

/** Follows a paged read: `next` picks the token out of each page, and `fetch` asks for the page after it. */
async function pages<T>(fetch: (token: string | null) => Promise<T>, next: (page: T) => string | null): Promise<T[]> {
  const out: T[] = [];
  let token: string | null = null;
  do {
    const page = await fetch(token);
    out.push(page);
    token = next(page);
  } while (token && out.length < MAX_PAGES);
  return out;
}

/** Every element of a list across the pages of a Query API action. `token` names the paging parameter and the element that carries it. */
async function queryAll(
  client: AwsClient,
  service: string,
  region: string,
  action: string,
  list: string,
  token: { param: string; element: string },
  params: Record<string, string> = {},
): Promise<XmlNode[]> {
  const docs = await pages(
    (t) => client.query(service, region, action, t ? { ...params, [token.param]: t } : params),
    (d) => text(find(d, token.element)),
  );
  return docs.flatMap((d) => items(find(d, list)));
}

const IAM_PAGE = { param: "Marker", element: "Marker" };
const EC2_PAGE = { param: "NextToken", element: "nextToken" };

// ---- IAM

function toRoot(doc: XmlNode): AwsInventory["root"] {
  const map = new Map(items(find(doc, "SummaryMap")).map((e) => [text(e, "key") ?? "", Number(text(e, "value") ?? 0)]));
  return { mfa: map.get("AccountMFAEnabled") === 1, accessKeys: (map.get("AccountAccessKeysPresent") ?? 0) > 0, users: map.get("Users") ?? 0 };
}

function toPasswordPolicy(doc: XmlNode): NonNullable<AwsInventory["passwordPolicy"]> {
  const p = find(doc, "PasswordPolicy");
  const reuse = Number(text(p, "PasswordReusePrevention"));
  return {
    minLength: Number(text(p, "MinimumPasswordLength") ?? 0),
    symbols: bool(p, "RequireSymbols") === true,
    numbers: bool(p, "RequireNumbers") === true,
    uppercase: bool(p, "RequireUppercaseCharacters") === true,
    lowercase: bool(p, "RequireLowercaseCharacters") === true,
    reusePrevention: Number.isFinite(reuse) && reuse > 0 ? reuse : null,
  };
}

async function readUsers(client: AwsClient): Promise<AwsUser[] | null> {
  const list = await client.read("iamUsers", () => queryAll(client, "iam", HOME_REGION, "ListUsers", "Users", IAM_PAGE, { MaxItems: "200" }));
  if (!list) return null;
  const users: AwsUser[] = [];
  await pool(list.slice(0, MAX_USERS), ITEM_CONCURRENCY, async (u) => {
    const name = text(u, "UserName") ?? "";
    const user: AwsUser = { name, createdAt: time(u, "CreateDate"), console: null, passwordLastUsedAt: time(u, "PasswordLastUsed"), mfa: null, keys: null };
    users.push(user);
    try {
      const [keys, mfa, login] = await Promise.all([
        client.query("iam", HOME_REGION, "ListAccessKeys", { UserName: name }),
        client.query("iam", HOME_REGION, "ListMFADevices", { UserName: name }),
        client.optional(() => client.query("iam", HOME_REGION, "GetLoginProfile", { UserName: name })),
      ]);
      user.mfa = items(find(mfa, "MFADevices")).length > 0;
      user.console = !!login;
      user.keys = await Promise.all(
        items(find(keys, "AccessKeyMetadata")).map(async (k) => {
          const id = text(k, "AccessKeyId") ?? "";
          const used = await client.query("iam", HOME_REGION, "GetAccessKeyLastUsed", { AccessKeyId: id });
          return {
            hint: id.slice(-4),
            active: text(k, "Status") === "Active",
            createdAt: time(k, "CreateDate"),
            lastUsedAt: time(find(used, "AccessKeyLastUsed"), "LastUsedDate"),
          };
        }),
      );
    } catch (e) {
      client.note("iamUsers", false, e);
    }
  });
  return users.sort((a, b) => a.name.localeCompare(b.name));
}

/** A policy document as IAM returns it: URL-encoded JSON. Only its statements are looked at, and none of it is stored. */
function statements(encoded: string | null): Statement[] {
  if (!encoded) return [];
  try {
    return list(JSON.parse(decodeURIComponent(encoded)).Statement as Statement | Statement[]);
  } catch {
    return [];
  }
}

/** Allows every action on every resource, without a condition. */
export const grantsEverything = (st: Statement[]): boolean =>
  st.some((s) => s.Effect === "Allow" && !s.Condition && list(s.Action).some((a) => a === "*" || a === "*:*") && list(s.Resource).includes("*"));

/** GitHub Actions' OIDC provider, as IAM names it in a trust policy. */
const GITHUB_OIDC = /oidc-provider\/token\.actions\.githubusercontent\.com$/i;
const GITHUB_SUB = "token.actions.githubusercontent.com:sub";

/**
 * The GitHub subjects a statement's condition allows: every value of the sub claim under a String… operator
 * (StringEquals, StringLike, with or without ForAnyValue). Negated operators don't narrow who may assume the role,
 * so they're left out. Only these patterns are kept, never the rest of the policy.
 */
function githubSubjects(condition: unknown): string[] {
  return subjectsOf(condition, GITHUB_SUB);
}

/** The values a condition allows for one claim, under a String… operator that narrows who may assume the role. */
function subjectsOf(condition: unknown, claimName: string): string[] {
  const out: string[] = [];
  for (const [op, claims] of Object.entries((condition ?? {}) as Record<string, Record<string, string | string[]>>)) {
    if (!/String(Equals|Like)/i.test(op) || /Not/i.test(op)) continue;
    for (const [claim, values] of Object.entries(claims ?? {}))
      if (claim.toLowerCase() === claimName) out.push(...list(values).map((v) => String(v).toLowerCase()));
  }
  return out;
}

/** Another OIDC provider, by the host (and path) IAM names it with: "arn:aws:iam::…:oidc-provider/gitlab.com" → "gitlab.com". */
const oidcHost = (principal: string): string | null => /:oidc-provider\/(.+)$/i.exec(principal)?.[1].toLowerCase() ?? null;

/** Who a trust policy lets assume the role. */
export function trustOf(st: Statement[]): AwsTrust[] {
  const out: AwsTrust[] = [];
  for (const s of st) {
    if (s.Effect !== "Allow") continue;
    const conditional = !!s.Condition && Object.keys(s.Condition as object).length > 0;
    if (s.Principal === "*") out.push({ principal: "*", kind: "anyone", conditional });
    else if (s.Principal && typeof s.Principal === "object") {
      for (const p of list(s.Principal.AWS))
        out.push(p === "*" ? { principal: "*", kind: "anyone", conditional } : { principal: p, kind: "account", conditional });
      for (const p of list(s.Principal.Service)) out.push({ principal: p, kind: "service", conditional });
      for (const p of list(s.Principal.Federated))
        out.push(
          GITHUB_OIDC.test(p)
            ? { principal: p, kind: "federated", conditional, github: githubSubjects(s.Condition) }
            : oidcHost(p)
              ? // Only the provider's name and the subject patterns are kept, as for GitHub: never the rest of the policy.
                { principal: p, kind: "federated", conditional, oidc: { host: oidcHost(p)!, subjects: subjectsOf(s.Condition, `${oidcHost(p)}:sub`) } }
              : { principal: p, kind: "federated", conditional },
        );
    }
  }
  return out;
}

async function readDetails(client: AwsClient): Promise<{ admins: AwsAdmin[]; roles: AwsRole[]; policies: AwsPolicy[]; escalations: AwsEscalation[] }> {
  const docs = await pages(
    (t) =>
      client.query("iam", HOME_REGION, "GetAccountAuthorizationDetails", {
        MaxItems: "200",
        "Filter.member.1": "User",
        "Filter.member.2": "Group",
        "Filter.member.3": "Role",
        "Filter.member.4": "LocalManagedPolicy",
        ...(t ? { Marker: t } : {}),
      }),
    (d) => text(find(d, "Marker")),
  );
  const all = (name: string) => docs.flatMap((d) => items(find(d, name)));

  const adminArns = new Set<string>();
  /** Customer managed policies' statements by ARN, for escalation paths. Held only for this function. */
  const managed = new Map<string, { name: string; st: Statement[] }>();
  const policies: AwsPolicy[] = all("Policies").map((p) => {
    const current = items(p, "PolicyVersionList").find((v) => bool(v, "IsDefaultVersion"));
    const st = statements(text(current, "Document"));
    managed.set(text(p, "Arn") ?? "", { name: text(p, "PolicyName") ?? "", st });
    const fullAdmin = grantsEverything(st);
    if (fullAdmin) adminArns.add(text(p, "Arn") ?? "");
    return { name: text(p, "PolicyName") ?? "", fullAdmin, attachments: Number(text(p, "AttachmentCount") ?? 0) };
  });
  /** How a user, group or role holds administrator access, or null. */
  const adminVia = (node: XmlNode, inline: string): string | null => {
    const attached = items(node, "AttachedManagedPolicies").find(
      (a) => ADMIN_POLICY.test(text(a, "PolicyArn") ?? "") || adminArns.has(text(a, "PolicyArn") ?? ""),
    );
    if (attached) return `the ${text(attached, "PolicyName")} policy`;
    const own = items(node, inline).find((i) => grantsEverything(statements(text(i, "PolicyDocument"))));
    return own ? `the inline policy ${text(own, "PolicyName")}` : null;
  };
  const adminGroups = new Map(all("GroupDetailList").flatMap((g) => (adminVia(g, "GroupPolicyList") ? [[text(g, "GroupName") ?? "", true] as const] : [])));

  const admins: AwsAdmin[] = all("UserDetailList").flatMap((u) => {
    const group = items(u, "GroupList").find((g) => adminGroups.has(g.text.trim()));
    const via = adminVia(u, "UserPolicyList") ?? (group ? `the group ${group.text.trim()}` : null);
    return via ? [{ user: text(u, "UserName") ?? "", via }] : [];
  });
  const roles: AwsRole[] = all("RoleDetailList").map((r) => ({
    name: text(r, "RoleName") ?? "",
    trust: trustOf(statements(text(r, "AssumeRolePolicyDocument"))),
    admin: !!adminVia(r, "RolePolicyList"),
    serviceLinked: (text(r, "Path") ?? "").startsWith("/aws-service-role/"),
    profiles: items(r, "InstanceProfileList").flatMap((p) => text(p, "InstanceProfileName") ?? []),
    lastUsedAt: time(r, "RoleLastUsed", "LastUsedDate"),
  }));
  // Who can give themselves more access through their own policies. Administrators already have it all.
  const escalations: AwsEscalation[] = [];
  const escalation = (kind: AwsEscalation["kind"], name: string, node: XmlNode, inline: string) => {
    const sources = [
      ...items(node, "AttachedManagedPolicies").flatMap((a) => {
        const m = managed.get(text(a, "PolicyArn") ?? "");
        return m ? [{ via: `the policy ${m.name}`, st: m.st }] : [];
      }),
      ...items(node, inline).map((i) => ({ via: `the inline policy ${text(i, "PolicyName")}`, st: statements(text(i, "PolicyDocument")) })),
    ];
    const paths = escalationPaths(sources.flatMap((x) => x.st));
    if (!paths.length) return;
    const via = sources.filter((x) => escalationPaths(x.st).length || x.st.some((st) => list(st.Action).some((a) => /^iam:(PassRole|\*)$/i.test(a))));
    escalations.push({ kind, name, via: (via.length ? via : sources).map((x) => x.via).join(", "), paths });
  };
  for (const u of all("UserDetailList"))
    if (!admins.some((a) => a.user === text(u, "UserName"))) escalation("user", text(u, "UserName") ?? "", u, "UserPolicyList");
  for (const g of all("GroupDetailList"))
    if (!adminGroups.has(text(g, "GroupName") ?? "")) escalation("group", text(g, "GroupName") ?? "", g, "GroupPolicyList");
  for (const r of all("RoleDetailList")) {
    const role = roles.find((x) => x.name === text(r, "RoleName"));
    if (role && !role.admin && !role.serviceLinked) escalation("role", role.name, r, "RolePolicyList");
  }
  return { admins, roles, policies, escalations };
}

// ---- S3

function toBlock(doc: XmlNode): PublicAccessBlock {
  const b = find(doc, "PublicAccessBlockConfiguration");
  return {
    blockPublicAcls: bool(b, "BlockPublicAcls") === true,
    ignorePublicAcls: bool(b, "IgnorePublicAcls") === true,
    blockPublicPolicy: bool(b, "BlockPublicPolicy") === true,
    restrictPublicBuckets: bool(b, "RestrictPublicBuckets") === true,
  };
}

const ACL_GROUP: Record<string, string> = { AllUsers: "everyone", AuthenticatedUsers: "any AWS account" };

async function readBuckets(client: AwsClient): Promise<AwsBucket[] | null> {
  const listed = await client.read("s3Buckets", async () => {
    const doc = await client.s3(HOME_REGION, "/", {});
    return Promise.all(
      items(find(doc, "Buckets"))
        .slice(0, MAX_BUCKETS)
        .map(async (b) => {
          const name = text(b, "Name") ?? "";
          // Older answers don't name the region: ask for it. An empty location is us-east-1, and "EU" is eu-west-1.
          const loc = text(b, "BucketRegion") ?? (await client.s3(HOME_REGION, `/${name}`, { location: "" })).text.trim();
          return { name, region: loc === "EU" ? "eu-west-1" : loc || HOME_REGION };
        }),
    );
  });
  if (!listed) return null;
  const buckets: AwsBucket[] = [];
  let failure: unknown = null;
  let readable = 0;
  await pool(listed, ITEM_CONCURRENCY, async ({ name, region }) => {
    const bucket: AwsBucket = { name, region, block: undefined, policyPublic: undefined, aclPublic: undefined };
    buckets.push(bucket);
    try {
      const sub = (key: string) => client.s3(region, `/${name}`, { [key]: "" });
      const [block, status, acl] = await Promise.all([client.optional(() => sub("publicAccessBlock")), client.optional(() => sub("policyStatus")), sub("acl")]);
      bucket.block = block ? toBlock(block) : null;
      bucket.policyPublic = status ? bool(find(status, "IsPublic")) === true : null;
      bucket.aclPublic = [
        ...new Set(items(find(acl, "AccessControlList")).flatMap((g) => ACL_GROUP[(text(g, "Grantee", "URI") ?? "").split("/").pop() ?? ""] ?? [])),
      ];
      readable++;
    } catch (e) {
      // One bucket can refuse (its own policy, a region the key can't reach) without hiding the others.
      failure ??= e;
    }
  });
  if (listed.length) client.note("s3BucketAccess", readable > 0, failure);
  // Bucket policies, reduced to the other accounts they let in and whether they refuse plain HTTP.
  let policyFailure: unknown = null;
  let policiesRead = 0;
  await pool(buckets, ITEM_CONCURRENCY, async (b) => {
    try {
      const text = await client.optional(() => client.s3Text(b.region, `/${b.name}`, { policy: "" }));
      b.policy = text ? { otherAccounts: otherAccounts(text, client.accountId), deniesHttp: deniesPlainHttp(text) } : null;
      policiesRead++;
    } catch (e) {
      policyFailure ??= e;
    }
  });
  if (buckets.length) client.note("bucketPolicies", policiesRead > 0, policyFailure);
  return buckets.sort((a, b) => a.name.localeCompare(b.name));
}

// ---- regions

const OPEN_CIDRS = new Set(["0.0.0.0/0", "::/0"]);
const port = (v: string | null): number | null => (v == null || !Number.isFinite(Number(v)) ? null : Number(v));

/** Prefix lists an inbound rule names, waiting for their entries (resolvePrefixLists). Never kept past the scan's reading. */
const pendingLists = new WeakMap<NonNullable<AwsSecurityGroup["inbound"]>[number], string[]>();

function toSecurityGroup(g: XmlNode): AwsSecurityGroup {
  const open: AwsSecurityGroup["open"] = [];
  const inbound: NonNullable<AwsSecurityGroup["inbound"]> = [];
  const webFrom = { cloudflare: false, other: false, prefixLists: [] as string[] };
  for (const p of items(g, "ipPermissions")) {
    const protocol = text(p, "ipProtocol") ?? "-1";
    const from = port(text(p, "fromPort")),
      to = port(text(p, "toPort"));
    const cidrs = [...items(p, "ipRanges").map((r) => text(r, "cidrIp")), ...items(p, "ipv6Ranges").map((r) => text(r, "cidrIpv6"))];
    for (const cidr of cidrs) if (cidr && OPEN_CIDRS.has(cidr)) open.push({ protocol, from, to, cidr });
    for (const cidr of cidrs) if (cidr) inbound.push({ protocol, from, to, cidr });
    const lists = items(p, "prefixListIds").flatMap((pl) => text(pl, "prefixListId") ?? []);
    // A rule that names prefix lists keeps a placeholder until their entries are read: one range per entry then.
    if (lists.length) {
      const holder = { protocol, from, to, cidr: "" };
      pendingLists.set(holder, lists);
      inbound.push(holder);
    }
    // Who reaches the web ports, by kind only: whether an origin behind Cloudflare admits anyone but Cloudflare.
    const web = protocol === "-1" || ((protocol === "tcp" || protocol === "6") && from != null && to != null && [80, 443].some((n) => from <= n && n <= to));
    if (!web) continue;
    admit(webFrom, cidrs);
    for (const pl of items(p, "prefixListIds")) {
      const id = text(pl, "prefixListId");
      if (id && !webFrom.prefixLists.includes(id)) webFrom.prefixLists.push(id);
    }
  }
  return { id: text(g, "groupId") ?? "", name: text(g, "groupName") ?? "", vpcId: text(g, "vpcId"), open, inbound, webFrom };
}

/** Counts who some sources on the web ports are: Cloudflare, or another public range. Open and private ones don't count here. */
function admit(webFrom: NonNullable<AwsSecurityGroup["webFrom"]>, cidrs: (string | null)[]): void {
  for (const cidr of cidrs) {
    if (!cidr || OPEN_CIDRS.has(cidr) || isInternal(cidr)) continue;
    if (inCloudflare(cidr)) webFrom.cloudflare = true;
    else webFrom.other = true;
  }
}

const MAX_PREFIX_LISTS = 100;

/**
 * Reads the managed prefix lists that web rules use (Cloudflare's ranges are often kept in one) and counts their
 * entries like any other source. A list that can't be read stays in `prefixLists`, so its groups can't be judged.
 */
async function resolvePrefixLists(client: AwsClient, region: string, groups: AwsSecurityGroup[]): Promise<void> {
  const ids = [...new Set(groups.flatMap((g) => [...(g.webFrom?.prefixLists ?? []), ...(g.inbound ?? []).flatMap((r) => pendingLists.get(r) ?? [])]))];
  // Rules whose lists aren't read name no ranges: their placeholders go.
  const settle = (entries: Map<string, string[]>) => {
    for (const g of groups)
      g.inbound = (g.inbound ?? []).flatMap((r) => {
        const lists = pendingLists.get(r);
        return lists ? [...new Set(lists.flatMap((id) => entries.get(id) ?? []))].map((cidr) => ({ ...r, cidr })) : [r];
      });
  };
  if (!ids.length || ids.length > MAX_PREFIX_LISTS) return settle(new Map());
  const entries = new Map<string, string[]>();
  let failure: unknown = null;
  await pool(ids, ITEM_CONCURRENCY, async (id) => {
    try {
      const list = await queryAll(client, "ec2", region, "GetManagedPrefixListEntries", "entrySet", EC2_PAGE, { PrefixListId: id, MaxResults: "100" });
      entries.set(
        id,
        list.flatMap((e) => text(e, "cidr") ?? []),
      );
    } catch (e) {
      // One list can refuse (shared from another account and since unshared) without hiding the others.
      failure ??= e;
    }
  });
  client.note("prefixLists", entries.size > 0 || !failure, failure);
  settle(entries);
  for (const g of groups) {
    if (!g.webFrom) continue;
    for (const id of g.webFrom.prefixLists) admit(g.webFrom, entries.get(id) ?? []);
    g.webFrom.prefixLists = g.webFrom.prefixLists.filter((id) => !entries.has(id));
  }
}

/**
 * The IAM user or role Keelson signs in as, which an EKS access entry names. A role's session doesn't say the role's
 * path, so IAM is asked for it (SecurityAudit allows iam:GetRole); without an answer, the role is named without one.
 */
async function iamArnOf(client: AwsClient, caller: string): Promise<string | null> {
  const session = /^arn:aws:sts::(\d{12}):assumed-role\/([^/]+)\//.exec(caller);
  if (!session) return /^arn:aws:iam::\d{12}:(user|role)\//.test(caller) ? caller : null;
  const arn = await client
    .query("iam", HOME_REGION, "GetRole", { RoleName: session[2] })
    .then((d) => text(find(d, "Role"), "Arn"))
    .catch(() => null);
  return arn ?? `arn:aws:iam::${session[1]}:role/${session[2]}`;
}

/** The EKS cluster an instance is a node of, from the tags managed node groups, Karpenter, Auto Mode and eksctl put on it. */
function clusterOf(tags: XmlNode[]): string | null {
  for (const t of tags) {
    const key = text(t, "key") ?? "";
    const value = text(t, "value");
    if ((key === "eks:cluster-name" || key === "aws:eks:cluster-name" || key === "eks:eks-cluster-name") && value) return value;
    const owned = /^kubernetes\.io\/cluster\/(.+)$/.exec(key);
    if (owned && (value === "owned" || value === "shared")) return owned[1];
  }
  return null;
}

function toInstance(i: XmlNode): AwsInstance {
  const meta = at(i, "metadataOptions");
  const hops = Number(text(meta, "httpPutResponseHopLimit"));
  return {
    id: text(i, "instanceId") ?? "",
    name: text(
      items(i, "tagSet").find((t) => text(t, "key") === "Name"),
      "value",
    ),
    running: text(i, "instanceState", "name") === "running",
    publicIp: text(i, "ipAddress"),
    vpcId: text(i, "vpcId"),
    securityGroups: items(i, "groupSet").flatMap((g) => text(g, "groupId") ?? []),
    imdsV2: text(meta, "httpEndpoint") === "disabled" ? null : text(meta, "httpTokens") === "required",
    // "arn:aws:iam::<account>:instance-profile/<path>/<name>"
    profile: (text(i, "iamInstanceProfile", "arn") ?? "").split("/").pop() || null,
    userDataSecret: undefined,
    hopLimit: Number.isInteger(hops) && hops > 0 ? hops : null,
    cluster: clusterOf(items(i, "tagSet")),
  };
}

function toInterface(n: XmlNode): AwsInterface {
  const instance = text(n, "attachment", "instanceId");
  const type = text(n, "interfaceType") ?? "interface";
  const description = text(n, "description") ?? "";
  const kind = instance
    ? "instance"
    : type === "network_load_balancer" || description.startsWith("ELB ")
      ? "load balancer"
      : description.startsWith("RDSNetworkInterface")
        ? "database"
        : type === "nat_gateway"
          ? "NAT gateway"
          : type === "lambda" || description.startsWith("AWS Lambda")
            ? "Lambda"
            : type.replace(/_/g, " ");
  return {
    id: text(n, "networkInterfaceId") ?? "",
    publicIp: text(n, "association", "publicIp"),
    privateIp: text(n, "privateIpAddress"),
    securityGroups: items(n, "groupSet").flatMap((g) => text(g, "groupId") ?? []),
    kind,
    owner: instance ?? (description || null),
  };
}

/**
 * The kind of credential written into an instance's start-up script, or null. The script arrives
 * base64-encoded (sometimes gzipped) and is dropped as soon as it has been scanned.
 */
export function secretInUserData(encoded: string | null): string | null {
  if (!encoded) return null;
  try {
    let raw = Buffer.from(encoded, "base64");
    if (raw[0] === 0x1f && raw[1] === 0x8b) raw = gunzipSync(raw);
    return secretKindIn(raw.toString("utf8"));
  } catch {
    return null;
  }
}

function toDatabase(d: XmlNode): AwsDatabase {
  return {
    id: text(d, "DBInstanceIdentifier") ?? "",
    engine: text(d, "Engine") ?? "",
    public: bool(d, "PubliclyAccessible") === true,
    encrypted: bool(d, "StorageEncrypted") === true,
    backupDays: Number(text(d, "BackupRetentionPeriod") ?? 0),
    parameterGroup: text(items(d, "DBParameterGroups")[0], "DBParameterGroupName"),
    cluster: text(d, "DBClusterIdentifier"),
    replica: !!text(d, "ReadReplicaSourceDBInstanceIdentifier") || !!text(d, "ReadReplicaSourceDBClusterIdentifier"),
    vpcId: text(d, "DBSubnetGroup", "VpcId"),
    securityGroups: items(d, "VpcSecurityGroups").flatMap((g) => text(g, "VpcSecurityGroupId") ?? []),
    port: port(text(d, "Endpoint", "Port")),
  };
}

/**
 * Everything read in one region. The first request decides whether the region is open to the access key:
 * if it is refused, the region is skipped (the caller records it) instead of failing every regional source.
 */
async function readRegion(client: AwsClient, region: string): Promise<AwsRegion> {
  const ec2 = (action: string, listName: string, params: Record<string, string> = {}) => queryAll(client, "ec2", region, action, listName, EC2_PAGE, params);
  let vpcNodes: XmlNode[];
  try {
    vpcNodes = await ec2("DescribeVpcs", "vpcSet");
  } catch (e) {
    if (e instanceof AwsError && e.denied) throw e;
    client.note("vpcs", false, e);
    vpcNodes = [];
  }

  const [flowLogs, groups, reservations, ebs, databases, loadBalancers, functions, guardDuty, network, apiDomains] = await Promise.all([
    client.read("vpcs", () => ec2("DescribeFlowLogs", "flowLogSet")),
    client.read("securityGroups", () => ec2("DescribeSecurityGroups", "securityGroupInfo", { MaxResults: "1000" })),
    client.read("instances", () => ec2("DescribeInstances", "reservationSet", { MaxResults: "1000" })),
    client.read("ebs", async () => {
      const [enc, snaps, images] = await Promise.all([
        client.query("ec2", region, "GetEbsEncryptionByDefault"),
        ec2("DescribeSnapshots", "snapshotSet", { "Owner.1": "self", "RestorableBy.1": "all" }),
        ec2("DescribeImages", "imagesSet", { "Owner.1": "self", "ExecutableBy.1": "all" }),
      ]);
      return {
        encryption: bool(find(enc, "ebsEncryptionByDefault")),
        snapshots: snaps.flatMap((s) => text(s, "snapshotId") ?? []),
        images: images.map((i) => ({ id: text(i, "imageId") ?? "", name: text(i, "name") })),
      };
    }),
    client.read("databases", async () =>
      (await queryAll(client, "rds", region, "DescribeDBInstances", "DBInstances", { param: "Marker", element: "Marker" }, { MaxRecords: "100" })).map(
        toDatabase,
      ),
    ),
    client.read("loadBalancers", () => readLoadBalancers(client, region)),
    client.read("functions", () => readFunctions(client, region)),
    client.read("guardduty", async () => {
      const ids: string[] = (await client.json("guardduty", region, "/detector"))?.detectorIds ?? [];
      const detectors = await Promise.all(ids.map((id) => client.json("guardduty", region, `/detector/${id}`)));
      return detectors.some((d) => d?.status === "ENABLED");
    }),
    client.read("networkInterfaces", async () => {
      const [interfaces, addresses] = await Promise.all([
        ec2("DescribeNetworkInterfaces", "networkInterfaceSet", { MaxResults: "1000" }),
        ec2("DescribeAddresses", "addressesSet"),
      ]);
      return { interfaces: interfaces.map(toInterface), addresses: addresses.flatMap((a) => text(a, "publicIp") ?? []) };
    }),
    client.read("apiDomains", async () => {
      // Edge-optimised custom domains get a CloudFront distribution that AWS owns: it is real, but not in ListDistributions.
      const body = await client.json("apigateway", region, "/domainnames", { limit: "500" });
      const list = body?.item ?? body?._embedded?.item ?? [];
      return (Array.isArray(list) ? list : [list]).flatMap((d: Json) =>
        typeof d?.distributionDomainName === "string" ? d.distributionDomainName.toLowerCase() : [],
      );
    }),
  ]);

  const securityGroups = groups ? groups.map(toSecurityGroup) : null;
  if (securityGroups) await resolvePrefixLists(client, region, securityGroups);
  // A listener whose rules couldn't be read keeps null, so routing is never guessed from half of it.
  const targetGroups = loadBalancers?.length
    ? await client
        .read("lbRouting", () => readRouting(client, region, loadBalancers))
        .then((g) => {
          if (!g) for (const l of loadBalancers.flatMap((lb) => lb.listeners ?? [])) if (l.rules === undefined) l.rules = null;
          return g;
        })
    : loadBalancers
      ? []
      : null;

  const instances = reservations ? reservations.flatMap((r) => items(r, "instancesSet").map(toInstance)).filter((i) => i.id) : null;
  const running = (instances ?? []).filter((i) => i.running);
  if (running.length && running.length <= MAX_USER_DATA)
    await client.read("userData", () =>
      pool(running, ITEM_CONCURRENCY, async (i) => {
        const doc = await client.query("ec2", region, "DescribeInstanceAttribute", { InstanceId: i.id, Attribute: "userData" });
        i.userDataSecret = secretInUserData(text(find(doc, "userData"), "value"));
      }),
    );

  const logged = flowLogs ? new Set(flowLogs.filter((f) => text(f, "flowLogStatus") === "ACTIVE").flatMap((f) => text(f, "resourceId") ?? [])) : null;
  const services = await readServices(client, region, databases);
  return {
    ...services,
    name: region,
    securityGroups,
    instances,
    ebsEncryptionByDefault: ebs?.encryption ?? null,
    publicSnapshots: ebs?.snapshots ?? null,
    publicImages: ebs?.images ?? null,
    vpcs: vpcNodes.map((v) => {
      const id = text(v, "vpcId") ?? "";
      return { id, isDefault: bool(v, "isDefault") === true, flowLogs: logged ? logged.has(id) : null };
    }),
    databases,
    loadBalancers,
    targetGroups,
    functions,
    interfaces: network?.interfaces ?? null,
    addresses: network?.addresses ?? null,
    apiDomains,
    guardDuty,
  };
}

async function readLoadBalancers(client: AwsClient, region: string): Promise<AwsLoadBalancer[]> {
  const elb = "elasticloadbalancing";
  const paged = { param: "Marker", element: "NextMarker" };
  // Classic load balancers live in an older version of the same API, and still serve plenty of hostnames.
  const CLASSIC = { Version: "2012-06-01" };
  const [nodes, classic] = await Promise.all([
    queryAll(client, elb, region, "DescribeLoadBalancers", "LoadBalancers", paged, { PageSize: "400" }),
    queryAll(client, elb, region, "DescribeLoadBalancers", "LoadBalancerDescriptions", paged, { ...CLASSIC, PageSize: "400" }),
  ]);
  const groups = (lb: XmlNode) => items(lb, "SecurityGroups").map((g) => g.text.trim());
  const out: AwsLoadBalancer[] = [];
  await pool(nodes, ITEM_CONCURRENCY, async (lb) => {
    const arn = text(lb, "LoadBalancerArn") ?? "";
    const [listeners, attributes] = await Promise.all([
      queryAll(client, elb, region, "DescribeListeners", "Listeners", paged, { LoadBalancerArn: arn }),
      client.query(elb, region, "DescribeLoadBalancerAttributes", { LoadBalancerArn: arn }),
    ]);
    const attr = (key: string) =>
      text(
        items(find(attributes, "Attributes")).find((a) => text(a, "Key") === key),
        "Value",
      );
    out.push({
      name: text(lb, "LoadBalancerName") ?? "",
      arn,
      desync: text(lb, "Type") === "application" ? attr("routing.http.desync_mitigation_mode") : null,
      dnsName: (text(lb, "DNSName") ?? "").toLowerCase(),
      type: text(lb, "Type") ?? "",
      internetFacing: text(lb, "Scheme") === "internet-facing",
      vpcId: text(lb, "VpcId"),
      securityGroups: groups(lb),
      accessLogs: bool(
        items(find(attributes, "Attributes")).find((a) => text(a, "Key") === "access_logs.s3.enabled"),
        "Value",
      ),
      listeners: listeners.map((l) => ({
        port: port(text(l, "Port")),
        protocol: text(l, "Protocol") ?? "",
        sslPolicy: text(l, "SslPolicy"),
        redirects: items(l, "DefaultActions").some((a) => text(a, "Type") === "redirect"),
        arn: text(l, "ListenerArn") ?? undefined,
        // Application load balancers' rules are read with the routing; the others route by their default actions alone.
        rules: text(lb, "Type") === "application" ? undefined : [toRule("default", [], items(l, "DefaultActions"))],
      })),
    });
  });
  await pool(classic, ITEM_CONCURRENCY, async (lb) => {
    const name = text(lb, "LoadBalancerName") ?? "";
    const attributes = await client.query(elb, region, "DescribeLoadBalancerAttributes", { ...CLASSIC, LoadBalancerName: name });
    out.push({
      name,
      dnsName: (text(lb, "DNSName") ?? "").toLowerCase(),
      type: "classic",
      desync: text(
        items(find(attributes, "AdditionalAttributes")).find((a) => text(a, "Key") === "elb.http.desyncmitigationmode"),
        "Value",
      ),
      internetFacing: text(lb, "Scheme") === "internet-facing",
      vpcId: text(lb, "VPCId"),
      securityGroups: groups(lb),
      accessLogs: bool(find(attributes, "AccessLog"), "Enabled"),
      instances: items(lb, "Instances").flatMap((i) => text(i, "InstanceId") ?? []),
      // A classic listener can't redirect, and its TLS policy is a named policy rather than a version: neither is judged.
      // It sends everything to the registered instances, on the listener's instance port.
      listeners: items(lb, "ListenerDescriptions").map((l) => ({
        port: port(text(l, "Listener", "LoadBalancerPort")),
        protocol: text(l, "Listener", "Protocol") ?? "",
        sslPolicy: null,
        redirects: false,
        instancePort: port(text(l, "Listener", "InstancePort")),
        rules: [{ ...EMPTY_RULE, priority: "default", action: "forward" as const, targetGroups: ["classic"] }],
      })),
    });
  });
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

/** Target groups in a region that are read with their targets: each costs a request. */
const MAX_TARGET_GROUPS = 200;

/**
 * Where each load balancer sends requests: its application load balancers' listener rules, and its target groups
 * with what is registered in them. Fills in the listeners' rules and returns the target groups. Rules that couldn't
 * be read are left null on their listener.
 */
async function readRouting(client: AwsClient, region: string, loadBalancers: AwsLoadBalancer[]): Promise<AwsTargetGroup[]> {
  const elb = "elasticloadbalancing";
  const paged = { param: "Marker", element: "NextMarker" };
  const listeners = loadBalancers.filter((lb) => lb.type === "application").flatMap((lb) => lb.listeners ?? []);
  await pool(listeners, ITEM_CONCURRENCY, async (l) => {
    if (!l.arn) return;
    const rules = await queryAll(client, elb, region, "DescribeRules", "Rules", paged, { ListenerArn: l.arn, PageSize: "400" });
    l.rules = rules
      .map((r) => toRule(text(r, "Priority") ?? "default", items(r, "Conditions"), items(r, "Actions")))
      .sort((a, b) => rulePlace(a) - rulePlace(b));
  });
  if (!loadBalancers.some((lb) => lb.type !== "classic")) return [];
  const nodes = await queryAll(client, elb, region, "DescribeTargetGroups", "TargetGroups", paged, { PageSize: "400" });
  const groups: AwsTargetGroup[] = nodes.map((g) => ({
    arn: text(g, "TargetGroupArn") ?? "",
    name: text(g, "TargetGroupName") ?? "",
    protocol: text(g, "Protocol"),
    port: port(text(g, "Port")),
    type: text(g, "TargetType") ?? "instance",
    targets: null,
  }));
  // Groups no load balancer uses can't be reached through one, so they aren't asked about.
  const used = new Set(nodes.filter((g) => items(g, "LoadBalancerArns").length).map((g) => text(g, "TargetGroupArn")));
  await pool(groups.filter((g) => used.has(g.arn)).slice(0, MAX_TARGET_GROUPS), ITEM_CONCURRENCY, async (g) => {
    const doc = await client.query(elb, region, "DescribeTargetHealth", { TargetGroupArn: g.arn });
    g.targets = items(find(doc, "TargetHealthDescriptions")).map((t) => ({
      id: text(t, "Target", "Id") ?? "",
      port: port(text(t, "Target", "Port")),
      health: text(t, "TargetHealth", "State"),
    }));
  });
  return groups;
}

const EMPTY_RULE: AwsRule = {
  priority: "default",
  hosts: [],
  paths: [],
  conditions: [],
  action: "other",
  authenticates: false,
  detail: null,
  targetGroups: [],
};

/** Rules in the order the load balancer tries them: by priority number, the default last. */
const rulePlace = (r: AwsRule) => (r.priority === "default" ? Number.MAX_SAFE_INTEGER : Number(r.priority) || 0);

/** A listener rule from its conditions and actions. Header and query string values are never kept: they can be secrets. */
function toRule(priority: string, conditions: XmlNode[], actions: XmlNode[]): AwsRule {
  const values = (c: XmlNode, config: string) => {
    const v = items(c, config, "Values").map((x) => x.text.trim());
    return v.length ? v : items(c, "Values").map((x) => x.text.trim());
  };
  const rule: AwsRule = { ...EMPTY_RULE, priority, hosts: [], paths: [], conditions: [], targetGroups: [] };
  for (const c of conditions) {
    const field = text(c, "Field");
    if (field === "host-header") rule.hosts.push(...values(c, "HostHeaderConfig").map((h) => h.toLowerCase()));
    else if (field === "path-pattern") rule.paths.push(...values(c, "PathPatternConfig"));
    else if (field === "source-ip") rule.conditions.push(`source IP ${values(c, "SourceIpConfig").join(", ")}`);
    else if (field === "http-header") rule.conditions.push(`header ${text(c, "HttpHeaderConfig", "HttpHeaderName") ?? ""}`.trim());
    else if (field === "http-request-method") rule.conditions.push(`method ${values(c, "HttpRequestMethodConfig").join(", ")}`);
    else if (field === "query-string") rule.conditions.push("query string");
    else if (field) rule.conditions.push(field);
  }
  const ordered = [...actions].sort((a, b) => Number(text(a, "Order") ?? 0) - Number(text(b, "Order") ?? 0));
  for (const a of ordered) {
    const type = text(a, "Type") ?? "";
    if (type.startsWith("authenticate-")) rule.authenticates = true;
    else if (type === "forward") {
      rule.action = "forward";
      const weighted = items(a, "ForwardConfig", "TargetGroups").flatMap((g) => text(g, "TargetGroupArn") ?? []);
      rule.targetGroups = weighted.length ? weighted : [text(a, "TargetGroupArn") ?? ""].filter(Boolean);
    } else if (type === "redirect") {
      rule.action = "redirect";
      const proto = text(a, "RedirectConfig", "Protocol");
      const host = text(a, "RedirectConfig", "Host");
      rule.detail = host && host !== "#{host}" ? `${(proto ?? "#{protocol}").toLowerCase()}://${host}` : proto === "HTTPS" ? "HTTPS" : proto;
    } else if (type === "fixed-response") {
      rule.action = "fixed-response";
      rule.detail = text(a, "FixedResponseConfig", "StatusCode");
    }
  }
  return rule;
}

async function readFunctions(client: AwsClient, region: string): Promise<AwsFunction[]> {
  const docs = await pages(
    (t) => client.json("lambda", region, "/2015-03-31/functions/", { MaxItems: "50", ...(t ? { Marker: t } : {}) }),
    (d: Json) => (typeof d?.NextMarker === "string" && d.NextMarker ? d.NextMarker : null),
  );
  // Only the name, runtime and role are taken: the payload also carries environment variables, which are dropped here.
  const functions: AwsFunction[] = docs
    .flatMap((d: Json) => (Array.isArray(d?.Functions) ? d.Functions : []))
    .map((f: Json) => ({
      name: String(f.FunctionName ?? ""),
      runtime: typeof f.Runtime === "string" ? f.Runtime : null,
      // "arn:aws:iam::<account>:role/<path>/<name>"
      role: typeof f.Role === "string" ? f.Role.split("/").pop() || null : null,
      urls: null,
      // Scanned here and dropped with the payload: only the variable's name and the kind found are kept.
      envSecret: secretInVariables((f.Environment?.Variables ?? {}) as Record<string, unknown>),
    }));
  if (functions.length <= MAX_FUNCTION_URLS)
    await pool(functions, ITEM_CONCURRENCY, async (f) => {
      const body = await client.json("lambda", region, `/2021-10-31/functions/${f.name}/urls`);
      f.urls = (Array.isArray(body?.FunctionUrlConfigs) ? body.FunctionUrlConfigs : []).map((u: Json) => ({ authType: String(u.AuthType ?? "") }));
    });
  if (functions.length <= MAX_FUNCTION_URLS)
    await client.read("functionPolicies", () =>
      pool(functions, ITEM_CONCURRENCY, async (f) => {
        // No policy is a 404: only the account itself can invoke the function.
        const body = await client.optional(() => client.json("lambda", region, `/2015-03-31/functions/${f.name}/policy`));
        f.publicPolicy = body ? allowsAnyone(body.Policy) : false;
      }),
    );
  return functions.sort((a, b) => a.name.localeCompare(b.name));
}

// ---- CloudFront and Route 53

async function readDistributions(client: AwsClient): Promise<AwsDistribution[]> {
  const docs = await pages(
    (t) => client.xml("cloudfront", HOME_REGION, "cloudfront.amazonaws.com", "/2020-05-31/distribution", { MaxItems: "100", ...(t ? { Marker: t } : {}) }),
    (d) => text(d, "NextMarker"),
  );
  return docs
    .flatMap((d) => items(d, "Items"))
    .map((x) => {
      const cert = at(x, "ViewerCertificate");
      return {
        id: text(x, "Id") ?? "",
        domainName: (text(x, "DomainName") ?? "").toLowerCase(),
        enabled: bool(x, "Enabled") === true,
        aliases: items(x, "Aliases", "Items").map((a) => a.text.trim().toLowerCase()),
        viewerPolicies: [
          ...new Set([
            text(x, "DefaultCacheBehavior", "ViewerProtocolPolicy"),
            ...items(x, "CacheBehaviors", "Items").map((b) => text(b, "ViewerProtocolPolicy")),
          ]),
        ].flatMap((p) => p ?? []),
        minTls: text(cert, "MinimumProtocolVersion"),
        defaultCertificate: bool(cert, "CloudFrontDefaultCertificate") === true,
        waf: !!text(x, "WebACLId"),
        origins: items(x, "Origins", "Items").map((o) => ({
          domain: (text(o, "DomainName") ?? "").toLowerCase(),
          protocolPolicy: text(o, "CustomOriginConfig", "OriginProtocolPolicy"),
          s3: !!at(o, "S3OriginConfig") || /\.s3[.-]/.test(text(o, "DomainName") ?? ""),
          restricted: !!text(o, "OriginAccessControlId") || !!text(o, "S3OriginConfig", "OriginAccessIdentity"),
        })),
      };
    });
}

/** "assets.s3.amazonaws.com", "assets.s3.eu-west-1.amazonaws.com", "assets.s3-eu-west-1.amazonaws.com" → "assets". */
const s3Bucket = (domain: string) => /^(.+?)\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/.exec(domain)?.[1] ?? null;

/**
 * Marks S3 origins whose bucket doesn't exist: anyone could create a bucket with that name and serve it on the
 * distribution's hostnames. A bucket the account owns exists; for another, GetBucketLocation answers NoSuchBucket only
 * when there is none (any other answer, a refusal included, means it exists or can't be told).
 */
async function checkOriginBuckets(client: AwsClient, distributions: AwsDistribution[], owned: AwsBucket[] | null): Promise<AwsDistribution[]> {
  const ours = new Set((owned ?? []).map((b) => b.name));
  const verdicts = new Map<string, Promise<boolean | null>>();
  const missing = (bucket: string) => {
    if (ours.has(bucket)) return Promise.resolve(false);
    if (!verdicts.has(bucket))
      verdicts.set(
        bucket,
        client.s3(HOME_REGION, `/${bucket}`, { location: "" }).then(
          () => false,
          (e) => (e instanceof AwsError && e.code === "NoSuchBucket" ? true : e instanceof AwsError && e.denied ? false : null),
        ),
      );
    return verdicts.get(bucket)!;
  };
  for (const d of distributions)
    for (const o of d.origins) {
      const bucket = o.s3 ? s3Bucket(o.domain) : null;
      if (bucket) o.missingBucket = await missing(bucket);
    }
  return distributions;
}

const RECORD_TYPES = new Set(["A", "AAAA", "CNAME"]);
/** "www.example.com." → "www.example.com"; Route 53 writes "*" as "\052". */
const hostname = (s: string) =>
  s
    .replace(/\\(\d{3})/g, (_, o: string) => String.fromCharCode(parseInt(o, 8)))
    .replace(/\.$/, "")
    .toLowerCase();

async function readZones(client: AwsClient): Promise<AwsHostedZone[]> {
  const r53 = (path: string, query: Record<string, string>) => client.xml("route53", HOME_REGION, "route53.amazonaws.com", path, query);
  const docs = await pages(
    (t) => r53("/2013-04-01/hostedzone", { maxitems: "100", ...(t ? { marker: t } : {}) }),
    (d) => (bool(d, "IsTruncated") ? text(d, "NextMarker") : null),
  );
  const zones: AwsHostedZone[] = docs
    .flatMap((d) => items(d, "HostedZones"))
    .slice(0, MAX_ZONES)
    .map((z) => ({
      id: (text(z, "Id") ?? "").replace(/^\/hostedzone\//, ""),
      name: hostname(text(z, "Name") ?? ""),
      private: bool(z, "Config", "PrivateZone") === true,
      records: null,
    }));
  await pool(zones, REGION_CONCURRENCY, async (z) => {
    // Private zones answer only inside a VPC: nothing on the internet resolves them.
    if (z.private) return void (z.records = []);
    const recordDocs = await pages(
      (t) => r53(`/2013-04-01/hostedzone/${z.id}/rrset`, { maxitems: "300", ...(t ? { name: t.split(" ")[0], type: t.split(" ")[1] } : {}) }),
      (d) => (bool(d, "IsTruncated") && text(d, "NextRecordName") ? `${text(d, "NextRecordName")} ${text(d, "NextRecordType")}` : null),
    );
    z.records = recordDocs
      .flatMap((d) => items(d, "ResourceRecordSets"))
      .filter((r) => RECORD_TYPES.has(text(r, "Type") ?? ""))
      .map((r): AwsRecord => {
        const alias = text(r, "AliasTarget", "DNSName");
        return {
          name: hostname(text(r, "Name") ?? ""),
          type: text(r, "Type") ?? "",
          targets: alias ? [hostname(alias)] : items(r, "ResourceRecords").map((v) => hostname(text(v, "Value") ?? "")),
          alias: !!alias,
        };
      });
  });
  return zones.sort((a, b) => a.name.localeCompare(b.name));
}

async function pool<T>(list: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, list.length) }, async () => {
      while (next < list.length) await fn(list[next++]);
    }),
  );
}

export type { AwsSourceKey };
