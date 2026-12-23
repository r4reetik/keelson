// What an AWS scan collects: the fields checks read, typed from the AWS API
// references. Payloads are trimmed when they're read, so the inventory never holds
// a secret access key, a Lambda environment variable or a policy document: only
// what was concluded from them.

import type { AwsSourceKey } from "./sources.ts";
import type { Prefixes } from "../../core/aws-ranges.ts";
import type { ImageBacklog, ImageHighlights } from "../../core/images.ts";
import type { ImageProvenance, ImagesSnapshot, WorkloadLink } from "../../shared/images.ts";
import type { HostPackage, HostVuln } from "../../shared/hosts.ts";
import type { NetworkAcl, RouteRule } from "../../core/network-acl.ts";
import type { AwsOrgPolicyLink } from "../../shared/api.ts";
import type { DanglingLookups } from "../../core/dangling-dns.ts";
import type { DataKind } from "../../shared/attack.ts";

/** The name findings use for resources that aren't in a region (IAM, S3 settings, CloudFront, Route 53). */
export const GLOBAL = "Global";

export interface AwsAccessKey {
  /** The last four characters of the key ID, enough to find it in the console. */
  hint: string;
  active: boolean;
  createdAt: number | null;
  lastUsedAt: number | null;
}

export interface AwsUser {
  name: string;
  createdAt: number | null;
  /** Whether the user can sign in to the console; null when it couldn't be read. */
  console: boolean | null;
  passwordLastUsedAt: number | null;
  mfa: boolean | null;
  keys: AwsAccessKey[] | null;
}

/** Who holds administrator access, from the account's authorization details. */
export interface AwsAdmin {
  user: string;
  /** How: "AdministratorAccess", "group Admins", "inline policy". */
  via: string;
}

/** One principal a role's trust policy lets assume it. */
export interface AwsTrust {
  /** "*", an account ID, a role or user ARN, a service or a federated provider. */
  principal: string;
  kind: "anyone" | "account" | "service" | "federated";
  /** The statement has a Condition (an external ID, an organization, MFA…). */
  conditional: boolean;
  /**
   * For GitHub Actions (the token.actions.githubusercontent.com provider): the subjects the condition allows, lowercase,
   * such as "repo:org/app:ref:refs/heads/main" or "repo:org/*". An empty list means no subject condition: any repository.
   */
  github?: string[];
  /**
   * For any other OIDC provider (GitLab's, most often): the provider as the trust policy names it ("gitlab.com", or an
   * instance's own host) and the subjects its condition allows, lowercase, such as
   * "project_path:group/app:ref_type:branch:ref:main". An empty list means no subject condition.
   */
  oidc?: { host: string; subjects: string[] };
}

export interface AwsRole {
  name: string;
  trust: AwsTrust[];
  admin: boolean;
  /** Created by AWS for one of its services. */
  serviceLinked: boolean;
  /** Instance profiles that hand this role to EC2 instances. */
  profiles: string[];
  /** When the role was last assumed; null when never, or more than 400 days ago (AWS's tracking window). */
  lastUsedAt: number | null;
  /**
   * Why its policies' administrator access doesn't hold: "its permission boundary app-boundary", "the organization's
   * policy deny-iam". Absent when nothing limits it.
   */
  limit?: string | null;
}

export interface AwsPolicy {
  name: string;
  /** Allows every action on every resource. */
  fullAdmin: boolean;
  attachments: number;
}

export interface AwsEscalation {
  kind: "user" | "group" | "role";
  name: string;
  /** The policy that grants it: "the policy deploy-tools", "the inline policy ci". */
  via: string;
  /** The actions, or pairs of actions, that make it possible. */
  paths: string[];
  /** What takes some of its policies' paths away, when something does: "its permission boundary app-boundary". */
  limit?: string | null;
}

/**
 * An identity whose own policies would give it administrator access or a way to escalate, which a Deny in its policies,
 * its permission boundary or the organization's service control policies take away entirely: AID-013 passes it with why.
 */
export interface AwsLimited {
  kind: "user" | "group" | "role";
  name: string;
  /** What its policies alone would give it: "administrator access through the AdministratorAccess policy". */
  wouldHave: string;
  /** What takes it away: "its permission boundary app-boundary". */
  limit: string;
}

/**
 * What an identity's own policies and its permission boundary allow, reduced to the actions escalation and administrator
 * access are judged by (DANGEROUS in ./policy.ts). Held in memory for one scan, so the organization's service control
 * policies, which another account's scan reads, can be applied when checks run. Never stored.
 */
export interface AwsIdentityPower {
  kind: "user" | "group" | "role";
  name: string;
  /** Created by AWS for one of its services: service control policies don't apply to it, and it isn't judged for escalation. */
  serviceLinked?: boolean;
  /** How its policies grant administrator access (a policy that allows everything, or all of IAM, or a group with one), or null. */
  adminVia: string | null;
  /** Each action its policies allow, with the policies that do ("the policy deploy", "the group Admins"). */
  grants: Record<string, string[]>;
  /** For a user: what its own policies allow, without its groups'. Its escalation paths are its own; each group is judged as a group. */
  ownGrants?: Record<string, string[]>;
  /** Each action a Deny in its policies takes back, with the policies that do. */
  denies: Record<string, string[]>;
  /** Its permission boundary, reduced: null without one, undefined when its document couldn't be read (then it isn't applied). */
  boundary?: { name: string; allow: string[]; deny: string[] } | null;
  /** The data its policies let it read or change, by kind: names, or "*" for every one, before any limit (dataOf in ./policy.ts). */
  data?: Partial<Record<DataKind, string[]>>;
}

/** The AWS Organization the account belongs to, from DescribeOrganization. */
export interface AwsOrganization {
  id: string;
  managementAccount: string;
  /**
   * What the organization's service and resource control policies take away from each account, when this account could
   * read them (the management account, or a delegated administrator for policies). Null otherwise.
   */
  policies: AwsOrgPolicyLink[] | null;
}

/** What the organization's policies take away from this account, as checks apply them (./limits.ts). */
export interface AwsOrgLimits {
  /** Each action a service control policy takes away, with the policy that does. */
  scp: Record<string, string>;
  /** Each service whose resources a resource control policy keeps from anyone outside the organization, with the policy. */
  rcp: Record<string, string>;
}

export interface PublicAccessBlock {
  blockPublicAcls: boolean;
  ignorePublicAcls: boolean;
  blockPublicPolicy: boolean;
  restrictPublicBuckets: boolean;
}

export interface AwsBucket {
  name: string;
  region: string;
  /** undefined: unreadable. null: the bucket has no setting of its own. */
  block: PublicAccessBlock | null | undefined;
  /** Whether AWS judges the bucket policy public. null: no policy. undefined: unreadable. */
  policyPublic: boolean | null | undefined;
  /** Groups the ACL grants access to: "everyone", "any AWS account". undefined: unreadable. */
  aclPublic: string[] | undefined;
  /**
   * What its bucket policy says, reduced to what checks need: the other AWS accounts it allows, and whether it refuses
   * plain HTTP. null: no policy. undefined: unreadable. The policy itself is never kept.
   */
  policy?: { otherAccounts: string[]; deniesHttp: boolean } | null;
}

export interface AwsSecurityGroup {
  id: string;
  name: string;
  vpcId: string | null;
  /** Inbound rules that allow the whole internet (0.0.0.0/0 or ::/0). */
  open: { protocol: string; from: number | null; to: number | null; cidr: string }[];
  /**
   * Every inbound rule that names an address range, one range each (0.0.0.0/0 included), with the entries of the
   * managed prefix lists its rules name once they are read: what known addresses label. Rules that name another
   * security group aren't addresses and aren't here.
   */
  inbound?: { protocol: string; from: number | null; to: number | null; cidr: string }[];
  /**
   * Who else its inbound rules let reach ports 80 and 443: Cloudflare's ranges, or other public ranges. Managed prefix
   * lists count by their entries; `prefixLists` holds the ones whose entries couldn't be read. Private ranges and
   * other security groups don't count. The ranges themselves are in `inbound`. Absent when it wasn't worked out,
   * which is never taken to mean "nobody".
   */
  webFrom?: { cloudflare: boolean; other: boolean; prefixLists: string[] };
}

/** A network ACL, its rules in rule-number order, and the subnets it filters. */
export interface AwsNetworkAcl extends NetworkAcl {
  vpcId: string | null;
  subnets: string[];
}

/** A route table reduced to where replies to the internet go (RouteRule), and the subnets it serves: `main` serves every other subnet of its VPC. */
export interface AwsRouteTable {
  id: string;
  vpcId: string | null;
  main: boolean;
  subnets: string[];
  routes: RouteRule[];
  /** Instances and network interfaces its default route sends traffic through: NAT instances and appliances. Absent in older scans. */
  forwarders?: string[];
  /** The NAT gateway its default route goes out through. Absent in older scans. */
  natGateway?: string | null;
}

export interface AwsInstance {
  id: string;
  name: string | null;
  running: boolean;
  publicIp: string | null;
  vpcId: string | null;
  securityGroups: string[];
  /** IMDSv2 is required (HttpTokens = required). null: the metadata service is off. */
  imdsV2: boolean | null;
  /** The instance profile attached to it, which names the role its software runs as. */
  profile: string | null;
  /** The kind of credential found in its start-up script (user data). null: none. undefined: not read. The script itself is never kept. */
  userDataSecret: string | null | undefined;
  /** How many network hops the metadata service's answers survive: above 1, containers on the instance reach it. */
  hopLimit?: number | null;
  /** The EKS cluster it is a node of, from the tags EKS, Karpenter and node groups put on it. */
  cluster?: string | null;
  /** The subnet of its primary network interface, whose network ACL and route table filter what reaches it. Absent in older scans. */
  subnetId?: string | null;
  /** Its private address, which its hostname is made from ("ip-10-0-1-5"). Absent in older scans. */
  privateIp?: string | null;
}

/** A network interface: what a security group is really attached to, and whether it has a public address. */
export interface AwsInterface {
  id: string;
  publicIp: string | null;
  securityGroups: string[];
  /** What owns it: "instance", "load balancer", "database", "NAT gateway", "Lambda", or AWS's own type. */
  kind: string;
  /** The instance ID, or AWS's description of the owner. */
  owner: string | null;
  /** Its primary private address, which a load balancer's IP target names. */
  privateIp?: string | null;
  /** Its subnet, whose network ACL and route table filter what reaches it. Absent in older scans. */
  subnetId?: string | null;
}

/** A public NAT gateway: machines in private subnets go out through its addresses. */
export interface AwsNatGateway {
  id: string;
  name: string | null;
  publicIps: string[];
}

/** An Elastic IP and what it is attached to. */
export interface AwsElasticIp {
  ip: string;
  name: string | null;
  interfaceId: string | null;
  instanceId: string | null;
  /** The AWS service that manages it ("alb", "nlb", "rnat", "rds"), or null. */
  managedBy: string | null;
}

export interface AwsDatabase {
  id: string;
  engine: string;
  public: boolean;
  encrypted: boolean;
  backupDays: number;
  /** Clients must connect with TLS (rds.force_ssl, require_secure_transport). null: unknown. */
  tlsRequired?: boolean | null;
  /** Its parameter group, or its cluster's for Aurora. */
  parameterGroup?: string | null;
  cluster?: string | null;
  /** A read replica: its backups are the source database's. */
  replica: boolean;
  vpcId: string | null;
  securityGroups: string[];
  port: number | null;
  /** RDS keeps a standby in another Availability Zone. null when AWS didn't say. A cluster is judged by its instances' zones. */
  multiAz?: boolean | null;
  /** The Availability Zone it is in. */
  zone?: string | null;
  /** The subnets of its subnet group: its interface is in one of them. Absent in older scans. */
  subnets?: string[];
}

export interface AwsListener {
  port: number | null;
  protocol: string;
  sslPolicy: string | null;
  /** The default action sends visitors to HTTPS. */
  redirects: boolean;
  arn?: string;
  /** Classic load balancers: the port on the instances that the listener forwards to. */
  instancePort?: number | null;
  /**
   * How the listener routes requests, in the order the load balancer tries them, the default last. Read from
   * DescribeRules for application load balancers, from the default actions for the others. Undefined: not read;
   * null: couldn't be read.
   */
  rules?: AwsRule[] | null;
}

/** One listener rule, reduced to what decides where a request goes. A header condition keeps its name, never its values. */
export interface AwsRule {
  /** The rule's priority, or "default". */
  priority: string;
  /** Host header values it matches, as AWS writes them (with * and ? wildcards); empty: any host. */
  hosts: string[];
  paths: string[];
  /** Its other conditions, by kind: "source IP 10.0.0.0/8", "header X-Origin-Verify", "query string", "method POST". */
  conditions: string[];
  action: "forward" | "redirect" | "fixed-response" | "other";
  /** Visitors sign in through Cognito or an OpenID Connect provider before the request is forwarded. */
  authenticates: boolean;
  /** A redirect's destination ("HTTPS", "https://other.example") or a fixed response's status code. */
  detail: string | null;
  /** The target groups it forwards to, by ARN. A classic load balancer's single route uses "classic". */
  targetGroups: string[];
}

/** A target group and what is registered in it. */
export interface AwsTargetGroup {
  arn: string;
  name: string;
  protocol: string | null;
  port: number | null;
  /** "instance", "ip", "lambda" or "alb". */
  type: string;
  /** Registered targets and their health state; null when they couldn't be read (or past the limit). */
  targets: { id: string; port: number | null; health: string | null }[] | null;
}

export interface AwsLoadBalancer {
  name: string;
  dnsName: string;
  type: string;
  internetFacing: boolean;
  vpcId: string | null;
  /** Empty for network load balancers without their own groups: their targets' groups decide. */
  securityGroups: string[];
  /** Whether access logs are written; null when it couldn't be read. */
  accessLogs: boolean | null;
  arn?: string;
  /** How it handles requests that could be read two ways (desync mitigation): "monitor", "defensive", "strictest". */
  desync?: string | null;
  listeners: AwsListener[] | null;
  /** Classic load balancers: the instances registered with it. */
  instances?: string[];
  /** The subnets its nodes are in, whose network ACLs and route tables filter what reaches its listeners. Absent in older scans. */
  subnets?: string[];
}

export interface AwsFunction {
  name: string;
  runtime: string | null;
  /** The name of its execution role. */
  role: string | null;
  /** Function URLs by auth type ("NONE", "AWS_IAM"); null when they couldn't be read. */
  urls: { authType: string }[] | null;
  /** Its resource policy lets anyone invoke it. null: unread. */
  publicPolicy?: boolean | null;
  /**
   * A credential found in its environment variables: the variable's name and the kind, never the value. `likely` when only
   * the name says so. null: none found.
   */
  envSecret?: FoundSecret | null;
}

/** A credential found in configuration text or variables: where, and what kind. The value is never kept. */
export interface FoundSecret {
  /** The variable or field it was found in. */
  where: string;
  kind: string;
  /** Only the name looks like a secret; the value matched no known credential format. */
  likely: boolean;
}

/**
 * Something whose configuration was scanned for credentials (a stack, a job definition, a service): every place one was
 * found, never a value.
 */
export interface ScannedConfig {
  name: string;
  /** What its console link needs when the name isn't enough: an ARN or an ID. */
  id?: string;
  /** Null when it wasn't read: past the first MAX_ITEMS of the region. */
  found: FoundSecret[] | null;
  /** Only part of it was read (a stack without its template, an app without its branches): it can fail, never pass. */
  partial?: boolean;
}

/** A CloudTrail trail that records this region: its own, a multi-region trail or an organization's. */
export interface AwsTrail {
  arn: string;
  name: string;
  homeRegion: string;
  multiRegion: boolean;
  organization: boolean;
  /** Belongs to this account, not to the organization's management account. */
  own: boolean;
  /** null: its status couldn't be read (an organization trail, from a member account). */
  logging: boolean | null;
  validation: boolean;
  /** The bucket its logs go to, and the prefix they are under there. */
  bucket?: string | null;
  prefix?: string | null;
  /** The soonest the bucket's lifecycle rules delete its logs (governance.ts). null: no rule does. undefined: not known. */
  expiry?: AwsLogExpiry | null;
}

/** When a lifecycle rule deletes a trail's logs: their age in days, or for a rule with a date, the days until it and the date. */
export interface AwsLogExpiry {
  days: number;
  date: string | null;
}

/** Amazon Bedrock in a region, reduced: never an agent's instructions or prompts. */
export interface AwsBedrock {
  /** What is set up, in words ("2 agents", "1 guardrail"). Empty: Bedrock isn't in use beyond calling its models. */
  uses: string[];
  /** Whether model invocations are logged; null when nothing is set up (not asked) or the answer doesn't say. */
  logging: boolean | null;
  /** Agents that can answer. `guardrail`: whether the agent names one; null when it couldn't be told. */
  agents: { id: string; name: string; guardrail: boolean | null }[];
}

/** The guardrail the account enforces on Bedrock's invocations in a region: for every model, for some, or none. null: unknown. */
export interface AwsGuardrails {
  enforced: "all" | "some" | "none" | null;
}

/** A customer managed KMS key. AWS managed keys rotate themselves and aren't kept. */
export interface AwsKey {
  id: string;
  description: string | null;
  enabled: boolean;
  /** Symmetric encryption keys with AWS-made key material: the only kind that can rotate automatically. */
  rotatable: boolean;
  rotation: boolean | null;
  deletionDate: number | null;
  /** Its key policy lets any principal use it without a condition. null: unread. */
  publicPolicy: boolean | null;
}

export interface AwsCertificate {
  /** The last part of its ARN. */
  id: string;
  domain: string;
  type: string;
  inUse: boolean;
  notAfter: number | null;
  /** AWS renews it on its own: issued by ACM and eligible for renewal. */
  renews: boolean;
}

export interface AwsSecret {
  name: string;
  createdAt: number | null;
  changedAt: number | null;
  accessedAt: number | null;
  rotation: boolean;
  /** Its resource policy lets any principal read it. null: unread. */
  publicPolicy: boolean | null;
}

export interface AwsRepository {
  name: string;
  /** Images are scanned when pushed, by the repository's setting or a registry rule. */
  scanned: boolean;
  immutableTags: boolean;
  /** Its repository policy lets anyone pull or push. null: unread. */
  publicPolicy: boolean | null;
  /** Its images that are tagged or were pulled lately; null when they couldn't be listed, undefined when not read. */
  images?: AwsRepoImage[] | null;
}

export interface AwsRepoImage {
  digest: string;
  tags: string[];
  pushedAt: string | null;
  /** When it was last pulled; AWS records it at most once a day. */
  pulledAt: string | null;
  /** It is an index: a list of images, one per platform, with their build attestations beside them. */
  index?: boolean;
  /** The platforms an index has an image for ("linux/arm64"), once its manifest was read. */
  platforms?: string[];
  /** What the index's build attestation says built it, once it was read. */
  provenance?: ImageProvenance;
}

/** An ECS service: what it runs and how the internet could reach it. */
export interface AwsService {
  name: string;
  cluster: string;
  /** "family:revision". */
  taskDefinition: string;
  running: number | null;
  /** Its tasks get a public address (awsvpc networking with assignPublicIp); null when its tasks use their instance's network. */
  publicIp: boolean | null;
  securityGroups: string[];
  /** Target groups its tasks are registered in, by ARN, and classic load balancers by name. */
  targetGroups: string[];
  classicLoadBalancers: string[];
  /** The subnets its tasks are placed in (awsvpc networking). Absent in older scans. */
  subnets?: string[];
}

/** An ECS task definition that a service runs. */
export interface AwsTaskDefinition {
  /** "family:revision". */
  name: string;
  services: string[];
  privileged: string[];
  /** Host namespaces it shares: "network", "process", "IPC". */
  hostNamespaces: string[];
  secret: FoundSecret | null;
  /** Each container's image, as the task definition writes it. */
  containers?: { name: string; image: string }[];
  /** The IAM role its tasks run as (its task role), by name; null without one. Absent in a scan from before it was read. */
  taskRole?: string | null;
}

export interface AwsKubernetes {
  name: string;
  version: string | null;
  /** The API endpoint can be reached from the internet. */
  publicEndpoint: boolean;
  /** …from any address (publicAccessCidrs includes 0.0.0.0/0). */
  openToAll: boolean;
  /** The ranges the public endpoint accepts (0.0.0.0/0 when it names none); empty without a public endpoint. */
  publicAccessCidrs?: string[];
  secretsEncrypted: boolean;
  auditLogs: boolean;
  /** AWS's support status of its version: "STANDARD_SUPPORT", "EXTENDED_SUPPORT", "UNSUPPORTED"; null when unknown. */
  versionStatus: string | null;
  /** How the cluster learns who an IAM identity is: "API", "API_AND_CONFIG_MAP" or "CONFIG_MAP"; null when unknown. */
  authenticationMode?: string | null;
  /** Its access entries; null when they couldn't be read, undefined when not read at all. */
  accessEntries?: EksAccessEntry[] | null;
  /** Its EKS Pod Identity associations: which service account acts as which IAM role. null when unread. */
  podIdentities?: { namespace: string; serviceAccount: string; roleArn: string }[] | null;
  /** What its own Kubernetes API says; null when Keelson couldn't read it (`insideError` says why), undefined when not read at all. */
  inside?: KubeInside | null;
  insideError?: KubeReadError | null;
}

/** Why a cluster's Kubernetes API wasn't read: not let in, couldn't be reached, or anything else, with the cluster's own words. */
export interface KubeReadError {
  kind: "refused" | "unreachable" | "error";
  message: string;
}

/** Who an access entry lets into a cluster, and what it lets them do there. */
export interface EksAccessEntry {
  principalArn: string;
  /** "STANDARD", or one of the types EKS uses for nodes ("EC2_LINUX", "FARGATE_LINUX"…). */
  type: string;
  /** The Kubernetes groups it puts the identity in, which RBAC bindings name. */
  groups: string[];
  /** The access policies associated with it, and whether each covers the whole cluster (not only some namespaces). */
  policies: { arn: string; cluster: boolean }[];
}

/** The kinds of workload Keelson reads from a cluster. Jobs and pods only when nothing owns them. */
export type KubeWorkloadKind = "Deployment" | "StatefulSet" | "DaemonSet" | "CronJob" | "Job" | "Pod";

/** A workload, reduced from its pod template as it is read: environment variable values and annotations are never kept. */
export interface KubeWorkload {
  kind: KubeWorkloadKind;
  namespace: string;
  name: string;
  /** Copies ready now, where Kubernetes says. */
  running: number | null;
  serviceAccount: string;
  /** Whether its pods get the service account's token: the pod's own setting, else the service account's, else yes. */
  automountToken: boolean;
  /** Its pods' labels, which Services select. */
  labels: Record<string, string>;
  /** Every container's image, init containers included. */
  containers: { name: string; image: string }[];
  /** Why it can reach the node it runs on: "privileged container app", "the host's network", "hostPath / (read-only)". */
  hostAccess: string[];
  /** Every entry of `hostAccess` is a read-only mount. */
  hostAccessReadOnly: boolean;
  /** Ports opened on the node itself (hostPort), or every port of the node's (hostNetwork). */
  hostPorts: number[];
  hostNetwork: boolean;
  /** A credential in an environment variable's literal value: where and what kind. The value is never kept. */
  secret: FoundSecret | null;
}

export interface KubeService {
  namespace: string;
  name: string;
  /** "ClusterIP", "NodePort", "LoadBalancer" or "ExternalName". */
  type: string;
  /** The labels of the pods it sends to; null when it selects none (its endpoints are set by hand). */
  selector: Record<string, string> | null;
  ports: { port: number; protocol: string }[];
  /** The load balancer's DNS names (or addresses) Kubernetes reports for it. */
  hostnames: string[];
  /** loadBalancerSourceRanges: who the load balancer lets in; empty means anyone. */
  sourceRanges: string[];
  /** What its annotations say the load balancer is; null when they don't. */
  scheme: "internet-facing" | "internal" | null;
}

export interface KubeIngress {
  namespace: string;
  name: string;
  /** The Services it routes to, in its namespace. */
  services: string[];
  /** The load balancer's DNS names (or addresses) Kubernetes reports for it. */
  hostnames: string[];
  scheme: "internet-facing" | "internal" | null;
}

/** What a role amounts to, judged from its rules as they're read. The rules themselves aren't kept. */
export interface KubePowers {
  /** Every verb on every resource: cluster-admin, or a copy of it. */
  admin: boolean;
  /** Ways to take over whatever the binding reaches: "create pods", "exec into pods", "impersonate", "bind roles"… */
  takeover: string[];
  /** Reads Secrets. */
  secrets: boolean;
  /** Allows anything beyond the API's discovery endpoints. */
  any: boolean;
}

export interface KubeBinding {
  kind: "ClusterRoleBinding" | "RoleBinding";
  /** A RoleBinding's namespace: what it reaches. Null for a ClusterRoleBinding, which reaches the whole cluster. */
  namespace: string | null;
  name: string;
  /** The role it binds, "ClusterRole/<name>" or "Role/<name>". */
  role: string;
  subjects: { kind: string; name: string; namespace: string | null }[];
  powers: KubePowers;
}

/** An EKS cluster as its own Kubernetes API describes it (src/providers/aws/kubernetes.ts). */
export interface KubeInside {
  workloads: KubeWorkload[];
  services: KubeService[];
  ingresses: KubeIngress[];
  /** Each service account and the IAM role its eks.amazonaws.com/role-arn annotation names (IRSA). */
  serviceAccounts: { namespace: string; name: string; roleArn: string | null }[];
  /** Role bindings of both kinds; null when RBAC couldn't be read (AmazonEKSViewPolicy can't). */
  bindings: KubeBinding[] | null;
  /** The aws-auth ConfigMap's mappings of IAM identities to groups; null when it couldn't be read or isn't there. */
  awsAuth: { arn: string; groups: string[] }[] | null;
  /** Kinds Keelson wasn't allowed to list ("ingresses", "rolebindings"…), and kinds cut short at the page limit. */
  forbidden: string[];
  truncated: string[];
}

export interface AwsWebAcl {
  name: string;
  arn: string;
  scope: "REGIONAL" | "CLOUDFRONT";
  rules: number;
  /** null: unread. */
  logging: boolean | null;
  /** The application load balancers it protects, by ARN. */
  loadBalancers: string[];
}

export interface AwsSearchDomain {
  name: string;
  /** Inside a VPC: not reachable from the internet. */
  vpc: boolean;
  /** Its access policy lets anyone in without a condition. */
  openPolicy: boolean;
  /** The addresses an Allow for "*" in its access policy admits ("0.0.0.0/0" when it lets anyone in), or null when none does. */
  policyRanges?: string[] | null;
  /** Fine-grained access control is on: users still need to sign in. */
  fineGrained: boolean;
  encryptedAtRest: boolean;
  nodeToNode: boolean;
  enforceHttps: boolean;
  /** The minimum TLS version is 1.2 or later. */
  tls12: boolean;
}

export interface AwsKafka {
  name: string;
  public: boolean;
  unauthenticated: boolean;
  /** Clients may connect without TLS. */
  plaintext: boolean;
}

export interface AwsLaunchTemplate {
  id: string;
  name: string;
  /** Of its default version. null: the metadata service is off, or not set (the AMI's default applies). */
  imdsV2: boolean | null;
  /** The kind of credential found in its start-up script; null when none. The script is never kept. */
  userDataSecret: string | null;
}

/** Where an API Gateway route sends a request. Names only: never an ARN, and an HTTP target by its host alone. */
export interface AwsApiTarget {
  /** "lambda" (a function), "loadBalancer" (through a VPC link), "http" (an address), "aws" (another service), "mock", or "private" (a VPC link to something else). */
  kind: "lambda" | "loadBalancer" | "http" | "aws" | "mock" | "private";
  /** The function's or load balancer's name, the HTTP target's host, or the AWS service; empty for a mock. */
  id: string;
  /** The function is another account's. */
  elsewhere?: true;
}

export interface AwsApiRoute {
  /** "POST /orders", "ANY /{proxy+}", "$default", "$connect". */
  route: string;
  /** "NONE", "AWS_IAM", "CUSTOM", "COGNITO_USER_POOLS" or "JWT". */
  auth: string;
  /** The caller must send an API key. */
  apiKey: boolean;
  target: AwsApiTarget | null;
}

export interface AwsApi {
  id: string;
  name: string;
  kind: "REST" | "HTTP" | "WEBSOCKET";
  /** Where it answers: EDGE and REGIONAL to anyone on the internet, PRIVATE only through VPC endpoints. HTTP and WebSocket APIs are REGIONAL. */
  endpoint: "EDGE" | "REGIONAL" | "PRIVATE";
  /** Its default endpoint (`<id>.execute-api.<region>.amazonaws.com`) answers. */
  executeApi: boolean;
  /**
   * What its resource policy leaves of "anyone" (policy.ts, apiCallers): everyone, the address ranges it lets in, or
   * fewer (a VPC endpoint, an organization, named accounts). null without a policy. The policy itself is never kept.
   */
  policy: { anyone: boolean; ranges: string[] | null; otherAccounts: number } | null;
  /** null when they weren't read: past MAX_ITEMS APIs in the region, or refused on their own. */
  routes: AwsApiRoute[] | null;
  /** Its stages; a REST stage says whether a WAF web ACL filters it. null when unread. */
  stages: { name: string; webAcl: boolean; clientCertificate: boolean }[] | null;
}

export interface AwsApiDomain {
  name: string;
  endpoint: "EDGE" | "REGIONAL" | "PRIVATE";
  /** What DNS points the name at: the CloudFront distribution AWS runs for an edge one, the regional d-… name otherwise. Null for a private one. */
  target: string | null;
  /** Its TLS security policy: "TLS_1_0", "TLS_1_2" or one of the newer named ones. */
  tls: string | null;
  /** Callers must present a client certificate (mutual TLS). */
  mtls: boolean;
  /** The APIs mapped under it, by ID, with the base path ("" for the root) and stage. null when unread. */
  mappings: { api: string; path: string; stage: string | null }[] | null;
}

export interface AwsRegion {
  name: string;
  securityGroups: AwsSecurityGroup[] | null;
  instances: AwsInstance[] | null;
  ebsEncryptionByDefault: boolean | null;
  publicSnapshots: string[] | null;
  publicImages: { id: string; name: string | null }[] | null;
  vpcs: { id: string; isDefault: boolean; flowLogs: boolean | null }[] | null;
  databases: AwsDatabase[] | null;
  loadBalancers: AwsLoadBalancer[] | null;
  /** Target groups of the region's load balancers; null when unread, undefined when not read at all. */
  targetGroups?: AwsTargetGroup[] | null;
  functions: AwsFunction[] | null;
  /** Every network interface in the region; null when unreadable. */
  interfaces: AwsInterface[] | null;
  /**
   * Network ACLs and route tables, with the subnets each serves: what filters traffic to a security group's rules again
   * (src/providers/aws/paths.ts). null when unreadable, undefined in scans from before they were read; either way
   * reachability is judged from security groups alone, as it was.
   */
  networkAcls?: AwsNetworkAcl[] | null;
  routeTables?: AwsRouteTable[] | null;
  /** Elastic IPs allocated in the region, attached or not; null when unreadable. */
  addresses: string[] | null;
  /** The same Elastic IPs with what each is attached to (holders.ts). Undefined in scans from before it was kept. */
  elasticIps?: AwsElasticIp[] | null;
  /** Public NAT gateways; null when unreadable, undefined in scans from before they were read. */
  natGateways?: AwsNatGateway[] | null;
  /** Lightsail's instances and static IPs: public addresses EC2 doesn't list. null when unreadable, undefined in older scans. */
  lightsail?: { what: string; ip: string }[] | null;
  /** CloudFront domain names AWS runs for API Gateway custom domains: they aren't in the account's distributions. null when unreadable. */
  apiDomains: string[] | null;
  /**
   * API Gateway's custom domain names, with the name DNS points at and the APIs mapped under each (apigateway.ts). null
   * when unreadable, undefined in scans from before they were read.
   */
  apiCustomDomains?: AwsApiDomain[] | null;
  /** API Gateway's REST, HTTP and WebSocket APIs (apigateway.ts). null when unreadable, undefined in scans from before they were read. */
  apis?: AwsApi[] | null;
  /** Whether a GuardDuty detector is on; null when it couldn't be read. */
  guardDuty: boolean | null;
  /**
   * GuardDuty's active findings of medium severity and above, the most severe first, at most MAX_THREATS (detectors.ts).
   * Empty where no detector is on; null when unreadable, undefined in scans from before they were read.
   */
  threats?: AwsThreat[] | null;
  /** IAM Access Analyzer's analyzers in the region and their active findings (detectors.ts). Same nulls as `threats`. */
  accessAnalysis?: AwsAccessAnalysis | null;
  // Every field below is null when it couldn't be read, and empty where the service isn't offered.
  trails?: AwsTrail[] | null;
  bedrock?: AwsBedrock | null;
  guardrails?: AwsGuardrails | null;
  /** Whether AWS Config is recording. */
  configRecording?: boolean | null;
  keys?: AwsKey[] | null;
  certificates?: AwsCertificate[] | null;
  secrets?: AwsSecret[] | null;
  repositories?: AwsRepository[] | null;
  taskDefinitions?: AwsTaskDefinition[] | null;
  /** ECS services; null when unread, like the task definitions they run. */
  services?: AwsService[] | null;
  kubernetes?: AwsKubernetes[] | null;
  tables?: { name: string; pitr: boolean | null }[] | null;
  userPools?: { id: string; name: string; mfa: string }[] | null;
  /** `guestRole`: the role anyone gets when guest access is on. */
  identityPools?: { id: string; name: string; guest: boolean; guestRole: string | null }[] | null;
  webAcls?: AwsWebAcl[] | null;
  /** Systems Manager documents the account owns, and whether they are shared with everyone. */
  documents?: { name: string; public: boolean }[] | null;
  buildProjects?: { name: string; public: boolean; secret: FoundSecret | null }[] | null;
  /** CloudFormation stacks: parameters (not NoEcho ones), outputs and the template, scanned for credentials. */
  stacks?: ScannedConfig[] | null;
  /** Parameter Store: how many parameters there are, and the plain-text ones named like a secret (names and types, never values). */
  parameters?: { count: number; plain: { name: string; type: string }[] } | null;
  /** Elastic Beanstalk environments' environment properties. */
  beanstalkEnvironments?: ScannedConfig[] | null;
  /** AWS Batch job definitions' container environment, across their active revisions. */
  batchJobs?: ScannedConfig[] | null;
  /** Step Functions state machines' definitions. */
  stateMachines?: ScannedConfig[] | null;
  /** Glue jobs' default and non-overridable arguments. */
  glueJobs?: ScannedConfig[] | null;
  /** Amplify apps' and their branches' environment variables. */
  amplifyApps?: ScannedConfig[] | null;
  /** App Runner services' runtime environment variables and build and start commands. */
  appRunnerServices?: ScannedConfig[] | null;
  eventBuses?: { name: string; public: boolean }[] | null;
  notebooks?: { name: string; internet: boolean }[] | null;
  searchDomains?: AwsSearchDomain[] | null;
  caches?: { id: string; engine: string; transit: boolean; atRest: boolean }[] | null;
  /** Redshift clusters. `securityGroups` and `port` say who its public endpoint lets in; absent in an inventory read before they were kept. */
  warehouses?: { id: string; public: boolean; encrypted: boolean; securityGroups?: string[]; port?: number | null }[] | null;
  topics?: { name: string; public: boolean }[] | null;
  /** SNS subscriptions that deliver over plain HTTP: the topic and the endpoint's host, never its path. */
  httpSubscriptions?: { topic: string; host: string }[] | null;
  queues?: { name: string; public: boolean }[] | null;
  brokers?: { name: string; engine: string; public: boolean }[] | null;
  kafka?: AwsKafka[] | null;
  fileSystems?: { id: string; name: string | null; encrypted: boolean }[] | null;
  launchTemplates?: AwsLaunchTemplate[] | null;
  /** Volumes attached to an instance that aren't encrypted. */
  unencryptedVolumes?: { id: string; instance: string | null }[] | null;
  /** The account's blocks on sharing snapshots and images publicly in this region: AWS's state names. */
  sharingBlocks?: { snapshots: string; images: string } | null;
  transitGateways?: { id: string; autoAccept: boolean }[] | null;
  /** Manual database snapshots, and whether anyone may restore them. */
  dbSnapshots?: { id: string; cluster: boolean; public: boolean }[] | null;
}

export interface AwsDistribution {
  id: string;
  domainName: string;
  enabled: boolean;
  aliases: string[];
  /** Viewer protocol policies across its behaviours ("allow-all", "redirect-to-https", "https-only"). */
  viewerPolicies: string[];
  minTls: string | null;
  defaultCertificate: boolean;
  waf: boolean;
  /**
   * `restricted`: an S3 origin read through origin access control (or the older origin access identity), so the bucket can
   * stay private. `missingBucket`: the S3 origin's bucket doesn't exist (anyone could create it); null when unknown.
   */
  origins: { domain: string; protocolPolicy: string | null; s3: boolean; restricted: boolean; missingBucket?: boolean | null }[];
}

export interface AwsRecord {
  name: string;
  type: string;
  /** Record values, or the alias target. Trailing dots removed, lowercase. */
  targets: string[];
  alias: boolean;
}

export interface AwsHostedZone {
  id: string;
  name: string;
  private: boolean;
  records: AwsRecord[] | null;
  /** NS records below the zone's apex: the subdomains it delegates, with their nameservers. Absent from scans made before they were read. */
  delegations?: { name: string; ns: string[] }[];
}

export interface AwsInventory {
  accountId: string;
  /** The account alias, when it has one. */
  accountName: string | null;
  now: number;
  unreadable: AwsSourceKey[];
  /** The IAM user or role Keelson signs in to this account as: what an EKS access entry names to let it in. Null when unknown. */
  identityArn?: string | null;
  /** Whether the access key belongs to the root user. */
  rootKey: boolean;
  root: { mfa: boolean; accessKeys: boolean; users: number } | null;
  /** undefined: unreadable. null: the account has no password policy. */
  passwordPolicy:
    | { minLength: number; symbols: boolean; numbers: boolean; uppercase: boolean; lowercase: boolean; reusePrevention: number | null }
    | null
    | undefined;
  users: AwsUser[] | null;
  admins: AwsAdmin[] | null;
  roles: AwsRole[] | null;
  policies: AwsPolicy[] | null;
  /**
   * Users, groups and roles whose own policies let them give themselves more access (iam:CreatePolicyVersion,
   * iam:PassRole with a way to run code…), without already being administrators. From customer managed and inline
   * policies; null when unread.
   */
  escalations?: AwsEscalation[] | null;
  /** Identities whose policies would give them administrator access or a way to escalate, which their limits take away. */
  limited?: AwsLimited[] | null;
  /** What each identity's policies and boundary allow, for the organization's policies to be applied at check time. Never stored. */
  iamPowers?: AwsIdentityPower[] | null;
  /** The organization the account is in: null when it isn't in one, undefined when that couldn't be read. */
  organization?: AwsOrganization | null;
  /** The organization's policies as they apply to this account, set when checks run (./limits.ts); absent when unknown. */
  orgLimits?: AwsOrgLimits | null;
  /** undefined: unreadable. null: never set. */
  s3Block: PublicAccessBlock | null | undefined;
  buckets: AwsBucket[] | null;
  /** Regions that were read. */
  regions: AwsRegion[];
  /** Enabled regions that refused the access key (a service control policy, usually): nothing there was evaluated. */
  skippedRegions: string[];
  distributions: AwsDistribution[] | null;
  /** Whether AWS has an alternate contact for security; null when unknown. Who it is is never kept. */
  securityContact?: boolean | null;
  /** IAM server certificates (for load balancers and CloudFront before ACM). */
  serverCertificates?: { name: string; expiresAt: number | null }[] | null;
  hostedZones: AwsHostedZone[] | null;
  /** What public DNS says about the public zones' CNAME targets and delegated subdomains (src/core/dangling-dns.ts); absent when not asked. */
  dangling?: DanglingLookups | null;
  /** Addresses this account was seen to give up on earlier scans, with when (set by the provider from the previous scan). */
  released: { ip: string; at: string }[];
  /** AWS's published EC2 address ranges, to recognise a record that points at an AWS address. Held for the scan, never stored. */
  ec2Prefixes: Prefixes | null;
  /** Global Accelerator's accelerators with their static addresses. null when unreadable, undefined in older scans. */
  accelerators?: { name: string; ips: string[] }[] | null;
  /** The images this scan looked at and what Trivy found in each, with the workloads known in the entity (set by the provider). */
  images?: { snapshot: ImagesSnapshot; scans: Map<string, ImageHighlights>; workloads: WorkloadLink[]; later?: ImageBacklog | null };
  /** What is known from inside the running instances (./hosts.ts): one entry per instance whose inside was read. Undefined: not read. */
  hosts?: AwsHost[];
}

/**
 * What is known from inside an EC2 instance: Amazon Inspector's package vulnerability findings where Inspector scans it,
 * else Systems Manager's inventory of installed packages matched with Grype. Only conclusions are kept.
 */
export interface AwsHost {
  id: string;
  region: string;
  /** "scanner": Amazon Inspector. "inventory": Systems Manager's inventory, matched by Keelson with Grype. */
  via: "scanner" | "inventory";
  /** When Inspector last scanned it, or when its inventory was captured. */
  scannedAt: string | null;
  /** The operating system Systems Manager or Inspector reports ("Ubuntu 22.04"). */
  os: string | null;
  /** The installed packages of network software (SERVICE_PACKAGES in src/shared/hosts.ts); null without an inventory. */
  software: HostPackage[] | null;
  /** Vulnerabilities found, the worst first. */
  vulns: HostVuln[];
  /** Not everything was read (a findings or inventory limit, or a list that failed part way): nothing may pass on it. */
  truncated: boolean;
}

export type { Related } from "../../core/types.ts";

/**
 * An active GuardDuty finding, reduced to what Keelson shows: never the finding itself, which carries addresses, user
 * agents, API calls and the access key's full ID. GuardDuty folds repeats of one activity on one resource into one
 * finding, so a finding here is stable across scans while it is active.
 */
export interface AwsThreat {
  /** GuardDuty's finding type: "Backdoor:EC2/C&CActivity.B". */
  type: string;
  /** GuardDuty's severity, 1 to 10. */
  severity: number;
  /** GuardDuty's own title, at most 200 characters, with any access key ID cut to its last four characters. */
  title: string;
  /** What it is about, in GuardDuty's words: "Instance", "AccessKey", "S3Bucket"… */
  kind: string;
  /** Its ID or name: an instance ID, a user's name, a bucket's, a cluster's, a function's. */
  resource: string;
  /** The last four characters of the access key it names, if any. */
  keyHint?: string;
  /** How many times GuardDuty saw it. */
  count: number;
  firstSeen: string | null;
  lastSeen: string | null;
}

/** An analyzer the account already has. Keelson never creates one. */
export interface AwsAnalyzer {
  name: string;
  /** External access (outside the account or organization) or unused access. */
  kind: "external" | "unused";
  /** Whose analyzer: the organization's (its zone of trust is the organization) or the account's. */
  organization: boolean;
  /** Whether every active finding was read: only then is its silence about a resource worth saying. */
  complete: boolean;
}

/** An active IAM Access Analyzer finding about one of the account's own resources, reduced. */
export interface AwsAccessFinding {
  analyzer: string;
  kind: "external" | "unusedRole" | "unusedKey" | "unusedPassword";
  /** "AWS::S3::Bucket", "AWS::IAM::Role"… */
  resourceType: string;
  /** The resource's name or ID, from its ARN: a bucket's name, a role's, a key's ID. */
  resource: string;
  /** External access: whether anyone may (a principal of "*" without a condition, as the analyzer judges it). */
  public?: boolean;
  /** External access: the 12-digit accounts it names, at most ten. */
  accounts?: string[];
  /** External access: other kinds of principal it names ("an identity provider", "a service"…). */
  others?: string[];
  /** External access: a condition narrows it (an address, an organization…). */
  conditioned?: boolean;
  /** External access: the first actions it allows. */
  actions?: string[];
}

export interface AwsAccessAnalysis {
  analyzers: AwsAnalyzer[];
  findings: AwsAccessFinding[];
}
