// What a Google Cloud scan collects about one project. Policy documents, metadata
// values, environment variables and start-up scripts are reduced to conclusions as
// they're read and never kept: a member list keeps who it names, a script only the
// kind of credential found in it. A field that is null couldn't be read (the source
// is in `unreadable`), which is never the same as empty.

import type { AddressHistory } from "../../shared/api.ts";
import type { ImageBacklog, ImageHighlights } from "../../core/images.ts";
import type { ImagesSnapshot, WorkloadLink } from "../../shared/images.ts";
import type { GcpSourceKey } from "./sources.ts";
import type { DanglingLookups } from "../../core/dangling-dns.ts";

/** A finding's zone for what isn't in a region: IAM, firewall rules, buckets, DNS, BigQuery, Pub/Sub, secrets and API keys. */
export const GLOBAL = "Global";

/** One binding of an IAM policy: a role, who has it, and whether a condition narrows it. */
export interface GcpBinding {
  role: string;
  members: string[];
  /** The condition's title or expression, when the binding has one: it may narrow the grant to some resources or times. */
  condition: string | null;
}

/** A binding the project inherits from a folder or the organization. */
export interface GcpInheritedBinding extends GcpBinding {
  /** "organization example.com" or "folder Production". */
  from: string;
}

export interface GcpServiceAccount {
  email: string;
  name: string;
  disabled: boolean;
  /** Keys the account's users made (USER_MANAGED); Google's own keys aren't credentials anyone holds. */
  keys: { id: string; created: number | null; expires: number | null; disabled: boolean; lastUsed: number | null }[];
  /** Who may act as it: its own IAM policy (token creators, users, workload identity users). Null when unreadable. */
  iam: GcpBinding[] | null;
  /** Compute Engine's or App Engine's default service account. */
  isDefault: boolean;
}

export interface GcpCustomRole {
  name: string;
  title: string;
  /** "project" or "organization". */
  scope: string;
  /** Permissions that let a holder give itself more (setIamPolicy, actAs, getAccessToken, keys.create…). */
  escalation: string[];
  /** Every permission ("*" style wildcards don't exist in Google Cloud), counted. */
  permissions: number;
}

/** A workload identity pool's provider: who outside Google Cloud can get its tokens. */
export interface GcpIdentityProvider {
  pool: string;
  provider: string;
  disabled: boolean;
  /** The OIDC issuer's URL, or "aws"/"saml". */
  issuer: string;
  /** The attribute condition (a CEL expression); null when the provider has none, which admits every token the issuer signs. */
  condition: string | null;
  /** attribute.* → the assertion claim it maps from. */
  mapping: Record<string, string>;
}

/** An effective organization policy: a boolean constraint's state, or a list constraint's allowed values (null: all). */
export interface GcpOrgPolicy {
  enforced: boolean | null;
  allowed: string[] | null;
}

export interface GcpApiKey {
  id: string;
  name: string;
  created: number | null;
  /** Restricted to these APIs; empty: every API the project enables. */
  apis: string[];
  /** Restricted to some websites, addresses, Android or iOS apps. */
  clients: boolean;
}

/** A firewall rule, reduced to what it lets in (or denies) and what it applies to. */
export interface GcpFirewallRule {
  name: string;
  network: string;
  direction: "INGRESS" | "EGRESS";
  action: "allow" | "deny";
  priority: number;
  disabled: boolean;
  sources: string[];
  /** Protocol and ports: { protocol: "tcp", ports: ["22", "8000-8100"] }; no ports: every port of the protocol. "all": every protocol. */
  rules: { protocol: string; ports: string[] }[];
  targetTags: string[];
  targetServiceAccounts: string[];
  logging: boolean;
}

export interface GcpNetwork {
  name: string;
  /** A legacy network: one address range, no subnetworks. */
  legacy: boolean;
  /** "before": its network firewall policies are evaluated before its VPC firewall rules (BEFORE_CLASSIC_FIREWALL). Absent: after, Google's default. */
  policyOrder?: "after" | "before";
  subnets: { name: string; region: string; flowLogs: boolean; privateGoogleAccess: boolean }[];
}

/**
 * A rule of a firewall policy (an organization's or folder's hierarchical policy, or a network firewall policy), reduced
 * to what deciding who reaches an instance needs. Ingress rules only.
 */
export interface GcpPolicyRule {
  priority: number;
  /** The name it was given, if any: not unique. */
  name: string | null;
  /** "inspect": apply_security_profile_group, which lets the traffic through to be inspected. */
  action: "allow" | "deny" | "goto_next" | "inspect";
  disabled: boolean;
  /** Source ranges; 0.0.0.0/0 and ::/0 for a rule whose source is the internet as a network type. */
  sources: string[];
  /** Sources Keelson can't turn into ranges: "countries CN, RU", "address group office", "domain names", "threat intelligence lists". */
  unresolved: string[];
  /** Matches only traffic from inside Google Cloud (VPC networks, secure tags, a non-internet network type): never the internet. */
  internalOnly: boolean;
  rules: { protocol: string; ports: string[] }[];
  targetServiceAccounts: string[];
  /** Targets instances by secure tags, which Keelson doesn't read. */
  bySecureTags: boolean;
  /** The networks it is limited to (hierarchical policies); empty: every network. */
  targetNetworks: string[];
  /** Applies to load balancers' proxies or forwarding rules, not to instances. */
  forLoadBalancers: boolean;
  /** Has destination conditions (ranges, address groups, countries…) Keelson doesn't follow for an instance. */
  destination: boolean;
}

/** A firewall policy in force on a network. */
export interface GcpFirewallPolicy {
  /** Its resource name: a number for an organization's or folder's policy. */
  id: string;
  /** Its short name, or the resource name when it has none. */
  name: string;
  kind: "hierarchy" | "network" | "regional";
  /** The association's priority, for network firewall policies. */
  priority: number | null;
  rules: GcpPolicyRule[];
}

/** The firewall policies in force on one network in one region, as Compute Engine's getEffectiveFirewalls gives them. */
export interface GcpEffectivePolicies {
  network: string;
  region: string;
  order: "after" | "before";
  /** Hierarchical policies from the organization down, then network firewall policies. */
  policies: GcpFirewallPolicy[];
}

export interface GcpInstance {
  id: string;
  name: string;
  zone: string;
  region: string;
  status: string;
  network: string[];
  tags: string[];
  /** External addresses of its interfaces. */
  publicIps: string[];
  internalIps: string[];
  serviceAccount: string | null;
  /** Its service account's access scopes include cloud-platform: the account's every role reaches the instance. */
  fullApiAccess: boolean;
  /** Metadata keys that matter, with values reduced: block-project-ssh-keys, enable-oslogin, serial-port-enable. */
  blockProjectSshKeys: boolean;
  osLogin: boolean | null;
  osLogin2fa: boolean | null;
  serialPort: boolean;
  /** Has SSH keys in its own metadata. */
  sshKeys: boolean;
  shieldedSecureBoot: boolean | null;
  ipForwarding: boolean;
  /** Credentials found in its start-up script or metadata values: the key and the kind, never the value. */
  secrets: { key: string; kind: string; likely: boolean }[];
  /** "Ubuntu 22.04", from the boot disk's licence, when it says. */
  os: string | null;
  /** Created by GKE (gke- node), Dataflow or another managed service: judged through that service. */
  managedBy: string | null;
}

export interface GcpTemplate {
  name: string;
  secrets: { key: string; kind: string; likely: boolean }[];
  publicIp: boolean;
  serviceAccount: string | null;
  fullApiAccess: boolean;
}

export interface GcpAddress {
  address: string;
  name: string;
  region: string;
  /** EXTERNAL or INTERNAL. */
  type: string;
  /** IN_USE or RESERVED. */
  status: string;
  users: string[];
  /** The Cloud Router whose Cloud NAT sends private instances' traffic out from it; null for any other address. Absent in older scans. */
  natRouter?: string | null;
  /** Cloud NAT reserved it by itself (purpose NAT_AUTO). Absent in older scans. */
  natAuto?: boolean;
}

export interface GcpImage {
  name: string;
  /** Anyone with a Google account (allAuthenticatedUsers) or anyone at all (allUsers) can use it. */
  public: "allUsers" | "allAuthenticatedUsers" | null;
  /** Others it is shared with: users, groups, domains or service accounts outside the project. */
  sharedWith: string[];
}

/** An external load balancer's front end and what is behind it. */
export interface GcpLoadBalancer {
  name: string;
  region: string;
  address: string;
  /** "https", "http", "ssl", "tcp" or "udp". */
  protocol: string;
  ports: string[];
  /** EXTERNAL, EXTERNAL_MANAGED or INTERNAL… */
  scheme: string;
  /** The SSL policy's minimum TLS version and profile, for HTTPS and SSL proxies; null without one (Google's default: TLS 1.0, COMPATIBLE). */
  tls: { policy: string | null; minVersion: string; profile: string } | null;
  /** Host rules of its URL map, for HTTPS and HTTP proxies. */
  hosts: string[];
  /** Backend services it sends to, with whether a Cloud Armor policy filters each. */
  backends: { name: string; armor: string | null; kind: string; logging: boolean; iap: boolean }[];
  /** An HTTP front end that redirects every request to HTTPS. */
  redirectsToHttps: boolean;
}

export interface GcpBucket {
  name: string;
  location: string;
  /** IAM roles granted to allUsers or allAuthenticatedUsers. */
  publicRoles: { member: "allUsers" | "allAuthenticatedUsers"; role: string }[];
  /** Public access prevention: "enforced" makes the bucket refuse public grants. */
  publicAccessPrevention: string;
  uniformAccess: boolean;
  /** ACL entries that grant allUsers or allAuthenticatedUsers (only while uniform access is off). */
  publicAcl: string[];
  website: boolean;
  /** IAM read failed for this bucket alone. */
  iamUnreadable: boolean;
}

export interface GcpHmacKey {
  id: string;
  serviceAccount: string;
  state: string;
  created: number | null;
}

export interface GcpSqlInstance {
  name: string;
  region: string;
  engine: string;
  version: string;
  publicIp: string | null;
  /** The address it connects to other servers from (a replica's or a migration's source lets this one in). Absent in older scans. */
  outgoingIp?: string | null;
  privateIp: boolean;
  /** Authorized networks: who may connect over the public address. */
  authorized: { name: string; value: string }[];
  /** ENCRYPTED_ONLY, TRUSTED_CLIENT_CERTIFICATE_REQUIRED, or ALLOW_UNENCRYPTED_AND_ENCRYPTED. */
  sslMode: string;
  backups: boolean;
  /** Database flags that matter: local_infile, cross db ownership chaining, external scripts enabled, contained database authentication… */
  flags: Record<string, string>;
  /** A read replica: it follows its primary's users and flags. */
  replica: boolean;
  /** A primary's standby in another zone (availabilityType REGIONAL); null when unknown or not a primary Cloud SQL runs. Absent in older scans. */
  regional?: boolean | null;
}

/** A Vertex AI endpoint: its name and ID, and nothing of its description, labels or models. */
export interface GcpAiEndpoint {
  id: string;
  name: string | null;
  region: string;
  /** A model is deployed on it. */
  serving: boolean;
  /** Request-response logging is on. */
  logging: boolean;
}

export interface GcpRedisInstance {
  name: string;
  region: string;
  authEnabled: boolean;
  transitEncryption: boolean;
  network: string;
  /** DIRECT_PEERING or PRIVATE_SERVICE_ACCESS. */
  connectMode: string;
}

export interface GcpDataset {
  id: string;
  location: string;
  /** Access entries for allUsers, allAuthenticatedUsers or a whole domain other than the organization's. */
  publicAccess: string[];
  outsiders: string[];
}

export interface GcpTopic {
  name: string;
  publicRoles: { member: string; role: string }[];
}

export interface GcpKmsKey {
  name: string;
  ring: string;
  location: string;
  purpose: string;
  /** Seconds between automatic rotations; null: never rotated automatically. */
  rotationSeconds: number | null;
  publicRoles: { member: string; role: string }[];
  primaryState: string | null;
}

export interface GcpSecret {
  name: string;
  created: number | null;
  rotation: boolean;
  publicRoles: { member: string; role: string }[];
}

export interface GcpCluster {
  name: string;
  location: string;
  region: string;
  version: string;
  /** Google's status for its version: "deprecated" when its release channel no longer offers it. */
  versionStatus: string | null;
  /** The control plane is reachable at a public address. */
  publicEndpoint: boolean;
  /** That address. Absent in older scans. */
  publicIp?: string | null;
  /** Master authorized networks, when on: the ranges that may reach the public endpoint. */
  authorizedNetworks: string[] | null;
  privateNodes: boolean;
  legacyAbac: boolean;
  basicAuth: boolean;
  clientCertificate: boolean;
  workloadIdentity: boolean;
  /** Node pools whose nodes expose the instance metadata server to pods (no GKE metadata server). */
  metadataExposed: string[];
  /** Node pools running as the Compute Engine default service account. */
  defaultServiceAccount: string[];
  /** Node pools with automatic upgrades off. */
  noAutoUpgrade: string[];
  shieldedNodes: boolean;
  networkPolicy: boolean;
  dashboard: boolean;
  releaseChannel: string | null;
}

export interface GcpFunction {
  name: string;
  region: string;
  runtime: string;
  /** ALLOW_ALL, ALLOW_INTERNAL_ONLY or ALLOW_INTERNAL_AND_GCLB. */
  ingress: string;
  /** allUsers may invoke it. */
  public: boolean;
  url: string | null;
  serviceAccount: string | null;
  /** Credentials found in its environment variables: the variable's name and the kind, never the value. */
  secrets: { key: string; kind: string; likely: boolean }[];
  /** Its runtime is past the end of Google's support (deprecated or decommissioned); null when Google's runtime list couldn't be read. */
  deprecatedRuntime: boolean | null;
  /** The Cloud Run service behind a 2nd gen function, whose IAM decides who may call it. */
  service: string | null;
}

export interface GcpRunService {
  name: string;
  region: string;
  url: string | null;
  /** all, internal or internal-and-cloud-load-balancing. */
  ingress: string;
  public: boolean;
  serviceAccount: string | null;
  images: string[];
  secrets: { key: string; kind: string; likely: boolean }[];
}

export interface GcpDnsRecord {
  name: string;
  type: string;
  values: string[];
}

export interface GcpDnsZone {
  name: string;
  dnsName: string;
  /** public or private. */
  visibility: string;
  /** on, off or transfer. */
  dnssec: string;
  /** Key-signing or zone-signing algorithms in use. */
  algorithms: string[];
  records: GcpDnsRecord[] | null;
}

export interface GcpRegistry {
  name: string;
  location: string;
  format: string;
  publicRoles: { member: string; role: string }[];
}

export interface GcpRegistryImage {
  /** "us-docker.pkg.dev/project/repo/name" without tag or digest. */
  name: string;
  digest: string;
  tags: string[];
  uploaded: number | null;
  /** When it was last pulled, which Artifact Registry records (updateTime is when tags moved). */
  pulled: number | null;
  repository: string;
  location: string;
}

export interface GcpInventory {
  accountId: string;
  projectId: string;
  projectNumber: string;
  projectName: string;
  now: number;
  /** The organization the project is in: its ID, its primary domain and its Workspace or Cloud Identity customer ID. */
  organization: { id: string; domain: string; customerId: string | null } | null;
  /** Folders and the organization above the project, nearest first. */
  ancestors: string[];
  /** The service account Keelson scans as, and the key it uses: its own key isn't reported as someone else's. */
  self: { email: string; keyId: string };
  unreadable: GcpSourceKey[];
  /** APIs enabled in the project; null when Service Usage couldn't be read (every API is then tried). */
  enabledApis: string[] | null;
  /** Regions where Keelson found something. */
  regions: string[];

  projectIam: GcpBinding[] | null;
  inheritedIam: GcpInheritedBinding[] | null;
  serviceAccounts: GcpServiceAccount[] | null;
  customRoles: GcpCustomRole[] | null;
  identityProviders: GcpIdentityProvider[] | null;
  orgPolicies: Record<string, GcpOrgPolicy> | null;
  /** How many people Google tells about security notices for the project, inherited ones included. */
  securityContacts: number | null;
  /**
   * Security Command Center's active, unmuted findings about the project of medium severity and above (detectors.ts).
   * Empty where Security Command Center isn't activated; null when unreadable, undefined in scans from before it was read.
   */
  securityCommandCenter?: GcpSccFinding[] | null;
  apiKeys: GcpApiKey[] | null;
  /** Project-wide metadata: OS Login and SSH keys, and credentials in its values. */
  projectMetadata: { osLogin: boolean; osLogin2fa: boolean; sshKeys: boolean; secrets: { key: string; kind: string; likely: boolean }[] } | null;

  instances: GcpInstance[] | null;
  templates: GcpTemplate[] | null;
  firewalls: GcpFirewallRule[] | null;
  /**
   * The firewall policies in force where the project's instances run, per network and region; null when they couldn't
   * be read, and then the VPC's own rules are judged alone. Absent in fixtures made before they were read.
   */
  firewallPolicies?: GcpEffectivePolicies[] | null;
  networks: GcpNetwork[] | null;
  addresses: GcpAddress[] | null;
  images: GcpImage[] | null;
  loadBalancers: GcpLoadBalancer[] | null;
  buckets: GcpBucket[] | null;
  hmacKeys: GcpHmacKey[] | null;
  sql: GcpSqlInstance[] | null;
  redis: GcpRedisInstance[] | null;
  /** Vertex AI endpoints; absent in fixtures made before they were read. */
  aiEndpoints?: GcpAiEndpoint[] | null;
  datasets: GcpDataset[] | null;
  topics: GcpTopic[] | null;
  kmsKeys: GcpKmsKey[] | null;
  secrets: GcpSecret[] | null;
  clusters: GcpCluster[] | null;
  functions: GcpFunction[] | null;
  runServices: GcpRunService[] | null;
  dnsZones: GcpDnsZone[] | null;
  /** What public DNS says about the public zones' CNAME targets and delegated subdomains (src/core/dangling-dns.ts); absent when not asked. */
  dangling?: DanglingLookups | null;
  registries: GcpRegistry[] | null;

  /** Addresses the project held at its last complete scan and doesn't now. */
  released: AddressHistory["released"];
  /** Container images: what the scan read with Trivy, and what it had no time for. */
  containerImages?: { snapshot: ImagesSnapshot; scans: Map<string, ImageHighlights>; workloads: WorkloadLink[]; later?: ImageBacklog | null } | null;
  /** Docker images in the project's Artifact Registry repositories, as listed. */
  registryImages: GcpRegistryImage[] | null;
}

/** A Security Command Center finding, reduced to what Keelson shows: never its source properties, which hold addresses and emails. */
export interface GcpSccFinding {
  /** THREAT findings are listed on their own; the others only confirm Keelson's (a misconfiguration it already found). */
  class: "THREAT" | "MISCONFIGURATION" | "VULNERABILITY" | "OBSERVATION" | "TOXIC_COMBINATION";
  /** Its category: "PUBLIC_BUCKET_ACL", "Persistence: IAM Anomalous Grant"… */
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  /** The resource's short name: the last part of its full resource name (a bucket's, an instance's, a firewall rule's). */
  resource: string;
  /** Its kind, as Security Command Center names it ("google.compute.Instance"), when given. */
  resourceType: string | null;
  /** When the activity or the problem was last seen. */
  eventTime: string | null;
}
