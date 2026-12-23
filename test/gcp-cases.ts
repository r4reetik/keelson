// A well-configured Google Cloud project, and one failing case per Google Cloud
// check. The type is Record<GcpCheckId, …>, so a new check without a case doesn't
// compile, and test/gcp-checks.test.ts asserts each case really makes its check fail.

import type { GcpCheckId } from "../src/providers/gcp/checks/index.ts";
import type { EngineOptions } from "../src/core/types.ts";
import type {
  GcpBinding,
  GcpBucket,
  GcpCluster,
  GcpFirewallRule,
  GcpPolicyRule,
  GcpInstance,
  GcpInventory,
  GcpLoadBalancer,
  GcpServiceAccount,
  GcpSqlInstance,
} from "../src/providers/gcp/types.ts";
import { imageCase } from "./helpers/images.ts";
import { OIDC_JOB } from "./aws-cases.ts";

export const NOW = Date.parse("2026-06-01T00:00:00Z");
const days = (n: number) => NOW + n * 86_400_000;
export const PROJECT = "shop-prod";
export const NUMBER = "123456789012";
const R = "us-central1";
const sa = (name: string) => `${name}@${PROJECT}.iam.gserviceaccount.com`;
export const DEFAULT_SA = `${NUMBER}-compute@developer.gserviceaccount.com`;
const POOL = `principal://iam.googleapis.com/projects/${NUMBER}/locations/global/workloadIdentityPools/github`;
const POOL_SET = `principalSet://iam.googleapis.com/projects/${NUMBER}/locations/global/workloadIdentityPools/github`;
const GITLAB_POOL_SET = `principalSet://iam.googleapis.com/projects/${NUMBER}/locations/global/workloadIdentityPools/gitlab`;
const REGISTRY = `${R}-docker.pkg.dev`;

export const serviceAccount = (extra: Partial<GcpServiceAccount> = {}): GcpServiceAccount => ({
  email: sa("web"),
  name: "web",
  disabled: false,
  keys: [],
  iam: [],
  isDefault: false,
  ...extra,
});

export const instance = (extra: Partial<GcpInstance> = {}): GcpInstance => ({
  id: "1001",
  name: "web-1",
  zone: `${R}-a`,
  region: R,
  status: "RUNNING",
  network: ["prod"],
  tags: ["web"],
  publicIps: ["203.0.113.10"],
  internalIps: ["10.0.0.2"],
  serviceAccount: sa("web"),
  fullApiAccess: false,
  blockProjectSshKeys: true,
  osLogin: true,
  osLogin2fa: true,
  serialPort: false,
  sshKeys: false,
  shieldedSecureBoot: true,
  ipForwarding: false,
  secrets: [],
  os: "debian 12 bookworm",
  managedBy: null,
  ...extra,
});

export const rule = (extra: Partial<GcpFirewallRule> = {}): GcpFirewallRule => ({
  name: "allow-https",
  network: "prod",
  direction: "INGRESS",
  action: "allow",
  priority: 1000,
  disabled: false,
  sources: ["0.0.0.0/0"],
  rules: [{ protocol: "tcp", ports: ["443"] }],
  targetTags: ["web"],
  targetServiceAccounts: [],
  logging: false,
  ...extra,
});

/** A rule of a firewall policy: by default, SSH allowed from the whole internet. */
export const policyRule = (extra: Partial<GcpPolicyRule> = {}): GcpPolicyRule => ({
  priority: 1000,
  name: null,
  action: "allow",
  disabled: false,
  sources: ["0.0.0.0/0", "::/0"],
  unresolved: [],
  internalOnly: false,
  rules: [{ protocol: "tcp", ports: ["22"] }],
  targetServiceAccounts: [],
  bySecureTags: false,
  targetNetworks: [],
  forLoadBalancers: false,
  destination: false,
  ...extra,
});

const bucket = (extra: Partial<GcpBucket> = {}): GcpBucket => ({
  name: "shop-assets",
  location: "us",
  publicRoles: [],
  publicAccessPrevention: "enforced",
  uniformAccess: true,
  publicAcl: [],
  website: false,
  iamUnreadable: false,
  ...extra,
});

const sql = (extra: Partial<GcpSqlInstance> = {}): GcpSqlInstance => ({
  name: "orders",
  region: R,
  engine: "postgres",
  version: "POSTGRES_16",
  publicIp: null,
  privateIp: true,
  authorized: [],
  sslMode: "ENCRYPTED_ONLY",
  backups: true,
  flags: {},
  replica: false,
  regional: true,
  ...extra,
});

const cluster = (extra: Partial<GcpCluster> = {}): GcpCluster => ({
  name: "prod",
  location: R,
  region: R,
  version: "1.33.4-gke.1000",
  versionStatus: "supported",
  publicEndpoint: true,
  authorizedNetworks: ["198.51.100.0/24"],
  privateNodes: true,
  legacyAbac: false,
  basicAuth: false,
  clientCertificate: false,
  workloadIdentity: true,
  metadataExposed: [],
  defaultServiceAccount: [],
  noAutoUpgrade: [],
  shieldedNodes: true,
  networkPolicy: true,
  dashboard: false,
  releaseChannel: "REGULAR",
  ...extra,
});

const lb = (extra: Partial<GcpLoadBalancer> = {}): GcpLoadBalancer => ({
  name: "web-lb",
  region: "global",
  address: "203.0.113.20",
  protocol: "https",
  ports: ["443-443"],
  scheme: "EXTERNAL_MANAGED",
  tls: { policy: "modern", minVersion: "TLS_1_2", profile: "MODERN" },
  hosts: ["shop.example.com"],
  backends: [{ name: "web-backend", armor: "edge", kind: "EXTERNAL_MANAGED", logging: true, iap: false }],
  redirectsToHttps: false,
  ...extra,
});

const BASE_IAM: GcpBinding[] = [
  { role: "roles/owner", members: ["user:alice@example.com"], condition: null },
  { role: "roles/storage.objectViewer", members: [`serviceAccount:${sa("web")}`], condition: null },
  { role: "roles/run.invoker", members: [`serviceAccount:${sa("web")}`], condition: null },
];

export function gcpInventory(extra: Partial<GcpInventory> = {}): GcpInventory {
  return {
    accountId: `gcp_${NUMBER}`,
    projectId: PROJECT,
    projectNumber: NUMBER,
    projectName: "Shop production",
    now: NOW,
    organization: { id: "111", domain: "example.com", customerId: "C01abc23d" },
    ancestors: ["organization example.com"],
    self: { email: sa("keelson"), keyId: "k-keelson" },
    unreadable: [],
    enabledApis: ["compute.googleapis.com", "storage.googleapis.com", "iam.googleapis.com", "run.googleapis.com"],
    regions: [R],
    projectIam: BASE_IAM,
    inheritedIam: [],
    serviceAccounts: [
      serviceAccount(),
      serviceAccount({ email: DEFAULT_SA, name: "Compute Engine default service account", isDefault: true }),
      serviceAccount({
        email: sa("deploy"),
        name: "deploy",
        iam: [{ role: "roles/iam.workloadIdentityUser", members: [`${POOL}/subject/repo:example-org/shop:ref:refs/heads/main`], condition: null }],
      }),
    ],
    customRoles: [{ name: `projects/${PROJECT}/roles/viewerPlus`, title: "Viewer plus", scope: "project", escalation: [], permissions: 12 }],
    identityProviders: [
      {
        pool: "github",
        provider: "github",
        disabled: false,
        issuer: "https://token.actions.githubusercontent.com",
        condition: "assertion.repository_owner == 'example-org'",
        mapping: { "google.subject": "assertion.sub", "attribute.repository": "assertion.repository" },
      },
    ],
    orgPolicies: {
      "iam.allowedPolicyMemberDomains": { enforced: null, allowed: ["C01abc23d"] },
      "iam.disableServiceAccountKeyCreation": { enforced: true, allowed: null },
      "storage.publicAccessPrevention": { enforced: true, allowed: null },
      "compute.requireOsLogin": { enforced: true, allowed: null },
    },
    securityContacts: 1,
    apiKeys: [{ id: "k1", name: "maps-web", created: days(-10), apis: ["maps-backend.googleapis.com"], clients: true }],
    projectMetadata: { osLogin: true, osLogin2fa: true, sshKeys: false, secrets: [] },
    instances: [instance()],
    templates: [{ name: "web-template", secrets: [], publicIp: false, serviceAccount: sa("web"), fullApiAccess: false }],
    firewalls: [rule(), rule({ name: "allow-iap-ssh", sources: ["35.235.240.0/20"], rules: [{ protocol: "tcp", ports: ["22"] }], targetTags: [] })],
    networks: [{ name: "prod", legacy: false, subnets: [{ name: "prod-us", region: R, flowLogs: true, privateGoogleAccess: true }] }],
    // The organization's policy keeps telnet out everywhere and hands the rest to the VPC's rules.
    firewallPolicies: [
      {
        network: "prod",
        region: R,
        order: "after",
        policies: [
          {
            id: "111",
            name: "org-baseline",
            kind: "hierarchy",
            priority: null,
            rules: [
              policyRule({ priority: 100, action: "deny", rules: [{ protocol: "tcp", ports: ["23"] }] }),
              policyRule({ priority: 2147483645, action: "goto_next", rules: [{ protocol: "all", ports: [] }] }),
            ],
          },
        ],
      },
    ],
    addresses: [{ address: "203.0.113.10", name: "web-ip", region: R, type: "EXTERNAL", status: "IN_USE", users: ["web-1"] }],
    images: [{ name: "golden", public: null, sharedWith: [] }],
    loadBalancers: [lb(), lb({ name: "web-lb-http", protocol: "http", ports: ["80-80"], tls: null, hosts: [], backends: [], redirectsToHttps: true })],
    buckets: [bucket(), bucket({ name: "static.example.com", website: true })],
    hmacKeys: [],
    sql: [sql(), sql({ name: "legacy", engine: "mysql", version: "MYSQL_8_0", flags: { local_infile: "off" } })],
    redis: [{ name: "cache", region: R, authEnabled: true, transitEncryption: true, network: "prod", connectMode: "PRIVATE_SERVICE_ACCESS" }],
    aiEndpoints: [{ id: "1", name: "fraud", region: R, serving: true, logging: true }],
    datasets: [{ id: "analytics", location: "us", publicAccess: [], outsiders: ["user:bob@example.com"] }],
    topics: [{ name: "orders", publicRoles: [] }],
    kmsKeys: [{ name: "app", ring: "main", location: R, purpose: "ENCRYPT_DECRYPT", rotationSeconds: 90 * 86_400, publicRoles: [], primaryState: "ENABLED" }],
    secrets: [{ name: "db-password", created: days(-30), rotation: true, publicRoles: [] }],
    clusters: [cluster()],
    functions: [
      {
        name: "resize",
        region: R,
        runtime: "nodejs22",
        ingress: "ALLOW_INTERNAL_ONLY",
        public: false,
        url: "https://resize-abc.a.run.app",
        serviceAccount: sa("resize"),
        secrets: [],
        deprecatedRuntime: false,
        service: null,
      },
    ],
    runServices: [
      {
        name: "web",
        region: R,
        url: "https://web-abc.a.run.app",
        ingress: "internal-and-cloud-load-balancing",
        public: true,
        serviceAccount: sa("web"),
        images: [`${REGISTRY}/${PROJECT}/images/web:1.0.0`],
        secrets: [],
      },
    ],
    dnsZones: [
      {
        name: "example",
        dnsName: "example.com",
        visibility: "public",
        dnssec: "on",
        algorithms: ["ecdsap256sha256"],
        records: [
          { name: "shop.example.com", type: "A", values: ["203.0.113.20"] },
          { name: "static.example.com", type: "CNAME", values: ["c.storage.googleapis.com"] },
        ],
      },
    ],
    registries: [{ name: "images", location: R, format: "DOCKER", publicRoles: [] }],
    registryImages: [],
    released: [],
    containerImages: imageCase("gcp", REGISTRY, 0, { region: R, repository: `${PROJECT}/images/web` }),
    ...extra,
  };
}

const withIam = (...extra: GcpBinding[]) => gcpInventory({ projectIam: [...BASE_IAM, ...extra] });
const withInstance = (extra: Partial<GcpInstance>, more: Partial<GcpInventory> = {}) => gcpInventory({ instances: [instance(extra)], ...more });
const withRule = (extra: Partial<GcpFirewallRule>) => gcpInventory({ firewalls: [rule(extra)] });
const withKey = (key: Partial<GcpServiceAccount["keys"][number]>) =>
  gcpInventory({
    serviceAccounts: [serviceAccount({ keys: [{ id: "abcdef0123456789", created: days(-10), expires: null, disabled: false, lastUsed: days(-1), ...key }] })],
  });
const withRecord = (name: string, type: string, value: string) =>
  gcpInventory({
    dnsZones: [{ name: "example", dnsName: "example.com", visibility: "public", dnssec: "on", algorithms: [], records: [{ name, type, values: [value] }] }],
  });
const withImage = (n: 1 | 2 | 3 | 4) => gcpInventory({ containerImages: imageCase("gcp", REGISTRY, n, { region: R, repository: `${PROJECT}/images/web` }) });
const withPool = (members: string[], condition: string | null = "assertion.repository_owner == 'example-org'", admin = false) =>
  gcpInventory({
    projectIam: admin ? [...BASE_IAM, { role: "roles/editor", members: [`serviceAccount:${sa("deploy")}`], condition: null }] : BASE_IAM,
    identityProviders: [{ ...gcpInventory().identityProviders![0], condition }],
    serviceAccounts: [serviceAccount({ email: sa("deploy"), name: "deploy", iam: [{ role: "roles/iam.workloadIdentityUser", members, condition: null }] })],
  });
const withGitlabPool = (condition: string, member = `${GITLAB_POOL_SET}/attribute.project_path/example/shop`) =>
  gcpInventory({
    identityProviders: [
      {
        pool: "gitlab",
        provider: "gitlab",
        disabled: false,
        issuer: "https://gitlab.com",
        condition,
        mapping: { "google.subject": "assertion.sub", "attribute.project_path": "assertion.project_path" },
      },
    ],
    serviceAccounts: [
      serviceAccount({ email: sa("deploy"), name: "deploy", iam: [{ role: "roles/iam.workloadIdentityUser", members: [member], condition: null }] }),
    ],
  });

export const GCP_CASES: Record<GcpCheckId, () => GcpInventory> = {
  "GCI-001": () => withIam({ role: "roles/viewer", members: ["allAuthenticatedUsers"], condition: null }),
  "GCI-002": () => withIam({ role: "roles/editor", members: [`serviceAccount:${sa("web")}`], condition: null }),
  "GCI-003": () => withIam({ role: "roles/editor", members: [`serviceAccount:${DEFAULT_SA}`], condition: null }),
  "GCI-004": () => withKey({}),
  "GCI-005": () => withKey({ created: days(-200) }),
  "GCI-006": () => withKey({ created: days(-200), lastUsed: days(-120) }),
  "GCI-007": () => withIam({ role: "roles/iam.serviceAccountUser", members: ["user:dev@example.com"], condition: null }),
  "GCI-008": () =>
    gcpInventory({
      projectIam: [...BASE_IAM, { role: "roles/owner", members: [`serviceAccount:${sa("admin")}`], condition: null }],
      serviceAccounts: [
        serviceAccount({
          email: sa("admin"),
          name: "admin",
          iam: [{ role: "roles/iam.serviceAccountTokenCreator", members: ["user:dev@example.com"], condition: null }],
        }),
      ],
    }),
  "GCI-009": () =>
    gcpInventory({ customRoles: [{ name: "r", title: "Deployer", scope: "project", escalation: ["resourcemanager.projects.setIamPolicy"], permissions: 40 }] }),
  "GCI-010": () => withIam({ role: "roles/editor", members: ["user:someone@gmail.com"], condition: null }),
  "GCI-011": () => withIam({ role: "roles/viewer", members: ["serviceAccount:sync@vendor-prod.iam.gserviceaccount.com"], condition: null }),
  "GCI-012": () => gcpInventory({ orgPolicies: { ...gcpInventory().orgPolicies, "iam.allowedPolicyMemberDomains": { enforced: false, allowed: null } } }),
  "GCI-013": () => gcpInventory({ orgPolicies: { ...gcpInventory().orgPolicies, "iam.disableServiceAccountKeyCreation": { enforced: false, allowed: null } } }),
  "GCI-014": () => gcpInventory({ securityContacts: 0 }),
  // A threat Security Command Center's Event Threat Detection reports, which stands on its own.
  "GCT-001": () =>
    gcpInventory({
      securityCommandCenter: [
        {
          class: "THREAT",
          category: "Persistence: IAM Anomalous Grant",
          severity: "HIGH",
          resource: PROJECT,
          resourceType: "google.cloud.resourcemanager.Project",
          eventTime: "2026-05-30T00:00:00Z",
        },
      ],
    }),
  "GCI-015": () => gcpInventory({ apiKeys: [{ id: "k1", name: "old", created: days(-10), apis: [], clients: false }] }),
  "GCI-016": () =>
    gcpInventory({
      enabledApis: [...gcpInventory().enabledApis!, "generativelanguage.googleapis.com"],
      apiKeys: [{ id: "k1", name: "maps", created: days(-10), apis: [], clients: true }],
    }),
  "GCI-017": () => gcpInventory({ apiKeys: [{ id: "k1", name: "maps", created: days(-400), apis: ["maps-backend.googleapis.com"], clients: true }] }),
  "GCI-018": () => gcpInventory({ hmacKeys: [{ id: "ab12", serviceAccount: sa("sync"), state: "ACTIVE", created: days(-200) }] }),
  "GCI-019": () => withPool([`${POOL}/subject/repo:example-org/shop:ref:refs/heads/main`], null),
  "GCI-020": () => withPool([`${POOL_SET}/*`], null),
  "XP-045": () => withPool([`${POOL_SET}/attribute.repository/other-org/app`]),
  "XP-046": () => withPool([`${POOL_SET}/attribute.repository/example-org/shop`]),
  "XP-054": () => withPool([`${POOL_SET}/attribute.repository/example-org/shop`]),
  "XP-047": () => withGitlabPool("assertion.namespace_path == 'vendor'", `${GITLAB_POOL_SET}/*`),
  "XP-048": () => withGitlabPool("assertion.namespace_path == 'example'"),
  "GCS-001": () => gcpInventory({ buckets: [bucket({ publicRoles: [{ member: "allUsers", role: "roles/storage.objectViewer" }] })] }),
  "GCS-002": () => gcpInventory({ buckets: [bucket({ uniformAccess: false })] }),
  "GCS-003": () =>
    gcpInventory({
      orgPolicies: { ...gcpInventory().orgPolicies, "storage.publicAccessPrevention": { enforced: false, allowed: null } },
      buckets: [bucket({ publicAccessPrevention: "inherited" })],
    }),
  "GCC-001": () => withInstance({ secrets: [{ key: "startup-script", kind: "AWS access key", likely: false }] }),
  "GCC-002": () =>
    withInstance(
      { serviceAccount: DEFAULT_SA, fullApiAccess: true, publicIps: [] },
      { projectIam: [...BASE_IAM, { role: "roles/editor", members: [`serviceAccount:${DEFAULT_SA}`], condition: null }] },
    ),
  "GCC-003": () => withInstance({ serviceAccount: DEFAULT_SA }),
  "GCC-004": () =>
    withInstance({ fullApiAccess: true }, { projectIam: [...BASE_IAM, { role: "roles/editor", members: [`serviceAccount:${sa("web")}`], condition: null }] }),
  "GCC-005": () =>
    withInstance({ blockProjectSshKeys: false, osLogin: false }, { projectMetadata: { osLogin: false, osLogin2fa: false, sshKeys: true, secrets: [] } }),
  "GCC-006": () =>
    gcpInventory({
      projectMetadata: { osLogin: false, osLogin2fa: false, sshKeys: false, secrets: [] },
      orgPolicies: { ...gcpInventory().orgPolicies, "compute.requireOsLogin": { enforced: false, allowed: null } },
    }),
  "GCC-007": () => gcpInventory({ projectMetadata: { osLogin: true, osLogin2fa: false, sshKeys: false, secrets: [] } }),
  "GCC-008": () => withInstance({ serialPort: true }),
  "GCC-009": () => withInstance({ shieldedSecureBoot: false }),
  "GCC-010": () => gcpInventory({ images: [{ name: "golden", public: "allAuthenticatedUsers", sharedWith: [] }] }),
  "GCN-001": () => withRule({ name: "allow-ssh", rules: [{ protocol: "tcp", ports: ["22"] }] }),
  "GCN-002": () => withRule({ name: "allow-rdp", rules: [{ protocol: "tcp", ports: ["3389"] }] }),
  "GCN-003": () => withRule({ name: "allow-db", rules: [{ protocol: "tcp", ports: ["5432"] }] }),
  "GCN-004": () => withRule({ name: "allow-all", rules: [{ protocol: "all", ports: [] }] }),
  "GCN-005": () => gcpInventory({ networks: [...gcpInventory().networks!, { name: "default", legacy: false, subnets: [] }] }),
  "GCN-006": () => gcpInventory({ networks: [{ name: "prod", legacy: true, subnets: [] }] }),
  "GCN-007": () =>
    gcpInventory({ networks: [{ name: "prod", legacy: false, subnets: [{ name: "prod-us", region: R, flowLogs: false, privateGoogleAccess: true }] }] }),
  "GCE-001": () => gcpInventory({ loadBalancers: [lb({ tls: { policy: null, minVersion: "TLS_1_0", profile: "COMPATIBLE" } })] }),
  "GCE-002": () =>
    gcpInventory({ loadBalancers: [lb({ backends: [{ name: "web-backend", armor: null, kind: "EXTERNAL_MANAGED", logging: true, iap: false }] })] }),
  "GCE-003": () =>
    gcpInventory({ loadBalancers: [lb(), lb({ name: "web-lb-http", protocol: "http", ports: ["80-80"], tls: null, backends: [], redirectsToHttps: false })] }),
  "GCD-001": () => gcpInventory({ sql: [sql({ publicIp: "203.0.113.30", authorized: [{ name: "any", value: "0.0.0.0/0" }] })] }),
  "GCD-002": () => gcpInventory({ sql: [sql({ sslMode: "ALLOW_UNENCRYPTED_AND_ENCRYPTED" })] }),
  "GCD-003": () => gcpInventory({ sql: [sql({ backups: false })] }),
  "GCD-004": () => gcpInventory({ sql: [sql({ engine: "mysql", version: "MYSQL_8_0", flags: { local_infile: "on" } })] }),
  "GCD-005": () => gcpInventory({ redis: [{ ...gcpInventory().redis![0], authEnabled: false }] }),
  "GCD-006": () => gcpInventory({ redis: [{ ...gcpInventory().redis![0], transitEncryption: false }] }),
  "GCD-007": () => gcpInventory({ datasets: [{ id: "analytics", location: "us", publicAccess: ["allAuthenticatedUsers reader"], outsiders: [] }] }),
  "GCD-008": () => gcpInventory({ datasets: [{ id: "analytics", location: "us", publicAccess: [], outsiders: ["domain:partner.example.net"] }] }),
  "GCD-009": () => gcpInventory({ topics: [{ name: "orders", publicRoles: [{ member: "allUsers", role: "roles/pubsub.publisher" }] }] }),
  "GCD-010": () => gcpInventory({ sql: [sql({ regional: false })] }),
  "GCV-001": () => gcpInventory({ aiEndpoints: [{ id: "1", name: "fraud", region: R, serving: true, logging: false }] }),
  "GCK-001": () =>
    gcpInventory({ kmsKeys: [{ ...gcpInventory().kmsKeys![0], publicRoles: [{ member: "allUsers", role: "roles/cloudkms.cryptoKeyDecrypter" }] }] }),
  "GCK-002": () => gcpInventory({ kmsKeys: [{ ...gcpInventory().kmsKeys![0], rotationSeconds: null }] }),
  "GCK-003": () =>
    gcpInventory({
      secrets: [
        {
          name: "db-password",
          created: days(-30),
          rotation: true,
          publicRoles: [{ member: "allAuthenticatedUsers", role: "roles/secretmanager.secretAccessor" }],
        },
      ],
    }),
  "GCK-004": () => gcpInventory({ secrets: [{ name: "db-password", created: days(-30), rotation: false, publicRoles: [] }] }),
  "GCG-001": () => gcpInventory({ clusters: [cluster({ authorizedNetworks: null })] }),
  "GCG-002": () => gcpInventory({ clusters: [cluster({ legacyAbac: true })] }),
  "GCG-003": () => gcpInventory({ clusters: [cluster({ clientCertificate: true })] }),
  "GCG-004": () => gcpInventory({ clusters: [cluster({ metadataExposed: ["default-pool"] })] }),
  "GCG-005": () => gcpInventory({ clusters: [cluster({ defaultServiceAccount: ["default-pool"] })] }),
  "GCG-006": () => gcpInventory({ clusters: [cluster({ version: "1.27.3-gke.100", versionStatus: "unsupported" })] }),
  "GCG-007": () => gcpInventory({ clusters: [cluster({ noAutoUpgrade: ["default-pool"] })] }),
  "GCG-008": () => gcpInventory({ clusters: [cluster({ dashboard: true })] }),
  "GCG-009": () => gcpInventory({ clusters: [cluster({ shieldedNodes: false })] }),
  "GCG-010": () => gcpInventory({ clusters: [cluster({ networkPolicy: false })] }),
  "GCG-011": () => gcpInventory({ clusters: [cluster({ privateNodes: false })] }),
  "GCW-001": () =>
    gcpInventory({ functions: [{ ...gcpInventory().functions![0], secrets: [{ key: "STRIPE_KEY", kind: "Stripe secret key", likely: false }] }] }),
  "GCW-002": () => gcpInventory({ runServices: [{ ...gcpInventory().runServices![0], ingress: "all" }] }),
  "GCW-003": () =>
    gcpInventory({
      projectIam: [...BASE_IAM, { role: "roles/editor", members: [`serviceAccount:${sa("web")}`], condition: null }],
      runServices: [{ ...gcpInventory().runServices![0], ingress: "all" }],
    }),
  "GCW-004": () => gcpInventory({ functions: [{ ...gcpInventory().functions![0], runtime: "nodejs14", deprecatedRuntime: true }] }),
  "GCW-005": () => gcpInventory({ functions: [{ ...gcpInventory().functions![0], serviceAccount: null }] }),
  "GCM-001": () => withImage(1),
  "GCM-002": () => withImage(2),
  "GCM-003": () => withImage(3),
  "GCM-004": () => withImage(4),
  "GCR-001": () =>
    gcpInventory({
      registries: [{ name: "images", location: R, format: "DOCKER", publicRoles: [{ member: "allUsers", role: "roles/artifactregistry.reader" }] }],
    }),
  "GCZ-001": () => gcpInventory({ dnsZones: [{ ...gcpInventory().dnsZones![0], dnssec: "off" }] }),
  "GCZ-002": () => gcpInventory({ dnsZones: [{ ...gcpInventory().dnsZones![0], algorithms: ["rsasha1"] }] }),
  "GCZ-003": () => withRecord("assets", "CNAME", "old-assets.storage.googleapis.com"),
  "GCZ-004": () => gcpInventory({ ...withRecord("api.example.com", "A", "203.0.113.99"), released: [{ ip: "203.0.113.99", at: "2026-05-01T00:00:00.000Z" }] }),
  "GCZ-005": () => ({
    ...withRecord("blog.example.com", "CNAME", "retired-blog.ghost.io"),
    dangling: { targets: { "retired-blog.ghost.io": 3 }, delegations: {} },
  }),
  "GCZ-006": () => ({
    ...withRecord("lab.example.com", "NS", "ns1-01.azure-dns.com"),
    dangling: {
      targets: {},
      delegations: { "lab.example.com": { ns: ["ns1-01.azure-dns.com"], status: "lame", detail: "Delegated nameservers answer REFUSED for lab.example.com." } },
    },
  }),
  "XP-040": () => withRecord("app.example.com", "CNAME", "cname.vercel-dns.com"),
  "XP-041": () => withRecord("cdn.example.com", "CNAME", "d1old.cloudfront.net"),
  "XP-042": () => withRecord("files.example.com", "CNAME", "gone-bucket.oss-cn-hangzhou.aliyuncs.com"),
  "XP-043": () => withRecord("docs.example.com", "CNAME", "example-org.github.io"),
  "XP-044": () => withRecord("site.example.com", "CNAME", "example.gitlab.io"),
  "XP-037": () => withRule({ name: "allow-web", rules: [{ protocol: "tcp", ports: ["80", "443"] }] }),
  "XP-049": () => gcpInventory(),
  "XP-050": () => withIam({ role: "roles/viewer", members: ["group:contractors@example.com"], condition: null }),
  "XP-051": () => gcpInventory(),
};

export const GITHUB_ENTITY: Partial<EngineOptions["related"]> = {
  githubOrgs: ["example-org"],
  githubRepos: [{ repo: "example-org/shop", defaultBranch: "main", reviewed: true }],
};
const GITLAB_ENTITY: Partial<EngineOptions["related"]> = {
  gitlabGroups: [{ host: "gitlab.com", group: "example" }],
  gitlabProjects: [{ host: "gitlab.com", repo: "example/shop", defaultBranch: "main", reviewed: true }],
};
const WORKSPACE_ENTITY = (extra: { twoSv?: boolean; lastLogin?: string | null; suspended?: boolean } = {}): Partial<EngineOptions["related"]> => ({
  workspaceDomains: ["example.com"],
  workspaceUsers: [
    {
      email: "alice@example.com",
      admin: "super",
      twoSv: extra.twoSv ?? true,
      enforced: false,
      suspended: extra.suspended ?? false,
      lastLogin: extra.lastLogin === undefined ? "2026-05-30T00:00:00Z" : extra.lastLogin,
    },
  ],
  workspaceGroups: [{ email: "contractors@example.com", outsiders: 3, members: 5 }],
});

/** Engine options a case needs beyond the defaults: checks that span providers read the entity's other accounts. */
export const GCP_CASE_OPTS: Partial<Record<GcpCheckId, Partial<EngineOptions>>> = {
  "GCI-010": { orgDomains: ["example.com"] },
  "GCD-008": { orgDomains: ["example.com"] },
  "XP-045": { related: GITHUB_ENTITY },
  "XP-046": { related: GITHUB_ENTITY },
  "XP-054": {
    related: {
      ...GITHUB_ENTITY,
      githubOidcJobs: [{ ...OIDC_JOB, repo: "example-org/shop", subjects: ["repo:example-org/shop:ref:refs/heads/main"], assumes: [] }],
    },
  },
  "XP-047": { related: GITLAB_ENTITY },
  "XP-048": { related: GITLAB_ENTITY },
  "XP-040": { related: { vercelDomains: [{ host: "www.example.com", project: "web", projectId: "prj_1", protectsDeploymentUrls: true }] } },
  "XP-041": { related: { awsEndpoints: [{ kind: "cloudfront", name: "d1current.cloudfront.net" }] } },
  "XP-042": { related: { alibabaEndpoints: [{ kind: "oss", name: "current-bucket" }] } },
  "XP-043": { related: { githubPages: [{ host: "www.example.com", repo: "site" }] } },
  "XP-044": { related: { gitlabPages: [{ host: "www.example.com", repo: "example/site" }] } },
  "XP-037": { related: { dnsAddresses: [{ host: "shop.example.com", zone: "example.com", ip: "203.0.113.10", proxied: true }] } },
  "XP-049": { related: WORKSPACE_ENTITY({ twoSv: false }) },
  "XP-050": { related: WORKSPACE_ENTITY() },
  "XP-051": { related: WORKSPACE_ENTITY({ lastLogin: "2025-11-01T00:00:00Z" }) },
};
