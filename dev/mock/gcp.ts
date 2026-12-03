// A fictional Google Cloud organization for tests and the mock dev server: a
// production project with a public bucket, an open SSH rule on the default network,
// a database open to the internet, a service account key nobody rotated, a GitHub
// workload identity provider with no condition, and the other things the checks look
// for, beside a staging project that is in order. It answers only GET, plus the
// read methods Google only offers as POST, checks the token Google's mocked endpoint
// (./google.ts) issued, and holds values that must never reach a scan's stored data.

import { MOCK_KNOWN } from "./addresses.ts";
import { installMockGoogleAuth, mockServiceAccount, readToken } from "./google.ts";
import { installMockTrivy, MOCK_DIGEST, type MockTrivyOptions } from "./trivy.ts";

export const MOCK_GCP_PROJECT = "mock-shop-prod";
export const MOCK_GCP_NUMBER = "421337000001";
const STAGING = { id: "mock-shop-staging", number: "421337000002" };
const ORG = "100000000001";
export const MOCK_GCP_ACCOUNT = `gcp_${MOCK_GCP_NUMBER}`;
export const MOCK_GCP_DOMAIN = "mock-shop.example";
const SA = (name: string, project = MOCK_GCP_PROJECT) => `${name}@${project}.iam.gserviceaccount.com`;
const DEFAULT_SA = `${MOCK_GCP_NUMBER}-compute@developer.gserviceaccount.com`;
const { json: KEY_JSON } = mockServiceAccount(SA("keelson"), MOCK_GCP_PROJECT, "mockkeelsonkey0001", "100000000000000000001");
/** The credential as the vault stores it: the service account's JSON key. */
export const MOCK_GCP_TOKEN = KEY_JSON;
// Joined from parts: GitHub's push protection takes a literal Stripe live key for a real one and refuses the push.
const MOCK_STRIPE_KEY = ["sk", "live", "mockgcpfunction0000000001"].join("_");
/** Values the mock returns that a scan must drop. */
export const MOCK_GCP_SECRETS = ["AKIAMOCKGCPSTARTUP01", MOCK_STRIPE_KEY, "mock-run-env-value-DO-NOT-STORE", "AIzaMockKeyStringDoNotStore000000000001"];

const ZONE = "us-central1-a";
const R = "us-central1";
const C = `https://compute.googleapis.com/compute/v1/projects/${MOCK_GCP_PROJECT}`;
const POOL = `principalSet://iam.googleapis.com/projects/${MOCK_GCP_NUMBER}/locations/global/workloadIdentityPools/github`;

export interface MockGcpOptions {
  onRequest?: (url: URL, init?: RequestInit) => void;
  trivy?: MockTrivyOptions;
  /** Refuse these paths (regex on the path) with 403, as a role without the permission would. */
  deny?: RegExp[];
  /** APIs the scanned project hasn't enabled: the mock answers SERVICE_DISABLED for them. */
  disabled?: string[];
  /** A larger Artifact Registry: `repositories` more repositories, the first holding `images` images (a thousand a page) and each other one. */
  registry?: { repositories: number; images: number };
}

/** The larger registry asked for, while the mock is installed. */
let bulk: MockGcpOptions["registry"] | null = null;
/** The digest of image `i` in a bulk repository. */
export const mockGcpBulkDigest = (repository: number, i: number) =>
  `sha256:${(repository + 1).toString(16).padStart(8, "0")}${(i + 1).toString(16).padStart(56, "0")}`;

const DAY = 86_400_000;
const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();

const IAM = {
  version: 3,
  etag: "BwXmock=",
  bindings: [
    { role: "roles/owner", members: [`user:ana@${MOCK_GCP_DOMAIN}`, "user:freelancer@gmail.com"] },
    {
      role: "roles/editor",
      members: [`serviceAccount:${DEFAULT_SA}`, `serviceAccount:${SA("ci-deployer")}`, `serviceAccount:${MOCK_GCP_NUMBER}@cloudservices.gserviceaccount.com`],
    },
    { role: "roles/iam.serviceAccountUser", members: [`group:developers@${MOCK_GCP_DOMAIN}`] },
    { role: "roles/viewer", members: ["serviceAccount:sync@vendor-analytics-prod.iam.gserviceaccount.com", `group:contractors@${MOCK_GCP_DOMAIN}`] },
    { role: `organizations/${ORG}/roles/keelsonReadOnly`, members: [`serviceAccount:${SA("keelson")}`] },
    {
      role: "roles/storage.admin",
      members: [`user:sam@${MOCK_GCP_DOMAIN}`],
      condition: { title: "Expires in June", expression: "request.time < timestamp('2026-07-01T00:00:00Z')" },
    },
  ],
};

const INSTANCES = [
  {
    id: "7001",
    name: "web-1",
    zone: `${C}/zones/${ZONE}`,
    status: "RUNNING",
    tags: { items: ["web", "http-server"] },
    networkInterfaces: [
      { network: `${C}/global/networks/default`, networkIP: "10.128.0.2", accessConfigs: [{ type: "ONE_TO_ONE_NAT", natIP: "203.0.113.50" }] },
    ],
    serviceAccounts: [{ email: DEFAULT_SA, scopes: ["https://www.googleapis.com/auth/cloud-platform"] }],
    metadata: {
      items: [
        { key: "startup-script", value: "#!/bin/bash\nexport AWS_ACCESS_KEY_ID=AKIAMOCKGCPSTARTUP01\n/opt/web/start" },
        { key: "serial-port-enable", value: "TRUE" },
      ],
    },
    shieldedInstanceConfig: { enableSecureBoot: false },
    disks: [{ boot: true, licenses: ["https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12-bookworm"] }],
    labels: {},
  },
  {
    id: "7002",
    name: "bastion",
    zone: `${C}/zones/${ZONE}`,
    status: "RUNNING",
    tags: { items: ["ssh"] },
    networkInterfaces: [
      { network: `${C}/global/networks/default`, networkIP: "10.128.0.3", accessConfigs: [{ type: "ONE_TO_ONE_NAT", natIP: "203.0.113.51" }] },
    ],
    serviceAccounts: [{ email: SA("bastion"), scopes: ["https://www.googleapis.com/auth/logging.write"] }],
    metadata: { items: [{ key: "enable-oslogin", value: "FALSE" }] },
    shieldedInstanceConfig: { enableSecureBoot: true },
    disks: [{ boot: true }],
    labels: {},
  },
  {
    id: "7003",
    name: "gke-prod-default-pool-1a2b",
    zone: `${C}/zones/${ZONE}`,
    status: "RUNNING",
    tags: { items: ["gke-prod"] },
    networkInterfaces: [{ network: `${C}/global/networks/prod`, networkIP: "10.10.0.5" }],
    serviceAccounts: [{ email: DEFAULT_SA, scopes: ["https://www.googleapis.com/auth/cloud-platform"] }],
    metadata: { items: [] },
    labels: { "goog-gke-node": "" },
  },
];

const FIREWALLS = [
  {
    name: "default-allow-ssh",
    network: `${C}/global/networks/default`,
    direction: "INGRESS",
    priority: 65534,
    sourceRanges: ["0.0.0.0/0", MOCK_KNOWN.netskope],
    allowed: [{ IPProtocol: "tcp", ports: ["22"] }],
  },
  {
    name: "allow-web",
    network: `${C}/global/networks/default`,
    direction: "INGRESS",
    priority: 1000,
    sourceRanges: ["0.0.0.0/0"],
    allowed: [{ IPProtocol: "tcp", ports: ["80", "443"] }],
    targetTags: ["http-server"],
  },
  {
    name: "allow-postgres-office",
    network: `${C}/global/networks/prod`,
    direction: "INGRESS",
    priority: 1000,
    sourceRanges: ["198.51.100.0/24"],
    allowed: [{ IPProtocol: "tcp", ports: ["5432"] }],
  },
];

const list = (key: string, items: unknown[]) => ({ [key]: items });
const agg = (kind: string, items: unknown[], where = `zones/${ZONE}`) => ({ items: { [where]: { [kind]: items } } });

function routes(path: string, q: URLSearchParams, host: string): unknown | undefined {
  const P = `/v3/projects/${MOCK_GCP_PROJECT}`;
  if (host === "cloudresourcemanager.googleapis.com") {
    if (path === "/v3/projects:search")
      return list("projects", [
        {
          name: `projects/${MOCK_GCP_NUMBER}`,
          projectId: MOCK_GCP_PROJECT,
          displayName: "Mock Shop production",
          state: "ACTIVE",
          parent: `organizations/${ORG}`,
        },
        { name: `projects/${STAGING.number}`, projectId: STAGING.id, displayName: "Mock Shop staging", state: "ACTIVE", parent: `organizations/${ORG}` },
      ]);
    if (path === `/v3/projects/${MOCK_GCP_NUMBER}` || path === P)
      return {
        name: `projects/${MOCK_GCP_NUMBER}`,
        projectId: MOCK_GCP_PROJECT,
        displayName: "Mock Shop production",
        state: "ACTIVE",
        parent: `organizations/${ORG}`,
      };
    if (path === `/v3/organizations/${ORG}`) return { name: `organizations/${ORG}`, displayName: MOCK_GCP_DOMAIN, directoryCustomerId: "C0mock123" };
  }
  if (host === "serviceusage.googleapis.com" && path === `/v1/projects/${MOCK_GCP_NUMBER}/services`)
    return list(
      "services",
      [
        "compute",
        "storage",
        "iam",
        "sqladmin",
        "redis",
        "bigquery",
        "pubsub",
        "cloudkms",
        "secretmanager",
        "container",
        "cloudfunctions",
        "run",
        "dns",
        "artifactregistry",
        "apikeys",
        "generativelanguage",
        "orgpolicy",
        "essentialcontacts",
        "policyanalyzer",
      ].map((s) => ({ name: `projects/${MOCK_GCP_NUMBER}/services/${s}.googleapis.com`, config: { name: `${s}.googleapis.com` }, state: "ENABLED" })),
    );
  if (host === "iam.googleapis.com") {
    const I = `/v1/projects/${MOCK_GCP_PROJECT}`;
    if (path === `${I}/serviceAccounts`)
      return list(
        "accounts",
        [DEFAULT_SA, SA("ci-deployer"), SA("bastion"), SA("keelson"), SA("deploy")].map((email) => ({
          email,
          displayName: email.split("@")[0],
          disabled: false,
        })),
      );
    const keys = /^\/v1\/projects\/[^/]+\/serviceAccounts\/([^/]+)\/keys$/.exec(path);
    if (keys)
      return list(
        "keys",
        keys[1] === SA("ci-deployer")
          ? [
              {
                name: `${I}/serviceAccounts/${keys[1]}/keys/0123456789abcdef0123`,
                validAfterTime: ago(410),
                validBeforeTime: "9999-12-31T23:59:59Z",
                keyType: "USER_MANAGED",
              },
            ]
          : keys[1] === SA("keelson")
            ? [
                {
                  name: `${I}/serviceAccounts/${keys[1]}/keys/mockkeelsonkey0001`,
                  validAfterTime: ago(3),
                  validBeforeTime: "9999-12-31T23:59:59Z",
                  keyType: "USER_MANAGED",
                },
              ]
            : [],
      );
    if (path === `${I}/roles`)
      return list("roles", [
        {
          name: `projects/${MOCK_GCP_PROJECT}/roles/releaseManager`,
          title: "Release manager",
          includedPermissions: ["run.services.update", "iam.serviceAccounts.actAs", "resourcemanager.projects.setIamPolicy"],
        },
      ]);
    if (path === `/v1/organizations/${ORG}/roles`)
      return list("roles", [
        { name: `organizations/${ORG}/roles/keelsonReadOnly`, title: "Keelson read-only", includedPermissions: ["resourcemanager.projects.get"] },
      ]);
    if (path === `${I}/locations/global/workloadIdentityPools`)
      return list("workloadIdentityPools", [{ name: `projects/${MOCK_GCP_NUMBER}/locations/global/workloadIdentityPools/github`, state: "ACTIVE" }]);
    if (path === `/v1/projects/${MOCK_GCP_NUMBER}/locations/global/workloadIdentityPools/github/providers`)
      return list("workloadIdentityPoolProviders", [
        {
          name: `projects/${MOCK_GCP_NUMBER}/locations/global/workloadIdentityPools/github/providers/github`,
          state: "ACTIVE",
          oidc: { issuerUri: "https://token.actions.githubusercontent.com" },
          attributeMapping: { "google.subject": "assertion.sub", "attribute.repository": "assertion.repository" },
        },
      ]);
  }
  if (host === "orgpolicy.googleapis.com") {
    const k = /policies\/([^/:]+):getEffectivePolicy$/.exec(path)?.[1];
    if (k)
      return {
        name: `projects/${MOCK_GCP_NUMBER}/policies/${k}`,
        spec: { rules: k === "compute.requireOsLogin" ? [{ enforce: false }] : k.startsWith("iam.managed") ? [] : [{ enforce: false }] },
      };
  }
  if (host === "essentialcontacts.googleapis.com" && path.endsWith("/contacts:compute")) return {};
  if (host === "apikeys.googleapis.com" && path === `/v2/projects/${MOCK_GCP_PROJECT}/locations/global/keys`)
    return list("keys", [
      {
        name: "projects/mock/locations/global/keys/k1",
        uid: "k1",
        displayName: "storefront maps",
        createTime: ago(500),
        restrictions: { browserKeyRestrictions: { allowedReferrers: ["shop.mock-shop.example/*"] } },
        keyString: "AIzaMockKeyStringDoNotStore000000000001",
      },
      { name: "projects/mock/locations/global/keys/k2", uid: "k2", displayName: "old test key", createTime: ago(30) },
    ]);
  if (host === "policyanalyzer.googleapis.com")
    return list("activities", [
      {
        activity: {
          serviceAccountKey: {
            fullResourceName: `//iam.googleapis.com/projects/${MOCK_GCP_PROJECT}/serviceAccounts/${SA("ci-deployer")}/keys/0123456789abcdef0123`,
          },
          lastAuthenticatedTime: ago(200),
        },
      },
    ]);
  if (host === "compute.googleapis.com") {
    const p = path.replace(`/compute/v1/projects/${MOCK_GCP_PROJECT}`, "");
    if (p === "") return { name: MOCK_GCP_PROJECT, commonInstanceMetadata: { items: [{ key: "ssh-keys", value: "ana:ssh-ed25519 AAAAmock ana" }] } };
    if (p === "/aggregated/instances") return agg("instances", INSTANCES);
    if (p === "/global/instanceTemplates")
      return list("items", [
        {
          name: "web-template",
          properties: { metadata: { items: [] }, networkInterfaces: [{ accessConfigs: [{}] }], serviceAccounts: [{ email: DEFAULT_SA, scopes: [] }] },
        },
      ]);
    if (p === "/global/firewalls") return list("items", FIREWALLS);
    if (p === "/global/networks") return list("items", [{ name: "default", autoCreateSubnetworks: true }, { name: "prod" }]);
    if (p === "/aggregated/subnetworks")
      return agg(
        "subnetworks",
        [
          { name: "default", network: `${C}/global/networks/default`, region: `${C}/regions/${R}` },
          { name: "prod-us", network: `${C}/global/networks/prod`, region: `${C}/regions/${R}`, logConfig: { enable: true }, privateIpGoogleAccess: true },
        ],
        `regions/${R}`,
      );
    if (p === "/aggregated/addresses")
      return agg(
        "addresses",
        [
          {
            name: "web-ip",
            address: "203.0.113.50",
            addressType: "EXTERNAL",
            status: "IN_USE",
            region: `${C}/regions/${R}`,
            users: [`${C}/zones/${ZONE}/instances/web-1`],
          },
        ],
        `regions/${R}`,
      );
    if (p === "/global/addresses") return list("items", [{ name: "shop-lb", address: "203.0.113.60", addressType: "EXTERNAL", status: "IN_USE" }]);
    if (p === "/global/images") return list("items", [{ name: "web-golden-2026" }]);
    if (p === "/global/images/web-golden-2026/getIamPolicy") return { bindings: [{ role: "roles/compute.imageUser", members: ["allAuthenticatedUsers"] }] };
    if (p === "/global/forwardingRules")
      return list("items", [
        {
          name: "shop-https",
          IPAddress: "203.0.113.60",
          IPProtocol: "TCP",
          portRange: "443-443",
          loadBalancingScheme: "EXTERNAL_MANAGED",
          target: `${C}/global/targetHttpsProxies/shop-https`,
        },
        {
          name: "shop-http",
          IPAddress: "203.0.113.60",
          IPProtocol: "TCP",
          portRange: "80-80",
          loadBalancingScheme: "EXTERNAL_MANAGED",
          target: `${C}/global/targetHttpProxies/shop-http`,
        },
      ]);
    if (p === "/aggregated/forwardingRules") return { items: {} };
    if (p === "/aggregated/targetHttpsProxies")
      return agg(
        "targetHttpsProxies",
        [{ name: "shop-https", selfLink: `${C}/global/targetHttpsProxies/shop-https`, urlMap: `${C}/global/urlMaps/shop` }],
        "global",
      );
    if (p === "/aggregated/targetHttpProxies")
      return agg(
        "targetHttpProxies",
        [{ name: "shop-http", selfLink: `${C}/global/targetHttpProxies/shop-http`, urlMap: `${C}/global/urlMaps/shop` }],
        "global",
      );
    if (p === "/global/targetSslProxies" || p === "/global/sslPolicies" || p === "/global/securityPolicies") return list("items", []);
    if (p === "/aggregated/backendServices")
      return agg(
        "backendServices",
        [{ name: "shop-backend", selfLink: `${C}/global/backendServices/shop-backend`, loadBalancingScheme: "EXTERNAL_MANAGED" }],
        "global",
      );
    if (p === "/aggregated/urlMaps")
      return agg(
        "urlMaps",
        [
          {
            name: "shop",
            selfLink: `${C}/global/urlMaps/shop`,
            defaultService: `${C}/global/backendServices/shop-backend`,
            hostRules: [{ hosts: ["shop.mock-shop.example"] }],
          },
        ],
        "global",
      );
  }
  if (host === "storage.googleapis.com") {
    if (path === "/storage/v1/b")
      return list("items", [
        {
          name: "mock-shop-public-assets",
          location: "US",
          iamConfiguration: { uniformBucketLevelAccess: { enabled: true }, publicAccessPrevention: "inherited" },
          website: { mainPageSuffix: "index.html" },
        },
        {
          name: "mock-shop-exports",
          location: "US-CENTRAL1",
          iamConfiguration: { uniformBucketLevelAccess: { enabled: false }, publicAccessPrevention: "inherited" },
        },
      ]);
    if (path === "/storage/v1/b/mock-shop-public-assets/iam") return { bindings: [{ role: "roles/storage.objectViewer", members: ["allUsers"] }] };
    if (path === "/storage/v1/b/mock-shop-exports/iam")
      return { bindings: [{ role: "roles/storage.legacyBucketOwner", members: [`projectOwner:${MOCK_GCP_PROJECT}`] }] };
    if (path === "/storage/v1/b/mock-shop-exports/acl") return list("items", [{ entity: "allAuthenticatedUsers", role: "READER" }]);
    if (path === `/storage/v1/projects/${MOCK_GCP_PROJECT}/hmacKeys`)
      return list("items", [{ accessId: "GOOGMOCKHMACACCESSID01", serviceAccountEmail: SA("ci-deployer"), state: "ACTIVE", timeCreated: ago(300) }]);
  }
  if (host === "sqladmin.googleapis.com" && path === `/v1/projects/${MOCK_GCP_PROJECT}/instances`)
    return list("items", [
      {
        name: "orders-db",
        region: R,
        databaseVersion: "POSTGRES_15",
        instanceType: "CLOUD_SQL_INSTANCE",
        ipAddresses: [{ type: "PRIMARY", ipAddress: "203.0.113.70" }],
        settings: {
          ipConfiguration: {
            ipv4Enabled: true,
            authorizedNetworks: [
              { name: "temp", value: "0.0.0.0/0" },
              { name: "partner", value: MOCK_KNOWN.bank },
            ],
            sslMode: "ALLOW_UNENCRYPTED_AND_ENCRYPTED",
          },
          backupConfiguration: { enabled: true },
        },
      },
    ]);
  if (host === "redis.googleapis.com")
    return list("instances", [
      {
        name: `projects/${MOCK_GCP_PROJECT}/locations/${R}/instances/sessions`,
        authEnabled: false,
        transitEncryptionMode: "DISABLED",
        authorizedNetwork: `projects/${MOCK_GCP_PROJECT}/global/networks/prod`,
      },
    ]);
  if (host === "bigquery.googleapis.com") {
    if (path === `/bigquery/v2/projects/${MOCK_GCP_PROJECT}/datasets`)
      return list("datasets", [{ datasetReference: { datasetId: "public_stats" }, location: "US" }]);
    if (path === `/bigquery/v2/projects/${MOCK_GCP_PROJECT}/datasets/public_stats`)
      return {
        location: "US",
        access: [
          { role: "READER", specialGroup: "allAuthenticatedUsers" },
          { role: "OWNER", userByEmail: `ana@${MOCK_GCP_DOMAIN}` },
        ],
      };
  }
  if (host === "pubsub.googleapis.com") {
    if (path === `/v1/projects/${MOCK_GCP_PROJECT}/topics`) return list("topics", [{ name: `projects/${MOCK_GCP_PROJECT}/topics/orders` }]);
    if (path.endsWith(":getIamPolicy")) return { bindings: [] };
  }
  if (host === "cloudkms.googleapis.com") {
    if (path === `/v1/projects/${MOCK_GCP_PROJECT}/locations`) return list("locations", [{ locationId: R }, { locationId: "global" }]);
    if (path === `/v1/projects/${MOCK_GCP_PROJECT}/locations/${R}/keyRings`)
      return list("keyRings", [{ name: `projects/${MOCK_GCP_PROJECT}/locations/${R}/keyRings/app` }]);
    if (path.endsWith("/keyRings")) return list("keyRings", []);
    if (path.endsWith("/cryptoKeys"))
      return list("cryptoKeys", [
        { name: `projects/${MOCK_GCP_PROJECT}/locations/${R}/keyRings/app/cryptoKeys/orders`, purpose: "ENCRYPT_DECRYPT", primary: { state: "ENABLED" } },
      ]);
    if (path.endsWith(":getIamPolicy")) return { bindings: [] };
  }
  if (host === "secretmanager.googleapis.com") {
    if (path === `/v1/projects/${MOCK_GCP_PROJECT}/secrets`)
      return list("secrets", [{ name: `projects/${MOCK_GCP_NUMBER}/secrets/stripe-key`, createTime: ago(60) }]);
    if (path.endsWith(":getIamPolicy")) return { bindings: [] };
  }
  if (host === "container.googleapis.com") {
    if (path === `/v1/projects/${MOCK_GCP_PROJECT}/locations/-/clusters`)
      return list("clusters", [
        {
          name: "prod",
          location: R,
          currentMasterVersion: "1.30.5-gke.1000",
          privateClusterConfig: { enablePrivateNodes: true },
          masterAuthorizedNetworksConfig: { enabled: false },
          workloadIdentityConfig: {},
          nodePools: [{ name: "default-pool", config: { serviceAccount: "default" }, management: { autoUpgrade: true } }],
          shieldedNodes: { enabled: true },
          releaseChannel: { channel: "REGULAR" },
        },
      ]);
    if (path === `/v1/projects/${MOCK_GCP_PROJECT}/locations/${R}/serverConfig`)
      return { validMasterVersions: ["1.33.4-gke.1000", "1.32.8-gke.1100", "1.31.12-gke.1000"] };
  }
  if (host === "cloudfunctions.googleapis.com") {
    if (path === `/v2/projects/${MOCK_GCP_PROJECT}/locations/-/functions`)
      return list("functions", [
        {
          name: `projects/${MOCK_GCP_PROJECT}/locations/${R}/functions/stripe-webhook`,
          environment: "GEN_1",
          buildConfig: { runtime: "nodejs14" },
          serviceConfig: {
            ingressSettings: "ALLOW_ALL",
            environmentVariables: { STRIPE_SECRET: MOCK_STRIPE_KEY },
            uri: "https://us-central1-mock-shop-prod.cloudfunctions.net/stripe-webhook",
          },
        },
      ]);
    if (path === `/v2/projects/${MOCK_GCP_PROJECT}/locations/${R}/runtimes`)
      return list("runtimes", [
        { name: "nodejs14", stage: "DECOMMISSIONED" },
        { name: "nodejs22", stage: "GA" },
      ]);
    if (path.endsWith(":getIamPolicy")) return { bindings: [{ role: "roles/cloudfunctions.invoker", members: ["allUsers"] }] };
  }
  if (host === "run.googleapis.com") {
    if (path === `/apis/serving.knative.dev/v1/namespaces/${MOCK_GCP_PROJECT}/services`)
      return list("items", [
        {
          metadata: { name: "checkout", labels: { "cloud.googleapis.com/location": R }, annotations: { "run.googleapis.com/ingress": "all" } },
          spec: {
            template: {
              spec: {
                containers: [
                  {
                    image: `us-central1-docker.pkg.dev/${MOCK_GCP_PROJECT}/images/checkout@${MOCK_DIGEST.garCheckout}`,
                    env: [{ name: "SESSION_SECRET", value: "mock-run-env-value-DO-NOT-STORE" }],
                  },
                ],
              },
            },
          },
          status: { url: "https://checkout-mock.a.run.app" },
        },
      ]);
    if (path.endsWith(":getIamPolicy")) return { bindings: [{ role: "roles/run.invoker", members: ["allUsers"] }] };
  }
  if (host === "dns.googleapis.com") {
    if (path === `/dns/v1/projects/${MOCK_GCP_PROJECT}/managedZones`)
      return list("managedZones", [{ name: "mock-shop", dnsName: `${MOCK_GCP_DOMAIN}.`, visibility: "public", dnssecConfig: { state: "off" } }]);
    if (path === `/dns/v1/projects/${MOCK_GCP_PROJECT}/managedZones/mock-shop/rrsets`)
      return list("rrsets", [
        { name: `shop.${MOCK_GCP_DOMAIN}.`, type: "A", rrdatas: ["203.0.113.60"] },
        { name: `old-assets.${MOCK_GCP_DOMAIN}.`, type: "CNAME", rrdatas: ["c.storage.googleapis.com."] },
        { name: `legacy.${MOCK_GCP_DOMAIN}.`, type: "A", rrdatas: ["203.0.113.99"] },
      ]);
  }
  if (host === "artifactregistry.googleapis.com") {
    const A = `/v1/projects/${MOCK_GCP_PROJECT}/locations`;
    if (path === A) return list("locations", [{ locationId: R }]);
    if (path === `${A}/${R}/repositories`)
      return list("repositories", [
        { name: `projects/${MOCK_GCP_PROJECT}/locations/${R}/repositories/images`, format: "DOCKER" },
        ...Array.from({ length: bulk?.repositories ?? 0 }, (_, n) => ({
          name: `projects/${MOCK_GCP_PROJECT}/locations/${R}/repositories/bulk-${n}`,
          format: "DOCKER",
        })),
      ]);
    if (path.endsWith(":getIamPolicy")) return { bindings: [] };
    const many = /\/repositories\/bulk-(\d+)\/dockerImages$/.exec(path);
    if (many && bulk) {
      const n = Number(many[1]);
      const count = n === 0 ? bulk.images : 1;
      const from = Number(q.get("pageToken") ?? 0);
      const size = Math.min(Number(q.get("pageSize")) || 100, 1000);
      const image = (i: number) => ({
        uri: `us-central1-docker.pkg.dev/${MOCK_GCP_PROJECT}/bulk-${n}/app@${mockGcpBulkDigest(n, i)}`,
        // Half of them untagged: earlier builds whose tag moved on.
        tags: i % 2 ? [] : [`b${i}`],
        uploadTime: ago(30),
        updateTime: ago(30),
      });
      const page = Array.from({ length: Math.max(0, Math.min(size, count - from)) }, (_, i) => image(from + i));
      return { dockerImages: page, ...(from + size < count ? { nextPageToken: String(from + size) } : {}) };
    }
    if (path.endsWith("/dockerImages"))
      return list("dockerImages", [
        {
          uri: `us-central1-docker.pkg.dev/${MOCK_GCP_PROJECT}/images/checkout@${MOCK_DIGEST.garCheckout}`,
          tags: ["2.3.1"],
          uploadTime: ago(9),
          updateTime: ago(9),
        },
      ]);
  }
  void q;
  return undefined;
}

/** The read methods Google only offers as POST, which the mock answers. */
function posted(path: string, host: string): unknown | undefined {
  if (host === "cloudresourcemanager.googleapis.com" && path === `/v3/projects/${MOCK_GCP_PROJECT}:getIamPolicy`) return IAM;
  if (host === "cloudresourcemanager.googleapis.com" && path === `/v3/organizations/${ORG}:getIamPolicy`)
    return { bindings: [{ role: "roles/resourcemanager.organizationAdmin", members: [`group:gcp-admins@${MOCK_GCP_DOMAIN}`] }] };
  const sa = /^\/v1\/projects\/[^/]+\/serviceAccounts\/([^/:]+):getIamPolicy$/.exec(path);
  if (host === "iam.googleapis.com" && sa)
    return sa[1] === SA("deploy")
      ? { bindings: [{ role: "roles/iam.workloadIdentityUser", members: [`${POOL}/*`] }] }
      : sa[1] === SA("ci-deployer")
        ? { bindings: [{ role: "roles/iam.serviceAccountTokenCreator", members: [`user:sam@${MOCK_GCP_DOMAIN}`] }] }
        : { bindings: [] };
  return undefined;
}

export function installMockGcp(o: MockGcpOptions = {}): () => void {
  bulk = o.registry ?? null;
  const restoreAuth = installMockGoogleAuth({ onRequest: o.onRequest });
  const restoreTrivy = installMockTrivy(o.trivy);
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    if (
      !url.hostname.endsWith(".googleapis.com") ||
      url.hostname === "oauth2.googleapis.com" ||
      url.hostname === "admin.googleapis.com" ||
      url.hostname === "cloudidentity.googleapis.com"
    )
      return real(input as string, init);
    o.onRequest?.(url, init);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const token = readToken(new Headers(init?.headers).get("authorization"));
    if (!token || token.iss !== SA("keelson") || !token.scope.includes("cloud-platform"))
      return json({ error: { code: 401, message: "Request had invalid authentication credentials.", status: "UNAUTHENTICATED" } }, 401);
    if (o.deny?.some((r) => r.test(url.pathname)))
      return json({ error: { code: 403, message: "Permission denied (mock).", status: "PERMISSION_DENIED" } }, 403);
    const api = url.hostname.replace(/^(.+)\.googleapis\.com$/, "$1");
    if (o.disabled?.includes(api))
      return json(
        {
          error: {
            code: 403,
            message: `${api} API has not been used in project ${MOCK_GCP_NUMBER} before or it is disabled.`,
            status: "PERMISSION_DENIED",
            details: [
              {
                "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                reason: "SERVICE_DISABLED",
                metadata: { consumer: `projects/${MOCK_GCP_NUMBER}`, service: url.hostname },
              },
            ],
          },
        },
        403,
      );
    const method = init?.method || "GET";
    if (method === "POST") {
      const body = posted(url.pathname, url.hostname);
      return body === undefined ? json({ error: { code: 405, message: "Method not allowed (mock)." } }, 405) : json(body);
    }
    if (method !== "GET") return json({ error: { code: 405, message: "Method not allowed (mock)." } }, 405);
    const body = routes(url.pathname, url.searchParams, url.hostname);
    return body === undefined ? json({ error: { code: 404, message: `Not found (mock): ${url.pathname}`, status: "NOT_FOUND" } }, 404) : json(body);
  }) as typeof fetch;
  return () => {
    globalThis.fetch = real;
    bulk = null;
    restoreTrivy();
    restoreAuth();
  };
}
