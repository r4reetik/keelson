// What Keelson needs from a Google Cloud service account: the IAM permissions of
// the custom role it is given, by the data source each one reads, and the APIs its
// own project must have enabled. The Add accounts flow shows the role as gcloud
// commands ready to paste (gcpRoleCommands); src/providers/gcp/sources.ts names
// each source's permissions from the same lists, so the two can't drift.
//
// Google's basic Viewer role and its read-only scope aren't enough to rely on:
// most Google Cloud APIs only accept the full cloud-platform scope, even to read,
// and Viewer reads data in some services. A custom role that lists exactly these
// read permissions is what keeps Keelson's service account to configuration.
// Never add a permission that reads data or a secret's value
// (storage.objects.get, secretmanager.versions.access, bigquery.tables.getData,
// iam.serviceAccounts.getAccessToken, cloudfunctions.functions.sourceCodeGet).
// artifactregistry.repositories.downloadArtifacts is the one exception, chosen to
// let Trivy pull container images (see "Container images" in AGENTS.md).

export const GCP_PERMISSIONS = {
  project: ["resourcemanager.projects.get"],
  iam: ["resourcemanager.projects.getIamPolicy"],
  orgIam: [
    "resourcemanager.folders.get",
    "resourcemanager.folders.getIamPolicy",
    "resourcemanager.organizations.get",
    "resourcemanager.organizations.getIamPolicy",
  ],
  services: ["serviceusage.services.list"],
  serviceAccounts: ["iam.serviceAccounts.list", "iam.serviceAccountKeys.list", "iam.serviceAccounts.getIamPolicy"],
  roles: ["iam.roles.list", "iam.roles.get"],
  federation: ["iam.workloadIdentityPools.list", "iam.workloadIdentityPoolProviders.list"],
  orgPolicies: ["orgpolicy.policy.get"],
  contacts: ["essentialcontacts.contacts.list"],
  apiKeys: ["apikeys.keys.list"],
  keyActivity: ["policyanalyzer.serviceAccountKeyLastAuthenticationActivities.query"],
  instances: ["compute.instances.list", "compute.projects.get"],
  templates: ["compute.instanceTemplates.list"],
  firewalls: ["compute.firewalls.list", "compute.networks.list", "compute.subnetworks.list"],
  firewallPolicies: ["compute.networks.getRegionEffectiveFirewalls"],
  addresses: ["compute.addresses.list", "compute.globalAddresses.list"],
  images: ["compute.images.list", "compute.images.getIamPolicy"],
  loadBalancers: [
    "compute.forwardingRules.list",
    "compute.globalForwardingRules.list",
    "compute.targetHttpsProxies.list",
    "compute.targetHttpProxies.list",
    "compute.targetSslProxies.list",
    "compute.sslPolicies.list",
    "compute.backendServices.list",
    "compute.regionBackendServices.list",
    "compute.securityPolicies.list",
    "compute.urlMaps.list",
    "compute.instanceGroups.list",
    "compute.instanceGroups.get",
  ],
  buckets: ["storage.buckets.list"],
  bucketIam: ["storage.buckets.getIamPolicy"],
  hmacKeys: ["storage.hmacKeys.list"],
  sql: ["cloudsql.instances.list"],
  redis: ["redis.instances.list"],
  bigquery: ["bigquery.datasets.get"],
  pubsub: ["pubsub.topics.list", "pubsub.topics.getIamPolicy"],
  kms: ["cloudkms.locations.list", "cloudkms.keyRings.list", "cloudkms.cryptoKeys.list", "cloudkms.cryptoKeys.getIamPolicy"],
  secrets: ["secretmanager.secrets.list", "secretmanager.secrets.getIamPolicy"],
  gke: ["container.clusters.list"],
  functions: ["cloudfunctions.functions.list", "cloudfunctions.functions.getIamPolicy"],
  run: ["run.services.list", "run.services.getIamPolicy"],
  dns: ["dns.managedZones.list", "dns.resourceRecordSets.list"],
  registries: [
    "artifactregistry.locations.list",
    "artifactregistry.repositories.list",
    "artifactregistry.repositories.getIamPolicy",
    "artifactregistry.dockerimages.list",
  ],
  // Vertex AI's endpoints: whether each logs its requests and answers, never the log or a prediction.
  vertexAi: ["aiplatform.locations.list", "aiplatform.endpoints.list"],
  // Security Command Center's active findings about the project (what it says, never data the project holds).
  securityCommandCenter: ["securitycenter.findings.list"],
} as const satisfies Record<string, readonly string[]>;

/** Pulling images for Trivy reads their layers: optional, and the one permission that reads data. */
export const GCP_DATA_PERMISSIONS = ["artifactregistry.repositories.downloadArtifacts"] as const;

/** The APIs each source calls. Google bills reads to the service account's own project, so they must be enabled there. */
export const GCP_APIS = {
  project: "cloudresourcemanager.googleapis.com",
  iam: "cloudresourcemanager.googleapis.com",
  orgIam: "cloudresourcemanager.googleapis.com",
  services: "serviceusage.googleapis.com",
  serviceAccounts: "iam.googleapis.com",
  roles: "iam.googleapis.com",
  federation: "iam.googleapis.com",
  orgPolicies: "orgpolicy.googleapis.com",
  contacts: "essentialcontacts.googleapis.com",
  apiKeys: "apikeys.googleapis.com",
  keyActivity: "policyanalyzer.googleapis.com",
  instances: "compute.googleapis.com",
  templates: "compute.googleapis.com",
  firewalls: "compute.googleapis.com",
  firewallPolicies: "compute.googleapis.com",
  addresses: "compute.googleapis.com",
  images: "compute.googleapis.com",
  loadBalancers: "compute.googleapis.com",
  buckets: "storage.googleapis.com",
  bucketIam: "storage.googleapis.com",
  hmacKeys: "storage.googleapis.com",
  sql: "sqladmin.googleapis.com",
  redis: "redis.googleapis.com",
  bigquery: "bigquery.googleapis.com",
  pubsub: "pubsub.googleapis.com",
  kms: "cloudkms.googleapis.com",
  secrets: "secretmanager.googleapis.com",
  gke: "container.googleapis.com",
  functions: "cloudfunctions.googleapis.com",
  run: "run.googleapis.com",
  dns: "dns.googleapis.com",
  registries: "artifactregistry.googleapis.com",
  vertexAi: "aiplatform.googleapis.com",
  securityCommandCenter: "securitycenter.googleapis.com",
} as const satisfies Record<keyof typeof GCP_PERMISSIONS, string>;

export type GcpPermissionSource = keyof typeof GCP_PERMISSIONS;

/** Every permission of Keelson's role, sorted and without repeats. */
export function gcpPermissions(withImages = true): string[] {
  const all = Object.values(GCP_PERMISSIONS).flat() as string[];
  return [...new Set([...all, ...(withImages ? GCP_DATA_PERMISSIONS : [])])].sort();
}

/** The APIs to enable in the service account's project, sorted. */
export const gcpApis = (): string[] => [...new Set(Object.values(GCP_APIS))].sort();

/**
 * The gcloud commands that set Keelson up: a custom role in the organization (or one project), a service account
 * with it, the APIs its project calls, and a key. Placeholders are in capitals for people to replace.
 */
export function gcpRoleCommands(): string {
  return [
    "# 1. Keelson's read-only role, in your organization (or use --project=PROJECT_ID for one project)",
    `gcloud iam roles create keelsonReadOnly --organization=ORGANIZATION_ID --title="Keelson read-only" --stage=GA \\\n  --permissions=${gcpPermissions().join(",")}`,
    "",
    "# 2. A service account for Keelson, in a project you choose",
    "gcloud iam service-accounts create keelson --project=PROJECT_ID --display-name=Keelson",
    "",
    "# 3. The role for every project in the organization (or a folder, or one project)",
    "gcloud organizations add-iam-policy-binding ORGANIZATION_ID \\\n  --member=serviceAccount:keelson@PROJECT_ID.iam.gserviceaccount.com --role=organizations/ORGANIZATION_ID/roles/keelsonReadOnly",
    "",
    "# 4. The APIs Keelson calls, enabled in the service account's project",
    `gcloud services enable --project=PROJECT_ID ${gcpApis().join(" ")}`,
    "",
    "# 5. A key to paste into Keelson",
    "gcloud iam service-accounts keys create keelson-key.json --iam-account=keelson@PROJECT_ID.iam.gserviceaccount.com",
  ].join("\n");
}
