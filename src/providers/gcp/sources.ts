// Every Google Cloud data source a scan reads. Like the other providers'
// registries, each has a coverage label, the IAM permissions that grant it (from
// src/shared/gcp.ts, which is also the role Keelson asks for) and an optional probe
// for the Add accounts flow.

import { GCP_APIS, GCP_DATA_PERMISSIONS, GCP_PERMISSIONS } from "../../shared/gcp.ts";
import { toolNeed } from "../../shared/tools.ts";
import type { GcpClient, GcpError } from "./client.ts";

export interface GcpSource {
  label: string;
  /** The IAM permissions that read it, and the API its project must enable. */
  permission: string;
  /** A cheap request that proves the key can read this source (Add accounts). */
  probe?: (c: GcpClient) => Promise<unknown>;
  /** Whether an error means there is nothing to read there, not that the key can't read it. The scan and the probe both ask this. */
  absent?: (e: GcpError) => boolean;
}

/** Security Command Center isn't activated for the project or its organization. */
const NOT_ACTIVATED = /not (been )?activated|isn't activated|not (been )?enabled for|has not been enabled|not subscribed|FAILED_PRECONDITION/i;

type Key = keyof typeof GCP_PERMISSIONS | "imagePull" | "registryNetwork" | "trivy" | "kev" | "doh";

const LABELS: Record<Key, { label: string; probe?: GcpSource["probe"]; absent?: GcpSource["absent"]; permission?: string }> = {
  project: { label: "The project, its folder and organization", probe: (c) => c.get(`https://cloudresourcemanager.googleapis.com/v3/projects/${c.project}`) },
  iam: {
    label: "The project's IAM policy",
    probe: (c) => c.post(`https://cloudresourcemanager.googleapis.com/v3/projects/${c.project}:getIamPolicy`),
  },
  orgIam: {
    label: "IAM policies of the project's folders and organization, which the project inherits (grant Keelson's role at the organization to read them)",
  },
  services: {
    label: "APIs enabled in the project",
    probe: (c) => c.get(`https://serviceusage.googleapis.com/v1/projects/${c.number}/services?filter=state:ENABLED&pageSize=1`),
  },
  serviceAccounts: {
    label: "Service accounts, their keys and who may act as them",
    probe: (c) => c.get(`https://iam.googleapis.com/v1/projects/${c.project}/serviceAccounts?pageSize=1`),
  },
  roles: { label: "Custom roles and their permissions", probe: (c) => c.get(`https://iam.googleapis.com/v1/projects/${c.project}/roles?pageSize=1`) },
  federation: {
    label: "Workload identity pools and their providers",
    probe: (c) => c.get(`https://iam.googleapis.com/v1/projects/${c.project}/locations/global/workloadIdentityPools?pageSize=1`),
  },
  orgPolicies: {
    label: "Organization policies in effect on the project",
    probe: (c) => c.get(`https://orgpolicy.googleapis.com/v2/projects/${c.project}/policies/iam.disableServiceAccountKeyCreation:getEffectivePolicy`),
    // A constraint this organization doesn't know (a managed one, on an older one) is simply not set.
    absent: (e) => e.status === 400 || e.status === 404,
  },
  contacts: {
    label: "Essential contacts for security notices",
    probe: (c) => c.get(`https://essentialcontacts.googleapis.com/v1/projects/${c.number}/contacts:compute?notificationCategories=SECURITY&pageSize=1`),
  },
  apiKeys: {
    label: "API keys and their restrictions (never the keys)",
    probe: (c) => c.get(`https://apikeys.googleapis.com/v2/projects/${c.project}/locations/global/keys?pageSize=1`),
  },
  keyActivity: { label: "When service account keys were last used (Policy Analyzer)" },
  instances: {
    label: "Compute Engine instances and project metadata (start-up scripts scanned for credentials, never stored)",
    probe: (c) => c.get(`https://compute.googleapis.com/compute/v1/projects/${c.project}/aggregated/instances?maxResults=1`),
  },
  templates: {
    label: "Instance templates (start-up scripts scanned for credentials, never stored)",
    probe: (c) => c.get(`https://compute.googleapis.com/compute/v1/projects/${c.project}/global/instanceTemplates?maxResults=1`),
  },
  firewalls: {
    label: "VPC networks, subnetworks and firewall rules",
    probe: (c) => c.get(`https://compute.googleapis.com/compute/v1/projects/${c.project}/global/firewalls?maxResults=1`),
  },
  firewallPolicies: {
    label:
      "Firewall policies in force on each network where instances run: the organization's and folders' (hierarchical) and network firewall policies (without them, VPC firewall rules are judged alone)",
  },
  addresses: {
    label: "External and internal addresses",
    probe: (c) => c.get(`https://compute.googleapis.com/compute/v1/projects/${c.project}/aggregated/addresses?maxResults=1`),
  },
  images: { label: "Custom disk images and who they're shared with" },
  loadBalancers: {
    label: "Load balancers: forwarding rules, proxies, SSL policies, backend services and Cloud Armor",
    probe: (c) => c.get(`https://compute.googleapis.com/compute/v1/projects/${c.project}/global/forwardingRules?maxResults=1`),
  },
  buckets: {
    label: "Cloud Storage buckets and their settings",
    probe: (c) => c.get(`https://storage.googleapis.com/storage/v1/b?project=${c.project}&maxResults=1`),
  },
  bucketIam: { label: "Cloud Storage buckets' IAM policies" },
  hmacKeys: {
    label: "Cloud Storage HMAC keys (never their secrets)",
    probe: (c) => c.get(`https://storage.googleapis.com/storage/v1/projects/${c.project}/hmacKeys?maxResults=1`),
  },
  sql: {
    label: "Cloud SQL instances, authorized networks, TLS and flags",
    probe: (c) => c.get(`https://sqladmin.googleapis.com/v1/projects/${c.project}/instances?maxResults=1`),
  },
  redis: {
    label: "Memorystore for Redis instances",
    probe: (c) => c.get(`https://redis.googleapis.com/v1/projects/${c.project}/locations/-/instances?pageSize=1`),
  },
  bigquery: {
    label: "BigQuery datasets and who they're shared with (never their data)",
    probe: (c) => c.get(`https://bigquery.googleapis.com/bigquery/v2/projects/${c.project}/datasets?maxResults=1`),
  },
  pubsub: { label: "Pub/Sub topics and their IAM policies", probe: (c) => c.get(`https://pubsub.googleapis.com/v1/projects/${c.project}/topics?pageSize=1`) },
  kms: {
    label: "Cloud KMS keys, rotation and IAM policies",
    probe: (c) => c.get(`https://cloudkms.googleapis.com/v1/projects/${c.project}/locations?pageSize=1`),
  },
  secrets: {
    label: "Secret Manager secrets and their IAM policies (names and dates, never values)",
    probe: (c) => c.get(`https://secretmanager.googleapis.com/v1/projects/${c.project}/secrets?pageSize=1`),
  },
  gke: { label: "GKE clusters and node pools", probe: (c) => c.get(`https://container.googleapis.com/v1/projects/${c.project}/locations/-/clusters`) },
  functions: {
    label: "Cloud Run functions (environment variables scanned for credentials, never stored)",
    probe: (c) => c.get(`https://cloudfunctions.googleapis.com/v2/projects/${c.project}/locations/-/functions?pageSize=1`),
  },
  run: {
    label: "Cloud Run services (environment variables scanned for credentials, never stored)",
    probe: (c) => c.get(`https://run.googleapis.com/apis/serving.knative.dev/v1/namespaces/${c.project}/services?limit=1`),
  },
  dns: { label: "Cloud DNS zones and records", probe: (c) => c.get(`https://dns.googleapis.com/dns/v1/projects/${c.project}/managedZones?maxResults=1`) },
  registries: {
    label: "Artifact Registry repositories and their Docker images",
    probe: (c) => c.get(`https://artifactregistry.googleapis.com/v1/projects/${c.project}/locations?pageSize=1`),
  },
  vertexAi: {
    label: "Vertex AI endpoints and whether they log requests and answers (never the log itself)",
    probe: (c) => c.get(`https://us-central1-aiplatform.googleapis.com/v1/projects/${c.project}/locations/us-central1/endpoints?pageSize=1`),
  },
  securityCommandCenter: {
    label: "Security Command Center's active findings about the project (none where it isn't activated)",
    probe: (c) =>
      c.get(`https://securitycenter.googleapis.com/v2/projects/${c.number}/sources/-/findings?pageSize=1&filter=${encodeURIComponent('state="ACTIVE"')}`),
    absent: (e) => [400, 403, 404].includes(e.status) && NOT_ACTIVATED.test(e.message),
  },
  imagePull: {
    label: "Pulling images from Artifact Registry, for Trivy to scan",
    permission: `${GCP_DATA_PERMISSIONS.join(", ")} (optional; without it images are listed, not scanned)`,
  },
  registryNetwork: {
    label: "Connecting to Artifact Registry from where Keelson runs, to pull images",
    permission:
      "A connection to each repository's host (<location>-docker.pkg.dev). A VPC Service Controls perimeter around Artifact Registry refuses others: add Keelson's address or identity to the perimeter's access level",
  },
  trivy: { label: "Packages, vulnerabilities and stored credentials in container images (Aqua Trivy)", permission: toolNeed("trivy") },
  kev: { label: "CISA's catalog of known exploited vulnerabilities", permission: "None: a public file, read from www.cisa.gov without a credential" },
  doh: {
    label: "Public DNS lookups of Cloud DNS's CNAME targets and delegated subdomains (cloudflare-dns.com)",
    permission: "None: public DNS queries, sent without the service account key",
  },
};

export type GcpSourceKey = Key;

const permissionOf = (k: Key): string => {
  const perms = (GCP_PERMISSIONS as Record<string, readonly string[]>)[k];
  const api = (GCP_APIS as Record<string, string>)[k];
  return perms ? `${perms.join(", ")} (${api})` : "";
};

export const GCP_SOURCES = Object.fromEntries(
  Object.entries(LABELS).map(([k, v]) => [k, { ...v, permission: v.permission ?? permissionOf(k as Key) }]),
) as Record<GcpSourceKey, GcpSource>;
export const GCP_SOURCE_KEYS = Object.keys(LABELS) as GcpSourceKey[];
