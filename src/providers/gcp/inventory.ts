// Reads one Google Cloud project into a GcpInventory. Every read is a GET (or a
// read method Google only offers as POST, see client.ts), and each answer is
// reduced to what the checks need as it arrives: IAM policies keep who has which
// role, metadata values, start-up scripts and environment variables are scanned
// for credentials in memory and only the kind found is kept, and API keys' and
// HMAC keys' secrets are never asked for.
//
// APIs the project hasn't enabled are skipped: nothing of that kind can exist
// there, so they read as empty rather than as a gap.

import { secretInVariables, secretKindIn } from "../../core/secret-patterns.ts";
import { GcpError, type GcpClient, type Json } from "./client.ts";
import { readSecurityCommandCenter } from "./detectors.ts";
import { GCP_APIS } from "../../shared/gcp.ts";
import type { ProgressEvent } from "../../core/types.ts";
import type {
  GcpAddress,
  GcpAiEndpoint,
  GcpApiKey,
  GcpBinding,
  GcpBucket,
  GcpCluster,
  GcpCustomRole,
  GcpDataset,
  GcpDnsZone,
  GcpEffectivePolicies,
  GcpFirewallPolicy,
  GcpFirewallRule,
  GcpPolicyRule,
  GcpFunction,
  GcpHmacKey,
  GcpIdentityProvider,
  GcpImage,
  GcpInheritedBinding,
  GcpInstance,
  GcpInventory,
  GcpKmsKey,
  GcpLoadBalancer,
  GcpNetwork,
  GcpOrgPolicy,
  GcpRedisInstance,
  GcpRegistry,
  GcpRegistryImage,
  GcpRunService,
  GcpSecret,
  GcpServiceAccount,
  GcpSqlInstance,
  GcpTemplate,
  GcpTopic,
} from "./types.ts";
import { GCP_SOURCES, type GcpSourceKey } from "./sources.ts";
import { lookupDangling, type DanglingLookups } from "../../core/dangling-dns.ts";
import { clouddnsZones } from "./checks/dangling.ts";

const CRM = "https://cloudresourcemanager.googleapis.com/v3";
const COMPUTE = "https://compute.googleapis.com/compute/v1/projects";
/** Per-item reads (a bucket's IAM, a secret's IAM…) stop here per kind, as on AWS. */
export const MAX_ITEMS = 300;

/** Members that mean everyone: anyone on the internet, or anyone signed in to any Google account. */
export const PUBLIC_MEMBERS = new Set(["allUsers", "allAuthenticatedUsers"]);

/** Organization policies Keelson reads, with the managed constraint Google introduced for the same setting. */
export const ORG_CONSTRAINTS = [
  "iam.disableServiceAccountKeyCreation",
  "iam.managed.disableServiceAccountKeyCreation",
  "iam.allowedPolicyMemberDomains",
  "iam.automaticIamGrantsForDefaultServiceAccounts",
  "storage.publicAccessPrevention",
  "storage.uniformBucketLevelAccess",
  "compute.requireOsLogin",
  "compute.vmExternalIpAccess",
  "sql.restrictPublicIp",
  "compute.skipDefaultNetworkCreation",
] as const;

/** Permissions in a custom role that let a holder give itself more access. */
export const ESCALATION_PERMISSIONS = [
  "resourcemanager.projects.setIamPolicy",
  "resourcemanager.folders.setIamPolicy",
  "resourcemanager.organizations.setIamPolicy",
  "iam.serviceAccounts.setIamPolicy",
  "iam.serviceAccounts.getAccessToken",
  "iam.serviceAccounts.signJwt",
  "iam.serviceAccounts.signBlob",
  "iam.serviceAccounts.implicitDelegation",
  "iam.serviceAccountKeys.create",
  "iam.roles.update",
  "iam.roles.create",
  "orgpolicy.policy.set",
  "deploymentmanager.deployments.create",
  "cloudbuild.builds.create",
  "compute.projects.setCommonInstanceMetadata",
  "compute.instances.setMetadata",
  "storage.hmacKeys.create",
];
/** actAs alone hands over nothing; with one of these, it puts a service account's access in the holder's hands. */
const ACT_AS_WITH = [
  "compute.instances.create",
  "cloudfunctions.functions.create",
  "cloudfunctions.functions.update",
  "run.services.create",
  "run.services.update",
  "dataflow.jobs.create",
  "composer.environments.create",
  "dataproc.clusters.create",
  "cloudscheduler.jobs.create",
];

const last = (url: unknown): string =>
  String(url ?? "")
    .split("/")
    .pop() ?? "";
/** "projects/p/zones/us-central1-a" or "…/regions/us-central1" → "us-central1". */
export const regionOf = (url: unknown): string => {
  const s = String(url ?? "");
  const zone = /\/zones\/([a-z]+-[a-z]+\d+)-[a-z]$/.exec(s)?.[1];
  return zone ?? (/\/(regions|locations)\/([^/]+)/.exec(s)?.[2] || s.split("/").pop() || "");
};
const time = (s: unknown): number | null => {
  const t = Date.parse(String(s ?? ""));
  return Number.isFinite(t) ? t : null;
};
const seconds = (s: unknown): number | null => {
  const m = /^(\d+(?:\.\d+)?)s$/.exec(String(s ?? ""));
  return m ? Number(m[1]) : null;
};

/** IAM bindings as Keelson keeps them. */
export function bindingsOf(policy: Json): GcpBinding[] {
  return (Array.isArray(policy?.bindings) ? policy.bindings : []).map((b: Json) => ({
    role: String(b.role ?? ""),
    members: (Array.isArray(b.members) ? b.members : []).map(String),
    condition: b.condition ? String(b.condition.title || b.condition.expression || "a condition") : null,
  }));
}

/** Roles a policy grants to allUsers or allAuthenticatedUsers, unconditionally. */
export function publicRolesOf(policy: Json): { member: string; role: string }[] {
  return bindingsOf(policy).flatMap((b) => (b.condition ? [] : b.members.filter((m) => PUBLIC_MEMBERS.has(m)).map((member) => ({ member, role: b.role }))));
}

/** Credentials in a set of metadata items or environment variables: the key and the kind, never the value. */
export function secretsIn(vars: Record<string, unknown>): { key: string; kind: string; likely: boolean }[] {
  const out: { key: string; kind: string; likely: boolean }[] = [];
  for (const [key, raw] of Object.entries(vars)) {
    if (key === "ssh-keys" || key === "sshKeys") continue;
    const value = typeof raw === "string" ? raw : "";
    // A script is text with lines of its own: look inside it, not only at its name.
    const kind = /script|user-data/i.test(key) ? secretKindIn(value) : null;
    if (kind) {
      out.push({ key, kind, likely: false });
      continue;
    }
    const found = secretInVariables({ [key]: value });
    if (found) out.push({ key, kind: found.kind, likely: found.likely });
  }
  return out;
}

/** A read that failed: noted as its source's gap, and `empty` in its place. */
const gap =
  <T>(c: GcpClient, source: GcpSourceKey, empty: T) =>
  (e: unknown): T => {
    c.note(source, false, e);
    return empty;
  };

const metadataOf = (m: Json): Record<string, string> =>
  Object.fromEntries((Array.isArray(m?.items) ? m.items : []).map((i: Json) => [String(i.key ?? ""), String(i.value ?? "")]));
const truthy = (v: string | undefined) => /^(true|1|yes)$/i.test(String(v ?? "").trim());

export async function collectGcp(c: GcpClient, onProgress: (p: ProgressEvent) => void = () => {}): Promise<GcpInventory> {
  onProgress({ phase: "Reading the project" });
  const project = await c.connect();
  c.note("project", true);
  const inv: GcpInventory = {
    accountId: `gcp_${c.number}`,
    projectId: c.project,
    projectNumber: c.number,
    projectName: String(project.displayName || c.project),
    now: Date.now(),
    organization: null,
    ancestors: [],
    self: { email: c.key.clientEmail, keyId: c.key.keyId },
    unreadable: [],
    enabledApis: null,
    regions: [],
    projectIam: null,
    inheritedIam: null,
    serviceAccounts: null,
    customRoles: null,
    identityProviders: null,
    orgPolicies: null,
    securityContacts: null,
    securityCommandCenter: null,
    apiKeys: null,
    projectMetadata: null,
    instances: null,
    templates: null,
    firewalls: null,
    firewallPolicies: null,
    networks: null,
    addresses: null,
    images: null,
    loadBalancers: null,
    buckets: null,
    hmacKeys: null,
    sql: null,
    redis: null,
    aiEndpoints: null,
    datasets: null,
    topics: null,
    kmsKeys: null,
    secrets: null,
    clusters: null,
    functions: null,
    runServices: null,
    dnsZones: null,
    registries: null,
    registryImages: null,
    released: [],
  };

  // Which APIs the project has enabled: the rest are skipped, since nothing of theirs can be in it.
  const enabled = await c.list<Json>(
    "services",
    `https://serviceusage.googleapis.com/v1/projects/${c.number}/services?filter=state:ENABLED&pageSize=200`,
    "services",
  );
  if (enabled) {
    inv.enabledApis = enabled.map((s) => String(s.config?.name || last(s.name))).sort();
    c.enabled = new Set(inv.enabledApis);
    // Resource Manager answers for every project, enabled or not.
    c.enabled.add(GCP_APIS.project);
  }
  /** Reads a source only where its API is enabled; elsewhere it is empty and readable. */
  const where = async <T>(source: GcpSourceKey, read: () => Promise<T | null>, empty: T): Promise<T | null> => {
    const api = (GCP_APIS as Record<string, string>)[source];
    if (api && !c.has(api)) {
      c.note(source, true);
      return empty;
    }
    return read();
  };

  onProgress({ phase: "Reading IAM" });
  await Promise.all([
    readIam(c, inv, project),
    where("serviceAccounts", () => readServiceAccounts(c), []).then((x) => (inv.serviceAccounts = x)),
    where("roles", () => readRoles(c, inv), []).then((x) => (inv.customRoles = x)),
    where("federation", () => readFederation(c), []).then((x) => (inv.identityProviders = x)),
    where("orgPolicies", () => readOrgPolicies(c), {}).then((x) => (inv.orgPolicies = x)),
    where(
      "contacts",
      async () => {
        const list = await c.list<Json>(
          "contacts",
          `https://essentialcontacts.googleapis.com/v1/projects/${c.number}/contacts:compute?notificationCategories=SECURITY&pageSize=100`,
          "contacts",
        );
        return list ? list.length : null;
      },
      0,
    ).then((x) => (inv.securityContacts = x)),
    where("apiKeys", () => readApiKeys(c), []).then((x) => (inv.apiKeys = x)),
    // Not by the project's enabled APIs: Security Command Center is activated for an organization or a project, and reads
    // are billed to the service account's project, so the scanned project needn't enable its API.
    readSecurityCommandCenter(c).then((x) => (inv.securityCommandCenter = x)),
  ]);
  if (inv.serviceAccounts?.some((s) => s.keys.length)) await readKeyActivity(c, inv.serviceAccounts);

  onProgress({ phase: "Reading Compute Engine and networks" });
  await Promise.all([
    where("instances", () => readInstances(c, inv), []).then((x) => (inv.instances = x)),
    where("templates", () => readTemplates(c), []).then((x) => (inv.templates = x)),
    where("firewalls", () => readNetworks(c, inv), []).then((x) => (inv.firewalls = x)),
    where("addresses", () => readAddresses(c), []).then((x) => (inv.addresses = x)),
    where("images", () => readImages(c), []).then((x) => (inv.images = x)),
    where("loadBalancers", () => readLoadBalancers(c), []).then((x) => (inv.loadBalancers = x)),
  ]);
  // The organization's, folders' and network firewall policies in force where instances run: what decides who reaches them.
  if (inv.instances && inv.networks) inv.firewallPolicies = await where("firewallPolicies", () => readPolicies(c, inv), []);

  onProgress({ phase: "Reading storage, databases and keys" });
  await Promise.all([
    where("buckets", () => readBuckets(c), []).then((x) => (inv.buckets = x)),
    where("hmacKeys", () => readHmacKeys(c), []).then((x) => (inv.hmacKeys = x)),
    where("sql", () => readSql(c), []).then((x) => (inv.sql = x)),
    where("redis", () => readRedis(c), []).then((x) => (inv.redis = x)),
    where("bigquery", () => readDatasets(c), []).then((x) => (inv.datasets = x)),
    where("pubsub", () => readTopics(c), []).then((x) => (inv.topics = x)),
    where("kms", () => readKms(c), []).then((x) => (inv.kmsKeys = x)),
    where("secrets", () => readSecrets(c), []).then((x) => (inv.secrets = x)),
  ]);

  onProgress({ phase: "Reading GKE, Cloud Run, Vertex AI and DNS" });
  await Promise.all([
    where("gke", () => readClusters(c), []).then((x) => (inv.clusters = x)),
    where("functions", () => readFunctions(c), []).then((x) => (inv.functions = x)),
    where("run", () => readRun(c), []).then((x) => (inv.runServices = x)),
    where("vertexAi", () => readAiEndpoints(c), []).then((x) => (inv.aiEndpoints = x)),
    where("dns", () => readDns(c), []).then((x) => (inv.dnsZones = x)),
    where("registries", () => readRegistries(c, inv), []).then((x) => (inv.registries = x)),
  ]);
  if (inv.functions && inv.runServices) {
    // A 2nd gen function is called through its Cloud Run service: that service's IAM decides who may.
    const open = new Set(inv.runServices.filter((s) => s.public).map((s) => `${s.region}/${s.name}`));
    for (const f of inv.functions) if (f.service) f.public ||= open.has(`${f.region}/${last(f.service)}`);
  }

  if (inv.dnsZones) inv.dangling = await lookupClouddns(c, inv.dnsZones);

  const regions = new Set<string>();
  for (const i of inv.instances ?? []) regions.add(i.region);
  for (const x of [
    ...(inv.sql ?? []),
    ...(inv.redis ?? []),
    ...(inv.aiEndpoints ?? []),
    ...(inv.functions ?? []),
    ...(inv.runServices ?? []),
    ...(inv.clusters ?? []),
  ])
    regions.add(x.region);
  inv.regions = [...regions].filter(Boolean).sort();
  inv.unreadable = [...c.coverage.values()].filter((x) => !x.ok).map((x) => x.key);
  return inv;
}

/** The project's IAM policy, and its folders' and organization's, walking up from the project. */
async function readIam(c: GcpClient, inv: GcpInventory, project: Json): Promise<void> {
  const policy = (url: string) => c.post(url, { options: { requestedPolicyVersion: 3 } });
  try {
    inv.projectIam = bindingsOf(await policy(`${CRM}/projects/${c.project}:getIamPolicy`));
    c.note("iam", true);
  } catch (e) {
    c.note("iam", false, e);
  }
  const inherited: GcpInheritedBinding[] = [];
  let parent = String(project.parent ?? "");
  let complete = true;
  for (let depth = 0; parent && depth < 12; depth++) {
    const [kind, id] = parent.split("/");
    try {
      const node = await c.get(`${CRM}/${parent}`);
      if (kind === "organizations") {
        const domain = String(node.displayName ?? id).toLowerCase();
        inv.organization = { id, domain, customerId: node.directoryCustomerId ? String(node.directoryCustomerId) : null };
        inv.ancestors.push(`organization ${domain}`);
      } else inv.ancestors.push(`folder ${node.displayName ?? id}`);
      const name = inv.ancestors[inv.ancestors.length - 1];
      try {
        inherited.push(...bindingsOf(await policy(`${CRM}/${parent}:getIamPolicy`)).map((b) => ({ ...b, from: name })));
      } catch {
        complete = false;
      }
      parent = kind === "organizations" ? "" : String(node.parent ?? "");
    } catch {
      complete = false;
      break;
    }
  }
  // An organization's or folder's policy Keelson couldn't read could hold anything: inherited grants are unknown then.
  inv.inheritedIam = complete ? inherited : null;
  c.note(
    "orgIam",
    complete,
    complete
      ? undefined
      : new GcpError(
          403,
          "The folders' or organization's IAM policy couldn't be read: grant Keelson's role at the organization, so inherited grants are checked too.",
        ),
  );
}

async function readServiceAccounts(c: GcpClient): Promise<GcpServiceAccount[] | null> {
  const list = await c.list<Json>("serviceAccounts", `https://iam.googleapis.com/v1/projects/${c.project}/serviceAccounts?pageSize=100`, "accounts");
  if (!list) return null;
  const defaults = new Set([`${c.number}-compute@developer.gserviceaccount.com`, `${c.project}@appspot.gserviceaccount.com`]);
  return Promise.all(
    list.slice(0, 1000).map(async (a): Promise<GcpServiceAccount> => {
      const email = String(a.email ?? "").toLowerCase();
      const base = `https://iam.googleapis.com/v1/projects/${c.project}/serviceAccounts/${email}`;
      const [keys, iam] = await Promise.all([
        c.get(`${base}/keys?keyTypes=USER_MANAGED`).catch(gap(c, "serviceAccounts", null)),
        c.post(`${base}:getIamPolicy`).catch(() => null),
      ]);
      return {
        email,
        name: String(a.displayName || email.split("@")[0]),
        disabled: !!a.disabled,
        isDefault: defaults.has(email),
        iam: iam ? bindingsOf(iam) : null,
        keys: (keys?.keys ?? []).map((k: Json) => {
          const expires = time(k.validBeforeTime);
          return {
            id: last(k.name),
            created: time(k.validAfterTime),
            // Keys that never expire say year 9999.
            expires: expires && expires < Date.parse("9000-01-01") ? expires : null,
            disabled: !!k.disabled,
            lastUsed: null,
          };
        }),
      };
    }),
  );
}

/** When each user-managed key last signed in, from Policy Analyzer. Optional: without it, idle keys aren't judged. */
async function readKeyActivity(c: GcpClient, accounts: GcpServiceAccount[]): Promise<void> {
  if (!c.has(GCP_APIS.keyActivity)) return;
  const list = await c.list<Json>(
    "keyActivity",
    `https://policyanalyzer.googleapis.com/v1/projects/${c.project}/locations/global/activityTypes/serviceAccountKeyLastAuthentication/activities:query?pageSize=1000`,
    "activities",
  );
  if (!list) return;
  const used = new Map<string, number>();
  for (const a of list) {
    const id = last(a.activity?.serviceAccountKey?.fullResourceName ?? a.fullResourceName);
    const at = time(a.activity?.lastAuthenticatedTime);
    if (id && at) used.set(id, at);
  }
  for (const s of accounts) for (const k of s.keys) k.lastUsed = used.get(k.id) ?? null;
}

async function readRoles(c: GcpClient, inv: GcpInventory): Promise<GcpCustomRole[] | null> {
  const project = await c.list<Json>("roles", `https://iam.googleapis.com/v1/projects/${c.project}/roles?view=FULL&pageSize=300`, "roles");
  if (!project) return null;
  // Organization roles can be bound in the project too; reading them needs the role at the organization.
  const org = inv.organization
    ? await c.pages(`https://iam.googleapis.com/v1/organizations/${inv.organization.id}/roles?view=FULL&pageSize=300`, "roles").catch(() => [])
    : [];
  return [...project.map((r) => ({ r, scope: "project" })), ...org.map((r) => ({ r, scope: "organization" }))]
    .filter(({ r }) => !r.deleted)
    .map(({ r, scope }) => {
      const perms: string[] = (r.includedPermissions ?? []).map(String);
      const has = new Set(perms);
      const escalation = ESCALATION_PERMISSIONS.filter((p) => has.has(p));
      if (has.has("iam.serviceAccounts.actAs")) {
        const how = ACT_AS_WITH.filter((p) => has.has(p));
        if (how.length) escalation.push(`iam.serviceAccounts.actAs with ${how.join(", ")}`);
      }
      return { name: String(r.name ?? ""), title: String(r.title || last(r.name)), scope, escalation, permissions: perms.length };
    });
}

async function readFederation(c: GcpClient): Promise<GcpIdentityProvider[] | null> {
  const pools = await c.list<Json>(
    "federation",
    `https://iam.googleapis.com/v1/projects/${c.project}/locations/global/workloadIdentityPools?pageSize=100`,
    "workloadIdentityPools",
  );
  if (!pools) return null;
  const out: GcpIdentityProvider[] = [];
  for (const p of pools.filter((x) => x.state !== "DELETED")) {
    const providers = await c.list<Json>("federation", `https://iam.googleapis.com/v1/${p.name}/providers?pageSize=100`, "workloadIdentityPoolProviders", {
      quiet: true,
    });
    for (const pr of providers ?? []) {
      if (pr.state === "DELETED") continue;
      out.push({
        pool: last(p.name),
        provider: last(pr.name),
        disabled: !!(pr.disabled || p.disabled),
        issuer: pr.oidc?.issuerUri ? String(pr.oidc.issuerUri).replace(/\/$/, "").toLowerCase() : pr.aws ? "aws" : pr.saml ? "saml" : "other",
        condition: pr.attributeCondition ? String(pr.attributeCondition) : null,
        mapping: Object.fromEntries(Object.entries(pr.attributeMapping ?? {}).map(([k, v]) => [k, String(v)])),
      });
    }
  }
  return out;
}

/** The effective state of each organization policy Keelson reads. A constraint nobody set is in its default state. */
async function readOrgPolicies(c: GcpClient): Promise<Record<string, GcpOrgPolicy> | null> {
  const out: Record<string, GcpOrgPolicy> = {};
  let failed: unknown = null;
  await Promise.all(
    ORG_CONSTRAINTS.map(async (k) => {
      try {
        const p = await c.get(`https://orgpolicy.googleapis.com/v2/projects/${c.project}/policies/${k}:getEffectivePolicy`);
        const rules: Json[] = p?.spec?.rules ?? [];
        // A rule with a condition applies only sometimes: the constraint is then neither on nor off for certain.
        const plain = rules.filter((r) => !r.condition);
        const enforced = rules.some((r) => r.condition) && !plain.length ? null : plain.some((r) => r.enforce === true);
        const allowAll = plain.some((r) => r.allowAll);
        const values = plain.flatMap((r) => r.values?.allowedValues ?? []).map(String);
        out[k] = { enforced, allowed: allowAll || (!values.length && !plain.some((r) => r.denyAll)) ? null : values };
      } catch (e) {
        if (GCP_SOURCES.orgPolicies.absent?.(e as GcpError)) out[k] = { enforced: false, allowed: null };
        else failed = e;
      }
    }),
  );
  if (failed) {
    c.note("orgPolicies", false, failed);
    return null;
  }
  c.note("orgPolicies", true);
  return out;
}

async function readApiKeys(c: GcpClient): Promise<GcpApiKey[] | null> {
  const keys = await c.list<Json>("apiKeys", `https://apikeys.googleapis.com/v2/projects/${c.project}/locations/global/keys?pageSize=300`, "keys");
  if (!keys) return null;
  return keys.map((k) => {
    const r = k.restrictions ?? {};
    return {
      id: String(k.uid || last(k.name)),
      name: String(k.displayName || last(k.name)),
      created: time(k.createTime),
      apis: (r.apiTargets ?? []).map((t: Json) => String(t.service ?? "")),
      clients: !!(r.browserKeyRestrictions || r.serverKeyRestrictions || r.androidKeyRestrictions || r.iosKeyRestrictions),
    };
  });
}

async function readInstances(c: GcpClient, inv: GcpInventory): Promise<GcpInstance[] | null> {
  const meta = await c.read<Json>("instances", `${COMPUTE}/${c.project}`);
  if (meta) {
    const m = metadataOf(meta.commonInstanceMetadata);
    inv.projectMetadata = {
      osLogin: truthy(m["enable-oslogin"]),
      osLogin2fa: truthy(m["enable-oslogin-2fa"]),
      sshKeys: !!(m["ssh-keys"] || m.sshKeys),
      secrets: secretsIn(m),
    };
  }
  const list = await c.list<Json>("instances", `${COMPUTE}/${c.project}/aggregated/instances?maxResults=500&returnPartialSuccess=true`, (b) =>
    Object.values(b?.items ?? {}).flatMap((x: Json) => x?.instances ?? []),
  );
  if (!list || !inv.projectMetadata) return list ? [] : null;
  const project = inv.projectMetadata;
  return list.map((i) => {
    const m = metadataOf(i.metadata);
    const nics: Json[] = i.networkInterfaces ?? [];
    const sa = i.serviceAccounts?.[0];
    const labels = i.labels ?? {};
    const managedBy =
      labels["goog-gke-node"] !== undefined || /^gke-/.test(i.name)
        ? "GKE"
        : labels["goog-dataproc-cluster-name"]
          ? "Dataproc"
          : labels["goog-dataflow-job-id"]
            ? "Dataflow"
            : null;
    const boot = (i.disks ?? []).find((d: Json) => d.boot);
    const license = last(boot?.licenses?.[0]);
    return {
      id: String(i.id ?? ""),
      name: String(i.name ?? ""),
      zone: last(i.zone),
      region: regionOf(i.zone),
      status: String(i.status ?? ""),
      network: nics.map((n) => last(n.network)),
      tags: (i.tags?.items ?? []).map(String),
      publicIps: nics
        .flatMap((n) => [...(n.accessConfigs ?? []).map((a: Json) => a.natIP), ...(n.ipv6AccessConfigs ?? []).map((a: Json) => a.externalIpv6)])
        .filter(Boolean)
        .map(String),
      internalIps: nics.map((n) => String(n.networkIP ?? "")).filter(Boolean),
      serviceAccount: sa?.email ? String(sa.email).toLowerCase() : null,
      fullApiAccess: (sa?.scopes ?? []).some((s: string) => /\/auth\/cloud-platform$/.test(s)),
      blockProjectSshKeys: truthy(m["block-project-ssh-keys"]),
      // The instance's own value wins over the project's.
      osLogin: m["enable-oslogin"] !== undefined ? truthy(m["enable-oslogin"]) : project.osLogin,
      osLogin2fa: m["enable-oslogin-2fa"] !== undefined ? truthy(m["enable-oslogin-2fa"]) : project.osLogin2fa,
      serialPort: truthy(m["serial-port-enable"]),
      sshKeys: !!(m["ssh-keys"] || m.sshKeys),
      shieldedSecureBoot: i.shieldedInstanceConfig ? !!i.shieldedInstanceConfig.enableSecureBoot : null,
      ipForwarding: !!i.canIpForward,
      secrets: secretsIn(m),
      os: license ? license.replace(/-/g, " ") : null,
      managedBy,
    };
  });
}

async function readTemplates(c: GcpClient): Promise<GcpTemplate[] | null> {
  const list = await c.list<Json>("templates", `${COMPUTE}/${c.project}/global/instanceTemplates?maxResults=500`, "items");
  return (
    list?.map((t) => {
      const p = t.properties ?? {};
      const sa = p.serviceAccounts?.[0];
      return {
        name: String(t.name ?? ""),
        secrets: secretsIn(metadataOf(p.metadata)),
        publicIp: (p.networkInterfaces ?? []).some((n: Json) => (n.accessConfigs ?? []).length),
        serviceAccount: sa?.email ? String(sa.email).toLowerCase() : null,
        fullApiAccess: (sa?.scopes ?? []).some((s: string) => /\/auth\/cloud-platform$/.test(s)),
      };
    }) ?? null
  );
}

async function readNetworks(c: GcpClient, inv: GcpInventory): Promise<GcpFirewallRule[] | null> {
  const [rules, networks, subnets] = await Promise.all([
    c.list<Json>("firewalls", `${COMPUTE}/${c.project}/global/firewalls?maxResults=500`, "items"),
    c.list<Json>("firewalls", `${COMPUTE}/${c.project}/global/networks?maxResults=500`, "items"),
    c.list<Json>("firewalls", `${COMPUTE}/${c.project}/aggregated/subnetworks?maxResults=500&returnPartialSuccess=true`, (b) =>
      Object.values(b?.items ?? {}).flatMap((x: Json) => x?.subnetworks ?? []),
    ),
  ]);
  if (networks && subnets)
    inv.networks = networks.map(
      (n): GcpNetwork => ({
        name: String(n.name ?? ""),
        legacy: !!n.IPv4Range,
        ...(n.networkFirewallPolicyEnforcementOrder === "BEFORE_CLASSIC_FIREWALL" ? { policyOrder: "before" as const } : {}),
        subnets: subnets
          .filter((s) => last(s.network) === n.name)
          .map((s) => ({
            name: String(s.name),
            region: regionOf(s.region),
            flowLogs: !!(s.logConfig?.enable ?? s.enableFlowLogs),
            privateGoogleAccess: !!s.privateIpGoogleAccess,
          })),
      }),
    );
  return (
    rules?.map((r) => {
      const allowed: Json[] = r.allowed ?? [];
      const denied: Json[] = r.denied ?? [];
      return {
        name: String(r.name ?? ""),
        network: last(r.network),
        direction: r.direction === "EGRESS" ? "EGRESS" : "INGRESS",
        action: denied.length && !allowed.length ? "deny" : "allow",
        priority: Number(r.priority ?? 1000),
        disabled: !!r.disabled,
        sources: [...(r.sourceRanges ?? [])].map(String),
        rules: (allowed.length ? allowed : denied).map((a) => ({ protocol: String(a.IPProtocol ?? "all").toLowerCase(), ports: (a.ports ?? []).map(String) })),
        targetTags: (r.targetTags ?? []).map(String),
        targetServiceAccounts: (r.targetServiceAccounts ?? []).map((s: string) => s.toLowerCase()),
        logging: !!r.logConfig?.enable,
      };
    }) ?? null
  );
}

/**
 * The firewall policies in force on each of the project's networks in each region its instances run in, from Compute
 * Engine's getEffectiveFirewalls: hierarchical policies (the organization's and folders', from the top down), the global
 * network firewall policy and the regional one. It needs a permission on the network only, so the policies above the
 * project are read without access to the organization. Null unless every network and region was read.
 */
async function readPolicies(c: GcpClient, inv: GcpInventory): Promise<GcpEffectivePolicies[] | null> {
  const own = new Map((inv.networks ?? []).map((n) => [n.name, n]));
  const pairs = [
    ...new Set(
      (inv.instances ?? []).filter((i) => i.status !== "TERMINATED").flatMap((i) => i.network.filter((n) => own.has(n)).map((n) => `${n} ${i.region}`)),
    ),
  ].sort();
  const read = await Promise.all(
    pairs.map(async (pair): Promise<GcpEffectivePolicies | null> => {
      const [network, region] = pair.split(" ");
      const url = `${COMPUTE}/${c.project}/regions/${region}/firewallPolicies/getEffectiveFirewalls?network=${encodeURIComponent(`${COMPUTE}/${c.project}/global/networks/${network}`)}`;
      const body = await c.get(url).catch(gap(c, "firewallPolicies", null));
      if (!body) return null;
      return { network, region, order: own.get(network)?.policyOrder ?? "after", policies: policiesOf(body) };
    }),
  );
  if (read.some((x) => !x)) return null;
  c.note("firewallPolicies", true);
  return read as GcpEffectivePolicies[];
}

const POLICY_KIND: Record<string, GcpFirewallPolicy["kind"]> = { HIERARCHY: "hierarchy", NETWORK: "network", NETWORK_REGIONAL: "regional" };
const INTERNAL_SOURCE = new Set(["INTRA_VPC", "VPC_NETWORKS", "NON_INTERNET"]);

/** A getEffectiveFirewalls answer's policies, in the order given (the organization's first), with their ingress rules. */
export function policiesOf(body: Json): GcpFirewallPolicy[] {
  return (body?.firewallPolicys ?? []).flatMap((p: Json): GcpFirewallPolicy[] => {
    const kind = POLICY_KIND[String(p.type ?? "")];
    if (!kind) return [];
    return [
      {
        id: String(p.name ?? ""),
        name: String(p.shortName || p.displayName || p.name || ""),
        kind,
        priority: typeof p.priority === "number" ? p.priority : null,
        rules: (p.rules ?? []).filter((r: Json) => r.direction !== "EGRESS").map(policyRuleOf),
      },
    ];
  });
}

function policyRuleOf(r: Json): GcpPolicyRule {
  const m: Json = r.match ?? {};
  const type = String(m.srcNetworkType ?? m.srcNetworkContext ?? "");
  const ranges: string[] = (m.srcIpRanges ?? []).map(String);
  const unresolved = [
    ...(m.srcRegionCodes?.length ? [`countries ${m.srcRegionCodes.join(", ")}`] : []),
    ...(m.srcAddressGroups ?? []).map((g: string) => `address group ${last(g)}`),
    ...(m.srcFqdns?.length ? ["domain names"] : []),
    ...(m.srcThreatIntelligences?.length ? [`threat intelligence lists ${m.srcThreatIntelligences.join(", ")}`] : []),
  ];
  // A source of internal kinds only (VPC networks, secure tags) is traffic from inside Google Cloud, never the internet.
  const internalKinds = !!(m.srcSecureTags?.length || m.srcNetworks?.length);
  const internetType = type === "INTERNET";
  const internalOnly = INTERNAL_SOURCE.has(type) || (!ranges.length && !unresolved.length && !internetType && internalKinds);
  const secureTags: Json[] = r.targetSecureTags ?? [];
  const action = String(r.action ?? "").toLowerCase();
  return {
    priority: Number(r.priority ?? 0),
    name: r.ruleName ? String(r.ruleName) : null,
    action: action === "deny" ? "deny" : action === "goto_next" ? "goto_next" : action === "apply_security_profile_group" ? "inspect" : "allow",
    // A rule whose every target secure tag is gone is ignored, as Google Cloud ignores it.
    disabled: !!r.disabled || (secureTags.length > 0 && secureTags.every((t) => t.state === "INEFFECTIVE")),
    sources: internetType && !ranges.length && !unresolved.length ? ["0.0.0.0/0", "::/0"] : ranges,
    unresolved,
    internalOnly,
    rules: (m.layer4Configs ?? []).map((x: Json) => ({ protocol: String(x.ipProtocol ?? "all").toLowerCase(), ports: (x.ports ?? []).map(String) })),
    targetServiceAccounts: (r.targetServiceAccounts ?? []).map((s: string) => s.toLowerCase()),
    bySecureTags: secureTags.some((t) => t.state !== "INEFFECTIVE"),
    targetNetworks: (r.targetResources ?? []).map(last),
    forLoadBalancers: r.targetType === "INTERNAL_MANAGED_LB" || !!r.targetForwardingRules?.length,
    destination: !!(
      m.destIpRanges?.length ||
      m.destAddressGroups?.length ||
      m.destFqdns?.length ||
      m.destRegionCodes?.length ||
      m.destThreatIntelligences?.length
    ),
  };
}

async function readAddresses(c: GcpClient): Promise<GcpAddress[] | null> {
  const [regional, global] = await Promise.all([
    c.list<Json>("addresses", `${COMPUTE}/${c.project}/aggregated/addresses?maxResults=500&returnPartialSuccess=true`, (b) =>
      Object.values(b?.items ?? {}).flatMap((x: Json) => x?.addresses ?? []),
    ),
    c.list<Json>("addresses", `${COMPUTE}/${c.project}/global/addresses?maxResults=500`, "items"),
  ]);
  if (!regional || !global) return null;
  return [...regional, ...global].map((a) => ({
    address: String(a.address ?? ""),
    name: String(a.name ?? ""),
    region: a.region ? regionOf(a.region) : "global",
    type: String(a.addressType ?? "EXTERNAL"),
    status: String(a.status ?? ""),
    users: (a.users ?? []).map(last),
    // Cloud NAT is a Cloud Router's: the router is what uses an address it sends traffic out from.
    natRouter: last((a.users ?? []).find((u: string) => /\/routers\//.test(u))) || null,
    natAuto: a.purpose === "NAT_AUTO",
  }));
}

async function readImages(c: GcpClient): Promise<GcpImage[] | null> {
  const list = await c.list<Json>("images", `${COMPUTE}/${c.project}/global/images?maxResults=500`, "items");
  if (!list) return null;
  return Promise.all(
    list.slice(0, MAX_ITEMS).map(async (img) => {
      const policy = await c.get(`${COMPUTE}/${c.project}/global/images/${img.name}/getIamPolicy`).catch(gap(c, "images", null));
      const members = bindingsOf(policy).flatMap((b) => b.members);
      return {
        name: String(img.name ?? ""),
        public: members.includes("allUsers") ? "allUsers" : members.includes("allAuthenticatedUsers") ? "allAuthenticatedUsers" : null,
        sharedWith: members.filter(
          (m) => !PUBLIC_MEMBERS.has(m) && !m.startsWith("projectOwner:") && !m.startsWith("projectEditor:") && !m.startsWith("projectViewer:"),
        ),
      } as GcpImage;
    }),
  );
}

async function readLoadBalancers(c: GcpClient): Promise<GcpLoadBalancer[] | null> {
  const agg = (kind: string) => (b: Json) => Object.values(b?.items ?? {}).flatMap((x: Json) => x?.[kind] ?? []);
  const p = `${COMPUTE}/${c.project}`;
  const [globalRules, regionalRules, https, http, ssl, policies, backends, urlMaps] = await Promise.all([
    c.list<Json>("loadBalancers", `${p}/global/forwardingRules?maxResults=500`, "items"),
    c.list<Json>("loadBalancers", `${p}/aggregated/forwardingRules?maxResults=500&returnPartialSuccess=true`, agg("forwardingRules")),
    c.list<Json>("loadBalancers", `${p}/aggregated/targetHttpsProxies?maxResults=500&returnPartialSuccess=true`, agg("targetHttpsProxies")),
    c.list<Json>("loadBalancers", `${p}/aggregated/targetHttpProxies?maxResults=500&returnPartialSuccess=true`, agg("targetHttpProxies")),
    c.list<Json>("loadBalancers", `${p}/global/targetSslProxies?maxResults=500`, "items"),
    c.list<Json>("loadBalancers", `${p}/global/sslPolicies?maxResults=500`, "items"),
    c.list<Json>("loadBalancers", `${p}/aggregated/backendServices?maxResults=500&returnPartialSuccess=true`, agg("backendServices")),
    c.list<Json>("loadBalancers", `${p}/aggregated/urlMaps?maxResults=500&returnPartialSuccess=true`, agg("urlMaps")),
  ]);
  if (!globalRules || !regionalRules || !https || !http || !ssl || !policies || !backends || !urlMaps) return null;
  const bySelf = (list: Json[]) =>
    new Map(list.map((x) => [String(x.selfLink ?? "").replace(/^https:\/\/www\.googleapis\.com/, "https://compute.googleapis.com"), x]));
  const norm = (u: unknown) => String(u ?? "").replace(/^https:\/\/www\.googleapis\.com/, "https://compute.googleapis.com");
  const proxies = bySelf([...https, ...http, ...ssl]);
  const sslPolicies = bySelf(policies);
  const services = bySelf(backends);
  const maps = bySelf(urlMaps);
  const backendOf = (url: unknown) => {
    const b = services.get(norm(url));
    return b
      ? [
          {
            name: String(b.name),
            armor: b.securityPolicy ? last(b.securityPolicy) : null,
            kind: String(b.loadBalancingScheme ?? ""),
            logging: !!b.logConfig?.enable,
            iap: !!b.iap?.enabled,
          },
        ]
      : [];
  };
  const seen = new Set<string>();
  const out: GcpLoadBalancer[] = [];
  for (const r of [...globalRules, ...regionalRules]) {
    const scheme = String(r.loadBalancingScheme ?? "");
    if (!scheme.startsWith("EXTERNAL")) continue;
    const proxy = proxies.get(norm(r.target));
    const kind = String(r.target ?? "").includes("targetHttpsProxies")
      ? "https"
      : String(r.target ?? "").includes("targetHttpProxies")
        ? "http"
        : String(r.target ?? "").includes("targetSslProxies")
          ? "ssl"
          : String(r.IPProtocol ?? "tcp").toLowerCase();
    const map = proxy?.urlMap ? maps.get(norm(proxy.urlMap)) : null;
    const svcUrls = new Set<string>(
      [
        map?.defaultService,
        ...(map?.pathMatchers ?? []).flatMap((m: Json) => [
          m.defaultService,
          ...(m.pathRules ?? []).map((x: Json) => x.service),
          ...(m.routeRules ?? []).map((x: Json) => x.service),
        ]),
        proxy?.service,
        r.backendService,
      ]
        .filter(Boolean)
        .map(norm),
    );
    const policy = proxy?.sslPolicy ? sslPolicies.get(norm(proxy.sslPolicy)) : null;
    const key = `${r.IPAddress}/${r.portRange}/${r.target}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      name: String(map?.name ?? proxy?.name ?? r.name ?? ""),
      region: r.region ? regionOf(r.region) : "global",
      address: String(r.IPAddress ?? ""),
      protocol: kind,
      ports: r.portRange ? [String(r.portRange)] : (r.ports ?? []).map(String),
      scheme,
      tls:
        kind === "https" || kind === "ssl"
          ? policy
            ? { policy: String(policy.name), minVersion: String(policy.minTlsVersion ?? "TLS_1_0"), profile: String(policy.profile ?? "COMPATIBLE") }
            : { policy: null, minVersion: "TLS_1_0", profile: "COMPATIBLE" }
          : null,
      hosts: (map?.hostRules ?? []).flatMap((h: Json) => h.hosts ?? []).map(String),
      backends: [...svcUrls].flatMap(backendOf),
      redirectsToHttps: !!map?.defaultUrlRedirect?.httpsRedirect,
    });
  }
  return out;
}

async function readBuckets(c: GcpClient): Promise<GcpBucket[] | null> {
  const list = await c.list<Json>("buckets", `https://storage.googleapis.com/storage/v1/b?project=${c.project}&projection=noAcl&maxResults=1000`, "items");
  if (!list) return null;
  let iamFailed: unknown = null;
  const out = await Promise.all(
    list.slice(0, 1000).map(async (b): Promise<GcpBucket> => {
      const name = String(b.name ?? "");
      const uniform = !!b.iamConfiguration?.uniformBucketLevelAccess?.enabled;
      const base = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(name)}`;
      const [policy, acl] = await Promise.all([
        c.get(`${base}/iam?optionsRequestedPolicyVersion=3`).catch((e) => {
          iamFailed ??= e;
          return null;
        }),
        uniform ? null : c.get(`${base}/acl`).catch(() => null),
      ]);
      return {
        name,
        location: String(b.location ?? "").toLowerCase(),
        publicRoles: policy ? (publicRolesOf(policy) as GcpBucket["publicRoles"]) : [],
        publicAccessPrevention: String(b.iamConfiguration?.publicAccessPrevention ?? "inherited"),
        uniformAccess: uniform,
        publicAcl: (acl?.items ?? []).filter((a: Json) => PUBLIC_MEMBERS.has(a.entity)).map((a: Json) => `${a.entity} ${String(a.role ?? "").toLowerCase()}`),
        website: !!(b.website?.mainPageSuffix || b.website?.notFoundPage),
        iamUnreadable: !policy,
      };
    }),
  );
  c.note("bucketIam", !iamFailed, iamFailed);
  return out;
}

async function readHmacKeys(c: GcpClient): Promise<GcpHmacKey[] | null> {
  const list = await c.list<Json>("hmacKeys", `https://storage.googleapis.com/storage/v1/projects/${c.project}/hmacKeys?maxResults=1000`, "items");
  return (
    list?.map((k) => ({
      id: String(k.accessId ?? "").slice(-4),
      serviceAccount: String(k.serviceAccountEmail ?? "").toLowerCase(),
      state: String(k.state ?? ""),
      created: time(k.timeCreated),
    })) ?? null
  );
}

async function readSql(c: GcpClient): Promise<GcpSqlInstance[] | null> {
  const list = await c.list<Json>("sql", `https://sqladmin.googleapis.com/v1/projects/${c.project}/instances?maxResults=500`, "items");
  return (
    list?.map((i) => {
      const ip = i.settings?.ipConfiguration ?? {};
      const version = String(i.databaseVersion ?? "");
      return {
        name: String(i.name ?? ""),
        region: String(i.region ?? ""),
        engine: version.split("_")[0].toLowerCase(),
        version,
        publicIp: ip.ipv4Enabled ? String((i.ipAddresses ?? []).find((a: Json) => a.type === "PRIMARY")?.ipAddress ?? "") || "pending" : null,
        outgoingIp: String((i.ipAddresses ?? []).find((a: Json) => a.type === "OUTGOING")?.ipAddress ?? "") || null,
        privateIp: !!ip.privateNetwork,
        authorized: (ip.authorizedNetworks ?? []).map((n: Json) => ({ name: String(n.name ?? ""), value: String(n.value ?? "") })),
        // Before sslMode existed, requireSsl alone said it.
        sslMode: String(ip.sslMode ?? (ip.requireSsl ? "TRUSTED_CLIENT_CERTIFICATE_REQUIRED" : "ALLOW_UNENCRYPTED_AND_ENCRYPTED")),
        backups: !!i.settings?.backupConfiguration?.enabled,
        flags: Object.fromEntries((i.settings?.databaseFlags ?? []).map((f: Json) => [String(f.name), String(f.value ?? "")])),
        replica: i.instanceType === "READ_REPLICA_INSTANCE" || !!i.masterInstanceName,
        regional:
          i.instanceType === "CLOUD_SQL_INSTANCE" && !i.masterInstanceName
            ? ({ REGIONAL: true, ZONAL: false }[String(i.settings?.availabilityType)] ?? null)
            : null,
      };
    }) ?? null
  );
}

/**
 * Vertex AI endpoints. They are listed per location, each at its own host, so the locations the project may use are asked
 * for first. A location that has no endpoints service (400, 404) is empty; a refusal is a gap.
 */
async function readAiEndpoints(c: GcpClient): Promise<GcpAiEndpoint[] | null> {
  const locations = await c.list<Json>("vertexAi", `https://aiplatform.googleapis.com/v1/projects/${c.project}/locations?pageSize=200`, "locations");
  if (!locations) return null;
  let failed = false;
  // "global" serves Google's own models and holds no endpoints of the project's.
  const ids = [...new Set(locations.map((l) => String(l.locationId ?? "")))].filter((l) => /^[a-z0-9-]+$/.test(l) && l !== "global");
  const lists = await Promise.all(
    ids.map(async (region) => {
      const list = await c
        .pages(`https://${region}-aiplatform.googleapis.com/v1/projects/${c.project}/locations/${region}/endpoints?pageSize=100`, "endpoints")
        .catch((e) => {
          if (e instanceof GcpError && (e.status === 400 || e.status === 404)) return [];
          failed = true;
          return gap(c, "vertexAi", [] as Json[])(e);
        });
      return list.map((e) => ({
        id: last(e.name),
        name: e.displayName ? String(e.displayName) : null,
        region,
        serving: Array.isArray(e.deployedModels) && e.deployedModels.length > 0,
        logging: e.predictRequestResponseLoggingConfig?.enabled === true,
      }));
    }),
  );
  return failed ? null : lists.flat();
}

async function readRedis(c: GcpClient): Promise<GcpRedisInstance[] | null> {
  const list = await c.list<Json>("redis", `https://redis.googleapis.com/v1/projects/${c.project}/locations/-/instances?pageSize=500`, "instances");
  return (
    list?.map((r) => ({
      name: last(r.name),
      region: regionOf(r.name),
      authEnabled: !!r.authEnabled,
      transitEncryption: r.transitEncryptionMode === "SERVER_AUTHENTICATION",
      network: last(r.authorizedNetwork),
      connectMode: String(r.connectMode ?? "DIRECT_PEERING"),
    })) ?? null
  );
}

async function readDatasets(c: GcpClient): Promise<GcpDataset[] | null> {
  const list = await c.list<Json>(
    "bigquery",
    `https://bigquery.googleapis.com/bigquery/v2/projects/${c.project}/datasets?maxResults=1000&all=true`,
    "datasets",
  );
  if (!list) return null;
  return Promise.all(
    list.slice(0, MAX_ITEMS).map(async (d) => {
      const id = String(d.datasetReference?.datasetId ?? "");
      const full = await c.get(`https://bigquery.googleapis.com/bigquery/v2/projects/${c.project}/datasets/${id}`).catch(gap(c, "bigquery", null));
      const access: Json[] = full?.access ?? [];
      return {
        id,
        location: String(d.location ?? full?.location ?? "").toLowerCase(),
        publicAccess: access
          .filter((a) => a.specialGroup === "allAuthenticatedUsers" || a.iamMember === "allUsers" || a.iamMember === "allAuthenticatedUsers")
          .map((a) => `${a.iamMember || a.specialGroup} ${String(a.role ?? "").toLowerCase()}`),
        // Domains and people named directly; the checks compare them with the entity's domains.
        outsiders: access
          .flatMap((a) => [
            a.domain ? `domain:${a.domain}` : null,
            a.userByEmail ? `user:${a.userByEmail}` : null,
            a.groupByEmail ? `group:${a.groupByEmail}` : null,
          ])
          .filter(Boolean) as string[],
      };
    }),
  );
}

async function readTopics(c: GcpClient): Promise<GcpTopic[] | null> {
  const list = await c.list<Json>("pubsub", `https://pubsub.googleapis.com/v1/projects/${c.project}/topics?pageSize=1000`, "topics");
  if (!list) return null;
  return Promise.all(
    list.slice(0, MAX_ITEMS).map(async (t) => {
      const policy = await c.get(`https://pubsub.googleapis.com/v1/${t.name}:getIamPolicy`).catch(gap(c, "pubsub", null));
      return { name: last(t.name), publicRoles: publicRolesOf(policy) };
    }),
  );
}

async function readKms(c: GcpClient): Promise<GcpKmsKey[] | null> {
  const base = `https://cloudkms.googleapis.com/v1/projects/${c.project}`;
  const locations = await c.list<Json>("kms", `${base}/locations?pageSize=200`, "locations");
  if (!locations) return null;
  const rings = (
    await Promise.all(locations.map((l) => c.pages(`${base}/locations/${l.locationId}/keyRings?pageSize=1000`, "keyRings").catch(gap(c, "kms", []))))
  ).flat();
  const keys = (
    await Promise.all(rings.map((r) => c.pages(`https://cloudkms.googleapis.com/v1/${r.name}/cryptoKeys?pageSize=1000`, "cryptoKeys").catch(() => [])))
  ).flat();
  return Promise.all(
    keys.slice(0, MAX_ITEMS).map(async (k) => {
      const policy = await c.get(`https://cloudkms.googleapis.com/v1/${k.name}:getIamPolicy`).catch(() => null);
      return {
        name: last(k.name),
        ring: String(/keyRings\/([^/]+)/.exec(k.name)?.[1] ?? ""),
        location: regionOf(k.name),
        purpose: String(k.purpose ?? ""),
        rotationSeconds: seconds(k.rotationPeriod),
        publicRoles: publicRolesOf(policy),
        primaryState: k.primary?.state ? String(k.primary.state) : null,
      };
    }),
  );
}

async function readSecrets(c: GcpClient): Promise<GcpSecret[] | null> {
  const list = await c.list<Json>("secrets", `https://secretmanager.googleapis.com/v1/projects/${c.project}/secrets?pageSize=1000`, "secrets");
  if (!list) return null;
  return Promise.all(
    list.slice(0, MAX_ITEMS).map(async (s) => {
      const policy = await c.get(`https://secretmanager.googleapis.com/v1/${s.name}:getIamPolicy`).catch(() => null);
      return { name: last(s.name), created: time(s.createTime), rotation: !!s.rotation?.rotationPeriod, publicRoles: publicRolesOf(policy) };
    }),
  );
}

async function readClusters(c: GcpClient): Promise<GcpCluster[] | null> {
  const list = await c.list<Json>("gke", `https://container.googleapis.com/v1/projects/${c.project}/locations/-/clusters`, "clusters");
  if (!list) return null;
  // Which versions each location still offers: a cluster on one it doesn't is past GKE's support.
  const offered = new Map<string, Set<string> | null>();
  for (const loc of new Set(list.map((x) => String(x.location ?? "")))) {
    const cfg = await c.get(`https://container.googleapis.com/v1/projects/${c.project}/locations/${loc}/serverConfig`).catch(() => null);
    const minors = cfg
      ? new Set<string>(
          [...(cfg.validMasterVersions ?? []), ...(cfg.channels ?? []).flatMap((ch: Json) => ch.validVersions ?? [])].map((v: string) =>
            v.split(".").slice(0, 2).join("."),
          ),
        )
      : null;
    offered.set(loc, minors);
  }
  return list.map((k) => {
    const pools: Json[] = k.nodePools ?? [];
    const version = String(k.currentMasterVersion ?? "");
    const minors = offered.get(String(k.location ?? ""));
    const publicEndpoint = k.controlPlaneEndpointsConfig?.ipEndpointsConfig?.enablePublicEndpoint ?? !(k.privateClusterConfig?.enablePrivateEndpoint === true);
    const man = k.masterAuthorizedNetworksConfig;
    return {
      name: String(k.name ?? ""),
      location: String(k.location ?? ""),
      region: regionOf(`/locations/${String(k.location ?? "").replace(/-[a-z]$/, "")}`),
      version,
      versionStatus: minors ? (minors.has(version.split(".").slice(0, 2).join(".")) ? "supported" : "unsupported") : null,
      publicEndpoint: !!publicEndpoint,
      // `endpoint` is the private address when the cluster has no public one.
      publicIp: publicEndpoint
        ? String(k.controlPlaneEndpointsConfig?.ipEndpointsConfig?.publicEndpoint ?? k.privateClusterConfig?.publicEndpoint ?? k.endpoint ?? "") || null
        : null,
      authorizedNetworks: man?.enabled ? (man.cidrBlocks ?? []).map((b: Json) => String(b.cidrBlock ?? "")) : null,
      privateNodes: !!(k.privateClusterConfig?.enablePrivateNodes ?? k.networkConfig?.defaultEnablePrivateNodes),
      legacyAbac: !!k.legacyAbac?.enabled,
      basicAuth: !!k.masterAuth?.username,
      clientCertificate: !!k.masterAuth?.clientCertificate,
      workloadIdentity: !!k.workloadIdentityConfig?.workloadPool,
      metadataExposed: pools.filter((p) => p.config?.workloadMetadataConfig?.mode !== "GKE_METADATA" && !k.autopilot?.enabled).map((p) => String(p.name)),
      defaultServiceAccount: pools
        .filter((p) => {
          const sa = String(p.config?.serviceAccount ?? "default");
          return sa === "default" || sa.endsWith("-compute@developer.gserviceaccount.com");
        })
        .map((p) => String(p.name)),
      noAutoUpgrade: pools.filter((p) => p.management && !p.management.autoUpgrade).map((p) => String(p.name)),
      shieldedNodes: !!k.shieldedNodes?.enabled,
      networkPolicy: !!(k.networkPolicy?.enabled || k.networkConfig?.datapathProvider === "ADVANCED_DATAPATH"),
      dashboard: k.addonsConfig?.kubernetesDashboard ? !k.addonsConfig.kubernetesDashboard.disabled : false,
      releaseChannel: k.releaseChannel?.channel ? String(k.releaseChannel.channel) : null,
    };
  });
}

async function readFunctions(c: GcpClient): Promise<GcpFunction[] | null> {
  const base = `https://cloudfunctions.googleapis.com/v2/projects/${c.project}/locations`;
  const list = await c.list<Json>("functions", `${base}/-/functions?pageSize=1000`, "functions");
  if (!list) return null;
  // Google's own word on each runtime: deprecated and decommissioned ones get no fixes.
  const stages = new Map<string, string>();
  for (const loc of new Set(list.map((f) => regionOf(f.name)))) {
    const runtimes = await c.get(`${base}/${loc}/runtimes`).catch(() => null);
    for (const r of runtimes?.runtimes ?? []) stages.set(String(r.name), String(r.stage ?? ""));
  }
  return Promise.all(
    list.slice(0, 1000).map(async (f) => {
      const svc = f.serviceConfig ?? {};
      const runtime = String(f.buildConfig?.runtime ?? "");
      const gen1 = f.environment === "GEN_1";
      // A 1st gen function's own IAM decides who may call it; a 2nd gen one's is its Cloud Run service's.
      const policy = gen1 ? await c.get(`https://cloudfunctions.googleapis.com/v2/${f.name}:getIamPolicy`).catch(() => null) : null;
      const stage = stages.get(runtime);
      return {
        name: last(f.name),
        region: regionOf(f.name),
        runtime,
        ingress: String(svc.ingressSettings ?? "ALLOW_ALL"),
        public: gen1 ? publicRolesOf(policy).some((r) => r.member === "allUsers") : false,
        url: f.url ? String(f.url) : svc.uri ? String(svc.uri) : null,
        serviceAccount: svc.serviceAccountEmail ? String(svc.serviceAccountEmail).toLowerCase() : null,
        secrets: secretsIn({ ...(f.buildConfig?.environmentVariables ?? {}), ...(svc.environmentVariables ?? {}) }),
        deprecatedRuntime: stages.size ? stage === "DEPRECATED" || stage === "DECOMMISSIONED" : null,
        service: gen1 ? null : svc.service ? String(svc.service) : null,
      };
    }),
  );
}

async function readRun(c: GcpClient): Promise<GcpRunService[] | null> {
  const list = await c.list<Json>("run", `https://run.googleapis.com/apis/serving.knative.dev/v1/namespaces/${c.project}/services?limit=500`, "items");
  if (!list) return null;
  return Promise.all(
    list.slice(0, 1000).map(async (s) => {
      const name = String(s.metadata?.name ?? "");
      const region = String(s.metadata?.labels?.["cloud.googleapis.com/location"] ?? "");
      const policy = await c.get(`https://run.googleapis.com/v1/projects/${c.project}/locations/${region}/services/${name}:getIamPolicy`).catch(() => null);
      const containers: Json[] = s.spec?.template?.spec?.containers ?? [];
      const env = Object.fromEntries(
        containers.flatMap((x) => (x.env ?? []).filter((e: Json) => typeof e.value === "string").map((e: Json) => [String(e.name), e.value])),
      );
      return {
        name,
        region,
        url: s.status?.url ? String(s.status.url) : null,
        ingress: String(s.metadata?.annotations?.["run.googleapis.com/ingress"] ?? "all"),
        public: publicRolesOf(policy).some((r) => r.member === "allUsers"),
        serviceAccount: s.spec?.template?.spec?.serviceAccountName ? String(s.spec.template.spec.serviceAccountName).toLowerCase() : null,
        images: containers.map((x) => String(x.image ?? "")).filter(Boolean),
        secrets: secretsIn(env),
      };
    }),
  );
}

/** What public DNS says about the public zones' CNAME targets and delegated subdomains, for GCZ-005 and GCZ-006. */
async function lookupClouddns(c: GcpClient, zones: GcpDnsZone[]): Promise<DanglingLookups> {
  const { lookups, error } = await lookupDangling(clouddnsZones(zones));
  c.note("doh", !error, error ?? undefined);
  return lookups;
}

async function readDns(c: GcpClient): Promise<GcpDnsZone[] | null> {
  const zones = await c.list<Json>("dns", `https://dns.googleapis.com/dns/v1/projects/${c.project}/managedZones?maxResults=1000`, "managedZones");
  if (!zones) return null;
  return Promise.all(
    zones.slice(0, MAX_ITEMS).map(async (z) => {
      const visibility = String(z.visibility ?? "public");
      const records =
        visibility === "public"
          ? await c
              .pages(`https://dns.googleapis.com/dns/v1/projects/${c.project}/managedZones/${z.name}/rrsets?maxResults=1000`, "rrsets", 20_000)
              .then((rr) =>
                rr.map((r) => ({
                  name: String(r.name ?? "")
                    .toLowerCase()
                    .replace(/\.$/, ""),
                  type: String(r.type ?? ""),
                  values: (r.rrdatas ?? []).map((v: string) => String(v).replace(/\.$/, "")),
                })),
              )
              .catch(gap(c, "dns", null))
          : [];
      return {
        name: String(z.name ?? ""),
        dnsName: String(z.dnsName ?? "")
          .toLowerCase()
          .replace(/\.$/, ""),
        visibility,
        dnssec: String(z.dnssecConfig?.state ?? "off"),
        algorithms: (z.dnssecConfig?.defaultKeySpecs ?? []).map((k: Json) => String(k.algorithm ?? "")),
        records,
      } as GcpDnsZone;
    }),
  );
}

async function readRegistries(c: GcpClient, inv: GcpInventory): Promise<GcpRegistry[] | null> {
  const base = `https://artifactregistry.googleapis.com/v1/projects/${c.project}/locations`;
  const locations = await c.list<Json>("registries", `${base}?pageSize=200`, "locations");
  if (!locations) return null;
  const repos = (
    await Promise.all(locations.map((l) => c.pages(`${base}/${l.locationId}/repositories?pageSize=1000`, "repositories").catch(gap(c, "registries", []))))
  ).flat();
  const images: GcpRegistryImage[] = [];
  // Every repository and every image in it, since every image is scanned: a list that fails is a gap, not an empty registry.
  const out = await Promise.all(
    repos.map(async (r) => {
      const policy = await c.get(`https://artifactregistry.googleapis.com/v1/${r.name}:getIamPolicy`).catch(() => null);
      const location = regionOf(r.name);
      if (r.format === "DOCKER") {
        const list = await c
          .pages(
            `https://artifactregistry.googleapis.com/v1/${r.name}/dockerImages?pageSize=1000&orderBy=update_time desc`,
            "dockerImages",
            Number.POSITIVE_INFINITY,
          )
          .catch(gap(c, "registries", [] as Json[]));
        for (const img of list) {
          const uri = String(img.uri ?? "");
          const at = uri.lastIndexOf("@");
          if (at < 0) continue;
          images.push({
            name: uri.slice(0, at),
            digest: uri.slice(at + 1),
            tags: (img.tags ?? []).map(String),
            uploaded: time(img.uploadTime),
            pulled: null,
            repository: last(r.name),
            location,
          });
        }
      }
      return { name: last(r.name), location, format: String(r.format ?? ""), publicRoles: publicRolesOf(policy) };
    }),
  );
  inv.registryImages = images;
  return out;
}
