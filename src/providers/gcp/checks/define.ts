// How Google Cloud check modules are written: the same shape as the other
// providers' (see src/core/checks/define.ts), over a Google Cloud inventory.
//
//   export default defineChecks({
//     "GCI-001": { category: "Identity & access", severity: "critical", title: "…", why: "…", fix: "…", requires: ["iam"] },
//   }, ({ inv, d }, report) => {
//     report("GCI-001", { zone: GLOBAL, resource: "project", pass: …, link: d.iam });
//   });
//
// A finding's `zone` is its region, or "Global" for IAM, firewall rules, buckets,
// DNS and the other project-wide settings. Check IDs start with GC (G… alone is
// GitHub's, GL… GitLab's, GW… Google Workspace's).

import { checksFor } from "../../../core/checks/define.ts";
import type { EngineOptions, Related } from "../../../core/types.ts";
import type { GcpSourceKey } from "../sources.ts";
import type { GcpBinding, GcpFirewallRule, GcpInstance, GcpInventory } from "../types.ts";

export interface GcpContext {
  inv: GcpInventory;
  opts: EngineOptions;
  /** Links into the Google Cloud console for this project. */
  d: ReturnType<typeof dashFor>;
  /** What the entity's other accounts share, for checks that span providers. */
  related: Related;
  /** Every binding that reaches the project: its own and those it inherits. */
  bindings: (GcpBinding & { from: string | null })[];
  /** Email domains inside the entity: the organization's, Workspace's, and the entity's own. */
  internal: Set<string>;
}

export const defineChecks = checksFor<GcpContext, GcpSourceKey>();

const CONSOLE = "https://console.cloud.google.com";

export function dashFor(project: string) {
  const q = `?project=${encodeURIComponent(project)}`;
  const at = (path: string) => `${CONSOLE}/${path}${q}`;
  const enc = encodeURIComponent;
  return {
    iam: at("iam-admin/iam"),
    serviceAccounts: at("iam-admin/serviceaccounts"),
    serviceAccount: (email: string) => at(`iam-admin/serviceaccounts/details/${enc(email)}`),
    serviceAccountKeys: (email: string) => at(`iam-admin/serviceaccounts/details/${enc(email)}/keys`),
    roles: at("iam-admin/roles"),
    federation: at("iam-admin/workload-identity-pools"),
    orgPolicies: at("iam-admin/orgpolicies"),
    contacts: at("iam-admin/essential-contacts"),
    apiKeys: at("apis/credentials"),
    instance: (zone: string, name: string) => at(`compute/instancesDetail/zones/${zone}/instances/${enc(name)}`),
    templates: at("compute/instanceTemplates/list"),
    metadata: at("compute/metadata"),
    firewall: (name: string) => at(`networking/firewalls/details/${enc(name)}`),
    network: (name: string) => at(`networking/networks/details/${enc(name)}`),
    subnet: (region: string, name: string) => at(`networking/subnetworks/details/${region}/${enc(name)}`),
    images: at("compute/images"),
    loadBalancers: at("net-services/loadbalancing/list/loadBalancers"),
    armor: at("net-security/securitypolicies/list"),
    sslPolicies: at("net-security/sslpolicies/list"),
    bucket: (name: string) => `${CONSOLE}/storage/browser/${enc(name)};tab=permissions${q}`,
    hmac: `${CONSOLE}/storage/settings;tab=interoperability${q}`,
    sql: (name: string) => at(`sql/instances/${enc(name)}/connections`),
    redis: (region: string, name: string) => at(`memorystore/redis/locations/${region}/instances/${enc(name)}/details`),
    dataset: (id: string) => `${CONSOLE}/bigquery${q}&p=${enc(project)}&d=${enc(id)}&page=dataset`,
    topic: (name: string) => at(`cloudpubsub/topic/detail/${enc(name)}`),
    kmsKey: (location: string, ring: string, key: string) => at(`security/kms/key/manage/${location}/${enc(ring)}/${enc(key)}`),
    secret: (name: string) => at(`security/secret-manager/secret/${enc(name)}/permissions`),
    cluster: (location: string, name: string) => at(`kubernetes/clusters/details/${location}/${enc(name)}/details`),
    function: (region: string, name: string) => at(`functions/details/${region}/${enc(name)}`),
    run: (region: string, name: string) => at(`run/detail/${region}/${enc(name)}/security`),
    dnsZone: (name: string) => at(`net-services/dns/zones/${enc(name)}/details`),
    registry: (location: string, name: string) => `${CONSOLE}/artifacts/docker/${enc(project)}/${location}/${enc(name)}${q}`,
    home: `${CONSOLE}/home/dashboard${q}`,
  };
}

/** Roles that hand over the whole project: everything, or the right to grant anything. */
export const TAKEOVER_ROLES = new Set([
  "roles/owner",
  "roles/editor",
  "roles/iam.securityAdmin",
  "roles/resourcemanager.projectIamAdmin",
  "roles/resourcemanager.organizationAdmin",
  "roles/resourcemanager.folderAdmin",
  "roles/resourcemanager.folderIamAdmin",
  "roles/iam.organizationRoleAdmin",
  "roles/iam.roleAdmin",
]);

/** Owner, Editor, or any role Google names an administrator of a service ("roles/compute.admin", "roles/iam.serviceAccountAdmin"). */
export const isAdminRole = (role: string): boolean => TAKEOVER_ROLES.has(role) || /^roles\/[a-zA-Z0-9]+\.([a-zA-Z]*Admin|admin)$/.test(role);

/** Roles that let a holder act as service accounts: as every one in the project when granted on the project. */
export const ACT_AS_ROLES = new Set([
  "roles/iam.serviceAccountUser",
  "roles/iam.serviceAccountTokenCreator",
  "roles/iam.workloadIdentityUser",
  "roles/iam.serviceAccountKeyAdmin",
]);

/** The email in a member ("user:a@x.com" → "a@x.com"), or null for members that aren't one account. */
export const emailOf = (member: string): string | null => {
  const m = /^(?:deleted:)?(user|group|serviceAccount):([^?]+)/.exec(member);
  return m ? m[2].toLowerCase() : null;
};
export const kindOf = (member: string): string => member.split(":")[0];

/** A service agent: an account Google manages for its own services in the project, which nobody holds a key to. */
export const isServiceAgent = (email: string): boolean =>
  /^service-\d+@/.test(email) ||
  /@(cloudservices|cloudbuild|system)\.gserviceaccount\.com$/.test(email) ||
  /@gcp-sa-[a-z0-9-]+\.iam\.gserviceaccount\.com$/.test(email) ||
  (/\.gserviceaccount\.com$/.test(email) && !/\.iam\.gserviceaccount\.com$/.test(email) && !/@(developer|appspot)\.gserviceaccount\.com$/.test(email));

/** The project a customer's service account belongs to: its ID, or its number for the Compute Engine default account. */
export const projectOfServiceAccount = (email: string): string | null => {
  if (isServiceAgent(email)) return null;
  return (
    /@([a-z][a-z0-9-]{4,28}[a-z0-9])\.iam\.gserviceaccount\.com$/.exec(email)?.[1] ??
    /^(\d+)-compute@developer\.gserviceaccount\.com$/.exec(email)?.[1] ??
    /@([a-z][a-z0-9-]{4,28}[a-z0-9])\.appspot\.gserviceaccount\.com$/.exec(email)?.[1] ??
    /^([a-z][a-z0-9-]{4,28}[a-z0-9])@appspot\.gserviceaccount\.com$/.exec(email)?.[1] ??
    null
  );
};

/** "where it comes from": the project itself, or the folder or organization above it. */
export const fromText = (from: string | null) => (from ? ` (inherited from ${from})` : "");

/** Every role a member holds on the project, own and inherited, unconditionally. */
export function rolesOf(ctx: Pick<GcpContext, "bindings">, member: string): string[] {
  return [...new Set(ctx.bindings.filter((b) => !b.condition && b.members.includes(member)).map((b) => b.role))];
}

/** Whether a service account holds a role on the project that hands it over. */
export const isProjectAdmin = (ctx: Pick<GcpContext, "bindings">, email: string): boolean =>
  rolesOf(ctx, `serviceAccount:${email}`).some((r) => TAKEOVER_ROLES.has(r));

// --- Firewall rules -----------------------------------------------------------

export const OPEN = new Set(["0.0.0.0/0", "::/0"]);
export const openToAll = (r: GcpFirewallRule): boolean => r.direction === "INGRESS" && !r.disabled && r.sources.some((s) => OPEN.has(s));

/** Whether a rule's protocol and ports cover a TCP port. */
export function covers(r: GcpFirewallRule, port: number): boolean {
  return r.rules.some((x) => {
    if (x.protocol !== "all" && x.protocol !== "tcp") return false;
    if (!x.ports.length) return true;
    return x.ports.some((p) => {
      const [from, to] = p.split("-").map(Number);
      return from <= port && port <= (to ?? from);
    });
  });
}

/** A rule that opens every port of every protocol, or every TCP port. */
export const allPorts = (r: GcpFirewallRule): boolean => r.rules.some((x) => x.protocol === "all" || (x.protocol === "tcp" && !x.ports.length));

/** Whether a firewall rule applies to an instance: same network, and its tags or service account match (no target: every instance). */
export function appliesTo(r: GcpFirewallRule, i: Pick<GcpInstance, "network" | "tags" | "serviceAccount">): boolean {
  if (!i.network.includes(r.network)) return false;
  if (r.targetTags.length) return r.targetTags.some((t) => i.tags.includes(t));
  if (r.targetServiceAccounts.length) return !!i.serviceAccount && r.targetServiceAccounts.includes(i.serviceAccount);
  return true;
}

/** Whether an open allow rule is overridden for an instance by a deny rule from anywhere with the same or a higher precedence. */
export function deniedFor(rules: GcpFirewallRule[], allow: GcpFirewallRule, port: number, i: GcpInstance): boolean {
  return rules.some((r) => r.action === "deny" && openToAll(r) && r.priority <= allow.priority && covers(r, port) && appliesTo(r, i));
}

/** "tcp:22,3389 from 0.0.0.0/0". */
export const ruleText = (r: GcpFirewallRule): string =>
  `${r.rules.map((x) => (x.protocol === "all" ? "all traffic" : `${x.protocol}${x.ports.length ? `:${x.ports.join(",")}` : " (all ports)"}`)).join("; ")} from ${r.sources.filter((s) => OPEN.has(s)).join(", ")}`;

export const days = (from: number | null, now: number): number | null => (from == null ? null : Math.floor((now - from) / 86_400_000));
export const date = (t: number | null): string => (t ? new Date(t).toISOString().slice(0, 10) : "unknown");
export const list = (items: string[]) => `${items.slice(0, 3).join(", ")}${items.length > 3 ? ` and ${items.length - 3} more` : ""}`;
