// IAM: who the project's policy (and the folders' and organization's above it)
// lets in, service accounts and their keys, who may act as them, custom roles that
// hand out more, accounts and projects outside the entity, and the organization
// policies that keep keys and outsiders out. Google Cloud's counterpart of AWS's
// IAM checks, with the same wording and severities where the two match.

import {
  ACT_AS_ROLES,
  date,
  days,
  defineChecks,
  emailOf,
  fromText,
  isAdminRole,
  isProjectAdmin,
  isServiceAgent,
  kindOf,
  list,
  projectOfServiceAccount,
  rolesOf,
  TAKEOVER_ROLES,
} from "./define.ts";
import { PUBLIC_MEMBERS } from "../inventory.ts";
import { GLOBAL } from "../types.ts";

const KEY_MAX_AGE_DAYS = 90;
const IDLE_DAYS = 90;
/** Personal Google accounts: nobody in the company controls them. */
const CONSUMER = /@(gmail|googlemail)\.com$/;

export default defineChecks(
  {
    "GCI-001": {
      category: "Identity & access",
      severity: "critical",
      docs: "https://cloud.google.com/iam/docs/principals-overview#all-users",
      requires: ["iam", "orgIam"],
      attackPath: true,
      title: "Project grants a role to everyone on the internet",
      why: "An IAM binding on the project, or on a folder or the organization above it, names allUsers or allAuthenticatedUsers. allAuthenticatedUsers is anyone signed in to any Google account, not just your company's: either way, anyone can use the role on every resource in the project.",
      fix: "Open IAM & Admin → IAM, find the role granted to allUsers or allAuthenticatedUsers, and remove it. If something must be public (a website's files), grant it on that one resource instead, and turn on the domain restricted sharing organization policy so it can't happen on the project again.",
    },
    "GCI-002": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/iam/docs/best-practices-service-accounts#restrict-admin-privileges",
      requires: ["iam", "serviceAccounts"],
      title: "Service account has an administrator role",
      why: "The service account holds Owner, Editor or another administrator role on the project. Whatever runs as it, and anyone who gets its key or can act as it, can change or delete anything in the project, and with Owner or a security admin role grant itself everything else.",
      fix: "Give the service account only the roles its workload needs (IAM & Admin → IAM → edit the principal), or use IAM Recommender's suggestions to cut it down to what it has used in the last 90 days.",
    },
    "GCI-003": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/resource-manager/docs/organization-policy/restricting-service-accounts#disable_service_account_default_grants",
      requires: ["iam"],
      title: "Default service account has the Editor role",
      why: "Google gives the Compute Engine and App Engine default service accounts Editor when the project is created. Every instance, function or app that runs as one of them, unless told otherwise, can change almost anything in the project.",
      fix: "1. Give workloads their own service accounts with only the roles they need. 2. Remove Editor from the default service account in IAM & Admin → IAM. 3. Enforce the organization policy iam.automaticIamGrantsForDefaultServiceAccounts so new projects don't get the grant.",
    },
    "GCI-004": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys",
      requires: ["serviceAccounts"],
      title: "Service account has a key someone downloaded",
      why: "A user-managed key is a file that signs in as the service account from anywhere, with no MFA, until someone deletes it. Keys end up in repositories, CI variables and laptops; Google recommends workload identity, attached service accounts or impersonation instead.",
      fix: "1. Move whatever uses the key to a key-less way of signing in: an attached service account, workload identity federation from CI, or impersonation. 2. Delete the key under IAM & Admin → Service Accounts → the account → Keys. 3. Enforce iam.disableServiceAccountKeyCreation so new keys can't be made.",
    },
    "GCI-005": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys#rotate-keys",
      requires: ["serviceAccounts"],
      title: "Service account key is older than 90 days",
      why: "The longer a key lives, the more places it has been copied to, and the longer a leaked copy keeps working.",
      fix: "Create a new key, move whatever uses the old one over to it, then disable and delete the old key. Better, replace the key with workload identity federation or an attached service account.",
    },
    "GCI-006": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/policy-intelligence/docs/activity-analyzer-service-account-authentication",
      requires: ["serviceAccounts", "keyActivity"],
      title: "Service account key unused for 90 days",
      why: "A key nobody uses is still a working credential. If it leaked, nobody would notice it being used.",
      fix: "Disable the key under IAM & Admin → Service Accounts → the account → Keys, wait to see if anything breaks, then delete it.",
    },
    "GCI-007": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/iam/docs/service-account-permissions#user-role",
      requires: ["iam", "orgIam"],
      title: "Someone can act as every service account in the project",
      why: "Service Account User, Token Creator, Key Admin or Workload Identity User granted on the project (or above it) applies to every service account in it, including those with administrator roles. Whoever holds it can act as any of them, and so has their access too.",
      fix: "Remove the role from the project's IAM policy and grant it on the one service account the principal needs, under IAM & Admin → Service Accounts → the account → Permissions.",
    },
    "GCI-008": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/iam/docs/service-account-permissions",
      requires: ["serviceAccounts", "iam"],
      attackPath: true,
      title: "Someone can act as a service account with administrator access",
      why: "The service account's own IAM policy lets another principal act as it (Token Creator, Service Account User, Key Admin or Workload Identity User), and the service account can take over the project. Whoever holds that grant, or gets into whatever runs as them, gets the project.",
      fix: "1. Remove the grant from the service account's Permissions tab if the principal doesn't need it. 2. Cut the service account's own roles down to what it uses, so acting as it no longer means owning the project.",
    },
    "GCI-009": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/iam/docs/understanding-custom-roles",
      requires: ["roles"],
      title: "Custom role lets its holders give themselves more access",
      why: "The role includes permissions that turn limited access into whatever the holder chooses: changing IAM policies, acting as or making keys for service accounts, changing instance metadata to sign in to them, or running builds and deployments as a more powerful account.",
      fix: "Remove the listed permissions from the role under IAM & Admin → Roles, or limit who holds it to the administrators who need them.",
    },
    "GCI-010": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/resource-manager/docs/organization-policy/restricting-domains",
      requires: ["iam", "orgIam"],
      title: "Project grants access to accounts outside the entity",
      why: "The project's IAM policy names users, groups or whole domains outside the organization's and the entity's own domains. Personal Gmail accounts are outside any company's control: there is no way to require 2-Step Verification on them or take them back when someone leaves.",
      fix: "1. Replace the outside accounts with accounts in your own Workspace or Cloud Identity. 2. If a partner needs access, add their domain to this entity in Keelson, or grant their account narrowly and review it. 3. Enforce the domain restricted sharing policy (iam.allowedPolicyMemberDomains).",
    },
    "GCI-011": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/iam/docs/service-account-overview#cross-project",
      requires: ["iam", "orgIam"],
      title: "Project grants access to a service account of a project outside the entity",
      why: "A service account that belongs to another project, which no Google Cloud account in this entity is, holds a role here. Whoever controls that project, and anything that runs as the account there, has the access. Vendors' integrations look like this; so do forgotten ones.",
      fix: "1. If the project is yours, add it to this entity in Keelson. 2. If it is a vendor's, confirm the integration is still in use and its roles are only what it needs. 3. Otherwise remove the binding from IAM & Admin → IAM.",
    },
    "GCI-012": {
      category: "Identity & access",
      severity: "low",
      docs: "https://cloud.google.com/resource-manager/docs/organization-policy/restricting-domains",
      requires: ["orgPolicies"],
      title: "Domain restricted sharing isn't enforced",
      why: "The organization policy iam.allowedPolicyMemberDomains limits IAM grants to your own Workspace or Cloud Identity customers. Without it anyone can be granted a role in the project: a personal Gmail account, another company's users, or allUsers.",
      fix: "In IAM & Admin → Organization Policies, set Domain restricted sharing (iam.allowedPolicyMemberDomains, or its managed counterpart iam.managed.allowedPolicyMembers) to allow only your directory customer IDs, on the organization.",
    },
    "GCI-013": {
      category: "Identity & access",
      severity: "low",
      docs: "https://cloud.google.com/resource-manager/docs/organization-policy/restricting-service-accounts#disable_service_account_key_creation",
      requires: ["orgPolicies"],
      title: "Service account keys can be created",
      why: "Nothing stops anyone with the permission from downloading a key that signs in as a service account from anywhere and never expires. Google enforces this policy by default on organizations created since May 2024.",
      fix: "Enforce iam.disableServiceAccountKeyCreation (or iam.managed.disableServiceAccountKeyCreation) on the organization, with exceptions only for the projects that still need keys.",
    },
    "GCI-014": {
      category: "Monitoring",
      severity: "low",
      docs: "https://cloud.google.com/resource-manager/docs/managing-notification-contacts",
      requires: ["contacts"],
      title: "Nobody receives Google Cloud's security notices for the project",
      why: "Google tells essential contacts about security incidents, leaked keys it found online, and abuse coming from your resources. Without a security contact these go to whoever happens to own the project, or nobody.",
      fix: "In IAM & Admin → Essential Contacts (on the organization, so every project inherits it), add a team mailbox for the Security category.",
    },
    "GCI-015": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/docs/authentication/api-keys#adding-api-restrictions",
      requires: ["apiKeys"],
      title: "API key isn't restricted",
      why: "The key works for every API the project enables, from any website, address or app. API keys sit in web pages and mobile apps where anyone can read them, and an unrestricted one lets them run up your bill or reach APIs you never meant to expose.",
      fix: "In APIs & Services → Credentials, edit the key: limit it to the APIs it is for, and to the websites, addresses or apps that use it. Delete keys nothing uses.",
    },
    "GCI-016": {
      category: "Identity & access",
      severity: "high",
      docs: "https://ai.google.dev/gemini-api/docs/api-key",
      requires: ["apiKeys", "services"],
      title: "API key can call the Gemini API",
      why: "The project enables the Generative Language (Gemini) API and the key isn't limited to other APIs. Keys made for Maps or Firebase are meant to be public and often are: with Gemini enabled, anyone holding one can run generations on your bill and read the files and cached content the project uploaded to Gemini.",
      fix: "1. Limit the key to the APIs it is for in APIs & Services → Credentials, leaving out the Generative Language API. 2. Use a separate key, kept secret on a server, for Gemini. 3. If a public key may have been used, rotate it.",
    },
    "GCI-017": {
      category: "Identity & access",
      severity: "low",
      docs: "https://cloud.google.com/docs/authentication/api-keys#securing",
      requires: ["apiKeys"],
      title: "API key is older than 90 days",
      why: "An API key never expires. The longer it lives, the more copies of it exist in code, apps and pages.",
      fix: "Create a new key with the same restrictions, move whatever uses the old one over, then delete the old key in APIs & Services → Credentials.",
    },
    "GCI-018": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/storage/docs/authentication/hmackeys",
      requires: ["hmacKeys"],
      title: "Service account has an HMAC key older than 90 days",
      why: "A Cloud Storage HMAC key is an access key and secret that work like an AWS key, for the service account's access to Cloud Storage, from anywhere and with no expiry. The longer it lives, the more places it has been copied to.",
      fix: "Create a new HMAC key, move whatever uses the old one over, then deactivate and delete the old one under Cloud Storage → Settings → Interoperability. Where the client allows, use the service account itself instead.",
    },
  },
  (ctx, report) => {
    const { inv, d, bindings, internal } = ctx;
    const g = { zone: GLOBAL };

    // Everyone on the internet in the project's effective policy.
    if (inv.projectIam && inv.inheritedIam) {
      const open = bindings.filter((b) => !b.condition && b.members.some((m) => PUBLIC_MEMBERS.has(m)));
      for (const b of open)
        report("GCI-001", {
          ...g,
          resource: `${b.role}${fromText(b.from)}`,
          pass: false,
          detail: `${b.members.filter((m) => PUBLIC_MEMBERS.has(m)).join(" and ")} hold${b.members.filter((m) => PUBLIC_MEMBERS.has(m)).length === 1 ? "s" : ""} ${b.role}${fromText(b.from)}`,
          link: d.iam,
        });
      if (!open.length) report("GCI-001", { ...g, resource: "project", pass: true });
    }

    // Service accounts with administrator roles, and the default ones with Editor.
    if (inv.serviceAccounts && inv.projectIam) {
      for (const s of inv.serviceAccounts) {
        if (s.disabled) continue;
        const roles = rolesOf(ctx, `serviceAccount:${s.email}`);
        const admin = roles.filter(isAdminRole);
        if (s.isDefault) {
          report("GCI-003", {
            ...g,
            resource: s.email,
            pass: !roles.includes("roles/editor") && !roles.includes("roles/owner"),
            detail: roles.includes("roles/editor") ? "Has roles/editor on the project" : roles.includes("roles/owner") ? "Has roles/owner on the project" : "",
            link: d.iam,
          });
          continue;
        }
        report("GCI-002", {
          ...g,
          resource: s.email,
          pass: !admin.length,
          detail: admin.length ? `Holds ${list(admin)}` : "",
          link: d.serviceAccount(s.email),
        });
      }
    }

    // User-managed keys: that they exist, their age, and whether they're used.
    for (const s of inv.serviceAccounts ?? []) {
      if (s.disabled) continue;
      const where = { ...g, link: d.serviceAccountKeys(s.email) };
      const active = s.keys.filter((k) => !k.disabled && (!k.expires || k.expires > inv.now));
      for (const k of active) {
        const own = k.id === inv.self.keyId && s.email === inv.self.email ? " This is the key Keelson scans with." : "";
        const resource = `${s.email} key …${k.id.slice(-8)}`;
        report("GCI-004", {
          ...where,
          resource,
          pass: false,
          detail: `Created ${date(k.created)}${k.expires ? `, expires ${date(k.expires)}` : ", never expires"}.${own}`,
        });
        const age = days(k.created, inv.now);
        report("GCI-005", {
          ...where,
          resource,
          pass: age == null || age <= KEY_MAX_AGE_DAYS,
          detail: age != null && age > KEY_MAX_AGE_DAYS ? `Created ${age} days ago (${date(k.created)}).${own}` : "",
        });
        if (!inv.unreadable.includes("keyActivity") && inv.serviceAccounts && !own) {
          const idle = days(k.lastUsed ?? k.created, inv.now);
          report("GCI-006", {
            ...where,
            resource,
            pass: idle == null || idle <= IDLE_DAYS,
            detail:
              idle != null && idle > IDLE_DAYS ? (k.lastUsed ? `Last used ${date(k.lastUsed)}` : `Never used since it was created on ${date(k.created)}`) : "",
          });
        }
      }
      if (!active.length) report("GCI-004", { ...where, resource: s.email, pass: true });
    }

    // Acting as every service account, from a project-wide grant.
    if (inv.projectIam && inv.inheritedIam) {
      let any = false;
      for (const b of bindings) {
        if (!ACT_AS_ROLES.has(b.role) || b.condition) continue;
        const who = b.members.filter((m) => !(m.startsWith("serviceAccount:") && isServiceAgent(emailOf(m)!)));
        if (!who.length) continue;
        any = true;
        report("GCI-007", {
          ...g,
          resource: `${b.role}${fromText(b.from)}`,
          pass: false,
          severity: who.some((m) => PUBLIC_MEMBERS.has(m)) ? "critical" : undefined,
          detail: `${list(who)} can act as every service account in the project`,
          link: d.iam,
        });
      }
      if (!any) report("GCI-007", { ...g, resource: "project", pass: true });
    }

    // Acting as one service account that owns the project.
    if (inv.serviceAccounts && inv.projectIam)
      for (const s of inv.serviceAccounts) {
        if (s.disabled || !s.iam || !isProjectAdmin(ctx, s.email)) continue;
        const grants = s.iam.filter((b) => ACT_AS_ROLES.has(b.role) && !b.condition && b.members.length);
        const who = [...new Set(grants.flatMap((b) => b.members))].filter((m) => !(m.startsWith("serviceAccount:") && isServiceAgent(emailOf(m)!)));
        report("GCI-008", {
          ...g,
          resource: s.email,
          pass: !who.length,
          severity: who.some((m) => PUBLIC_MEMBERS.has(m)) ? "critical" : undefined,
          detail: who.length
            ? `${list(who)} can act as it (${list([...new Set(grants.map((b) => b.role))])}), and it holds ${list(rolesOf(ctx, `serviceAccount:${s.email}`).filter((r) => TAKEOVER_ROLES.has(r)))}`
            : "",
          link: d.serviceAccount(s.email),
        });
      }

    for (const r of inv.customRoles ?? [])
      report("GCI-009", {
        ...g,
        resource: r.title,
        pass: !r.escalation.length,
        detail: r.escalation.length ? `${r.scope === "organization" ? "Organization" : "Project"} role with ${list(r.escalation)}` : "",
        link: d.roles,
      });

    // Accounts and projects outside the entity.
    if (inv.projectIam && inv.inheritedIam) {
      const outsiders = new Map<string, string[]>();
      const foreign = new Map<string, string[]>();
      const ownProjects = new Set([inv.projectId, inv.projectNumber, ...(ctx.related.gcpProjects ?? []).flatMap((p) => [p.id, p.number])]);
      for (const b of bindings) {
        if (b.condition) continue;
        for (const m of b.members) {
          const kind = kindOf(m);
          if (kind === "serviceAccount") {
            const proj = projectOfServiceAccount(emailOf(m)!);
            if (proj && !ownProjects.has(proj)) foreign.set(m, [...(foreign.get(m) ?? []), b.role]);
            continue;
          }
          const domain = kind === "domain" ? m.slice(7).toLowerCase() : kind === "user" || kind === "group" ? emailOf(m)!.split("@")[1] : null;
          if (domain && !internal.has(domain)) outsiders.set(m, [...(outsiders.get(m) ?? []), b.role]);
        }
      }
      if (internal.size) {
        for (const [m, roles] of outsiders)
          report("GCI-010", {
            ...g,
            resource: m,
            pass: false,
            severity: CONSUMER.test(m) && roles.some(isAdminRole) ? "high" : undefined,
            detail: `${CONSUMER.test(m) ? "A personal Google account " : ""}holds ${list(roles)}`,
            confidence: CONSUMER.test(m) ? undefined : "likely",
            link: d.iam,
          });
        if (!outsiders.size) report("GCI-010", { ...g, resource: "project", pass: true });
      }
      // Without the entity's other projects known, a sibling's account would look foreign.
      if (!ctx.related.unknown.includes("gcpProjects")) {
        for (const [m, roles] of foreign)
          report("GCI-011", {
            ...g,
            resource: m,
            pass: false,
            severity: roles.some((r) => TAKEOVER_ROLES.has(r)) ? "high" : undefined,
            detail: `Project ${projectOfServiceAccount(emailOf(m)!)} isn't in this entity; the account holds ${list(roles)}`,
            confidence: "likely",
            link: d.iam,
          });
        if (!foreign.size) report("GCI-011", { ...g, resource: "project", pass: true });
      }
    }

    // Organization policies.
    const pol = inv.orgPolicies;
    if (pol && inv.organization) {
      const domains = pol["iam.allowedPolicyMemberDomains"];
      report("GCI-012", { ...g, resource: "iam.allowedPolicyMemberDomains", pass: !!domains?.allowed?.length, link: d.orgPolicies });
      const keys = pol["iam.disableServiceAccountKeyCreation"]?.enforced || pol["iam.managed.disableServiceAccountKeyCreation"]?.enforced;
      report("GCI-013", { ...g, resource: "iam.disableServiceAccountKeyCreation", pass: !!keys, link: d.orgPolicies });
    }

    if (inv.securityContacts != null) report("GCI-014", { ...g, resource: "project", pass: inv.securityContacts > 0, link: d.contacts });

    // API keys: restrictions, Gemini, age.
    const gemini = !!inv.enabledApis?.includes("generativelanguage.googleapis.com");
    for (const k of inv.apiKeys ?? []) {
      const where = { ...g, resource: k.name, link: d.apiKeys };
      report("GCI-015", { ...where, pass: k.apis.length > 0 || k.clients, detail: k.apis.length || k.clients ? "" : "No API or application restrictions" });
      if (inv.enabledApis) {
        const reaches = gemini && (!k.apis.length || k.apis.includes("generativelanguage.googleapis.com"));
        report("GCI-016", {
          ...where,
          pass: !reaches,
          detail: reaches
            ? k.apis.length
              ? "Allowed to call generativelanguage.googleapis.com"
              : "Not limited to any API, and the project enables the Gemini API"
            : "",
        });
      }
      const age = days(k.created, inv.now);
      report("GCI-017", {
        ...where,
        pass: age == null || age <= KEY_MAX_AGE_DAYS,
        detail: age != null && age > KEY_MAX_AGE_DAYS ? `Created ${age} days ago` : "",
      });
    }

    for (const k of inv.hmacKeys ?? []) {
      if (k.state !== "ACTIVE") continue;
      const age = days(k.created, inv.now);
      report("GCI-018", {
        ...g,
        resource: `${k.serviceAccount} HMAC key …${k.id}`,
        pass: age == null || age <= KEY_MAX_AGE_DAYS,
        detail: age != null && age > KEY_MAX_AGE_DAYS ? `Active, created ${age} days ago (${date(k.created)})` : "",
        link: d.hmac,
      });
    }
    if (inv.hmacKeys) report.passIfNone("GCI-018", "project", GLOBAL);
  },
);
