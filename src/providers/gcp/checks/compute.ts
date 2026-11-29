// Compute Engine: credentials left in metadata and start-up scripts, what an
// instance's service account hands to anyone on it, how people sign in (project SSH
// keys, OS Login, the serial console), and images shared with everyone. Instances
// GKE and other services manage are judged through those services.

import { defineChecks, isAdminRole, list, rolesOf, TAKEOVER_ROLES } from "./define.ts";
import { GLOBAL, type GcpInstance } from "../types.ts";

const own = (i: GcpInstance) => !i.managedBy && i.status !== "TERMINATED";

export default defineChecks(
  {
    "GCC-001": {
      category: "Secrets",
      severity: "critical",
      docs: "https://cloud.google.com/compute/docs/metadata/querying-metadata#guest_attributes",
      requires: ["instances", "templates"],
      title: "Credential stored in Compute Engine metadata",
      why: "The instance's metadata, its start-up script, an instance template or the project's metadata holds what looks like a credential. Anyone who can view the instance in the console or API, and every process on it (through the metadata server), can read it.",
      fix: "1. Rotate the credential: treat it as leaked. 2. Store it in Secret Manager and read it at start-up with the instance's service account. 3. Remove it from the metadata, the template and the project metadata.",
    },
    "GCC-002": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/compute/docs/access/service-accounts#default_service_account",
      requires: ["instances", "iam"],
      title: "Instance runs as the default service account with access to every API",
      why: "The instance uses the Compute Engine default service account, which holds Editor unless someone removed it, with the cloud-platform access scope. Anything that gets code running on the instance, through a web app's bug for example, can change almost anything in the project.",
      fix: "Stop the instance, give it a service account of its own with only the roles it needs, and keep scopes to cloud-platform with IAM doing the limiting. Then remove Editor from the default service account.",
    },
    "GCC-003": {
      category: "Identity & access",
      severity: "low",
      docs: "https://cloud.google.com/compute/docs/access/create-enable-service-accounts-for-instances",
      requires: ["instances"],
      title: "Instance runs as the Compute Engine default service account",
      why: "Every instance and service that wasn't given its own account shares the default one. Whatever role it gets for one of them, all of them get, and an audit can't tell which one acted.",
      fix: "Create a service account for the workload with only the roles it needs, and set it on the instance (it must be stopped to change).",
    },
    "GCC-004": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/iam/docs/best-practices-service-accounts#restrict-admin-privileges",
      requires: ["instances", "iam"],
      attackPath: true,
      title: "Internet-facing instance runs as a service account that can take over the project",
      why: "The instance has a public address and its service account holds Owner, Editor or a role that grants roles, with access to every API. A bug in anything listening on it hands an attacker the account's token from the metadata server, and with it the project.",
      fix: "1. Give the instance a service account with only the roles its software needs. 2. Remove its public address and put it behind a load balancer, or reach it through Identity-Aware Proxy.",
    },
    "GCC-005": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/compute/docs/connect/restrict-ssh-keys#block-keys",
      requires: ["instances"],
      title: "Project-wide SSH keys can sign in to the instance",
      why: "Keys in the project's metadata work on every instance that doesn't block them. One key added for one server, or left by someone who has gone, opens all of them, and nothing ties the key to a person Google can disable.",
      fix: "Turn on OS Login for the project, so sign-in is tied to IAM and Google accounts. Until then, set Block project-wide SSH keys on the instance and remove keys nobody uses from Compute Engine → Metadata → SSH keys.",
    },
    "GCC-006": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/compute/docs/oslogin/set-up-oslogin",
      requires: ["instances"],
      title: "OS Login is off for the project",
      why: "Without OS Login, access to instances is managed with SSH keys in metadata, outside IAM. Removing someone from the company or the project doesn't remove their keys, and there is no 2-Step Verification on sign-in.",
      fix: "Set enable-oslogin to TRUE in Compute Engine → Metadata, and grant people roles/compute.osLogin or osAdminLogin. Enforce compute.requireOsLogin on the organization.",
    },
    "GCC-007": {
      category: "Identity & access",
      severity: "low",
      docs: "https://cloud.google.com/compute/docs/oslogin/set-up-oslogin#byb",
      requires: ["instances"],
      title: "OS Login doesn't ask for 2-Step Verification",
      why: "With OS Login on, SSH keys still sign in on their own. Asking for 2-Step Verification makes a stolen key useless without the person's second factor.",
      fix: "Set enable-oslogin-2fa to TRUE next to enable-oslogin in Compute Engine → Metadata.",
    },
    "GCC-008": {
      category: "Attack surface",
      severity: "medium",
      docs: "https://cloud.google.com/compute/docs/troubleshooting/troubleshooting-using-serial-console",
      requires: ["instances"],
      title: "Serial console access is on",
      why: "The interactive serial console accepts connections from any address, outside firewall rules, to anyone with a project SSH key and the IAM permission. It is meant for emergencies and is a way in that firewalls don't show.",
      fix: "Remove serial-port-enable from the instance's metadata (or set it to FALSE), and enforce compute.disableSerialPortAccess on the organization. Turn it on only while troubleshooting.",
    },
    "GCC-009": {
      category: "Platform",
      severity: "low",
      docs: "https://cloud.google.com/compute/shielded-vm/docs/shielded-vm",
      requires: ["instances"],
      title: "Instance boots without Secure Boot",
      why: "Secure Boot refuses boot loaders and kernels that aren't signed, so malware can't persist below the operating system. Shielded VM images support it at no cost.",
      fix: "Stop the instance and turn on Secure Boot under Edit → Security and access → Shielded VM. Images that don't support it need a Shielded VM image instead.",
    },
    "GCC-010": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/compute/docs/images/managing-access-custom-images",
      requires: ["images"],
      title: "Disk image is shared with everyone",
      why: "Anyone with a Google account (allAuthenticatedUsers), or anyone at all, can create a disk from the image. Images hold whatever was on the disk they were made from: configuration, keys, application code and data.",
      fix: "In Compute Engine → Images → the image → Permissions, remove allAuthenticatedUsers and allUsers. Share it with the projects or groups that need it.",
    },
  },
  (ctx, report) => {
    const { inv, d } = ctx;

    // Credentials in metadata: instances, templates and the project's own.
    for (const i of inv.instances ?? []) {
      if (i.managedBy) continue;
      const s = i.secrets.find((x) => !x.likely) ?? i.secrets[0];
      report("GCC-001", {
        zone: i.region,
        resource: i.name,
        pass: !s,
        severity: s?.likely ? "high" : undefined,
        confidence: s?.likely ? "likely" : undefined,
        detail: s ? `${s.kind} in metadata key ${s.key}` : "",
        link: d.instance(i.zone, i.name),
      });
    }
    for (const t of inv.templates ?? []) {
      const s = t.secrets.find((x) => !x.likely) ?? t.secrets[0];
      report("GCC-001", {
        zone: GLOBAL,
        resource: `template ${t.name}`,
        pass: !s,
        severity: s?.likely ? "high" : undefined,
        confidence: s?.likely ? "likely" : undefined,
        detail: s ? `${s.kind} in metadata key ${s.key}` : "",
        link: d.templates,
      });
    }
    if (inv.projectMetadata) {
      const s = inv.projectMetadata.secrets.find((x) => !x.likely) ?? inv.projectMetadata.secrets[0];
      report("GCC-001", {
        zone: GLOBAL,
        resource: "project metadata",
        pass: !s,
        severity: s?.likely ? "high" : undefined,
        confidence: s?.likely ? "likely" : undefined,
        detail: s ? `${s.kind} in metadata key ${s.key}` : "",
        link: d.metadata,
      });
    }

    const defaultSa = `${inv.projectNumber}-compute@developer.gserviceaccount.com`;
    for (const i of (inv.instances ?? []).filter(own)) {
      const where = { zone: i.region, resource: i.name, link: d.instance(i.zone, i.name) };
      const isDefault = i.serviceAccount === defaultSa;
      if (inv.projectIam) {
        const roles = i.serviceAccount ? rolesOf(ctx, `serviceAccount:${i.serviceAccount}`) : [];
        const editor = roles.includes("roles/editor") || roles.includes("roles/owner");
        if (isDefault)
          report("GCC-002", {
            ...where,
            pass: !(i.fullApiAccess && editor),
            detail: i.fullApiAccess && editor ? "Default service account, cloud-platform scope, Editor on the project" : "",
          });
        if (i.publicIps.length && i.serviceAccount) {
          const takeover = roles.filter((r) => TAKEOVER_ROLES.has(r));
          const bad = i.fullApiAccess && takeover.length > 0;
          report("GCC-004", {
            ...where,
            pass: !bad,
            detail: bad ? `Public address ${list(i.publicIps)}; runs as ${i.serviceAccount}, which holds ${list(takeover)}` : "",
            evidence: bad
              ? {
                  chain: [
                    { label: "Public address", value: list(i.publicIps) },
                    { label: "Service account", value: i.serviceAccount },
                    { label: "Its roles", value: list(roles.filter(isAdminRole)) },
                  ],
                }
              : null,
          });
        }
      }
      report("GCC-003", { ...where, pass: !isDefault, detail: isDefault ? `Runs as ${defaultSa}` : "" });
      if (inv.projectMetadata) {
        const projectKeys = inv.projectMetadata.sshKeys && !i.blockProjectSshKeys && !i.osLogin;
        report("GCC-005", {
          ...where,
          pass: !projectKeys,
          detail: projectKeys ? "The project's metadata has SSH keys, OS Login is off, and the instance doesn't block them" : "",
        });
      }
      report("GCC-008", { ...where, pass: !i.serialPort, detail: i.serialPort ? "serial-port-enable is TRUE" : "" });
      if (i.shieldedSecureBoot != null) report("GCC-009", { ...where, pass: i.shieldedSecureBoot, detail: i.shieldedSecureBoot ? "" : "Secure Boot is off" });
    }

    if (inv.projectMetadata && inv.instances?.some(own)) {
      const p = inv.projectMetadata;
      const enforced = !!inv.orgPolicies?.["compute.requireOsLogin"]?.enforced;
      report("GCC-006", { zone: GLOBAL, resource: "project", pass: p.osLogin || enforced, link: d.metadata });
      if (p.osLogin || enforced) report("GCC-007", { zone: GLOBAL, resource: "project", pass: p.osLogin2fa, link: d.metadata });
    }

    for (const img of inv.images ?? [])
      report("GCC-010", {
        zone: GLOBAL,
        resource: img.name,
        pass: !img.public,
        severity: img.public === "allUsers" ? "critical" : undefined,
        detail: img.public ? `Shared with ${img.public}` : "",
        link: d.images,
      });
  },
);
