// Checks that need Google Workspace: the people and groups the project's IAM
// policy names, as the entity's Workspace knows them. A Google Cloud administrator
// signs in with their Workspace account, so 2-Step Verification and whether the
// account is still in use are decided there; a group granted a role has whatever
// members Workspace gives it. They read the Workspace organizations' latest scans,
// and are skipped when the entity has none.

import { defineChecks, emailOf, fromText, isAdminRole, list } from "./define.ts";
import { GLOBAL } from "../types.ts";

const DORMANT_DAYS = 90;

export default defineChecks(
  {
    "XP-049": {
      spans: ["googleworkspace"],
      category: "Identity & access",
      severity: "high",
      docs: "https://support.google.com/a/answer/9176657",
      requires: ["iam"],
      attackPath: true,
      title: "Google Cloud administrator signs in without 2-Step Verification",
      why: "This person holds Owner, Editor or another administrator role on the project, and their Workspace account isn't enrolled in 2-Step Verification. One phished or reused password signs in to the console as them.",
      fix: "1. Have them enroll in 2-Step Verification now (security keys for administrators). 2. Enforce it for their organizational unit in the Admin console under Security → Authentication → 2-Step Verification.",
    },
    "XP-050": {
      spans: ["googleworkspace"],
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/iam/docs/groups-in-cloud-console",
      requires: ["iam"],
      title: "Google Cloud role granted to a group with members outside the organization",
      why: "The project's IAM policy grants a role to a Workspace group, and the group has members whose accounts are outside the organization's domains. They get the role with the group, and nobody reviewing the project's IAM policy sees them.",
      fix: "1. Remove the outside members from the group in the Admin console, or grant them access directly and narrowly instead. 2. Turn off Allow members outside your organization for groups used in IAM.",
    },
    "XP-051": {
      spans: ["googleworkspace"],
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/iam/docs/recommender-overview",
      requires: ["iam"],
      title: "Google Cloud administrator's account is suspended or unused",
      why: "The person holds an administrator role on the project, but their Workspace account hasn't signed in for 90 days, or is suspended. Unused access is what attackers look for: nobody notices it being used, and a suspended account comes back with its roles when someone restores it.",
      fix: "Remove their roles in IAM & Admin → IAM, and grant them again if they come back. Use IAM Recommender to find roles that haven't been used.",
    },
  },
  ({ inv, d, related, bindings }, report) => {
    if (!related.workspaceUsers || !inv.projectIam) return;
    const users = new Map(related.workspaceUsers.map((u) => [u.email, u]));
    const domains = new Set(related.workspaceDomains ?? []);
    const g = { zone: GLOBAL, link: d.iam };

    // People with administrator roles, as Workspace sees them.
    const admins = new Map<string, string[]>();
    for (const b of bindings) {
      if (b.condition || !isAdminRole(b.role)) continue;
      for (const m of b.members) if (m.startsWith("user:")) admins.set(m, [...(admins.get(m) ?? []), `${b.role}${fromText(b.from)}`]);
    }
    for (const [m, roles] of admins) {
      const u = users.get(emailOf(m)!);
      if (!u) continue;
      report("XP-049", {
        ...g,
        resource: m,
        pass: u.twoSv,
        severity: !u.twoSv && roles.some((r) => r.startsWith("roles/owner")) ? "critical" : undefined,
        detail: u.twoSv
          ? ""
          : `Holds ${list(roles)}; not enrolled in 2-Step Verification${u.enforced ? " (enforced, so they'll be asked to enroll at their next sign-in)" : ""}`,
        evidence: u.twoSv
          ? null
          : {
              chain: [
                { label: "Google Cloud", value: `${m} holds ${list(roles)}` },
                { label: "Google Workspace", value: "Not enrolled in 2-Step Verification" },
              ],
            },
      });
      const idle = u.lastLogin ? Math.floor((inv.now - Date.parse(u.lastLogin)) / 86_400_000) : null;
      const dormant = u.suspended || idle == null || idle > DORMANT_DAYS;
      report("XP-051", {
        ...g,
        resource: m,
        pass: !dormant,
        detail: dormant
          ? `Holds ${list(roles)}; ${u.suspended ? "the account is suspended" : u.lastLogin ? `last signed in ${u.lastLogin.slice(0, 10)}` : "never signed in"}`
          : "",
      });
    }

    // Groups whose members include people outside the organization.
    if (related.workspaceGroups) {
      const groups = new Map(related.workspaceGroups.map((x) => [x.email, x]));
      const seen = new Set<string>();
      for (const b of bindings) {
        if (b.condition) continue;
        for (const m of b.members) {
          if (!m.startsWith("group:") || seen.has(m)) continue;
          const grp = groups.get(emailOf(m)!);
          // A group of another organization isn't Workspace's to judge; GCI-010 names it.
          if (!grp || (domains.size && !domains.has(emailOf(m)!.split("@")[1]))) continue;
          seen.add(m);
          const roles = bindings.filter((x) => !x.condition && x.members.includes(m)).map((x) => `${x.role}${fromText(x.from)}`);
          report("XP-050", {
            ...g,
            resource: m,
            pass: !grp.outsiders,
            severity: grp.outsiders && roles.some((r) => isAdminRole(r.split(" ")[0])) ? "high" : undefined,
            detail: grp.outsiders ? `${grp.outsiders} of its ${grp.members} members are outside the organization; it holds ${list(roles)}` : "",
          });
        }
      }
    }
  },
);
