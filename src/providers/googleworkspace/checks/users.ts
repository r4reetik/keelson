// Users and administrators, from the directory: who signs in without 2-Step
// Verification (administrators one by one, everyone else per organizational unit),
// how many super administrators there are, and accounts nobody uses. Suspended and
// archived users can't sign in and aren't judged.

import { date, days, defineChecks, list } from "./define.ts";
import { ROOT, type WorkspaceUser } from "../types.ts";

const IDLE_DAYS = 90;
/** A new account gets this long to sign in for the first time before it counts as unused. */
const GRACE_DAYS = 14;

export default defineChecks(
  {
    "GWU-001": {
      category: "Identity & access",
      severity: "critical",
      docs: "https://support.google.com/a/answer/9011373",
      requires: ["users"],
      attackPath: true,
      title: "Super administrator without 2-Step Verification",
      why: "This account can do everything in Workspace: read anyone's mail, reset any password, add administrators, and sign in to Google Cloud as an organization owner. It is protected by a password alone.",
      fix: "Have them enroll a security key or passkey now (myaccount.google.com → Security → 2-Step Verification), and enforce 2-Step Verification for their organizational unit.",
    },
    "GWU-002": {
      category: "Identity & access",
      severity: "high",
      docs: "https://support.google.com/a/answer/9011373",
      requires: ["users"],
      attackPath: true,
      title: "Administrator without 2-Step Verification",
      why: "This account holds an admin role (managing users, groups, devices or a service's settings) and is protected by a password alone. One phished password is an administrator.",
      fix: "Have them enroll in 2-Step Verification now, preferably with a security key, and enforce it for their organizational unit.",
    },
    "GWU-003": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/9011373",
      requires: ["users"],
      title: "People sign in without 2-Step Verification",
      why: "These active users haven't enrolled in 2-Step Verification. Where it isn't enforced, a password alone opens their mail and files; where it is, whoever signs in first with their password, they or an attacker, is asked to enroll.",
      fix: "Enforce 2-Step Verification for their organizational units (Security → Authentication → 2-Step Verification), and use the Users list's 2-Step Verification enrollment filter to follow up with each.",
    },
    "GWU-004": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/9011373#superadmin",
      requires: ["users"],
      title: "Fewer than two or more than four super administrators",
      why: "With one super administrator, losing that account locks everyone out of the organization's settings. With many, there are more accounts that can do everything, and more to phish.",
      fix: "Keep two to four super administrator accounts, used only for administration, and give everyone else a narrower admin role under Account → Admin roles.",
    },
    "GWU-005": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/1110339",
      requires: ["users"],
      title: "Administrator account unused for 90 days",
      why: "An admin account nobody signs in to still holds its privileges. If its password leaks, nobody notices it being used.",
      fix: "Remove the admin role (Users → the user → Admin roles and privileges), or suspend the account if nobody needs it.",
    },
    "GWU-006": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/33312",
      requires: ["users"],
      title: "Accounts unused for 90 days",
      why: "Accounts of people who left, or who never started, still have mail, files and access to everything signed in with Google. Unused accounts are where attackers go unnoticed.",
      fix: "Suspend or delete the accounts nobody uses (after moving their data), or archive them to keep their data without a license.",
    },
  },
  ({ inv, d }, report) => {
    if (!inv.users) return;
    const active = inv.users.filter((u) => !u.suspended && !u.archived);
    const where = (u: WorkspaceUser) => ({ zone: u.ou, resource: u.email, link: d.user(u.id) });

    for (const u of active.filter((x) => x.admin)) {
      const id = u.admin === "super" ? "GWU-001" : "GWU-002";
      report(id, {
        ...where(u),
        pass: u.twoSv,
        severity: !u.twoSv && u.enforced ? (id === "GWU-001" ? "high" : "medium") : undefined,
        detail: u.twoSv
          ? ""
          : `Not enrolled in 2-Step Verification${u.enforced ? "; it is enforced, so they'll be asked to enroll at their next sign-in" : ""}. Last sign-in ${date(u.lastLogin)}`,
      });
      const idle = days(u.lastLogin ?? null, inv.now);
      const young = (days(u.created, inv.now) ?? 999) <= GRACE_DAYS;
      report("GWU-005", {
        ...where(u),
        pass: young || (idle != null && idle <= IDLE_DAYS),
        detail: young || (idle != null && idle <= IDLE_DAYS) ? "" : u.lastLogin ? `Last signed in ${date(u.lastLogin)}` : "Never signed in",
      });
    }

    // Everyone else, one finding per organizational unit.
    const byOu = new Map<string, { without: WorkspaceUser[]; idle: WorkspaceUser[]; total: number }>();
    for (const u of active.filter((x) => !x.admin)) {
      const g = byOu.get(u.ou) ?? { without: [], idle: [], total: 0 };
      g.total++;
      if (!u.twoSv) g.without.push(u);
      const idle = days(u.lastLogin, inv.now);
      if ((days(u.created, inv.now) ?? 999) > GRACE_DAYS && (idle == null || idle > IDLE_DAYS)) g.idle.push(u);
      byOu.set(u.ou, g);
    }
    for (const [ou, g] of byOu) {
      const unenforced = g.without.filter((u) => !u.enforced);
      report("GWU-003", {
        zone: ou,
        resource: `users in ${ou}`,
        pass: !g.without.length,
        severity: g.without.length && !unenforced.length ? "low" : undefined,
        detail: g.without.length
          ? `${g.without.length} of ${g.total} not enrolled${unenforced.length ? `, ${unenforced.length} of them without enforcement` : ", all with enforcement"}: ${list(g.without.map((u) => u.email))}`
          : "",
        link: d.users,
      });
      report("GWU-006", {
        zone: ou,
        resource: `users in ${ou}`,
        pass: !g.idle.length,
        detail: g.idle.length ? `${g.idle.length} of ${g.total}: ${list(g.idle.map((u) => u.email))}` : "",
        link: d.users,
      });
    }

    const supers = active.filter((u) => u.admin === "super");
    report("GWU-004", {
      zone: ROOT,
      resource: "super administrators",
      pass: supers.length >= 2 && supers.length <= 4,
      detail:
        supers.length >= 2 && supers.length <= 4
          ? ""
          : `${supers.length} super administrator${supers.length === 1 ? "" : "s"}: ${list(supers.map((u) => u.email))}`,
      link: d.roles,
    });
  },
);
