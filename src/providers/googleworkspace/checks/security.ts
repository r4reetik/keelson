// How people sign in: 2-Step Verification enforced and which factors count,
// administrators on security keys, passwords, less secure apps, account recovery,
// session length, Advanced Protection, and which apps may reach Google services.
// Each is judged for the organization and for every unit or group that sets it
// differently.

import { defineChecks, judgeSetting, list, seconds, effective } from "./define.ts";
import { ROOT } from "../types.ts";

const MIN_PASSWORD = 12;
const MAX_SESSION_S = 12 * 3600;

export default defineChecks(
  {
    "GWA-001": {
      category: "Identity & access",
      severity: "high",
      docs: "https://support.google.com/a/answer/9176657",
      requires: ["policies"],
      attackPath: true,
      title: "2-Step Verification isn't enforced",
      why: "People may sign in with a password alone. Phishing, password reuse and leaked password lists then lead straight into mail, files and everything signed in with Google, including Google Cloud.",
      fix: "In the Admin console, go to Security → Authentication → 2-Step Verification, turn on Enforcement for the organization (with a short new-user enrollment period), and remove exceptions for organizational units and groups.",
    },
    "GWA-002": {
      category: "Identity & access",
      severity: "high",
      docs: "https://support.google.com/a/answer/175197",
      requires: ["policies"],
      title: "People can't turn on 2-Step Verification",
      why: "Enrollment is off, so people can't add a second factor even if they want to, and enforcement can't work.",
      fix: "In Security → Authentication → 2-Step Verification, check Allow users to turn on 2-Step Verification.",
    },
    "GWA-003": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/9176657#methods",
      requires: ["policies", "users"],
      title: "Super administrators can sign in without a security key or passkey",
      why: "A code from an app, a text or a prompt can be phished in real time; a security key or passkey can't. Super administrators can do everything in Workspace, so they are the accounts attackers phish first.",
      fix: "Put super administrators in an organizational unit of their own and set its 2-Step Verification methods to Only security key (passkeys) under Security → Authentication → 2-Step Verification.",
    },
    "GWA-004": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/139399",
      requires: ["policies"],
      title: "Password policy is weak",
      why: "Short or reused passwords are accepted, or the policy isn't enforced when people sign in, so a password that fails it keeps working. With 2-Step Verification in place a password matters less, but it is still the first factor.",
      fix: `In Security → Authentication → Password management, require strong passwords of at least ${MIN_PASSWORD} characters, don't allow reuse, and turn on Enforce password policy at next sign-in.`,
    },
    "GWA-005": {
      category: "Identity & access",
      severity: "high",
      docs: "https://support.google.com/a/answer/6260879",
      requires: ["policies"],
      title: "Less secure apps can sign in",
      why: "Apps that sign in with only a username and password (old mail clients, scripts) skip 2-Step Verification. A stolen password works through them even where 2-Step Verification is enforced.",
      fix: "In Security → Access and data control → Less secure apps, choose Disable access to less secure apps for everyone, and move the apps that need it to OAuth.",
    },
    "GWA-006": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/9436964",
      requires: ["policies"],
      title: "Super administrators can recover their own accounts",
      why: "Self-service recovery sends a code to the recovery phone or email. An attacker who controls that phone number (SIM swap) or that mailbox can take over a super administrator without their password or second factor.",
      fix: "In Security → Account recovery → Super admin account recovery, turn off Allow super admins to recover their account, and keep two or more super administrators who can reset each other.",
    },
    "GWA-007": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/7576830",
      requires: ["policies"],
      title: "Sessions last longer than 12 hours",
      why: "A stolen session cookie keeps working until the session ends: with Google's default that is 14 days, long enough to read and forward mail at leisure.",
      fix: "In Security → Access and data control → Google session control, set Web session duration to 12 hours or less.",
    },
    "GWA-008": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/9378686",
      requires: ["policies"],
      title: "Advanced Protection isn't available, or allows security codes",
      why: "Advanced Protection is Google's strongest account protection, for the people attackers target most (administrators, executives, finance). Without self-enrollment they can't turn it on; with security codes allowed, its sign-in can be phished.",
      fix: "In Security → Authentication → Advanced Protection Program, allow users to enroll and don't allow security codes, then enroll administrators.",
    },
    "GWA-009": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/7281227",
      requires: ["policies"],
      title: "Third-party apps can reach every Google service",
      why: "No Google service is restricted under API controls, so people can grant any app they find access to their Gmail, Drive or Calendar. Consent phishing (a malicious app asking for mail access) needs nothing more.",
      fix: "In Security → Access and data control → API controls → Manage Google services, restrict Gmail and Drive (at least) so that only apps you trust may access them, then mark those apps as trusted.",
    },
    "GWA-010": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/7281227#internal",
      requires: ["policies"],
      title: "Every app made in the organization is trusted",
      why: "Any OAuth app a person in the organization creates in Google Cloud gets access to restricted Google services without review. One rogue or careless internal project can reach everyone's mail and files.",
      fix: "In Security → Access and data control → API controls, uncheck Trust internal, domain-owned apps, and trust the internal apps that need it one by one.",
    },
  },
  ({ inv, d }, report) => {
    judgeSetting(report, "GWA-001", inv, "security.two_step_verification_enforcement", "2-Step Verification enforcement", d.twoSv, (v) => {
      const from = Date.parse(String(v.enforcedFrom ?? ""));
      const on = Number.isFinite(from) && from <= inv.now;
      return { pass: on, detail: Number.isFinite(from) ? `Enforcement starts ${new Date(from).toISOString().slice(0, 10)}` : "Not enforced" };
    });
    judgeSetting(report, "GWA-002", inv, "security.two_step_verification_enrollment", "2-Step Verification enrollment", d.twoSv, (v) =>
      v.allowEnrollment === undefined ? null : { pass: v.allowEnrollment !== false, detail: "Users can't enroll" },
    );

    // Security keys for super administrators: judged where each of them is.
    if (inv.users) {
      const factors = effective(inv, "security.two_step_verification_enforcement_factor").filter((e) => !e.group);
      const factorFor = (ou: string) => {
        const exact = factors
          .filter((f) => f.target === ROOT || ou === f.target || ou.startsWith(`${f.target}/`))
          .sort((a, b) => b.target.length - a.target.length)[0];
        return exact ? String(exact.value.allowedSignInFactorSet ?? "ALL") : null;
      };
      const byOu = new Map<string, string[]>();
      for (const u of inv.users) if (u.admin === "super" && !u.suspended) byOu.set(u.ou, [...(byOu.get(u.ou) ?? []), u.email]);
      for (const [ou, admins] of byOu) {
        const set = factorFor(ou);
        if (set == null) continue;
        report("GWA-003", {
          zone: ou,
          resource: "2-Step Verification methods",
          pass: set === "PASSKEY_ONLY",
          detail: set === "PASSKEY_ONLY" ? "" : `Methods allowed: ${set.toLowerCase().replace(/_/g, " ")}; super administrators here: ${list(admins)}`,
          link: d.twoSv,
        });
      }
    }

    judgeSetting(report, "GWA-004", inv, "security.password", "Password policy", d.passwords, (v) => {
      const issues = [
        Number(v.minimumLength ?? 0) < MIN_PASSWORD ? `minimum length ${v.minimumLength ?? "not set"}` : null,
        v.allowedStrength && v.allowedStrength !== "STRONG" ? "weak passwords allowed" : null,
        v.allowReuse === true ? "reuse allowed" : null,
        v.enforceRequirementsAtLogin !== true ? "not enforced at sign-in" : null,
      ].filter((x): x is string => !!x);
      return { pass: !issues.length, detail: issues.join(", ") };
    });
    judgeSetting(report, "GWA-005", inv, "security.less_secure_apps", "Less secure apps", d.lessSecureApps, (v) =>
      v.allowLessSecureApps === undefined ? null : { pass: v.allowLessSecureApps !== true, detail: "Less secure apps may sign in" },
    );
    judgeSetting(report, "GWA-006", inv, "security.super_admin_account_recovery", "Super administrator account recovery", d.recovery, (v) =>
      v.enableAccountRecovery === undefined
        ? null
        : { pass: v.enableAccountRecovery !== true, detail: "Super administrators can recover their accounts themselves" },
    );
    judgeSetting(report, "GWA-007", inv, "security.session_controls", "Web session duration", d.security, (v) => {
      const s = seconds(v.webSessionDuration);
      return s == null ? null : { pass: s <= MAX_SESSION_S, detail: `Sessions last ${Math.round(s / 3600)} hours` };
    });
    judgeSetting(report, "GWA-008", inv, "security.advanced_protection_program", "Advanced Protection Program", d.advancedProtection, (v) => {
      const issues = [
        v.enableAdvancedProtectionSelfEnrollment !== true ? "self-enrollment off" : null,
        v.securityCodeOption && v.securityCodeOption !== "CODES_NOT_ALLOWED" ? "security codes allowed" : null,
      ].filter((x): x is string => !!x);
      return { pass: !issues.length, detail: issues.join(", ") };
    });
    judgeSetting(report, "GWA-009", inv, "api_controls.google_services", "Access to Google services", d.apiControls, (v) => {
      const services = Array.isArray(v.services) ? (v.services as { isEnabled?: boolean }[]) : null;
      if (!services) return null;
      return { pass: services.some((s) => s.isEnabled === false), detail: "No Google service is restricted" };
    });
    judgeSetting(report, "GWA-010", inv, "api_controls.internal_apps", "Trust internal apps", d.apiControls, (v) =>
      v.trustInternalApps === undefined ? null : { pass: v.trustInternalApps !== true, detail: "Internal, domain-owned apps are trusted" },
    );
  },
);
