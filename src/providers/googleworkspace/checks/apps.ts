// Apps and alerts: which Marketplace apps people may install, third-party apps
// people gave access to mail, files or the directory (from the OAuth token audit
// log), and the system alerts that tell administrators about account takeovers.

import { defineChecks, judgeSetting, list, listSetting } from "./define.ts";
import { ROOT } from "../types.ts";

/** Google's system alert rules worth having on, and their default state. */
const ALERTS: Record<string, boolean> = {
  "Leaked password": true,
  "Suspicious login": true,
  "Suspicious programmatic login": true,
  "User suspended due to suspicious activity": true,
  "Government-backed attacks": true,
  "Gmail potential employee spoofing": true,
  "User granted Admin privilege": false,
};

const readable = (scope: string) =>
  scope.replace(/^https:\/\/www\.googleapis\.com\/auth\//, "").replace(/^https:\/\/mail\.google\.com\/?$/, "full Gmail access");

export default defineChecks(
  {
    "GWO-001": {
      category: "Supply chain",
      severity: "medium",
      docs: "https://support.google.com/a/answer/6089179",
      requires: ["policies"],
      title: "People can install any Marketplace app",
      why: "Any app on the Google Workspace Marketplace can be installed and given access to the installer's mail, files and calendar, by anyone. Malicious and abandoned apps are published there too.",
      fix: "In Apps → Google Workspace Marketplace apps → Settings, choose Allow users to install and run allowlisted apps only, and allowlist the apps your teams use.",
    },
    "GWO-002": {
      category: "Supply chain",
      severity: "medium",
      docs: "https://support.google.com/a/answer/13152743",
      requires: ["tokens"],
      title: "Third-party app was given access to mail, files or the directory",
      why: "People authorized this app in the last 30 days with scopes that read or change Gmail, all of Drive, calendars, contacts, the directory or Google Cloud. Whoever runs the app, or breaks into it, has that access to every account that authorized it.",
      fix: "1. Check the app in Security → Access and data control → API controls → Accessed apps. 2. If it isn't one you trust, block it there and revoke its tokens. 3. Restrict Gmail and Drive under Manage Google services so only apps you trust can reach them.",
    },
    "GWR-001": {
      category: "Monitoring",
      severity: "medium",
      docs: "https://support.google.com/a/answer/3230421",
      requires: ["policies"],
      title: "Important security alerts are off or reach nobody",
      why: "Google raises system alerts for leaked passwords, suspicious sign-ins, government-backed attacks and new administrators. Turned off, or sent to nobody, an account takeover happens without anyone being told.",
      fix: "In Security → Alert center → Rules (or Rules in the Admin console), turn on the listed system rules and send their alerts to all super administrators or a security mailbox.",
    },
  },
  ({ inv, d }, report) => {
    judgeSetting(report, "GWO-001", inv, "workspace_marketplace.apps_access_options", "Marketplace apps", d.marketplace, (v) =>
      v.accessLevel === undefined ? null : { pass: v.accessLevel !== "ALLOW_ALL", detail: "Users can install any Marketplace app" },
    );

    for (const app of inv.apps ?? []) {
      if (!app.riskyScopes.length) continue;
      report("GWO-002", {
        zone: ROOT,
        resource: app.name,
        pass: false,
        severity: app.riskyScopes.some((s) => /admin\.|cloud-platform/.test(s)) ? "high" : undefined,
        confidence: "likely",
        detail: `${app.users} ${app.users === 1 ? "person" : "people"} authorized it with ${list(app.riskyScopes.map(readable))}`,
        link: d.apps,
      });
    }
    if (inv.apps) report.passIfNone("GWO-002", "third-party apps", ROOT);

    const rules = listSetting(inv, "rule.system_defined_alerts");
    if (inv.settings && rules.length) {
      const found = new Map(rules.map((r) => [String(r.value.displayName ?? ""), r.value]));
      const missing: string[] = [];
      for (const [name, onByDefault] of Object.entries(ALERTS)) {
        const v = found.get(name) as
          | { state?: string; action?: { alertCenterAction?: { recipients?: { allSuperAdmins?: boolean; email?: string }[] } } }
          | undefined;
        const on = v ? v.state === "ACTIVE" : onByDefault;
        const told = v ? (v.action?.alertCenterAction?.recipients ?? []).length > 0 : onByDefault;
        if (!on || !told) missing.push(`${name}${on ? " (no recipients)" : ""}`);
      }
      report("GWR-001", {
        zone: ROOT,
        resource: "system alert rules",
        pass: !missing.length,
        detail: missing.length ? `Off or unsent: ${list(missing)}` : "",
        link: d.rules,
      });
    }
  },
);
