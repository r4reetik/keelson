// What Security Center reports (detectors.ts reads it): its urgent and suspicious alerts
// that nobody has handled. A check of Keelson's with `reportedBy`, so each alert is
// listed, filtered and triaged like any finding, and never scored: a detector reports
// problems, never what is fine. Whether its agent runs on each instance is LMO-003's.

import { defineChecks } from "./define.ts";
import { GLOBAL } from "../types.ts";

export default defineChecks(
  {
    "LMO-004": {
      category: "Monitoring",
      severity: "high",
      reportedBy: "alibaba_security_center",
      docs: "https://www.alibabacloud.com/help/en/security-center/user-guide/view-and-handle-alerts",
      requires: ["securityAlerts"],
      title: "Security Center reports an alert",
      why: "Security Center's agent and its cloud-side detection report what looks like an attack under way on a server: a web shell, a reverse shell, a malicious process, a login from an unusual place. An alert nobody handled is activity that may still be going on.",
      fix: "Open the alert in Security Center → Detection and Response → Alerts and follow its handling steps. When it is expected, add it to the whitelist there or mark it here as accepted; when it isn't, treat it as an incident and isolate the instance.",
    },
  },
  ({ inv }, report) => {
    for (const a of inv.securityAlerts ?? [])
      report("LMO-004", {
        zone: GLOBAL,
        resource: `${a.resource} (${a.name})`,
        pass: false,
        severity: a.level === "serious" ? "critical" : "medium",
        title: a.name,
        detail: `${a.type}, ${a.level === "serious" ? "urgent" : "suspicious"}. First seen ${a.firstSeen?.slice(0, 10) ?? "at an unknown time"}, last ${a.lastSeen?.slice(0, 10) ?? "at an unknown time"}.`,
        evidence: { type: a.type, level: a.level, firstSeen: a.firstSeen, lastSeen: a.lastSeen },
        link: "https://yundun.console.alibabacloud.com/?p=sas#/suspicious",
      });
  },
);
