// What Google Cloud's own detector reports, read beside Keelson's checks: Security
// Command Center's active, unmuted findings about the project, of medium severity and
// above. Threats (Event Threat Detection, Container Threat Detection…) are listed as
// findings of their own; misconfigurations and vulnerabilities, which Security Health
// Analytics finds by reading the same settings Keelson reads, only confirm Keelson's.
//
// Listing findings needs securitycenter.findings.list and nothing else. Keelson never
// activates Security Command Center, mutes a finding or changes its state. A finding's
// source properties hold the activity's addresses, emails and API calls: only its
// class, category, severity, the resource's short name and kind, and when it was
// last seen are kept.

import type { GcpClient, GcpError, Json } from "./client.ts";
import type { GcpSccFinding } from "./types.ts";

/** Findings kept for a project, the most severe first. */
export const MAX_SCC_FINDINGS = 500;

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM"] as const;
const FILTER = `state="ACTIVE" AND NOT mute="MUTED" AND (${SEVERITIES.map((s) => `severity="${s}"`).join(" OR ")})`;

/** Security Command Center isn't activated for the project or its organization: nothing to read, not a gap. */
const NOT_ACTIVATED = /not (been )?activated|isn't activated|not (been )?enabled for|has not been enabled|not subscribed|FAILED_PRECONDITION/i;

export async function readSecurityCommandCenter(c: GcpClient): Promise<GcpSccFinding[] | null> {
  const url = `https://securitycenter.googleapis.com/v2/projects/${c.number}/sources/-/findings?pageSize=1000&filter=${encodeURIComponent(FILTER)}`;
  let results: Json[];
  try {
    results = await c.pages(url, "listFindingsResults", MAX_SCC_FINDINGS);
  } catch (e) {
    const err = e as GcpError;
    const notHere = err?.disabled && (err.disabled.project === c.number || err.disabled.project === c.project);
    if (notHere || ([400, 403, 404].includes(err?.status) && NOT_ACTIVATED.test(String(err?.message ?? "")))) {
      c.note("securityCommandCenter", true);
      return [];
    }
    c.note("securityCommandCenter", false, e);
    return null;
  }
  c.note("securityCommandCenter", true);
  const out: GcpSccFinding[] = [];
  for (const r of results) {
    const f = r?.finding;
    const severity = SEVERITIES.find((s) => s === f?.severity);
    const category = typeof f?.category === "string" ? f.category.slice(0, 120) : "";
    if (!f || !severity || !category || f.state !== "ACTIVE" || f.mute === "MUTED") continue;
    const full = String(f.resourceName ?? r.resource?.name ?? "");
    out.push({
      class: ["THREAT", "MISCONFIGURATION", "VULNERABILITY", "OBSERVATION", "TOXIC_COMBINATION"].includes(f.findingClass) ? f.findingClass : "MISCONFIGURATION",
      category,
      severity,
      resource: full.split("/").filter(Boolean).pop() ?? c.project,
      resourceType: typeof r.resource?.type === "string" ? r.resource.type : null,
      eventTime: typeof f.eventTime === "string" ? f.eventTime : null,
    });
  }
  return out.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}
