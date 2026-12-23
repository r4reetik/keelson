// Compliance checklists for the accounts in view (?framework=, one of
// FRAMEWORK_IDS): how the framework's requirements stand, what to fix, what to
// grant and which account to start with, and the checklist as CSV. An
// indication from what Keelson reads, computed from the latest scans and current
// triage on each request, like the score; nothing about it is recorded by hand.

import type { Context } from "hono";
import type { AppContext, AppEnv } from "../env.ts";
import type { Routes } from "../router.ts";
import { latestScans, scanMeta, scopeFindings } from "../scope.ts";
import { csvCell, slug } from "../present.ts";
import { badRequest } from "../errors.ts";
import { displayName } from "../../shared/scope.ts";
import { accountsFor, assess, type AssessInput, fixesFor, FRAMEWORKS, gapsFor, standings } from "../../compliance/index.ts";
import { CONTROL_REASON_INFO, CONTROL_STATUS_LABEL, FRAMEWORK_IDS, type ComplianceResponse, type FrameworkId } from "../../shared/compliance.ts";

export function complianceRoutes(r: Routes, { repo }: AppContext) {
  const read = (c: Context<AppEnv>) => {
    const id = (c.req.query("framework") || FRAMEWORK_IDS[0]) as FrameworkId;
    if (!FRAMEWORK_IDS.includes(id)) throw badRequest(`Unknown framework. Pick one of ${FRAMEWORK_IDS.join(", ")}.`);
    const scope = c.get("scope");
    const scans = latestScans(repo, scope);
    const input: AssessInput = {
      accounts: scans.map(({ account, entity, scan }) => ({
        id: account.id,
        name: displayName(account),
        provider: account.provider,
        entity: entity?.name ?? null,
        stats: scan.snap.checks || {},
        coverage: scan.snap.coverage || [],
      })),
      findings: scopeFindings(repo, scans, repo.settings.get()),
      disabled: repo.settings.overrides().disabled,
    };
    return { scope, scan: scanMeta(scans), fw: FRAMEWORKS[id], input };
  };

  r.get("/api/compliance", (c) => {
    const { scan, fw, input } = read(c);
    const result = assess(fw, input);
    const counts = standings(input);
    return c.json({
      scan,
      framework: fw.info,
      frameworks: FRAMEWORK_IDS.map((f) => ({ ...FRAMEWORKS[f].info, counts: counts[f] })),
      groups: fw.groups,
      ...result,
      fixes: fixesFor(result.controls),
      gaps: gapsFor(result.controls, input.accounts),
      accounts: accountsFor(fw, input),
    } satisfies ComplianceResponse);
  });

  r.get("/api/export/compliance.csv", (c) => {
    const { scope, scan, fw, input } = read(c);
    const { controls } = assess(fw, input);
    const header = [
      "requirement",
      "title",
      "group",
      "status",
      "reason",
      "open findings",
      "worst severity",
      "open since",
      "accepted risks",
      "failing checks",
      "checks",
      "checks without enough permission",
      "checks turned off",
      "covers",
      "evidence to show",
      "note",
    ];
    const rows = controls.map((x) => [
      x.id,
      x.title,
      x.group,
      CONTROL_STATUS_LABEL[x.status],
      CONTROL_REASON_INFO[x.reason].label,
      x.open,
      x.worst ?? "",
      (x.since ?? "").slice(0, 10),
      x.accepted,
      x.checks
        .filter((k) => k.open)
        .map((k) => k.id)
        .join(" "),
      x.checks.map((k) => k.id).join(" "),
      x.checks
        .filter((k) => k.skipped)
        .map((k) => k.id)
        .join(" "),
      x.checks
        .filter((k) => k.disabled)
        .map((k) => k.id)
        .join(" "),
      x.refs ?? "",
      x.evidence ?? "",
      x.note ?? "",
    ]);
    const csv = [header.join(","), ...rows.map((row) => row.map(csvCell).join(","))].join("\r\n");
    const name = `keelson-${slug(fw.info.short)}-${slug(scope.label)}-${String(scan?.finishedAt || "").slice(0, 10)}`;
    return new Response("﻿" + csv, { headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="${name}.csv"` } });
  });
}
