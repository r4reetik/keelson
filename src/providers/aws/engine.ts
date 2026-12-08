// Turns an AWS inventory into evaluations, findings and scores, with the same
// summary step as the other providers (src/core/engine.ts). Pure: no I/O.

import { withOrgLimits } from "./limits.ts";
import { Evaluator, type CheckModule } from "../../core/checks/define.ts";
import { summarize, type Evaluation } from "../../core/engine.ts";
import { NO_RELATED, type EngineOptions } from "../../core/types.ts";
import { AWS_MODULES } from "./checks/index.ts";
import { dash, type AwsContext } from "./checks/define.ts";
import { noteAnalyzersSilent } from "./checks/detectors.ts";
import { AWS_CHECK_BY_ID } from "./catalog.ts";
import type { AwsSourceKey } from "./sources.ts";
import type { AwsInventory } from "./types.ts";

export function evaluateAws(scanned: AwsInventory, opts: EngineOptions): Evaluation {
  // Who is an administrator or can escalate, judged again with the organization's policies where they are known.
  const inv = withOrgLimits(scanned, opts.related ?? {});
  const ev = new Evaluator(opts);
  const ctx: AwsContext = { inv, opts, d: dash, related: { ...NO_RELATED, ...opts.related } };
  for (const m of AWS_MODULES as readonly CheckModule<string, AwsContext, AwsSourceKey>[]) ev.runWith(m, ctx, inv.unreadable);
  const out = summarize(inv.accountId, ev.results, opts, AWS_CHECK_BY_ID);
  noteAnalyzersSilent(inv, out.findings);
  // How many findings AWS's detectors reported, where any was read: GuardDuty's and Access Analyzer's.
  const read = inv.regions.filter((r) => r.threats != null || r.accessAnalysis != null);
  const total = read.length ? read.reduce((n, r) => n + (r.threats?.length ?? 0) + (r.accessAnalysis?.findings.length ?? 0), 0) : null;
  return { ...out, securityCenter: { ...out.securityCenter, total } };
}
