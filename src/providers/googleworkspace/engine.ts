// Turns a Google Workspace inventory into evaluations, findings and scores, with the
// same summary step as the other providers (src/core/engine.ts). Pure: no I/O.

import { Evaluator, type CheckModule } from "../../core/checks/define.ts";
import { summarize, type Evaluation } from "../../core/engine.ts";
import { NO_RELATED, type EngineOptions } from "../../core/types.ts";
import { WORKSPACE_MODULES } from "./checks/index.ts";
import { dash, type WorkspaceContext } from "./checks/define.ts";
import { WORKSPACE_CHECK_BY_ID } from "./catalog.ts";
import type { WorkspaceSourceKey } from "./sources.ts";
import type { WorkspaceInventory } from "./types.ts";

export function evaluateWorkspace(inv: WorkspaceInventory, opts: EngineOptions): Evaluation {
  const ev = new Evaluator(opts);
  const ctx: WorkspaceContext = { inv, opts, d: dash, related: { ...NO_RELATED, ...opts.related } };
  for (const m of WORKSPACE_MODULES as readonly CheckModule<string, WorkspaceContext, WorkspaceSourceKey>[]) ev.runWith(m, ctx, inv.unreadable);
  return summarize(inv.accountId, ev.results, opts, WORKSPACE_CHECK_BY_ID);
}
