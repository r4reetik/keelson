// Turns a Google Cloud inventory into evaluations, findings and scores, with the
// same summary step as the other providers (src/core/engine.ts). Pure: no I/O.

import { Evaluator, type CheckModule } from "../../core/checks/define.ts";
import { summarize, type Evaluation } from "../../core/engine.ts";
import { NO_RELATED, type EngineOptions } from "../../core/types.ts";
import { GCP_MODULES } from "./checks/index.ts";
import { dashFor, type GcpContext } from "./checks/define.ts";
import { GCP_CHECK_BY_ID } from "./catalog.ts";
import type { GcpSourceKey } from "./sources.ts";
import type { GcpInventory } from "./types.ts";

/** Email domains inside the entity: the organization's own, Workspace's, and the entity's (which include its siblings'). */
export function internalDomains(inv: GcpInventory, opts: EngineOptions): Set<string> {
  return new Set(
    [inv.organization?.domain, ...(opts.related?.workspaceDomains ?? []), ...opts.orgDomains].filter((d): d is string => !!d).map((d) => d.toLowerCase()),
  );
}

export function evaluateGcp(inv: GcpInventory, opts: EngineOptions): Evaluation {
  const ev = new Evaluator(opts);
  const ctx: GcpContext = {
    inv,
    opts,
    d: dashFor(inv.projectId),
    related: { ...NO_RELATED, ...opts.related },
    bindings: [...(inv.projectIam ?? []).map((b) => ({ ...b, from: null })), ...(inv.inheritedIam ?? [])],
    internal: internalDomains(inv, opts),
  };
  for (const m of GCP_MODULES as readonly CheckModule<string, GcpContext, GcpSourceKey>[]) ev.runWith(m, ctx, inv.unreadable);
  const out = summarize(inv.accountId, ev.results, opts, GCP_CHECK_BY_ID);
  // How many findings Security Command Center reported, when it was read.
  return { ...out, securityCenter: { ...out.securityCenter, total: inv.securityCommandCenter?.length ?? null } };
}
