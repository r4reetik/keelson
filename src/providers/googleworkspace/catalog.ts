// The Google Workspace check catalog, built from the modules in checks/index.ts.

import { WORKSPACE_MODULES, type WorkspaceCheckId } from "./checks/index.ts";
import type { CheckMeta } from "../../core/checks/define.ts";
import type { WorkspaceSourceKey } from "./sources.ts";

export interface WorkspaceCheckDef extends CheckMeta<WorkspaceSourceKey> {
  id: WorkspaceCheckId;
}

export const WORKSPACE_CHECKS: WorkspaceCheckDef[] = WORKSPACE_MODULES.flatMap((m) =>
  Object.entries(m.meta).map(([id, meta]) => ({ id: id as WorkspaceCheckId, ...(meta as CheckMeta<WorkspaceSourceKey>) })),
);

export const WORKSPACE_CHECK_BY_ID: Record<string, WorkspaceCheckDef> = Object.fromEntries(WORKSPACE_CHECKS.map((c) => [c.id, c]));
