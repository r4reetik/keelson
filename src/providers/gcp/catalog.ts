// The Google Cloud check catalog, built from the modules in checks/index.ts.

import { GCP_MODULES, type GcpCheckId } from "./checks/index.ts";
import type { CheckMeta } from "../../core/checks/define.ts";
import type { GcpSourceKey } from "./sources.ts";

export interface GcpCheckDef extends CheckMeta<GcpSourceKey> {
  id: GcpCheckId;
}

export const GCP_CHECKS: GcpCheckDef[] = GCP_MODULES.flatMap((m) =>
  Object.entries(m.meta).map(([id, meta]) => ({ id: id as GcpCheckId, ...(meta as CheckMeta<GcpSourceKey>) })),
);

export const GCP_CHECK_BY_ID: Record<string, GcpCheckDef> = Object.fromEntries(GCP_CHECKS.map((c) => [c.id, c]));
