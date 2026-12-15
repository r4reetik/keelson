// Every projector the writer runs, in one place: the eight modules' sets put together
// in a fixed order, so the writer, the projection test and the performance test all run the
// same list, and history's pure functions beside them.

import type { HistoryOps, ProjectorSet } from "./types.ts";
import { projectors as code } from "./code.ts";
import { projectors as core } from "./core.ts";
import { projectors as exposure } from "./exposure.ts";
import { projectors as findings } from "./findings.ts";
import { history } from "./history.ts";
import { projectors as images } from "./images.ts";
import { projectors as inventory } from "./inventory.ts";
import { projectors as network } from "./network.ts";
import { projectors as reference } from "./reference.ts";

/** The modules' sets in a fixed order: core, findings, reference, inventory, network, code, images, exposure. */
const SETS: readonly ProjectorSet[] = [core, findings, reference, inventory, network, code, images, exposure];

/** Every projector of every module. */
export const PROJECTORS: Required<ProjectorSet> = {
  account: SETS.flatMap((s) => s.account ?? []),
  unit: SETS.flatMap((s) => s.unit ?? []),
  entity: SETS.flatMap((s) => s.entity ?? []),
  global: SETS.flatMap((s) => s.global ?? []),
};

/** History's pure functions. */
export const HISTORY: HistoryOps = history;
