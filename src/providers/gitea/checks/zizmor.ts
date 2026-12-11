// What zizmor finds in each repository's Gitea Actions workflows and composite
// actions, beside Keelson's own workflow checks (TEA-001, TEA-002). The checks are
// the shared ones (src/core/zizmor-checks.ts) with Gitea's IDs: Gitea Actions runs
// GitHub Actions' workflow format, from .gitea/workflows when it holds any workflow
// and .github/workflows only otherwise, so only that folder's workflows are
// judged. The check on conditions that trust a bot by github.actor is left out:
// the bots it is about (Dependabot, GitHub Apps that act on others' pull requests)
// are GitHub's.

import { defineChecks } from "./define.ts";
import { reportZizmor, zizmorCheckMeta, type ZizmorCheckIds, type ZizmorWording } from "../../../core/zizmor-checks.ts";
import { giteaWorkflowInput } from "./workflows.ts";
import type { GiteaSourceKey } from "../sources.ts";

const IDS = {
  env: "TEA-003",
  commands: "TEA-004",
  conditions: "TEA-005",
  cache: "TEA-006",
  artifacts: "TEA-007",
  registry: "TEA-008",
  unmasked: "TEA-009",
  typosquat: "TEA-010",
  archived: "TEA-011",
} as const satisfies ZizmorCheckIds<string>;
type Id = (typeof IDS)[keyof typeof IDS];

const OVERVIEW = "https://docs.gitea.com/usage/actions/overview";
const WORDING: ZizmorWording = {
  name: "Gitea Actions",
  docs: {
    env: OVERVIEW,
    commands: OVERVIEW,
    conditions: OVERVIEW,
    cache: OVERVIEW,
    artifacts: OVERVIEW,
    registry: OVERVIEW,
    unmasked: "https://docs.gitea.com/usage/actions/secrets",
    typosquat: OVERVIEW,
    archived: OVERVIEW,
  },
  // What TEA-002 gives a job in a repository that isn't private.
  top: "high",
};

const META = zizmorCheckMeta<Id, GiteaSourceKey>(IDS, ["manifests", "zizmor"], WORDING);

export default defineChecks(META, ({ inv }, report) => {
  reportZizmor<Id>(IDS, giteaWorkflowInput(inv), WORDING, report);
});
