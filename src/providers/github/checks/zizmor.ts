// What zizmor finds in each repository's GitHub Actions workflows and composite
// actions, beside Keelson's own workflow checks (GAC-006, GAC-007): the audits
// that find a way in or a leak, judged with what Keelson knows of the repository
// and of each job. The checks are the shared ones (src/core/zizmor-checks.ts) with
// GitHub's IDs and documentation. zizmor reads the workflow files the SBOM already
// fetches (Contents), offline, and only what it concluded is kept.

import { defineChecks } from "./define.ts";
import { reportZizmor, zizmorCheckMeta, type ZizmorCheckIds, type ZizmorWording } from "../../../core/zizmor-checks.ts";
import { githubWorkflowInput } from "./workflows.ts";
import type { GithubSourceKey } from "../sources.ts";

const IDS = {
  env: "GAC-008",
  commands: "GAC-009",
  bots: "GAC-010",
  conditions: "GAC-011",
  cache: "GAC-012",
  artifacts: "GAC-013",
  registry: "GAC-014",
  unmasked: "GAC-015",
  typosquat: "GAC-016",
  archived: "GAC-017",
} as const satisfies ZizmorCheckIds<string>;
type Id = (typeof IDS)[keyof typeof IDS];

const ACTIONS = "https://docs.github.com/en/actions";
const WORDING: ZizmorWording = {
  name: "GitHub Actions",
  docs: {
    env: `${ACTIONS}/reference/workflows-and-actions/workflow-commands#setting-an-environment-variable`,
    commands: `${ACTIONS}/reference/workflows-and-actions/workflow-commands#environment-files`,
    bots: "https://docs.github.com/en/code-security/tutorials/secure-your-dependencies/automate-dependabot-with-actions",
    conditions: `${ACTIONS}/reference/workflows-and-actions/expressions#contains`,
    cache: `${ACTIONS}/reference/workflows-and-actions/dependency-caching`,
    artifacts: `${ACTIONS}/tutorials/store-and-share-data`,
    registry: `${ACTIONS}/reference/workflows-and-actions/workflow-syntax#jobsjob_idcontainercredentials`,
    unmasked: `${ACTIONS}/concepts/security/secrets`,
    typosquat: `${ACTIONS}/reference/security/secure-use#using-third-party-actions`,
    archived: `${ACTIONS}/reference/security/secure-use#using-third-party-actions`,
  },
  // What GAC-007 gives a public repository's job that holds something.
  top: "critical",
};

const META = zizmorCheckMeta<Id, GithubSourceKey>(IDS, ["manifests", "zizmor"], WORDING);

export default defineChecks(META, ({ inv }, report) => {
  if (inv.actions?.enabledRepos === "none") return;
  reportZizmor<Id>(IDS, githubWorkflowInput(inv), WORDING, report);
});
