// What each repository's Gitea Actions workflows let someone outside the
// organization do: run their pull request's code with the repository's secrets
// (TEA-001), or put their text into a script (TEA-002). The checks are the shared
// ones (src/core/workflow-checks.ts) with Gitea's IDs and what Gitea Actions
// is: every runner is a machine the organization or the instance runs, there are
// no OIDC tokens, and a job's token is taken to write, since Keelson can't tell
// which permissions blocks an instance's version honours. Read from the workflow
// files the SBOM already fetches, never anything else.

import { active, defineChecks, dash } from "./define.ts";
import { reportWorkflows, workflowCheckMeta, type WorkflowCheckIds, type WorkflowInput } from "../../../core/workflow-checks.ts";
import type { GiteaSourceKey } from "../sources.ts";
import type { GiteaInventory } from "../types.ts";

const IDS = { untrusted: "TEA-001", injection: "TEA-002" } as const satisfies WorkflowCheckIds<string>;
type Id = (typeof IDS)[keyof typeof IDS];

const WORDING = {
  name: "Gitea Actions",
  docs: { untrusted: "https://docs.gitea.com/usage/actions/overview", injection: "https://docs.gitea.com/usage/actions/overview" },
  top: { untrusted: "high", injection: "high" },
} as const;

const META = workflowCheckMeta<Id, GiteaSourceKey>(IDS, ["manifests"], WORDING);

/** The shared checks' view of a Gitea organization. */
export function giteaWorkflowInput(inv: GiteaInventory): WorkflowInput {
  const d = dash(inv);
  return {
    dependencies: inv.dependencies,
    org: inv.login,
    repos: active(inv),
    // Gitea Actions reads .gitea/workflows, and .github/workflows only when the first holds none.
    dirs: [".gitea/workflows", ".github/workflows"],
    defaultToken: "write",
    permissions: false,
    checkoutGuard: false,
    // Gitea has no hosted runners: every runner is a machine of the organization's, or of the instance's.
    selfHosted: () => true,
    oidc: false,
    // "internal" repositories are open to everyone the instance lets sign in.
    public: (r) => r.visibility !== "private",
    link: (r, path, line) => d.repo(r.name, `src/branch/${encodeURIComponent(r.defaultBranch)}/${path}#L${line}`),
  };
}

export default defineChecks(META, ({ inv }, report) => {
  reportWorkflows<Id>(IDS, giteaWorkflowInput(inv), WORDING, report);
});
