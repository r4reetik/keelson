// What each repository's GitHub Actions workflows let someone outside the
// organization do: run their pull request's code with the repository's secrets
// (GAC-006), or put their text into a script (GAC-007). The checks are the shared
// ones (src/core/workflow-checks.ts) with GitHub's IDs and what only GitHub has:
// the organization's default token, its runner groups, OIDC tokens, and
// actions/checkout's refusal of a fork's code in pull_request_target runs. Read
// from the workflow files the SBOM already fetches (Contents), never anything else.

import { active, dash, defineChecks } from "./define.ts";
import { oidcJobs, reportWorkflows, workflowCheckMeta, type WorkflowCheckIds, type WorkflowInput } from "../../../core/workflow-checks.ts";
import type { GithubSourceKey } from "../sources.ts";
import type { GithubInventory } from "../types.ts";
import type { GithubOidcJob, WorkflowJob } from "../../../shared/workflows.ts";

const IDS = { untrusted: "GAC-006", injection: "GAC-007" } as const satisfies WorkflowCheckIds<string>;
type Id = (typeof IDS)[keyof typeof IDS];

const WORDING = {
  name: "GitHub",
  docs: {
    untrusted: "https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_target",
    injection: "https://docs.github.com/en/actions/concepts/security/script-injections",
  },
  top: { untrusted: "critical", injection: "critical" },
} as const;

const META = workflowCheckMeta<Id, GithubSourceKey>(IDS, ["manifests"], WORDING);

/** Whether a job runs on one of the organization's own machines: the self-hosted label, or a runner group that holds self-hosted runners. */
function selfHosted(inv: GithubInventory, job: WorkflowJob): boolean {
  if (job.runsOn?.some((l) => l.toLowerCase() === "self-hosted")) return true;
  if (!job.group || !inv.runnerGroups || !inv.runners) return false;
  const group = inv.runnerGroups.find((g) => g.name.toLowerCase() === job.group!.toLowerCase());
  return !!group && inv.runners.some((r) => r.groupId === group.id);
}

/** The shared checks' view of a GitHub organization. */
export function githubWorkflowInput(inv: GithubInventory): WorkflowInput {
  const d = dash(inv);
  const def = inv.actions?.defaultWorkflowPermissions;
  return {
    dependencies: inv.dependencies,
    org: inv.login,
    repos: active(inv),
    dirs: [".github/workflows"],
    defaultToken: def === "write" || def === "read" ? def : null,
    permissions: true,
    checkoutGuard: true,
    selfHosted: (job) => selfHosted(inv, job),
    oidc: true,
    link: (r, path, line) => d.repo(r.name, `blob/${encodeURIComponent(r.defaultBranch)}/${path}#L${line}`),
  };
}

/** Jobs outsiders can start whose OIDC tokens a cloud role could trust; null when not every repository's workflows were read. */
export function githubOidcJobs(inv: GithubInventory): GithubOidcJob[] | null {
  const deps = inv.dependencies;
  if (!deps || inv.unreadable.includes("manifests")) return null;
  const read = new Map(deps.repos.map((d) => [d.repo, d]));
  // A repository whose workflows weren't read could hold the one job a role trusts.
  if (active(inv).some((r) => !r.empty && !read.get(r.name)?.workflows)) return null;
  return oidcJobs(githubWorkflowInput(inv));
}

export default defineChecks(META, ({ inv }, report) => {
  if (inv.actions?.enabledRepos === "none") return;
  reportWorkflows<Id>(IDS, githubWorkflowInput(inv), WORDING, report);
});
