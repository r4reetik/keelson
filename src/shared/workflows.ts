// What Keelson keeps of a repository's GitHub Actions (or Gitea Actions)
// workflows: not their text, only what the workflow checks conclude from it.
// Which events start each workflow, what each job's token may do, whether a job
// fetches a pull request's code and then runs something, which text an outsider
// writes reaches a script, which secrets a job names, where it runs and which
// cloud roles it signs in to. Read by src/core/workflows.ts, judged by
// src/core/workflow-checks.ts. Portable: no node: imports.

/** What a GITHUB_TOKEN scope may do. */
export type TokenLevel = "read" | "write" | "none";

/** A permissions block: one level for every scope ("read-all", "write-all", "{}"), or scope by scope. Null when there is none. */
export type WorkflowPermissions = { all: TokenLevel } | { scopes: Record<string, TokenLevel> } | null;

/** How a job gets code or files a pull request controls. */
export type UntrustedHow =
  /** actions/checkout of the pull request's head or merge commit. */
  | "checkout"
  /** actions/checkout of the fork itself. */
  | "fork"
  /** git fetch, gh pr checkout or the like in a script. */
  | "fetch"
  /** An artifact a pull request's run uploaded, downloaded in a workflow_run workflow. */
  | "artifact";

/** One place a job takes in a pull request's code, and the first step after it that runs something. */
export interface UntrustedCode {
  how: UntrustedHow;
  line: number;
  /** The step's name, its ID, or what it uses. */
  step: string;
  /** For actions/checkout: the action as written ("actions/checkout@v4"), and whether allow-unsafe-pr-checkout is on. */
  checkout?: { uses: string; unsafe: boolean };
  /** The first step after it that runs code; null when nothing does. */
  runs: { line: number; step: string } | null;
}

/** An expression an outsider writes, put straight into a script. */
export interface WorkflowInjection {
  line: number;
  step: string;
  /** The expression's context ("github.event.issue.title"). */
  expression: string;
  /** A `run:` script, or actions/github-script's `script`. */
  field: "run" | "script";
}

/** A cloud role a job signs in to through OIDC, as the workflow names it (literal values only). */
export interface WorkflowAssume {
  cloud: "aws" | "alibaba" | "gcp";
  /** An IAM or RAM role's ARN, or a Google service account's email. */
  id: string;
}

export interface WorkflowJob {
  id: string;
  line: number;
  name: string | null;
  /** Its own permissions block; null inherits the workflow's. */
  permissions: WorkflowPermissions;
  /** The environment it runs in, as written; null without one. */
  environment: string | null;
  /** runs-on's labels; null when an expression picks them. */
  runsOn: string[] | null;
  /** runs-on's runner group, when it names one. */
  group: string | null;
  /** Its `if:` lets in only the repository's own people, or only pull requests a maintainer labelled. */
  gate: "insiders" | "label" | null;
  /** The events its `if:` limits it to (github.event_name == …), or null when it doesn't. */
  onlyOn?: string[] | null;
  /** The events its `if:` leaves out (github.event_name != …). */
  notOn?: string[];
  /** The reusable workflow it calls: "./.github/workflows/x.yml", or "owner/repo/path@ref". */
  calls: string | null;
  /** What it passes to the reusable workflow it calls: every secret ("inherit"), or the names it passes. */
  passesSecrets: "inherit" | string[] | null;
  /** Secrets its steps and environment name, other than GITHUB_TOKEN ("*" for all of them, through toJSON(secrets)). */
  secrets: string[];
  untrusted: UntrustedCode[];
  injections: WorkflowInjection[];
  assumes: WorkflowAssume[];
}

export interface WorkflowFacts {
  /** The file, from the repository's root. */
  path: string;
  /** Its `name:`, or null (GitHub then names it by its path). */
  name: string | null;
  /** The events that start it. */
  on: string[];
  /** For workflow_run: the workflows it follows, by name. */
  after: string[];
  /** pull_request_target only for labels a maintainer adds (`types: [labeled]`). */
  labelOnly: boolean;
  permissions: WorkflowPermissions;
  jobs: WorkflowJob[];
  /** The file couldn't be read as YAML: nothing is concluded from it. */
  unreadable?: boolean;
}

/**
 * A job in a GitHub organization's workflows that someone outside the organization can start, that runs their code or
 * puts their text in a script, and that can ask GitHub for an OIDC token: published for the clouds' checks, which
 * compare the token's subjects with the roles that trust GitHub.
 */
export interface GithubOidcJob {
  /** "org/name", lowercase. */
  repo: string;
  workflow: string;
  job: string;
  line: number;
  /** The events outsiders cause that reach it. */
  events: string[];
  /** The subjects its tokens carry for those events, lowercase. */
  subjects: string[];
  /** It runs a pull request's code, or puts an outsider's text in a script. */
  how: "code" | "injection";
  public: boolean;
  /** Only a labelled pull request, or an environment that may need approval, reaches it. */
  gated: boolean;
  /** Cloud roles it names. */
  assumes: WorkflowAssume[];
}
