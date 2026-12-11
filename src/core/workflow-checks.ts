// The checks on what a repository's workflows let someone outside it do, from
// the facts src/core/workflows.ts reads: a workflow that an outsider can start
// and that runs their pull request's code with the repository's secrets (a "pwn
// request"), and one that puts text an outsider writes straight into a script.
// Defined once here and given each platform's IDs and words (GitHub's GAC-,
// Gitea's TEA-), like the dependency checks (./dependency-checks.ts).
//
// One finding per workflow file, whatever the number of jobs: the file is what
// someone fixes, and its triage survives a change elsewhere in it. Each finding
// says, step by step, who can start it, which job and step takes in the outsider's
// code or text, what runs it, and what that job holds (secrets, a token that can
// write, OIDC tokens, a self-hosted machine).
//
// Every finding is "likely": it is a reading of the workflow's text. A job whose
// `if:` lets in only the repository's own people passes; one that waits for a
// maintainer's label, or runs in an environment that may need an approval, is one
// step lower.
//
// Where zizmor audited the same file (./zizmor.ts) and reports what one of these
// checks found (its dangerous-triggers and unsafe-checkout for the first, its
// template-injection for the second), the finding says so; those audits are never
// findings of their own. zizmor's other audits are judged in ./zizmor-checks.ts,
// with what these checks read of each job.

import type { CheckMeta, EvalInput } from "./checks/define.ts";
import type { Evidence, Severity } from "./types.ts";
import type { EvidenceStep } from "../shared/api.ts";
import type { GithubOidcJob, WorkflowFacts, WorkflowJob, WorkflowPermissions } from "../shared/workflows.ts";
import type { AlsoReported } from "../shared/detectors.ts";
import { ZIZMOR_CONFIRMS, type ZizmorAudit, type ZizmorScan } from "../shared/zizmor.ts";
import type { DependencyInventory } from "./sbom/index.ts";
import { FORK_EVENTS, OUTSIDE_EVENTS, untrustedEvents } from "./workflows.ts";

/** The two checks: a platform gives each one its own ID. */
export interface WorkflowCheckIds<I extends string> {
  /** A workflow an outsider starts runs their code with the repository's secrets or token. */
  untrusted: I;
  /** A workflow puts text an outsider writes into a script. */
  injection: I;
}

/** What differs from one platform to the next. */
export interface WorkflowWording {
  /** "GitHub Actions", "Gitea Actions". */
  name: string;
  docs: { untrusted: string; injection: string };
  /** The severity for a public repository, where anyone can start the workflow, and the job holds something worth taking. */
  top: { untrusted: Severity; injection: Severity };
}

/** One repository as the checks need it. */
export interface WorkflowTarget {
  name: string;
  /** "public", "private" or "internal" (GitHub), "limited" (a Gitea organization only signed-in users see). */
  visibility: string;
  defaultBranch: string;
}

export interface WorkflowInput {
  dependencies: DependencyInventory | null;
  /** The organization's name, for the subjects of OIDC tokens. */
  org: string;
  repos: WorkflowTarget[];
  /** Folders the platform reads workflows from, in its order: the first that holds any workflow is the one it runs. */
  dirs: string[];
  /** What a job's token may do when no permissions block says: "read", "write", or null when that isn't known. */
  defaultToken: "read" | "write" | null;
  /** Whether the platform honours `permissions:` blocks; when it doesn't, every job gets the default token. */
  permissions: boolean;
  /**
   * GitHub's actions/checkout, from 2026, refuses a fork's pull request code in pull_request_target and workflow_run
   * runs unless `allow-unsafe-pr-checkout` is set: true where that is known to hold.
   */
  checkoutGuard: boolean;
  /** Whether a job runs on a machine of the organization's own (a self-hosted runner). */
  selfHosted(job: WorkflowJob): boolean;
  /** Whether jobs can ask for OIDC tokens to sign in to clouds (GitHub's id-token permission). */
  oidc: boolean;
  /** Whether anyone the platform lets in, not only people given access, can start the repository's runs; GitHub's public repositories by default. */
  public?(r: WorkflowTarget): boolean;
  /** A link to a line of a workflow file on the platform. */
  link(r: WorkflowTarget, path: string, line: number): string;
}

const LOWER: Record<Severity, Severity> = { critical: "high", high: "medium", medium: "low", low: "low", info: "info" };
export const lower = (s: Severity, n: number) => {
  let out = s;
  for (let k = 0; k < n; k++) out = LOWER[out];
  return out;
};
const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
export const worst = (a: Severity, b: Severity) => (RANK[a] >= RANK[b] ? a : b);

/** Who can start a run, in words. */
const WHO: Record<string, string> = {
  pull_request_target: "anyone who opens a pull request",
  issue_comment: "anyone who comments on an issue or pull request",
  issues: "anyone who opens or edits an issue",
  discussion: "anyone who starts a discussion",
  discussion_comment: "anyone who comments on a discussion",
  workflow_run: "a run of another workflow that a pull request can start",
  gollum: "anyone who edits the wiki",
};
const HOW: Record<string, string> = {
  checkout: "checks out the pull request's code",
  fork: "checks out the fork itself",
  fetch: "fetches the pull request's code in a script",
  artifact: "downloads an artifact a pull request's run made",
};

/** The checks' metadata under a platform's IDs. */
export function workflowCheckMeta<I extends string, S extends string>(ids: WorkflowCheckIds<I>, requires: S[], w: WorkflowWording): Record<I, CheckMeta<S>> {
  return {
    [ids.untrusted]: {
      category: "Deployments",
      severity: w.top.untrusted,
      docs: w.docs.untrusted,
      requires,
      title: "Workflow runs a pull request's code with the repository's secrets",
      why: `The workflow starts on an event someone without write access can cause (pull_request_target, a comment, an issue, or a run that a pull request started), so it runs with the repository's secrets and a token that may write. It then checks out or downloads the pull request's code and runs something in it: a build, tests, an install, or one of its scripts. Whoever opens the pull request decides what that code does, and it runs with everything the job holds. ${w.name} runs workflows from forks on the pull_request event without secrets for this reason.`,
      fix: "1. Run untrusted code on the pull_request event, which gives a fork's code no secrets and a read-only token, and do the privileged part in a separate workflow that only reads the first one's results as data. 2. If a job must take in the pull request's code, never run it: check it out into a folder of its own and only read files from there. 3. Otherwise let the job run only for people with write access, with an `if:` on the author's association, or after a maintainer adds a label, and give it only the permissions and secrets it needs.",
    },
    [ids.injection]: {
      category: "Deployments",
      severity: w.top.injection,
      docs: w.docs.injection,
      requires,
      title: "Workflow puts text anyone can write into a script",
      why: `A \${{ }} expression in a run script, or in a github-script step's script, is replaced with its value before the script runs. The value here is text an outsider writes, such as an issue's title, a comment, or a pull request's branch name, so a title like \`"; curl … | sh #\` becomes a command that runs with the job's secrets and token.`,
      fix: `Pass the value through an environment variable and use it as one in the script: set env: TITLE: \${{ github.event.issue.title }} on the step, then write "$TITLE" (or process.env.TITLE in github-script), never \${{ … }} inside the script itself.`,
    },
  } as Record<I, CheckMeta<S>>;
}

/** Where a job's run comes from: the workflow's own events, or a workflow in the same repository that calls it. */
interface Context {
  events: string[];
  labelOnly: boolean;
  gate: WorkflowJob["gate"];
  /** The caller's permissions, which the called workflow's jobs can't exceed; null for the workflow's own events. */
  cap: WorkflowPermissions;
  /** Secrets the caller passes: every one, or these names. */
  secrets: "all" | string[];
  /** "ci.yml (job build)", for a called workflow. */
  via: string | null;
  /** The caller job's environment, which its called jobs run in when they name none. */
  environment: string | null;
}

/** What a job holds while it runs. */
interface Holds {
  secrets: string[];
  /** Null when the default token's permissions aren't known. */
  write: boolean | null;
  idToken: boolean;
  selfHosted: boolean;
  environment: string | null;
}

/** What one job does that the checks report. */
export interface JobJudgement {
  repo: WorkflowTarget;
  workflow: WorkflowFacts;
  job: WorkflowJob;
  context: Context;
  /** Events someone outside the repository can cause that reach this job, after its `if:`. */
  events: string[];
  holds: Holds;
  /** The job waits for a maintainer's label, or runs in an environment that may need approval. */
  gated: "label" | "environment" | null;
  /** Ways the job takes in a pull request's code and runs it, with whether checkout's own protection stops it (null: can't tell). */
  untrusted: { u: WorkflowJob["untrusted"][number]; guarded: boolean | null }[];
  /** Outsiders' text in its scripts, for the events whose payload carries it. */
  injections: { i: WorkflowJob["injections"][number]; events: string[] }[];
}

const write = (p: WorkflowPermissions): { write: boolean; idToken: boolean } | null => {
  if (!p) return null;
  if ("all" in p) return { write: p.all === "write", idToken: p.all === "write" };
  return { write: Object.entries(p.scopes).some(([k, v]) => v === "write" && k !== "id-token"), idToken: p.scopes["id-token"] === "write" };
};

function holdsOf(input: WorkflowInput, wf: WorkflowFacts, job: WorkflowJob, c: Context): Holds {
  const fallback = { write: input.defaultToken == null ? null : input.defaultToken === "write", idToken: false };
  let token: { write: boolean | null; idToken: boolean } = fallback;
  if (input.permissions) {
    const own = write(job.permissions ?? wf.permissions);
    const cap = write(c.cap);
    token = own && cap ? { write: own.write && cap.write, idToken: own.idToken && cap.idToken } : (own ?? cap ?? fallback);
  }
  const secrets = c.secrets === "all" ? job.secrets : job.secrets.filter((s) => s === "*" || (c.secrets as string[]).includes(s));
  return { secrets, ...token, idToken: input.oidc && token.idToken, selfHosted: input.selfHosted(job), environment: job.environment ?? c.environment };
}

/** actions/checkout tags that get GitHub's protection: a moving major tag from v2 on, or a branch. Null: a SHA or an exact version, which can't be told. */
function guardedTag(uses: string): boolean | null {
  const ref = uses.split("@")[1] ?? "";
  const major = /^v(\d+)$/.exec(ref);
  if (major) return Number(major[1]) >= 2;
  if (ref === "main" || ref === "master") return true;
  return null;
}

/** The folder the platform runs workflows from: the first of its folders that holds any of these files. */
export const runDir = (input: WorkflowInput, paths: string[]): string | null => input.dirs.find((dir) => paths.some((p) => p.startsWith(`${dir}/`))) ?? null;

/** The workflows the platform runs: the first of its folders that holds any. */
function effective(input: WorkflowInput, all: WorkflowFacts[]): WorkflowFacts[] {
  const dir = runDir(
    input,
    all.map((w) => w.path),
  );
  return dir ? all.filter((w) => w.path.startsWith(`${dir}/`) && !w.unreadable) : [];
}

/** A workflow's own events an outsider can cause: workflow_run only when a workflow it follows can be started by one. */
function outsideEvents(wf: WorkflowFacts, all: WorkflowFacts[]): string[] {
  return wf.on.filter((e) => {
    if (!(OUTSIDE_EVENTS as readonly string[]).includes(e)) return false;
    if (e !== "workflow_run") return true;
    if (!wf.after.length) return true;
    return wf.after.some((name) => {
      const followed = all.filter(
        (w) =>
          (w.name ??
            w.path
              .split("/")
              .pop()!
              .replace(/\.ya?ml$/, "")) === name,
      );
      // A workflow Keelson can't find by that name might be one a pull request starts.
      return !followed.length || followed.some((w) => w.on.some((x) => (FORK_EVENTS as readonly string[]).includes(x) || x === "pull_request_target"));
    });
  });
}

/** Events a job's `if:` lets through. */
const reached = (job: WorkflowJob, events: string[]) => events.filter((e) => (!job.onlyOn || job.onlyOn.includes(e)) && !(job.notOn ?? []).includes(e));

/** Each job of the repository's workflows that an outsider can start, with what it does and holds. */
export function judgeRepo(input: WorkflowInput, repo: WorkflowTarget, all: WorkflowFacts[]): JobJudgement[] {
  const wfs = effective(input, all);
  const contexts = new Map<string, Context[]>();
  const add = (path: string, c: Context) => contexts.set(path, [...(contexts.get(path) ?? []), c]);
  for (const wf of wfs) {
    const events = outsideEvents(wf, wfs);
    if (!events.length) continue;
    add(wf.path, { events, labelOnly: wf.labelOnly, gate: null, cap: null, secrets: "all", via: null, environment: null });
    // A reusable workflow in the same repository runs as part of the job that calls it.
    for (const job of wf.jobs) {
      const target = job.calls?.startsWith("./") ? job.calls.slice(2).split("@")[0] : null;
      const callEvents = reached(job, events);
      if (!target || !callEvents.length || target === wf.path) continue;
      add(target, {
        events: callEvents,
        labelOnly: wf.labelOnly,
        gate: job.gate,
        cap: job.permissions ?? wf.permissions,
        secrets: job.passesSecrets === "inherit" ? "all" : (job.passesSecrets ?? []),
        via: `${wf.path} (job ${job.id})`,
        environment: job.environment,
      });
    }
  }

  const out: JobJudgement[] = [];
  for (const wf of wfs) {
    for (const c of contexts.get(wf.path) ?? []) {
      for (const job of wf.jobs) {
        if (job.calls) continue;
        const events = reached(job, c.events);
        if (!events.length || job.gate === "insiders" || c.gate === "insiders") continue;
        const holds = holdsOf(input, wf, job, c);
        const labelled = job.gate === "label" || c.gate === "label" || (c.labelOnly && events.every((e) => e === "pull_request_target"));
        const gated = labelled ? "label" : holds.environment ? "environment" : null;
        // GitHub's checkout protection covers only these two events.
        const guardable = input.checkoutGuard && events.every((e) => e === "pull_request_target" || e === "workflow_run");
        const untrusted = job.untrusted
          .filter((u) => u.runs)
          .map((u) => ({
            u,
            guarded: guardable && u.checkout && (u.how === "checkout" || u.how === "fork") && !u.checkout.unsafe ? guardedTag(u.checkout.uses) : false,
          }))
          .filter((x) => x.guarded !== true);
        const injections = job.injections.flatMap((i) => {
          const evs = untrustedEvents(i.expression).filter((e) => events.includes(e));
          return evs.length ? [{ i, events: evs }] : [];
        });
        out.push({ repo, workflow: wf, job, context: c, events, holds, gated, untrusted, injections });
      }
    }
  }
  return out;
}

const strong = (h: Holds) => h.secrets.length > 0 || h.write !== false || h.idToken || h.selfHosted || !!h.environment;

export function holdsText(h: Holds): string {
  const parts = [
    h.secrets.includes("*") ? "every secret" : h.secrets.length ? `secret${h.secrets.length === 1 ? "" : "s"} ${h.secrets.join(", ")}` : null,
    h.write == null ? "a token that may write (the organization's default couldn't be read)" : h.write ? "a token that can write" : null,
    h.idToken ? "OIDC tokens it can trade for cloud access" : null,
    h.selfHosted ? "a self-hosted runner" : null,
    h.environment ? `the ${h.environment} environment's secrets` : null,
  ].filter(Boolean);
  return parts.length ? parts.join(", ") : "nothing beyond a read-only token";
}

export const isPublic = (input: WorkflowInput, r: WorkflowTarget) => (input.public ? input.public(r) : r.visibility === "public");

/** How serious one job's problem is: by who can start it, what the job holds, and what stands in the way. */
export function rate(input: WorkflowInput, top: Severity, j: JobJudgement, kind: "untrusted" | "injection", artifact: boolean): Severity {
  const open = isPublic(input, j.repo);
  let s: Severity;
  if (strong(j.holds)) s = open ? top : lower(top, 1);
  else if (kind === "untrusted") s = open && j.events.includes("workflow_run") ? "medium" : "low";
  else s = open ? "medium" : "low";
  return lower(s, (j.gated ? 1 : 0) + (artifact ? 1 : 0));
}

export function chainOf(j: JobJudgement, lines: EvidenceStep[]): EvidenceStep[] {
  return [
    { label: "Workflow", value: j.workflow.name ? `${j.workflow.name} (${j.workflow.path})` : j.workflow.path },
    ...(j.context.via ? [{ label: "Called by", value: j.context.via }] : []),
    { label: "Started by", value: j.events.map((e) => `${e}: ${WHO[e] ?? e}`).join("; ") },
    { label: "Job", value: `${j.job.name ? `${j.job.name} (${j.job.id})` : j.job.id}, line ${j.job.line}` },
    ...lines,
    { label: "Holds", value: holdsText(j.holds) },
    ...(j.gated === "label" ? [{ label: "Waits for", value: "a maintainer to add a label to the pull request" }] : []),
    ...(j.gated === "environment" ? [{ label: "Waits for", value: `the ${j.holds.environment} environment's protection rules, if it has any` }] : []),
  ];
}

/** Reports the workflow checks for one organization's repositories under a platform's IDs. */
export function reportWorkflows<I extends string>(
  ids: WorkflowCheckIds<I>,
  input: WorkflowInput,
  w: WorkflowWording,
  report: (id: I, e: EvalInput) => void,
): void {
  const deps = input.dependencies;
  if (!deps) return;
  const repos = new Map(input.repos.map((r) => [r.name, r]));
  for (const rd of deps.repos) {
    const r = repos.get(rd.repo);
    if (!r || !rd.workflows) continue;
    const jobs = judgeRepo(input, r, rd.workflows);
    const byWorkflow = new Map<string, JobJudgement[]>();
    for (const j of jobs) byWorkflow.set(j.workflow.path, [...(byWorkflow.get(j.workflow.path) ?? []), j]);
    for (const [path, list] of byWorkflow) {
      const resource = `${r.name}/${path}`;
      untrustedFinding(ids.untrusted, w, input, r, path, resource, list, zizmorAlso(rd.zizmor, path, ZIZMOR_CONFIRMS.untrusted), report);
      injectionFinding(ids.injection, w, input, r, path, resource, list, zizmorAlso(rd.zizmor, path, ZIZMOR_CONFIRMS.injection), report);
    }
  }
}

/**
 * zizmor's audits that say about this workflow file what the check says, for its finding to show ("zizmor reports this
 * too"). One zizmor rates informational is about something an outsider doesn't control, and confirms nothing.
 */
function zizmorAlso(scan: ZizmorScan | undefined, path: string, audits: readonly ZizmorAudit[]): AlsoReported[] {
  if (!scan) return [];
  const said = new Set(
    scan.findings.filter((f) => f.path === path && audits.includes(f.audit) && f.severity !== "info" && f.severity !== "unknown").map((f) => f.audit),
  );
  return [...said].sort().map((what) => ({ by: "zizmor" as const, what }));
}

function untrustedFinding<I extends string>(
  id: I,
  w: WorkflowWording,
  input: WorkflowInput,
  r: WorkflowTarget,
  path: string,
  resource: string,
  list: JobJudgement[],
  also: AlsoReported[],
  report: (id: I, e: EvalInput) => void,
): void {
  const bad = list.filter((j) => j.untrusted.length);
  if (!bad.length) {
    report(id, { zone: r.name, resource, pass: true, link: input.link(r, path, 1) });
    return;
  }
  let severity: Severity = "info";
  const chain: EvidenceStep[] = [];
  const notes = new Set<string>();
  for (const j of bad) {
    for (const { u, guarded } of j.untrusted) {
      severity = worst(severity, rate(input, w.top.untrusted, j, "untrusted", u.how === "artifact"));
      const via = u.checkout ? ` with ${u.checkout.uses}${u.checkout.unsafe ? " and allow-unsafe-pr-checkout: true" : ""}` : "";
      chain.push(
        ...chainOf(j, [
          { label: "Takes in", value: `${HOW[u.how]}${via}: step "${u.step}", line ${u.line}` },
          { label: "Then runs", value: `step "${u.runs!.step}", line ${u.runs!.line}` },
        ]),
      );
      if (guarded === null)
        notes.add(
          `${u.checkout?.uses} is pinned to a commit or an exact version: actions/checkout refuses a fork's code here from 2026 unless allow-unsafe-pr-checkout is set, and Keelson can't tell whether this version does.`,
        );
      if (u.how === "artifact")
        notes.add("An artifact's files are only as dangerous as what the job does with them: check whether the steps after the download run or source them.");
    }
    if (j.events.includes("pull_request_target") && isPublic(input, r) && input.checkoutGuard)
      notes.add(
        "From December 2026 GitHub blocks pull_request_target in public repositories unless an Actions event policy allows it. Keelson can't read those policies: if this workflow no longer runs, remove it or the trigger.",
      );
  }
  const first = bad[0];
  const u = first.untrusted[0].u;
  report(id, {
    zone: r.name,
    resource,
    pass: false,
    severity,
    confidence: "likely",
    detail: `${first.events.join(", ")} ${HOW[u.how]} and runs it in job ${first.job.id}, holding ${holdsText(first.holds)}${bad.length > 1 ? ` (and ${bad.length - 1} other job${bad.length === 2 ? "" : "s"})` : ""}`,
    evidence: { chain: [...chain, ...[...notes].map((value) => ({ label: "Note", value }))] } satisfies Evidence,
    link: input.link(r, path, u.line),
    alsoReported: also,
  });
}

function injectionFinding<I extends string>(
  id: I,
  w: WorkflowWording,
  input: WorkflowInput,
  r: WorkflowTarget,
  path: string,
  resource: string,
  list: JobJudgement[],
  also: AlsoReported[],
  report: (id: I, e: EvalInput) => void,
): void {
  const bad = list.filter((j) => j.injections.length);
  if (!bad.length) {
    report(id, { zone: r.name, resource, pass: true, link: input.link(r, path, 1) });
    return;
  }
  let severity: Severity = "info";
  const chain: EvidenceStep[] = [];
  for (const j of bad) {
    severity = worst(severity, rate(input, w.top.injection, j, "injection", false));
    chain.push(
      ...chainOf(
        { ...j, events: [...new Set(j.injections.flatMap((x) => x.events))] },
        j.injections.map(({ i }) => ({
          label: "Writes into",
          value: `${i.field === "run" ? "the run script" : "the script"} of step "${i.step}": \${{ ${i.expression} }}, line ${i.line}`,
        })),
      ),
    );
  }
  const first = bad[0].injections[0].i;
  const n = bad.reduce((k, j) => k + j.injections.length, 0);
  report(id, {
    zone: r.name,
    resource,
    pass: false,
    severity,
    confidence: "likely",
    detail: `\${{ ${first.expression} }} goes straight into step "${first.step}" of job ${bad[0].job.id}${n > 1 ? ` (and ${n - 1} other place${n === 2 ? "" : "s"})` : ""}, holding ${holdsText(bad[0].holds)}`,
    evidence: { chain },
    link: input.link(r, path, first.line),
    alsoReported: also,
  });
}

/**
 * Jobs whose OIDC tokens someone outside the organization can use, for the clouds' checks: GitHub's token subject is
 * "repo:<org>/<repo>:environment:<name>" in an environment, "…:pull_request" for a pull request's event (taken to hold for
 * pull_request_target too), and "…:ref:refs/heads/<default branch>" for the others, which run on the default branch.
 */
export function oidcJobs(input: WorkflowInput): GithubOidcJob[] {
  if (!input.dependencies || !input.oidc) return [];
  const repos = new Map(input.repos.map((r) => [r.name, r]));
  const out: GithubOidcJob[] = [];
  for (const rd of input.dependencies.repos) {
    const r = repos.get(rd.repo);
    if (!r || !rd.workflows) continue;
    for (const j of judgeRepo(input, r, rd.workflows)) {
      if (!j.holds.idToken || (!j.untrusted.length && !j.injections.length)) continue;
      const events = j.untrusted.length ? j.events : [...new Set(j.injections.flatMap((x) => x.events))];
      const base = `repo:${input.org}/${r.name}`.toLowerCase();
      const env = j.holds.environment && !j.holds.environment.includes("${{") ? j.holds.environment : null;
      const subjects = [
        ...new Set(
          events.map((e) =>
            env
              ? `${base}:environment:${env.toLowerCase()}`
              : e === "pull_request_target"
                ? `${base}:pull_request`
                : `${base}:ref:refs/heads/${r.defaultBranch.toLowerCase()}`,
          ),
        ),
      ];
      out.push({
        repo: `${input.org}/${r.name}`.toLowerCase(),
        workflow: j.workflow.path,
        job: j.job.id,
        line: j.job.line,
        events,
        subjects,
        how: j.untrusted.length ? "code" : "injection",
        public: isPublic(input, r),
        gated: !!j.gated,
        assumes: j.job.assumes,
      });
    }
  }
  return out;
}

/** Jobs outsiders can start, on the pull_request events of a fork or the events above, that ask for a self-hosted runner. */
export function selfHostedOutsideJobs(input: WorkflowInput, all: WorkflowFacts[]): { path: string; job: string; line: number; events: string[] }[] {
  const out: { path: string; job: string; line: number; events: string[] }[] = [];
  for (const wf of effective(input, all)) {
    const events = [...wf.on.filter((e) => (FORK_EVENTS as readonly string[]).includes(e)), ...outsideEvents(wf, all)];
    if (!events.length) continue;
    for (const job of wf.jobs) {
      const evs = reached(job, events);
      if (evs.length && job.gate !== "insiders" && input.selfHosted(job)) out.push({ path: wf.path, job: job.id, line: job.line, events: evs });
    }
  }
  return out;
}
