// The checks made from zizmor's audit of a repository's workflows and composite
// actions (./zizmor.ts): the audits that find a way in or a leak, and none that
// judge style. Defined once here and given each platform's IDs and words
// (GitHub's GAC-, Gitea's TEA-), like the workflow checks beside them
// (./workflow-checks.ts).
//
// zizmor says what a file's text does; it doesn't know the repository. So each
// audit is judged with what Keelson knows: whether the repository is public, and,
// for the audits that matter only when someone outside can start the job, what
// the workflow checks read of that job (who starts it, what it holds, what stands
// in the way). A job whose `if:` lets in only the repository's own people passes,
// as it does there.
//
// One finding per file and check, whatever the number of lines: the file is what
// someone fixes. Every finding is "likely": zizmor reads text, as Keelson's own
// checks do. A severity is never above zizmor's own, except where Keelson adds
// what zizmor can't see (a password in a public repository's file). What zizmor
// rates informational, or reports with low confidence, is not a finding, with
// three exceptions that Keelson narrows itself: writes to GITHUB_ENV (zizmor can't
// tell where the value comes from; Keelson reports them only in jobs an outsider
// can start, one step under a script injection), look-alike action names (zizmor
// is only sure with GitHub's API, which it is never given), and a release that
// restores a cache (reported only when the workflow checks find a job in the same
// repository where an outsider runs code).
//
// Three of zizmor's audits aren't here at all: dangerous-triggers,
// unsafe-checkout and template-injection say what the workflow checks say, and
// are shown on those findings (src/shared/zizmor.ts, ZIZMOR_CONFIRMS).

import type { CheckMeta, EvalInput } from "./checks/define.ts";
import type { Category } from "./categories.ts";
import type { Evidence, Severity } from "./types.ts";
import type { EvidenceStep } from "../shared/api.ts";
import type { WorkflowFacts, WorkflowJob } from "../shared/workflows.ts";
import { ACTION_FILE, type ZizmorAudit, type ZizmorFinding, type ZizmorScan } from "../shared/zizmor.ts";
import { WORKFLOW_FILE } from "./sbom/manifests.ts";
import { OUTSIDE_EVENTS } from "./workflows.ts";
import {
  chainOf,
  holdsText,
  isPublic,
  judgeRepo,
  lower,
  rate,
  runDir,
  worst,
  type JobJudgement,
  type WorkflowInput,
  type WorkflowTarget,
} from "./workflow-checks.ts";

/** The checks: a platform gives each one its own ID, and leaves out one that doesn't apply to it. */
export interface ZizmorCheckIds<I extends string> {
  /** A job an outsider can start writes to GITHUB_ENV or GITHUB_PATH. */
  env: I;
  /** The retired set-env and add-path commands are turned back on. */
  commands: I;
  /** A condition trusts a bot by github.actor. GitHub only: Gitea has no bots that act on others' pull requests. */
  bots?: I;
  /** A condition is always true, or matches more than the values it lists. */
  conditions: I;
  /** A cache an outsider can fill is saved, or restored while publishing. */
  cache: I;
  /** An uploaded artifact can hold the token actions/checkout saved. */
  artifacts: I;
  /** A container registry password is written in the workflow. */
  registry: I;
  /** One field of a JSON secret is used, which logs don't mask. */
  unmasked: I;
  /** An action's name is one slip from a well-known one. */
  typosquat: I;
  /** An action comes from an archived repository. */
  archived: I;
}
type Key = keyof ZizmorCheckIds<string>;

/** What differs from one platform to the next. */
export interface ZizmorWording {
  /** "GitHub Actions", "Gitea Actions". */
  name: string;
  /** The platform's documentation for each check; a platform without a page for one leaves it out. */
  docs: Partial<Record<Key, string>>;
  /** What the platform's script injection check gives a public repository's job that holds something: writes to GITHUB_ENV are one step under it. */
  top: Severity;
}

interface Definition {
  audits: ZizmorAudit[];
  category: Category;
  /** The severity of a finding with nothing to lower it, and the weight of a pass. */
  severity: Severity;
  /** Whether zizmor runs these audits on composite actions too; a check that can't fire there doesn't pass there. */
  actions: boolean;
  title: string;
  why: (w: ZizmorWording) => string;
  fix: string;
}

const DEFS: Record<Key, Definition> = {
  env: {
    audits: ["github-env"],
    category: "Deployments",
    severity: "high",
    actions: false,
    title: "Workflow that outsiders can start writes to GITHUB_ENV or GITHUB_PATH",
    why: (w) =>
      `A line written to the GITHUB_ENV file sets an environment variable for every later step of the job, and one written to GITHUB_PATH puts a folder first on its PATH. This job starts on an event someone without write access can cause, so a value they influence (a branch name, a file of their pull request, an artifact, a field of the event) can set a variable such as LD_PRELOAD, NODE_OPTIONS or BASH_ENV, and the next step then runs their code with what the job holds. zizmor, which found the write, can't tell where the value comes from, and ${w.name} doesn't either: check what is written.`,
    fix: `1. Pass values between steps as step outputs (write to GITHUB_OUTPUT, read \${{ steps.<id>.outputs.<name> }}), which can't change how later steps run. 2. If a variable must be set, write only a value the workflow makes itself, never one taken from the event, the pull request's files or a downloaded artifact. 3. Or let the job run only for people with write access.`,
  },
  commands: {
    audits: ["insecure-commands"],
    category: "Deployments",
    severity: "high",
    actions: true,
    title: "Workflow turns the retired set-env and add-path commands back on",
    why: () =>
      "ACTIONS_ALLOW_UNSECURE_COMMANDS lets anything a step prints set environment variables or the PATH for the steps after it (::set-env and ::add-path). Those commands were retired in 2020 because a step that prints text someone else controls, such as an issue's title, a commit message or a test's output, could then run code in the job, with its secrets and token.",
    fix: "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS, and where a step still prints ::set-env or ::add-path, write to the GITHUB_ENV and GITHUB_PATH files instead.",
  },
  bots: {
    audits: ["bot-conditions"],
    category: "Deployments",
    severity: "high",
    actions: false,
    title: "Workflow trusts a bot by github.actor, which someone else can be",
    why: () =>
      "A condition such as github.actor == 'dependabot[bot]' is meant to let a job run only for the bot's own pull requests, usually to approve or merge them. github.actor is whoever caused the latest event, not who wrote the pull request: someone can open a pull request from a fork and then have the bot act on it (asking Dependabot to recreate or rebase it), and the job runs on their code as if it were the bot's. It is reported where the workflow starts on an event that runs with the repository's secrets and token for someone without write access (pull_request_target, workflow_run, a comment); on pull_request alone a fork's run holds nothing worth the trick.",
    fix: "Check who opened the pull request instead of who caused the event: github.event.pull_request.user.login == 'dependabot[bot]'.",
  },
  conditions: {
    audits: ["unsound-contains", "unsound-condition"],
    category: "Deployments",
    severity: "medium",
    actions: true,
    title: "Workflow condition is always true, or matches more than it lists",
    why: () =>
      `Two mistakes make an \`if:\` let through what it was written to stop. A condition written as a block of text with \${{ }} inside it is a string that isn't empty, so it is always true. And contains('refs/heads/main refs/heads/release', github.ref) searches inside one string, so a branch whose name is any part of it passes too, and whoever names a branch chooses that. The step or job behind the condition (a deploy, a publish, a merge) then runs when it shouldn't.`,
    fix: `Write the condition on one line, without a block scalar around \${{ }}, and compare against a list rather than a string: contains(fromJSON('["refs/heads/main", "refs/heads/release"]'), github.ref).`,
  },
  cache: {
    audits: ["cache-poisoning"],
    category: "Supply chain",
    severity: "high",
    actions: false,
    title: "Workflow's build cache can be filled by someone outside",
    why: (w) =>
      `${w.name} caches saved on the default branch are restored by every workflow of the repository. A job that someone without write access can start and that saves a cache lets them put files of their choosing into it, and a workflow that builds and publishes a release then restores those files and ships them.`,
    fix: "1. Don't save a cache in jobs that pull requests, comments or issues from outside can start. 2. Don't restore one in workflows that publish: turn the setup action's cache off there (package-manager-cache: false, or cache: false), or use actions/cache/restore with lookup-only.",
  },
  artifacts: {
    audits: ["artipacked"],
    category: "Secrets",
    severity: "high",
    actions: true,
    title: "Workflow uploads an artifact that can hold the checkout's token",
    why: () =>
      "actions/checkout saves the job's token in the repository's .git/config unless persist-credentials is false. A later step uploads a folder that includes .git as an artifact, and whoever can download the run's artifacts (anyone, for a public repository) can read the token and use it while the run is still going.",
    fix: "Set persist-credentials: false on actions/checkout, and upload only the files the artifact is for, not the whole workspace.",
  },
  registry: {
    audits: ["hardcoded-container-credentials"],
    category: "Secrets",
    severity: "high",
    actions: false,
    title: "Workflow holds a container registry password in clear text",
    why: () =>
      "A job's container, or one of its services, signs in to a registry with a password written in the workflow file. Everyone who can read the repository can read it, and it stays in the history after it is removed.",
    fix: `1. Change the password or revoke the token at the registry: it has been readable since it was committed. 2. Store the new one as a secret and write password: \${{ secrets.REGISTRY_PASSWORD }}.`,
  },
  unmasked: {
    audits: ["unredacted-secrets"],
    category: "Secrets",
    severity: "medium",
    actions: true,
    title: "Workflow uses part of a secret that logs won't mask",
    why: (w) =>
      `${w.name} masks a secret's whole value in logs. fromJSON(secrets.X).field takes one field out of a secret that holds JSON, and that field's value was never registered as a secret, so a step that prints it shows it in the log, to everyone who can read the run.`,
    fix: "Store each value as a secret of its own. Where the JSON secret must stay, mask the field before using it (::add-mask::).",
  },
  typosquat: {
    audits: ["typosquat-uses"],
    category: "Supply chain",
    severity: "high",
    actions: true,
    title: "Workflow uses an action named almost like a well-known one",
    why: () =>
      "The action's owner or name is a character or two from a widely used action's (action/checkout for actions/checkout). A name like that is either a typo that fails, or a look-alike someone registered so that the typo runs their code with the job's secrets and token.",
    fix: "Check the name against the action that was meant and correct it. If it really is another action, check who publishes it and pin it to a commit.",
  },
  archived: {
    audits: ["archived-uses"],
    category: "Supply chain",
    severity: "low",
    actions: true,
    title: "Workflow uses an action from an archived repository",
    why: () =>
      "The action's repository is archived: nobody maintains it, so a vulnerability found in it or in what it downloads won't be fixed, and it still runs with the job's secrets and token. zizmor carries the list of archived actions it knows; nothing is asked of GitHub.",
    fix: "Replace it with a maintained action, or with the commands it ran. Until then, pin it to a commit.",
  },
};
const KEYS = Object.keys(DEFS) as Key[];

/** The checks' metadata under a platform's IDs. */
export function zizmorCheckMeta<I extends string, S extends string>(ids: ZizmorCheckIds<I>, requires: S[], w: ZizmorWording): Record<I, CheckMeta<S>> {
  const out: Record<string, CheckMeta<S>> = {};
  for (const key of KEYS) {
    const id = ids[key];
    if (!id) continue;
    const d = DEFS[key];
    out[id] = {
      category: d.category,
      severity: key === "env" ? lower(w.top, 1) : d.severity,
      ...(w.docs[key] ? { docs: w.docs[key] } : {}),
      requires,
      title: d.title,
      why: d.why(w),
      fix: d.fix,
    };
  }
  return out as Record<I, CheckMeta<S>>;
}

/** What one check found in one file. */
interface Verdict {
  severity: Severity;
  detail: string;
  /** What Keelson adds to zizmor's lines: the job, who starts it, what it holds. */
  chain: EvidenceStep[];
  /** The findings behind it, the first being where the link goes. */
  findings: ZizmorFinding[];
}

/** One repository's audit, with what the workflow checks read of its jobs. */
interface Context {
  input: WorkflowInput;
  w: ZizmorWording;
  repo: WorkflowTarget;
  facts: Map<string, WorkflowFacts>;
  /** Jobs an outsider can start; null when the workflows weren't read by Keelson's own reader. */
  judged: JobJudgement[] | null;
}

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
/** Never above what zizmor itself says. */
const capped = (s: Severity, f: ZizmorFinding): Severity =>
  f.severity === "medium" || f.severity === "low" ? (RANK[s] > RANK[f.severity] ? f.severity : s) : s;
/** zizmor rates it as a problem. */
const real = (f: ZizmorFinding) => f.severity === "high" || f.severity === "medium" || f.severity === "low";
/** …and is sure enough of it. */
const sure = (f: ZizmorFinding) => real(f) && (f.confidence === "high" || f.confidence === "medium");
const lines = (fs: ZizmorFinding[]) => (fs.length === 1 ? `line ${fs[0].line}` : `lines ${fs.map((f) => f.line).join(", ")}`);
const others = (n: number, what = "place") => (n > 1 ? ` (and ${n - 1} other ${what}${n === 2 ? "" : "s"})` : "");

/** The job a line of a workflow is in: the last one that starts at or before it. */
function jobAt(wf: WorkflowFacts | undefined, line: number): WorkflowJob | null {
  let found: WorkflowJob | null = null;
  for (const job of wf?.jobs ?? []) if (job.line <= line && (!found || job.line > found.line)) found = job;
  return found;
}

/** The ways an outsider starts the job a finding is in: none when the workflow checks read that they can't. Null when Keelson didn't read the file. */
function reaching(c: Context, f: ZizmorFinding): JobJudgement[] | null {
  const wf = c.facts.get(f.path);
  if (!c.judged || !wf || wf.unreadable) return null;
  const job = jobAt(wf, f.line);
  return job ? c.judged.filter((j) => j.workflow.path === f.path && j.job.id === job.id) : [];
}

/** A check's findings in a file that count, at one severity for all of them. */
function flat(found: ZizmorFinding[], severity: Severity, detail: (fs: ZizmorFinding[]) => string, counts = sure): Verdict | null {
  const bad = found.filter(counts);
  if (!bad.length) return null;
  return { severity: bad.map((f) => capped(severity, f)).reduce(worst), detail: detail(bad), chain: [], findings: bad };
}

/**
 * Each check's judgement of its audits' findings in one file: a verdict, null for nothing wrong, or "unread" when it
 * can't be judged there.
 */
const JUDGE: Record<Key, (c: Context, path: string, found: ZizmorFinding[]) => Verdict | null | "unread"> = {
  // zizmor is never sure of this one; Keelson reports it only in a job an outsider can start, by what that job holds.
  env(c, path, found) {
    const wf = c.facts.get(path);
    if (!c.judged || !wf || wf.unreadable) return "unread";
    let severity: Severity = "info";
    const chain: EvidenceStep[] = [];
    const bad: ZizmorFinding[] = [];
    let first: JobJudgement | null = null;
    for (const f of found.filter(real)) {
      const ways = reaching(c, f) ?? [];
      if (!ways.length) continue;
      bad.push(f);
      first ??= ways[0];
      for (const j of ways) {
        severity = worst(severity, capped(lower(rate(c.input, c.w.top, j, "injection", false), 1), f));
        chain.push(...chainOf(j, [{ label: "Writes to", value: `GITHUB_ENV or GITHUB_PATH, in a script at line ${f.line}` }]));
      }
    }
    if (!bad.length || !first) return null;
    return {
      severity,
      detail: `Job ${first.job.id} writes to GITHUB_ENV or GITHUB_PATH at line ${bad[0].line}${others(bad.length)}; ${first.events.join(", ")} can start it, holding ${holdsText(first.holds)}`,
      chain,
      findings: bad,
    };
  },
  commands: (_c, _path, found) => flat(found, "high", (fs) => `ACTIONS_ALLOW_UNSECURE_COMMANDS is on at ${lines(fs)}`),
  // Spoofing the actor gains something only where the run it lets through has more than a fork's own run would: on the
  // events an outsider causes that run with the repository's secrets and token. The workflow checks read such a
  // condition as letting in only the repository's own people, so this check is what speaks for those jobs.
  bots(c, path, found) {
    const bad = found.filter(sure);
    if (!bad.length) return null;
    const wf = c.facts.get(path);
    const read = !!wf && !wf.unreadable;
    const events = read ? wf.on.filter((e) => (OUTSIDE_EVENTS as readonly string[]).includes(e)) : [];
    if (read && !events.length) return null;
    return {
      severity: bad.map((f) => capped("high", f)).reduce(worst),
      detail: `A condition at ${lines(bad)} takes github.actor's word for who the pull request is from${events.length ? `, and ${events.join(", ")} starts the workflow` : ""}`,
      chain: events.length ? [{ label: "Started by", value: `${events.join(", ")}, which someone without write access can cause` }] : [],
      findings: bad,
    };
  },
  conditions: (_c, _path, found) =>
    flat(found, "medium", (fs) => {
      const always = fs.filter((f) => f.audit === "unsound-condition");
      const loose = fs.filter((f) => f.audit === "unsound-contains");
      return [
        always.length ? `The condition at ${lines(always)} is always true` : null,
        loose.length ? `${always.length ? "the" : "The"} condition at ${lines(loose)} matches more than the values it lists` : null,
      ]
        .filter(Boolean)
        .join("; ");
    }),
  cache(c, _path, found) {
    let severity: Severity = "info";
    const chain: EvidenceStep[] = [];
    const bad: ZizmorFinding[] = [];
    let detail = "";
    // Someone who runs code in a job on the default branch's side can save a cache every workflow restores.
    const foothold = c.judged?.find((j) => j.untrusted.length || j.injections.length);
    for (const f of found.filter(real)) {
      if (f.confidence === "high") {
        // A job an outsider starts saves the cache. Where the workflow checks read the job, they must agree that an outsider reaches it.
        const ways = reaching(c, f);
        if (ways && !ways.length) continue;
        severity = worst(severity, capped("high", f));
        detail ||= ways?.length
          ? `Job ${ways[0].job.id} saves a cache at line ${f.line}, and ${ways[0].events.join(", ")} can start it`
          : `A job that outsiders can start saves a cache at line ${f.line}`;
        for (const j of ways ?? []) chain.push(...chainOf(j, [{ label: "Saves", value: `a cache, at line ${f.line}` }]));
        bad.push(f);
      } else if (foothold) {
        // A release that restores a cache: zizmor's guess, kept only when an outsider can run code somewhere in the repository.
        severity = worst(severity, capped("medium", f));
        detail ||= `A workflow that publishes restores a cache at line ${f.line}, and an outsider can run code in job ${foothold.job.id} of ${foothold.workflow.path}, which can save one`;
        chain.push(
          { label: "Restores", value: `a cache while publishing, at line ${f.line}` },
          {
            label: "Can be filled by",
            value: `job ${foothold.job.id} of ${foothold.workflow.path}, line ${foothold.job.line}: ${foothold.events.join(", ")} can start it`,
          },
        );
        bad.push(f);
      }
    }
    return bad.length ? { severity, detail: `${detail}${others(bad.length)}`, chain, findings: bad } : null;
  },
  // Only where zizmor sees an upload after the checkout: a checkout that keeps its token is nearly every workflow.
  artifacts: (c, _path, found) =>
    flat(
      found,
      isPublic(c.input, c.repo) ? "high" : "medium",
      (fs) => `actions/checkout at ${lines(fs)} keeps the job's token in the workspace, and a later step uploads it as an artifact`,
      (f) => real(f) && f.confidence === "high",
    ),
  registry(c, _path, found) {
    const bad = found.filter(sure);
    if (!bad.length) return null;
    // Keelson's own step up: in a repository that isn't private, the password is published to everyone who can see it.
    const open = isPublic(c.input, c.repo);
    return {
      severity: open ? "critical" : "high",
      detail: `A registry password is written in the file at ${lines(bad)}${open ? `, and the repository ${c.repo.visibility === "public" ? "is public" : "isn't private"}` : ""}`,
      chain: [],
      findings: bad,
    };
  },
  unmasked: (_c, _path, found) => flat(found, "medium", (fs) => `One field of a JSON secret is used at ${lines(fs)}, which logs don't mask`),
  // zizmor's confidence is low without GitHub's API, which it is never given: the names alone are what it compares.
  typosquat: (_c, _path, found) => flat(found, "high", (fs) => `The action used at ${lines(fs)} is named almost like a well-known one`, real),
  archived: (_c, _path, found) => flat(found, "low", (fs) => `The action used at ${lines(fs)} comes from an archived repository`),
};

/** Lines of evidence shown per finding; a file with more says how many. */
const MAX_LINES = 12;

/** Reports zizmor's checks for one organization's repositories under a platform's IDs. */
export function reportZizmor<I extends string>(ids: ZizmorCheckIds<I>, input: WorkflowInput, w: ZizmorWording, report: (id: I, e: EvalInput) => void): void {
  const deps = input.dependencies;
  if (!deps) return;
  const repos = new Map(input.repos.map((r) => [r.name, r]));
  for (const rd of deps.repos) {
    const r = repos.get(rd.repo);
    const scan: ZizmorScan | undefined = rd.zizmor;
    if (!r || !scan) continue;
    const facts = rd.workflows ?? [];
    // Only the workflows the platform runs: the first of its folders that holds any. A composite action is run from wherever it is.
    const dir = runDir(input, [...facts.map((f) => f.path), ...scan.files]);
    const c: Context = { input, w, repo: r, facts: new Map(facts.map((f) => [f.path, f])), judged: rd.workflows ? judgeRepo(input, r, rd.workflows) : null };
    for (const path of scan.files) {
      const workflow = WORKFLOW_FILE.test(path);
      if (workflow ? !dir || !path.startsWith(`${dir}/`) : !ACTION_FILE.test(path)) continue;
      const here = scan.findings.filter((f) => f.path === path);
      const resource = `${r.name}/${path}`;
      for (const key of KEYS) {
        const id = ids[key];
        const d = DEFS[key];
        if (!id || (!workflow && !d.actions)) continue;
        const v = JUDGE[key](
          c,
          path,
          here.filter((f) => d.audits.includes(f.audit)),
        );
        if (v === "unread") continue;
        if (!v) {
          report(id, { zone: r.name, resource, pass: true, link: input.link(r, path, 1) });
          continue;
        }
        const shown = v.findings.slice(0, MAX_LINES);
        const chain: EvidenceStep[] = [
          { label: workflow ? "Workflow" : "Action", value: path },
          ...v.chain.filter((s) => s.label !== "Workflow"),
          ...shown.map((f) => ({ label: "zizmor", value: `${f.audit} at line ${f.line} (its severity ${f.severity}, confidence ${f.confidence})` })),
          ...(v.findings.length > shown.length ? [{ label: "zizmor", value: `${v.findings.length - shown.length} more in this file` }] : []),
          { label: "Read by", value: `zizmor${scan.version ? ` ${scan.version}` : ""}, from the file's text and nothing else` },
        ];
        report(id, {
          zone: r.name,
          resource,
          pass: false,
          severity: v.severity,
          confidence: "likely",
          detail: v.detail,
          evidence: { chain } satisfies Evidence,
          link: input.link(r, path, v.findings[0].line),
        });
      }
    }
  }
}
