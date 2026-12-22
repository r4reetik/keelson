// The workflow reader (src/core/workflows.ts, over src/core/yaml.ts) and the
// shared workflow checks (src/core/workflow-checks.ts): what a workflow's text is
// reduced to, and that the patterns that look dangerous but aren't stay quiet.

import { test } from "node:test";
import assert from "node:assert/strict";
import { indentWrapped, parseYaml, yget, yitems, ytext } from "../src/core/yaml.ts";
import { readWorkflow, readWorkflows, gateOf } from "../src/core/workflows.ts";
import { oidcJobs, reportWorkflows, type WorkflowInput, type WorkflowTarget } from "../src/core/workflow-checks.ts";
import { outsiderJobs } from "../src/core/github-trust.ts";
import type { EvalInput } from "../src/core/checks/define.ts";
import type { WorkflowFacts } from "../src/shared/workflows.ts";
import type { DependencyInventory } from "../src/core/sbom/index.ts";

const REPO: WorkflowTarget = { name: "app", visibility: "public", defaultBranch: "main" };

function input(workflows: WorkflowFacts[], extra: Partial<WorkflowInput> = {}, repo: WorkflowTarget = REPO): WorkflowInput {
  const deps: DependencyInventory = {
    repos: [{ repo: repo.name, generatedAt: 0, languages: null, parts: [], packages: null, actions: [], partial: false, workflows }],
    tools: { syft: null, grype: null, grant: null },
    dbBuilt: null,
  };
  return {
    dependencies: deps,
    org: "Example",
    repos: [repo],
    dirs: [".github/workflows"],
    defaultToken: "read",
    permissions: true,
    checkoutGuard: true,
    selfHosted: (j) => !!j.runsOn?.includes("self-hosted"),
    oidc: true,
    link: (_r, path, line) => `https://example.test/${path}#L${line}`,
    ...extra,
  };
}

/** Every result the two checks report, under test IDs. */
function results(i: WorkflowInput): (EvalInput & { id: string })[] {
  const out: (EvalInput & { id: string })[] = [];
  reportWorkflows(
    { untrusted: "PWN", injection: "INJ" },
    i,
    { name: "Test", docs: { untrusted: "", injection: "" }, top: { untrusted: "critical", injection: "critical" } },
    (id, e) => out.push({ id, ...e }),
  );
  return out;
}
const failing = (i: WorkflowInput) => results(i).filter((r) => !r.pass);
const wf = (text: string, path = ".github/workflows/w.yml") => readWorkflow(path, text);

test("the YAML reader keeps lines and reads the shapes workflows use", () => {
  const doc = parseYaml(`# a comment
name: "CI" # trailing
'on': [push, "pull_request"]
env: { A: 1, B: "\${{ github.head_ref }}" }
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - &checkout
        uses: actions/checkout@v4
      - run: |
          echo one
          echo two
      - run: >-
          folded
          text
      - name: plain
        run: echo a
          continued
`);
  assert.equal(ytext(yget(doc, "name")), "CI");
  assert.deepEqual(yitems(yget(doc, "on")).map(ytext), ["push", "pull_request"]);
  assert.equal(ytext(yget(yget(doc, "env"), "B")), `\${{ github.head_ref }}`);
  const steps = yitems(yget(yget(yget(doc, "jobs"), "build"), "steps"));
  assert.equal(steps.length, 4);
  assert.equal(ytext(yget(steps[0], "uses")), "actions/checkout@v4");
  // An anchor's node starts on the line of its first key.
  assert.equal(steps[0]?.line, 10);
  assert.equal(ytext(yget(steps[1], "run")), "echo one\necho two\n");
  assert.equal(ytext(yget(steps[2], "run")), "folded text");
  assert.equal(ytext(yget(steps[3], "run")), "echo a continued");
  assert.equal(steps[3]?.line, 17);
});

test("quoted text that closes at its key's own indent doesn't end the file", () => {
  // GitHub reads this, and so must Keelson: it used to stop at the closing line and pass a file whose other jobs it never saw.
  const file = (close: string, eol = "\n") =>
    [
      "on: pull_request_target",
      "jobs:",
      "  rules:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: mock-actions/renovate@v1",
      "        env:",
      "          RULES: '[",
      '            {"host": "registry.example.com"}',
      `${close}]'`,
      "          MODE: ${{",
      "            'on' }}",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v1",
      "        with:",
      `          ref: \${{ github.event.pull_request.head.sha }}`,
      "      - run: make",
      "",
    ].join(eol);
  const at = readWorkflow(".github/workflows/a.yml", file(" ".repeat(10)));
  assert.deepEqual(
    at.jobs.map((j) => j.id),
    ["rules", "build"],
  );
  assert.deepEqual(at, readWorkflow(".github/workflows/a.yml", file(" ".repeat(12))), "read as the same file indented further is");
  const steps = yitems(yget(yget(yget(parseYaml(file(" ".repeat(10))), "jobs"), "rules"), "steps"));
  assert.equal(ytext(yget(yget(steps[0], "env"), "RULES")), '[ {"host": "registry.example.com"} ]');

  // The strict form of the same document: only the lines that continue the text move, whatever ends each line.
  for (const eol of ["\n", "\r\n"]) {
    assert.equal(indentWrapped(file(" ".repeat(10), eol)), file(" ".repeat(11), eol));
    assert.equal(indentWrapped(file(" ".repeat(12), eol)), file(" ".repeat(12), eol), "nothing to change");
  }
  assert.equal(indentWrapped("on:\n  push:\n    branches: [\n    main\n  ]\njobs: {}\n"), "on:\n  push:\n    branches: [\n     main\n     ]\njobs: {}\n");
  // A script is text: its lines are never moved, whatever quotes they hold.
  const script = "jobs:\n  a:\n    steps:\n      - run: |\n          echo 'one\n          two'\n";
  assert.equal(indentWrapped(script), script);
  // A quote never closed isn't YAML anyone runs: nothing is concluded, where the rest of the file used to be left out.
  assert.equal(readWorkflow(".github/workflows/a.yml", "on: push\nname: 'open\njobs:\n  a:\n    steps: []\n").unreadable, true);
});

test("a workflow is reduced to its events, permissions, jobs and what each takes in, never its text", () => {
  const f = wf(`name: PR
on:
  pull_request_target:
    types: [labeled]
permissions: write-all
jobs:
  test:
    runs-on: [self-hosted, linux]
    environment: ci
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
      - run: make test
        env:
          TOKEN: \${{ secrets.DEPLOY_TOKEN }}
      - uses: aws-actions/configure-aws-credentials@v5
        with:
          role-to-assume: arn:aws:iam::111122223333:role/ci
`);
  assert.deepEqual(f.on, ["pull_request_target"]);
  assert.equal(f.labelOnly, true);
  assert.deepEqual(f.permissions, { all: "write" });
  const job = f.jobs[0];
  assert.equal(job.environment, "ci");
  assert.deepEqual(job.runsOn, ["self-hosted", "linux"]);
  assert.deepEqual(job.secrets, ["DEPLOY_TOKEN"]);
  assert.deepEqual(job.untrusted, [
    { how: "checkout", line: 11, step: "actions/checkout@v4", checkout: { uses: "actions/checkout@v4", unsafe: true }, runs: { line: 15, step: "run step 2" } },
  ]);
  assert.deepEqual(job.assumes, [{ cloud: "aws", id: "arn:aws:iam::111122223333:role/ci" }]);
  assert.ok(!JSON.stringify(f).includes("make test"), "no script text is kept");
});

test("files that aren't workflows, and YAML that can't be read, conclude nothing", () => {
  const all = readWorkflows(
    new Map([
      [".github/workflows/ok.yml", "on: issues\njobs: {}\n"],
      [".github/workflows/bad.yml", "on: [unclosed\njobs:\n  x: {"],
      [".github/dependabot.yml", "version: 2\n"],
      ["src/workflows/x.yml", "on: issues\n"],
    ]),
  );
  assert.deepEqual(
    all.map((w) => [w.path, !!w.unreadable, w.on]),
    [
      [".github/workflows/bad.yml", true, []],
      [".github/workflows/ok.yml", false, ["issues"]],
    ],
  );
  assert.deepEqual(failing(input(all)), []);
});

test("pull_request_target without the pull request's code, and text passed through env, aren't findings", () => {
  const safe = wf(`on:
  pull_request_target:
  issue_comment:
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          ref: main
      - env:
          BODY: \${{ github.event.comment.body }}
          TITLE: \${{ github.event.pull_request.title }}
        run: ./triage.sh "$BODY" "$TITLE"
      - uses: actions/github-script@v7
        env:
          TITLE: \${{ github.event.pull_request.title }}
        with:
          script: console.log(process.env.TITLE)
`);
  assert.deepEqual(failing(input([safe])), []);
  assert.equal(results(input([safe])).length, 2, "the workflow is judged, and passes");
});

test("an outsider's text is only injection on events whose payload carries it", () => {
  const forkOnly = wf(`on: pull_request
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: echo "\${{ github.event.pull_request.title }}"
`);
  // A fork's pull_request run already runs the fork's own workflow, with no secrets: nothing more to take.
  assert.deepEqual(failing(input([forkOnly])), []);
  const pushOnly = wf(`on:
  push:
  issues:
jobs:
  t:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    steps:
      - run: echo "\${{ github.event.issue.title }}"
`);
  assert.deepEqual(failing(input([pushOnly])), [], "the job only runs on push");
  const viaEnv = wf(`on: issue_comment
env:
  BODY: \${{ github.event.comment.body }}
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: echo "\${{ env.BODY }}"
`);
  const [f] = failing(input([viaEnv]));
  assert.equal(f.id, "INJ");
  assert.match(f.detail!, /github\.event\.comment\.body/);
});

test("checkout's own protection, a separate folder and the repository's own people each stop a pull request's code", () => {
  const prt = (withs: string, after = "      - run: npm test\n", job = "") => `on: pull_request_target
permissions:
  contents: write
jobs:
  t:
    runs-on: ubuntu-latest${job}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}${withs}
${after}`;
  // actions/checkout refuses a fork's code in pull_request_target from 2026 unless told otherwise.
  assert.deepEqual(failing(input([wf(prt(""))])), []);
  // Gitea's runner has no such protection.
  assert.equal(failing(input([wf(prt(""))], { checkoutGuard: false }))[0]?.severity, "critical");
  const unsafe = failing(input([wf(prt("\n          allow-unsafe-pr-checkout: true"))]));
  assert.equal(unsafe[0]?.severity, "critical");
  // Pinned to a commit: Keelson can't tell whether that version refuses, so it says so.
  const pinned = failing(input([wf(prt("").replace("checkout@v4", "checkout@0123456789abcdef0123456789abcdef01234567"))]));
  assert.ok(pinned[0]?.evidence?.chain?.some((s: { label: string }) => s.label === "Note"));
  // Into a folder of its own, and only read from there.
  const folder = prt("\n          path: pr\n          allow-unsafe-pr-checkout: true", "      - run: ./scripts/report.sh\n");
  assert.deepEqual(failing(input([wf(folder)])), []);
  const into = prt("\n          path: pr\n          allow-unsafe-pr-checkout: true", "      - run: npm test\n        working-directory: pr\n");
  assert.equal(failing(input([wf(into)])).length, 1);
  // Only the repository's own people.
  const insiders = prt("\n          allow-unsafe-pr-checkout: true", undefined, "\n    if: github.event.pull_request.head.repo.full_name == github.repository");
  assert.deepEqual(failing(input([wf(insiders)])), []);
  // Only after a maintainer adds a label: one step lower.
  const label = prt("\n          allow-unsafe-pr-checkout: true", undefined, "\n    if: contains(github.event.pull_request.labels.*.name, 'safe to test')");
  assert.equal(failing(input([wf(label)]))[0]?.severity, "high");
});

test("severity follows who can start the run and what the job holds", () => {
  const comment = (perms: string, runsOn = "ubuntu-latest") =>
    wf(`on: issue_comment
${perms}
jobs:
  t:
    runs-on: ${runsOn}
    steps:
      - run: gh pr checkout \${{ github.event.issue.number }}
      - run: make
`);
  assert.equal(failing(input([comment("permissions: {}")]))[0]?.severity, "low", "holds nothing");
  assert.equal(failing(input([comment("permissions:\n  contents: write")]))[0]?.severity, "critical");
  assert.equal(failing(input([comment("permissions: {}", "[self-hosted]")]))[0]?.severity, "critical", "a machine of the organization's own");
  assert.equal(failing(input([comment("permissions:\n  id-token: write")]))[0]?.severity, "critical", "OIDC tokens");
  assert.equal(failing(input([comment("")], { defaultToken: "write" }))[0]?.severity, "critical", "the organization's default token writes");
  assert.equal(failing(input([comment("")], { defaultToken: "read" }))[0]?.severity, "low");
  const priv = { ...REPO, visibility: "private" };
  assert.equal(failing(input([comment("permissions:\n  contents: write")], {}, priv))[0]?.severity, "high", "private: only people with read access");
});

test("a reusable workflow is judged with the events and secrets of the job that calls it", () => {
  const caller = wf(
    `on: pull_request_target
jobs:
  call:
    uses: ./.github/workflows/build.yml
    secrets: inherit
`,
    ".github/workflows/caller.yml",
  );
  const called = wf(
    `on: workflow_call
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: git fetch origin pull/\${{ github.event.number }}/head && git checkout FETCH_HEAD
      - run: ./build.sh
        env:
          KEY: \${{ secrets.SIGNING_KEY }}
`,
    ".github/workflows/build.yml",
  );
  const [f] = failing(input([caller, called]));
  assert.equal(f.resource, "app/.github/workflows/build.yml");
  assert.ok(f.evidence?.chain?.some((s: { label: string; value: string }) => s.label === "Called by" && s.value.includes("caller.yml")));
  assert.match(f.detail!, /SIGNING_KEY/);
  // Called from a workflow only the repository's own people start: nothing.
  assert.deepEqual(failing(input([wf(`on: push\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n`, ".github/workflows/caller.yml"), called])), []);
});

test("workflow_run counts only after a workflow a pull request starts, and a downloaded artifact is one step lower", () => {
  const after = (name: string) =>
    wf(
      `on:
  workflow_run:
    workflows: ["${name}"]
    types: [completed]
permissions:
  pull-requests: write
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with:
          run-id: \${{ github.event.workflow_run.id }}
      - run: ./post-results.sh
`,
      ".github/workflows/report.yml",
    );
  const ci = (on: string) => wf(`name: CI\non: ${on}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n`, ".github/workflows/ci.yml");
  assert.deepEqual(failing(input([ci("push"), after("CI")])), []);
  assert.equal(failing(input([ci("pull_request"), after("CI")]))[0]?.severity, "high");
  // A workflow Keelson can't find by that name might be one a pull request starts.
  assert.equal(failing(input([after("Elsewhere")])).length, 1);
});

test("Gitea reads .gitea/workflows when it holds any, and .github/workflows only otherwise", () => {
  const bad = (path: string) =>
    wf(`on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "\${{ github.event.issue.body }}"\n`, path);
  const dirs = [".gitea/workflows", ".github/workflows"];
  assert.equal(failing(input([bad(".github/workflows/a.yml")], { dirs })).length, 1);
  assert.deepEqual(failing(input([bad(".github/workflows/a.yml"), wf("on: push\njobs: {}\n", ".gitea/workflows/b.yml")], { dirs })), []);
  // GitHub never runs .gitea/workflows.
  assert.deepEqual(failing(input([bad(".gitea/workflows/a.yml")])), []);
});

test("gates: the repository's own people, or a label, and every alternative must be closed", () => {
  assert.equal(gateOf("github.event.comment.author_association == 'MEMBER'"), "insiders");
  assert.equal(gateOf('contains(fromJSON(\'["OWNER", "MEMBER"]\'), github.event.comment.author_association)'), "insiders");
  assert.equal(gateOf("github.actor == 'dependabot[bot]' || github.event.pull_request.head.repo.fork == false"), "insiders");
  assert.equal(gateOf("github.actor == 'dependabot[bot]' || github.event_name == 'issue_comment'"), null);
  assert.equal(gateOf("contains(github.event.pull_request.labels.*.name, 'ok-to-test')"), "label");
  assert.equal(gateOf("startsWith(github.event.comment.body, '/test')"), null);
});

test("the OIDC subjects of jobs outsiders start, and the roles that trust them", () => {
  const text = (env: string) => `on:
  pull_request_target:
  issue_comment:
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest${env}
    steps:
      - run: gh pr checkout \${{ github.event.number }} && ./deploy.sh
      - uses: aws-actions/configure-aws-credentials@v5
        with:
          role-to-assume: arn:aws:iam::111122223333:role/deploy
`;
  const [job] = oidcJobs(input([wf(text(""))]));
  assert.deepEqual(job.subjects, ["repo:example/app:pull_request", "repo:example/app:ref:refs/heads/main"]);
  assert.equal(job.how, "code");
  assert.equal(job.public, true);
  assert.equal(job.gated, false);
  const [inEnv] = oidcJobs(input([wf(text("\n    environment: Production"))]));
  assert.deepEqual(inEnv.subjects, ["repo:example/app:environment:production"]);
  assert.equal(inEnv.gated, true);
  // A job without id-token: write can't get a token.
  assert.deepEqual(oidcJobs(input([wf(text("").replace("id-token: write", "contents: read"))])), []);

  const none = () => false;
  assert.equal(outsiderJobs(["repo:example/app:ref:refs/heads/main"], [job], none).length, 1);
  assert.equal(outsiderJobs(["repo:example/app:pull_request"], [job], none).length, 1);
  assert.equal(outsiderJobs(["repo:example/*"], [job], none).length, 1);
  assert.equal(outsiderJobs(["repo:example/app:environment:production"], [job], none).length, 0);
  // GitHub's immutable subjects name the same repository.
  assert.equal(outsiderJobs(["repo:example@1/app@2:ref:refs/heads/main"], [job], none).length, 1);
  // A role the job names, which trusts another subject of the same repository: GitHub's subject may differ from Keelson's reading.
  assert.equal(outsiderJobs(["repo:example/app:ref:refs/tags/*"], [job], (a) => a.id.endsWith("role/deploy")).length, 1);
  assert.equal(outsiderJobs(["repo:example/other:ref:refs/heads/main"], [job], (a) => a.id.endsWith("role/deploy")).length, 0);
});
