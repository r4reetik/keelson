// zizmor in Keelson: how it is run (src/core/zizmor.ts), what is kept of its
// report, how its audits become findings beside Keelson's own workflow checks
// (src/core/zizmor-checks.ts), and the whole way through the mocked GitHub, Gitea
// and GitLab with the stand-in zizmor (dev/mock/zizmor.ts). The real runner is
// started against a stand-in script, to check what it hands a scanner.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { auditFiles, reduceZizmor, refusal, zizmor, zizmorArgs, ZizmorError, zizmorPath } from "../src/core/zizmor.ts";
import { reportZizmor, zizmorCheckMeta, type ZizmorCheckIds } from "../src/core/zizmor-checks.ts";
import { reportWorkflows, type WorkflowInput, type WorkflowTarget } from "../src/core/workflow-checks.ts";
import { readWorkflow } from "../src/core/workflows.ts";
import type { EvalInput } from "../src/core/checks/define.ts";
import type { DependencyInventory } from "../src/core/sbom/index.ts";
import { ZIZMOR_AUDITS, type ZizmorAudit, type ZizmorFinding, type ZizmorLevel, type ZizmorScan } from "../src/shared/zizmor.ts";
import { isPlatformDetector } from "../src/shared/detectors.ts";
import { coverageFix, SCANNER_TOOLS, toolNeed, UNAUDITED_NEED } from "../src/shared/tools.ts";
import { installMockZizmor, MOCK_ZIZMOR_VERSION, mockZizmor } from "../dev/mock/zizmor.ts";
import { Scanner } from "../src/scanner.ts";
import { Repo } from "../src/store/repo.ts";
import { Store } from "../src/store/db.ts";
import { installMockGithub, MOCK_GITHUB_ACCOUNT } from "../dev/mock/github.ts";
import { installMockGitea, MOCK_GITEA_ACCOUNT, MOCK_GITEA_TOKEN } from "../dev/mock/gitea.ts";
import { installMockGitlab, MOCK_GITLAB_ACCOUNT, MOCK_GITLAB_TOKEN } from "../dev/mock/gitlab.ts";
import { seedGithub, testRepo } from "../dev/mock/accounts.ts";
import { gitea } from "../src/providers/gitea/index.ts";
import { gitlab } from "../src/providers/gitlab/index.ts";
import { evaluateGithub } from "../src/providers/github/engine.ts";
import { GITHUB_CHECKS } from "../src/providers/github/catalog.ts";
import { GITEA_CHECKS } from "../src/providers/gitea/catalog.ts";
import { opts } from "./fixtures/inventory.ts";
import {
  audited,
  BUILD_WORKFLOW,
  dependencies,
  githubInventory,
  LABEL_WORKFLOW,
  PWN_WORKFLOW,
  INJECTION_WORKFLOW,
  repoDeps,
  SAFE_WORKFLOW,
  workflow,
} from "./github-cases.ts";
import type { ProviderId } from "../src/shared/providers.ts";
import type { ScanInput } from "../src/providers/types.ts";

/** A folder for one test's files, and a function that removes it. */
function folder(files: Record<string, string> = {}): { dir: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "keelson-zizmor-test-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return { dir, done: () => rmSync(dir, { recursive: true, force: true }) };
}

const script = (dir: string, name: string, body: string) => {
  const bin = join(dir, name);
  writeFileSync(bin, `#!/bin/sh\n${body}\n`);
  chmodSync(bin, 0o755);
  return bin;
};

describe("running zizmor", () => {
  test("the real runner starts it offline, in the files' folder, with no token and nothing of Keelson's environment", async () => {
    const { dir, done } = folder();
    // A stand-in that prints what it was given: its arguments, where it runs and its environment.
    const bin = script(dir, "fake-zizmor", 'if [ "$1" = "--version" ]; then echo "zizmor 1.33.1"; exit 0; fi\necho "ARGS $*"\necho "PWD $(pwd)"\nenv');
    const names = ["GH_TOKEN", "GITHUB_TOKEN", "ZIZMOR_GITHUB_TOKEN", "KEELSON_TEST_SECRET"];
    const before = names.map((n) => process.env[n]);
    for (const n of names) process.env[n] = "must-not-reach-zizmor";
    try {
      assert.equal(await zizmor.version(bin), "1.33.1");
      const out = await zizmor.audit(bin, dir, [".github/workflows/ci.yml", "action.yml"], true);
      assert.match(
        out,
        /^ARGS --offline --no-config --no-exit-codes --no-progress --color=never --format=json-v1 --strict-collection -- \.github\/workflows\/ci\.yml action\.yml$/m,
      );
      assert.equal(/^PWD (.*)$/m.exec(out)![1], realpathSync(dir), "it runs in the folder, so it names files as Keelson does");
      assert.match(out, /^ZIZMOR_OFFLINE=true$/m);
      assert.ok(!out.includes("must-not-reach-zizmor"), "no token and nothing else of Keelson's environment");
      assert.ok(!/^(GH_TOKEN|GITHUB_TOKEN|ZIZMOR_GITHUB_TOKEN|GH_HOST)=/m.test(out));
      assert.ok(!(await zizmor.audit(bin, dir, ["a.yml"], false)).includes("--strict-collection"));
    } finally {
      names.forEach((n, k) => (before[k] === undefined ? delete process.env[n] : (process.env[n] = before[k])));
      done();
    }
  });

  test("no argument ever gives it a token, a configuration file or the network", () => {
    for (const strict of [true, false]) {
      const args = zizmorArgs(["a.yml"], strict);
      assert.ok(args.includes("--offline") && args.includes("--no-config") && args.includes("--no-exit-codes"));
      assert.ok(!args.some((a) => /token|--gh-|--config|--fix|--cache-dir/.test(a)), args.join(" "));
      // Everything after "--" is a file: a path that starts with a dash is never read as an option.
      assert.deepEqual(args.slice(args.indexOf("--") + 1), ["a.yml"]);
    }
  });

  test("an audit that ends with nothing printed is 'nothing audited', and any other failure is zizmor's", async () => {
    const { dir, done } = folder();
    try {
      // With --strict-collection zizmor ends with code 1 when it can't read a file; without, with code 3 when no file was left.
      assert.equal(await zizmor.audit(script(dir, "one", "exit 1"), dir, ["a.yml"], true), "");
      assert.equal(await zizmor.audit(script(dir, "three", "exit 3"), dir, ["a.yml"], false), "");
      await assert.rejects(() => zizmor.audit(script(dir, "two", "echo broken >&2; exit 2"), dir, ["a.yml"], true), ZizmorError);
      await assert.rejects(() => zizmor.audit(script(dir, "one-loose", "exit 1"), dir, ["a.yml"], false), ZizmorError);
      // Its findings never change the exit code (--no-exit-codes), so 14 is a failure, not "found something".
      await assert.rejects(() => zizmor.audit(script(dir, "fourteen", "echo '[]'; exit 14"), dir, ["a.yml"], true), ZizmorError);
      assert.equal(await zizmor.version(script(dir, "mute", "exit 1")), null);
    } finally {
      done();
    }
  });

  test("a file it can't load or audit is told apart from zizmor not working, and nothing the file says is kept", async () => {
    // As 1.33.1 prints it for a workflow GitHub runs (zizmorcore/zizmor#2586), on a run that isn't strict.
    const yaml = (at: string) =>
      [
        "\u001b[1m\u001b[31mfatal\u001b[0m: no audit was performed",
        "error: failed to load file://./.github/workflows/renovate.yml as workflow",
        "  |",
        "  = help: this typically indicates a bug in zizmor; please report it",
        "",
        "Caused by:",
        "    0: failed to load file://./.github/workflows/renovate.yml as workflow",
        "    1: failed to load internal pathing document",
        `    2: input is not valid YAML: error at ${at}`,
      ].join("\n");
    assert.equal(refusal(1, yaml("line 1, column 1")), "zizmor's YAML parser refuses it");
    assert.equal(refusal(1, yaml("line 12, column 3")), "zizmor's YAML parser refuses it at line 12");
    assert.equal(
      refusal(1, "Caused by:\n    0: failed to load file://./a.yml as workflow\n    1: unknown variant `mock-secret-text`"),
      "zizmor couldn't load it",
    );
    assert.equal(
      refusal(1, "fatal: no audit was performed\n'cache-poisoning' audit failed on file://./a.yml\n\nCaused by:\n    mock-secret-text"),
      "zizmor's cache-poisoning audit failed on it",
    );
    assert.equal(refusal(1, "fatal: no audit was performed\nfailed to load audit rules"), null, "zizmor itself");
    assert.equal(refusal(101, yaml("line 1, column 1")), null, "a crash");

    const { dir, done } = folder();
    try {
      const bin = script(dir, "refuses", `cat >&2 <<'EOF'\n${yaml("line 1, column 1")}\nEOF\nexit 1`);
      await assert.rejects(
        () => zizmor.audit(bin, dir, ["a.yml"], false),
        (e) => e instanceof ZizmorError && e.refused === "zizmor's YAML parser refuses it",
      );
      await assert.rejects(
        () => zizmor.audit(script(dir, "crashes", "exit 101"), dir, ["a.yml"], false),
        (e) => e instanceof ZizmorError && e.refused === null,
      );
    } finally {
      done();
    }
  });

  test("KEELSON_ZIZMOR names the binary or turns it off, else it is looked for on the PATH", () => {
    const { dir, done } = folder();
    try {
      const bin = script(dir, "zizmor", "exit 0");
      assert.equal(zizmorPath({ KEELSON_ZIZMOR: bin, PATH: "" }), bin);
      assert.equal(zizmorPath({ PATH: `/nowhere:${dir}` }), bin);
      assert.equal(zizmorPath({ KEELSON_ZIZMOR: "off", PATH: dir }), null);
      assert.equal(zizmorPath({ KEELSON_ZIZMOR: join(dir, "missing"), PATH: dir }), null, "a path that isn't there is no zizmor, not another one");
      assert.equal(zizmorPath({ PATH: "/nowhere" }), null);
    } finally {
      done();
    }
  });
});

/** One finding as zizmor 1.33 prints it (json-v1), with the text of the file it is about. */
const printed = (ident: string, path: string, row: number, o: { severity?: string; confidence?: string; ignored?: boolean; related?: number } = {}) => {
  const location = (kind: string, at: number) => ({
    symbolic: {
      key: { Local: { verbatim_path: path } },
      annotation: "an annotation that quotes the file",
      route: { route: [{ Key: "jobs" }] },
      feature_kind: "Normal",
      kind,
    },
    concrete: {
      location: { start_point: { row: at, column: 6 }, end_point: { row: at + 1, column: 20 }, offset_span: { start: 10, end: 60 } },
      feature: "run: curl -H 'Authorization: workflow-text-SECRET' https://deploy.example.com",
      comments: [],
    },
  });
  return {
    ident,
    desc: "a description",
    url: `https://docs.zizmor.sh/audits/#${ident}`,
    determinations: { confidence: o.confidence ?? "High", severity: o.severity ?? "High", persona: "Regular" },
    locations: [...(o.related === undefined ? [] : [location("Related", o.related)]), location("Primary", row)],
    ignored: o.ignored ?? false,
    fixes: [{ title: "a fix", patches: [{ after: "workflow-text-SECRET" }] }],
  };
};

describe("what is kept of zizmor's report", () => {
  test("the audit, zizmor's severity and confidence, the file and the line, and nothing else", () => {
    const files = [".github/workflows/ci.yml", "action.yml"];
    const kept = reduceZizmor(
      [
        // The location zizmor marks primary is the line, counted from 1; a related one before it isn't.
        printed("github-env", ".github/workflows/ci.yml", 11, { confidence: "Low", related: 4 }),
        printed("template-injection", ".github/workflows/ci.yml", 20, { severity: "Informational", confidence: "Low" }),
        printed("unredacted-secrets", "./action.yml", 0, { severity: "Medium" }),
        // Audits Keelson doesn't use (style, or what needs GitHub's API), an ignored finding, and a file it wasn't given.
        printed("unpinned-uses", ".github/workflows/ci.yml", 6),
        printed("excessive-permissions", ".github/workflows/ci.yml", 3),
        printed("insecure-commands", ".github/workflows/ci.yml", 8, { ignored: true }),
        printed("insecure-commands", "../outside.yml", 2),
        // The same finding twice is one.
        printed("github-env", ".github/workflows/ci.yml", 11, { confidence: "Low" }),
        null,
        "text",
        { ident: "github-env" },
      ],
      files,
    );
    assert.deepEqual(kept, [
      { audit: "github-env", severity: "high", confidence: "low", path: ".github/workflows/ci.yml", line: 12 },
      { audit: "template-injection", severity: "info", confidence: "low", path: ".github/workflows/ci.yml", line: 21 },
      { audit: "unredacted-secrets", severity: "medium", confidence: "high", path: "action.yml", line: 1 },
    ] satisfies ZizmorFinding[]);
    assert.ok(!JSON.stringify(kept).includes("SECRET") && !JSON.stringify(kept).includes("annotation"));
    // A level zizmor might add later is unknown, which no check counts as a problem.
    assert.equal(reduceZizmor([printed("artipacked", "action.yml", 1, { severity: "Critical" })], files)[0].severity, "unknown");
  });

  test("every file in one run; when zizmor can't read one, each on its own, and that one is left out", async () => {
    const { dir, done } = folder({
      ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    steps:\n      - run: make\n        env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n",
      ".github/workflows/broken.yml": "this is not a workflow\n",
      "action.yml": `name: a\nruns:\n  using: composite\n  steps:\n    - run: echo \${{ fromJSON(secrets.X).y }}\n      shell: bash\n`,
    });
    const runs: { files: string[]; strict: boolean }[] = [];
    const restore = installMockZizmor({ onAudit: (r) => runs.push({ files: r.files, strict: r.strict }) });
    try {
      const good = await auditFiles("/mock/zizmor", dir, [".github/workflows/ci.yml", "action.yml"]);
      assert.deepEqual(runs, [{ files: [".github/workflows/ci.yml", "action.yml"], strict: true }], "one run when zizmor reads them all");
      assert.deepEqual(good.files, [".github/workflows/ci.yml", "action.yml"]);
      assert.deepEqual(
        good.findings.map((f) => `${f.audit} ${f.path}:${f.line}`),
        ["insecure-commands .github/workflows/ci.yml:7", "unredacted-secrets action.yml:5"],
      );

      runs.length = 0;
      const mixed = await auditFiles("/mock/zizmor", dir, [".github/workflows/broken.yml", ".github/workflows/ci.yml", "action.yml"]);
      assert.deepEqual(
        runs.map((r) => `${r.strict ? "all" : "one"}:${r.files.length}`),
        ["all:3", "one:1", "one:1", "one:1"],
      );
      assert.deepEqual(mixed.files, [".github/workflows/ci.yml", "action.yml"], "the file zizmor couldn't read isn't said to be audited");
      assert.deepEqual(mixed.findings, good.findings);
      assert.deepEqual(await auditFiles("/mock/zizmor", dir, []), { files: [], findings: [] });
    } finally {
      restore();
    }
    // Output that isn't the report is zizmor's failure, never "nothing found".
    const garbled = installMockZizmor({ garbled: true });
    try {
      await assert.rejects(() => auditFiles("/mock/zizmor", dir, ["action.yml"]), /wasn't the report Keelson reads/);
    } finally {
      garbled();
      done();
    }
  });

  test("the stand-in prints what the real one does: the file's text with each finding, and nothing for an ignore comment", () => {
    const { dir, done } = folder({
      "a.yml": "on: push\njobs:\n  a:\n    env:\n      ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n    steps:\n      - run: make secret-target\n",
      "b.yml": "on: push\njobs:\n  a:\n    env:\n      ACTIONS_ALLOW_UNSECURE_COMMANDS: true # zizmor: ignore[insecure-commands]\n",
    });
    try {
      const out = JSON.parse(mockZizmor(dir, ["a.yml", "b.yml"], true));
      assert.deepEqual(
        out.map((f: any) => `${f.ident} ${f.locations.at(-1).symbolic.key.Local.verbatim_path}`),
        ["insecure-commands a.yml"],
      );
      assert.match(JSON.stringify(out), /secret-target/, "the report holds workflow text, which is why it is reduced");
      assert.ok(!JSON.stringify(reduceZizmor(out, ["a.yml", "b.yml"])).includes("secret-target"));
    } finally {
      done();
    }
  });
});

const IDS = {
  env: "ENV",
  commands: "CMD",
  bots: "BOT",
  conditions: "IF",
  cache: "CACHE",
  artifacts: "ART",
  registry: "REG",
  unmasked: "MASK",
  typosquat: "TYPO",
  archived: "OLD",
} as const satisfies ZizmorCheckIds<string>;
const WORDING = { name: "Test Actions", docs: {}, top: "critical" as const };
const PUBLIC: WorkflowTarget = { name: "app", visibility: "public", defaultBranch: "main" };
const PRIVATE: WorkflowTarget = { name: "app", visibility: "private", defaultBranch: "main" };
const DIR = ".github/workflows";

type Found = [audit: ZizmorAudit, path: string, line: number, severity?: ZizmorLevel, confidence?: ZizmorLevel];
const scanOf = (files: string[], found: Found[]): ZizmorScan =>
  audited(
    files,
    found.map(([audit, path, line, severity = "high", confidence = "high"]) => ({ audit, severity, confidence, path, line })),
  );

/** One repository's workflows (path → text) with what zizmor found in them; every file is audited unless `files` says which. */
function input(
  texts: Record<string, string>,
  found: Found[],
  o: { repo?: WorkflowTarget; dirs?: string[]; files?: string[]; noAudit?: boolean } = {},
): WorkflowInput {
  const repo = o.repo ?? PUBLIC;
  const workflows = Object.entries(texts)
    .filter(([path]) => /\/workflows\//.test(path))
    .map(([path, text]) => readWorkflow(path, text));
  const deps: DependencyInventory = {
    repos: [
      {
        repo: repo.name,
        generatedAt: 0,
        languages: null,
        parts: [],
        packages: null,
        actions: [],
        partial: false,
        workflows,
        ...(o.noAudit ? {} : { zizmor: scanOf(o.files ?? Object.keys(texts), found) }),
      },
    ],
    tools: { syft: null, grype: null, grant: null },
    dbBuilt: null,
  };
  return {
    dependencies: deps,
    org: "Example",
    repos: [repo],
    dirs: o.dirs ?? [DIR],
    defaultToken: "read",
    permissions: true,
    checkoutGuard: true,
    selfHosted: (j) => !!j.runsOn?.includes("self-hosted"),
    oidc: true,
    link: (_r, path, line) => `https://example.test/${path}#L${line}`,
  };
}

function results(i: WorkflowInput): (EvalInput & { id: string })[] {
  const out: (EvalInput & { id: string })[] = [];
  reportZizmor(IDS, i, WORDING, (id, e) => out.push({ id, ...e }));
  return out;
}
const failing = (i: WorkflowInput) =>
  results(i)
    .filter((r) => !r.pass)
    .map((r) => `${r.id} ${r.resource} ${r.severity}`);
const X = `${DIR}/x.yml`;

/** The label workflow with its job limited to the repository's own people. */
const INSIDERS = LABEL_WORKFLOW.replace("  label:\n", "  label:\n    if: github.event.pull_request.author_association == 'MEMBER'\n");
/** The same events, for pull requests only: a fork's run holds nothing. */
const PR_ONLY = LABEL_WORKFLOW.replace("pull_request_target", "pull_request");

describe("zizmor's audits as checks", () => {
  test("every check reports a pass or a failure per audited file, one finding per file whatever the lines", () => {
    const clean = results(input({ [X]: BUILD_WORKFLOW }, []));
    assert.deepEqual(clean.map((r) => r.id).sort(), Object.values(IDS).sort(), "each check passes the file");
    assert.ok(clean.every((r) => r.pass && r.resource === "app/.github/workflows/x.yml" && r.zone === "app"));

    const twice = results(
      input({ [X]: BUILD_WORKFLOW }, [
        ["insecure-commands", X, 5],
        ["insecure-commands", X, 8],
      ]),
    ).filter((r) => !r.pass);
    assert.equal(twice.length, 1);
    assert.match(twice[0].detail!, /lines 5, 8/);
    assert.equal(twice[0].confidence, "likely");
    assert.equal(twice[0].link, `https://example.test/${X}#L5`, "the link goes to the first line");
    const chain = twice[0].evidence!.chain!;
    assert.deepEqual(chain[0], { label: "Workflow", value: X });
    assert.ok(chain.some((s) => s.label === "zizmor" && s.value === "insecure-commands at line 8 (its severity high, confidence high)"));
    assert.match(chain.at(-1)!.value, /^zizmor 1\.33\.1, from the file's text/);
  });

  test("a write to GITHUB_ENV counts only in a job someone outside can start, rated by what the job holds", () => {
    const env: Found = ["github-env", X, 11, "high", "low"];
    // A public repository's job with a token that can write: one step under a script injection there (critical).
    assert.deepEqual(failing(input({ [X]: LABEL_WORKFLOW }, [env])), ["ENV app/.github/workflows/x.yml high"]);
    assert.deepEqual(failing(input({ [X]: LABEL_WORKFLOW }, [env], { repo: PRIVATE })), ["ENV app/.github/workflows/x.yml medium"]);
    const r = results(input({ [X]: LABEL_WORKFLOW }, [env])).find((x) => !x.pass)!;
    assert.match(r.detail!, /Job label writes to GITHUB_ENV or GITHUB_PATH at line 11; pull_request_target can start it, holding a token that can write/);
    assert.ok(
      r.evidence!.chain!.some((s) => s.label === "Started by" || s.label === "Job"),
      JSON.stringify(r.evidence),
    );
    // The repository's own people only, or a pull request's own run: nothing to report, and the check passes the file.
    for (const text of [INSIDERS, PR_ONLY, BUILD_WORKFLOW]) {
      const out = results(input({ [X]: text }, [["github-env", X, text === INSIDERS ? 12 : 8, "high", "low"]]));
      assert.equal(out.find((x) => x.id === "ENV")!.pass, true, text.split("\n")[0]);
    }
    // In a composite action zizmor can't say who runs it, and neither can Keelson: not judged there at all.
    const action = results(
      input({ [X]: BUILD_WORKFLOW, "tools/action.yml": "runs:\n  using: composite\n" }, [["github-env", "tools/action.yml", 4, "high", "low"]]),
    );
    assert.ok(!action.some((x) => x.id === "ENV" && x.resource === "app/tools/action.yml"));
    assert.ok(
      action.some((x) => x.id === "CMD" && x.resource === "app/tools/action.yml" && x.pass),
      "the checks zizmor runs on actions do pass it",
    );
  });

  test("what zizmor rates informational or isn't sure of is not a finding, except a look-alike action name", () => {
    const quiet: Found[] = [
      ["artipacked", X, 7, "medium", "low"],
      ["insecure-commands", X, 8, "high", "low"],
      ["unsound-contains", X, 8, "info", "high"],
      ["unredacted-secrets", X, 8, "unknown", "high"],
      ["cache-poisoning", X, 7, "high", "low"],
      // These three only ever confirm Keelson's own workflow checks.
      ["dangerous-triggers", X, 2, "high", "medium"],
      ["unsafe-checkout", X, 7],
      ["template-injection", X, 8],
    ];
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, quiet)), []);
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, [["typosquat-uses", X, 7, "high", "low"]])), ["TYPO app/.github/workflows/x.yml high"]);
    // Never above zizmor's own severity, and an archived action is low whatever zizmor says.
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, [["unsound-condition", X, 8, "low", "high"]])), ["IF app/.github/workflows/x.yml low"]);
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, [["archived-uses", X, 7, "medium", "high"]])), ["OLD app/.github/workflows/x.yml low"]);
    const both = results(
      input({ [X]: BUILD_WORKFLOW }, [
        ["unsound-condition", X, 6],
        ["unsound-contains", X, 8],
      ]),
    ).find((r) => !r.pass)!;
    assert.equal(both.detail, "The condition at line 6 is always true; the condition at line 8 matches more than the values it lists");
  });

  test("a cache: saved by a job an outsider starts, or restored by a release only when an outsider can run code in the repository", () => {
    const P = `${DIR}/pwn.yml`;
    assert.deepEqual(failing(input({ [X]: LABEL_WORKFLOW }, [["cache-poisoning", X, 11]])), ["CACHE app/.github/workflows/x.yml high"]);
    // Keelson reads that job as closed to outsiders: zizmor's trigger alone isn't enough.
    assert.deepEqual(failing(input({ [X]: INSIDERS }, [["cache-poisoning", X, 12]])), []);
    // A release's restore is zizmor's guess. On its own it says nothing…
    const release: Found = ["cache-poisoning", X, 7, "high", "low"];
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, [release])), []);
    // …and with a job in the same repository where an outsider runs code, it is how that reaches a release.
    const withFoothold = results(input({ [X]: BUILD_WORKFLOW, [P]: PWN_WORKFLOW }, [release])).filter((r) => !r.pass);
    assert.deepEqual(
      withFoothold.map((r) => `${r.id} ${r.resource} ${r.severity}`),
      ["CACHE app/.github/workflows/x.yml medium"],
    );
    assert.match(withFoothold[0].detail!, /an outsider can run code in job test of \.github\/workflows\/pwn\.yml/);
  });

  test("a condition that trusts a bot by github.actor matters where the run holds the repository's token", () => {
    const bot: Found = ["bot-conditions", X, 9];
    assert.deepEqual(failing(input({ [X]: LABEL_WORKFLOW }, [bot])), ["BOT app/.github/workflows/x.yml high"]);
    assert.deepEqual(failing(input({ [X]: PR_ONLY }, [bot])), [], "on pull_request a fork's run holds nothing worth the trick");
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, [["bot-conditions", X, 6]])), []);
    // Keelson's own workflow checks read such a condition as "the repository's own people": this check is what speaks for the job.
    const GATED = LABEL_WORKFLOW.replace("  label:\n", "  label:\n    if: github.actor == 'dependabot[bot]'\n");
    const own: (EvalInput & { id: string })[] = [];
    const i = input({ [X]: GATED }, [["bot-conditions", X, 9]]);
    reportWorkflows(
      { untrusted: "PWN", injection: "INJ" },
      i,
      { name: "Test", docs: { untrusted: "", injection: "" }, top: { untrusted: "critical", injection: "critical" } },
      (id, e) => own.push({ id, ...e }),
    );
    assert.deepEqual(own, [], "the workflow checks see no job an outsider starts");
    assert.deepEqual(failing(i), ["BOT app/.github/workflows/x.yml high"]);
    // A platform without such bots leaves the check out.
    const { bots: _, ...withoutBots } = IDS;
    const out: string[] = [];
    reportZizmor(withoutBots, i, WORDING, (id) => out.push(id));
    assert.ok(out.length && !out.includes("BOT"));
    assert.ok(!("BOT" in zizmorCheckMeta(withoutBots, ["manifests", "zizmor"], WORDING)));
  });

  test("a registry password and a leaked checkout token are worse where anyone can read the repository", () => {
    const found: Found[] = [
      ["hardcoded-container-credentials", X, 5],
      ["artipacked", X, 7],
    ];
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, found)), ["ART app/.github/workflows/x.yml high", "REG app/.github/workflows/x.yml critical"]);
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, found, { repo: PRIVATE })), [
      "ART app/.github/workflows/x.yml medium",
      "REG app/.github/workflows/x.yml high",
    ]);
  });

  test("only the folder the platform runs is judged, and what zizmor didn't audit is never passed", () => {
    const GITEA = ".gitea/workflows/x.yml";
    const dirs = [".gitea/workflows", DIR];
    const found: Found[] = [
      ["insecure-commands", GITEA, 5],
      ["insecure-commands", X, 5],
    ];
    // Gitea Actions runs .gitea/workflows when it holds a workflow, and .github/workflows only otherwise.
    assert.deepEqual(failing(input({ [GITEA]: BUILD_WORKFLOW, [X]: BUILD_WORKFLOW }, found, { dirs })), ["CMD app/.gitea/workflows/x.yml high"]);
    assert.ok(!results(input({ [GITEA]: BUILD_WORKFLOW, [X]: BUILD_WORKFLOW }, found, { dirs })).some((r) => r.resource?.includes(".github/")));
    assert.deepEqual(failing(input({ [X]: BUILD_WORKFLOW }, [found[1]], { dirs })), ["CMD app/.github/workflows/x.yml high"]);
    // A repository zizmor hasn't audited, and a file it couldn't read: no result, so nothing passes.
    assert.deepEqual(results(input({ [X]: BUILD_WORKFLOW }, [], { noAudit: true })), []);
    const partial = results(input({ [X]: BUILD_WORKFLOW, [`${DIR}/broken.yml`]: BUILD_WORKFLOW }, [], { files: [X] }));
    assert.ok(partial.length && partial.every((r) => r.resource === "app/.github/workflows/x.yml"));
    assert.ok(!partial.some((r) => r.resource?.includes("broken")));
  });

  test("every check names zizmor's source beside the workflow files, on both platforms, under each platform's IDs", () => {
    const github = GITHUB_CHECKS.filter((c) => (c.requires as string[] | undefined)?.includes("zizmor"));
    const giteaChecks = GITEA_CHECKS.filter((c) => (c.requires as string[] | undefined)?.includes("zizmor"));
    assert.deepEqual(
      github.map((c) => c.id),
      ["GAC-008", "GAC-009", "GAC-010", "GAC-011", "GAC-012", "GAC-013", "GAC-014", "GAC-015", "GAC-016", "GAC-017"],
    );
    assert.deepEqual(
      giteaChecks.map((c) => c.id),
      ["TEA-003", "TEA-004", "TEA-005", "TEA-006", "TEA-007", "TEA-008", "TEA-009", "TEA-010", "TEA-011"],
    );
    for (const c of [...github, ...giteaChecks]) {
      assert.deepEqual(c.requires, ["manifests", "zizmor"], c.id);
      assert.equal(c.reportedBy, undefined, `${c.id} is a check of Keelson's, scored like any other`);
    }
    // The same title under both IDs: one definition.
    assert.equal(github.find((c) => c.id === "GAC-009")!.title, giteaChecks.find((c) => c.id === "TEA-004")!.title);
    // Every audit Keelson reads is used: by a check, or to confirm one of Keelson's own.
    assert.equal(ZIZMOR_AUDITS.length, 14);
  });
});

describe("zizmor confirming Keelson's own workflow checks", () => {
  const X_PATH = ".github/workflows/x.yml";
  const SAFE = ".github/workflows/triage.yml";
  const inventory = (text: string, findings: ZizmorFinding[]) =>
    githubInventory({
      dependencies: dependencies([repoDeps({ workflows: [workflow(SAFE_WORKFLOW), workflow(text, X_PATH)], zizmor: audited([SAFE, X_PATH], findings) })]),
    });
  const f = (audit: ZizmorAudit, path: string, severity: ZizmorLevel = "high", confidence: ZizmorLevel = "high"): ZizmorFinding => ({
    audit,
    severity,
    confidence,
    path,
    line: 3,
  });

  test("a finding says that zizmor reports it too, and zizmor's audit is never a finding of its own", () => {
    const pwn = evaluateGithub(
      inventory(PWN_WORKFLOW, [
        f("dangerous-triggers", X_PATH, "high", "medium"),
        f("unsafe-checkout", X_PATH),
        f("dangerous-triggers", SAFE, "high", "medium"),
      ]),
      opts(),
    );
    const found = pwn.findings.filter((x) => !x.pass);
    assert.deepEqual(
      found.map((x) => x.checkId),
      ["GAC-006"],
      "the safe workflow's trigger, which zizmor flags too, is no finding",
    );
    assert.deepEqual(found[0].alsoReported, [
      { by: "zizmor", what: "dangerous-triggers" },
      { by: "zizmor", what: "unsafe-checkout" },
    ]);
    const injection = evaluateGithub(inventory(INJECTION_WORKFLOW, [f("template-injection", X_PATH), f("template-injection", SAFE, "info", "low")]), opts());
    assert.deepEqual(
      injection.findings.filter((x) => !x.pass).map((x) => [x.checkId, x.alsoReported]),
      [["GAC-007", [{ by: "zizmor", what: "template-injection" }]]],
    );
  });

  test("an informational result confirms nothing, another file's says nothing, and nothing is said without an audit", () => {
    const alsoOf = (findings: ZizmorFinding[] | null) => {
      const inv = findings
        ? inventory(INJECTION_WORKFLOW, findings)
        : githubInventory({
            dependencies: dependencies([repoDeps({ workflows: [workflow(SAFE_WORKFLOW), workflow(INJECTION_WORKFLOW, X_PATH)], zizmor: undefined })]),
          });
      return evaluateGithub(inv, opts()).findings.find((x) => x.checkId === "GAC-007" && !x.pass)!.alsoReported;
    };
    assert.equal(alsoOf([f("template-injection", X_PATH, "info", "low")]), undefined);
    assert.equal(alsoOf([f("template-injection", SAFE)]), undefined);
    assert.equal(alsoOf([f("unsafe-checkout", X_PATH)]), undefined, "an audit about running code doesn't confirm an injection");
    assert.equal(alsoOf(null), undefined);
  });

  test("zizmor isn't one of the platforms' detectors: its word doesn't count as a platform confirming a finding", () => {
    assert.equal(isPlatformDetector("zizmor"), false);
    assert.equal(isPlatformDetector("guardduty"), true);
    const ev = evaluateGithub(inventory(PWN_WORKFLOW, [f("unsafe-checkout", X_PATH)]), opts());
    assert.ok(ev.findings.some((x) => x.alsoReported?.length));
    assert.equal(ev.securityCenter.corroborated, 0);
  });
});

/** One scan of the mock GitHub organization through the scanner; given an earlier scan's context, it finds what that one kept. */
async function githubScan(o: Parameters<typeof installMockGithub>[0] = {}, existing?: ReturnType<typeof testRepo> & { scanner: Scanner }) {
  const blobs: string[] = [];
  const restore = installMockGithub({ ...o, onRequest: (u) => /\/git\/blobs\//.test(u.pathname) && blobs.push(u.pathname) });
  try {
    const ctx =
      existing ??
      (() => {
        const t = testRepo();
        seedGithub(t.repo, t.vault, { entity: "Mock Group" });
        return { ...t, scanner: new Scanner(t.repo, t.vault, () => {}) };
      })();
    const [result] = await ctx.scanner.start("test").done;
    const snap = JSON.parse(ctx.repo.scans.latest(MOCK_GITHUB_ACCOUNT)!.snapshot as string);
    const findings = ctx.repo.findings.forScan(result.scanId, ctx.repo.settings.get().slaDays);
    const cache = ctx.repo.cache.for(MOCK_GITHUB_ACCOUNT);
    const stored = [JSON.stringify(snap), JSON.stringify(findings), ...cache.keys("").map((k) => JSON.stringify(cache.get(k)))].join("\n");
    return { ctx, snap, findings, stored, blobs };
  } finally {
    restore();
  }
}
const zizmorIds = (provider: ProviderId) =>
  (provider === "github" ? GITHUB_CHECKS : GITEA_CHECKS).filter((c) => (c.requires as string[] | undefined)?.includes("zizmor")).map((c) => c.id);

/** Text that is only in the mock repositories' workflow files, and so in what the stand-in zizmor prints. */
const WORKFLOW_TEXT = ["mock-registry-password", "gh pr merge --auto", "gh pr view", "NODE_ENV::production", "npm publish", "node scripts/label.js"];

describe("a GitHub scan with zizmor", () => {
  test("audits the workflows and composite actions the SBOM fetched, and keeps none of their text", async () => {
    const runs: { files: string[]; strict: boolean }[] = [];
    const { snap, findings, stored } = await githubScan({ zizmor: { onAudit: (r) => runs.push({ files: r.files, strict: r.strict }) } });
    assert.equal(snap.coverage.find((c: any) => c.key === "zizmor").ok, true);
    // One run per repository that has such files, each given only workflows and action files, by their paths in the repository.
    const given = runs.flatMap((r) => r.files);
    assert.ok(runs.length >= 2 && runs.every((r) => r.strict));
    assert.ok(given.includes(".github/workflows/publish.yml") && given.includes(".github/actions/setup/action.yml"));
    assert.ok(
      given.every((p) => /^\.github\/workflows\/[^/]+\.yml$|(^|\/)action\.yml$/.test(p)),
      `only workflows and actions: ${given.join(", ")}`,
    );
    const by = (id: string) => findings.filter((x) => x.checkId === id).map((x) => `${x.resource} ${x.severity} ${x.confidence}`);
    assert.deepEqual(by("GAC-008"), ["web/.github/workflows/pr-labels.yml high likely"]);
    assert.deepEqual(by("GAC-009"), ["web/.github/actions/setup/action.yml high likely"], "a composite action is audited too");
    assert.deepEqual(by("GAC-010"), ["web/.github/workflows/automerge.yml high likely"]);
    assert.deepEqual(by("GAC-011"), ["web/.github/workflows/publish.yml medium likely"]);
    // The pull request job saves a cache, and the release restores one where an outsider can run code (preview.yml).
    assert.deepEqual(by("GAC-012").sort(), ["web/.github/workflows/pr-labels.yml high likely", "web/.github/workflows/publish.yml medium likely"]);
    assert.deepEqual(by("GAC-014"), ["web/.github/workflows/publish.yml critical likely"], "a public repository's file");
    assert.deepEqual(by("GAC-015"), ["web/.github/workflows/publish.yml medium likely"]);
    assert.deepEqual(by("GAC-016"), ["web/.github/workflows/publish.yml high likely"]);
    assert.deepEqual([...by("GAC-013"), ...by("GAC-017")], [], "nothing in the mock for these two");
    // Keelson's own findings say that zizmor reports them too; zizmor's unpinned-uses and the like are nowhere.
    const own = findings
      .filter((x) => x.checkId === "GAC-006" || x.checkId === "GAC-007")
      .map((x) => [x.checkId, (x.evidence?.alsoReported ?? []).map((a) => a.what)]);
    assert.deepEqual(own, [
      ["GAC-006", ["dangerous-triggers", "unsafe-checkout"]],
      ["GAC-007", ["template-injection"]],
    ]);
    assert.ok(!stored.includes("unpinned-uses"));
    // The stand-in prints the lines of each file with its findings, as zizmor does. None of it is stored.
    for (const text of WORKFLOW_TEXT) assert.ok(!stored.includes(text), `"${text}" was stored`);
    assert.ok(!stored.includes("may allow code execution") && !stored.includes("docs.zizmor.sh"), "nor zizmor's own words about the lines");
    // The checks are scored like any other, and pass the files that are fine.
    assert.ok(snap.checks["GAC-009"].evaluated > snap.checks["GAC-009"].failed);
  });

  test("an unchanged repository isn't audited again, and a newer zizmor audits it again from its workflows alone", async () => {
    let runs = 0;
    const first = await githubScan({ zizmor: { onAudit: () => runs++ } });
    assert.ok(runs >= 2);
    const total = first.blobs.length;
    runs = 0;
    const second = await githubScan({ zizmor: { onAudit: () => runs++ } }, first.ctx);
    assert.equal(runs, 0, "the audit is kept with the SBOM");
    assert.equal(second.blobs.length, 0);
    const key = (x: { checkId: string; resource: string }) => `${x.checkId} ${x.resource}`;
    assert.deepEqual(second.findings.map(key).sort(), first.findings.map(key).sort());

    const third = await githubScan({ zizmor: { version: "1.34.0", onAudit: () => runs++ } }, first.ctx);
    assert.ok(runs >= 2, "a newer zizmor knows more");
    assert.ok(third.blobs.length > 0 && third.blobs.length < total, "only workflows and action files are fetched for it");
    assert.match(JSON.stringify(third.findings.find((x) => x.checkId === "GAC-009")!.evidence), /zizmor 1\.34\.0/);
    assert.deepEqual(third.findings.map(key).sort(), first.findings.map(key).sort());
  });

  test("without zizmor its checks are skipped, never passed, and say what is missing; Keelson's own workflow checks still run", async () => {
    for (const zz of [{ missing: true }, { garbled: true }, { fail: "zizmor failed: out of memory" }]) {
      const { snap, findings } = await githubScan({ zizmor: zz });
      const gap = snap.coverage.find((c: any) => c.key === "zizmor");
      assert.equal(gap.ok, false, JSON.stringify(zz));
      assert.equal(gap.permission, toolNeed("zizmor"));
      for (const id of zizmorIds("github")) assert.equal(snap.checks[id], undefined, `${id} was evaluated without zizmor`);
      assert.ok(!findings.some((x) => zizmorIds("github").includes(x.checkId as never)));
      const own = findings.filter((x) => x.checkId === "GAC-006" || x.checkId === "GAC-007");
      assert.equal(own.length, 2);
      assert.ok(own.every((x) => !x.evidence?.alsoReported?.length));
      assert.ok(
        snap.coverage.filter((c: any) => ["manifests", "syft", "grype", "grant"].includes(c.key)).every((c: any) => c.ok),
        "the SBOM doesn't depend on it",
      );
    }
    const missing = (await githubScan({ zizmor: { missing: true } })).snap.coverage.find((c: any) => c.key === "zizmor");
    assert.match(missing.error ?? missing.message ?? JSON.stringify(missing), /isn't installed where Keelson runs/);
  });

  // GitHub runs this; zizmor's YAML parser refuses it because the list closes at its key's own indent.
  const WRAPPED = [
    "on: push",
    "jobs:",
    "  a:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: mock-actions/renovate@v1",
    "        env:",
    "          RULES: '[",
    '            {"host": "registry.example.com"}',
    "          ]'",
    "          ACTIONS_ALLOW_UNSECURE_COMMANDS: true",
    "",
  ].join("\n");
  const WRAPPED_PATH = ".github/workflows/renovate.yml";
  const gapOf = (snap: any, key: string) => snap.coverage.find((c: any) => c.key === key && !c.ok);

  test("a file whose YAML only GitHub accepts is audited all the same, at the lines it has there", async () => {
    // One such file in one repository skipped all ten checks for a real organization (2026-12-22).
    const { snap, findings } = await githubScan({ files: { web: { [WRAPPED_PATH]: WRAPPED } } });
    assert.deepEqual([gapOf(snap, "zizmor"), gapOf(snap, "zizmorFiles")], [undefined, undefined]);
    const found = findings.find((x) => x.checkId === "GAC-009" && x.resource === `web/${WRAPPED_PATH}`)!;
    assert.ok(found.evidence?.chain?.some((s) => s.value.includes("insecure-commands at line 11 ")));
  });

  test("a file it can't be made to load is named, and every other file is still judged", async () => {
    const o = { files: { web: { [WRAPPED_PATH]: WRAPPED } }, zizmor: { refuse: /renovate\.yml$/ } };
    const first = await githubScan(o);
    const usual = await githubScan();
    const ids = zizmorIds("github");
    const of = (list: typeof usual.findings) => list.filter((x) => ids.includes(x.checkId as never)).map((x) => `${x.checkId} ${x.resource}`);
    assert.ok(of(usual.findings).length);
    assert.deepEqual(of(first.findings), of(usual.findings));
    for (const id of ids) assert.equal(first.snap.checks[id]?.evaluated, usual.snap.checks[id]?.evaluated, `${id}: the file isn't passed either`);
    // Kept with the audit, so the next scan says it too without running zizmor again.
    let runs = 0;
    const again = await githubScan({ ...o, zizmor: { ...o.zizmor, onAudit: () => runs++ } }, first.ctx);
    assert.equal(runs, 0);
    for (const { snap } of [first, again]) {
      assert.equal(gapOf(snap, "zizmor"), undefined);
      const gap = gapOf(snap, "zizmorFiles");
      assert.equal(gap.message, `Not audited: web/${WRAPPED_PATH} (zizmor's YAML parser refuses it).`);
      assert.equal(gap.permission, UNAUDITED_NEED);
      assert.deepEqual(gap.skippedChecks, []);
      assert.equal(coverageFix(gap).kind, "none", "nobody is sent to replace the App");
    }
  });

  test("when it fails on one repository only, the others are judged, and the next scan tries that one again", async () => {
    const { snap, findings, ctx } = await githubScan({ zizmor: { failOn: /release\.yml$/ } });
    assert.equal(gapOf(snap, "zizmor"), undefined);
    assert.equal(gapOf(snap, "zizmorFiles").message, "Not audited: every workflow in api (zizmor failed: exit code 101).");
    assert.ok(findings.some((x) => x.checkId === "GAC-014" && x.zone === "web"));
    const given: string[] = [];
    const next = await githubScan({ zizmor: { onAudit: (r) => given.push(...r.files) } }, ctx);
    assert.deepEqual(given, [".github/workflows/release.yml"]);
    assert.equal(gapOf(next.snap, "zizmorFiles"), undefined);
  });

  test("zizmor installed later audits what was already cached, without making an SBOM again", async () => {
    const first = await githubScan({ zizmor: { missing: true } });
    let syft = 0;
    let runs = 0;
    const second = await githubScan({ zizmor: { onAudit: () => runs++ }, anchore: { onSyft: () => syft++ } }, first.ctx);
    assert.ok(runs >= 2);
    assert.equal(syft, 0, "the SBOM is the one already made");
    assert.equal(second.snap.coverage.find((c: any) => c.key === "zizmor").ok, true);
    assert.ok(second.findings.some((x) => x.checkId === "GAC-014"));
  });
});

function accountRepo(id: string, provider: ProviderId) {
  const repo = new Repo(new Store(":memory:"));
  const entity = repo.entities.create("Mock Group");
  repo.accounts.add({ id, provider, name: null, entityId: entity.id, tokenId: "t", tokenKind: "user" });
  return repo;
}
const scanInput = (repo: Repo, id: string, token: string): ScanInput => ({
  token,
  account: repo.accounts.get(id)!,
  engine: { orgDomains: [], disabledChecks: new Set(), severityOverrides: {} },
  probeTakeovers: false,
  previous: null,
  cache: repo.cache.for(id),
  toolDir: null,
  onProgress: () => {},
});

describe("Gitea and GitLab", () => {
  test("Gitea's workflows are audited in the folder Gitea runs, and none of their text is stored", async () => {
    const given: string[] = [];
    const restore = installMockGitea({ zizmor: { onAudit: (r) => given.push(...r.files) } });
    try {
      const repo = accountRepo(MOCK_GITEA_ACCOUNT, "gitea");
      const out = await gitea.scan(scanInput(repo, MOCK_GITEA_ACCOUNT, MOCK_GITEA_TOKEN));
      assert.deepEqual(given.sort(), [
        ".gitea/workflows/ci.yml",
        ".gitea/workflows/release.yml",
        ".gitea/workflows/test-on-comment.yml",
        ".github/workflows/legacy.yml",
      ]);
      const failed = out.evaluation.findings.filter((x) => !x.pass && zizmorIds("gitea").includes(x.checkId as never));
      assert.deepEqual(failed.map((x) => `${x.checkId} ${x.resource} ${x.severity}`).sort(), [
        "TEA-005 web/.gitea/workflows/release.yml medium",
        "TEA-008 web/.gitea/workflows/release.yml critical",
      ]);
      // legacy.yml turns the retired commands on, in the folder Gitea doesn't run while .gitea/workflows holds a workflow.
      assert.ok(!out.evaluation.results.some((r) => r.resource.includes(".github/workflows/")));
      assert.deepEqual(out.evaluation.findings.find((x) => x.checkId === "TEA-001" && !x.pass)!.alsoReported, [{ by: "zizmor", what: "dangerous-triggers" }]);
      const cache = repo.cache.for(MOCK_GITEA_ACCOUNT);
      const stored = [JSON.stringify(out.snapshot), JSON.stringify(out.evaluation), ...cache.keys("").map((k) => JSON.stringify(cache.get(k)))].join("\n");
      for (const text of ["mock-registry-password", "make release", "name=CI::1"]) assert.ok(!stored.includes(text), `"${text}" was stored`);
      assert.ok(out.coverage.find((c) => c.key === "zizmor")!.ok);
    } finally {
      restore();
    }
    const without = installMockGitea({ zizmor: { missing: true } });
    try {
      const out = await gitea.scan(scanInput(accountRepo(MOCK_GITEA_ACCOUNT, "gitea"), MOCK_GITEA_ACCOUNT, MOCK_GITEA_TOKEN));
      assert.equal(out.coverage.find((c) => c.key === "zizmor")!.ok, false);
      assert.ok(!out.evaluation.results.some((r) => zizmorIds("gitea").includes(r.checkId as never)), "skipped, not passed");
      assert.ok(out.evaluation.findings.some((x) => x.checkId === "TEA-001" && !x.pass));
    } finally {
      without();
    }
    const refusing = installMockGitea({ zizmor: { refuse: /release\.yml$/ } });
    try {
      const out = await gitea.scan(scanInput(accountRepo(MOCK_GITEA_ACCOUNT, "gitea"), MOCK_GITEA_ACCOUNT, MOCK_GITEA_TOKEN));
      assert.ok(out.coverage.find((c) => c.key === "zizmor")!.ok);
      assert.match(out.coverage.find((c) => c.key === "zizmorFiles")!.message!, /^Not audited: web\/\.gitea\/workflows\/release\.yml /);
      const judged = out.evaluation.results.filter((r) => zizmorIds("gitea").includes(r.checkId as never)).map((r) => r.resource);
      assert.ok(judged.length && !judged.some((r) => r.endsWith("release.yml")), "the others are judged, and it isn't passed");
    } finally {
      refusing();
    }
  });

  test("GitLab runs no Actions workflows: zizmor is never started for it, and it is no data source there", async () => {
    let runs = 0;
    const restoreZizmor = installMockZizmor({ onAudit: () => runs++ });
    const restore = installMockGitlab();
    try {
      const out = await gitlab.scan(scanInput(accountRepo(MOCK_GITLAB_ACCOUNT, "gitlab"), MOCK_GITLAB_ACCOUNT, MOCK_GITLAB_TOKEN));
      assert.equal(runs, 0);
      assert.ok(!out.coverage.some((c) => (c.key as string) === "zizmor"));
      assert.ok(
        out.coverage.some((c) => c.key === "syft" && c.ok),
        "its SBOMs are made as before",
      );
    } finally {
      restore();
      restoreZizmor();
    }
  });
});

test("zizmor is one of the scanners Keelson runs, in the image", () => {
  assert.equal(SCANNER_TOOLS.zizmor.name, "zizmor");
  assert.equal(SCANNER_TOOLS.zizmor.variable, "KEELSON_ZIZMOR");
  assert.equal(SCANNER_TOOLS.zizmor.inImage, true);
  assert.equal(MOCK_ZIZMOR_VERSION, "1.33.1", "the mock says it is the version the image pins");
});
