// How `npm test` runs the test files (package.json, test/helpers/file-process.ts): a file
// whose test left a process running still ends, says which, and takes it along, so one
// failed test can't hold `npm test`, `npm run check` or a release open with nothing on
// screen. And CI runs the tests in colour, as a terminal does: node --test then sets
// FORCE_COLOR in every test file, which once made a test's helper write its pid in colour,
// unread, in every run from a terminal and none in CI. Each fixture runs with the flags
// package.json's test script gives, so dropping one fails here.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { killBelow, type Left, processes, signalAll } from "./helpers/file-process.ts";

const ROOT = join(import.meta.dirname, "..");

/** The arguments `npm test` gives node, without the files it names. */
function testFlags(): string[] {
  const script = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { scripts: { test: string } }).scripts.test;
  const [node, ...args] = script.split(/\s+/);
  assert.equal(node, "node", "the test script runs node");
  return args.filter((a) => !a.includes("*"));
}

/** Processes on this machine whose command holds `marker`. */
const marked = (marker: string): Left[] => processes().filter((p) => p.command.includes(marker));

/** Runs one test file as `npm test` runs each of its files, and says how it ended, or null when it hadn't within `ms`. */
async function runAsNpmTest(body: string, ms = 60_000): Promise<{ code: number | null; out: string } | null> {
  const dir = mkdtempSync(join(tmpdir(), "keelson-test-runner-"));
  const file = join(dir, "fixture.test.ts");
  writeFileSync(file, body);
  // Without the marker node --test sets, this run is one of its own rather than a part of the one running this file.
  const { NODE_TEST_CONTEXT: _, ...env } = process.env;
  const run = spawn(process.execPath, [...testFlags(), file], { cwd: ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  for (const stream of [run.stdout, run.stderr]) {
    stream.setEncoding("utf8");
    stream.on("data", (chunk: string) => {
      out += chunk;
    });
  }
  try {
    return await new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), ms);
      run.once("close", (code) => {
        clearTimeout(timer);
        // In colour when this run is: the words are what's compared.
        resolve({ code, out: out.replace(/\x1b\[[0-9;]*m/g, "") });
      });
    });
  } finally {
    if (run.exitCode === null && run.signalCode === null) {
      killBelow(run.pid as number);
      run.kill("SIGKILL");
    }
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A test file whose test starts a process that starts another, both keeping themselves alive, waits until both run,
 *  then `end`s. */
const leaving = (marker: string, test: string, end: string) => `
  import { spawn } from "node:child_process";
  import { once } from "node:events";
  import { test } from "node:test";
  test(${JSON.stringify(test)}, async () => {
    const inner = ${JSON.stringify(`setInterval(() => {}, 1000); // ${marker}`)};
    const outer = \`const c = require("node:child_process").spawn(process.execPath, ["-e", \${JSON.stringify(inner)}], { stdio: "ignore" });
      c.on("spawn", () => process.stdout.write("both\\\\n")); \${inner}\`;
    const child = spawn(process.execPath, ["-e", outer], { stdio: ["ignore", "pipe", "ignore"] });
    const exited = once(child, "exit").then(([code]) => { throw new Error("the outer process exited (" + code + ")"); });
    await Promise.race([once(child.stdout, "data"), exited]);
    ${end}
  });
`;

/** Waits for the processes holding `marker` to be gone, and says whether they were. */
async function goneWithin(marker: string, ms: number): Promise<boolean> {
  const end = Date.now() + ms;
  while (marked(marker).length) {
    if (Date.now() > end) return false;
    await new Promise((r) => setTimeout(r, 50));
  }
  return true;
}

test("a file whose test failed with processes still running ends, says which, and takes them with it", async () => {
  const marker = `keelson-left-${randomUUID()}`;
  try {
    const ended = await runAsNpmTest(leaving(marker, "starts processes, then fails", `throw new Error("the wait for its answer timed out");`));
    assert.ok(ended, "the run ends: without --test-force-exit it waits for the processes forever");
    assert.equal(ended.code, 1);
    assert.match(ended.out, /the wait for its answer timed out/, "with the test's own failure");
    assert.match(ended.out, /fixture\.test\.ts ended with 2 processes it started still running, killed now/);
    assert.ok(await goneWithin(marker, 5000), "neither process outlives the run");
  } finally {
    signalAll(marked(marker));
  }
});

test("a test that passes but leaves a process running fails its file, naming the process", async () => {
  const marker = `keelson-left-${randomUUID()}`;
  try {
    const ended = await runAsNpmTest(leaving(marker, "starts processes and passes", ""));
    assert.ok(ended, "the run ends");
    assert.equal(ended.code, 1);
    assert.match(ended.out, /✔ starts processes and passes/);
    assert.match(ended.out, /ended with 2 processes it started still running, killed now:\n {2}\d+ \(parent \d+\): .*node -e/);
    assert.ok(await goneWithin(marker, 5000));
  } finally {
    signalAll(marked(marker));
  }
});

test("a file that stops what it starts passes, though it killed it an instant before it ended", async () => {
  const marker = `keelson-left-${randomUUID()}`;
  try {
    const body = `
      import { spawn } from "node:child_process";
      import { test } from "node:test";
      test("starts a process and kills it as it ends", () => {
        const child = spawn(process.execPath, ["-e", ${JSON.stringify(`setInterval(() => {}, 1000); // ${marker}`)}], { stdio: "ignore" });
        child.kill("SIGKILL");
      });
    `;
    const ended = await runAsNpmTest(body);
    assert.ok(ended, "the run ends");
    assert.equal(ended.code, 0, ended.out);
    assert.doesNotMatch(ended.out, /still running/);
  } finally {
    signalAll(marked(marker));
  }
});

test("CI runs the tests in colour, as a terminal does", () => {
  // node --test sets FORCE_COLOR in every test file when it writes to a colour terminal, and never in CI's log unless
  // asked: a test that reads a child's output must read it in colour too.
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  const steps = [...ci.matchAll(/\n( +)- run: npm test\n((?:\1 {2}.*\n)*)/g)];
  assert.equal(steps.length, 2, "the test job and the PostgreSQL job");
  for (const [, , rest] of steps) assert.match(rest, /env:\n\s+FORCE_COLOR: "1"\n/);
});
