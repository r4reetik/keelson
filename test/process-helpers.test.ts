// killAtEnd (test/helpers/process.ts): a test that starts a process which keeps itself
// alive, and then fails, must still let its file and the whole run end. Without it, one
// failed wait in data-sqlite.test.ts held a release's `npm run check` open for hours.
// describeProcess says what a process a test waited on was doing.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { describeProcess, killAtEnd } from "./helpers/process.ts";

const helper = pathToFileURL(join(import.meta.dirname, "helpers/process.ts")).href;

/** Runs one test file in its own `node --test` and says how it ended, or null when it hadn't within `ms`. */
async function runFile(body: string, ms: number): Promise<{ code: number | null; out: string } | null> {
  const dir = mkdtempSync(join(tmpdir(), "keelson-killatend-"));
  const file = join(dir, "fixture.test.ts");
  writeFileSync(file, body);
  // Without the marker `node --test` gives the files it runs, so this run is one of its own, not a part of ours.
  const { NODE_TEST_CONTEXT: _, ...env } = process.env;
  const run = spawn(process.execPath, ["--test", "--test-reporter=tap", file], { stdio: ["ignore", "pipe", "pipe"], env });
  let out = "";
  run.stdout.on("data", (b: Buffer) => {
    out += b.toString();
  });
  try {
    return await new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), ms);
      run.once("exit", (code) => {
        clearTimeout(timer);
        resolve({ code, out });
      });
    });
  } finally {
    // The run, and the child its test started, go with this test whatever it found.
    if (run.exitCode === null && run.signalCode === null) run.kill("SIGKILL");
    for (const [, pid] of out.matchAll(/CHILD (\d+)/g)) {
      try {
        process.kill(Number(pid), "SIGKILL");
      } catch {
        // Already gone.
      }
    }
    rmSync(dir, { recursive: true, force: true });
  }
}

const failing = (register: string) => `
  import { spawn } from "node:child_process";
  import { test } from "node:test";
  import { killAtEnd } from ${JSON.stringify(helper)};
  test("starts a process that keeps itself alive, then fails", (t) => {
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
    console.log("CHILD " + child.pid);
    ${register}
    throw new Error("the wait for something timed out");
  });
`;

test("a failed test's process is killed when the test ends, so its file and the run still end", async () => {
  const ended = await runFile(failing("killAtEnd(t, child);"), 30_000);
  assert.ok(ended, "the run ends");
  assert.equal(ended.code, 1, "with the test's failure");
  assert.match(ended.out, /the wait for something timed out/);
});

test("without it, the same file never ends: the case killAtEnd is for", async () => {
  // Shown with a short wait: the run is killed after it, with the child it left.
  assert.equal(await runFile(failing(""), 3_000), null);
});

test("a process that already exited is left alone", async (t) => {
  const child = spawn(process.execPath, ["-e", ""], { stdio: "ignore" });
  await new Promise((r) => child.once("exit", r));
  const kill = t.mock.method(child, "kill");
  await t.test("registers it", (inner) => {
    killAtEnd(inner, child);
  });
  assert.equal(kill.mock.callCount(), 0);
});

test("describeProcess names a process, its state and the processes below it, or says it isn't running", async (t) => {
  const code = `require("node:child_process").spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" }); setInterval(() => {}, 1000);`;
  const parent = killAtEnd(t, spawn(process.execPath, ["-e", code], { stdio: "ignore" }));
  const pid = parent.pid as number;
  let text = "";
  for (let i = 0; i < 500 && !/\n {2}\d+ \(parent /.test(text); i++) {
    await new Promise((r) => setTimeout(r, 10));
    text = describeProcess(pid);
  }
  const [own, below] = text.split("\n");
  assert.match(own, new RegExp(`^${pid} \\(parent ${process.pid}\\) [A-Z][^,]*, for [\\d:.-]+: `));
  assert.match(below ?? "", new RegExp(`^ {2}\\d+ \\(parent ${pid}\\) `), "the process it started, one level in");
  // Its own child is killed with it only by the group: kill it first, then the parent.
  process.kill(Number(below.trim().split(" ")[0]), "SIGKILL");
  parent.kill("SIGKILL");
  await new Promise((r) => parent.once("exit", r));
  assert.equal(describeProcess(pid), `${pid} isn't running`);
  assert.equal(describeProcess(undefined), "it has no pid: it was never started");
});
