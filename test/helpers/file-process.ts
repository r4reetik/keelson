// Loaded into every test file's process by `npm test` (its --import). The run also has
// --test-force-exit, so a file's process exits once its tests and hooks have ended, even
// while a process it started is still running: a helper that keeps itself alive, or a
// server a failed test never stopped. Without the flag that file never ends, and nor do
// `npm test`, `npm run check` or a release, with nothing on screen to say why, since the
// spec reporter shows a file's results only once the file ends. A release waited on one
// for hours. The flag alone would leave the process running after the run instead, so
// this takes every process the file started, and theirs, with it when it exits, and names
// them: a test that leaves one behind fails its file, whatever its own assertions said.
//
// It also hides the scanners installed on this machine (Trivy, Syft…) from every test file.
// Tests use the mocks; one that lost its mock found the maintainer's real Trivy, passed there,
// and failed only on GitHub, which has none, after the release's tag was already pushed.

import { spawnSync } from "node:child_process";
import { relative } from "node:path";
import { SCANNER_TOOLS } from "../../src/shared/tools.ts";

/** A process, as `ps` shows it. */
export type Left = { pid: number; ppid: number; command: string };

/** The processes in what `ps` printed, without the one numbered `self`. Exited ones that haven't been reaped yet (Z) are
 *  left out, and so are ones macOS says are on their way out (E among the letters of their state): there is nothing left
 *  to kill. The `ps` run a moment before is often still one of those on a busy machine, and counting it failed files,
 *  and with them a check or a release, that had left nothing behind. */
export function running(printed: string, self?: number): Left[] {
  return printed
    .split("\n")
    .map((line) => /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/.exec(line))
    .filter((m): m is RegExpExecArray => m !== null && !/^Z|E/.test(m[3]) && Number(m[1]) !== self)
    .map((m) => ({ pid: Number(m[1]), ppid: Number(m[2]), command: m[4] }));
}

/** Every running process, from `ps` (macOS and Linux), without `ps` itself. */
export function processes(): Left[] {
  const ps = spawnSync("ps", ["-A", "-o", "pid=,ppid=,stat=,command="], { encoding: "utf8" });
  if (ps.error) throw ps.error;
  if (ps.status !== 0) throw new Error(`ps exited with ${ps.status ?? ps.signal}`);
  return running(ps.stdout, ps.pid);
}

/** Every process below `root`, children before their own children. */
export function processesBelow(root: number, all = processes()): Left[] {
  const below: Left[] = [];
  const queue = [root];
  for (let parent = queue.shift(); parent !== undefined; parent = queue.shift()) {
    for (const p of all) {
      if (p.ppid !== parent || p.pid === root) continue;
      queue.push(p.pid);
      below.push(p);
    }
  }
  return below;
}

/** Sends `signal` to each; one already gone is fine. */
export function signalAll(list: readonly Left[], signal: NodeJS.Signals = "SIGKILL"): void {
  for (const p of list) {
    try {
      process.kill(p.pid, signal);
    } catch {
      // Gone already.
    }
  }
}

/** Waits `ms` without returning to the event loop, which an "exit" listener can't. */
function pause(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** How long a process killed just before its file ended may take to go; one still there after that was left behind. */
export const GRACE_MS = 250;

/** Kills every process below `root`, and theirs, and gives what it killed. Each is stopped first and the list read
 *  again, until no new one appears: a stopped process can't start another, so none is left between the last look and
 *  the kill. */
export function killBelow(root: number): Left[] {
  const stopped = new Map<number, Left>();
  for (let round = 0; round < 20; round++) {
    const fresh = processesBelow(root).filter((p) => !stopped.has(p.pid));
    if (!fresh.length) break;
    signalAll(fresh, "SIGSTOP");
    for (const p of fresh) stopped.set(p.pid, p);
  }
  const killed = [...stopped.values()];
  signalAll(killed, "SIGKILL");
  return killed;
}

/** What a file whose tests left `left` behind says on stderr. */
export function leftMessage(file: string, left: readonly Left[]): string {
  const lines = left.map((p) => `  ${p.pid} (parent ${p.ppid}): ${p.command.replace(/\s+/g, " ").slice(0, 160)}`);
  return `${file} ended with ${left.length} process${left.length === 1 ? "" : "es"} it started still running, killed now:\n${lines.join("\n")}\nA test must stop what it starts, also when it fails: kill it in a finally block or t.after().\n`;
}

// Only in a test file's own process: `node --test` marks it, and the runner that starts the files doesn't load this.
if (process.env.NODE_TEST_CONTEXT) {
  const file = relative(process.cwd(), process.argv[1] ?? "a test file");
  // A path that isn't there, not "off": the mock scanners read "off" as a scanner turned off, and stand in otherwise.
  for (const [key, tool] of Object.entries(SCANNER_TOOLS)) process.env[tool.variable] = `/not-in-tests/${key}`;
  process.on("exit", () => {
    let left: Left[];
    try {
      if (!processesBelow(process.pid).length) return;
      // A test may have killed one an instant ago: only what is still there after a moment was left behind.
      pause(GRACE_MS);
      left = killBelow(process.pid);
    } catch (e) {
      // Without ps nothing can be checked here; the run still ends, by --test-force-exit.
      process.stderr.write(`${file}: couldn't check for processes it left running (${(e as Error).message}).\n`);
      return;
    }
    if (!left.length) return;
    process.stderr.write(leftMessage(file, left));
    process.exitCode = 1;
  });
}
