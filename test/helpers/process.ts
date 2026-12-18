// Processes a test starts, killed when the test ends however it ends. A child that keeps
// itself alive (a helper with a timer, a writer waiting for its next message) holds the
// test file open after a failed assertion, and the file holds the whole `npm test` run:
// a release's checks once waited hours on one whose wait for its query process timed out.
// And what a process is doing, for a test whose wait for it timed out to say.

import { type ChildProcess, execFileSync } from "node:child_process";
import type { TestContext } from "node:test";

/** Kills `child` with SIGKILL once the test ends, passed or failed, unless it has already exited. */
export function killAtEnd(t: TestContext, child: ChildProcess): ChildProcess {
  t.after(() => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  });
  return child;
}

/** One line for `pid` and each process below it: pid, parent, state (S sleeping, R running, T stopped, U waiting
 *  uninterruptibly, Z exited), how long it has run and the start of its command; or that it isn't running. */
export function describeProcess(pid: number | undefined): string {
  if (pid === undefined) return "it has no pid: it was never started";
  const rows = execFileSync("ps", ["-A", "-o", "pid=,ppid=,stat=,etime=,command="], { encoding: "utf8" })
    .split("\n")
    .map((line) => line.trim().split(/\s+/))
    .filter((f) => f.length >= 5)
    .map(([p, pp, stat, etime, ...command]) => ({ pid: Number(p), ppid: Number(pp), stat, etime, command: command.join(" ") }));
  const lines: string[] = [];
  const add = (p: number, depth: number) => {
    const row = rows.find((r) => r.pid === p);
    if (!row) return;
    lines.push(`${"  ".repeat(depth)}${row.pid} (parent ${row.ppid}) ${row.stat}, for ${row.etime}: ${row.command.slice(0, 100)}`);
    for (const child of rows.filter((r) => r.ppid === p)) add(child.pid, depth + 1);
  };
  add(pid, 0);
  return lines.length ? lines.join("\n") : `${pid} isn't running`;
}
