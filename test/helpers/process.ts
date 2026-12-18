// Processes a test starts, killed when the test ends however it ends. A child that keeps
// itself alive (a helper with a timer, a writer waiting for its next message) holds the
// test file open after a failed assertion, and the file holds the whole `npm test` run:
// a release's checks once waited hours on one whose wait for its query process timed out.

import type { ChildProcess } from "node:child_process";
import type { TestContext } from "node:test";

/** Kills `child` with SIGKILL once the test ends, passed or failed, unless it has already exited. */
export function killAtEnd(t: TestContext, child: ChildProcess): ChildProcess {
  t.after(() => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  });
  return child;
}
