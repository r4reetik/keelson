// How the data layer starts its child processes: the writer and the SQLite query
// processes. A child gets only what it needs: its own heap limit, a working folder in
// Keelson's temporary folder, an environment without secrets (passwords travel in the
// writer's `init` message), and pipes the parent drains without ever keeping their text,
// since a child's output could hold what someone's SQL produced.

import { type ChildProcess, fork } from "node:child_process";
import { env } from "../../env.ts";

/** stdin closed; stdout and stderr piped to the parent, which drains them (drainOutput); IPC; fd 4 the result pipe (query
 *  processes only); fd 5 the watchdog's reason line. */
export const CHILD_STDIO = (resultPipe: boolean) => ["ignore", "pipe", "pipe", "ipc", resultPipe ? "pipe" : "ignore", "pipe"] as const;

/** Only what a child needs. Never a secret: passwords travel in the `init` message. */
export function childEnv(tempDir: string): NodeJS.ProcessEnv {
  const vars: NodeJS.ProcessEnv = { TZ: "UTC", SQLITE_TMPDIR: tempDir, TMPDIR: tempDir };
  if (process.env.PATH) vars.PATH = process.env.PATH;
  if (process.env.NODE_ENV) vars.NODE_ENV = process.env.NODE_ENV;
  const install = env("INSTALL");
  if (install) vars.KEELSON_INSTALL = install;
  return vars;
}

/** Starts a child with its own heap limit, in tempDir. It never passes the parent's execArgv: in development it holds --watch. */
export function forkChild(entry: string, o: { heapMb: number; tempDir: string; resultPipe: boolean }): ChildProcess {
  return fork(entry, [], {
    execPath: process.execPath,
    execArgv: [`--max-old-space-size=${o.heapMb}`],
    cwd: o.tempDir,
    env: childEnv(o.tempDir),
    serialization: "advanced",
    stdio: [...CHILD_STDIO(o.resultPipe)],
  });
}

/** What V8 prints when a heap reaches its limit ("… - JavaScript heap out of memory"). */
const HEAP_EXHAUSTED = "heap out of memory";

/** Reads a child's stdout and stderr line by line and counts them; never logs or keeps their text,
 *  except whether V8's "heap out of memory" line appeared. */
export function drainOutput(child: ChildProcess): { lines(): number; heapExhausted(): boolean } {
  let lines = 0;
  let exhausted = false;
  for (const stream of [child.stdout, child.stderr]) {
    if (!stream) continue;
    // Only the last few characters of the previous chunk are held, so the marker is found when a chunk splits it.
    let tail = "";
    // The stream's last line hasn't ended yet: it counts when the stream does.
    let open = false;
    stream.setEncoding("utf8");
    stream.on("data", (chunk: string) => {
      for (let i = chunk.indexOf("\n"); i !== -1; i = chunk.indexOf("\n", i + 1)) lines++;
      if (chunk.length) open = !chunk.endsWith("\n");
      if (exhausted) return;
      const text = tail + chunk;
      if (text.includes(HEAP_EXHAUSTED)) exhausted = true;
      tail = text.slice(-(HEAP_EXHAUSTED.length - 1));
    });
    stream.on("end", () => {
      if (open) lines++;
      open = false;
    });
    // A child killed with SIGKILL can close its pipes abruptly; that is its exit's business, not an error here.
    stream.on("error", () => {});
  }
  return { lines: () => lines, heapExhausted: () => exhausted };
}
