// The writer process's entry: forked by the data plane's WriterHost, it lowers its
// own priority, picks its sink from the `init` message, starts the watchdog thread, and
// brings the SQL data up to date with the control store as changes arrive. Its errors leave
// as their class only, never their text, which could hold scanned data.

import { writeFileSync } from "node:fs";
import { setPriority } from "node:os";
import type { FromWriter, ToWriter } from "../child/ipc.ts";
import { startWatchdog } from "../child/watchdog.ts";
import { ControlReader } from "./control.ts";
import { pgSink } from "./pg-sink.ts";
import type { Sink, SinkHooks } from "./sink.ts";
import { sqliteSink } from "./sqlite-sink.ts";
import { Writer } from "./writer.ts";

const send = (m: FromWriter): void => {
  if (process.connected) process.send?.(m);
};

/** Sends `fatal` and exits once it has left: an exit straight after send() loses a message queued behind a large one. */
function fatal(e: unknown): void {
  const error = e instanceof Error ? e.name || "Error" : typeof e;
  if (!process.connected || !process.send) process.exit(1);
  setTimeout(() => process.exit(1), 1_000).unref();
  try {
    process.send({ t: "fatal", error } satisfies FromWriter, () => process.exit(1));
  } catch {
    process.exit(1);
  }
}

process.on("uncaughtException", fatal);
process.on("unhandledRejection", fatal);
// The main process is gone: nothing would read what the writer does next.
process.on("disconnect", () => process.exit(0));

try {
  setPriority(19);
} catch {
  // Lowering one's own priority needs no privilege; a platform that refuses still runs the writer.
}
if (process.platform === "linux") {
  try {
    writeFileSync("/proc/self/oom_score_adj", "500");
  } catch {
    // Not every container lets a process change its OOM score.
  }
}

let writer: Writer | null = null;
let sink: Sink | null = null;
let control: ControlReader | null = null;
let windowWaiter: ((granted: boolean) => void) | null = null;
let stopping = false;

const hooks: SinkHooks = {
  window: () =>
    new Promise<boolean>((resolve) => {
      if (stopping) return resolve(false);
      windowWaiter = resolve;
      send({ t: "want-window" });
    }),
  windowDone: () => send({ t: "window-done" }),
  pressure: (reason) => send({ t: "pressure", reason }),
  building: (file) => send({ t: "building", file }),
  log: (line) => send({ t: "log", level: "info", message: line }),
};

async function init(m: Extract<ToWriter, { t: "init" }>): Promise<void> {
  try {
    // The watchdog checks that the parent is alive, even while SQLite holds the main thread.
    startWatchdog({ reasonFd: null });
  } catch {
    send({ t: "log", level: "warn", message: "data writer watchdog unavailable" });
  }
  control = new ControlReader(m.controlPath);
  // The vendors' lists come from the main process only: the writer never reads the tools folder or the network.
  control.setPublished(m.published ?? []);
  sink =
    m.backend === "sqlite"
      ? sqliteSink({ storeDir: m.storeDir, tempDir: m.tempDir, floorBytes: m.floorBytes, hooks })
      : pgSink({ owner: m.owner, rolePrefix: m.rolePrefix, unlogged: m.unlogged, hooks });
  writer = new Writer({
    sink,
    control,
    migrations: m.migrations,
    send,
    skip: m.skip,
    diskDir: m.backend === "sqlite" ? m.storeDir : null,
    floorBytes: m.floorBytes,
  });
  await writer.start();
}

async function stop(): Promise<void> {
  // A checkpoint waiting for its window goes without it, so the stop isn't held up by the host.
  stopping = true;
  const waiting = windowWaiter;
  windowWaiter = null;
  waiting?.(false);
  await writer?.stop();
  await sink?.close().catch(() => {});
  control?.close();
  process.exit(0);
}

process.on("message", (m: ToWriter) => {
  if (m.t === "init") {
    if (writer) return;
    init(m).catch(fatal);
    return;
  }
  if (m.t === "window") {
    const resolve = windowWaiter;
    windowWaiter = null;
    resolve?.(m.granted);
    return;
  }
  if (m.t === "stop") {
    void stop();
    return;
  }
  writer?.receive(m);
});
