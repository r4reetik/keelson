// A SQLite query process's entry: forked by QueryPool, it opens the current
// generation read-only behind the authorizer, runs one user statement at a time, and
// writes its rows to the result pipe on fd 4.
//
// It starts its watchdog before it opens anything, lowers its own priority, and tells
// Linux's OOM killer to take it before the server. Nothing it prints is kept by the
// parent, and an error that escapes is reported by its class only, since a message could
// hold what someone's SQL produced.

import { writeFileSync } from "node:fs";
import { Socket } from "node:net";
import { setPriority } from "node:os";
import type { QueryColumn, QueryErrorBody } from "../../shared/data/api.ts";
import { startWatchdog } from "../child/watchdog.ts";
import { FRAME_END, FRAME_ERROR, FRAME_ROWS, type FrameKind, type FromQuery, frameHeader, type ToQuery } from "../child/ipc.ts";
import type { EngineEnd } from "../types.ts";
import { type JobSink, QueryRunner } from "./runner.ts";

/** The result pipe and the watchdog's reason line (CHILD_STDIO). */
const RESULT_FD = 4;
const REASON_FD = 5;

function send(message: FromQuery): Promise<void> {
  return new Promise((resolve) => {
    if (!process.send || !process.connected) return resolve();
    process.send(message, undefined, {}, () => resolve());
  });
}

/** The error's class only, then exit. */
function fatal(e: unknown): void {
  const name = e instanceof Error ? e.name || "Error" : typeof e;
  const exit = (): never => process.exit(1);
  setTimeout(exit, 1000).unref();
  void send({ t: "fatal", error: name }).then(exit, exit);
}
process.on("uncaughtException", fatal);
process.on("unhandledRejection", fatal);

try {
  setPriority(10);
} catch {
  // Lowering one's own priority needs no privilege; a system that refuses it still runs the query.
}
if (process.platform === "linux") {
  try {
    writeFileSync("/proc/self/oom_score_adj", "800");
  } catch {
    // Not every container lets a process write it.
  }
}

const watchdog = startWatchdog({ reasonFd: REASON_FD });
const pipe = new Socket({ fd: RESULT_FD, readable: false, writable: true });
// A broken pipe means the parent is gone or dropped the result; the watchdog or the parent's SIGKILL ends the process.
pipe.on("error", () => {});

let runner: QueryRunner | null = null;
let limits = { memoryBytes: 0, tempQuotaBytes: 0 };

/** Writes one frame, waiting for the reader when the pipe is full, so a slow reader holds the query back. */
function frame(kind: FrameKind, payload: Uint8Array): Promise<void> {
  pipe.write(frameHeader(kind, payload.length));
  if (pipe.write(payload)) return Promise.resolve();
  return new Promise((resolve) => pipe.once("drain", () => resolve()));
}

const json = (value: unknown): Uint8Array => Buffer.from(JSON.stringify(value));

function sinkFor(id: number): JobSink {
  return {
    head(columns: QueryColumn[]) {
      void send({ t: "head", id, columns });
    },
    rows: (chunk) => frame(FRAME_ROWS, chunk),
    failed(error: QueryErrorBody, unavailable) {
      void send(unavailable ? { t: "failed", id, error, unavailable } : { t: "failed", id, error });
    },
    error: (error) => frame(FRAME_ERROR, json(error)),
    end: (end: EngineEnd) => frame(FRAME_END, json(end)),
  };
}

async function handle(m: ToQuery): Promise<void> {
  if (m.t === "stop") {
    runner?.close();
    process.exit(0);
  }
  if (m.t === "open") {
    runner?.close();
    runner = null;
    watchdog.setFloor(m.tempDir, m.floorBytes, m.file);
    limits = { memoryBytes: m.memoryBytes, tempQuotaBytes: m.tempQuotaBytes };
    // A file that can't be opened is fatal: the pool counts starts that fail.
    runner = new QueryRunner({ file: m.file, tempDir: m.tempDir, widest: m.widest });
    await send({ t: "ready", generation: m.generation });
    return;
  }
  if (!runner) throw new Error("A job arrived before a generation was opened.");
  watchdog.job({ ...limits, deadline: m.deadline });
  try {
    await runner.run(m.job, sinkFor(m.job.id));
  } finally {
    watchdog.done();
  }
}

// One message at a time: a job, then the next.
let turn: Promise<void> = Promise.resolve();
process.on("message", (m: ToQuery) => {
  turn = turn.then(() => handle(m)).catch(fatal);
});
// The parent's channel closing means it is gone or stopping: nothing more will come.
process.on("disconnect", () => {
  runner?.close();
  process.exit(0);
});
