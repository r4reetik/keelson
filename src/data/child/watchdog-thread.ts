// The watchdog worker thread, started in every child by startWatchdog():
// it kills its own process when the parent is gone, and in a query process when a job
// uses too much memory or temporary disk, or the disk falls below its floor, even while
// the main thread is stuck inside SQLite. A job's temporary disk is what its own process
// holds (ownTempBytes), never the fall in the disk's free space, which every other
// writer on the disk moves.
//
// Before a kill it writes one word to the reason pipe (fd 5 in query processes), so the
// pool can say which guard stopped the query: memory, temp, disk, timeout or parent.

import { writeSync } from "node:fs";
import { parentPort, workerData } from "node:worker_threads";
import { freeBytes, ownTempBytes, SLOT, type WatchdogData } from "./watchdog.ts";

/** How often the job's guards are checked while a job runs, and how often the parent is. */
const JOB_MS = 200;
const PARENT_MS = 500;
/** The parent's own timer kills first; this is only the backstop when that fails. */
const DEADLINE_GRACE_MS = 2000;

const data = workerData as WatchdogData;
const slots = new Float64Array(data.shared);
let dir: string | null = null;
/** The generation's own files: never temporary, even once a newer generation deletes them. Set at each open. */
let generation: ReadonlySet<string> = new Set<string>();
/** Files seen with a name while the process holds them, rebuilt by each pass from what is open then (ownTempBytes). */
const keep = new Set<string>();

parentPort?.on("message", (m: { dir?: unknown; keep?: unknown }) => {
  if (typeof m.dir !== "string") return;
  dir = m.dir;
  generation = new Set(Array.isArray(m.keep) ? m.keep.filter((k): k is string => typeof k === "string") : []);
  keep.clear();
});

function stop(reason: "memory" | "temp" | "disk" | "timeout" | "parent"): void {
  if (data.reasonFd !== null) {
    try {
      writeSync(data.reasonFd, `${reason}\n`);
    } catch {
      // The parent may be gone, and with it the pipe: the kill matters, not the word.
    }
  }
  process.kill(process.pid, "SIGKILL");
}

function parentGone(): boolean {
  if (process.ppid !== data.parent) return true;
  try {
    process.kill(data.parent, 0);
    return false;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "ESRCH";
  }
}

setInterval(() => {
  if (slots[SLOT.active] !== 1) return;
  const memory = slots[SLOT.memoryBytes];
  if (memory > 0 && process.memoryUsage.rss() > memory) return stop("memory");
  const deadline = slots[SLOT.deadline];
  if (deadline > 0 && Date.now() > deadline + DEADLINE_GRACE_MS) return stop("timeout");
  if (dir === null) return;
  const quota = slots[SLOT.tempQuotaBytes];
  const floor = slots[SLOT.floorBytes];
  if (quota > 0) {
    const used = ownTempBytes(dir, keep, generation);
    if (used !== null && used > quota) return stop("temp");
  }
  if (floor > 0) {
    const free = freeBytes(dir);
    if (free !== null && free < floor) return stop("disk");
  }
}, JOB_MS);

setInterval(() => {
  if (parentGone()) stop("parent");
}, PARENT_MS);
