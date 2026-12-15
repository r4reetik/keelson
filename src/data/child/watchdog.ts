// What a child process starts to guard itself: the watchdog thread, which checks
// that the parent is alive and, while a job runs in a query process, its memory,
// temporary disk space and the disk floor. Used by the writer's and query processes'
// entries, never by the main process.
//
// The main thread can be stuck inside SQLite for as long as a statement runs, so the
// checks run on a worker thread of their own, which reads the job's limits from shared
// memory and kills the whole process with SIGKILL: nothing the main thread does can hold
// it back.

import { fstatSync, lstatSync, readdirSync, type Stats, statfsSync, statSync } from "node:fs";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import { WATCHDOG_ENTRY } from "../paths.ts";

export interface Watchdog {
  /** A job started: guard memory and temporary space until done(). */
  job(o: { memoryBytes: number; tempQuotaBytes: number; deadline?: number }): void;
  done(): void;
  /** The job's own temporary folder and the disk floor of its disk, checked only while a job runs. `file` is the
   *  database the process is about to open: it is never counted as temporary, even once a newer generation deletes it. */
  setFloor(dir: string, floorBytes: number, file?: string): void;
}

/** The shared slots, as Float64Array indexes. The thread reads them; only the main thread writes them. */
export const SLOT = {
  /** 1 while a job runs. */
  active: 0,
  /** Resident memory the process may reach, in bytes; 0 for no limit. */
  memoryBytes: 1,
  /** The temporary space the process's own files may take during the job, in bytes; 0 for no limit. */
  tempQuotaBytes: 2,
  /** Free space below which the process stops itself; 0 for none. */
  floorBytes: 3,
  /** Epoch ms after which the job is past its time; 0 for none. The thread kills 2 s after it, as a backstop to the
   *  parent's own timer. */
  deadline: 4,
} as const;
export const SLOTS = 5;

/** What the thread is given when it starts. */
export interface WatchdogData {
  shared: SharedArrayBuffer;
  /** Where to write the reason before the kill: 5 in query processes, null in the writer. */
  reasonFd: number | null;
  /** The parent's pid when the process started: a parent that is gone can't be asked for its pid again. */
  parent: number;
}

/** Free bytes on a folder's disk, or null when it can't be read. */
export function freeBytes(dir: string): number | null {
  try {
    const s = statfsSync(dir, { bigint: false });
    return s.bavail * s.bsize;
  } catch {
    return null;
  }
}

/** Where the open file descriptors of the calling process are listed: /dev/fd on macOS, and on Linux, where it is a
 *  link to /proc/self/fd. */
const FD_DIR = "/dev/fd";

/** What identifies a file whatever its name: device and inode. Not its birth time: where the system can't give one
 *  (an older kernel, or a container that refuses statx), Node gives the change time instead, which moves with every
 *  write. An inode can be handed to a new file once freed (ext4, XFS), which is why ownTempBytes keeps a key only while
 *  the file is open. */
export function fileKey(s: Pick<Stats, "dev" | "ino">): string {
  return `${s.dev}:${s.ino}`;
}

function bytesOf(s: Stats): number {
  return Number.isFinite(s.blocks) && s.blocks > 0 ? s.blocks * 512 : s.size;
}

/** The temporary space this process's own files take, in bytes, or null when the open files can't be listed.
 *
 *  SQLite deletes a temporary file the moment it opens it, so it has no name, and the free space of the disk counts
 *  every other writer on it (scans, exports, the store, other queries). What counts here is what only this process
 *  holds: every regular file it has open that no longer has a name, except the generation's own files (`generation`,
 *  which a newer generation may delete while this process still reads them) and the ones in `keep`, plus the files
 *  left in its own folder.
 *
 *  `keep` is the files seen with a name while this process held them (an export it writes, a generation), carried from
 *  one pass to the next. It is rebuilt on every pass from the descriptors open now: a key whose descriptor was closed
 *  is dropped at once, so when the file is deleted and its inode freed, a temporary file that takes that inode later
 *  is counted. */
export function ownTempBytes(dir: string, keep: Set<string>, generation: ReadonlySet<string> = new Set()): number | null {
  let fds: string[];
  try {
    fds = readdirSync(FD_DIR);
  } catch {
    return null;
  }
  let total = 0;
  const open = new Set<string>();
  for (const name of fds) {
    const fd = Number(name);
    if (!Number.isInteger(fd) || fd < 0) continue;
    let s: Stats;
    try {
      s = fstatSync(fd);
    } catch {
      // Closed since the list was read.
      continue;
    }
    if (!s.isFile()) continue;
    const key = fileKey(s);
    if (s.nlink > 0) {
      open.add(key);
      continue;
    }
    if (generation.has(key)) continue;
    if (keep.has(key)) {
      // Had a name while this process held it, and still held: lost its name since, so never temporary.
      open.add(key);
      continue;
    }
    total += bytesOf(s);
  }
  keep.clear();
  for (const key of open) keep.add(key);
  try {
    for (const name of readdirSync(dir)) {
      try {
        const s = lstatSync(join(dir, name));
        if (s.isFile()) total += bytesOf(s);
      } catch {
        // Deleted since the list was read.
      }
    }
  } catch {
    // The folder is made again before each job; a missing one holds nothing.
  }
  return total;
}

/** The keys of a database file and its companions, whichever exist. */
function keysOf(file: string): string[] {
  const keys: string[] = [];
  for (const suffix of ["", "-wal", "-shm", "-journal"]) {
    try {
      keys.push(fileKey(statSync(`${file}${suffix}`)));
    } catch {
      // Not there.
    }
  }
  return keys;
}

/** Starts the watchdog thread (WATCHDOG_ENTRY). reasonFd 5 in query processes; null in the writer, whose watchdog
 *  checks only that its parent is alive (its heap limit bounds its memory).
 *
 *  job() also takes the job's deadline (epoch ms), past which the thread kills if the parent's timer hasn't; without one
 *  there is no backstop for time. */
export function startWatchdog(o: { reasonFd: number | null }): Watchdog {
  const shared = new SharedArrayBuffer(SLOTS * Float64Array.BYTES_PER_ELEMENT);
  const slots = new Float64Array(shared);
  const data: WatchdogData = { shared, reasonFd: o.reasonFd, parent: process.ppid };
  const thread = new Worker(WATCHDOG_ENTRY, { workerData: data, stdout: false, stderr: false });
  // The thread must never keep a child alive that has finished, nor be a reason for it to stay.
  thread.unref();
  return {
    job(j) {
      slots[SLOT.memoryBytes] = Math.max(0, j.memoryBytes);
      slots[SLOT.tempQuotaBytes] = Math.max(0, j.tempQuotaBytes);
      slots[SLOT.deadline] = j.deadline ?? 0;
      slots[SLOT.active] = 1;
    },
    done() {
      slots[SLOT.active] = 0;
    },
    setFloor(folder, floorBytes, file) {
      slots[SLOT.floorBytes] = Math.max(0, floorBytes);
      thread.postMessage({ dir: folder, keep: file ? keysOf(file) : [] });
    },
  };
}
