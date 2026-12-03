// Where Keelson's temporary files go. Every scanner run gets a folder of its own
// here, named keelson-… and deleted after: Trivy unpacks an image's files in it,
// Syft reads a repository's dependency files from it, Amass keeps its database in
// it. An image's files can take gigabytes, so the system's temporary folder is
// the wrong place for them: a container's /tmp is often a small tmpfs held in
// memory. Learned on a real deployment on EC2 (2026-12-03), where a 1 GB /tmp
// stopped every image while the disk had over 100 GB free.
//
// So the app keeps them in the data folder's tmp/, or where KEELSON_TEMP_DIR says,
// and clears what a run that was stopped left in its own tmp/ when it starts.
// Until start-up chooses (tests, a scanner made for one job), they go in the
// system's temporary folder. Nothing else in src/ asks the system for its
// temporary folder (test/temp.test.ts).

import { existsSync, mkdirSync, readdirSync, rmSync, statfsSync } from "node:fs";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { env } from "../env.ts";

let chosen: string | null = null;

/** The folder Keelson's temporary folders go in: the one chosen at start-up, else the system's. */
export const tempRoot = (): string => chosen ?? tmpdir();

/** A new, empty folder for one run, `keelson-<what>-…` in `tempRoot()`. The caller deletes it. */
export async function tempFolder(what: string): Promise<string> {
  const root = tempRoot();
  // Someone may have removed the folder while Keelson ran; it is Keelson's, so it is made again.
  if (chosen) await mkdir(root, { recursive: true, mode: 0o700 });
  return mkdtemp(join(root, `keelson-${what}-`));
}

/**
 * Chooses where this process keeps temporary files: KEELSON_TEMP_DIR, else the data folder's tmp/, else (everything in
 * memory, as the mock dev server runs) the system's. What a run that was stopped left in the data folder's tmp/ is
 * removed. A folder KEELSON_TEMP_DIR names may be shared with other programs, so nothing in it is.
 */
export function chooseTempRoot(dataDir: string | null, vars: NodeJS.ProcessEnv = process.env): { root: string; removed: number } {
  const named = env("TEMP_DIR", vars);
  const own = dataDir ? resolve(dataDir, "tmp") : null;
  chosen = named ? resolve(named) : own;
  if (!chosen) return { root: tempRoot(), removed: 0 };
  mkdirSync(chosen, { recursive: true, mode: 0o700 });
  let removed = 0;
  if (chosen === own)
    for (const name of readdirSync(chosen))
      if (name.startsWith("keelson-")) {
        rmSync(join(chosen, name), { recursive: true, force: true });
        removed++;
      }
  return { root: chosen, removed };
}

/** Back to the system's temporary folder, when the app stops. */
export function forgetTempRoot(): void {
  chosen = null;
}

const FULL = /no space left on device|disk quota exceeded/i;
/** Linux's f_type for tmpfs: a folder held in memory. */
const TMPFS = 0x01021994;

/** A file system's size in the words df uses (1024-based). */
function size(bytes: number): string {
  const gb = bytes / 1024 ** 3;
  return gb >= 1 ? `${gb.toFixed(1)} GB` : `${Math.round(bytes / 1024 ** 2)} MB`;
}

/** " (1.0 GB in all, held in memory)" for the disk a path is on, from the nearest folder that still exists. */
function diskOf(path: string): string {
  let p = path;
  while (!existsSync(p) && dirname(p) !== p) p = dirname(p);
  try {
    const s = statfsSync(p);
    return ` (${size(s.blocks * s.bsize)} in all${s.type === TMPFS ? ", held in memory" : ""})`;
  } catch {
    return "";
  }
}

/**
 * What to say when a scanner ran out of disk space, or null when its error isn't about that: which folder filled, how
 * large its disk is, and what to change. Go names the file it couldn't write ("write /data/tmp/keelson-trivy-…/x: no
 * space left on device"); the free space isn't given, since the scanner's folder is deleted by the time anyone reads it.
 */
export function diskFullMessage(tool: string, text: string): string | null {
  if (!FULL.test(text)) return null;
  const path = /(\/[^\s:"']+): (?:no space left on device|disk quota exceeded)/i.exec(text)?.[1] ?? null;
  const root = tempRoot();
  if (!path || path === root || path.startsWith(root.endsWith(sep) ? root : root + sep))
    return `${tool} ran out of disk space in ${root}, where Keelson keeps temporary files${diskOf(root)}. A scanner unpacks what it reads there, and an image's files can take several GB: make room on that disk, or set KEELSON_TEMP_DIR to a folder on a larger one, and scan again.`;
  return `${tool} ran out of disk space writing ${path}${diskOf(path)}. Make room on that disk and scan again.`;
}
