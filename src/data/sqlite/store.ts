// The SQLite data store's folder: current.json, which names the current
// generation's file and a full build's file in progress, the generation files themselves,
// and the folder's own mode and CACHEDIR.TAG. The writer and WriterHost both go through
// these, so a generation is never named in two ways. The internal tables every generation
// file holds, and the writer's connection settings, are here too, beside the files they are in.

import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ACCOUNTS, META, SHAPES, TABLES, UNITS } from "./names.ts";

export interface CurrentFile {
  generation: number;
  file: string;
  building: string | null;
}

const CURRENT = "current.json";
/** A generation's file: store-<generation>.db. Nothing else in the folder is ever opened as one. */
const GENERATION_FILE = /^store-\d+\.db$/;
/** SQLite's files beside a database. */
const COMPANIONS = ["-wal", "-shm", "-journal"];

/** The standard signature line (bford.info/cachedir), which restic, Borg and tar --exclude-caches honour. */
const CACHEDIR_TAG = `Signature: 8a477f597d28d172789f06886806bc55
# This folder holds Keelson's SQL data, which Keelson rebuilds from keelson.db,
# so backups can leave it out.
`;

/** The internal tables of a generation file, made before its first logical table. */
export const INTERNAL_DDL = `CREATE TABLE ${META} (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE ${SHAPES} (logical TEXT NOT NULL, hash TEXT NOT NULL, shape TEXT NOT NULL, PRIMARY KEY (logical, hash)) STRICT, WITHOUT ROWID;
CREATE TABLE ${TABLES} (entity_id INTEGER NOT NULL, logical TEXT NOT NULL, physical TEXT NOT NULL UNIQUE, hash TEXT NOT NULL, PRIMARY KEY (entity_id, logical)) STRICT;
CREATE TABLE ${ACCOUNTS} (account_id TEXT PRIMARY KEY, entity_id INTEGER NOT NULL, platform TEXT NOT NULL, moving_from INTEGER, scan_id INTEGER, seq INTEGER NOT NULL, projected_at TEXT NOT NULL, history_day TEXT, history_scan_id INTEGER, history_filled INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE ${UNITS} (account_id TEXT NOT NULL, unit TEXT NOT NULL, stamp TEXT NOT NULL, PRIMARY KEY (account_id, unit)) STRICT, WITHOUT ROWID;`;

/** The writer's connection settings for a generation that queries read. The data store can always be rebuilt,
 *  so NORMAL is enough; the -wal file is cut back to 64 MiB after a checkpoint. */
export const WRITER_PRAGMAS = `PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA journal_size_limit = 67108864;
PRAGMA foreign_keys = OFF;
PRAGMA cache_size = -65536;
PRAGMA temp_store = FILE;
PRAGMA busy_timeout = 5000;`;

/** A full build's settings: no reader opens the file, and an interrupted transaction is rolled back from its
 *  journal when the build resumes. page_size and auto_vacuum only take effect before the first table. */
export const BUILD_PRAGMAS = `PRAGMA page_size = 8192;
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA journal_mode = TRUNCATE;
PRAGMA synchronous = OFF;
PRAGMA locking_mode = EXCLUSIVE;
PRAGMA foreign_keys = OFF;
PRAGMA cache_size = -65536;
PRAGMA temp_store = FILE;`;

/** A generation's file name, or null for anything else. */
export function generationFile(name: unknown): string | null {
  return typeof name === "string" && GENERATION_FILE.test(name) ? name : null;
}

/** The file of generation g. */
export function fileOf(generation: number): string {
  return `store-${generation}.db`;
}

/** null: none, or unreadable. */
export function readCurrent(storeDir: string): CurrentFile | null {
  let text: string;
  try {
    text = readFileSync(join(storeDir, CURRENT), "utf8");
  } catch {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const c = parsed as Record<string, unknown>;
  if (typeof c.generation !== "number" || !Number.isInteger(c.generation) || c.generation < 0) return null;
  // A first build names no current file yet: "" (or a file that doesn't exist) is no generation to read.
  const file = c.file === "" ? "" : generationFile(c.file);
  if (file === null) return null;
  const building = c.building === null || c.building === undefined ? null : generationFile(c.building);
  if (building === null && c.building !== null && c.building !== undefined) return null;
  return { generation: c.generation, file, building };
}

/** A temporary file, then rename. */
export function writeCurrent(storeDir: string, c: CurrentFile): void {
  if (!Number.isInteger(c.generation) || c.generation < 0) throw new Error("current.json needs a generation of 0 or more.");
  if (c.file !== "" && !generationFile(c.file)) throw new Error("current.json can only name a generation's file.");
  if (c.building !== null && !generationFile(c.building)) throw new Error("current.json can only name a generation's file as a build.");
  const target = join(storeDir, CURRENT);
  const temp = join(storeDir, `${CURRENT}.${process.pid}.tmp`);
  writeFileSync(temp, `${JSON.stringify({ generation: c.generation, file: c.file, building: c.building })}\n`, { mode: 0o600 });
  renameSync(temp, target);
}

/** Deletes every store-*.db (with -wal, -shm, -journal) that c names neither as file nor as building. */
export function removeUnnamed(storeDir: string, c: CurrentFile | null): void {
  let names: string[];
  try {
    names = readdirSync(storeDir);
  } catch {
    return;
  }
  const kept = new Set([c?.file, c?.building].filter((f): f is string => !!f));
  for (const name of names) {
    const base = COMPANIONS.reduce((n, suffix) => (n.endsWith(suffix) ? n.slice(0, -suffix.length) : n), name);
    if (!GENERATION_FILE.test(base) || kept.has(base)) continue;
    rmSync(join(storeDir, name), { force: true });
  }
  // A temporary current.json left by a stop between write and rename.
  for (const name of names) if (name.startsWith(`${CURRENT}.`) && name.endsWith(".tmp")) rmSync(join(storeDir, name), { force: true });
}

/** Makes the folder with mode 0700 and its CACHEDIR.TAG. */
export function ensureStoreDir(storeDir: string): void {
  mkdirSync(storeDir, { recursive: true, mode: 0o700 });
  chmodSync(storeDir, 0o700);
  const tag = join(storeDir, "CACHEDIR.TAG");
  if (!existsSync(tag)) writeFileSync(tag, CACHEDIR_TAG, { mode: 0o600 });
}

/** Deletes a generation's file with its companions; nothing when it isn't there. */
export function removeGeneration(storeDir: string, file: string): void {
  if (!generationFile(file)) return;
  for (const suffix of ["", ...COMPANIONS]) rmSync(join(storeDir, `${file}${suffix}`), { force: true });
}
