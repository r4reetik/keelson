// CISA's catalog of known exploited vulnerabilities (KEV): the CVE IDs attackers
// are known to use. Trivy's report doesn't say which of an image's vulnerabilities
// are on it, so Keelson reads the catalog itself: one public file, fetched with a
// plain GET and no credential, and kept in the tool folder so a day without the
// network still has yesterday's list. Once read, it is kept current every 15
// minutes (src/scanner-tools.ts) with a conditional request, which CISA answers
// with 304 and nothing else until the catalog changes; a scan reads it again
// itself only when it is a day old.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ownRequest } from "./net.ts";

const URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const DAY = 86_400_000;
const TIMEOUT_MS = 30_000;

interface Stored {
  fetchedAt: number;
  ids: string[];
  /** What CISA's server said of this copy, to ask whether it changed without downloading it again. */
  etag?: string;
  modified?: string;
}

let memory: Stored | null = null;

async function fromDisk(toolDir: string | null): Promise<Stored | null> {
  if (!toolDir) return null;
  try {
    const s = JSON.parse(await readFile(join(toolDir, "kev.json"), "utf8")) as Stored;
    return Array.isArray(s?.ids) && typeof s.fetchedAt === "number" ? s : null;
  } catch {
    return null;
  }
}

async function keep(stored: Stored, toolDir: string | null): Promise<void> {
  memory = stored;
  if (!toolDir) return;
  await mkdir(toolDir, { recursive: true, mode: 0o700 });
  await writeFile(join(toolDir, "kev.json"), JSON.stringify(stored), { mode: 0o600 });
}

/** The catalog, or the copy given when CISA says it hasn't changed since (304). */
async function download(copy: Stored | null, now: number): Promise<Stored> {
  const headers: Record<string, string> = { accept: "application/json" };
  if (copy?.etag) headers["if-none-match"] = copy.etag;
  if (copy?.modified) headers["if-modified-since"] = copy.modified;
  const res = await ownRequest(URL, { signal: AbortSignal.timeout(TIMEOUT_MS), headers });
  if (res.status === 304 && copy) return { ...copy, fetchedAt: now };
  if (!res.ok) throw new Error(`CISA's catalog answered ${res.status}`);
  const body = (await res.json()) as { vulnerabilities?: { cveID?: unknown }[] };
  const ids = (body?.vulnerabilities ?? []).map((v) => String(v?.cveID ?? "")).filter((id) => /^CVE-\d{4}-\d+$/.test(id));
  // The catalog has held over a thousand entries for years: a short list is a broken download, not good news.
  if (ids.length < 100) throw new Error("CISA's catalog came back incomplete");
  return { fetchedAt: now, ids, etag: res.headers.get("etag") ?? undefined, modified: res.headers.get("last-modified") ?? undefined };
}

/** How scans read the catalog. The mock replaces it, so tests never ask CISA. */
export const kev = {
  /** The CVE IDs on the catalog. Throws when it was never read and can't be now. */
  async load(toolDir: string | null, now = Date.now()): Promise<Set<string>> {
    if (memory && now - memory.fetchedAt < DAY) return new Set(memory.ids);
    const stored = memory ?? (await fromDisk(toolDir));
    if (stored && now - stored.fetchedAt < DAY) {
      memory = stored;
      return new Set(stored.ids);
    }
    try {
      const fresh = await download(stored, now);
      await keep(fresh, toolDir);
      return new Set(fresh.ids);
    } catch (e) {
      // An older list is better than none: new entries are a handful a week.
      if (stored) return new Set(stored.ids);
      throw new Error(`CISA's list of known exploited vulnerabilities couldn't be read: ${(e as Error).message}`);
    }
  },
  /**
   * Asks CISA whether the catalog changed since it was read, and reads it again when it did: "changed" or "same". A
   * catalog no scan has read yet is left to the first scan that needs it ("none"), so nothing is downloaded for a
   * Keelson that scans no images. Throws when CISA can't be asked.
   */
  async refresh(toolDir: string | null, now = Date.now()): Promise<"changed" | "same" | "none"> {
    const stored = memory ?? (await fromDisk(toolDir));
    if (!stored) return "none";
    const fresh = await download(stored, now);
    await keep(fresh, toolDir);
    return fresh.ids.length === stored.ids.length && fresh.ids.every((id, i) => id === stored.ids[i]) ? "same" : "changed";
  },
  /** The copy in use, for Settings: how many CVEs it names and when it was read. Null when no scan has read it yet. */
  async status(toolDir: string | null): Promise<{ count: number; readAt: string } | null> {
    const stored = memory ?? (await fromDisk(toolDir));
    return stored ? { count: stored.ids.length, readAt: new Date(stored.fetchedAt).toISOString() } : null;
  },
};
