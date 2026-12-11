// The scanners Keelson runs, as Settings shows them: which are installed, at which
// version, and the vulnerability databases two of them match against (Grype's and
// Trivy's), kept current.
//
// Every 15 minutes Keelson asks whether a newer database is out, and downloads it
// as soon as it is: Grype reads one small file from Anchore, and Trivy's database is
// compared with the manifest it is published under, so nothing large is downloaded
// unless there is something newer. CISA's list of known exploited vulnerabilities
// is asked the same way, with a conditional request, and so are the files that
// say how likely a vulnerability is to be exploited (FIRST's EPSS scores, and the
// CVEs Metasploit's modules and nuclei's templates name: src/core/exploit-data.ts).
// Only what a scan already downloaded is kept current: a database no scan has
// needed yet is left to the first that does, so a Keelson that scans no code or
// images downloads nothing.
// Update now in Settings runs the same check at once, and downloads a database
// that isn't there yet.
//
// Every check and download is Keelson's own request, on the default network, as
// the scans' own updates are. Grype's and Trivy's commands on their databases take
// turns with a scan's (src/core/anchore.ts, src/core/trivy.ts), so an update never
// replaces a database a scan is reading. Scans still update on their own as
// before (Grype each time it runs, Trivy a day after its copy was built), for when
// Keelson was off.

import { anchore, type AnchoreTool, type DatabaseCheck } from "./core/anchore.ts";
import { trivy } from "./core/trivy.ts";
import { kev } from "./core/kev.ts";
import { exploitData, type ExploitDataId } from "./core/exploit-data.ts";
import { EXPLOIT_FILES, type ExploitFileRow } from "./shared/exploitation.ts";
import { amass } from "./providers/internet/amass.ts";
import { zizmor } from "./core/zizmor.ts";
import { installKind } from "./env.ts";
import { DATABASE_TOOLS, SCANNER_TOOLS, type ScannerToolKey } from "./shared/tools.ts";
import type { ScannerDatabase, ScannerRow, ScannersResponse } from "./shared/api.ts";

/** Versions and build dates are read again after this long; a check or an update clears them at once. */
const FRESH_MS = 5 * 60_000;
/** How often Keelson asks whether a newer database is out. */
export const DATABASE_CHECK_MS = 15 * 60_000;
/** The first check after start, once the server and any catch-up scans are under way. */
const FIRST_CHECK_MS = 60_000;

type DatabaseTool = "grype" | "trivy";

/** What Keelson knows of one database beyond what's on disk. */
interface DbState {
  checking: boolean;
  updating: boolean;
  checkedAt: string | null;
  published: string | null;
  newer: boolean;
  updatedAt: string | null;
  error: string | null;
}

const IDLE: DbState = { checking: false, updating: false, checkedAt: null, published: null, newer: false, updatedAt: null, error: null };

export class ScannerTools {
  readonly #toolDir: string | null;
  readonly #log: (msg: string) => void;
  readonly #states = new Map<DatabaseTool, DbState>();
  /** A check (and the download it led to) under way, per database. */
  readonly #running = new Map<DatabaseTool, Promise<void>>();
  /**
   * The published database each was last downloaded for. Trivy's newer-or-not is told from dates: should a registry's
   * date ever be off, the same database isn't downloaded again every 15 minutes.
   */
  readonly #fetched = new Map<DatabaseTool, string>();
  /** Checks that failed last time, so a failure is logged once, not every 15 minutes. */
  readonly #failing = new Set<DatabaseTool | "kev" | ExploitDataId>();
  /** Why CISA's list couldn't be checked last time, for Settings. */
  #kevError: string | null = null;
  #round: Promise<void> | null = null;
  #read: { at: number; rows: Promise<ScannerRow[]> } | null = null;

  constructor(toolDir: string | null, log: (msg: string) => void = () => {}) {
    this.#toolDir = toolDir;
    this.#log = log;
  }

  /** The binary Keelson would run, or null when it isn't installed or is turned off. */
  path(key: ScannerToolKey): string | null {
    if (key === "trivy") return trivy.path();
    if (key === "amass") return amass.path();
    if (key === "zizmor") return zizmor.path();
    return anchore.path(key as AnchoreTool);
  }

  async status(): Promise<ScannersResponse> {
    if (!this.#read || Date.now() - this.#read.at > FRESH_MS) {
      const rows = this.#readAll();
      this.#read = { at: Date.now(), rows };
      // A failed read is tried again on the next request, not kept for five minutes.
      rows.catch(() => (this.#read = null));
    }
    const rows = await this.#read.rows;
    return {
      install: installKind(),
      scanners: rows.map((r) => (r.database ? { ...r, database: { ...r.database, ...this.#state(r.key as DatabaseTool) } } : r)),
      exploitation: await this.#exploitation(),
    };
  }

  /** The files that say what is exploited or likely to be, as Keelson holds them: CISA's list, then the three exploit-data reads. */
  async #exploitation(): Promise<ExploitFileRow[]> {
    const [listed, files] = await Promise.all([kev.status(this.#toolDir).catch(() => null), exploitData.status(this.#toolDir)]);
    const cisa: ExploitFileRow = {
      key: "kev",
      ...EXPLOIT_FILES.kev,
      count: listed?.count ?? null,
      readAt: listed?.readAt ?? null,
      published: null,
      error: this.#kevError,
      off: false,
    };
    return [cisa, ...files];
  }

  /**
   * Update now: asks at once whether a newer database is out and downloads it if so, or downloads the first one.
   * "running" when a check of it already is; "missing" when its scanner isn't installed.
   */
  update(key: DatabaseTool): "started" | "running" | "missing" {
    if (this.#running.has(key)) return "running";
    if (!this.path(key)) return "missing";
    void this.#check(key, true);
    return "started";
  }

  /**
   * Checks every database a scan has downloaded, and downloads a newer one where there is: Grype's and Trivy's, and
   * CISA's list. Shortly after start, then every 15 minutes; returns a function that stops it.
   */
  start(): () => void {
    const round = () => void this.checkAll();
    const first = setTimeout(round, FIRST_CHECK_MS);
    const every = setInterval(round, DATABASE_CHECK_MS);
    first.unref();
    every.unref();
    return () => {
      clearTimeout(first);
      clearInterval(every);
    };
  }

  /** One round of checks. A round still running (a long download) isn't started again. */
  checkAll(): Promise<void> {
    this.#round ??= Promise.all([
      ...DATABASE_TOOLS.filter((k): k is DatabaseTool => isDatabaseTool(k) && !this.#running.has(k) && !!this.path(k)).map((k) => this.#check(k, false)),
      this.#checkKev(),
      this.#checkExploitData(),
    ]).then(
      () => {},
      () => {},
    );
    const round = this.#round;
    void round.finally(() => {
      if (this.#round === round) this.#round = null;
    });
    return round;
  }

  #state(key: DatabaseTool): DbState {
    return this.#states.get(key) ?? IDLE;
  }

  #set(key: DatabaseTool, change: Partial<DbState>): void {
    this.#states.set(key, { ...this.#state(key), ...change });
  }

  /** `asked`: from Update now, which also downloads a database no scan has needed yet. */
  #check(key: DatabaseTool, asked: boolean): Promise<void> {
    const running = this.#running.get(key);
    if (running) return running;
    const work = this.#checkNow(key, asked).finally(() => {
      this.#running.delete(key);
      // The build date shown is read again.
      this.#read = null;
    });
    this.#running.set(key, work);
    return work;
  }

  async #checkNow(key: DatabaseTool, asked: boolean): Promise<void> {
    const bin = this.path(key);
    if (!bin) return;
    const name = SCANNER_TOOLS[key].name;
    this.#set(key, { checking: true });
    let found: DatabaseCheck;
    try {
      found = await (key === "grype" ? anchore.grypeDbCheck(bin, this.#toolDir) : trivy.dbCheck(bin, this.#toolDir));
    } catch (e) {
      const error = `Couldn't check for a newer database: ${(e as Error).message}`;
      this.#set(key, { checking: false, checkedAt: new Date().toISOString(), error });
      if (asked || !this.#failing.has(key)) this.#log(`${name}: ${error}`);
      this.#failing.add(key);
      return;
    }
    if (this.#failing.delete(key)) this.#log(`${name}: checking for a newer database works again`);
    // A database Keelson already downloaded for this publication isn't newer, whatever the dates say.
    const newer = found.newer && !(found.id && this.#fetched.get(key) === found.id);
    this.#set(key, { checking: false, checkedAt: new Date().toISOString(), published: found.published, newer, error: null });
    // Only a database a scan has downloaded is kept current, unless someone asked.
    if (!newer || (!found.built && !asked)) return;
    this.#set(key, { updating: true });
    this.#log(
      found.built
        ? `${name}: a newer database is out${found.published ? ` (published ${found.published})` : ""}; downloading it`
        : `${name}: downloading its database`,
    );
    try {
      await (key === "grype" ? anchore.updateGrypeDb(bin, this.#toolDir) : trivy.refreshDb(bin, this.#toolDir));
      if (found.id) this.#fetched.set(key, found.id);
      this.#set(key, { updating: false, newer: false, updatedAt: new Date().toISOString() });
      this.#log(`${name}'s database is up to date`);
    } catch (e) {
      const error = `Couldn't download the newer database: ${(e as Error).message}`;
      this.#set(key, { updating: false, error });
      this.#log(`${name}: ${error}`);
    }
  }

  async #checkKev(): Promise<void> {
    try {
      const out = await kev.refresh(this.#toolDir);
      if (out === "changed") this.#log("CISA's list of known exploited vulnerabilities changed; the next scans use the new one");
      if (this.#failing.delete("kev")) this.#log("CISA's list of known exploited vulnerabilities can be checked again");
      this.#kevError = null;
    } catch (e) {
      if (!this.#failing.has("kev")) this.#log(`CISA's list of known exploited vulnerabilities couldn't be checked: ${(e as Error).message}`);
      this.#failing.add("kev");
      this.#kevError = (e as Error).message;
    }
  }

  /** FIRST's EPSS scores and the public exploit lists: each asked whether it changed, and read again when it did. */
  async #checkExploitData(): Promise<void> {
    const round = await exploitData.refresh(this.#toolDir);
    for (const { id, outcome, error } of round) {
      const name = EXPLOIT_FILES[id].name;
      if (outcome === "changed") this.#log(`${name} changed; the next scans use the new ones`);
      if (outcome === "changed" || outcome === "same") {
        if (this.#failing.delete(id)) this.#log(`${name} can be read again`);
      } else if (outcome === "failed" && !this.#failing.has(id)) {
        this.#log(`${name} couldn't be read (${error}); the last copy stays in use, and Keelson tries again in an hour`);
        this.#failing.add(id);
      }
    }
    // A file a scan couldn't read the first time has no copy to keep current: its failure is said once here too.
    for (const row of await exploitData.status(this.#toolDir)) {
      const id = row.key as ExploitDataId;
      if (row.error && row.count === null && !this.#failing.has(id)) {
        this.#log(`${row.name} couldn't be read (${row.error}); Keelson tries again with the next scan, an hour later at the soonest`);
        this.#failing.add(id);
      }
    }
  }

  #readAll(): Promise<ScannerRow[]> {
    return Promise.all(
      (Object.keys(SCANNER_TOOLS) as ScannerToolKey[]).map(async (key): Promise<ScannerRow> => {
        const tool = SCANNER_TOOLS[key];
        const bin = this.path(key);
        const { version, builtAt } = bin ? await this.#versionOf(key, bin) : { version: null, builtAt: null };
        const database: ScannerDatabase | null = tool.database ? { ...tool.database, builtAt, ...IDLE } : null;
        return { key, name: tool.name, purpose: tool.purpose, installed: !!bin, version, database };
      }),
    );
  }

  async #versionOf(key: ScannerToolKey, bin: string): Promise<{ version: string | null; builtAt: string | null }> {
    if (key === "trivy") {
      const v = await trivy.version(bin, this.#toolDir);
      return { version: v.version, builtAt: v.dbUpdated };
    }
    // Amass has no version command that answers in a form Keelson reads.
    if (key === "amass") return { version: null, builtAt: null };
    if (key === "zizmor") return { version: await zizmor.version(bin), builtAt: null };
    const [version, builtAt] = await Promise.all([
      anchore.version(key as AnchoreTool, bin),
      key === "grype" ? anchore.grypeDbBuilt(bin, this.#toolDir).catch(() => null) : null,
    ]);
    return { version, builtAt };
  }
}

export const isDatabaseTool = (key: string): key is DatabaseTool => (DATABASE_TOOLS as string[]).includes(key);
