// Runs zizmor (github.com/zizmorcore/zizmor, MIT), a static analyzer for GitHub
// Actions workflows, when it is installed: KEELSON_ZIZMOR names the binary ("off"
// never runs it), else `zizmor` on the PATH. The Docker image carries it in
// /usr/local/bin (see the Dockerfile). It reads the workflow and action files the
// SBOM pipeline already fetched into a temporary folder (src/core/sbom/index.ts),
// and its findings are judged beside Keelson's own workflow checks
// (src/core/zizmor-checks.ts).
//
// It never uses the network and never gets a token: it runs with --offline, so
// the audits that ask GitHub's API (impostor commits, known vulnerable actions,
// ref confusion, stale refs) don't run, and like every scanner it gets nothing of
// Keelson's environment (runChild in ./anchore.ts). A zizmor.yml in the repository
// is never loaded (--no-config): the files are someone else's data, and a
// configuration file could turn audits off. An ignore comment in a workflow is
// honoured, as a dismissed alert is on the platform.
//
// zizmor prints each finding with the lines of the file it is about. Those are
// workflow text, so the output is reduced as it is read to the audit, zizmor's
// severity and confidence, the file and the line (reduceZizmor), and only for
// the audits Keelson uses (src/shared/zizmor.ts).

import { accessSync, constants } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { delimiter, join } from "node:path";
import { env } from "../env.ts";
import { AnchoreError, runChild } from "./anchore.ts";
import { diskFullMessage } from "./temp.ts";
import { indentWrapped } from "./yaml.ts";
import { ZIZMOR_AUDITS, type ZizmorAudit, type ZizmorFinding, type ZizmorLevel, type ZizmorScan } from "../shared/zizmor.ts";

/** How long one repository's audit may take. A real one takes a fraction of a second. Tests lower it. */
export const zizmorLimits = { seconds: 120 };

/** A failure of zizmor: a coverage gap, like the other scanners' (an AnchoreError, so it is handled as theirs are). */
export class ZizmorError extends AnchoreError {
  /** zizmor works, and it is one file it couldn't load or audit: why, in Keelson's words. */
  readonly refused: string | null;
  constructor(message: string, refused: string | null = null) {
    super(message);
    this.refused = refused;
  }
}

/**
 * Why zizmor couldn't load or audit a file, from what it printed as it ended with code 1; null when that isn't what it
 * says. A file whose YAML GitHub reads and zizmor's stricter parser doesn't ends the whole run, whether or not the run
 * is strict (learned on a real organization, 2026-12-22). zizmor's own words can quote the file, so only the place and
 * the audit's name are taken from them.
 */
export function refusal(code: number | null, stderr: string): string | null {
  if (code !== 1) return null;
  const said = stderr.replace(/\u001b\[[0-9;]*m/g, "");
  if (/\bfailed to load \S.* as /.test(said)) {
    if (!/not valid YAML/.test(said)) return "zizmor couldn't load it";
    const at = /not valid YAML: error at line (\d+), column (\d+)/.exec(said);
    // Line 1, column 1 is where the parser says it gave up on the whole file, not where the trouble is.
    return `zizmor's YAML parser refuses it${at && at[1] !== "1" ? ` at line ${at[1]}` : ""}`;
  }
  const audit = /'([a-z][a-z0-9-]*)' audit failed on /.exec(said);
  return audit ? `zizmor's ${audit[1]} audit failed on it` : null;
}

/** zizmor's binary: KEELSON_ZIZMOR (a path, or "off"), else `zizmor` on the PATH; null when there is none. */
export function zizmorPath(vars: NodeJS.ProcessEnv = process.env): string | null {
  const set = env("ZIZMOR", vars);
  if (set === "off") return null;
  const candidates = set ? [set] : (vars.PATH ?? "").split(delimiter).map((dir) => join(dir, "zizmor"));
  return (
    candidates.find((p) => {
      try {
        accessSync(p, constants.X_OK);
        return true;
      } catch {
        return false;
      }
    }) ?? null
  );
}

/**
 * The arguments of one audit. Offline, so nothing is asked of GitHub and no token is read; no configuration file from
 * the folder; JSON; and exit code 0 whatever it finds, so a non-zero one is a failure. The files are named one by one,
 * relative to the folder, so zizmor reports them by those paths and audits .gitea/workflows as it does .github/workflows.
 */
export const zizmorArgs = (files: string[], strict: boolean): string[] => [
  "--offline",
  "--no-config",
  "--no-exit-codes",
  "--no-progress",
  "--color=never",
  "--format=json-v1",
  ...(strict ? ["--strict-collection"] : []),
  "--",
  ...files,
];

const run = (bin: string, args: string[], seconds: number, cwd?: string, okCodes: number[] = [0]): Promise<string> =>
  runChild("zizmor", bin, args, {
    seconds,
    cwd,
    okCodes,
    // Said twice: the flag, and the variable zizmor reads for the same thing.
    env: { ZIZMOR_OFFLINE: "true" },
    fail: (m, ended) => new ZizmorError(diskFullMessage("zizmor", m) ?? m, ended ? refusal(ended.code, ended.stderr) : null),
  });

/**
 * How scans find and run zizmor. The mock replaces it (dev/mock/zizmor.ts), so tests and the mock dev server never
 * run the real one.
 */
export const zizmor = {
  path: (): string | null => zizmorPath(),
  /** The installed version ("1.33.1"), or null when it can't tell. */
  version: async (bin: string): Promise<string | null> => {
    try {
      return /(\d+\.\d+\.\d+\S*)/.exec(await run(bin, ["--version"], 20))?.[1] ?? null;
    } catch {
      return null;
    }
  },
  /**
   * zizmor's JSON for these files of `dir`, or "" when it audited nothing. With `strict` it audits all of them or none:
   * a file it can't read as a workflow or an action ends the run (exit code 1) with nothing printed. Without, such a
   * file is left out, and a run left with no file at all ends with exit code 3 and nothing printed. One whose YAML its
   * second, stricter parser can't load ends the run either way: without `strict` that is an error that says so (`refused`).
   */
  audit: (bin: string, dir: string, files: string[], strict: boolean): Promise<string> =>
    run(bin, zizmorArgs(files, strict), zizmorLimits.seconds, dir, strict ? [0, 1] : [0, 3]),
};

const LEVELS: Record<string, ZizmorLevel> = { high: "high", medium: "medium", low: "low", informational: "info" };
const levelOf = (v: unknown): ZizmorLevel => LEVELS[String(v ?? "").toLowerCase()] ?? "unknown";
const KEPT = new Set<string>(ZIZMOR_AUDITS);

/** zizmor's output as its list of findings; null when it printed nothing. Anything else is zizmor's failure, never an empty result. */
function listOf(out: string): unknown[] | null {
  if (!out.trim()) return null;
  let doc: unknown;
  try {
    doc = JSON.parse(out);
  } catch {
    doc = null;
  }
  if (!Array.isArray(doc))
    throw new ZizmorError("zizmor's output wasn't the report Keelson reads (not a list of findings). Check that zizmor runs where Keelson runs.");
  return doc;
}

/**
 * What Keelson keeps of zizmor's findings: for each one of an audit Keelson uses, in one of the files it was given and
 * not ignored by a comment in the file, the audit, zizmor's severity and confidence, the file and the first line zizmor
 * points at. zizmor's rows count from 0. The text of the file it prints with each location (`feature`), its
 * annotations and its descriptions are never copied.
 */
export function reduceZizmor(findings: unknown[], files: string[]): ZizmorFinding[] {
  const known = new Set(files);
  const seen = new Set<string>();
  const out: ZizmorFinding[] = [];
  for (const f of findings as any[]) {
    if (!f || typeof f !== "object" || f.ignored === true || !KEPT.has(f.ident)) continue;
    const locations: any[] = Array.isArray(f.locations) ? f.locations : [];
    const at = locations.find((l) => l?.symbolic?.kind === "Primary") ?? locations[0];
    const local = at?.symbolic?.key?.Local;
    const path = String(local?.verbatim_path ?? local?.given_path ?? "").replace(/^\.\//, "");
    const row = Number(at?.concrete?.location?.start_point?.row);
    if (!known.has(path) || !Number.isInteger(row) || row < 0) continue;
    const one: ZizmorFinding = {
      audit: f.ident as ZizmorAudit,
      severity: levelOf(f.determinations?.severity),
      confidence: levelOf(f.determinations?.confidence),
      path,
      line: row + 1,
    };
    const key = `${one.audit}|${one.path}|${one.line}|${one.severity}|${one.confidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(one);
  }
  return out.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line || a.audit.localeCompare(b.audit));
}

/**
 * One file's audit. When zizmor refuses its YAML, the file is written again with its wrapped lines indented as YAML
 * asks (indentWrapped: the same document, line for line), which is what zizmor most often stumbles over, and audited
 * once more.
 */
async function auditOne(bin: string, dir: string, file: string): Promise<unknown[] | null> {
  const audit = async () => listOf(await zizmor.audit(bin, dir, [file], false));
  try {
    return await audit();
  } catch (e) {
    if (!(e instanceof ZizmorError) || !e.refused) throw e;
    const path = join(dir, file);
    const text = await readFile(path, "utf8");
    let indented = text;
    try {
      indented = indentWrapped(text);
    } catch {
      /* Keelson can't read it either: zizmor's refusal stands */
    }
    if (indented === text) throw e;
    await writeFile(path, indented);
    return await audit();
  }
}

/**
 * Audits the files of `dir`, a temporary folder of their own, and returns which of them zizmor audited and what it
 * found, reduced. All of them in one run; when zizmor can't read one of them (a workflow that isn't valid, an
 * action.yml that is something else's), each is audited on its own, so the others still are and the one it couldn't
 * read is known: it is left out of `files`, and nothing is concluded from it. One GitHub may well run and zizmor
 * failed on is in `refused`, so the scan can say so. Throws ZizmorError when zizmor itself fails.
 */
export async function auditFiles(bin: string, dir: string, files: string[]): Promise<Omit<ZizmorScan, "version">> {
  if (!files.length) return { files: [], findings: [] };
  const all = listOf(await zizmor.audit(bin, dir, files, true));
  if (all) return { files: [...files].sort(), findings: reduceZizmor(all, files) };
  const audited: string[] = [];
  const found: unknown[] = [];
  const refused: { path: string; why: string }[] = [];
  for (const file of files) {
    try {
      const one = await auditOne(bin, dir, file);
      if (!one) continue;
      audited.push(file);
      found.push(...one);
    } catch (e) {
      if (!(e instanceof ZizmorError) || !e.refused) throw e;
      refused.push({ path: file, why: e.refused });
    }
  }
  return { files: audited.sort(), findings: reduceZizmor(found, audited), ...(refused.length ? { refused } : {}) };
}
