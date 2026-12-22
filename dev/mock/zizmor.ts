// A stand-in for zizmor, so the audit of workflows runs end to end in tests and
// `npm run dev -- --mock` without the real tool. It reads the workflow and action
// files it is given, line by line, for the few patterns the mock repositories
// hold, and prints a report shaped like zizmor's json-v1: each finding with its
// determinations and its locations, the text of the file included (`feature`), so
// what Keelson drops is really there to drop. Like the real one it prints nothing
// when a file isn't a workflow or an action (with --strict-collection), leaves
// such a file out otherwise, and says nothing about a line with a
// `# zizmor: ignore[audit]` comment. It also reports audits Keelson doesn't use
// (unpinned-uses), as the real one does.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { zizmor, ZizmorError } from "../../src/core/zizmor.ts";
import { env } from "../../src/env.ts";

export interface MockZizmorOptions {
  /** Pretend zizmor isn't installed. */
  missing?: boolean;
  /** Print something other than the report. */
  garbled?: boolean;
  /** Fail as the real one does when it can't run. */
  fail?: string;
  /** Files (regex on the path) whose run fails, as when zizmor crashes on one, while it works for others. */
  failOn?: RegExp;
  /** Files (regex on the path) its YAML parser refuses whatever is done to them. */
  refuse?: RegExp;
  /** The version it says it is. */
  version?: string;
  /** Called with each run's folder, arguments' files and whether it was strict, to check what zizmor is given. */
  onAudit?: (run: { dir: string; files: string[]; strict: boolean }) => void;
}

export const MOCK_ZIZMOR_VERSION = "1.33.1";

interface Hit {
  ident: string;
  severity: "High" | "Medium" | "Low" | "Informational";
  confidence: "High" | "Medium" | "Low";
  /** 0-based, as zizmor counts. */
  row: number;
  annotation: string;
}

const DANGEROUS = /^\s*(pull_request_target|workflow_run)\b|^on:.*\b(pull_request_target|workflow_run)\b/;
/** dangerous-triggers also names a comment's event. */
const TRIGGER = /^\s*(pull_request_target|workflow_run|issue_comment)\b|^on:.*\b(pull_request_target|workflow_run|issue_comment)\b/;
const RELEASE = /^\s*release:|^on:.*\brelease\b/;
/** Contexts an outsider writes: an expansion of one in a script is template injection zizmor is sure of. */
const ATTACKER = /\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|discussion)\.(title|body|head\.ref|head\.label)|head_ref)/;

/** The top-level `on:` block: its own line and the indented lines under it. */
function triggerLines(lines: string[]): string[] {
  const at = lines.findIndex((l) => /^(on|"on"|'on'):/.test(l));
  if (at < 0) return [];
  const out = [lines[at]];
  for (let k = at + 1; k < lines.length && (/^\s/.test(lines[k]) || !lines[k].trim()); k++) out.push(lines[k]);
  return out;
}

/** The line of the `run:` (or `script:`) key a script's line belongs to. */
function scriptKey(lines: string[], row: number): number {
  for (let k = row; k >= 0; k--) if (/^\s*(-\s+)?(run|script):/.test(lines[k])) return k;
  return row;
}

function hitsIn(path: string, text: string): Hit[] | null {
  const lines = text.split("\n");
  const action = /(^|\/)action\.ya?ml$/.test(path) && !/\/workflows\//.test(path);
  // What zizmor can't read as a workflow or an action is skipped: no `jobs:` or `runs:`, or a tab where YAML has none.
  if (!(action ? /^runs:/m : /^jobs:/m).test(text) || /^\t/m.test(text)) return null;
  const on = triggerLines(lines);
  const dangerous = on.some((l) => DANGEROUS.test(l));
  const release = on.some((l) => RELEASE.test(l));
  const hits: Hit[] = [];
  const add = (ident: string, severity: Hit["severity"], confidence: Hit["confidence"], row: number, annotation: string) => {
    if (new RegExp(`#\\s*zizmor:\\s*ignore\\[[^\\]]*\\b${ident}\\b`).test(lines[row] ?? "")) return;
    hits.push({ ident, severity, confidence, row, annotation });
  };
  if (on.some((l) => TRIGGER.test(l)))
    add(
      "dangerous-triggers",
      "High",
      "Medium",
      lines.findIndex((l) => TRIGGER.test(l)),
      "trigger is almost always used insecurely",
    );
  let checkout = -1;
  lines.forEach((line, row) => {
    const uses = /^\s*(-\s+)?uses:\s*([^\s#]+)/.exec(line)?.[2];
    if (uses) {
      if (!/@[0-9a-f]{40}$/.test(uses) && !uses.startsWith("./")) add("unpinned-uses", "High", "High", row, "action is not pinned to a hash");
      if (/^action\/checkout@|^actons\//.test(uses)) add("typosquat-uses", "High", "Low", row, "possible typosquat of a well-known action");
      if (/^actions-rs\//.test(uses)) add("archived-uses", "Medium", "High", row, "repository is archived");
      if (/^actions\/checkout@/.test(uses)) checkout = row;
      if (/^actions\/upload-artifact@/.test(uses) && checkout >= 0 && lines.slice(row, row + 4).some((l) => /^\s*path:\s*\.\s*$/.test(l)))
        add("artipacked", "High", "High", checkout, "does not set persist-credentials: false");
      // The mock repositories' cache action stands for actions/cache.
      if (
        /^(actions\/(cache|setup-node|setup-python|setup-go)|mock-actions\/cache)@/.test(uses) &&
        (/\/cache@/.test(uses) || lines.slice(row, row + 4).some((l) => /^\s*cache:\s*\w/.test(l)))
      ) {
        if (dangerous) add("cache-poisoning", "High", "High", row, "cache writes enabled here");
        else if (release) add("cache-poisoning", "High", "Low", row, "enables caching explicitly here");
      }
    }
    if (dangerous && /^\s*ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)/.test(line))
      add("unsafe-checkout", "High", "High", row, "checks out the pull request's code");
    if (/>>\s*"?\$\{?GITHUB_(ENV|PATH)\}?"?/.test(line) && (dangerous || action))
      add("github-env", "High", "Low", scriptKey(lines, row), "write to GITHUB_ENV may allow code execution");
    if (/ACTIONS_ALLOW_UNSECURE_COMMANDS:\s*["']?true/.test(line)) add("insecure-commands", "High", "High", row, "insecure commands enabled here");
    if (/^\s*(-\s+)?if:.*github\.(actor|triggering_actor)\s*==\s*'[\w-]+\[bot\]'/.test(line))
      add("bot-conditions", "High", "High", row, "actor context may be spoofable");
    if (/contains\(\s*'[^']*'\s*,\s*github\.(ref|head_ref|base_ref)/.test(line))
      add("unsound-contains", "High", "High", row, "contains(..) condition can be bypassed");
    if (/^\s*(-\s+)?if:\s*[|>]/.test(line) && /\$\{\{/.test(lines[row + 1] ?? ""))
      add("unsound-condition", "High", "High", row, "condition always evaluates to true");
    if (/^\s*password:\s*(?!\$\{\{)\S/.test(line) && lines.slice(Math.max(0, row - 3), row).some((l) => /^\s*credentials:/.test(l)))
      add("hardcoded-container-credentials", "High", "High", row, "container registry password is hard-coded");
    if (/fromJSON\(\s*secrets\./i.test(line)) add("unredacted-secrets", "Medium", "High", row, "bypasses secret redaction");
    if (/\$\{\{/.test(line) && !/^\s*(-\s+)?(if|uses|with|env|name|ref|[\w-]+):\s*\$\{\{[^}]*\}\}\s*$/.test(line) && scriptKey(lines, row) !== row) {
      if (ATTACKER.test(line)) add("template-injection", "High", "High", scriptKey(lines, row), "may expand into attacker-controllable code");
      else add("template-injection", "Informational", "Low", scriptKey(lines, row), "may expand into attacker-controllable code");
    }
  });
  return hits;
}

/**
 * Whether zizmor's second YAML parser would refuse a file GitHub reads: quoted text that goes on, or closes, on a line
 * indented no further than its key. The real one then ends the whole run with an error, strict or not.
 */
function strictlyInvalid(text: string): boolean {
  const lines = text.split("\n");
  return lines.some((line, row) => {
    const m = /^(\s*(?:-\s+)?)[\w-]+:\s+(["'])(.*)$/.exec(line);
    if (!m || m[3].includes(m[2])) return false;
    for (let k = row + 1; k < lines.length; k++) {
      if (lines[k].trim() && /^\s*/.exec(lines[k])![0].length <= m[1].length) return true;
      if (lines[k].includes(m[2])) return false;
    }
    return false;
  });
}

/** One finding as zizmor prints it. */
function finding(path: string, lines: string[], h: Hit) {
  const location = (kind: "Primary" | "Related", row: number, annotation: string) => ({
    symbolic: { key: { Local: { verbatim_path: path } }, annotation, route: { route: [{ Key: "jobs" }] }, feature_kind: "Normal", kind },
    concrete: {
      location: { start_point: { row, column: 0 }, end_point: { row, column: (lines[row] ?? "").length }, offset_span: { start: 0, end: 0 } },
      // The file's own text for the span, which Keelson must never keep.
      feature: lines.slice(row, row + 3).join("\n"),
      comments: [],
    },
  });
  return {
    ident: h.ident,
    desc: h.annotation,
    url: `https://docs.zizmor.sh/audits/#${h.ident}`,
    determinations: { confidence: h.confidence, severity: h.severity, persona: "Regular" },
    locations: [location("Related", Math.max(0, h.row - 1), "this step"), location("Primary", h.row, h.annotation)],
    ignored: false,
    fixes: [],
  };
}

/** What the stand-in prints for these files of `dir`: "" when it audited nothing. */
export function mockZizmor(dir: string, files: string[], strict: boolean, refuse?: RegExp): string {
  const out: unknown[] = [];
  let audited = 0;
  for (const path of files) {
    const text = readFileSync(join(dir, path), "utf8");
    if (refuse?.test(path) || strictlyInvalid(text)) {
      if (strict) return "";
      throw new ZizmorError("zizmor failed: 2: input is not valid YAML: error at line 1, column 1", "zizmor's YAML parser refuses it");
    }
    const hits = hitsIn(path, text);
    if (!hits) {
      if (strict) return "";
      continue;
    }
    audited++;
    const lines = text.split("\n");
    out.push(...hits.map((h) => finding(path, lines, h)));
  }
  return audited ? JSON.stringify(out) : "";
}

let installed = 0;
let restoreReal: (() => void) | null = null;
let current: MockZizmorOptions = {};

/**
 * Replaces zizmor until the returned function is called. The GitHub and Gitea mocks both install it: it is restored
 * when the last of them is, and options given win over a later install without any.
 */
export function installMockZizmor(o?: MockZizmorOptions): () => void {
  if (o !== undefined || !installed) current = o ?? {};
  if (!installed++) {
    const real = { ...zizmor };
    // KEELSON_ZIZMOR=off turns it off as it does the real one, so the mock can show the coverage gap.
    zizmor.path = () => (current.missing || env("ZIZMOR") === "off" ? null : "/mock/zizmor");
    zizmor.version = async () => current.version ?? MOCK_ZIZMOR_VERSION;
    zizmor.audit = async (_bin, dir, files, strict) => {
      current.onAudit?.({ dir, files: [...files], strict });
      if (current.fail) throw new ZizmorError(current.fail);
      if (files.some((f) => current.failOn?.test(f))) throw new ZizmorError("zizmor failed: exit code 101");
      return current.garbled ? "No findings to report. Good job!\n" : mockZizmor(dir, files, strict, current.refuse);
    };
    restoreReal = () => {
      Object.assign(zizmor, real);
    };
  }
  let done = false;
  return () => {
    if (done) return;
    done = true;
    if (!--installed) {
      restoreReal?.();
      restoreReal = null;
      current = {};
    }
  };
}
