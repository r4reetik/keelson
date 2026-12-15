// A doc comment documents the declaration right after it. Two in a row leave the first on nothing: an editor shows it
// for nothing, and a reader takes it for the second's (namedById's rule once sat on blockedOf in src/shared/api.ts).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = join(import.meta.dirname, "..");

function files(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) files(path, out);
    else if (/\.tsx?$/.test(name)) out.push(path);
  }
  return out;
}

/** The lines where a doc comment is followed by another with nothing but white space between. */
function orphanedDocs(text: string): number[] {
  const lines: number[] = [];
  for (const m of text.matchAll(/\/\*\*(?:(?!\*\/)[\s\S])*\*\/[ \t]*\r?\n\s*\/\*\*/g)) lines.push(text.slice(0, m.index).split("\n").length);
  return lines;
}

test("the rule finds a doc comment left on nothing", () => {
  assert.deepEqual(orphanedDocs("/** a */\n/** b */\nexport const b = 1;\n"), [1]);
  assert.deepEqual(orphanedDocs("/** a */\nexport const a = 1;\n\n/** b */\nexport const b = 1;\n"), []);
  assert.deepEqual(orphanedDocs("/**\n * a\n */\n\n/** b */\nconst b = 1;\n"), [1]);
});

test("every doc comment in src, scripts and dev sits on a declaration", () => {
  const found: string[] = [];
  for (const dir of ["src", "scripts", "dev"])
    for (const file of files(join(ROOT, dir))) for (const line of orphanedDocs(readFileSync(file, "utf8"))) found.push(`${relative(ROOT, file)}:${line}`);
  assert.deepEqual(found, []);
});
