// The web app as it is built into the image: what goes into dist/web is what the image
// redistributes, so code the app never runs, and whose license THIRD_PARTY_NOTICES.md
// doesn't carry, must not be in it.

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
let out = "";
let assets: string[] = [];

before(() => {
  out = mkdtempSync(join(tmpdir(), "keelson-web-build-"));
  const run = spawnSync(
    process.execPath,
    [join(root, "node_modules/vite/bin/vite.js"), "build", "--config", "web/vite.config.ts", "--outDir", out, "--emptyOutDir", "--logLevel", "error"],
    { cwd: root, encoding: "utf8", timeout: 240_000 },
  );
  assert.equal(run.status, 0, `the web app didn't build:\n${run.stderr}`);
  assets = readdirSync(join(out, "assets"));
});

after(() => rmSync(out, { recursive: true, force: true }));

test("the build carries no WebAssembly, so none of Shiki's Oniguruma engine", () => {
  // Kumo's code highlighting would emit Oniguruma (BSD-2-Clause, 622 KB) though the SQL editor uses the JavaScript engine.
  // "AGFzbQ" is a WebAssembly module's first bytes in base64, as Shiki inlines it.
  assert.deepEqual(
    assets.filter((f) => f.endsWith(".wasm") || /^(?:engine-oniguruma|wasm)-/.test(f)),
    [],
    "the build emits Oniguruma's chunks",
  );
  const inlined = assets.filter((f) => f.endsWith(".js") && readFileSync(join(out, "assets", f), "latin1").includes("AGFzbQ"));
  assert.deepEqual(inlined, [], "a chunk of the build inlines WebAssembly");
});

test("the SQL editor's own engine, Shiki's JavaScript one, is still built", () => {
  assert.ok(
    assets.some((f) => /^engine-javascript-/.test(f)),
    "the build has no JavaScript regex engine, which the SQL editor's highlighting needs",
  );
  const editor = readFileSync(join(root, "web/src/components/sql-editor.tsx"), "utf8");
  assert.match(editor, /<ShikiProvider engine="javascript"/, "the SQL editor asks for the engine the build keeps");
});

test("the build carries Shiki's SQL grammar and no other language's", () => {
  // Kumo maps a lazy import of a grammar for each language it offers, so the build would carry all of them, each under
  // its own upstream license, though the SQL editor highlights SQL only and THIRD_PARTY_NOTICES.md names only that one.
  // A grammar is a TextMate JSON with its scopeName, inlined in a string (escaped or not, as the minifier quotes it).
  const scopes = new Set<string>();
  for (const f of assets.filter((a) => a.endsWith(".js")))
    for (const m of readFileSync(join(out, "assets", f), "latin1").matchAll(/\\?"scopeName\\?":\\?"([^"\\]+)/g)) scopes.add(m[1]);
  assert.deepEqual([...scopes].sort(), ["source.sql"], "the build carries grammars the app never highlights with");
  const editor = readFileSync(join(root, "web/src/components/sql-editor.tsx"), "utf8");
  assert.match(editor, /const LANGS: LanguageInput\[\] = \["sql"\];/, "the SQL editor asks for a language the build leaves out");
  const notices = readFileSync(join(root, "THIRD_PARTY_NOTICES.md"), "utf8");
  assert.match(notices, /Shiki's SQL grammar/, "THIRD_PARTY_NOTICES.md doesn't name the grammar the build carries");
});
