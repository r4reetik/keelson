// The reference pages in docs/ are generated from the check modules and source
// registry. This fails when a check changes and `npm run docs` wasn't run, and when a
// contributor's or operator's guide says something about the SQL data the code doesn't do.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DOCS } from "../scripts/docs.ts";
import { dataConfig } from "../src/data/config.ts";
import { shapeOf, TABLES } from "../src/shared/data/catalog.ts";
import type { TableDef } from "../src/shared/data/types.ts";

for (const [path, render] of Object.entries(DOCS)) {
  test(`${path} is up to date (run npm run docs)`, () => {
    assert.equal(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"), render());
  });
}

test("the architecture page's code layout names every page scripts/ generates", () => {
  // Someone looking for where a generated page comes from follows the layout to scripts/.
  const layout = readFileSync(new URL("../docs/architecture.md", import.meta.url), "utf8")
    .split("\n")
    .find((l) => l.startsWith("scripts/ "));
  assert.ok(layout, "docs/architecture.md's code layout has no line for scripts/");
  for (const path of Object.keys(DOCS)) assert.ok(layout.includes(path), `docs/architecture.md's line for scripts/ doesn't name ${path}`);
});

const page = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

test("CONTRIBUTING says what rebuilds when a table takes one more platform", () => {
  // `platforms` and `filledBy` aren't the catalog's shape, so a contributor who adds a platform to a table must bump
  // PROJECTOR_VERSIONS; the guide once said installations rebuild on their own, and nothing did.
  const table = TABLES.find((t) => t.filledBy && t.platforms !== "all");
  assert.ok(table, "the catalog has a table with filledBy");
  const more = { ...table, platforms: [...(table.platforms as string[]), "gitea"], filledBy: [...(table.filledBy ?? []), "gitea"] } as TableDef;
  const rebuildsOnItsOwn = shapeOf(more) !== shapeOf(table);
  const guide = page("CONTRIBUTING.md");
  const step = guide.split("\n").find((l) => l.startsWith("7. Its data reaches the SQL data"));
  assert.ok(step, "CONTRIBUTING.md's Adding a provider has no step about the SQL data");
  if (!rebuildsOnItsOwn) {
    assert.doesNotMatch(step, /change of the catalog's shape/, "step 7 says adding a platform to a table changes the catalog's shape");
    assert.match(step, /PROJECTOR_VERSIONS/, "step 7 doesn't say to bump PROJECTOR_VERSIONS when a table takes a platform");
    const bump = guide.slice(guide.indexOf("3. **Bump the group's number in `PROJECTOR_VERSIONS`**"));
    assert.match(bump.slice(0, bump.indexOf("\n4. ")), /`filledBy`/, "Adding a table or column's step 3 doesn't name filledBy");
  }
});

test("the uninstall steps name every folder the SQL data can be kept in", () => {
  // KEELSON_DATA_STORE_DIR puts the SQLite store outside the data folder, with a copy of findings and triage in it.
  const { storeDir } = dataConfig({ KEELSON_DATA_STORE_DIR: "/elsewhere/store" }, "/data").config;
  assert.ok(storeDir && !storeDir.startsWith("/data/"), "KEELSON_DATA_STORE_DIR no longer moves the store out of the data folder");
  const uninstall = page("docs/deployment.md")
    .split("\n- ")
    .find((b) => b.startsWith("**Uninstalling:**"));
  assert.ok(uninstall, "docs/deployment.md has no Uninstalling step");
  assert.match(uninstall, /`datastore` folder inside the one `KEELSON_DATA_STORE_DIR` names/);
  const local = page("README.md")
    .split("\n")
    .find((l) => l.startsWith("- **Local.**"));
  assert.ok(local, "README.md has no Local point under Security and privacy");
  assert.match(local, /KEELSON_DATA_STORE_DIR/);
});

test("the architecture page says when skipped writer work is tried again", () => {
  // WriterHost takes each kind of work off its skip list at a different change (#retry in host.ts).
  const host = page("src/data/writer/host.ts");
  for (const rule of ['c.kind === "scan"', 'c.kind !== "triage"', 'w.kind === "global"', 'c.kind === "accounts" && w.kind === "entity"', '!("accountId" in w)'])
    assert.ok(host.includes(rule), `host.ts no longer has ${rule}; check docs/architecture.md's step 2 of How a change reaches the data store`);
  const doc = page("docs/architecture.md");
  const step = doc.slice(doc.indexOf("2. `DataPlane.notify` passes it to `WriterHost`"), doc.indexOf("3. The writer (`src/data/writer/writer.ts`)"));
  assert.doesNotMatch(step, /left out until the account's next\s+scan or a restart/);
  for (const said of [
    /that account's next\s+scan/,
    /any of the entity's accounts/,
    /change to its accounts/,
    /settings, checks or addresses/,
    /never at triage/,
    /rebuild/,
    /restarting\s+Keelson/,
  ])
    assert.match(step, said);
});
