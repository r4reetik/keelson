// What the mock dev server writes to disk, as its own comments and AGENTS.md say it. With the SQL data layer on (its
// default), start() puts the control store and the data store in a temporary folder, because the writer is another
// process that reads the control store from a file; the usage lines once still said the mock wrote nothing to disk.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dataConfig } from "../src/data/config.ts";

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

/** The comment lines at the top of a file, joined into one text. */
const header = (path: string) => {
  const lines: string[] = [];
  for (const line of read(path).split("\n")) {
    if (!line.startsWith("//")) break;
    lines.push(line.replace(/^\/\/\s?/, "").trim());
  }
  return lines.join(" ");
};

test("the mock dev server's usage says where its files go while the data layer is on by default", () => {
  // The mock runs without a data folder and with no KEELSON_DATA_* set.
  const on = dataConfig({}, null).config.backend !== "off";
  assert.ok(on, "the data layer is off by default; this test and the comments it checks need another look");

  const dev = header("scripts/dev.ts");
  const usage = dev.slice(dev.indexOf("npm run dev -- --mock "), dev.indexOf("npm run dev -- --mock --signup"));
  assert.match(usage, /temporary folder/, "scripts/dev.ts's --mock line should say the mock's files are in a temporary folder");
  assert.doesNotMatch(usage, /mocked provider APIs, nothing written to disk/);

  const mock = header("dev/mock/server.ts");
  assert.doesNotMatch(mock, /in memory/, "dev/mock/server.ts's header should not call the mock in memory");
  assert.match(mock, /temporary folder/);

  const commands = read("AGENTS.md")
    .split("\n")
    .find((l) => l.startsWith("npm run dev -- --mock   #"));
  assert.ok(commands, "AGENTS.md's Commands list the mock dev server");
  assert.match(commands, /temporary folder removed on exit/);
});
