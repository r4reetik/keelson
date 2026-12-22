// Add accounts' data sources, merged from each chosen account's probes: a source that
// was refused carries the platform's answer, so it doesn't read as a credential that is
// missing, and a page that shows one shows the reason too.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mergeProbes } from "../src/shared/probes.ts";
import type { PermissionProbe } from "../src/shared/api.ts";

const probe = (o: Partial<PermissionProbe>): PermissionProbe => ({ source: "Packages", permission: "a token", powers: "Inventory", ok: true, ...o });
const name = (id: string) => id.toUpperCase();

describe("a data source across the chosen accounts", () => {
  test("says why it couldn't be read, and where, from the accounts that couldn't and not the first one", () => {
    const [row] = mergeProbes({ a: [probe({})], b: [probe({ ok: false, message: "Refused by policy", permission: "the policy changed" })] }, name);
    assert.equal(row.ok, false);
    assert.deepEqual(row.missing, ["B"]);
    assert.deepEqual(row.reasons, [{ permission: "the policy changed", message: "Refused by policy", accounts: ["B"] }]);
  });

  test("accounts that need the same are one reason, and different needs stay apart", () => {
    const no = (permission: string, message: string) => [probe({ ok: false, permission, message })];
    const [row] = mergeProbes({ a: no("sso", "A said"), b: no("sso", "B said"), c: no("policy", "C said") }, name);
    assert.deepEqual(
      row.reasons.map((r) => [r.permission, r.message, r.accounts]),
      [
        ["sso", "A said", ["A", "B"]],
        ["policy", "C said", ["C"]],
      ],
    );
  });

  test("a source tested in any account is known, and one tested in none stays untested, with no reason", () => {
    const untested = probe({ ok: false, untested: true, message: "No zones" });
    const [none] = mergeProbes({ a: [untested] }, name);
    assert.deepEqual([none.ok, none.untested, none.missing, none.reasons], [false, true, [], []]);
    const [known] = mergeProbes({ a: [untested], b: [probe({})] }, name);
    assert.deepEqual([known.ok, known.untested], [true, undefined]);
  });

  test("Add accounts shows the reason", () => {
    const page = readFileSync(new URL("../web/src/components/connect.tsx", import.meta.url), "utf8");
    assert.match(page, /p\.reasons\.map/);
    assert.match(page, /\{r\.message\}/);
  });
});
