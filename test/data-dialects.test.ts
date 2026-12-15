// The page for writing SQL that works on both stores (docs/data.md, "SQLite and PostgreSQL") names every function one
// store offers and Keelson refuses on the other: a query or dashboard tile written on the default SQLite store must
// not stop working after a move to PostgreSQL without the page having said so.

import { test } from "node:test";
import assert from "node:assert/strict";
import { DIFFERENCES } from "../scripts/data-doc.ts";
import { FUNCTIONS } from "../src/data/sqlite/authorizer.ts";
import { deniedIdentifier } from "../src/data/postgres/denylist.ts";
import { tokenize } from "../src/shared/data/sql-text.ts";

test("every function SQLite offers and PostgreSQL refuses is named under SQLite and PostgreSQL", () => {
  const topics = DIFFERENCES.map(([topic]) => topic);
  const refused = [...FUNCTIONS].filter((f) => /^[a-z_][a-z0-9_]*$/.test(f) && deniedIdentifier(tokenize(`SELECT ${f}('x') FROM findings`)));
  assert.ok(refused.includes("format"), "format is refused on PostgreSQL");
  for (const f of refused)
    assert.ok(
      topics.some((t) => t.includes(`\`${f}()\``)),
      `${f}() has a row in DIFFERENCES (scripts/data-doc.ts)`,
    );
});
