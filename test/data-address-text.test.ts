// Addresses and ranges read the same on both backends: the canonical text src/shared/cidr.ts writes, which SQLite
// stores and the Known addresses page shows. PostgreSQL writes an IPv4-compatible IPv6 address dotted ("::0.10.0.11"
// for "::a:b"), so its client reads inet and cidr back into the canonical form (canonicalAddress), or a saved query
// that compares a column's text with a page's export would answer differently by backend.

import { before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { BACKENDS, dataApp, rows } from "./helpers/data.ts";
import type { KnownAddressesResponse } from "../src/shared/known-addresses.ts";

/** IPv4-compatible ranges, which PostgreSQL writes dotted, and one it writes as Keelson does. */
const ENTRIES = ["::a:b", "::1000:0/100", "::102:300/120", "::ffff:192.0.2.1"];

for (const backend of BACKENDS) {
  describe(`addresses in the SQL data on ${backend.name}`, { skip: backend.skip }, () => {
    let app: ReturnType<typeof dataApp>;
    before(async () => {
      app = dataApp(await backend.target(), { configured: true });
      await app.idle(180_000);
      const res = await app.call("/api/addresses", {
        method: "POST",
        body: JSON.stringify({ entries: ENTRIES.map((cidr) => ({ cidr, tags: ["Fictional lab"], entityId: null })) }),
      });
      assert.equal(res.status, 200);
      await app.idle(180_000);
    });

    test("known_addresses.cidr is the Known addresses page's text", async () => {
      const page = ((await app.json("/api/addresses")) as KnownAddressesResponse).entries.map((e) => e.cidr).sort();
      assert.deepEqual(page, ["::1000:0/100", "::102:300/120", "::a:b/128", "::ffff:192.0.2.1/128"]);
      const got = (await rows(app, "SELECT cidr FROM known_addresses", "all")).rows.map(([cidr]) => String(cidr)).sort();
      assert.deepEqual(got, page);
      const listed = (await rows(app, "SELECT cidr FROM known_addresses WHERE cidr = :c", "all", { c: "::a:b/128" })).rows;
      assert.deepEqual(listed, [["::a:b/128"]]);
    });
  });
}
