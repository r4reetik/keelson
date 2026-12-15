// Coverage: a table a scan couldn't read is `unknown` with its reason, never an
// empty table that reads as "none", and one it read only in part is `partial` (one
// account's DNS records are refused, which leaves its DNS tables unknown and its findings
// partial); a query's tables, notes and freshness say so, and a
// count of zero over such a table always comes with its note; a table no account in view
// applies to is `not_applicable`, and Sonar's tables for an entity Sonar doesn't watch are
// `sonar_off`; GET /api/data/coverage says the same as a query's notes for every table
// that applies in the view, and leaves out one that doesn't; and an account
// whose scan is waiting is `behind` until the plane has it.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { BACKENDS, type DataApp, fullMockApp, query, rows, scoped, seeding } from "./helpers/data.ts";
import { MSG } from "../src/shared/data/messages.ts";
import { TABLE_BY_NAME } from "../src/shared/data/catalog.ts";
import type { QueryNote, QueryResult } from "../src/shared/data/api.ts";

/** What the mock Cloudflare API refuses for this test, as Cloudflare answers a token without the permission. */
const REFUSED = /\/dns_records(\?|$)/;

/** Scans these accounts with the mocks, answering 403 to what REFUSED matches. */
async function scanRefusing(app: DataApp, ids: string[], refused: RegExp | null): Promise<void> {
  await seeding(async () => {
    const inner = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (refused?.test(new URL(url).pathname + new URL(url).search))
        return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: "Authentication error" }], messages: [], result: null }), {
          status: 403,
          headers: { "content-type": "application/json" },
        });
      return inner(input, init);
    }) as typeof fetch;
    try {
      await app.scanner.start("manual", ids).done;
    } finally {
      globalThis.fetch = inner;
    }
  });
}

/** table_status's rows for an account, by table. */
async function statusOf(app: DataApp, account: string): Promise<Map<string, { state: string; reason: string | null }>> {
  const r = await rows(app, "SELECT table_name, state, reason FROM table_status WHERE account_id = :id", `a:${account}`, { id: account });
  return new Map(r.rows.map(([t, state, reason]) => [String(t), { state: String(state), reason: reason === null ? null : String(reason) }]));
}

const noteFor = (result: { notes: QueryNote[] }, kind: QueryNote["kind"], table: string) => result.notes.find((n) => n.kind === kind && n.table === table);

for (const backend of BACKENDS) {
  describe(`coverage on ${backend.name}`, { skip: backend.skip }, () => {
    let app: DataApp;
    /** The Cloudflare account whose DNS records the second scan couldn't read. */
    let account: string;
    /** The tables that scan left unknown, with table_status's reason. */
    let unknown: Map<string, string | null>;

    before(async () => {
      app = await fullMockApp({ backend: await backend.target() });
      account = app.mockAccounts.find((id) => app.repo.accounts.get(id)?.provider === "cloudflare")!;
      const read = await statusOf(app, account);
      await scanRefusing(app, [account], REFUSED);
      await app.idle(120_000);
      const now = await statusOf(app, account);
      unknown = new Map([...now].filter(([t, s]) => s.state === "unknown" && read.get(t)?.state === "read").map(([t, s]) => [t, s.reason]));
    });
    after(async () => {
      await app?.cleanup();
    });

    test("a list the scan couldn't read is unknown with its reason, and a query says so in its tables, notes and freshness", async () => {
      assert.ok(unknown.size > 0, "refusing DNS records left no table unknown");
      for (const [table, reason] of unknown) {
        assert.ok(reason, `${table} is unknown without a reason`);
        const result: QueryResult = await rows(app, `SELECT count(*) AS n FROM ${table}`, `a:${account}`);
        // No rows were kept for it: a count of zero, which only the note keeps from reading as "none".
        assert.deepEqual(
          result.rows.map((r) => Number(r[0])),
          [0],
          table,
        );
        const note = noteFor(result, "unknown", table);
        assert.ok(note, `${table}: a count of 0 came without its note`);
        assert.equal(note.text, reason);
        assert.deepEqual(
          note.accounts.map((a) => a.id),
          [account],
        );
        const use = result.tables.find((t) => t.table === table);
        assert.ok(use, `${table} isn't among the tables the query used`);
        assert.equal(use.unknown, 1);
        assert.equal(use.read, 0);
        assert.equal(result.freshness.state, "ready");
        assert.deepEqual(result.freshness.behind, []);
      }
    });

    test("in a wider view, the account's gap is still named, beside the accounts that were read", async () => {
      const [table, reason] = [...unknown][0];
      const result = await rows(app, `SELECT count(*) AS n FROM ${table}`, `e:${app.mockGroup}`);
      const note = noteFor(result, "unknown", table);
      assert.ok(note);
      assert.equal(note.text, reason);
      assert.ok(note.accounts.some((a) => a.id === account));
      const use = result.tables.find((t) => t.table === table)!;
      assert.ok(use.unknown >= 1);
      assert.equal(use.read + use.partial + use.unknown, use.applies ?? use.read + use.partial + use.unknown);
    });

    test("a list read only in part is partial in table_status and in a query's notes", async () => {
      // The refused DNS records skipped the checks that need them, which leaves the account's findings partial.
      const skipped = (app.repo.scans.latest(account)?.snap?.coverage ?? []).flatMap((c) => c.skippedChecks ?? []);
      assert.ok(skipped.length > 0, "refusing DNS records skipped no check");
      const status = (await statusOf(app, account)).get("findings");
      assert.equal(status?.state, "partial", "findings with skipped checks aren't partial");
      assert.match(status.reason ?? "", /checks were skipped because data couldn't be read/);
      const result = await rows(app, "SELECT count(*) AS n FROM findings", `a:${account}`);
      const note = noteFor(result, "partial", "findings");
      assert.ok(note, "a partial table came without its note");
      assert.equal(note.text, status.reason);
      assert.deepEqual(
        note.accounts.map((a) => a.id),
        [account],
      );
      const use = result.tables.find((u) => u.table === "findings");
      assert.ok(use);
      assert.equal(use.partial, 1);
      assert.equal(use.unknown, 0);
    });

    test("a table no account in view applies to is not_applicable", async () => {
      assert.ok(TABLE_BY_NAME.has("vercel_projects"));
      const result = await rows(app, "SELECT count(*) AS n FROM vercel_projects", `a:${account}`);
      const note = noteFor(result, "not_applicable", "vercel_projects");
      assert.ok(note, "a Cloudflare account's view gave no note for a Vercel table");
      assert.equal(note.text, MSG.notApplicable);
      assert.equal(result.tables.find((t) => t.table === "vercel_projects")?.applies, 0);
    });

    test("Sonar's tables in an entity Sonar doesn't watch are sonar_off", async () => {
      const other = app.otherLtd!;
      const result = await rows(app, "SELECT count(*) AS n FROM surface_hostnames", `e:${other}`);
      const note = noteFor(result, "sonar_off", "surface_hostnames");
      assert.ok(note, "an entity without Sonar gave no note for its hostnames");
      assert.equal(note.text, MSG.sonarOff);
      assert.deepEqual(
        note.entities.map((e) => e.id),
        [other],
      );
      // Where Sonar watches, there is no such note.
      const watched = await rows(app, "SELECT count(*) AS n FROM surface_hostnames", `e:${app.mockGroup}`);
      assert.equal(noteFor(watched, "sonar_off", "surface_hostnames"), undefined);
    });

    test("GET /api/data/coverage says what a query's notes say", async () => {
      for (const scope of [`a:${account}`, `e:${app.mockGroup}`, `e:${app.otherLtd}`, "all"]) {
        const coverage = await app.json(scoped("/api/data/coverage", scope));
        for (const [table] of [...unknown, ["vercel_projects", null], ["surface_hostnames", null]] as [string, unknown][]) {
          const result = await rows(app, `SELECT count(*) AS n FROM ${table}`, scope);
          const fromCoverage = (coverage.notes as QueryNote[]).filter((n) => n.table === table);
          if (result.tables.find((t) => t.table === table)?.applies === 0) {
            // Coverage lists only the account tables that apply in the scope: one that doesn't is left out, notes and all.
            assert.equal(
              (coverage.tables as QueryResult["tables"]).find((t) => t.table === table),
              undefined,
              `${scope}: ${table}`,
            );
            assert.deepEqual(fromCoverage, [], `${scope}: ${table}`);
            continue;
          }
          const fromQuery = result.notes.filter((n) => n.table === table);
          assert.deepEqual(fromCoverage, fromQuery, `${scope}: ${table}`);
          assert.deepEqual(
            (coverage.tables as QueryResult["tables"]).find((t) => t.table === table),
            result.tables.find((t) => t.table === table),
            `${scope}: ${table}`,
          );
        }
      }
    });

    test("an account whose scan is waiting is behind until the plane has it", async () => {
      const waiting = app.mockAccounts.find((id) => app.repo.accounts.get(id)?.provider === "vercel")!;
      app.data.test.pause(true);
      try {
        await scanRefusing(app, [waiting], null);
        const r = await query(app, { sql: "SELECT count(*) AS n FROM findings", scope: `e:${app.mockGroup}` });
        assert.equal(r.status, 200, r.raw.slice(0, 300));
        assert.equal(r.body.freshness.state, "behind");
        assert.ok(
          r.body.freshness.behind.some((b: { id: string }) => b.id === waiting),
          "the waiting account isn't behind",
        );
        const status = await app.json(scoped("/api/data/status", `e:${app.mockGroup}`));
        assert.ok(status.behind.some((b: { id: string }) => b.id === waiting));
      } finally {
        app.data.test.pause(false);
      }
      await app.idle(120_000);
      const r = await rows(app, "SELECT count(*) AS n FROM findings", `e:${app.mockGroup}`);
      assert.deepEqual(r.freshness.behind, []);
      assert.equal(r.freshness.state, "ready");
    });
  });
}
