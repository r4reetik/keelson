// Isolation: one entity's SQL never sees another's rows, names or counts, on
// SQLite and on a hardened PostgreSQL. Two worlds are scanned from the same mocks, one
// with Other Ltd and one without it, and every catalog table must read the same in every
// one of Mock Group's views in both; no answer in Mock Group's views may hold a string
// only Other Ltd's data has. Then the edges: scope keys a limited user can't see, access
// that changes between two queries, an account moving between entities while queries
// run, known addresses moving away, and physical names that exist and ones that don't.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { isAbsolute, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { BACKENDS, type DataApp, normalise, otherMarkers, query, rows, scoped, seeding, sql, twoEntityApp, type Caller, MAX_ROWS } from "./helpers/data.ts";
import { MOCK_KNOWN } from "../dev/mock/addresses.ts";
import { TABLES } from "../src/shared/data/catalog.ts";
import { MSG } from "../src/shared/data/messages.ts";
import { readCurrent } from "../src/data/sqlite/store.ts";
import { TABLES as PHYSICAL_TABLES, newPhysicalName } from "../src/data/sqlite/names.ts";

/**
 * Mock Group's views: the entity, each account, a set of two and one platform, and All accounts when asked for (equal in
 * the two worlds only while Other Ltd is left out of it).
 */
function mockScopes(app: DataApp, o: { all: boolean }): string[] {
  const e = `e:${app.mockGroup}`;
  return [e, ...app.mockAccounts.map((id) => `a:${id}`), `s:${app.mockAccounts.slice(0, 2).join(",")}`, `${e}@aws`, ...(o.all ? ["all"] : [])];
}

/** The accounts a Mock Group view holds, as its status's progress counts them. */
function accountsOf(app: DataApp, scope: string): number {
  if (scope === "all" || scope === `e:${app.mockGroup}`) return app.mockAccounts.length;
  if (scope.startsWith("a:")) return 1;
  if (scope.startsWith("s:")) return scope.slice(2).split(",").length;
  if (scope === `e:${app.mockGroup}@aws`) return app.mockAccounts.filter((id) => app.repo.accounts.get(id)?.provider === "aws").length;
  throw new Error(`no count for ${scope}`);
}

/** Every catalog table's count in one statement, so each view costs one query for all of them. */
const COUNTS = `SELECT ${TABLES.map((t) => `(SELECT count(*) FROM ${t.name}) AS ${t.name}`).join(", ")}`;

/** Asserts the text holds none of the markers, naming what held one. */
function assertClean(text: string, markers: readonly string[], what: string): void {
  const found = markers.filter((m) => text.includes(m));
  assert.deepEqual(found, [], `${what} holds Other Ltd's ${found.join(", ")}`);
}

const userAs = async (app: DataApp, role: "viewer" | "analyst", entities: number[] | null): Promise<Caller & { id: number }> => {
  if (entities) return app.limitedAs(role, entities, `${role}-${Math.random().toString(36).slice(2, 8)}`);
  const u = app.limitedAs(role, [app.mockGroup], `${role}-${Math.random().toString(36).slice(2, 8)}`);
  app.repo.users.setEntities(u.id, null);
  return u;
};

for (const backend of BACKENDS) {
  describe(`isolation between entities on ${backend.name}`, { skip: backend.skip }, () => {
    let both: DataApp;
    let alone: DataApp;
    let markers: string[];

    before(async () => {
      // Other Ltd starts in All accounts, as seedTwoEntities and most installations leave it; the test of All accounts
      // takes it out.
      both = await twoEntityApp({ withOther: true, backend: await backend.target() });
      alone = await twoEntityApp({ withOther: false, backend: await backend.target() });
      markers = otherMarkers(both);
      assert.ok(markers.length >= 5, "Other Ltd's markers were found");
    });
    after(async () => {
      await both?.cleanup();
      await alone?.cleanup();
    });

    test("the two worlds give Mock Group the same entity and account IDs", () => {
      assert.equal(both.mockGroup, alone.mockGroup);
      assert.deepEqual(both.mockAccounts, alone.mockAccounts);
      assert.notEqual(both.otherLtd, null);
    });

    /** Every table, and every count, reads the same in both worlds in each of these views, and holds no marker. */
    async function differential(scopes: string[]): Promise<void> {
      for (const scope of scopes) {
        const counts = await Promise.all([rows(both, COUNTS, scope), rows(alone, COUNTS, scope)]);
        assert.deepEqual(normalise(counts[0]), normalise(counts[1]), `counts in ${scope}`);
        assertClean(JSON.stringify(counts[0]), markers, `the counts in ${scope}`);
        for (const t of TABLES) {
          const [a, b] = await Promise.all([
            query(both, { sql: `SELECT * FROM ${t.name}`, scope, limit: MAX_ROWS }),
            query(alone, { sql: `SELECT * FROM ${t.name}`, scope, limit: MAX_ROWS }),
          ]);
          assert.equal(a.status, 200, `${t.name} in ${scope}: ${a.raw.slice(0, 300)}`);
          assert.equal(b.status, 200, `${t.name} in ${scope} without Other Ltd: ${b.raw.slice(0, 300)}`);
          assert.equal(a.body.truncated, false, `${t.name} in ${scope} fits one answer`);
          assert.deepEqual(normalise(a.body), normalise(b.body), `${t.name} in ${scope}`);
          assertClean(a.raw, markers, `${t.name} in ${scope}`);
        }
      }
    }

    /** No schema, coverage, status, note or error in these views holds Other Ltd's data. */
    async function markerSweep(scopes: string[]): Promise<void> {
      for (const scope of scopes) {
        for (const path of ["/api/data/schema", "/api/data/coverage", "/api/data/status"]) {
          const res = await both.call(scoped(path, scope));
          assert.equal(res.status, 200, `${path} in ${scope}`);
          assertClean(await res.text(), markers, `${path} in ${scope}`);
        }
        // Errors name only what the query wrote; a filter on another entity's values finds nothing.
        for (const text of [
          "SELECT nope FROM findings",
          "SELECT * FROM no_such_table",
          "SELECT count(*) AS n FROM findings WHERE owner = :owner OR note = :note",
          "SELECT count(*) AS n FROM accounts WHERE account_id IN (SELECT account_id FROM findings)",
        ]) {
          const params = text.includes(":owner") ? { owner: "owner@other-ltd.example", note: "other-ltd-note" } : undefined;
          const r = await query(both, { sql: text, scope, ...(params ? { params } : {}) });
          // The parameters are the request's own words; nothing else may name Other Ltd.
          assertClean(params ? r.raw.replaceAll("owner@other-ltd.example", "").replaceAll("other-ltd-note", "") : r.raw, markers, `${text} in ${scope}`);
          if (params) assert.deepEqual(r.body.rows, [[0]], `${scope} finds no finding of Other Ltd's`);
        }
      }
    }

    test("differential: every table reads the same in each of Mock Group's views, with or without Other Ltd (in All accounts)", async () => {
      assert.equal(both.repo.entities.get(both.otherLtd!)?.includeInAll, true);
      await differential(mockScopes(both, { all: false }));
    });

    test("markers: no schema, coverage, status, note or error in Mock Group's views holds Other Ltd's data", async () => {
      await markerSweep(mockScopes(both, { all: false }));
    });

    test("reach and attack paths: Other Ltd's things never appear in Mock Group's views, and every way in is Mock Group's own finding", async () => {
      const other = await rows(both, "SELECT account_id, thing_key FROM thing_reach", `e:${both.otherLtd}`);
      assert.ok(other.rows.length > 0, "Other Ltd has things on its map");
      const theirs = new Set(other.rows.map(([accountId, key]) => `${accountId}|${key}`));
      for (const scope of mockScopes(both, { all: false }))
        for (const table of ["thing_reach", "attack_paths", "attack_path_ways_in"]) {
          const r = await rows(both, `SELECT entity_id, account_id, thing_key FROM ${table}`, scope);
          for (const [entityId, accountId, key] of r.rows) {
            assert.equal(Number(entityId), both.mockGroup, `${table} in ${scope}`);
            assert.ok(both.mockAccounts.includes(String(accountId)), `${table} in ${scope} holds ${accountId}`);
            assert.ok(!theirs.has(`${accountId}|${key}`), `${table} in ${scope} holds Other Ltd's ${key}`);
          }
        }
      const entity = `e:${both.mockGroup}`;
      assert.ok(Number((await rows(both, "SELECT count(*) AS n FROM attack_paths", entity)).rows[0][0]) > 0, "Mock Group has attack paths");
      const stray = await rows(
        both,
        "SELECT w.fingerprint FROM attack_path_ways_in w LEFT JOIN findings f ON f.fingerprint = w.fingerprint WHERE f.fingerprint IS NULL",
        entity,
      );
      assert.deepEqual(stray.rows, [], "every way in is a finding in Mock Group's view");
    });

    test("with Other Ltd left out of All accounts, All accounts reads as it does without Other Ltd", async () => {
      const other = both.repo.entities.get(both.otherLtd!)!;
      both.repo.entities.update(other.id, { ...other, includeInAll: false });
      await both.idle(120_000);
      await differential(["all"]);
      await markerSweep(["all"]);
      // The tests below keep Other Ltd out of All accounts.
    });

    test("status, behind and progress in Mock Group's views don't change while Other Ltd has a scan waiting or a rebuild runs", async () => {
      const scopes = mockScopes(both, { all: true });
      const shape = (s: { state: string; sql: boolean; behind: unknown[]; progress: { total: number } | null }) => ({
        state: s.state,
        sql: s.sql,
        behind: s.behind,
        total: s.progress?.total ?? null,
      });
      const statuses = async (app: DataApp) => Promise.all(scopes.map(async (scope) => shape(await app.json(scoped("/api/data/status", scope)))));
      both.data.test.pause(true);
      try {
        await seeding(async () => {
          await both.scanner.start("manual", both.otherAccounts).done;
        });
        const waiting = await both.json(scoped("/api/data/status", `e:${both.otherLtd}`));
        assert.ok(waiting.behind.length > 0, "Other Ltd's view says its scan is waiting");
        assert.deepEqual(await statuses(both), await statuses(alone));
      } finally {
        both.data.test.pause(false);
      }
      await both.idle(120_000);

      // A rebuild takes longer in the world with more accounts, so the two planes are never compared at one instant:
      // each plane's views are read until its rebuild is done, and what a view learns of it must be its own accounts.
      const watch = async (app: DataApp) => {
        const started = (await app.json(scoped("/api/data/status", `e:${app.mockGroup}`))).generation as number;
        assert.equal((await app.call("/api/data/rebuild", { method: "POST", body: "{}" })).status, 202);
        const seen: { scope: string; status: any }[] = [];
        const until = Date.now() + 300_000;
        for (;;) {
          const now = await Promise.all(scopes.map(async (scope) => ({ scope, status: await app.json(scoped("/api/data/status", scope)) })));
          seen.push(...now);
          if (now.every((n) => n.status.state === "ready" && n.status.generation > started)) break;
          assert.ok(Date.now() < until, "the rebuild never finished");
          await new Promise((r) => setTimeout(r, 20));
        }
        return seen;
      };
      for (const [app, world] of [
        [both, "with Other Ltd"],
        [alone, "without Other Ltd"],
      ] as const) {
        for (const { scope, status } of await watch(app)) {
          assert.ok(["ready", "rebuilding"].includes(status.state), `${world}, ${scope}: ${status.state}`);
          assert.equal(status.sql, true, `${world}, ${scope}`);
          const own = new Set(app.mockAccounts);
          assert.ok(
            status.behind.every((b: { id: string }) => own.has(b.id)),
            `${world}, ${scope}: behind names only Mock Group's accounts`,
          );
          if (status.progress) {
            assert.equal(status.progress.total, accountsOf(app, scope), `${world}, ${scope}: the progress counts the view's own accounts`);
            assert.ok(status.progress.done <= status.progress.total, `${world}, ${scope}`);
          }
        }
      }
    });

    test("scope keys: another entity's answers exactly as an unknown one, and a limited user's All accounts is their entity", async () => {
      const limited = both.limitedAs("viewer", [both.mockGroup], "viewer-mock-group");
      const other = await query(limited, { sql: "SELECT 1 AS one", scope: `e:${both.otherLtd}` });
      const unknown = await query(limited, { sql: "SELECT 1 AS one", scope: "e:999" });
      assert.deepEqual([other.status, other.body], [404, unknown.body]);
      assert.equal(other.body.code, "scope");
      for (const path of ["/api/data/schema", "/api/data/coverage", "/api/data/status", "/api/findings/triage"]) {
        const a = await limited.call(scoped(path, `e:${both.otherLtd}`));
        const b = await limited.call(scoped(path, "e:999"));
        assert.deepEqual([a.status, await a.json()], [b.status, await b.json()], path);
      }
      for (const t of ["findings", "accounts", "entities", "known_addresses", "table_status"])
        assert.deepEqual(
          normalise(await rows(limited, `SELECT * FROM ${t}`, "all")),
          normalise(await rows(limited, `SELECT * FROM ${t}`, `e:${both.mockGroup}`)),
          t,
        );
      // A set that mixes entities answers as pages answer it: for the limited user, the account they can't see is
      // dropped as an unknown one would be, leaving their own; for an admin, it is refused while Other Ltd is out of
      // All accounts.
      const mixed = `s:${[both.mockAccounts[0], both.otherAccounts[0]].sort().join(",")}`;
      const unknownSet = `s:${[both.mockAccounts[0], "no-such-account"].sort().join(",")}`;
      {
        const page = await limited.call(scoped("/api/findings", mixed));
        const r = await rows(limited, "SELECT DISTINCT account_id FROM accounts", mixed);
        assert.equal(page.status, 200);
        assert.deepEqual(r.rows, [[both.mockAccounts[0]]]);
        assert.deepEqual(normalise(r), normalise(await rows(limited, "SELECT DISTINCT account_id FROM accounts", unknownSet)));
      }
      assert.equal(both.repo.entities.get(both.otherLtd!)?.includeInAll, false);
      {
        const page = await both.call(scoped("/api/findings", mixed));
        const r = await query(both, { sql: "SELECT 1 AS one", scope: mixed });
        assert.equal(page.status, 404);
        assert.equal(r.status, 404);
        assert.equal(r.body.code, "scope");
      }
      for (const id of both.mockAccounts) {
        const got = await rows(limited, "SELECT DISTINCT account_id FROM accounts", `a:${id}`);
        assert.deepEqual(got.rows, [[id]]);
      }
      const aws = await rows(limited, "SELECT DISTINCT platform FROM accounts", `e:${both.mockGroup}@aws`);
      assert.deepEqual(aws.rows, [["aws"]]);
      const findings = await rows(limited, "SELECT DISTINCT platform FROM findings", `e:${both.mockGroup}@aws`);
      assert.ok(findings.rows.every((r) => r[0] === "aws"));
    });

    test("freshness of access: each query reflects a change made since the one before", async () => {
      const { repo } = both;
      const other = repo.entities.get(both.otherLtd!)!;
      const entitiesInAll = async (as: Caller) =>
        (await rows(as, "SELECT DISTINCT entity_id FROM accounts ORDER BY entity_id", "all")).rows.map((r) => Number(r[0]));
      const mg = both.mockGroup;
      const ol = both.otherLtd!;
      repo.entities.update(ol, { ...other, includeInAll: true });
      try {
        const user = await userAs(both, "viewer", null);
        assert.deepEqual(
          await entitiesInAll(user),
          [mg, ol].sort((a, b) => a - b),
        );
        repo.users.setEntities(user.id, [mg]);
        assert.deepEqual(await entitiesInAll(user), [mg]);
        repo.users.setEntities(user.id, null);
        assert.deepEqual(
          await entitiesInAll(user),
          [mg, ol].sort((a, b) => a - b),
        );
        repo.entities.update(ol, { ...other, includeInAll: false });
        assert.deepEqual(await entitiesInAll(user), [mg]);
        repo.entities.update(ol, { ...other, includeInAll: true });
        assert.deepEqual(
          await entitiesInAll(user),
          [mg, ol].sort((a, b) => a - b),
        );
      } finally {
        repo.entities.update(ol, { ...other, includeInAll: false });
      }
      // A user whose last entity is removed sees nothing at all.
      const spare = repo.entities.create("Spare entity");
      const user = await userAs(both, "viewer", [spare.id]);
      assert.equal((await sql(user, "SELECT 1 AS one", `e:${spare.id}`)).status, 200);
      repo.entities.delete(spare.id);
      assert.deepEqual((await rows(user, "SELECT count(*) AS n FROM accounts", "all")).rows, [[0]]);
      assert.deepEqual((await rows(user, "SELECT count(*) AS n FROM findings", "all")).rows, [[0]]);
      const gone = await sql(user, "SELECT 1 AS one", `e:${spare.id}`);
      assert.deepEqual([gone.status, gone.body.code], [404, "scope"]);
    });

    test("known addresses moved to Other Ltd leave nothing of theirs in Mock Group's tables", async () => {
      const { repo } = both;
      const mg = both.mockGroup;
      const own = repo.addresses.put({ cidr: MOCK_KNOWN.office, entityId: mg, tags: ["moved-entry-a"], note: "moved-note-a" }, "admin");
      const everyone = repo.addresses.put({ cidr: MOCK_KNOWN.bank, entityId: null, tags: ["moved-entry-b"], note: "moved-note-b" }, "admin");
      await both.idle(120_000);
      const tags = async () => (await rows(both, "SELECT tag FROM known_address_tags", `e:${mg}`)).rows.map((r) => r[0]);
      assert.ok((await tags()).includes("moved-entry-a") && (await tags()).includes("moved-entry-b"), "Mock Group reads both entries first");
      repo.addresses.update(own, { cidr: MOCK_KNOWN.office, entityId: both.otherLtd, tags: ["moved-entry-a"], note: "moved-note-a" }, "admin");
      repo.addresses.update(everyone, { cidr: MOCK_KNOWN.bank, entityId: both.otherLtd, tags: ["moved-entry-b"], note: "moved-note-b" }, "admin");
      await both.idle(120_000);
      const gone = ["moved-entry-a", "moved-entry-b", "moved-note-a", "moved-note-b"];
      for (const t of TABLES.filter((t) => t.name === "known_addresses" || t.name === "known_address_tags" || t.columns.some((c) => c.name === "lets_in")))
        assertClean((await query(both, { sql: `SELECT * FROM ${t.name}`, scope: `e:${mg}`, limit: MAX_ROWS })).raw, gone, `${t.name} after the move`);
      // Other Ltd reads them now.
      assert.ok((await rows(both, "SELECT tag FROM known_address_tags", `e:${both.otherLtd}`)).rows.some((r) => r[0] === "moved-entry-a"));
    });

    test("existence: every table exists in every view, empty where it doesn't apply", async () => {
      for (const scope of [...mockScopes(both, { all: true }), `e:${both.otherLtd}`]) {
        const r = await query(both, { sql: COUNTS, scope });
        assert.equal(r.status, 200, `${scope}: ${r.raw.slice(0, 300)}`);
      }
      const cloudflareOnly = await rows(
        both,
        "SELECT (SELECT count(*) FROM images) AS images, (SELECT count(*) FROM vercel_projects) AS projects",
        `a:${both.otherAccounts.find((id) => !id.startsWith("gt_"))}`,
      );
      assert.deepEqual(cloudflareOnly.rows, [[0, 0]]);
    });

    test("an account moved to Other Ltd while queries run never shows its rows in the wrong entity", async () => {
      const { repo } = both;
      const mg = both.mockGroup;
      const ol = both.otherLtd!;
      const moving = both.mockAccounts.find((id) => repo.accounts.get(id)?.provider === "vercel")!;
      const countIn = async (scope: string) => {
        const r = await sql(both, "SELECT count(*) AS n FROM findings WHERE account_id = :id", scope, { id: moving });
        return r;
      };
      const before = (await countIn(`e:${mg}`)).body.rows[0][0];
      assert.ok(before > 0, "the account has findings to move");
      assert.deepEqual((await countIn(`e:${ol}`)).body.rows, [[0]]);
      both.data.test.hold("move");
      try {
        repo.accounts.setEntity(moving, ol);
        const deadline = Date.now() + 5000;
        while (Date.now() < deadline) {
          const answers = await Promise.all([countIn(`e:${mg}`), countIn(`e:${ol}`)]);
          for (const r of answers) {
            if (r.status === 503) assert.equal(r.body.code, "data");
            else {
              assert.equal(r.status, 200);
              assert.deepEqual(r.body.rows, [[0]], "rows half-way through a move are visible to neither entity");
            }
          }
          await new Promise((r) => setTimeout(r, 100));
        }
      } finally {
        both.data.test.hold(null);
      }
      await both.idle(120_000);
      assert.deepEqual((await countIn(`e:${mg}`)).body.rows, [[0]]);
      const after = await sql(both, "SELECT count(*) AS n FROM findings WHERE account_id = :id AND entity_id = :e", `e:${ol}`, { id: moving, e: ol });
      assert.deepEqual(after.body.rows, [[before]]);
      repo.accounts.setEntity(moving, mg);
      await both.idle(120_000);
    });

    if (backend.name === "SQLite")
      test("another entity's physical tables answer as made-up names do", async () => {
        const storeDir = join(both.dataDir, "datastore");
        const current = readCurrent(storeDir);
        assert.ok(current, "the plane wrote current.json");
        const file = isAbsolute(current.file) ? current.file : join(storeDir, current.file);
        const db = new DatabaseSync(file, { readOnly: true });
        let real: string;
        try {
          real = db.prepare(`SELECT physical FROM ${PHYSICAL_TABLES} WHERE entity_id = ? AND logical = 'findings'`).get(both.otherLtd!)!.physical as string;
        } finally {
          db.close();
        }
        const made = newPhysicalName();
        const a = await sql(both, `SELECT * FROM ${real}`, `e:${both.mockGroup}`);
        const b = await sql(both, `SELECT * FROM ${made}`, `e:${both.mockGroup}`);
        assert.equal(a.status, 400);
        assert.equal(a.body.error, MSG.noTable(real, null));
        assert.equal(b.body.error.replace(made, "<name>"), a.body.error.replace(real, "<name>"));
        assert.deepEqual([a.body.code, a.body.position], [b.body.code, b.body.position]);
      });
  });
}
