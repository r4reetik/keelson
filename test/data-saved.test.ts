// Saved queries and dashboards: who sees, changes, shares, undoes, deletes
// and restores an item of each visibility; who an item goes to when it is made private
// again; what removing an entity or a user does to items; items without sign-in;
// conflicting saves; Undo; deletion kept for 30 days; built-ins nobody changes; the
// names a saved query uses that this Keelson no longer has; and that one shared
// dashboard gives each viewer the rows of their own access.

import { after, before, describe, mock, test } from "node:test";
import assert from "node:assert/strict";
import { makeApp, type TestApp } from "./helpers/app.ts";
import { sql, twoEntityApp, type Caller } from "./helpers/data.ts";
import { MSG } from "../src/shared/data/messages.ts";
import { MAX_ITEMS_PER_OWNER } from "../src/store/saved.ts";
import { catalogNames, TABLES, type CatalogNames } from "../src/shared/data/catalog.ts";
import { STARTERS } from "../src/shared/data/starters.ts";
import type { DashboardDto, SavedQueryDto } from "../src/shared/data/api.ts";
import type { TableDef } from "../src/shared/data/types.ts";

type Who = "owner" | "sameEntityAnalyst" | "otherEntityAnalyst" | "limitedViewer" | "unlimitedViewer" | "admin";
type Kind = "private" | "entity" | "instance";

const save = async (as: Caller, title: string, body: Record<string, unknown> = {}) => {
  const res = await as.call("/api/queries", { method: "POST", body: JSON.stringify({ title, sql: "SELECT count(*) AS n FROM findings", ...body }) });
  assert.equal(res.status, 201, await res.clone().text());
  return (await res.json()) as SavedQueryDto;
};
/** A response's JSON body, for reading its fields. */
const read = async (res: Response): Promise<any> => res.json();
/** Every change is sent as JSON, as the web sends it (a DELETE with an empty object). */
const status = async (as: Caller, path: string, method: string, body?: unknown) =>
  (await as.call(path, { method, ...(body === undefined && method === "GET" ? {} : { body: JSON.stringify(body ?? {}) }) })).status;

describe("who sees, changes and shares an item", () => {
  let app: TestApp;
  let users: Record<Who, Caller>;
  let acme: number;
  let beta: number;
  const items = {} as Record<Kind, number>;

  before(async () => {
    app = makeApp({ configured: true });
    acme = app.repo.entities.create("Acme").id;
    beta = app.repo.entities.create("Beta").id;
    users = {
      owner: app.as("analyst"),
      sameEntityAnalyst: app.limitedAs("analyst", [acme], "analyst-acme"),
      otherEntityAnalyst: app.limitedAs("analyst", [beta], "analyst-beta"),
      limitedViewer: app.limitedAs("viewer", [acme], "viewer-acme"),
      unlimitedViewer: app.as("viewer"),
      admin: app,
    };
    items.private = (await save(users.owner, "Mine")).id;
    items.entity = (await save(users.owner, "For Acme")).id;
    items.instance = (await save(users.owner, "For everyone")).id;
    assert.equal(await status(users.owner, `/api/queries/${items.entity}/sharing`, "PUT", { visibility: "entity", entityId: acme }), 200);
    assert.equal(await status(users.owner, `/api/queries/${items.instance}/sharing`, "PUT", { visibility: "instance", entityId: null }), 200);
  });
  after(() => app.cleanup());

  // Who sees each item (GET answers 200, else 404), and who may change what they see (else 403 code "role").
  const sees: Record<Who, Record<Kind, boolean>> = {
    owner: { private: true, entity: true, instance: true },
    sameEntityAnalyst: { private: false, entity: true, instance: false },
    otherEntityAnalyst: { private: false, entity: false, instance: false },
    limitedViewer: { private: false, entity: true, instance: false },
    unlimitedViewer: { private: false, entity: true, instance: true },
    admin: { private: false, entity: true, instance: true },
  };
  const changes: Record<Who, boolean> = {
    owner: true,
    sameEntityAnalyst: true,
    otherEntityAnalyst: false,
    limitedViewer: false,
    unlimitedViewer: false,
    admin: true,
  };
  const usernames: Record<Who, string> = {
    owner: "analyst",
    sameEntityAnalyst: "analyst-acme",
    otherEntityAnalyst: "analyst-beta",
    limitedViewer: "viewer-acme",
    unlimitedViewer: "viewer",
    admin: "admin",
  };
  const expected = (who: Who, kind: Kind) => (!sees[who][kind] ? 404 : changes[who] ? 200 : 403);

  test("each user sees exactly the items their access allows, in the list and by ID, and never another's private item", async () => {
    for (const who of Object.keys(sees) as Who[]) {
      const list = (await users[who].json("/api/queries")).queries as SavedQueryDto[];
      for (const kind of Object.keys(items) as Kind[]) {
        assert.equal(
          list.some((q) => q.id === items[kind]),
          sees[who][kind],
          `${who} lists the ${kind} item`,
        );
        const res = await users[who].call(`/api/queries/${items[kind]}`);
        assert.equal(res.status, sees[who][kind] ? 200 : 404, `${who} opens the ${kind} item`);
        if (res.status === 404) assert.deepEqual(await res.json(), { error: MSG.queryGone }, "hidden reads as missing");
      }
    }
    const gone = await users.owner.call("/api/queries/999999");
    assert.deepEqual([gone.status, await gone.json()], [404, { error: MSG.queryGone }]);
  });

  test("each user changes, undoes, deletes and restores only what their role and entities allow", async () => {
    for (const who of Object.keys(sees) as Who[]) {
      for (const kind of Object.keys(items) as Kind[]) {
        const id = items[kind];
        const want = expected(who, kind);
        const current = (await users.owner.json(`/api/queries/${id}`)) as SavedQueryDto;
        const put = await users[who].call(`/api/queries/${id}`, {
          method: "PUT",
          body: JSON.stringify({ title: current.title, sql: `SELECT ${who.length} AS n`, updatedAt: current.updatedAt }),
        });
        assert.equal(put.status, want, `${who} saves the ${kind} item`);
        if (want === 403) assert.equal((await read(put)).code, "role");
        if (want !== 200) {
          assert.equal(await status(users[who], `/api/queries/${id}/undo`, "POST", { updatedAt: current.updatedAt }), want, `${who} undoes the ${kind} item`);
          assert.equal(await status(users[who], `/api/queries/${id}`, "DELETE"), want, `${who} deletes the ${kind} item`);
          continue;
        }
        const saved = (await put.json()) as SavedQueryDto;
        assert.equal(saved.canUndo, true);
        assert.equal(saved.updatedBy, usernames[who], "the change records who made it");
        const undone = await users[who].call(`/api/queries/${id}/undo`, { method: "POST", body: JSON.stringify({ updatedAt: saved.updatedAt }) });
        assert.equal(undone.status, 200, `${who} undoes the ${kind} item`);
        assert.equal(((await undone.json()) as SavedQueryDto).sql, current.sql, "Undo puts the version before back");
        assert.equal(await status(users[who], `/api/queries/${id}`, "DELETE"), 200, `${who} deletes the ${kind} item`);
        assert.equal(await status(users.owner, `/api/queries/${id}`, "GET"), 404, "a deleted item is gone for everyone, its owner too");
        assert.equal(await status(users[who], `/api/queries/${id}/restore`, "POST", {}), 200, `${who} restores the ${kind} item`);
        assert.equal(await status(users.owner, `/api/queries/${id}`, "GET"), 200);
      }
    }
  });

  test("sharing needs the share permission, an entity the user sees, and no limit for every entity", async () => {
    // Viewers lack `share`: the guard answers 403 before the item is looked up, even for one that doesn't exist.
    for (const who of ["limitedViewer", "unlimitedViewer"] as const)
      for (const id of [items.entity, 999999]) {
        const res = await users[who].call(`/api/queries/${id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "instance", entityId: null }) });
        assert.equal(res.status, 403);
        assert.equal((await read(res)).code, "role");
      }
    // A limited analyst shares within their entity, but not with every entity nor with one they don't see.
    const mine = await save(users.sameEntityAnalyst, "Acme notes");
    assert.equal(await status(users.sameEntityAnalyst, `/api/queries/${mine.id}/sharing`, "PUT", { visibility: "entity", entityId: acme }), 200);
    const wide = await users.sameEntityAnalyst.call(`/api/queries/${mine.id}/sharing`, {
      method: "PUT",
      body: JSON.stringify({ visibility: "instance", entityId: null }),
    });
    assert.equal(wide.status, 403);
    assert.equal((await read(wide)).code, "role");
    const elsewhere = await users.sameEntityAnalyst.call(`/api/queries/${mine.id}/sharing`, {
      method: "PUT",
      body: JSON.stringify({ visibility: "entity", entityId: beta }),
    });
    assert.deepEqual([elsewhere.status, await elsewhere.json()], [404, { error: "Unknown entity" }]);
    // The other entity's analyst can't share what they can't see.
    assert.equal(await status(users.otherEntityAnalyst, `/api/queries/${items.entity}/sharing`, "PUT", { visibility: "entity", entityId: beta }), 404);
    // A body that doesn't name an entity exactly when it shares with one is refused.
    assert.equal(await status(users.owner, `/api/queries/${mine.id}/sharing`, "PUT", { visibility: "entity", entityId: null }), 400);
    assert.equal(await status(users.owner, `/api/queries/${items.instance}/sharing`, "PUT", { visibility: "instance", entityId: acme }), 400);
    assert.equal(await status(users.owner, `/api/queries/${items.instance}/sharing`, "PUT", { visibility: "team", entityId: null }), 400);
  });

  test("sharing an item drops the version saved while it was private: Undo never shows a private draft", async () => {
    const draft = await save(users.owner, "Drafted", { sql: "SELECT 'PRIVATE DRAFT' AS secret" });
    const res = await users.owner.call(`/api/queries/${draft.id}`, {
      method: "PUT",
      body: JSON.stringify({ title: "Drafted", sql: "SELECT 1 AS n", updatedAt: draft.updatedAt }),
    });
    assert.equal(res.status, 200);
    assert.equal(((await res.json()) as SavedQueryDto).canUndo, true, "the owner may undo while it is private");
    assert.equal(await status(users.owner, `/api/queries/${draft.id}/sharing`, "PUT", { visibility: "entity", entityId: acme }), 200);
    for (const who of ["sameEntityAnalyst", "admin", "owner"] as const) {
      const seen = (await read(await users[who].call(`/api/queries/${draft.id}`))) as SavedQueryDto;
      assert.equal(seen.canUndo, false, `${who} is offered no Undo`);
      assert.equal(await status(users[who], `/api/queries/${draft.id}/undo`, "POST", { updatedAt: seen.updatedAt }), 400, `${who} undoes nothing`);
      assert.equal(((await read(await users[who].call(`/api/queries/${draft.id}`))) as SavedQueryDto).sql, "SELECT 1 AS n");
    }
    // A save after sharing is undone as before.
    const shared = (await read(await users.owner.call(`/api/queries/${draft.id}`))) as SavedQueryDto;
    const next = await users.owner.call(`/api/queries/${draft.id}`, {
      method: "PUT",
      body: JSON.stringify({ title: "Drafted", sql: "SELECT 2 AS n", updatedAt: shared.updatedAt }),
    });
    assert.equal(((await next.json()) as SavedQueryDto).canUndo, true);
  });

  test("a list reads only the rows its user sees, in SQL, not every item and then a filter", () => {
    const store = app.repo.saved.queries;
    const owner = store.get(items.private)!.ownerId!;
    const nobody = 1_000_000;
    const ids = (user: { id: number; entities: number[] | null }) =>
      store
        .list(user)
        .map((q) => q.id)
        .sort((a, b) => a - b);
    const of = (...kinds: Kind[]) => kinds.map((k) => items[k]).sort((a, b) => a - b);
    // Other tests add items; only these three are compared.
    const mine = (list: number[]) => list.filter((id) => Object.values(items).includes(id));
    assert.deepEqual(mine(ids({ id: owner, entities: null })), of("private", "entity", "instance"));
    assert.deepEqual(mine(ids({ id: nobody, entities: null })), of("entity", "instance"));
    assert.deepEqual(mine(ids({ id: nobody, entities: [acme] })), of("entity"));
    assert.deepEqual(mine(ids({ id: nobody, entities: [beta] })), []);
    assert.deepEqual(mine(ids({ id: nobody, entities: [] })), []);
    assert.deepEqual(mine(ids({ id: owner, entities: [beta] })), of("private"), "a limited owner still sees their private item");
  });

  test("an item says who it is for, who owns it and what the user may do", async () => {
    const asOwner = (await users.owner.json(`/api/queries/${items.entity}`)) as SavedQueryDto;
    assert.equal(asOwner.mine, true);
    assert.equal(asOwner.owner, "analyst");
    assert.equal(asOwner.entityName, "Acme");
    assert.equal(asOwner.audience, "everyone who can see Acme");
    assert.deepEqual([asOwner.canEdit, asOwner.canShare], [true, true]);
    const asViewer = (await users.limitedViewer.json(`/api/queries/${items.entity}`)) as SavedQueryDto;
    assert.deepEqual([asViewer.mine, asViewer.canEdit, asViewer.canShare, asViewer.canUndo], [false, false, false, false]);
    const instance = (await users.admin.json(`/api/queries/${items.instance}`)) as SavedQueryDto;
    assert.equal(instance.audience, "everyone who can see every entity");
    const own = (await users.owner.json(`/api/queries/${items.private}`)) as SavedQueryDto;
    assert.equal(own.audience, "");
  });
});

describe("owners, entities and users that go away", () => {
  let app: TestApp;
  let acme: number;
  let beta: number;
  before(() => {
    app = makeApp({ configured: true });
    acme = app.repo.entities.create("Acme").id;
    beta = app.repo.entities.create("Beta").id;
  });
  after(() => app.cleanup());

  test("made private again, an item goes to its owner while they still reach it, else to whoever makes the change", async () => {
    const owner = app.limitedAs("analyst", [acme], "owner-acme");
    const colleague = app.limitedAs("analyst", [acme], "colleague-acme");
    const kept = await save(owner, "Kept");
    assert.equal(await status(owner, `/api/queries/${kept.id}/sharing`, "PUT", { visibility: "entity", entityId: acme }), 200);
    const back = await colleague.call(`/api/queries/${kept.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "private", entityId: null }) });
    assert.equal(back.status, 200);
    assert.equal(await status(colleague, `/api/queries/${kept.id}`, "GET"), 404, "the colleague no longer sees it: it went back to its owner");
    assert.equal(((await owner.json(`/api/queries/${kept.id}`)) as SavedQueryDto).visibility, "private");

    const moved = await save(owner, "Moved");
    assert.equal(await status(owner, `/api/queries/${moved.id}/sharing`, "PUT", { visibility: "entity", entityId: acme }), 200);
    app.repo.users.setEntities(owner.id, [beta]);
    const taken = await colleague.call(`/api/queries/${moved.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "private", entityId: null }) });
    assert.equal(taken.status, 200);
    const dto = (await taken.json()) as SavedQueryDto;
    assert.deepEqual([dto.visibility, dto.mine, dto.owner], ["private", true, "colleague-acme"]);
    assert.equal(await status(owner, `/api/queries/${moved.id}`, "GET"), 404);
  });

  test("removing an entity deletes the items shared with it", async () => {
    const gone = app.repo.entities.create("Gone Co").id;
    const q = await save(app, "Gone Co hosts");
    assert.equal(await status(app, `/api/queries/${q.id}/sharing`, "PUT", { visibility: "entity", entityId: gone }), 200);
    const d = await app.call("/api/dashboards", {
      method: "POST",
      body: JSON.stringify({ title: "Gone Co", definition: { format: 1, params: [], widgets: [] } }),
    });
    const dash = (await d.json()) as DashboardDto;
    assert.equal(await status(app, `/api/dashboards/${dash.id}/sharing`, "PUT", { visibility: "entity", entityId: gone }), 200);
    app.repo.entities.delete(gone);
    assert.equal(await status(app, `/api/queries/${q.id}`, "GET"), 404);
    assert.equal(await status(app, `/api/dashboards/${dash.id}`, "GET"), 404);
    assert.equal(app.repo.saved.queries.get(q.id, { deleted: true }), null, "deleted, not hidden");
  });

  test("removing a user deletes their private items and leaves their shared ones without an owner", async () => {
    const leaver = app.as("manager");
    const priv = await save(leaver, "Private");
    const shared = await save(leaver, "Shared");
    assert.equal(await status(leaver, `/api/queries/${shared.id}/sharing`, "PUT", { visibility: "instance", entityId: null }), 200);
    app.repo.users.delete(app.repo.users.byUsername("manager")!.id);
    assert.equal(app.repo.saved.queries.get(priv.id, { deleted: true }), null);
    const left = (await app.json(`/api/queries/${shared.id}`)) as SavedQueryDto;
    assert.deepEqual([left.owner, left.mine, left.visibility, left.canEdit], [null, false, "instance", true]);
    // Made private, an item without an owner becomes the private item of whoever makes the change.
    const mine = await app.call(`/api/queries/${shared.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "private", entityId: null }) });
    assert.deepEqual([(await read(mine)).mine, mine.status], [true, 200]);
  });
});

describe("saving, conflicts, Undo and deleting", () => {
  let app: TestApp;
  before(() => {
    app = makeApp({ configured: true });
  });
  after(() => app.cleanup());

  test("a save with a stale updatedAt answers 409, however fast the saves come", async () => {
    const q = await save(app, "Racing");
    const first = await app.call(`/api/queries/${q.id}`, {
      method: "PUT",
      body: JSON.stringify({ title: "One", sql: "SELECT 1 AS n", updatedAt: q.updatedAt }),
    });
    assert.equal(first.status, 200);
    const stale = await app.call(`/api/queries/${q.id}`, {
      method: "PUT",
      body: JSON.stringify({ title: "Two", sql: "SELECT 2 AS n", updatedAt: q.updatedAt }),
    });
    assert.deepEqual([stale.status, await stale.json()], [409, { error: MSG.queryChanged, code: "conflict" }]);
    const one = (await first.json()) as SavedQueryDto;
    assert.notEqual(one.updatedAt, q.updatedAt);
    const undoStale = await app.call(`/api/queries/${q.id}/undo`, { method: "POST", body: JSON.stringify({ updatedAt: q.updatedAt }) });
    assert.equal(undoStale.status, 409);
    assert.equal(
      await status(app, `/api/queries/${q.id}`, "PUT", { title: "Three", sql: "SELECT 3 AS n" }),
      400,
      "a change must say which version it was made to",
    );
  });

  test("Undo puts back the version before the last save, and again goes forward; with nothing saved it is refused", async () => {
    const q = await save(app, "Undoable", { description: "first", sql: "SELECT 1 AS n" });
    const res = await app.call(`/api/queries/${q.id}`, {
      method: "PUT",
      body: JSON.stringify({ title: "Undoable 2", description: "second", sql: "SELECT 2 AS n", updatedAt: q.updatedAt }),
    });
    const two = (await res.json()) as SavedQueryDto;
    const back = (await app.json(`/api/queries/${q.id}/undo`, "POST", { updatedAt: two.updatedAt })) as SavedQueryDto;
    assert.deepEqual([back.title, back.description, back.sql], ["Undoable", "first", "SELECT 1 AS n"]);
    const again = (await app.json(`/api/queries/${q.id}/undo`, "POST", { updatedAt: back.updatedAt })) as SavedQueryDto;
    assert.deepEqual([again.title, again.sql], ["Undoable 2", "SELECT 2 AS n"]);
    const fresh = await save(app, "Fresh");
    assert.equal(fresh.canUndo, false);
    assert.equal(await status(app, `/api/queries/${fresh.id}/undo`, "POST", { updatedAt: fresh.updatedAt }), 400);
  });

  test("what a saved query may hold is checked before it is stored", async () => {
    const bad = async (body: Record<string, unknown>) => {
      const res = await app.call("/api/queries", { method: "POST", body: JSON.stringify(body) });
      assert.equal(res.status, 400, JSON.stringify(body).slice(0, 80));
      return (await res.json()) as { error: string; code: string; position?: number };
    };
    assert.equal((await bad({ title: " ", sql: "SELECT 1" })).error, "Give the query a title.");
    assert.equal((await bad({ title: "t".repeat(121), sql: "SELECT 1" })).error, "A title is up to 120 characters.");
    assert.equal((await bad({ title: "x", description: "d".repeat(2001), sql: "SELECT 1" })).error, "A description is up to 2,000 characters.");
    const write = await bad({ title: "x", sql: "  DELETE FROM findings" });
    assert.deepEqual([write.error, write.code, write.position], [MSG.readOnly, "query", 2]);
    assert.equal((await bad({ title: "x", sql: "SELECT :sev" })).error, "The SQL uses :sev, which has no parameter. Add it under Parameters.");
    assert.equal(
      (await bad({ title: "x", sql: "SELECT 1", params: [{ name: "sev", label: "Severity", type: "severity", default: null }] })).error,
      "The parameter sev isn't used in the SQL. Use :sev or remove it.",
    );
    assert.equal((await bad({ title: "x\u0000", sql: "SELECT 1" })).error, MSG.nul);
    assert.equal((await bad({ title: "x", sql: `SELECT ${"1+".repeat(50_000)}1` })).error, MSG.tooLong);
    // SQL saved on one backend must open on the other: what PostgreSQL reads differently is refused on SQLite too.
    assert.equal((await bad({ title: "x", sql: "SELECT [title] FROM findings" })).error, MSG.notPortable('names quoted with [ ] or backticks (write "name")'));
    const ok = await save(app, "Typed", {
      sql: "SELECT count(*) AS n FROM findings WHERE has_item(:sev, severity)",
      params: [{ name: "sev", label: "Severity", type: "severity", multiple: true, default: ["critical"] }],
    });
    assert.deepEqual(ok.params, [{ name: "sev", label: "Severity", type: "severity", multiple: true, default: ["critical"] }]);
  });

  test("a deleted item is gone for everyone, can be restored for 30 days, and is purged after", async () => {
    const q = await save(app, "Short-lived");
    const viewer = app.as("viewer");
    assert.equal(await status(app, `/api/queries/${q.id}/sharing`, "PUT", { visibility: "instance", entityId: null }), 200);
    assert.equal(await status(viewer, `/api/queries/${q.id}`, "GET"), 200);
    assert.deepEqual(await app.json(`/api/queries/${q.id}`, "DELETE", {}), { ok: true });
    for (const who of [app, viewer]) {
      assert.equal(await status(who, `/api/queries/${q.id}`, "GET"), 404);
      assert.equal(
        ((await who.json("/api/queries")).queries as SavedQueryDto[]).some((x) => x.id === q.id),
        false,
      );
    }
    assert.equal(await status(app, `/api/queries/${q.id}`, "DELETE"), 404, "deleting twice finds nothing the second time");
    assert.equal(await status(viewer, `/api/queries/${q.id}/restore`, "POST", {}), 403, "only someone who could change it restores it");
    assert.equal(await status(app, `/api/queries/${q.id}/restore`, "POST", {}), 200);
    assert.equal(await status(viewer, `/api/queries/${q.id}`, "GET"), 200);

    // 29 days after a delete it can still come back; 31 days after, the next write purges it.
    const repo = app.repo.saved.queries;
    const start = Date.now();
    mock.timers.enable({ apis: ["Date"], now: start });
    try {
      assert.ok(repo.remove(q.id));
      mock.timers.setTime(start + 29 * 86_400_000);
      assert.ok(repo.restore(q.id), "restored within 30 days");
      mock.timers.setTime(start + 30 * 86_400_000);
      assert.ok(repo.remove(q.id));
      mock.timers.setTime(start + 61 * 86_400_000);
      repo.create({
        ownerId: null,
        visibility: "instance",
        entityId: null,
        title: "Any write",
        description: "",
        body: { sql: "SELECT 1", params: [] },
        by: null,
      });
      assert.equal(app.repo.store.get("SELECT id FROM saved_queries WHERE id = ?", q.id), undefined, "purged from the table");
      assert.equal(repo.restore(q.id), null);
    } finally {
      mock.timers.reset();
    }
  });
});

describe("built-in dashboards", () => {
  let app: TestApp;
  before(() => {
    app = makeApp({ configured: true });
  });
  after(() => app.cleanup());

  test("every user sees the built-ins first, and every change to one answers 404", async () => {
    const own = await app.call("/api/dashboards", {
      method: "POST",
      body: JSON.stringify({ title: "Mine", definition: { format: 1, params: [], widgets: [] } }),
    });
    assert.equal(own.status, 201);
    const list = (await app.as("viewer").json("/api/dashboards")).dashboards as DashboardDto[];
    assert.deepEqual(
      list.slice(0, STARTERS.length).map((d) => d.id),
      STARTERS.map((s) => `builtin:${s.slug}`),
    );
    const posture = (await app.json("/api/dashboards/builtin:posture")) as DashboardDto;
    assert.deepEqual(
      [posture.builtin, posture.visibility, posture.owner, posture.canEdit, posture.canShare, posture.canUndo],
      [true, "instance", null, false, false, false],
    );
    assert.ok(posture.definition.widgets.length > 0);
    const def = posture.definition;
    for (const [path, method, body] of [
      ["/api/dashboards/builtin:posture", "PUT", { title: "Mine now", definition: def, updatedAt: "" }],
      ["/api/dashboards/builtin:posture/undo", "POST", { updatedAt: "" }],
      ["/api/dashboards/builtin:posture", "DELETE", {}],
      ["/api/dashboards/builtin:posture/restore", "POST", {}],
      ["/api/dashboards/builtin:posture/sharing", "PUT", { visibility: "private", entityId: null }],
    ] as const) {
      const res = await app.call(path, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      assert.deepEqual([res.status, await res.json()], [404, { error: MSG.dashboardGone }], `${method} ${path}`);
    }
    assert.equal(await status(app, "/api/dashboards/builtin:nothing", "GET"), 404);
    // A built-in is changed by saving a copy.
    const copy = await app.call("/api/dashboards", { method: "POST", body: JSON.stringify({ title: "My posture", definition: def }) });
    assert.equal(copy.status, 201);
    assert.equal(((await copy.json()) as DashboardDto).visibility, "private");
  });

  test("a dashboard exports as a file without owner or entity, and imports as a private copy", async () => {
    const res = await app.call("/api/dashboards/builtin:triage/export");
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-disposition"), 'attachment; filename="keelson-dashboard-triage.json"');
    const file = await read(res);
    assert.deepEqual(Object.keys(file), ["keelson", "format", "exportedAt", "dashboard"]);
    const imported = await app.call("/api/dashboards/import", { method: "POST", body: JSON.stringify(file) });
    assert.equal(imported.status, 201);
    const dto = (await imported.json()) as DashboardDto;
    assert.deepEqual([dto.title, dto.visibility, dto.mine, dto.builtin], ["Triage", "private", true, false]);
    assert.deepEqual(dto.definition, STARTERS.find((s) => s.slug === "triage")!.definition);
    const exported = await app.call(`/api/dashboards/${dto.id}/export`);
    assert.equal(exported.headers.get("content-disposition"), 'attachment; filename="keelson-dashboard-triage.json"');
    const newer = await app.call("/api/dashboards/import", { method: "POST", body: JSON.stringify({ ...file, format: 2 }) });
    assert.deepEqual([newer.status, (await read(newer)).error], [400, MSG.newerDashboard]);
    assert.equal(await status(app.as("viewer"), `/api/dashboards/${dto.id}/export`, "GET"), 404, "another user's private dashboard doesn't export");
  });
});

describe("names a saved item uses that this Keelson no longer has", () => {
  let app: TestApp;
  before(() => {
    app = makeApp({ configured: true });
    // A later catalog: findings.severity was once findings.sev, and findings.flavour is gone.
    const tables = TABLES.map(
      (t): TableDef => (t.name === "findings" ? { ...t, columns: t.columns.map((c) => (c.name === "severity" ? { ...c, renamedFrom: ["sev"] } : c)) } : t),
    );
    app.repo.saved.names = catalogNames(tables, { "findings.flavour": { became: null, version: "0.23" } }, { "findings.sev": "0.24" });
  });
  after(() => app.cleanup());

  test("a query, a dashboard's widgets and an import list them, and are saved anyway", async () => {
    const q = await save(app, "Old names", { sql: "SELECT sev, flavour FROM findings" });
    const sentences = [MSG.usesRenamed("findings.sev", "findings.severity", "0.24"), MSG.usesRemoved("findings.flavour")];
    assert.deepEqual(q.problems, sentences);
    const fine = await save(app, "Current names", { sql: "SELECT severity FROM findings" });
    assert.deepEqual(fine.problems, []);
    const definition = {
      format: 1,
      params: [],
      widgets: [
        { id: "old", kind: "table", title: "Old", x: 0, y: 0, w: 6, h: 2, sql: "SELECT sev FROM findings" },
        { id: "new", kind: "table", title: "New", x: 6, y: 0, w: 6, h: 2, sql: "SELECT severity FROM findings" },
      ],
    };
    const res = await app.call("/api/dashboards/import", {
      method: "POST",
      body: JSON.stringify({
        keelson: "dashboard",
        format: 1,
        exportedAt: "2026-12-01T00:00:00.000Z",
        dashboard: { title: "Imported", description: "", definition },
      }),
    });
    assert.equal(res.status, 201);
    const dto = (await res.json()) as DashboardDto;
    assert.deepEqual(dto.widgetProblems, { old: [sentences[0]] });
    assert.deepEqual(dto.problems, [sentences[0]]);
  });
});

describe("lists of saved items stay light however long their SQL is", () => {
  let app: TestApp;
  /** How often the catalog's names are read, which working out an item's problems does for every word of its SQL. */
  let reads = 0;
  const counted = (names: CatalogNames): CatalogNames =>
    new Proxy(names, {
      get(target, key, receiver) {
        reads++;
        return Reflect.get(target, key, receiver);
      },
    });
  const later = (renamedIn: Record<string, string>) =>
    catalogNames(
      TABLES.map(
        (t): TableDef => (t.name === "findings" ? { ...t, columns: t.columns.map((c) => (c.name === "severity" ? { ...c, renamedFrom: ["sev"] } : c)) } : t),
      ),
      {},
      renamedIn,
    );
  before(() => {
    app = makeApp({ configured: true });
    app.repo.saved.names = counted(later({ "findings.sev": "0.24" }));
  });
  after(() => app.cleanup());

  test("a list sends no SQL, and works out an item's problems once per version, not on every request", async () => {
    const viewer = app.as("viewer");
    const q = await save(viewer, "Old name", { sql: "SELECT sev FROM findings" });
    const board = await read(
      await viewer.call("/api/dashboards", {
        method: "POST",
        body: JSON.stringify({
          title: "Board",
          definition: { format: 1, params: [], widgets: [{ id: "w", kind: "table", title: "Old", x: 0, y: 0, w: 6, h: 2, sql: "SELECT sev FROM findings" }] },
        }),
      }),
    );
    const sentence = MSG.usesRenamed("findings.sev", "findings.severity", "0.24");
    const lists = async () => ({
      queries: (await viewer.json("/api/queries")).queries as Record<string, unknown>[],
      dashboards: (await viewer.json("/api/dashboards")).dashboards as Record<string, unknown>[],
    });

    // The first list works out the built-ins; saving already worked out the user's own.
    await lists();
    reads = 0;
    const warm = await lists();
    assert.equal(reads, 0, "a list after the first works nothing out again");
    const listed = warm.queries.find((x) => x.id === q.id)!;
    assert.deepEqual(listed.problems, [sentence]);
    assert.equal("sql" in listed, false, "a list leaves the SQL out");
    assert.equal("params" in listed, false);
    const shown = warm.dashboards.find((x) => x.id === board.id)!;
    assert.deepEqual([shown.problems, shown.widgets, "definition" in shown], [[sentence], 1, false]);
    assert.equal(((await viewer.json(`/api/queries/${q.id}`)) as SavedQueryDto).sql, "SELECT sev FROM findings", "opening it gives the SQL");

    // A new version is worked out again, once.
    const put = await viewer.call(`/api/queries/${q.id}`, {
      method: "PUT",
      body: JSON.stringify({ title: "Old name", sql: "SELECT severity FROM findings", updatedAt: q.updatedAt }),
    });
    assert.equal(put.status, 200);
    assert.deepEqual((await lists()).queries.find((x) => x.id === q.id)!.problems, []);

    // An item saved behind the routes (or before a restart) is worked out by the first list, and only by it.
    const ownerId = app.repo.saved.queries.get(q.id)!.ownerId;
    const made = app.repo.saved.queries.create({
      ownerId,
      visibility: "private",
      entityId: null,
      by: "viewer",
      title: "Behind",
      description: "",
      body: { sql: "SELECT sev FROM findings", params: [] },
    });
    assert.notEqual(made, "full");
    reads = 0;
    assert.deepEqual((await lists()).queries.find((x) => x.id === (made as { id: number }).id)!.problems, [sentence]);
    assert.ok(reads > 0);
    reads = 0;
    await lists();
    assert.equal(reads, 0);

    // Other names (a newer catalog) are worked out again.
    app.repo.saved.names = counted(later({ "findings.sev": "0.30" }));
    const renamed = await lists();
    assert.deepEqual(renamed.queries.find((x) => x.id === (made as { id: number }).id)!.problems, [
      MSG.usesRenamed("findings.sev", "findings.severity", "0.30"),
    ]);
  });

  test("a list reads each item's head, not its body, and says the same as reading it whole", () => {
    const store = app.repo.saved.queries;
    const owner = app.repo.store.get<{ id: number }>("SELECT owner_id AS id FROM saved_queries WHERE previous IS NOT NULL")!.id;
    const users = [
      { id: owner, entities: null },
      { id: 1_000_000, entities: null },
      { id: 1_000_000, entities: [] },
    ];
    for (const user of users) {
      const whole = store.list(user);
      const heads = store.heads(user);
      if (user.id === owner) assert.ok(heads.some((h) => h.hasPrevious) && heads.length >= 2, "the owner's items, one with a version before it");
      assert.deepEqual(
        heads,
        whole.map(({ body: _body, previous, ...rest }) => ({ ...rest, hasPrevious: previous !== null })),
      );
    }
  });
});

describe("without sign-in", () => {
  let app: TestApp;
  before(() => {
    app = makeApp({ configured: true, insecureNoAuth: true, user: null });
  });
  after(() => app.cleanup());

  test("items are saved for every entity without an owner, and sharing answers 400", async () => {
    const q = await save(app, "Everyone's");
    assert.deepEqual([q.visibility, q.owner, q.mine, q.canEdit, q.canShare], ["instance", null, true, true, false]);
    assert.equal(q.audience, "everyone who can open Keelson");
    assert.deepEqual(
      { ...app.repo.store.get<object>("SELECT owner_id, visibility FROM saved_queries WHERE id = ?", q.id) },
      { owner_id: null, visibility: "instance" },
    );
    const res = await app.call(`/api/queries/${q.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "private", entityId: null }) });
    assert.deepEqual([res.status, (await read(res)).error], [400, MSG.sharedWithoutSignIn]);
    const d = await app.call("/api/dashboards", {
      method: "POST",
      body: JSON.stringify({ title: "Board", definition: { format: 1, params: [], widgets: [] } }),
    });
    assert.equal(((await d.json()) as DashboardDto).visibility, "instance");
  });
});

describe("one shared dashboard, each viewer's own rows", () => {
  test("an unlimited and a limited user running the same shared dashboard each get their own scope's rows", async () => {
    const app = await twoEntityApp({ withOther: true });
    const limited = app.limitedAs("viewer", [app.mockGroup], "viewer-mock-group");
    const widgetSql = "SELECT account_id FROM accounts ORDER BY account_id";
    const created = await app.call("/api/dashboards", {
      method: "POST",
      body: JSON.stringify({
        title: "Accounts",
        definition: { format: 1, params: [], widgets: [{ id: "a", kind: "table", title: "Accounts", x: 0, y: 0, w: 12, h: 3, sql: widgetSql }] },
      }),
    });
    const dash = (await created.json()) as DashboardDto;
    assert.equal(await status(app, `/api/dashboards/${dash.id}/sharing`, "PUT", { visibility: "entity", entityId: app.mockGroup }), 200);
    const seen = (await limited.json(`/api/dashboards/${dash.id}`)) as DashboardDto;
    const run = async (as: Caller) => {
      const r = await sql(as, seen.definition.widgets[0].sql!, "all");
      assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 200));
      return (r.body.rows as string[][]).map(([id]) => id);
    };
    assert.deepEqual(await run(app), [...app.mockAccounts, ...app.otherAccounts].sort());
    assert.deepEqual(await run(limited), app.mockAccounts);
  });
});

describe("how many items one person keeps", () => {
  let app: TestApp;
  before(() => {
    app = makeApp({ configured: true });
  });
  after(() => app.cleanup());

  test("an owner keeps at most MAX_ITEMS_PER_OWNER queries and dashboards: a new one or a restore past it answers 409", async () => {
    const viewer = app.as("viewer");
    const first = await save(viewer, "Kept 0");
    const ownerId = app.repo.saved.queries.get(first.id)!.ownerId;
    for (let i = 1; i < MAX_ITEMS_PER_OWNER; i++) {
      const made = app.repo.saved.queries.create({
        ownerId,
        visibility: "private",
        entityId: null,
        by: "viewer",
        title: `Kept ${i}`,
        description: "",
        body: { sql: "SELECT 1", params: [] },
      });
      assert.notEqual(made, "full");
    }
    const over = await viewer.call("/api/queries", { method: "POST", body: JSON.stringify({ title: "One too many", sql: "SELECT 1" }) });
    assert.equal(over.status, 409);
    assert.equal((await read(over)).error, MSG.queriesFull(MAX_ITEMS_PER_OWNER));
    // Someone else still saves; a deleted item makes room, and can't be restored while the room is taken again.
    await save(app.as("analyst"), "Another person's");
    assert.deepEqual(await viewer.json(`/api/queries/${first.id}`, "DELETE", {}), { ok: true });
    await save(viewer, "In its place");
    const refused = await viewer.call(`/api/queries/${first.id}/restore`, { method: "POST", body: "{}" });
    assert.equal(refused.status, 409);
    assert.equal((await read(refused)).error, MSG.restoreFull("saved queries", MAX_ITEMS_PER_OWNER, "yours"));

    // An item without an owner made private becomes the changer's: not past the limit either.
    const orphan = app.repo.saved.queries.create({
      ownerId: null,
      visibility: "instance",
      entityId: null,
      by: "admin",
      title: "Left without an owner",
      description: "",
      body: { sql: "SELECT 1", params: [] },
    });
    assert.notEqual(orphan, "full");
    if (orphan === "full") return;
    const admin = app.repo.users.byUsername("admin")!.id;
    for (let i = 0; i < MAX_ITEMS_PER_OWNER; i++)
      app.repo.saved.queries.create({
        ownerId: admin,
        visibility: "private",
        entityId: null,
        by: "admin",
        title: `Admin's ${i}`,
        description: "",
        body: { sql: "SELECT 1", params: [] },
      });
    const privately = await app.call(`/api/queries/${orphan.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "private", entityId: null }) });
    assert.equal(privately.status, 409);
    assert.equal((await read(privately)).error, MSG.queriesFull(MAX_ITEMS_PER_OWNER));
    assert.equal(app.repo.saved.queries.get(orphan.id)!.ownerId, null, "it stays as it was");

    for (let i = 0; i < MAX_ITEMS_PER_OWNER; i++) {
      assert.notEqual(
        app.repo.saved.dashboards.create({
          ownerId,
          visibility: "private",
          entityId: null,
          by: "viewer",
          title: `Board ${i}`,
          description: "",
          body: { format: 1, params: [], widgets: [] },
        }),
        "full",
      );
    }
    const file = await app.json(`/api/dashboards/builtin:${STARTERS[0].slug}/export`);
    const imported = await viewer.call("/api/dashboards/import", { method: "POST", body: JSON.stringify(file) });
    assert.equal(imported.status, 409);
    assert.equal((await read(imported)).error, MSG.dashboardsFull(MAX_ITEMS_PER_OWNER));
  });

  test("restoring someone else's item past their limit says it is its owner who keeps too many, not the one restoring", async () => {
    const gamma = app.repo.entities.create("Gamma").id;
    const owner = app.limitedAs("analyst", [gamma], "analyst-gamma");
    const colleague = app.limitedAs("analyst", [gamma], "analyst-gamma-2");
    const query = await save(owner, "Shared with Gamma");
    assert.equal(await status(owner, `/api/queries/${query.id}/sharing`, "PUT", { visibility: "entity", entityId: gamma }), 200);
    const made = await owner.call("/api/dashboards", {
      method: "POST",
      body: JSON.stringify({ title: "Gamma board", definition: { format: 1, params: [], widgets: [] } }),
    });
    assert.equal(made.status, 201, await made.clone().text());
    const board = (await made.json()) as DashboardDto;
    assert.equal(await status(owner, `/api/dashboards/${board.id}/sharing`, "PUT", { visibility: "entity", entityId: gamma }), 200);
    const ownerId = app.repo.saved.queries.get(query.id)!.ownerId;

    // The colleague deletes both; meanwhile the owner fills their room, and the colleague presses Undo.
    assert.deepEqual(await colleague.json(`/api/queries/${query.id}`, "DELETE", {}), { ok: true });
    assert.deepEqual(await colleague.json(`/api/dashboards/${board.id}`, "DELETE", {}), { ok: true });
    for (let i = 0; i < MAX_ITEMS_PER_OWNER; i++) {
      const common = { ownerId, visibility: "private" as const, entityId: null, by: "analyst-gamma", title: `Kept ${i}`, description: "" };
      assert.notEqual(app.repo.saved.queries.create({ ...common, body: { sql: "SELECT 1", params: [] } }), "full");
      assert.notEqual(app.repo.saved.dashboards.create({ ...common, body: { format: 1, params: [], widgets: [] } }), "full");
    }
    for (const [path, what] of [
      [`/api/queries/${query.id}/restore`, "saved queries"],
      [`/api/dashboards/${board.id}/restore`, "dashboards"],
    ] as const) {
      const res = await colleague.call(path, { method: "POST", body: "{}" });
      assert.equal(res.status, 409);
      const { error } = await read(res);
      assert.equal(error, MSG.restoreFull(what, MAX_ITEMS_PER_OWNER, "theirs"));
      assert.doesNotMatch(error, /You already keep/);
    }
  });
});
