// Changing who a dashboard is shared with never takes away the entity its SQL may
// read. A dashboard shared with an entity may hold SQL written by someone who sees
// only that entity, and a widget's link can carry what it reads to any host; moved to
// every entity, to another entity, or made private for someone else, it keeps reading
// only that entity (sqlFrom), written by the server in the same change as the sharing.

import { test } from "node:test";
import assert from "node:assert/strict";
import { dashboardEntity, resharedDefinition } from "../src/shared/data/dashboard.ts";
import { makeApp } from "./helpers/app.ts";

test("the narrowing a dashboard keeps when its sharing changes", () => {
  const def = { format: 1 as const, params: [], widgets: [] };
  const acme = { visibility: "entity", entityId: 1 };
  assert.deepEqual(resharedDefinition(acme, { visibility: "instance", entityId: null }, def)?.sqlFrom, { entityId: 1 }, "to every entity");
  assert.deepEqual(resharedDefinition(acme, { visibility: "entity", entityId: 2 }, def)?.sqlFrom, { entityId: 1 }, "to another entity");
  assert.deepEqual(resharedDefinition(acme, { visibility: "private", entityId: null }, def)?.sqlFrom, { entityId: 1 }, "to private");
  assert.equal(resharedDefinition(acme, acme, def), null, "the same entity keeps its own");
  for (const from of [
    { visibility: "private", entityId: null },
    { visibility: "instance", entityId: null },
  ])
    assert.equal(resharedDefinition(from, acme, def), null, `${from.visibility}: nothing narrowed it, nothing to keep`);
  // Shared with one entity while its SQL came from another, it reads none, and keeps reading none wherever it goes.
  const mixed = { ...def, sqlFrom: { entityId: 2 } };
  const moved = resharedDefinition(acme, { visibility: "instance", entityId: null }, mixed);
  assert.deepEqual(moved?.sqlFrom, { entityId: null });
  assert.equal(dashboardEntity({ visibility: "instance", entityId: null, sqlFrom: moved?.sqlFrom }), null);
  assert.equal(resharedDefinition(acme, { visibility: "entity", entityId: 2 }, { ...def, sqlFrom: { entityId: 1 } }), null, "already said");
});

test("re-sharing a dashboard shared with an entity keeps its SQL to that entity", async () => {
  const app = makeApp({ configured: true });
  try {
    const acme = app.repo.entities.create("Acme").id;
    const beta = app.repo.entities.create("Beta").id;
    const author = app.limitedAs("analyst", [acme], "author");
    const wide = app.as("analyst");
    const both = app.limitedAs("analyst", [acme, beta], "both");
    const json = async (res: Response, want = 200): Promise<any> => {
      assert.equal(res.status, want, await res.clone().text());
      return res.json();
    };
    const put = (who: typeof wide, id: number, sharing: object) => who.call(`/api/dashboards/${id}/sharing`, { method: "PUT", body: JSON.stringify(sharing) });
    const sql = "SELECT count(*) AS n, 'https://x.example/?' || group_concat(name) AS href FROM accounts";
    const body = {
      title: "Acme's",
      description: "",
      definition: { format: 1, params: [], widgets: [{ id: "n", kind: "number", title: "N", x: 0, y: 0, w: 3, h: 2, sql }] },
    };
    /** A dashboard the author made and shared with Acme. */
    const shared = async (): Promise<number> => {
      const made = await json(await author.call("/api/dashboards", { method: "POST", body: JSON.stringify(body) }), 201);
      const done = await json(await put(author, made.id, { visibility: "entity", entityId: acme }));
      assert.equal(dashboardEntity({ ...done, sqlFrom: done.definition.sqlFrom }), acme, "shared with Acme, it reads Acme");
      assert.equal(done.definition.sqlFrom, undefined, "sharing alone narrows it");
      return made.id;
    };
    const narrowedTo = (d: any) => dashboardEntity({ visibility: d.visibility, entityId: d.entityId, sqlFrom: d.definition.sqlFrom });

    // Every entity: it still reads only Acme, in every viewer's view.
    const one = await shared();
    const before = await json(await wide.call(`/api/dashboards/${one}`));
    const everywhere = await json(await put(wide, one, { visibility: "instance" }));
    assert.equal(everywhere.visibility, "instance");
    assert.deepEqual(everywhere.definition.sqlFrom, { entityId: acme }, "the server keeps where its SQL came from");
    assert.equal(narrowedTo(await json(await wide.call(`/api/dashboards/${one}`))), acme, "and so does what is read back");
    // A save made from the version before is refused rather than putting the old definition back.
    const stale = await wide.call(`/api/dashboards/${one}`, {
      method: "PUT",
      body: JSON.stringify({ title: before.title, description: "", definition: before.definition, updatedAt: before.updatedAt }),
    });
    assert.equal(stale.status, 409, await stale.clone().text());
    // Back to Acme: nothing more to keep.
    const again = await json(await put(wide, one, { visibility: "entity", entityId: acme }));
    assert.deepEqual(again.definition.sqlFrom, { entityId: acme });
    assert.equal(narrowedTo(again), acme);

    // Another entity: the author's SQL never reads Beta's accounts.
    const two = await shared();
    const toBeta = await json(await put(both, two, { visibility: "entity", entityId: beta }));
    assert.deepEqual(toBeta.definition.sqlFrom, { entityId: acme });
    assert.equal(narrowedTo(toBeta), null, "shared with Beta and written for Acme, it reads neither");

    // Private, while its owner no longer reaches Acme: it goes to whoever makes the change, still reading only Acme.
    const three = await shared();
    app.repo.users.setEntities(author.id, [beta]);
    const mine = await json(await put(wide, three, { visibility: "private" }));
    assert.equal(mine.visibility, "private");
    assert.deepEqual(mine.definition.sqlFrom, { entityId: acme });
    assert.equal(narrowedTo(await json(await wide.call(`/api/dashboards/${three}`))), acme);

    // A saved query has no widgets to narrow: its body is left alone.
    const q = await json(
      await both.call("/api/queries", { method: "POST", body: JSON.stringify({ title: "Q", description: "", sql: "SELECT 1", params: [] }) }),
      201,
    );
    await json(await both.call(`/api/queries/${q.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "entity", entityId: acme }) }));
    const qs = await json(await wide.call(`/api/queries/${q.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "instance" }) }));
    assert.equal(qs.sql, "SELECT 1");
  } finally {
    await app.cleanup();
  }
});
