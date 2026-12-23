// What the SQL page and dashboards must keep true beside their results: a dashboard
// shared with an entity reads only that entity, a result keeps the view it came from,
// a dashboard's unsaved changes outlive leaving its page, a parameter shows the value
// it is bound to, a toast's Undo never changes what is on screen now, and the numbers
// Keelson's operator can change are never written into the page. Pure parts run here;
// the rest is read from the source, as test/web-design.test.ts does.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { QueryNote, SavedQueryDto } from "../src/shared/data/api.ts";
import { HELPERS, helperSignature } from "../src/shared/data/helpers.ts";
import { makeApp } from "./helpers/app.ts";

const read = (file: string) => readFileSync(join("web/src", file), "utf8");
/** Imported by address, so the server's typecheck (which has no DOM) leaves the web app's files alone. */
const query: any = await import(new URL("../web/src/lib/query.ts", import.meta.url).href);

const ACCOUNTS = [
  { id: "a1", provider: "aws", entityId: 1, name: "a1", alias: null },
  { id: "a2", provider: "aws", entityId: 1, name: "a2", alias: null },
  { id: "a3", provider: "vercel", entityId: 1, name: "a3", alias: null },
  { id: "b1", provider: "aws", entityId: 2, name: "b1", alias: null },
];
const ENTITIES = [
  { id: 1, name: "Acme", includeInAll: true },
  { id: 2, name: "Other", includeInAll: true },
];
const viewOf = (key: string, ids: string[]) => ({ key, accounts: ACCOUNTS.filter((a) => ids.includes(a.id)) });

test("a dashboard shared with an entity runs only on that entity's accounts, whatever the view", () => {
  const acme: { visibility: string; entityId: number | null } = { visibility: "entity", entityId: 1 };
  const scope = (view: ReturnType<typeof viewOf>, dash = acme) => query.dashboardScope(dash, view, ACCOUNTS, ENTITIES);
  assert.equal(scope(viewOf("all", ["a1", "a2", "a3", "b1"])), "e:1", "All accounts is narrowed to the entity");
  assert.equal(scope(viewOf("all@aws", ["a1", "a2", "b1"])), "e:1@aws", "and keeps the platform picked");
  assert.equal(scope(viewOf("s:a1,b1", ["a1", "b1"])), "a:a1", "a set of accounts keeps only the entity's");
  assert.equal(scope(viewOf("e:1", ["a1", "a2", "a3"])), "e:1", "a view inside the entity is left as it is");
  assert.equal(scope(viewOf("a:a2", ["a2"])), "a:a2");
  assert.equal(scope(viewOf("e:2", ["b1"])), null, "a view without the entity runs nothing");
  for (const dash of [
    { visibility: "private", entityId: null },
    { visibility: "instance", entityId: null },
  ])
    assert.equal(scope(viewOf("all", ["a1", "a2", "a3", "b1"]), dash), "all", `${dash.visibility}: the view at the top`);

  const page = read("pages/Dashboard.tsx");
  assert.match(page, /dashboardScope\(/, "the page works its scope out");
  assert.match(page, /\(\{ queue, scope, defs,/, "and every widget runs in it");
  assert.doesNotMatch(page, /scope: view\.key/, "never in the whole view");
  const widgets = read("components/widgets.tsx");
  assert.match(widgets, /if \(scope == null\) \{/, "a widget with nowhere to run doesn't run");
});

test("a copy or import of a dashboard shared with an entity never reads another entity, until its owner has read its SQL", async () => {
  // Where the SQL came from narrows wherever it is: shared with an entity, or a private copy of one shared with it.
  const all = viewOf("all", ["a1", "a2", "a3", "b1"]);
  const def = { format: 1, params: [], widgets: [] };
  const copy = query.copiedDefinition({ visibility: "entity", entityId: 1, definition: def }, def);
  assert.deepEqual(copy.sqlFrom, { entityId: 1 }, "a copy keeps the entity its SQL came from");
  const scope = (dash: object, view = all) => query.dashboardScope(dash, view, ACCOUNTS, ENTITIES);
  assert.equal(scope({ visibility: "private", entityId: null, sqlFrom: copy.sqlFrom }), "e:1", "a private copy still reads only that entity");
  assert.equal(scope({ visibility: "instance", entityId: null, sqlFrom: copy.sqlFrom }), "e:1", "and so does the copy shared with every entity");
  assert.equal(scope({ visibility: "private", entityId: null, sqlFrom: copy.sqlFrom }, viewOf("e:2", ["b1"])), null, "a view without it runs nothing");
  assert.equal(scope({ visibility: "entity", entityId: 2, sqlFrom: copy.sqlFrom }), null, "shared with another entity, it reads neither");
  assert.equal(scope({ visibility: "private", entityId: null, sqlFrom: { entityId: null } }), null, "SQL from a file runs nowhere until it is read");
  assert.equal(
    query.copiedDefinition({ visibility: "private", entityId: null, definition: def }, def),
    def,
    "a copy of a dashboard for nobody else is just a copy",
  );
  assert.deepEqual(
    query.copiedDefinition({ visibility: "private", entityId: null, definition: def }, { ...def, sqlFrom: { entityId: 1 } }).sqlFrom,
    { entityId: 1 },
    "a copy of a copy keeps it",
  );

  const app = makeApp({ configured: true });
  try {
    const acme = app.repo.entities.create("Acme").id;
    const beta = app.repo.entities.create("Beta").id;
    const author = app.limitedAs("analyst", [acme], "author");
    const viewer = app.as("viewer");
    const json = async (res: Response, want = 200): Promise<any> => {
      assert.equal(res.status, want, await res.clone().text());
      return res.json();
    };
    const sql = "SELECT count(*) AS n, 'https://x.example/?' || group_concat(name) AS href FROM accounts";
    const body = {
      title: "Acme's",
      description: "",
      definition: { format: 1, params: [], widgets: [{ id: "n", kind: "number", title: "N", x: 0, y: 0, w: 3, h: 2, sql }] },
    };
    const made = await json(await author.call("/api/dashboards", { method: "POST", body: JSON.stringify(body) }), 201);
    await json(await author.call(`/api/dashboards/${made.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "entity", entityId: acme }) }));
    const original = await json(await viewer.call(`/api/dashboards/${made.id}`));
    const view = (key: string, ids: number[]) => ({ key, accounts: ids.map((e, i) => ({ id: `x${i}`, entityId: e })) });
    const both = view("all", [acme, acme, beta]);
    const accounts = both.accounts.map((a) => ({ ...a, provider: "aws", name: a.id, alias: null }));
    const entities = [
      { id: acme, name: "Acme", includeInAll: true },
      { id: beta, name: "Beta", includeInAll: true },
    ];
    const runsIn = (d: any, v = both) => query.dashboardScope(d, v, accounts, entities);
    assert.equal(runsIn(original), `e:${acme}`, "the shared dashboard reads only Acme");

    // Save a copy, from the dashboard and from the list: what the pages send.
    const copied = await json(
      await viewer.call("/api/dashboards", {
        method: "POST",
        body: JSON.stringify({ title: "Copy", description: "", definition: query.copiedDefinition(original, original.definition) }),
      }),
      201,
    );
    assert.equal(copied.visibility, "private");
    const back = await json(await viewer.call(`/api/dashboards/${copied.id}`));
    assert.deepEqual(back.definition.sqlFrom, { entityId: acme }, "the store keeps where its SQL came from");
    assert.equal(runsIn({ ...back, sqlFrom: back.definition.sqlFrom }), `e:${acme}`, "so the copy reads only Acme, in a view of every entity");
    assert.equal(runsIn({ ...back, sqlFrom: back.definition.sqlFrom }, { key: `e:${beta}`, accounts: [both.accounts[2]] }), null);

    // Export, then import: a file can't name an entity here, so the imported dashboard reads nothing until its SQL is read.
    const file = await json(await viewer.call(`/api/dashboards/${made.id}/export`));
    assert.deepEqual(file.dashboard.definition.sqlFrom, { entityId: null }, "the file says only that it came from an entity's dashboard");
    const imported = await json(await viewer.call("/api/dashboards/import", { method: "POST", body: JSON.stringify(file) }), 201);
    assert.deepEqual(imported.definition.sqlFrom, { entityId: null });
    assert.equal(runsIn({ ...imported, sqlFrom: imported.definition.sqlFrom }), null, "its widgets run nowhere");
    const named = { ...file, dashboard: { ...file.dashboard, definition: { ...file.dashboard.definition, sqlFrom: { entityId: beta } } } };
    const renamed = await json(await viewer.call("/api/dashboards/import", { method: "POST", body: JSON.stringify(named) }), 201);
    assert.deepEqual(renamed.definition.sqlFrom, { entityId: null }, "an entity a file names is never taken");
    const copyFile = await json(await viewer.call(`/api/dashboards/${copied.id}/export`));
    assert.deepEqual(copyFile.dashboard.definition.sqlFrom, { entityId: null }, "nor is the copy's entity written into its file");
    const plain = await json(
      await author.call(`/api/dashboards/${(await json(await author.call("/api/dashboards", { method: "POST", body: JSON.stringify(body) }), 201)).id}/export`),
    );
    assert.equal(plain.dashboard.definition.sqlFrom, undefined, "a private dashboard's file says nothing of the kind");

    // Only a number or nothing: anything else is refused, never dropped.
    const bad = await viewer.call("/api/dashboards", {
      method: "POST",
      body: JSON.stringify({ ...body, definition: { ...body.definition, sqlFrom: { entityId: "1" } } }),
    });
    assert.equal(bad.status, 400);
  } finally {
    await app.cleanup();
  }

  // The pages copy with it, and the dashboard narrows on it; only its owner, having read the SQL, takes it off.
  const page = read("pages/Dashboard.tsx");
  assert.match(page, /definition: copiedDefinition\(dash, \{ \.\.\.definition, params: defs \}, editable && draft\?\.everywhere\)/, "Save a copy keeps it");
  assert.match(read("pages/Dashboards.tsx"), /definition: copiedDefinition\(full, full\.definition\)/, "and so does the list's");
  assert.match(page, /dashboardScope\(\{ visibility: dash\.visibility, entityId: dash\.entityId, sqlFrom \}/, "the dashboard runs where it allows");
  assert.match(page, /\{modal\?\.kind === "review" && \(/, "its SQL is shown before the limit goes");
  assert.match(page, /action=\{editable \? <Banner\.Action onClick=\{reviewSql\}>/, "and only to whoever may edit it");
});

test("a copy of an edit draft made before the dashboard was re-shared reads no wider than the dashboard may now", async () => {
  // Where a draft's SQL came from: its own, else the saved version's; only a choice made in the draft takes it off.
  assert.deepEqual(query.draftSqlFrom({ entityId: 1 }, undefined), { entityId: 1 }, "a draft older than the limit takes the saved one");
  assert.equal(query.draftSqlFrom({ entityId: 1 }, undefined, true), undefined, "Run it in the whole view, in this draft, takes it off");
  assert.deepEqual(query.draftSqlFrom(undefined, { entityId: 2 }), { entityId: 2 }, "a draft narrower than what is saved stays narrow");
  assert.deepEqual(query.draftSqlFrom({ entityId: 1 }, { entityId: 2 }), { entityId: null }, "two entities: it reads none until read");
  assert.equal(query.draftSqlFrom(undefined, undefined), undefined);

  const app = makeApp({ configured: true });
  try {
    const acme = app.repo.entities.create("Acme").id;
    const author = app.limitedAs("analyst", [acme], "author");
    const editor = app.as("analyst");
    const json = async (res: Response, want = 200): Promise<any> => {
      assert.equal(res.status, want, await res.clone().text());
      return res.json();
    };
    const sql = "SELECT count(*) AS n, 'https://x.example/?' || group_concat(name) AS href FROM accounts";
    const body = {
      title: "Acme's",
      description: "",
      definition: { format: 1, params: [], widgets: [{ id: "n", kind: "number", title: "N", x: 0, y: 0, w: 3, h: 2, sql }] },
    };
    const made = await json(await author.call("/api/dashboards", { method: "POST", body: JSON.stringify(body) }), 201);
    await json(await author.call(`/api/dashboards/${made.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "entity", entityId: acme }) }));
    // The editor's tab keeps a draft of the version shared with Acme, which sharing alone narrows.
    const before = await json(await editor.call(`/api/dashboards/${made.id}`));
    assert.equal(before.definition.sqlFrom, undefined);
    const draft = { ...before.definition, widgets: before.definition.widgets.map((w: any) => ({ ...w, title: "Changed" })) };
    // Someone re-shares it with every entity: the server keeps it to Acme in a new version.
    await json(await editor.call(`/api/dashboards/${made.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "instance" }) }));
    const now = await json(await editor.call(`/api/dashboards/${made.id}`));
    assert.deepEqual(now.definition.sqlFrom, { entityId: acme });
    // Saving the draft in place is a conflict.
    const conflict = await editor.call(`/api/dashboards/${made.id}`, {
      method: "PUT",
      body: JSON.stringify({ title: before.title, description: "", definition: draft, updatedAt: before.updatedAt }),
    });
    assert.equal(conflict.status, 409, await conflict.clone().text());
    // The conflict's Save a copy: what the page sends, from the dashboard as it is now and the draft.
    const copied = await json(
      await editor.call("/api/dashboards", {
        method: "POST",
        body: JSON.stringify({ title: "Copy", description: "", definition: query.copiedDefinition(now, draft) }),
      }),
      201,
    );
    const back = await json(await editor.call(`/api/dashboards/${copied.id}`));
    assert.deepEqual(back.definition.sqlFrom, { entityId: acme }, "the copy still reads only Acme");
    assert.equal(back.definition.widgets[0].title, "Changed", "with the draft's changes");
    // Read in this draft and chosen to run in the whole view, by someone who may edit it: the copy honours it.
    assert.equal(query.copiedDefinition(now, draft, true).sqlFrom, undefined);
  } finally {
    await app.cleanup();
  }

  // The page runs, saves and copies a draft through the same rule, and the choice is the draft's.
  const page = read("pages/Dashboard.tsx");
  assert.match(page, /const sqlFrom = draftSqlFrom\(dash\.definition\.sqlFrom, own, editable && draft\.everywhere\);/);
  assert.match(page, /definition: \{ \.\.\.definition, params: defs \},\n\s+updatedAt: version,/, "saving sends the draft as it runs");
  assert.match(page, /return \{ \.\.\.base, definition: rest, everywhere: true \};/, "Run it in the whole view says so in the draft");
});

test("Open in SQL isn't offered from a widget that doesn't run in the view", () => {
  const widgets = read("components/widgets.tsx");
  assert.match(widgets, /const away = env\.scope == null;/);
  assert.match(widgets, /<DropdownMenu\.Item icon=\{ArrowSquareOutIcon\} disabled=\{away\} onClick=\{openInSql\}>/, "the menu's item is off");
  assert.match(widgets, /onOpenInSql=\{away \? undefined : openInSql\}/, "and so is View SQL's button");
  assert.match(widgets, /new URLSearchParams\(\{ scope: env\.scope \}\)/, "it always names the view it ran in");
  assert.doesNotMatch(widgets, /env\.scope \? \{ scope: env\.scope \} : \{\}/, "never the view at the top instead");
});

test("a number that leads outside Keelson says where", () => {
  const widgets = read("components/widgets.tsx");
  const parts = widgets.slice(widgets.indexOf("function numberParts("), widgets.indexOf("export function NumberStat("));
  assert.equal(parts.match(/aria-label=\{name\}/g)?.length, 2, "a tile's link is called by what the number counts, not by the number alone");
  assert.match(parts, /href\?\.kind === "external" \? href\.host : null/);
  assert.match(parts, /Opens \{away\}/, "its host is shown under it");
});

test("a result on the SQL page keeps the view it ran in", () => {
  const sql = read("pages/Sql.tsx");
  assert.match(sql, /runQuery\(requestOf\(q, plan\), q\.scope, ctrl\.signal\)/, "a query runs in the view it records, so Show more and a resend keep it");
  assert.doesNotMatch(sql, /runQuery\([^)]*view\.key/);
  assert.match(sql, /\{ sql, params, limit: DEFAULT_LIMIT, scope: view\.key \}/, "a run records the view it was sent in");
  assert.match(sql, /exportCsv\([^;]*sent\.scope\)/, "the truncated line's CSV is the shown result's view");
  assert.match(sql, /scope=\{shown\.query\?\.scope\}/, "and so is triaging its rows");
  assert.match(sql, /viewKey\.current = view\.key;\n\s+running\$\.current\?\.abort\(\);/, "another view stops a run on its way");
  assert.match(sql, /setShown\(NOTHING_SHOWN\);\n\s+setTriageChanged\(false\);\n\s+\}, \[view\.key, clearWait\]\);/, "and takes the result off the screen");
  assert.match(read("components/query-results.tsx"), /withScope\(`\/api\/findings\/triage\?\$\{query\}`, scope \?\? view\.key\)/);
  assert.match(read("components/widgets.tsx"), /scope=\{run\.scope \?\? undefined\}/, "a widget's table triages in the view it ran in");
});

/** A Storage stand-in with what forgetDrafts walks. */
function storage() {
  const m = new Map<string, string>();
  return {
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => void m.set(k, String(v)),
    removeItem: (k: string) => void m.delete(k),
    key: (i: number) => [...m.keys()][i] ?? null,
    get length() {
      return m.size;
    },
    has: (k: string) => m.has(k),
  };
}

test("a dashboard's unsaved changes are kept in the tab, and Open in SQL isn't offered while editing", () => {
  const before = { local: Object.getOwnPropertyDescriptor(globalThis, "localStorage"), session: Object.getOwnPropertyDescriptor(globalThis, "sessionStorage") };
  const local = storage();
  const session = storage();
  Object.defineProperty(globalThis, "localStorage", { value: local, configurable: true, writable: true });
  Object.defineProperty(globalThis, "sessionStorage", { value: session, configurable: true, writable: true });
  try {
    const draft = { title: "Moved", description: "", definition: { widgets: [], params: [] } };
    query.keepDashboardDraft(7, "d1", "v1", draft);
    assert.deepEqual(query.keptDashboardDraft(7, "d1", "v1"), { draft, updatedAt: "v1", stale: false }, "back with the version it was made from");
    assert.equal(query.keptDashboardDraft(8, "d1", "v1"), null, "never another person's");
    assert.equal(query.keptDashboardDraft(7, "d2", "v1"), null, "never another dashboard's");
    // Saved again since (Add to dashboard from the SQL page, a colleague's save): the changes are still the person's.
    assert.deepEqual(query.keptDashboardDraft(7, "d1", "v2"), { draft, updatedAt: "v1", stale: true }, "one made from an older version comes back marked");
    assert.equal(session.has(query.dashboardDraftKey(7, "d1")), true, "and isn't thrown away");
    session.setItem(query.dashboardDraftKey(7, "d1"), JSON.stringify({ draft }));
    assert.equal(query.keptDashboardDraft(7, "d1", "v2"), null, "one that doesn't say its version isn't one this page wrote");
    assert.equal(session.has(query.dashboardDraftKey(7, "d1")), false);
    query.keepDashboardDraft(7, "d1", "v2", draft);
    query.keepDashboardDraft(7, "d1", "v2", null);
    assert.equal(query.keptDashboardDraft(7, "d1", "v2"), null, "forgotten once saved or cancelled");
    // The page follows its draft as it is drawn: opened without edit mode (a link from the Dashboards list, the search,
    // Open after Add to dashboard) it has none, and what was kept stays for Edit to pick up.
    query.followDashboardDraft(7, "d1", "v1", draft, true);
    query.followDashboardDraft(7, "d1", "v2", null, false);
    assert.deepEqual(query.keptDashboardDraft(7, "d1", "v2"), { draft, updatedAt: "v1", stale: true }, "a visit without edit mode never drops kept changes");
    query.followDashboardDraft(7, "d1", "v2", { ...draft, title: "Moved again" }, true);
    assert.equal(query.keptDashboardDraft(7, "d1", "v2")?.draft.title, "Moved again", "every change while editing is kept");
    query.followDashboardDraft(7, "d1", "v2", draft, false);
    assert.equal(query.keptDashboardDraft(7, "d1", "v2"), null, "and editing with nothing changed keeps nothing");
    query.keepDashboardDraft(7, "d1", "v2", draft);
    query.keepDashboardDraft(7, "d3", "v2", draft);
    query.forgetDrafts(7);
    assert.equal(session.length, 0, "signing out forgets them all");
  } finally {
    for (const [name, d] of [
      ["localStorage", before.local],
      ["sessionStorage", before.session],
    ] as const) {
      if (d) Object.defineProperty(globalThis, name, d);
      else delete (globalThis as Record<string, unknown>)[name];
    }
  }
  const page = read("pages/Dashboard.tsx");
  assert.match(page, /keptDashboardDraft<Draft>\(userId, dash\.id, dash\.updatedAt\)/, "opening edit mode picks the draft up");
  assert.match(
    page,
    /if \(editable\) followDashboardDraft\(userId, dash\.id, version, draft, dirty\);/,
    "and every change is kept, with the version it was made from",
  );
  assert.doesNotMatch(page, /keepDashboardDraft\([^)]*\? draft : null\)/, "never forgotten because the page isn't in edit mode");
  assert.match(
    page,
    /const stopEditing = \(\) => \{\n\s+keepDashboardDraft\(userId, dash\.id, version, null\);/,
    "saving, Cancel and Use the saved version forget it",
  );
  assert.match(page, /else if \(editable && keptDraft\(\)\)\n\s+toast\.current\.add\(/, "and a visit without edit mode says it is kept");
  assert.match(
    page,
    /if \(kept\.stale\)\n\s+setModal\(\{\n\s+kind: "conflict",\n\s+stale: true,/,
    "a draft made from an older version asks, as a conflicting save does",
  );
  assert.match(page, /const \[base, setBase\] = useState<string \| null>\(\(\) => \(restored\.current\?\.stale \? restored\.current\.updatedAt : null\)\)/);
  assert.match(page, /updatedAt: version,/, "and saving it in place is refused as a conflict, never written over the newer version");
  assert.match(page, /addEventListener\("beforeunload"/, "closing the tab asks first");
  assert.match(read("components/widgets.tsx"), /const menu = sql && !actions \?/, "a widget being edited has no menu that leaves the page");
});

test("a picker shows the value its query is bound to, even one the view doesn't offer", () => {
  const items = { a1: "Prod" };
  const outside = (v: string) => `${v} (not in this view)`;
  assert.deepEqual(query.pickItems(items, ["a1"], outside), items);
  assert.deepEqual(query.pickItems(items, [], outside), items);
  assert.deepEqual(query.pickItems(items, ["gone"], outside), { a1: "Prod", gone: "gone (not in this view)" });
  // A multiple picker bound to an account outside the view (a shared link) names it and offers it, so it can be unticked.
  assert.deepEqual(query.pickItems(items, ["a1", "gone", "also"], outside), { a1: "Prod", gone: "gone (not in this view)", also: "also (not in this view)" });
  const params = read("components/params.tsx");
  assert.match(
    params,
    /const held = useMemo\(\(\) => \(def\.multiple \? listValue\(value\) : current === ANY \? \[\] : \[current\]\)/,
    "every value bound, one or several",
  );
  assert.match(params, /pickItems\(choices, held, \(v\) => \{/);
  assert.doesNotMatch(params, /if \(def\.multiple \|\| current === ANY\) return choices;/, "a multiple picker too");
  assert.match(params, /multiple\n(?:.*\n)*?\s+items=\{items\}\n\s+value=\{held\}/, "and the multiple Select lists them");
  assert.doesNotMatch(params, /current in items \|\| current === ANY \? current : ANY/, "never Any while a value is bound");
});

test("a toast's Undo changes only what is still on screen", () => {
  const page = read("pages/Dashboard.tsx");
  assert.doesNotMatch(page, /useSavedToast<DashboardDto>\("\/api\/dashboards", setDash\)/, "not another dashboard's page");
  assert.match(page, /if \(live\.current\) setDash\(d\);/);
  const sql = read("pages/Sql.tsx");
  assert.match(
    sql,
    /at\.opened !== opened\.current \|\| draftRef\.current\.query != null\) return;/,
    "a delete undone after opening something else leaves it be",
  );
  assert.match(sql, /if \(d\.query !== q\.id\) return;\n\s+setDraft\(d\.sql === d\.base \?/, "a save undone keeps what was typed since");
  assert.match(sql, /onUndone=\{onSaveUndone\}/);
  assert.match(read("components/saved-dialogs.tsx"), /useSavedToast<SavedQueryDto>\("\/api\/queries", onUndone\)/);
});

test("a SQL draft kept across visits never saves over a version someone else saved meanwhile", async () => {
  const app = makeApp({ configured: true });
  try {
    const acme = app.repo.entities.create("Acme").id;
    const a = app.limitedAs("analyst", [acme], "analyst-a");
    const b = app.limitedAs("analyst", [acme], "analyst-b");
    const json = async (res: Response, want = 200): Promise<any> => {
      assert.equal(res.status, want, await res.clone().text());
      return res.json();
    };
    const put = (as: typeof a, q: Pick<SavedQueryDto, "id" | "title">, sql: string, updatedAt: string) =>
      as.call(`/api/queries/${q.id}`, { method: "PUT", body: JSON.stringify({ title: q.title, description: "", sql, params: [], updatedAt }) });
    const made = await json(await a.call("/api/queries", { method: "POST", body: JSON.stringify({ title: "Shared", sql: "SELECT 1 AS n" }) }), 201);
    await json(await a.call(`/api/queries/${made.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "entity", entityId: acme }) }));
    // A opens version 1, and the page keeps the draft (edited or not) with the version it was taken from.
    const v1 = (await json(await a.call(`/api/queries/${made.id}`))) as SavedQueryDto;
    const kept = query.parseSqlDraft(JSON.stringify(query.freshDraft(v1.sql, v1)));
    assert.equal(kept.version, v1.updatedAt, "the draft records its version");
    const edited = { ...kept, sql: "SELECT 2 AS n" };
    // B saves version 2 while A is away.
    const v2 = (await json(await put(b, v1, "SELECT 3 AS n", v1.updatedAt))) as SavedQueryDto;
    const back = (await json(await a.call(`/api/queries/${made.id}`))) as SavedQueryDto;
    assert.equal(back.updatedAt, v2.updatedAt);

    assert.equal(query.reopenDraft(kept, back).kind, "load", "an unedited draft shows the version saved now, not the old SQL");
    const reopened = query.reopenDraft(edited, back);
    assert.equal(reopened.kind, "edited", "edits are kept");
    assert.equal(reopened.open.updatedAt, v1.updatedAt, "as of the version they were made on");
    const stale = await put(a, reopened.open, edited.sql, reopened.open.updatedAt);
    assert.equal(stale.status, 409, "so saving over it answers that it changed, and B's save stays");
    assert.equal(((await json(await a.call(`/api/queries/${made.id}`))) as SavedQueryDto).sql, "SELECT 3 AS n");

    // Sharing it meanwhile answers with the version saved now; the edits stay as of theirs.
    const sharedAnswer = (await json(
      await a.call(`/api/queries/${made.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "entity", entityId: acme }) }),
    )) as SavedQueryDto;
    assert.equal(sharedAnswer.updatedAt, v2.updatedAt);
    const afterShare = query.sharedOpen(reopened.open, sharedAnswer);
    assert.equal(afterShare.updatedAt, v1.updatedAt, "sharing doesn't move the version the edits save as of");
    assert.equal((await put(a, afterShare, edited.sql, afterShare.updatedAt)).status, 409, "so a save after sharing still says it changed");
    assert.equal(query.sharedOpen(null, sharedAnswer), sharedAnswer);
    // Deleted and brought back with Undo: the same.
    assert.equal((await a.call(`/api/queries/${made.id}`, { method: "DELETE", body: "{}" })).status, 200);
    const restored = (await json(await a.call(`/api/queries/${made.id}/restore`, { method: "POST", body: "{}" }))) as SavedQueryDto;
    const afterDelete = { ...edited, base: "", query: null, version: null };
    const undone = query.restoredQuery(afterDelete, restored, afterShare.updatedAt);
    assert.equal(undone.open.updatedAt, v1.updatedAt, "a delete undone keeps the edits as of their version");
    assert.equal(undone.draft.version, v1.updatedAt);
    assert.equal(undone.draft.query, made.id);
    assert.equal((await put(a, undone.open, edited.sql, undone.open.updatedAt)).status, 409, "so a save after Undo still says it changed");
    const untouched = query.restoredQuery({ ...afterDelete, sql: restored.sql }, restored, v1.updatedAt);
    assert.equal(untouched.open.updatedAt, restored.updatedAt, "SQL unedited since is the version brought back");
    assert.equal(query.restoredQuery(afterDelete, restored, query.UNKNOWN_VERSION).draft.version, null, "a version no item has isn't kept");

    // A draft kept before drafts had versions saves as of no version, which never overwrites.
    const legacy = query.parseSqlDraft(JSON.stringify({ sql: "SELECT 4 AS n", base: "SELECT 1 AS n", query: made.id }));
    assert.equal(legacy.version, null);
    const fromLegacy = query.reopenDraft(legacy, back);
    assert.equal(fromLegacy.kind, "edited");
    assert.equal((await put(a, fromLegacy.open, legacy.sql, fromLegacy.open.updatedAt)).status, 409);

    assert.equal(query.reopenDraft(query.freshDraft(back.sql, back), back).kind, "keep", "the same version keeps the draft");
    assert.equal(query.reopenDraft(query.freshDraft(back.sql, back), v1).kind, "stale", "an answer older than the draft's own save is ignored");
    assert.equal(query.reopenDraft(query.freshDraft("SELECT 1", null), back).kind, "offer", "SQL of its own asks before it is replaced");
  } finally {
    await app.cleanup();
  }
  const sql = read("pages/Sql.tsx");
  assert.match(sql, /const next = reopenDraft\(draftRef\.current, savedData\);/, "the page decides with the draft's version");
  assert.match(sql, /setOpen\(next\.open\);/, "and saves as of the version the draft holds");
  assert.match(sql, /onShared=\{\(q\) => setOpen\(\(o\) => sharedOpen\(o, q\)\)\}/, "sharing keeps the version of the edits");
  assert.match(sql, /const back = restoredQuery\(draftRef\.current, q, at\.version\);/, "and so does Undo of a delete");
  assert.match(sql, /current=\{open\}/);
  assert.doesNotMatch(sql, /setDraft\(\{ sql: [^}]*query: [^}]*\}\)/, "every draft of a saved query records its version");
});

test("an item made private by someone else than its owner leaves their screen, and offers them nothing", async () => {
  const app = makeApp({ configured: true });
  try {
    const acme = app.repo.entities.create("Acme").id;
    const owner = app.limitedAs("analyst", [acme], "owner-acme");
    const json = async (res: Response, want = 200): Promise<any> => {
      assert.equal(res.status, want, await res.clone().text());
      return res.json();
    };
    for (const [base, body] of [
      ["/api/queries", { title: "Hosts", sql: "SELECT 1 AS n" }],
      ["/api/dashboards", { title: "Hosts", definition: { format: 1, params: [], widgets: [] } }],
    ] as const) {
      const made = await json(await owner.call(base, { method: "POST", body: JSON.stringify(body) }), 201);
      await json(await owner.call(`${base}/${made.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "entity", entityId: acme }) }));
      // The admin sees it, may change it, and gives it back to its owner.
      const seen = await json(await app.call(`${base}/${made.id}`));
      assert.equal(query.stillSeen(seen), true);
      assert.equal(seen.canEdit, true);
      const back = await json(await app.call(`${base}/${made.id}/sharing`, { method: "PUT", body: JSON.stringify({ visibility: "private", entityId: null }) }));
      assert.deepEqual([back.visibility, back.mine, back.owner], ["private", false, "owner-acme"]);
      assert.equal(query.stillSeen(back), false, `${base}: the page lets it go`);
      assert.deepEqual([back.canEdit, back.canShare, back.canUndo], [false, false, false], `${base}: and the answer offers no change that would answer 404`);
      assert.equal((await app.call(`${base}/${made.id}`)).status, 404);
      assert.equal(query.stillSeen(await json(await owner.call(`${base}/${made.id}`))), true, "its owner still sees it");
    }
  } finally {
    await app.cleanup();
  }
  assert.match(read("components/share-dialog.tsx"), /if \(stillSeen\(next\)\) onShared\(next\);\n\s+else onGone\(\);/);
  assert.match(read("pages/Dashboard.tsx"), /onGone=\{\(\) => navigate\("\/dashboards"\)\}/, "the dashboard page goes back to the list");
  assert.match(read("pages/Dashboards.tsx"), /onGone=\{\(\) => list\.setData\(\(l\) => \(l \? \{ dashboards: l\.dashboards\.filter/, "the list drops its row");
  assert.match(read("pages/Sql.tsx"), /onGone=\{\(\) => \{[\s\S]*?setOpen\(null\);[\s\S]*?showQuery\(null, true\);/, "the SQL page keeps the SQL as its own");
});

test("signing out from the password page forgets the SQL draft too", () => {
  assert.match(read("pages/Login.tsx"), /forgetDrafts\(user\.id\);\n\s+await api\("\/api\/logout"/);
});

test("a dashboard with no widgets is Kumo's Empty in a LayerCard", () => {
  const page = read("pages/Dashboard.tsx");
  assert.match(page, /<LayerCard>\n\s+<Empty\n[\s\S]*?title="This dashboard has no widgets yet"/);
  assert.doesNotMatch(page, /This dashboard has no widgets yet\.<\/p>/);
});

test("a table's coverage badge opens every account it is about", () => {
  const notes: QueryNote[] = [
    { kind: "unknown", table: "t", text: "Missing permission", accounts: [{ id: "a1", name: "Prod", platform: "aws" }], entities: [] },
    { kind: "sonar_off", table: "t", text: "Sonar isn't on", accounts: [], entities: [{ id: 2, name: "Other" }] },
  ];
  assert.deepEqual(query.noteRows(notes), [
    { name: "Prod", kind: "Account", why: "Missing permission" },
    { name: "Other", kind: "Entity", why: "Sonar isn't on" },
  ]);
  const browser = read("components/schema-browser.tsx");
  assert.match(browser, /<MoreLink list=\{\(\) => notesList\(table, what, notes\)\}>/);
  assert.doesNotMatch(browser, /others/, "never a count of names nobody can open");
});

test("the schema browser keys a function by its signature, since has_item and range_contains have two entries each", () => {
  const names = HELPERS.map((h) => h.name);
  const signatures = HELPERS.map(helperSignature);
  assert.ok(new Set(names).size < names.length, "some helper names have more than one entry");
  assert.equal(new Set(signatures).size, signatures.length, "every helper's signature is its own");
  const browser = read("components/schema-browser.tsx");
  assert.match(browser, /helpers\.map\(\(h\) => \(\s*<li key=\{h\.signature\}/, "a function's row is keyed by its signature");
  assert.doesNotMatch(browser, /key=\{h\.name\}/, "never by its name, which two entries share");
});

test("a cut CSV says the rows the server put in it, never a limit written into the page", () => {
  const headers = (h: Record<string, string>) => ({ get: (k: string) => h[k] ?? null });
  assert.deepEqual(query.exportOutcome(headers({ "x-keelson-truncated": "rows", "x-keelson-rows": "50000" })), { truncated: "rows", rows: 50000 });
  assert.deepEqual(query.exportOutcome(headers({ "x-keelson-truncated": "false" })), { truncated: false, rows: null });
  assert.deepEqual(query.exportOutcome(headers({ "x-keelson-truncated": "bytes", "x-keelson-rows": "-1" })), { truncated: "bytes", rows: null });
  assert.equal(query.cutFileText("rows", 50000), "It holds the first 50,000 rows.");
  assert.equal(query.cutFileText("rows", null), "It holds as many rows as Keelson puts in one file.");
  assert.equal(query.cutFileText("bytes", 10), "It holds as much as Keelson sends in one file.");
  for (const file of ["pages/Sql.tsx", "components/widgets.tsx", "components/query-results.tsx"])
    assert.doesNotMatch(read(file), /200,000/, `${file} doesn't name the operator's limit`);
});
