// The dashboard format: what a definition may hold and how it is checked,
// importing and exporting, column types read from values, which columns play which part
// in each kind of widget, placing a widget on the grid, and the one rule for links a
// result or widget draws. All of it is portable code, so it runs without a server.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import {
  columnTypes,
  exportEnvelope,
  MAX_WIDGETS,
  placeWidget,
  readEnvelope,
  validateDashboard,
  validateParams,
  widgetShape,
  type DashboardDefinition,
  type Widget,
} from "../src/shared/data/dashboard.ts";
import { FINGERPRINT_RE, safeHref } from "../src/shared/data/links.ts";
import { MSG } from "../src/shared/data/messages.ts";
import type { QueryColumn } from "../src/shared/data/api.ts";

const widget = (id: string, at: Partial<Widget> = {}): Widget => ({ id, kind: "table", title: id, x: 0, y: 0, w: 6, h: 2, sql: "SELECT 1 AS one", ...at });
const def = (widgets: unknown[], params: unknown[] = []): unknown => ({ format: 1, params, widgets });
const refused = (d: unknown) => {
  const r = validateDashboard(d);
  assert.equal(r.ok, false, "refused");
  return r as { ok: false; message: string; path: string };
};
const col = (name: string, type: QueryColumn["type"] = "unknown"): QueryColumn => ({ name, type, origin: null });

describe("validateDashboard", () => {
  test("keeps a definition that fits, trimmed, without what the format doesn't have", () => {
    const r = validateDashboard({
      format: 1,
      params: [{ name: "severity", label: " Severity ", type: "severity", default: "high", extra: true }],
      widgets: [
        {
          ...widget("open", { title: "  Open findings  ", kind: "number", sql: "SELECT count(*) AS n FROM findings WHERE severity = :severity" }),
          colour: "red",
        },
        { id: "notes", kind: "text", x: 6, y: 0, w: 6, h: 2, text: "Read **this** first." },
      ],
      owner: "someone",
    });
    assert.ok(r.ok, r.ok ? "" : r.message);
    assert.deepEqual(r.value, {
      format: 1,
      params: [{ name: "severity", label: "Severity", type: "severity", default: "high" }],
      widgets: [
        { id: "open", kind: "number", title: "Open findings", x: 0, y: 0, w: 6, h: 2, sql: "SELECT count(*) AS n FROM findings WHERE severity = :severity" },
        { id: "notes", kind: "text", title: "", x: 6, y: 0, w: 6, h: 2, text: "Read **this** first." },
      ],
    });
  });

  test("refuses widgets that overlap, and accepts them side by side or one under the other", () => {
    const r = refused(def([widget("a"), widget("b", { x: 5, y: 1 })]));
    assert.equal(r.message, "Widgets a and b overlap. Move one of them.");
    assert.equal(r.path, "widgets[1]");
    assert.ok(validateDashboard(def([widget("a"), widget("b", { x: 6 }), widget("c", { y: 2, w: 12 })])).ok);
  });

  test("keeps every widget inside the 12-column grid", () => {
    assert.equal(refused(def([widget("a", { x: 12, w: 1 })])).path, "widgets[0].x");
    assert.equal(refused(def([widget("a", { x: -1 })])).path, "widgets[0].x");
    assert.equal(refused(def([widget("a", { w: 0 })])).path, "widgets[0].w");
    assert.equal(refused(def([widget("a", { w: 13 })])).path, "widgets[0].w");
    assert.match(refused(def([widget("a", { x: 7, w: 6 })])).message, /12th column/);
    assert.equal(refused(def([widget("a", { y: 201 })])).path, "widgets[0].y");
    assert.equal(refused(def([widget("a", { h: 13 })])).path, "widgets[0].h");
    assert.equal(refused(def([widget("a", { h: 1.5 })])).path, "widgets[0].h");
    assert.ok(validateDashboard(def([widget("a", { x: 11, w: 1, y: 200, h: 12 })])).ok);
  });

  test("refuses IDs that aren't short lowercase words, and the same ID twice", () => {
    assert.equal(refused(def([widget("Open")])).path, "widgets[0].id");
    assert.equal(refused(def([widget("open_findings")])).path, "widgets[0].id");
    assert.equal(refused(def([widget("a".repeat(33))])).path, "widgets[0].id");
    const twice = refused(def([widget("a"), widget("a", { y: 2 })]));
    assert.equal(twice.message, "Two widgets have the ID a. Give each its own.");
    assert.ok(validateDashboard(def([widget("a".repeat(32))])).ok);
  });

  test("limits how much a dashboard holds", () => {
    const many = Array.from({ length: MAX_WIDGETS + 1 }, (_, i) => widget(`w${i}`, { y: Math.floor(i / 2) * 2, x: (i % 2) * 6 }));
    assert.equal(refused(def(many)).message, `A dashboard holds at most ${MAX_WIDGETS} widgets.`);
    assert.ok(validateDashboard(def(many.slice(0, MAX_WIDGETS))).ok);
    assert.equal(refused(def([widget("a", { title: "t".repeat(121) })])).path, "widgets[0].title");
    assert.equal(refused(def([{ id: "t", kind: "text", x: 0, y: 0, w: 4, h: 2, text: "x".repeat(4001) }])).path, "widgets[0].text");
    assert.equal(refused(def([widget("a", { sql: `SELECT ${"1 + ".repeat(25_000)}1` })])).message, MSG.tooLong);
  });

  test("a text widget has text and no SQL; every other kind has SQL that either backend reads", () => {
    assert.equal(refused(def([{ id: "t", kind: "text", x: 0, y: 0, w: 4, h: 2, text: "hi", sql: "SELECT 1" }])).path, "widgets[0].sql");
    assert.equal(refused(def([{ id: "t", kind: "text", x: 0, y: 0, w: 4, h: 2 }])).path, "widgets[0].text");
    assert.equal(refused(def([widget("a", { sql: undefined })])).path, "widgets[0].sql");
    assert.equal(refused(def([widget("a", { sql: "DELETE FROM findings" })])).message, MSG.readOnly);
    assert.equal(refused(def([widget("a", { sql: "SELECT 1; SELECT 2" })])).message, MSG.oneStatement);
    assert.equal(refused(def([widget("a", { kind: "pie" as Widget["kind"] })])).path, "widgets[0].kind");
    assert.equal(refused(def([widget("a", { title: "" })])).path, "widgets[0].title");
  });

  test("a newer format is refused with the upgrade sentence, and an unknown one plainly", () => {
    assert.equal(refused({ format: 2, params: [], widgets: [] }).message, MSG.newerDashboard);
    assert.equal(refused({ format: "1", params: [], widgets: [] }).path, "format");
    assert.equal(refused(null).path, "");
  });

  test("parameters are checked against the SQL of every widget", () => {
    const sql = "SELECT count(*) AS n FROM findings WHERE has_item(:sev, severity)";
    const sev = { name: "sev", label: "Severity", type: "severity", multiple: true, default: ["high"] };
    assert.ok(validateDashboard(def([widget("a", { sql })], [sev])).ok);
    assert.equal(refused(def([widget("a", { sql })])).message, "The SQL uses :sev, which has no parameter. Add it under Parameters.");
    assert.equal(refused(def([widget("a")], [sev])).message, "The parameter sev isn't used in the SQL. Use :sev or remove it.");
  });
});

describe("validateParams", () => {
  const ok = (defs: unknown, sql: string) => validateParams(defs, [sql]);
  test("checks names, labels, types and defaults by type", () => {
    assert.ok(ok([{ name: "since", label: "Since", type: "date", default: "2026-11-01" }], "SELECT :since").ok);
    assert.equal(ok([{ name: "since", label: "Since", type: "date", default: "1 Nov" }], "SELECT :since").ok, false);
    assert.equal(ok([{ name: "Since", label: "Since", type: "date", default: null }], "SELECT 1").ok, false);
    assert.equal(ok([{ name: "s", label: "", type: "text", default: null }], "SELECT :s").ok, false);
    assert.equal(ok([{ name: "s", label: "S", type: "colour", default: null }], "SELECT :s").ok, false);
    assert.equal(ok([{ name: "n", label: "N", type: "number", default: "5" }], "SELECT :n").ok, false);
    assert.equal(ok([{ name: "e", label: "E", type: "entity", default: 0 }], "SELECT :e").ok, false);
    assert.equal(ok([{ name: "p", label: "P", type: "platform", default: "aws" }], "SELECT :p").ok, true);
    assert.equal(ok([{ name: "p", label: "P", type: "platform", default: "azure-ish" }], "SELECT :p").ok, false);
    assert.equal(ok([{ name: "s", label: "S", type: "status", default: "accepted" }], "SELECT :s").ok, true);
  });

  test("choices only for a choice parameter, and several values not for text, number, date or entity", () => {
    assert.ok(ok([{ name: "c", label: "C", type: "choice", choices: ["a", "b"], default: "b" }], "SELECT :c").ok);
    assert.equal(ok([{ name: "c", label: "C", type: "choice", choices: ["a", "b"], default: "z" }], "SELECT :c").ok, false);
    assert.equal(ok([{ name: "c", label: "C", type: "choice", choices: [], default: null }], "SELECT :c").ok, false);
    assert.equal(ok([{ name: "c", label: "C", type: "text", choices: ["a"], default: null }], "SELECT :c").ok, false);
    assert.equal(ok([{ name: "t", label: "T", type: "text", multiple: true, default: null }], "SELECT :t").ok, false);
    assert.equal(ok([{ name: "e", label: "E", type: "entity", multiple: true, default: null }], "SELECT :e").ok, false);
    assert.ok(ok([{ name: "o", label: "O", type: "owner", multiple: true, default: ["a@example.com"] }], "SELECT :o").ok);
  });

  test("refuses a name defined twice, and more than 20", () => {
    const p = { name: "a", label: "A", type: "text", default: null };
    assert.equal(ok([p, p], "SELECT :a").ok, false);
    const many = Array.from({ length: 21 }, (_, i) => ({ name: `p${i}`, label: `P${i}`, type: "text", default: null }));
    assert.equal(validateParams(many, [many.map((m) => `:${m.name}`).join(", ")]).ok, false);
  });
});

describe("export and import", () => {
  const original: DashboardDefinition = {
    format: 1,
    params: [{ name: "since", label: "Since", type: "date", default: "2026-11-01", required: true }],
    widgets: [
      {
        id: "trend",
        kind: "line",
        title: "Trend",
        x: 0,
        y: 0,
        w: 12,
        h: 3,
        sql: "SELECT day, count(*) AS n FROM finding_daily WHERE day >= :since GROUP BY day ORDER BY day",
      },
      { id: "about", kind: "text", title: "", x: 0, y: 3, w: 12, h: 1, text: "See [the docs](https://example.com/docs)." },
    ],
  };

  test("a dashboard exported and imported again is the same dashboard, without owner, ID or entity", () => {
    const file = exportEnvelope({ title: "Weekly", description: "For Mondays", definition: original }, "2026-12-01T00:00:00.000Z");
    assert.deepEqual(Object.keys(file), ["keelson", "format", "exportedAt", "dashboard"]);
    assert.deepEqual(Object.keys(file.dashboard), ["title", "description", "definition"]);
    const back = readEnvelope(JSON.parse(JSON.stringify(file)));
    assert.ok(back.ok);
    assert.deepEqual(back.value, { title: "Weekly", description: "For Mondays", definition: original });
    const saved = validateDashboard(back.value.definition);
    assert.ok(saved.ok);
    assert.deepEqual(saved.value, original);
  });

  test("a newer format is refused, and fields the format doesn't have are dropped", () => {
    const file = exportEnvelope({ title: "Weekly", description: "", definition: original }, "2026-12-01T00:00:00.000Z");
    assert.deepEqual(readEnvelope({ ...file, format: 2 }), { ok: false, message: MSG.newerDashboard });
    assert.deepEqual(readEnvelope({ ...file, dashboard: { ...file.dashboard, definition: { ...original, format: 3 } } }), {
      ok: false,
      message: MSG.newerDashboard,
    });
    const extra = JSON.parse(JSON.stringify(file));
    extra.owner = "someone";
    extra.dashboard.visibility = "instance";
    extra.dashboard.definition.theme = "dark";
    extra.dashboard.definition.widgets[0].colour = "red";
    extra.dashboard.definition.widgets[0].options = { stacked: true, palette: "loud" };
    extra.dashboard.definition.params[0].hint = "pick a date";
    const read = readEnvelope(extra);
    assert.ok(read.ok);
    assert.deepEqual(read.value.definition.widgets[0], { ...original.widgets[0], options: { stacked: true } });
    assert.deepEqual(read.value.definition.params[0], original.params[0]);
    assert.equal("theme" in read.value.definition, false);
    assert.equal("visibility" in read.value, false);
  });

  // The file dropped sqlFrom's entity number, and kept an entity's number, account IDs and owners' emails in defaults.
  test("a parameter's default that names an entity, an account or an owner stays out of the file, and out of an import", () => {
    const local: DashboardDefinition = {
      format: 1,
      params: [
        { name: "ent", label: "Entity", type: "entity", default: 7 },
        { name: "acc", label: "Account", type: "account", multiple: true, default: ["123456789012"] },
        { name: "own", label: "Owner", type: "owner", multiple: true, default: ["jane.doe@example.com"] },
        { name: "chk", label: "Check", type: "check", multiple: true, default: ["AID-001"] },
        { name: "sev", label: "Severity", type: "severity", multiple: true, default: ["high"] },
      ],
      widgets: [
        {
          id: "list",
          kind: "table",
          title: "Findings",
          x: 0,
          y: 0,
          w: 12,
          h: 3,
          sql: "SELECT * FROM findings WHERE entity_id = :ent AND has_item(:acc, account_id) AND has_item(:own, owner) AND has_item(:chk, check_id) AND has_item(:sev, severity)",
        },
      ],
    };
    const file = exportEnvelope({ title: "Mine", description: "", definition: local, fromEntity: true }, "2026-12-01T00:00:00.000Z");
    const text = JSON.stringify(file);
    for (const named of ["123456789012", "jane.doe@example.com", '"default":7']) assert.ok(!text.includes(named), `the file holds ${named}`);
    assert.deepEqual(
      file.dashboard.definition.params.map((p) => [p.name, p.default]),
      [
        ["ent", null],
        ["acc", null],
        ["own", null],
        ["chk", ["AID-001"]],
        ["sev", ["high"]],
      ],
      "what is the same on every Keelson (checks, severities) keeps its default",
    );
    // A file written by hand, or by a Keelson before this, still holds them: they are dropped as it is read.
    const handMade = JSON.parse(text);
    handMade.dashboard.definition.params = local.params;
    const read = readEnvelope(handMade);
    assert.ok(read.ok);
    const saved = validateDashboard(read.value.definition);
    assert.ok(saved.ok);
    assert.deepEqual(
      saved.value.params.map((p) => [p.name, p.default]),
      [
        ["ent", null],
        ["acc", null],
        ["own", null],
        ["chk", ["AID-001"]],
        ["sev", ["high"]],
      ],
    );
  });

  test("anything that isn't a Keelson dashboard is refused", () => {
    for (const json of [
      null,
      [],
      { keelson: "query", format: 1 },
      { keelson: "dashboard", format: 1 },
      { keelson: "dashboard", format: 1, dashboard: { title: 3 } },
    ])
      assert.match((readEnvelope(json) as { message: string }).message, /isn't a Keelson dashboard/);
  });
});

describe("columnTypes", () => {
  test("dates and timestamps are read from text values, numbers from unknown ones", () => {
    const columns = [col("day", "text"), col("at"), col("n"), col("ratio"), col("name"), col("mixed", "text"), col("on")];
    const rows = [
      ["2026-11-01", "2026-11-01T10:00:00.000Z", 3, 0.5, "a", "2026-11-01", true],
      ["2026-11-02", null, 4, 1, "b", "soon", false],
    ];
    assert.deepEqual(columnTypes(columns, rows), ["date", "timestamp", "integer", "real", "text", "text", "boolean"]);
  });

  test("options.types overrides, and a catalog type is kept whatever its values look like", () => {
    const columns = [col("day", "text"), col("score", "real"), col("when", "timestamp")];
    const rows = [["2026-11-01", 5, "2026-11-01T00:00:00.000Z"]];
    assert.deepEqual(columnTypes(columns, rows, { day: "text", score: "integer" }), ["text", "integer", "timestamp"]);
    assert.deepEqual(columnTypes([col("x", "text")], []), ["text"]);
  });
});

describe("widgetShape", () => {
  const shape = (kind: Parameters<typeof widgetShape>[0], cols: QueryColumn[], options?: Parameters<typeof widgetShape>[3]) =>
    widgetShape(
      kind,
      cols,
      cols.map((c) => c.type),
      options,
    );

  test("number: the first number column, or the one the options name, with label, note and href by name", () => {
    assert.deepEqual(shape("number", [col("label", "text"), col("n", "integer"), col("href", "text"), col("note", "text")]), {
      kind: "number",
      value: 1,
      label: 0,
      href: 2,
      note: 3,
    });
    assert.deepEqual(shape("number", [col("a", "integer"), col("b", "real"), col("why", "text")], { value: "b", note: "why" }), {
      kind: "number",
      value: 1,
      label: null,
      href: null,
      note: 2,
    });
    assert.deepEqual(shape("number", [col("a", "text")]), { problem: "A number needs a column of numbers." });
    assert.deepEqual(shape("number", [col("a", "integer")], { value: "b" }), {
      problem: "There's no column b in the result. Change the widget's options or its SQL.",
    });
  });

  test("table: every column but one that is only there to sort by", () => {
    assert.deepEqual(shape("table", [col("a"), col("b")]), { kind: "table", columns: [0, 1] });
    assert.deepEqual(shape("table", [col("severity"), col("title"), col("severity_order", "integer")]), { kind: "table", columns: [0, 1] });
    assert.deepEqual(shape("table", [col("work_order"), col("title")]), { kind: "table", columns: [0, 1] }, "a column of its own stays");
  });

  test("bar and line: long with three columns (x, series, value), wide otherwise, and options override", () => {
    assert.deepEqual(shape("bar", [col("day", "date"), col("severity", "text"), col("n", "integer")]), {
      kind: "bar",
      x: 0,
      series: [],
      long: { seriesColumn: 1, valueColumn: 2 },
      time: true,
    });
    assert.deepEqual(shape("line", [col("day", "date"), col("Critical", "integer"), col("label", "text"), col("High", "real")]), {
      kind: "line",
      x: 0,
      series: [
        { name: "Critical", column: 1, key: "critical" },
        { name: "High", column: 3, key: "high" },
      ],
      long: null,
      time: true,
    });
    assert.deepEqual(shape("bar", [col("account", "text"), col("score", "real"), col("open", "integer")], { y: ["open"] }), {
      kind: "bar",
      x: 0,
      series: [{ name: "open", column: 2, key: "open" }],
      long: null,
      time: false,
    });
    assert.deepEqual(shape("bar", [col("n", "integer"), col("platform", "text"), col("category", "text")], { x: "category", series: "platform" }), {
      kind: "bar",
      x: 2,
      series: [],
      long: { seriesColumn: 1, valueColumn: 0 },
      time: false,
    });
    assert.deepEqual(shape("bar", [col("a", "text"), col("b", "text")]), {
      problem: "A bar chart needs a first column for the axis and at least one number column.",
    });
    assert.deepEqual(shape("line", [col("a", "text"), col("b", "integer")], { y: ["a"] }), { problem: "a doesn't hold numbers, so it can't be a series." });
  });

  test("donut: the first text column and the first number column", () => {
    assert.deepEqual(shape("donut", [col("n", "integer"), col("severity", "text")]), { kind: "donut", label: 1, value: 0 });
    assert.deepEqual(shape("donut", [col("n", "integer")]), { problem: "A donut needs a column of labels and a column of numbers." });
  });

  test("text: no result fits it", () => {
    assert.ok("problem" in shape("text", [col("a")]));
  });
});

describe("placeWidget", () => {
  const a = widget("a", { x: 0, y: 0, w: 12, h: 2 });
  const b = widget("b", { x: 0, y: 2, w: 12, h: 3 });
  const c = widget("c", { x: 0, y: 5, w: 6, h: 1 });

  test("moving a widget down onto the next one swaps them", () => {
    const placed = placeWidget([a, b, c], { ...a, y: 3 });
    const at = Object.fromEntries(placed.map((w) => [w.id, w.y]));
    assert.deepEqual(at, { b: 0, a: 3, c: 5 });
    assert.deepEqual(
      placed.map((w) => w.id),
      ["a", "b", "c"],
    );
  });

  test("moving a widget up onto the one above swaps them", () => {
    const placed = placeWidget([a, b, c], { ...b, y: 0 });
    assert.deepEqual(Object.fromEntries(placed.map((w) => [w.id, w.y])), { a: 3, b: 0, c: 5 });
  });

  test("everything floats up into a gap, and a widget dropped onto others takes its place and moves them down", () => {
    const gap = placeWidget([a, { ...c, y: 9 }], { ...b, y: 6 });
    assert.deepEqual(Object.fromEntries(gap.map((w) => [w.id, w.y])), { a: 0, b: 2, c: 5 });
    const wide = placeWidget([a, b], widget("new", { x: 0, y: 1, w: 12, h: 1 }));
    assert.deepEqual(
      wide.map((w) => [w.id, w.y]),
      [
        ["a", 1],
        ["b", 3],
        ["new", 0],
      ],
    );
    for (const p of [gap, wide]) assert.ok(validateDashboard(def(p)).ok, "no overlap left");
  });

  test("a move that would push a widget below the last row doesn't fit, and leaves the layout as it was", () => {
    // 17 full-width widgets 12 rows high fill rows 0 to 203; one more on top would push the last to row 204.
    const stack = Array.from({ length: 17 }, (_, i) => widget(`s${i}`, { x: 0, y: i * 12, w: 12, h: 12 }));
    assert.ok(validateDashboard(def(stack)).ok, "the stack itself is a valid layout");
    const added = placeWidget(stack, widget("new", { x: 0, y: 0, w: 12, h: 12 }));
    assert.deepEqual(added, stack, "a new widget that doesn't fit isn't added");
    const moved = placeWidget(stack, { ...stack[16], x: 0, y: 0, w: 12, h: 12 });
    assert.ok(validateDashboard(def(moved)).ok, "a swap within the stack still fits");
    for (const p of [added, moved]) assert.ok(Math.max(...p.map((w) => w.y)) <= 200);
  });

  test("a widget dragged past the grid's edge is brought back inside", () => {
    const [moved] = placeWidget([], widget("w", { x: 10, w: 6, y: -3, h: 20 }));
    assert.deepEqual([moved.x, moved.y, moved.w, moved.h], [6, 0, 6, 12]);
  });
});

describe("safeHref", () => {
  test("refuses what could leave the app unsafely", () => {
    for (const bad of [
      "//evil.example/x",
      "/\\evil.example",
      "javascript:alert(1)",
      "JavaScript:alert(1)",
      "http://example.com",
      "https://user:pw@example.com/",
      "https://user@example.com/",
      "data:text/html,hi",
      "/findings/xyz",
      "/findings/0123456789abcdef012",
      "/path\nnext",
      " /findings",
      42,
      null,
    ])
      assert.equal(safeHref(bad), null, String(bad));
  });

  test("keeps app paths and https links, and a finding's link only for a real fingerprint", () => {
    assert.deepEqual(safeHref("/findings?scope=all"), { kind: "app", path: "/findings?scope=all" });
    assert.deepEqual(safeHref("/findings/0123456789abcdef0123"), { kind: "app", path: "/findings/0123456789abcdef0123" });
    assert.deepEqual(safeHref("https://example.com/a?b=c"), { kind: "external", url: "https://example.com/a?b=c", host: "example.com" });
    assert.ok(FINGERPRINT_RE.test("0123456789abcdef0123"));
    assert.equal(FINGERPRINT_RE.test("0123456789ABCDEF0123"), false);
  });
});
