// The dashboard format and how a result's columns become a widget: what is
// saved, exported and imported, and the rules the SQL page and the dashboards share to
// decide which column plays which part. Portable, so the server validates a dashboard
// with the same code the web draws it with.

import type { ParamDef, ParamType, QueryColumn, QueryValue } from "./api.ts";
import type { ColumnRole, LogicalType } from "./types.ts";
import { columnsOf, TABLE_BY_NAME } from "./catalog.ts";
import { MSG } from "./messages.ts";
import { checkText, paramNames } from "./sql-text.ts";
import { SEVERITIES } from "../severity.ts";
import { TRIAGE_STATUSES } from "../triage.ts";
import { isProvider } from "../providers.ts";

export type WidgetKind = "number" | "table" | "bar" | "line" | "donut" | "text";
export interface WidgetOptions {
  /** number: the column to show. */
  value?: string;
  /** number: a column whose first value is the line under the number. */
  note?: string;
  /** bar and line: override the column roles. */
  x?: string;
  y?: string[];
  series?: string;
  /** bar. */
  stacked?: boolean;
  /** bar: bars run across, for long labels. */
  horizontal?: boolean;
  format?: "number" | "percent" | "bytes";
  /** Override a column's type when its values don't say. */
  types?: Record<string, "date" | "timestamp" | "text" | "integer" | "real">;
}
export interface Widget {
  /** [a-z0-9-]{1,32}, unique in the dashboard. */
  id: string;
  kind: WidgetKind;
  /** Up to 120 characters; may be empty for text. */
  title: string;
  /** 12-column grid: 0 ≤ x ≤ 11, 1 ≤ w ≤ 12, x + w ≤ 12, 0 ≤ y ≤ 200, 1 ≤ h ≤ 12 (rows of 80 px). */
  x: number;
  y: number;
  w: number;
  h: number;
  /** Every kind but text. */
  sql?: string;
  /** text only: up to 4,000 characters; paragraphs, **bold**, `code` and [links](…), drawn without HTML. */
  text?: string;
  options?: WidgetOptions;
}
export interface DashboardDefinition {
  format: 1;
  params: ParamDef[];
  widgets: Widget[];
  /**
   * Set on a copy of a dashboard shared with an entity, and on one imported from a file exported from such a dashboard:
   * its SQL may be written by someone who sees only that entity, and what a widget reads can leave in a link it draws.
   * A copy's widgets run on that entity's accounts only (`entityId`); an imported one's, whose entity this Keelson
   * can't name, run nowhere (`entityId: null`). Its owner removes it in edit mode, after reading every widget's SQL.
   */
  sqlFrom?: SqlFrom;
}
/** Where a dashboard's SQL came from when that was a dashboard shared with an entity (DashboardDefinition.sqlFrom). */
export interface SqlFrom {
  entityId: number | null;
}
export interface DashboardEnvelope {
  keelson: "dashboard";
  format: 1;
  exportedAt: string;
  dashboard: { title: string; description: string; definition: DashboardDefinition };
}
export type WidgetShape =
  | { kind: "number"; value: number; label: number | null; href: number | null; note: number | null }
  | { kind: "table"; columns: number[] }
  | {
      kind: "bar" | "line";
      x: number;
      series: { name: string; column: number; key: string | null }[];
      long: { seriesColumn: number; valueColumn: number } | null;
      time: boolean;
    }
  | { kind: "donut"; label: number; value: number };

export const WIDGET_KINDS: readonly WidgetKind[] = ["number", "table", "bar", "line", "donut", "text"];
export const PARAM_TYPES: readonly ParamType[] = [
  "text",
  "number",
  "date",
  "choice",
  "severity",
  "status",
  "platform",
  "account",
  "entity",
  "check",
  "owner",
  "category",
  "framework",
];

/** The grid: 12 columns, rows of 80 px. */
export const GRID = { columns: 12, maxY: 200, maxH: 12 } as const;
/** Each widget runs a query whenever the dashboard opens, so a dashboard stays a page's worth of them. */
export const MAX_WIDGETS = 50;
export const MAX_PARAMS = 20;
export const MAX_WIDGET_TITLE = 120;
export const MAX_WIDGET_TEXT = 4000;
/** The longest SQL Keelson runs, and so the longest a widget or saved query may hold. */
export const MAX_SQL = 100_000;
const MAX_PARAM_TEXT = 10_000;
const MAX_CHOICES = 50;
const MAX_CHOICE = 200;
const MAX_OPTION_NAMES = 50;
const MAX_COLUMN_NAME = 200;

const WIDGET_ID = /^[a-z0-9-]{1,32}$/;
const PARAM_NAME = /^[a-z_][a-z0-9_]{0,63}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
/** The stored timestamp form: UTC, milliseconds, as Date#toISOString writes it. */
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const NUL = /\u0000/;
const TYPE_OVERRIDES = ["date", "timestamp", "text", "integer", "real"] as const;
const FORMATS = ["number", "percent", "bytes"] as const;
/** Parameter types that hold one value, never several. */
const SINGLE_ONLY: readonly ParamType[] = ["text", "number", "date", "entity"];
/**
 * Parameter types whose values name something of this Keelson's own: an entity's number, an account's ID, a triage
 * owner (a person's name or email). Their defaults never go into a dashboard's file, and are dropped from a file that
 * holds them: on another Keelson they name nothing, or something else.
 */
const LOCAL_PARAM_TYPES: readonly ParamType[] = ["entity", "account", "owner"];

type Problem = { ok: false; message: string; path: string };
const problem = (message: string, path: string): Problem => ({ ok: false, message, path });
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v);

/** A widget's SQL, as a saved query's is checked: within the length Keelson runs, and read alike by both backends. */
export function sqlProblem(sql: string): { message: string; position: number | null } | null {
  if (sql.length > MAX_SQL) return { message: MSG.tooLong, position: null };
  // Plan is a run's choice, not the text's, so the text is checked without it on both backends.
  for (const backend of ["sqlite", "postgres"] as const) {
    const check = checkText(sql, { backend, plan: false });
    if (!check.ok) return { message: check.message, position: check.position };
  }
  return null;
}

function cleanOptions(v: unknown, path: string): { ok: true; value: WidgetOptions | undefined } | Problem {
  if (v === undefined || v === null) return { ok: true, value: undefined };
  if (!isObject(v)) return problem("A widget's options are an object.", path);
  const out: WidgetOptions = {};
  const column = (name: string): string | Problem | undefined => {
    const c = v[name];
    if (c === undefined || c === null) return undefined;
    if (typeof c !== "string" || !c || c.length > MAX_COLUMN_NAME || NUL.test(c))
      return problem(`options.${name} names a column of the result.`, `${path}.${name}`);
    return c;
  };
  for (const name of ["value", "note", "x", "series"] as const) {
    const c = column(name);
    if (typeof c === "object") return c;
    if (c !== undefined) out[name] = c;
  }
  if (v.y !== undefined && v.y !== null) {
    if (!Array.isArray(v.y) || v.y.length > MAX_OPTION_NAMES || v.y.some((c) => typeof c !== "string" || !c || c.length > MAX_COLUMN_NAME || NUL.test(c)))
      return problem("options.y is a list of the result's number columns.", `${path}.y`);
    out.y = [...(v.y as string[])];
  }
  for (const name of ["stacked", "horizontal"] as const) {
    if (v[name] === undefined || v[name] === null) continue;
    if (typeof v[name] !== "boolean") return problem(`options.${name} is true or false.`, `${path}.${name}`);
    out[name] = v[name] as boolean;
  }
  if (v.format !== undefined && v.format !== null) {
    if (!(FORMATS as readonly unknown[]).includes(v.format)) return problem("options.format is number, percent or bytes.", `${path}.format`);
    out.format = v.format as WidgetOptions["format"];
  }
  if (v.types !== undefined && v.types !== null) {
    if (!isObject(v.types)) return problem("options.types gives a type for each column it names.", `${path}.types`);
    const entries = Object.entries(v.types);
    if (entries.length > MAX_OPTION_NAMES) return problem(`options.types names at most ${MAX_OPTION_NAMES} columns.`, `${path}.types`);
    const types: NonNullable<WidgetOptions["types"]> = {};
    for (const [name, type] of entries) {
      if (!name || name.length > MAX_COLUMN_NAME || NUL.test(name) || !(TYPE_OVERRIDES as readonly unknown[]).includes(type))
        return problem("Each type in options.types is date, timestamp, text, integer or real.", `${path}.types`);
      types[name] = type as (typeof TYPE_OVERRIDES)[number];
    }
    out.types = types;
  }
  return { ok: true, value: Object.keys(out).length ? out : undefined };
}

function cleanWidget(v: unknown, path: string): { ok: true; value: Widget } | Problem {
  if (!isObject(v)) return problem("Each widget is an object.", path);
  if (typeof v.id !== "string" || !WIDGET_ID.test(v.id)) return problem("A widget's ID is 1 to 32 lowercase letters, digits and dashes.", `${path}.id`);
  if (!(WIDGET_KINDS as readonly unknown[]).includes(v.kind)) return problem("A widget is a number, table, bar, line, donut or text.", `${path}.kind`);
  const kind = v.kind as WidgetKind;
  const title = typeof v.title === "string" ? v.title.trim() : v.title === undefined && kind === "text" ? "" : null;
  if (title === null || NUL.test(title)) return problem("Give the widget a title.", `${path}.title`);
  if (title.length > MAX_WIDGET_TITLE) return problem(`A widget's title is at most ${MAX_WIDGET_TITLE} characters.`, `${path}.title`);
  if (!title && kind !== "text") return problem("Give the widget a title.", `${path}.title`);
  const { x, y, w, h } = v;
  if (!isInt(x) || x < 0 || x > GRID.columns - 1) return problem("A widget's x is a column from 0 to 11.", `${path}.x`);
  if (!isInt(w) || w < 1 || w > GRID.columns) return problem("A widget is 1 to 12 columns wide.", `${path}.w`);
  if (x + w > GRID.columns) return problem("A widget can't reach past the 12th column: make it narrower or move it left.", `${path}.w`);
  if (!isInt(y) || y < 0 || y > GRID.maxY) return problem(`A widget's y is a row from 0 to ${GRID.maxY}.`, `${path}.y`);
  if (!isInt(h) || h < 1 || h > GRID.maxH) return problem(`A widget is 1 to ${GRID.maxH} rows high.`, `${path}.h`);
  const widget: Widget = { id: v.id, kind, title, x, y, w, h };
  if (kind === "text") {
    if (v.sql !== undefined && v.sql !== null) return problem("A text widget has no SQL.", `${path}.sql`);
    if (typeof v.text !== "string" || !v.text.trim()) return problem("Write the text widget's text.", `${path}.text`);
    if (v.text.length > MAX_WIDGET_TEXT) return problem(`A text widget holds at most ${MAX_WIDGET_TEXT.toLocaleString("en")} characters.`, `${path}.text`);
    if (NUL.test(v.text)) return problem(MSG.nul, `${path}.text`);
    widget.text = v.text;
  } else {
    if (v.text !== undefined && v.text !== null) return problem("Only a text widget has text.", `${path}.text`);
    if (typeof v.sql !== "string") return problem("Write the widget's SQL.", `${path}.sql`);
    const bad = sqlProblem(v.sql);
    if (bad) return problem(bad.message, `${path}.sql`);
    widget.sql = v.sql;
  }
  const options = cleanOptions(v.options, `${path}.options`);
  if (!options.ok) return options;
  if (options.value) widget.options = options.value;
  return { ok: true, value: widget };
}

const overlaps = (a: Pick<Widget, "x" | "y" | "w" | "h">, b: Pick<Widget, "x" | "y" | "w" | "h">): boolean =>
  a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

/** A definition as saved, exported and imported, with what isn't part of the format dropped. */
export function validateDashboard(def: unknown): { ok: true; value: DashboardDefinition } | { ok: false; message: string; path: string } {
  if (!isObject(def)) return problem("A dashboard's definition is an object with format, params and widgets.", "");
  if (typeof def.format === "number" && def.format > 1) return problem(MSG.newerDashboard, "format");
  if (def.format !== 1) return problem("A dashboard's definition has format 1.", "format");
  if (!Array.isArray(def.widgets)) return problem("A dashboard's widgets are a list.", "widgets");
  if (def.widgets.length > MAX_WIDGETS) return problem(`A dashboard holds at most ${MAX_WIDGETS} widgets.`, "widgets");
  const widgets: Widget[] = [];
  const ids = new Set<string>();
  for (const [i, raw] of def.widgets.entries()) {
    const w = cleanWidget(raw, `widgets[${i}]`);
    if (!w.ok) return w;
    if (ids.has(w.value.id)) return problem(`Two widgets have the ID ${w.value.id}. Give each its own.`, `widgets[${i}].id`);
    ids.add(w.value.id);
    const hit = widgets.find((o) => overlaps(o, w.value));
    if (hit) return problem(`Widgets ${hit.id} and ${w.value.id} overlap. Move one of them.`, `widgets[${i}]`);
    widgets.push(w.value);
  }
  const params = validateParams(
    def.params ?? [],
    widgets.flatMap((w) => (w.sql === undefined ? [] : [w.sql])),
  );
  if (!params.ok) return params;
  const sqlFrom = cleanSqlFrom(def.sqlFrom);
  if (sqlFrom === false) return problem("Where a dashboard's SQL came from names an entity by its number, or none.", "sqlFrom");
  return { ok: true, value: { format: 1, params: params.value, widgets, ...(sqlFrom ? { sqlFrom } : {}) } };
}

/** What a dashboard's narrowing is worked out from: who it is shared with and where its SQL came from. */
export interface DashboardAudience {
  visibility: string;
  entityId: number | null;
  sqlFrom?: SqlFrom;
}

/**
 * The one entity a dashboard's widgets may read, if any: the entity it is shared with, and the entity its SQL came from
 * (DashboardDefinition.sqlFrom). Its SQL may be written by someone who sees only that entity, and what a widget reads
 * can leave in a link it draws, so it never reads another entity's accounts, whoever opens it. `undefined` when nothing
 * limits it; `null` when it may read none: SQL from a file exported from an entity's dashboard, which this Keelson
 * can't name, or shared with one entity while its SQL came from another.
 */
export function dashboardEntity(dash: DashboardAudience): number | null | undefined {
  const shared = dash.visibility === "entity" && dash.entityId != null ? dash.entityId : undefined;
  if (!dash.sqlFrom) return shared;
  const from = dash.sqlFrom.entityId;
  if (from == null) return null;
  return shared === undefined || shared === from ? from : null;
}

/**
 * Where the SQL of an edit draft came from: the draft's own, or the saved dashboard's when the draft says none. A draft
 * kept in a tab can be older than the saved version: made before someone re-shared the dashboard, it lacks the entity
 * the server kept then (resharedDefinition), and read alone it would run, or be copied, wider than the dashboard may
 * read. Only `everywhere`, set when someone who may edit the dashboard read every widget's SQL in this draft and chose
 * "Run it in the whole view", takes the limit off. When the two name different entities, it reads none until its SQL
 * is read.
 */
export function draftSqlFrom(saved: SqlFrom | undefined, draft: SqlFrom | undefined, everywhere = false): SqlFrom | undefined {
  if (everywhere || !saved) return draft;
  if (!draft) return saved;
  return draft.entityId === saved.entityId ? draft : { entityId: null };
}

/**
 * The definition a copy of a dashboard saves: the same, with where its SQL came from when the dashboard is shared with
 * an entity or came from one, so the copy, private and shared with nobody, still reads only that entity. `definition`
 * may be an edit draft of the dashboard, older than what is saved: it is never copied wider than the saved version may
 * read (draftSqlFrom), unless `everywhere` says its SQL was read in this draft and chosen to run in the whole view.
 */
export function copiedDefinition(
  dash: { visibility: string; entityId: number | null; definition: { sqlFrom?: SqlFrom } },
  definition: DashboardDefinition,
  everywhere = false,
): DashboardDefinition {
  const sqlFrom = draftSqlFrom(dash.definition.sqlFrom, definition.sqlFrom, everywhere);
  const only = dashboardEntity({ visibility: dash.visibility, entityId: dash.entityId, sqlFrom });
  return only === undefined ? definition : { ...definition, sqlFrom: { entityId: only } };
}

/**
 * The definition a dashboard keeps when who it is shared with changes from `from` to `to`, or null when it keeps its
 * own. Sharing alone narrows a dashboard shared with an entity, so moving it to every entity, to another entity or to
 * private would otherwise run SQL that someone who sees only that entity may have written in wider views than they
 * see, without anyone reading it. It keeps the entity in sqlFrom instead (none, when the narrowing was already none),
 * as a copy does; only someone who may edit it takes that off, in edit mode, after reading every widget's SQL.
 */
export function resharedDefinition(
  from: { visibility: string; entityId: number | null },
  to: { visibility: string; entityId: number | null },
  definition: DashboardDefinition,
): DashboardDefinition | null {
  const before = dashboardEntity({ ...from, sqlFrom: definition.sqlFrom });
  if (before === undefined) return null;
  const after = dashboardEntity({ ...to, sqlFrom: definition.sqlFrom });
  // As narrow as before, or narrower (it reads nothing): nothing to keep.
  if (after === null || after === before) return null;
  return { ...definition, sqlFrom: { entityId: before } };
}

/** sqlFrom as saved: absent, or an entity's number or null; false when it is anything else, which is refused, never dropped. */
function cleanSqlFrom(v: unknown): SqlFrom | undefined | false {
  if (v === undefined) return undefined;
  if (!isObject(v)) return false;
  const id = v.entityId;
  if (id === null) return { entityId: null };
  return isInt(id) && id >= 1 && Number.isSafeInteger(id) ? { entityId: id } : false;
}

function cleanDefault(
  type: ParamType,
  multiple: boolean,
  choices: string[] | undefined,
  v: unknown,
  path: string,
): { ok: true; value: ParamDef["default"] } | Problem {
  if (v === undefined || v === null) return { ok: true, value: null };
  const one = (x: unknown): string | number | null => {
    switch (type) {
      case "number":
        return typeof x === "number" && Number.isFinite(x) ? x : null;
      case "entity":
        return isInt(x) && x > 0 ? x : null;
      case "date":
        return typeof x === "string" && DATE.test(x) ? x : null;
      case "choice":
        return typeof x === "string" && choices?.includes(x) ? x : null;
      case "severity":
        return typeof x === "string" && (SEVERITIES as readonly string[]).includes(x) ? x : null;
      case "status":
        return typeof x === "string" && (TRIAGE_STATUSES as readonly string[]).includes(x) ? x : null;
      case "platform":
        return isProvider(x) ? x : null;
      default:
        return typeof x === "string" && x.length <= MAX_PARAM_TEXT && !NUL.test(x) ? x : null;
    }
  };
  if (multiple) {
    if (!Array.isArray(v) || v.length > MAX_CHOICES) return problem("The default of a parameter with several values is a list.", path);
    const values = v.map(one);
    if (values.some((x) => typeof x !== "string")) return problem("The parameter's default isn't one of the values it takes.", path);
    return { ok: true, value: values as string[] };
  }
  const value = one(v);
  if (value === null) return problem("The parameter's default isn't one of the values it takes.", path);
  return { ok: true, value };
}

/**
 * Parameter definitions for the SQL texts that use them: a query's text, or every widget of a dashboard. Each
 * name a text uses is defined, and each defined name is used, so nothing is asked for that no query reads.
 */
export function validateParams(defs: unknown, sql: readonly string[]): { ok: true; value: ParamDef[] } | { ok: false; message: string; path: string } {
  const list = defs === undefined || defs === null ? [] : defs;
  if (!Array.isArray(list)) return problem("Parameters are a list.", "params");
  if (list.length > MAX_PARAMS) return problem(`A query has at most ${MAX_PARAMS} parameters.`, "params");
  const out: ParamDef[] = [];
  for (const [i, raw] of list.entries()) {
    const path = `params[${i}]`;
    if (!isObject(raw)) return problem("Each parameter is an object.", path);
    if (typeof raw.name !== "string" || !PARAM_NAME.test(raw.name))
      return problem("A parameter's name is up to 64 lowercase letters, digits and underscores, not starting with a digit.", `${path}.name`);
    const name = raw.name;
    if (out.some((p) => p.name === name)) return problem(`The parameter ${name} is defined twice.`, `${path}.name`);
    const label = typeof raw.label === "string" ? raw.label.trim() : "";
    if (!label || label.length > 60 || NUL.test(label)) return problem("A parameter's label is 1 to 60 characters.", `${path}.label`);
    if (!(PARAM_TYPES as readonly unknown[]).includes(raw.type)) return problem(`Choose what kind of value ${name} takes.`, `${path}.type`);
    const type = raw.type as ParamType;
    if (raw.multiple !== undefined && raw.multiple !== null && typeof raw.multiple !== "boolean")
      return problem("multiple is true or false.", `${path}.multiple`);
    const multiple = raw.multiple === true;
    if (multiple && SINGLE_ONLY.includes(type)) return problem(`A ${type} parameter takes one value.`, `${path}.multiple`);
    let choices: string[] | undefined;
    if (type === "choice") {
      const c = raw.choices;
      if (!Array.isArray(c) || !c.length || c.length > MAX_CHOICES) return problem(`A choice parameter lists 1 to ${MAX_CHOICES} values.`, `${path}.choices`);
      if (c.some((x) => typeof x !== "string" || !x || x.length > MAX_CHOICE || NUL.test(x)))
        return problem(`Each choice is 1 to ${MAX_CHOICE} characters.`, `${path}.choices`);
      if (new Set(c).size !== c.length) return problem("Each choice is listed once.", `${path}.choices`);
      choices = [...(c as string[])];
    } else if (raw.choices !== undefined && raw.choices !== null) return problem("Only a choice parameter lists choices.", `${path}.choices`);
    if (raw.required !== undefined && raw.required !== null && typeof raw.required !== "boolean")
      return problem("required is true or false.", `${path}.required`);
    const value = cleanDefault(type, multiple, choices, raw.default, `${path}.default`);
    if (!value.ok) return value;
    const def: ParamDef = { name, label, type, default: value.value };
    if (multiple) def.multiple = true;
    if (choices) def.choices = choices;
    if (raw.required === true) def.required = true;
    out.push(def);
  }
  const used = new Set(sql.flatMap((s) => paramNames(s)));
  for (const name of used)
    if (!out.some((p) => p.name === name)) return problem(`The SQL uses :${name}, which has no parameter. Add it under Parameters.`, "params");
  for (const [i, p] of out.entries())
    if (!used.has(p.name)) return problem(`The parameter ${p.name} isn't used in the SQL. Use :${p.name} or remove it.`, `params[${i}].name`);
  return { ok: true, value: out };
}

/** A parameter as a file holds it: without a default that names something of this Keelson's own (LOCAL_PARAM_TYPES). */
const forFile = (p: ParamDef): ParamDef => (LOCAL_PARAM_TYPES.includes(p.type) ? { ...p, default: null } : { ...p });

/**
 * A copy of a definition with only the format's fields: nothing else a stored or imported one carried leaves with it.
 * Where its SQL came from goes as "an entity" without its number, which means nothing on another Keelson, and so do the
 * defaults of parameters that name an entity, an account or an owner.
 */
function copyDefinition(d: DashboardDefinition): DashboardDefinition {
  const cleaned = validateDashboard(d);
  if (cleaned.ok) {
    const value = { ...cleaned.value, params: cleaned.value.params.map(forFile) };
    return value.sqlFrom ? { ...value, sqlFrom: { entityId: null } } : value;
  }
  // A definition saved by an older rule still exports as it is, field by field.
  return {
    format: 1,
    ...(d.sqlFrom ? { sqlFrom: { entityId: null } } : {}),
    params: (Array.isArray(d.params) ? d.params : []).map(forFile),
    widgets: (Array.isArray(d.widgets) ? d.widgets : []).map(
      ({ id, kind, title, x, y, w, h, sql, text, options }): Widget => ({
        id,
        kind,
        title,
        x,
        y,
        w,
        h,
        ...(sql !== undefined ? { sql } : {}),
        ...(text !== undefined ? { text } : {}),
        ...(options ? { options: { ...options } } : {}),
      }),
    ),
  };
}

/**
 * What a dashboard's export holds: its title, description and definition. Never an owner, ID, entity, visibility or
 * result, nor a parameter's default that names an entity, an account or an owner (LOCAL_PARAM_TYPES). A dashboard shared with an entity (`fromEntity`), or one whose SQL came from such a dashboard, says only that
 * its SQL came from an entity's dashboard (sqlFrom without a number), so the dashboard imported from it runs nothing
 * until its owner has read the SQL.
 */
export function exportEnvelope(
  d: { title: string; description: string; definition: DashboardDefinition; fromEntity?: boolean },
  now: string,
): DashboardEnvelope {
  const definition = d.fromEntity ? { ...d.definition, sqlFrom: { entityId: null } } : d.definition;
  return {
    keelson: "dashboard",
    format: 1,
    exportedAt: now,
    dashboard: { title: d.title, description: d.description, definition: copyDefinition(definition) },
  };
}

/**
 * A file to import: a Keelson dashboard in a format this Keelson reads. A newer format is refused; fields the
 * format doesn't have are dropped. The definition itself is checked where it is saved (validateDashboard).
 */
export function readEnvelope(json: unknown): { ok: true; value: DashboardEnvelope["dashboard"] } | { ok: false; message: string } {
  const notOne = { ok: false as const, message: "This file isn't a Keelson dashboard. Export one from a dashboard's menu and import that file." };
  if (!isObject(json) || json.keelson !== "dashboard") return notOne;
  if (typeof json.format === "number" && json.format > 1) return { ok: false, message: MSG.newerDashboard };
  if (json.format !== 1 || !isObject(json.dashboard)) return notOne;
  const d = json.dashboard;
  if (isObject(d.definition) && typeof d.definition.format === "number" && d.definition.format > 1) return { ok: false, message: MSG.newerDashboard };
  if (typeof d.title !== "string" || !isObject(d.definition)) return notOne;
  const def = d.definition;
  const pick = <K extends string>(o: unknown, keys: readonly K[]): Partial<Record<K, unknown>> | unknown =>
    isObject(o) ? Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]])) : o;
  const definition = {
    format: def.format,
    // A default that names an entity, an account or an owner named one of the exporting Keelson's, never this one's.
    params: Array.isArray(def.params)
      ? def.params.map((p) => {
          const param = pick(p, ["name", "label", "type", "multiple", "default", "choices", "required"]);
          if (isObject(param) && (LOCAL_PARAM_TYPES as readonly unknown[]).includes(param.type)) delete param.default;
          return param;
        })
      : def.params,
    widgets: Array.isArray(def.widgets)
      ? def.widgets.map((w) => {
          const widget = pick(w, ["id", "kind", "title", "x", "y", "w", "h", "sql", "text", "options"]);
          if (isObject(widget) && isObject(widget.options))
            widget.options = pick(widget.options, ["value", "note", "x", "y", "series", "stacked", "horizontal", "format", "types"]);
          return widget;
        })
      : def.widgets,
    // A file can't name one of this Keelson's entities: SQL from an entity's dashboard runs nowhere until it is read.
    ...(def.sqlFrom !== undefined ? { sqlFrom: { entityId: null } } : {}),
  } as unknown as DashboardDefinition;
  return { ok: true, value: { title: d.title, description: typeof d.description === "string" ? d.description : "", definition } };
}

/** Refines text and unknown columns from their values (dates, timestamps), then options.types. */
export function columnTypes(columns: readonly QueryColumn[], rows: readonly QueryValue[][], types?: WidgetOptions["types"]): (LogicalType | "unknown")[] {
  return columns.map((column, i) => {
    const override = types && Object.hasOwn(types, column.name) ? types[column.name] : undefined;
    if (override) return override;
    if (column.type !== "text" && column.type !== "unknown") return column.type;
    const values = rows.map((r) => r[i]).filter((v) => v !== null && v !== undefined);
    if (!values.length) return column.type;
    if (values.every((v) => typeof v === "string" && DATE.test(v))) return "date";
    if (values.every((v) => typeof v === "string" && TIMESTAMP.test(v))) return "timestamp";
    if (column.type === "unknown") {
      if (values.every((v) => typeof v === "number")) return values.every((v) => Number.isInteger(v)) ? "integer" : "real";
      if (values.every((v) => typeof v === "boolean")) return "boolean";
      if (values.every((v) => typeof v === "string")) return "text";
    }
    return column.type;
  });
}

const isNumeric = (t: LogicalType | "unknown" | undefined): boolean => t === "integer" || t === "real";
const isTime = (t: LogicalType | "unknown" | undefined): boolean => t === "date" || t === "timestamp";

const CHART_NEEDS: Record<"bar" | "line", string> = {
  bar: "A bar chart needs a first column for the axis and at least one number column.",
  line: "A line chart needs a first column for the axis and at least one number column.",
};

/**
 * Whether a column is only there to sort by: `severity_order` beside `severity`. A query selects what it sorts by (both
 * backends then agree), but a rank says nothing to someone reading the table, so a table widget leaves it out.
 */
export const sortsOnly = (name: string, names: readonly string[]): boolean => name.endsWith("_order") && names.includes(name.slice(0, -"_order".length));

/** Which columns play which part in a widget of this kind, or why the result doesn't fit it. */
export function widgetShape(
  kind: WidgetKind,
  columns: readonly QueryColumn[],
  types: readonly (LogicalType | "unknown")[],
  options?: WidgetOptions,
): WidgetShape | { problem: string } {
  const index = (name: string) => columns.findIndex((c) => c.name === name);
  const named = (name: string | undefined): number | null | { problem: string } => {
    if (name === undefined) return null;
    const i = index(name);
    return i < 0 ? { problem: `There's no column ${name} in the result. Change the widget's options or its SQL.` } : i;
  };
  const optional = (name: string): number | null => {
    const i = index(name);
    return i < 0 ? null : i;
  };
  switch (kind) {
    case "text":
      return { problem: "A text widget shows its text, not a result." };
    case "table": {
      const names = columns.map((c) => c.name);
      return columns.length
        ? { kind: "table", columns: columns.flatMap((c, i) => (sortsOnly(c.name, names) ? [] : [i])) }
        : { problem: "The query returned no columns." };
    }
    case "number": {
      const chosen = named(options?.value);
      if (chosen !== null && typeof chosen === "object") return chosen;
      const value = chosen ?? types.findIndex(isNumeric);
      if (value < 0) return { problem: "A number needs a column of numbers." };
      const note = named(options?.note);
      if (note !== null && typeof note === "object") return note;
      return { kind: "number", value, label: optional("label"), href: optional("href"), note: note ?? optional("note") };
    }
    case "donut": {
      const value = types.findIndex(isNumeric);
      let label = types.findIndex((t) => t === "text");
      if (label < 0) label = types.findIndex((t, i) => i !== value && !isNumeric(t));
      if (label < 0 || value < 0) return { problem: "A donut needs a column of labels and a column of numbers." };
      return { kind: "donut", label, value };
    }
    case "bar":
    case "line": {
      const x = named(options?.x);
      if (x !== null && typeof x === "object") return x;
      const seriesColumn = named(options?.series);
      if (seriesColumn !== null && typeof seriesColumn === "object") return seriesColumn;
      const y: number[] = [];
      for (const name of options?.y ?? []) {
        const i = named(name);
        if (i !== null && typeof i === "object") return i;
        if (i !== null) {
          if (!isNumeric(types[i])) return { problem: `${name} doesn't hold numbers, so it can't be a series.` };
          y.push(i);
        }
      }
      if (seriesColumn !== null) {
        // Long, as the options say: one row per point and series.
        const axis = x ?? columns.findIndex((_, i) => i !== seriesColumn);
        const valueColumn = y[0] ?? types.findIndex((t, i) => i !== axis && i !== seriesColumn && isNumeric(t));
        if (axis < 0 || valueColumn < 0) return { problem: CHART_NEEDS[kind] };
        return { kind, x: axis, series: [], long: { seriesColumn, valueColumn }, time: isTime(types[axis]) };
      }
      if (x === null && !y.length && columns.length === 3 && types[1] === "text" && isNumeric(types[2]))
        return { kind, x: 0, series: [], long: { seriesColumn: 1, valueColumn: 2 }, time: isTime(types[0]) };
      const axis = x ?? 0;
      const series = (y.length ? y : types.flatMap((t, i) => (i !== axis && isNumeric(t) ? [i] : []))).map((i) => ({
        name: columns[i].name,
        column: i,
        key: columns[i].name.toLowerCase(),
      }));
      if (!columns.length || !series.length) return { problem: CHART_NEEDS[kind] };
      return { kind, x: axis, series, long: null, time: isTime(types[axis]) };
    }
  }
}

/** The widgets that overlap w, but w itself. */
const blocking = (all: readonly Widget[], w: Widget): Widget[] => all.filter((o) => o.id !== w.id && overlaps(o, w));

/** Fits a widget inside the grid. */
function clampToGrid(w: Widget): Widget {
  const width = Math.min(Math.max(Math.round(w.w), 1), GRID.columns);
  return {
    ...w,
    w: width,
    h: Math.min(Math.max(Math.round(w.h), 1), GRID.maxH),
    x: Math.min(Math.max(Math.round(w.x), 0), GRID.columns - width),
    y: Math.min(Math.max(Math.round(w.y), 0), GRID.maxY),
  };
}

/**
 * Moves w so it doesn't overlap, then floats every widget up into gaps. A move onto another widget swaps the
 * two: down or up, the other takes the moved one's place in the column; left or right, the other takes its column. A
 * widget still in the way is pushed down below, and then everything floats up as far as it can. A move that would push a
 * widget below row GRID.maxY, which validateDashboard refuses, doesn't fit: the widgets come back as they were, without
 * a new one, so a layout the editor shows is always one the server saves.
 */
export function placeWidget(widgets: readonly Widget[], w: Widget): Widget[] {
  const before = widgets.find((o) => o.id === w.id) ?? null;
  let moved = clampToGrid(w);
  const others = widgets.filter((o) => o.id !== w.id).map((o) => ({ ...o }));
  const hits = blocking(others, moved);
  if (before && hits.length) {
    const vertical = before.x === moved.x && before.w === moved.w && before.h === moved.h && before.y !== moved.y;
    const horizontal = before.y === moved.y && before.w === moved.w && before.h === moved.h && before.x !== moved.x;
    if (vertical) {
      const down = moved.y > before.y;
      // The neighbour in the direction of the move.
      const other = hits.reduce((a, b) => (down ? (b.y < a.y ? b : a) : b.y > a.y ? b : a));
      if (down) {
        other.y = before.y;
        moved = { ...moved, y: before.y + other.h };
      } else {
        moved = { ...moved, y: other.y };
        other.y = moved.y + moved.h;
      }
    } else if (horizontal) {
      for (const other of hits) {
        const x = Math.min(before.x, GRID.columns - other.w);
        if (!overlaps({ ...other, x }, moved)) other.x = x;
      }
    }
  }
  // Push down what is still in the way, nearest first, until nothing overlaps.
  const placed: Widget[] = [moved];
  for (const o of [...others].sort((a, b) => a.y - b.y || a.x - b.x)) {
    let next = o;
    for (let hit = blocking(placed, next); hit.length; hit = blocking(placed, next)) next = { ...next, y: Math.max(...hit.map((b) => b.y + b.h)) };
    placed.push(next);
  }
  // Float everything up into gaps, top first.
  const floated: Widget[] = [];
  for (const o of [...placed].sort((a, b) => a.y - b.y || a.x - b.x || (a.id < b.id ? -1 : 1))) {
    let y = o.y;
    while (y > 0 && !blocking(floated, { ...o, y: y - 1 }).length) y--;
    floated.push({ ...o, y });
  }
  if (floated.some((o) => o.y > GRID.maxY)) return widgets.map((o) => ({ ...o }));
  // The caller's order, with a new widget last.
  const ids = widgets.map((o) => o.id);
  if (!ids.includes(w.id)) ids.push(w.id);
  const order = new Map(ids.map((id, i) => [id, i]));
  return floated.sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0));
}

/** Each result column's role, from the catalog column its origin names: how a table widget and the SQL page
 *  render its values. null for a column without an origin, or whose catalog column has no role. */
export function widgetRoles(columns: readonly QueryColumn[]): (ColumnRole | null)[] {
  return columns.map((c) => {
    if (!c.origin) return null;
    const table = TABLE_BY_NAME.get(c.origin.table);
    if (!table) return null;
    const column = columnsOf(table).find((d) => d.name === c.origin?.column || d.renamedFrom?.includes(c.origin?.column ?? ""));
    return column?.role ?? null;
  });
}
