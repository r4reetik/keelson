// The catalog of Keelson's SQL data (src/shared/data/catalog.ts): every name can be typed unquoted on
// both databases and is kept across releases, nothing is named like a secret, every
// column says what it holds and where it comes from and declares the values it lists,
// keys and joins name real columns, docs/data.md joins on every part of a key,
// test/data-names.txt holds every name that shipped, shapes and hashes change exactly
// when a table's physical shape does, and the helpers' PostgreSQL definitions qualify
// every name, so they read the same whatever the search_path. The rules are functions,
// run on the catalog and on catalogs made to break each one, so a rule can't pass by
// checking nothing.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { DATA_DOC_EXAMPLES, dataDoc, joinHow, joinsSameRow } from "../scripts/data-doc.ts";
import { DOCS } from "../scripts/docs.ts";
import { FRAMEWORKS } from "../src/compliance/index.ts";
import { SOURCES } from "../src/core/sources.ts";
import { ALIBABA_SOURCES } from "../src/providers/alibaba/sources.ts";
import { AWS_SOURCES } from "../src/providers/aws/sources.ts";
import { GCP_SOURCES } from "../src/providers/gcp/sources.ts";
import { GITEA_SOURCES } from "../src/providers/gitea/sources.ts";
import { GITHUB_SOURCES } from "../src/providers/github/sources.ts";
import { GITLAB_SOURCES } from "../src/providers/gitlab/sources.ts";
import { WORKSPACE_SOURCES } from "../src/providers/googleworkspace/sources.ts";
import { INTERNET_SOURCES } from "../src/providers/internet/sources.ts";
import { VERCEL_SOURCES } from "../src/providers/vercel/sources.ts";
import {
  aliasesOf,
  type CatalogNames,
  catalogNames,
  columnsOf,
  fnv1a64,
  groupHash,
  JOINS,
  keyOf,
  NAMES,
  REMOVED,
  RENAMED_IN,
  RESERVED,
  shapeHash,
  shapeOf,
  standardColumns,
  suggestTable,
  suggestTableIn,
  TABLE_BY_NAME,
  TABLES,
} from "../src/shared/data/catalog.ts";
import { HELPERS } from "../src/shared/data/helpers.ts";
import { checkText, namedTables, staleNames, tokenize } from "../src/shared/data/sql-text.ts";
import { type ColumnDef, type LogicalType, PLATFORM_PREFIX, PROJECTOR_VERSIONS, type Shape, type TableDef, type TableGroup } from "../src/shared/data/types.ts";
import { PROVIDERS, type ProviderId } from "../src/shared/providers.ts";
import { caseSql, caseValue, HELPER_CASES, returnsOf } from "./helpers/helper-cases.ts";

const ROOT = join(import.meta.dirname, "..");

type Removed = Readonly<Record<string, { became: string | null; version: string }>>;

// ── The catalog's rules, as functions ─────────────────────────────────────────

const SNAKE = /^[a-z][a-z0-9]*(_[a-z0-9]+)*$/;
/** The notation of a column's source: ctl:, snap:, links:, cache:, code: or computed:, then what. */
const SOURCE = /^(ctl|snap|links|cache|code|computed):\s?\S/;
/** A description that is only a list of what the column holds ("a, b or c."): an enumerated column, which declares those values in order. */
const LISTED = /^((?:[a-z0-9][a-z0-9_.-]*, )*[a-z0-9][a-z0-9_.-]*) or ([a-z0-9][a-z0-9_.-]*)\.(?:\s|$)/;

function listedValues(description: string): string[] | null {
  const m = LISTED.exec(description);
  return m ? [...m[1].split(", "), m[2]] : null;
}

// A column named like a secret, as whole words. Five are refused anywhere in a name, plural or not. Three are also
// how the catalog names columns that count or find secrets (secret_scanning, secret_alerts, webhook_alerts, credential_word,
// leaked_credentials), so they are refused where a name would hold one: as its last word, or followed by a word for a
// value or for where it is.
const ANYWHERE = [["token"], ["password"], ["hash"], ["external", "id"], ["private", "key"]];
const HOLDS = ["secret", "webhook", "credential"];
const VALUE_WORDS = new Set(["id", "url", "uri", "value", "text", "key", "data", "body", "string", "header"]);

function secretLike(name: string): boolean {
  const words = name.toLowerCase().split("_");
  const word = (w: string, i: number, last: boolean) => words[i] === w || (last && (words[i] === `${w}s` || words[i] === `${w}es`));
  const at = (phrase: string[], i: number) => phrase.every((w, k) => word(w, i + k, k === phrase.length - 1));
  for (let i = 0; i < words.length; i++) {
    if (ANYWHERE.some((phrase) => at(phrase, i))) return true;
    if (HOLDS.includes(words[i]) && (i === words.length - 1 || VALUE_WORDS.has(words[i + 1]))) return true;
  }
  return false;
}

function nameProblems(what: string, name: string): string[] {
  const problems: string[] = [];
  if (!SNAKE.test(name)) problems.push(`${what} isn't snake_case`);
  if (name.length > 63) problems.push(`${what} is longer than PostgreSQL's 63 characters`);
  if (RESERVED.has(name)) problems.push(`${what} is a reserved word`);
  if (name.toLowerCase().startsWith("__kd_")) problems.push(`${what} starts with __kd_`);
  if (secretLike(name)) problems.push(`${what} is named like a secret`);
  return problems;
}

const twice = (names: readonly string[]) => [...new Set(names.filter((n, i) => names.indexOf(n) !== i))];

/** Everything the rules refuse in a catalog: one sentence per problem, none when all is well. */
function catalogProblems(tables: readonly TableDef[], removed: Removed = {}, renamedIn: Readonly<Record<string, string>> = {}): string[] {
  const problems: string[] = [];
  const add = (p: string) => problems.push(p);
  const names = catalogNames(tables, removed, renamedIn);
  const tableNames = [...tables.flatMap((t) => [t.name, ...(t.renamedFrom ?? [])]), ...Object.keys(removed).filter((k) => !k.includes("."))];
  for (const name of twice(tableNames)) add(`the table name ${name} is used twice`);

  for (const t of tables) {
    for (const name of [t.name, ...(t.renamedFrom ?? [])]) for (const p of nameProblems(`table ${name}`, name)) add(p);
    if (!t.description.trim()) add(`${t.name} has no description`);

    const only = t.platforms !== "all" && t.platforms.length === 1 ? t.platforms[0] : null;
    for (const [platform, prefix] of Object.entries(PLATFORM_PREFIX))
      if (t.name.startsWith(prefix) && platform !== only) add(`${t.name} starts with ${prefix} but isn't ${platform}'s alone`);
    if (only && !t.name.startsWith(PLATFORM_PREFIX[only])) add(`${t.name} is ${only}'s alone but doesn't start with ${PLATFORM_PREFIX[only]}`);

    if (t.filledBy) {
      if (t.platforms === "all") add(`${t.name} declares filledBy, but its platforms aren't a list`);
      else {
        const platforms = t.platforms;
        if (!t.filledBy.length) add(`${t.name}'s filledBy is empty`);
        for (const p of t.filledBy) if (!platforms.includes(p)) add(`${t.name}'s filledBy names ${p}, which isn't one of its platforms`);
        if (t.filledBy.length >= platforms.length) add(`${t.name}'s filledBy names as many platforms as its platforms do`);
      }
    }

    for (const c of t.columns)
      if (c.name === "account_id" || c.name === "entity_id" || (t.scope === "account" && c.name === "platform"))
        add(`${t.name} declares the standard column ${c.name} itself`);
    const columns = columnsOf(t);
    const has = new Map(columns.map((c) => [c.name, c]));
    if (has.has("account_id") !== (t.scope === "account"))
      add(`${t.name} has account_id ${t.scope === "account" ? "missing" : "though it isn't an account table"}`);
    if (has.has("entity_id") !== (t.scope !== "global")) add(`${t.name} has entity_id ${t.scope === "global" ? "though it is global" : "missing"}`);
    if (!t.key.length && t.name !== "entities" && t.name !== "accounts") add(`${t.name} has an empty key`);

    for (const name of twice(columns.map((c) => c.name))) add(`the column name ${t.name}.${name} is used twice`);
    for (const c of columns) {
      const at = `${t.name}.${c.name}`;
      for (const p of nameProblems(`column ${at}`, c.name)) add(p);
      if (!c.description.trim()) add(`${at} has no description`);
      if (!SOURCE.test(c.source)) add(`${at}'s source isn't in the notation of sources`);
      if (c.nullable && !/\bNULL\b/.test(c.description)) add(`${at} is nullable but its description doesn't say what NULL means`);
      if (c.nullMeans && !c.nullable) add(`${at} has nullMeans but isn't nullable`);
      if (c.values && (c.type !== "text" || !c.values.length || twice(c.values).length)) add(`${at}'s values aren't a list of distinct text values`);
      const listed = c.type === "text" ? listedValues(c.description) : null;
      if (listed && listed.join(", ") !== (c.values ?? []).join(", "))
        add(`${at}'s description lists ${listed.join(", ")}, but its values are ${c.values ? c.values.join(", ") : "missing"}`);
    }

    const key = keyOf(t);
    if (twice(key).length) add(`${t.name}'s key names a column twice`);
    for (const k of key) {
      const c = has.get(k);
      if (!c) add(`${t.name}'s key column ${k} doesn't exist`);
      else if (c.nullable) add(`${t.name}'s key column ${k} is nullable`);
    }
    for (const index of t.indexes) {
      if (!index.length || twice(index).length) add(`${t.name} has an index that is empty or names a column twice`);
      for (const k of index) if (!has.has(k)) add(`${t.name}'s index column ${k} doesn't exist`);
    }
    if (columns.length >= 200) add(`${t.name} has ${columns.length} columns, standard columns and stored copies included: at most 199`);

    for (const c of t.columns)
      for (const j of c.joins ?? []) {
        const at = `${t.name}.${c.name} joins ${j.table}.${j.column}`;
        const target = tables.find((x) => x.name === j.table);
        const to = target && columnsOf(target).find((x) => x.name === j.column);
        if (!target || !to) {
          add(`${at}, which doesn't exist`);
          continue;
        }
        if (to.type !== c.type) add(`${at}, a ${c.type} to a ${to.type}`);
        if (j.account === "same" && (t.scope !== "account" || target.scope !== "account")) add(`${at} on account_id too, but they aren't both account tables`);
        if (j.account !== "same" && j.account !== "none") {
          if (has.get(j.account)?.type !== "text") add(`${at} with the account in ${j.account}, which isn't a text column of ${t.name}`);
          if (target.scope !== "account") add(`${at} with the account in ${j.account}, but ${j.table} isn't an account table`);
        }
      }

    for (const old of t.renamedFrom ?? []) if (!Object.hasOwn(renamedIn, old)) add(`${t.name} was renamed from ${old}, which RENAMED_IN doesn't date`);
    for (const c of t.columns)
      for (const old of c.renamedFrom ?? [])
        if (!Object.hasOwn(renamedIn, `${t.name}.${old}`)) add(`${t.name}.${c.name} was renamed from ${old}, which RENAMED_IN doesn't date`);
  }

  const answered = new Set(tables.flatMap((t) => [...(t.renamedFrom ?? []), ...t.columns.flatMap((c) => (c.renamedFrom ?? []).map((o) => `${t.name}.${o}`))]));
  for (const [name, version] of Object.entries(renamedIn)) {
    if (!answered.has(name)) add(`RENAMED_IN dates ${name}, which nothing is renamed from`);
    if (!version.trim()) add(`RENAMED_IN gives ${name} no version`);
  }
  const exists = (name: string) => {
    const [table, column] = name.split(".");
    const t = names.byName.get(table);
    return !!t && (column === undefined || columnsOf(t).some((c) => c.name === column));
  };
  for (const [name, gone] of Object.entries(removed)) {
    if (!gone.version.trim()) add(`REMOVED gives ${name} no version`);
    if (name.includes(".") && exists(name)) add(`REMOVED lists ${name}, which the catalog still has`);
    if (gone.became !== null && !exists(gone.became)) add(`REMOVED says ${name} became ${gone.became}, which doesn't exist`);
  }
  return problems;
}

/** The names of test/data-names.txt that the catalog doesn't answer, and the catalog's names the file doesn't list. */
function shippedNames(listed: readonly string[], names: CatalogNames): { unknown: string[]; missing: string[] } {
  const resolves = (name: string) => {
    const [table, column] = name.split(".");
    if (Object.hasOwn(names.removed, table) || Object.hasOwn(names.removed, name)) return true;
    const t = names.byName.get(table);
    return !!t && columnsOf(t).some((c) => c.name === column);
  };
  const all = new Set(listed);
  return {
    unknown: listed.filter((n) => !resolves(n)),
    missing: names.tables.flatMap((t) => columnsOf(t).map((c) => `${t.name}.${c.name}`)).filter((n) => !all.has(n)),
  };
}

// ── A small catalog that keeps every rule, to break one rule at a time ─────────

const col = (name: string, extra: Partial<ColumnDef> = {}): ColumnDef => ({
  name,
  type: "text",
  nullable: false,
  description: `The ${name}.`,
  source: `computed: the ${name}`,
  ...extra,
});
const maybe = (name: string, type: LogicalType = "text", extra: Partial<ColumnDef> = {}): ColumnDef =>
  col(name, { type, nullable: true, description: `The ${name}. NULL: unknown.`, ...extra });

function sample(): TableDef[] {
  return [
    {
      name: "kinds",
      group: "reference",
      scope: "global",
      description: "Kinds.",
      columns: [col("kind"), maybe("label")],
      key: ["kind"],
      indexes: [],
      platforms: "all",
    },
    { name: "entity_notes", group: "core", scope: "entity", description: "Notes.", columns: [col("topic")], key: ["topic"], indexes: [], platforms: "all" },
    {
      name: "aws_boxes",
      group: "inventory",
      scope: "account",
      description: "Boxes.",
      columns: [
        col("box_key"),
        col("kind", { joins: [{ table: "kinds", column: "kind", account: "none" }] }),
        maybe("size", "integer"),
        maybe("parent_key", "text", { joins: [{ table: "aws_boxes", column: "box_key", account: "same" }] }),
        maybe("other_account_id"),
        maybe("other_box_key", "text", { joins: [{ table: "aws_boxes", column: "box_key", account: "other_account_id" }] }),
      ],
      key: ["box_key"],
      indexes: [["kind"]],
      platforms: ["aws"],
    },
  ];
}

/** The sample with one table changed. */
const withTable = (i: number, change: (t: TableDef) => Partial<TableDef>) => (tables: TableDef[]) =>
  tables.map((t, k) => (k === i ? { ...t, ...change(t) } : t));
/** The sample with a column added to one table. */
const withColumn = (i: number, c: ColumnDef) => withTable(i, (t) => ({ columns: [...t.columns, c] }));
/** The sample with one column of the account table changed. */
const withBoxColumn = (name: string, change: Partial<ColumnDef>) =>
  withTable(2, (t) => ({ columns: t.columns.map((c) => (c.name === name ? { ...c, ...change } : c)) }));

const BREAKS: { rule: string; change: (tables: TableDef[]) => TableDef[]; removed?: Removed; renamedIn?: Record<string, string>; expect: RegExp }[] = [
  { rule: "a table name that isn't snake_case", change: withTable(0, () => ({ name: "Kinds" })), expect: /table Kinds isn't snake_case/ },
  { rule: "a column name that isn't snake_case", change: withColumn(0, col("tag__x")), expect: /column kinds\.tag__x isn't snake_case/ },
  { rule: "a reserved word", change: withColumn(0, col("order")), expect: /column kinds\.order is a reserved word/ },
  { rule: "a name starting with __kd_", change: withTable(1, () => ({ name: "__kd_notes" })), expect: /table __kd_notes starts with __kd_/ },
  { rule: "a name over 63 characters", change: withColumn(0, col(`a${"_b".repeat(32)}`)), expect: /longer than PostgreSQL's 63 characters/ },
  { rule: "two tables of one name", change: withTable(1, () => ({ name: "kinds" })), expect: /the table name kinds is used twice/ },
  {
    rule: "a new table under an old name",
    change: withTable(0, () => ({ renamedFrom: ["entity_notes"] })),
    renamedIn: { entity_notes: "0.23" },
    expect: /entity_notes is used twice/,
  },
  {
    rule: "a table under a removed name",
    change: (t) => t,
    removed: { kinds: { became: null, version: "0.23" } },
    expect: /the table name kinds is used twice/,
  },
  { rule: "two columns of one name", change: withColumn(0, col("label")), expect: /kinds\.label is used twice/ },
  {
    rule: "one platform's table without its prefix",
    change: withTable(2, () => ({ name: "boxes" })),
    expect: /boxes is aws's alone but doesn't start with aws_/,
  },
  {
    rule: "a prefix on a table of several platforms",
    change: withTable(2, () => ({ platforms: ["aws", "gcp"] })),
    expect: /aws_boxes starts with aws_ but isn't aws's alone/,
  },
  {
    rule: "filledBy on a table of every platform",
    change: withTable(1, () => ({ filledBy: ["aws"] })),
    expect: /entity_notes declares filledBy, but its platforms aren't a list/,
  },
  {
    rule: "an empty filledBy",
    change: withTable(2, () => ({ name: "boxes", platforms: ["aws", "gcp"], filledBy: [] })),
    expect: /boxes's filledBy is empty/,
  },
  {
    rule: "filledBy naming a platform the table isn't for",
    change: withTable(2, () => ({ name: "boxes", platforms: ["aws", "gcp"], filledBy: ["alibaba"] })),
    expect: /boxes's filledBy names alibaba, which isn't one of its platforms/,
  },
  {
    rule: "filledBy naming every platform",
    change: withTable(2, () => ({ name: "boxes", platforms: ["aws", "gcp"], filledBy: ["aws", "gcp"] })),
    expect: /boxes's filledBy names as many platforms as its platforms do/,
  },
  { rule: "an account table declaring account_id", change: withColumn(2, col("account_id")), expect: /aws_boxes declares the standard column account_id/ },
  { rule: "an account table declaring platform", change: withColumn(2, col("platform")), expect: /aws_boxes declares the standard column platform/ },
  { rule: "a global table with entity_id", change: withColumn(0, { ...col("entity_id"), type: "integer" }), expect: /kinds has entity_id though it is global/ },
  {
    rule: "an entity table declaring entity_id",
    change: withColumn(1, { ...col("entity_id"), type: "integer" }),
    expect: /entity_notes declares the standard column entity_id/,
  },
  { rule: "an empty key", change: withTable(0, () => ({ key: [] })), expect: /kinds has an empty key/ },
  { rule: "a key column that doesn't exist", change: withTable(0, () => ({ key: ["nope"] })), expect: /kinds's key column nope doesn't exist/ },
  { rule: "a nullable key column", change: withTable(0, () => ({ key: ["label"] })), expect: /kinds's key column label is nullable/ },
  { rule: "an index column that doesn't exist", change: withTable(2, () => ({ indexes: [["nope"]] })), expect: /aws_boxes's index column nope doesn't exist/ },
  { rule: "an empty index", change: withTable(2, () => ({ indexes: [[]] })), expect: /an index that is empty/ },
  { rule: "a column named like a secret", change: withColumn(2, col("api_token")), expect: /aws_boxes\.api_token is named like a secret/ },
  { rule: "a table named like a secret", change: withTable(1, () => ({ name: "webhook" })), expect: /table webhook is named like a secret/ },
  { rule: "a column without a description", change: withBoxColumn("kind", { description: " " }), expect: /aws_boxes\.kind has no description/ },
  { rule: "a table without a description", change: withTable(1, () => ({ description: "" })), expect: /entity_notes has no description/ },
  { rule: "a source outside the notation", change: withBoxColumn("kind", { source: ".kind" }), expect: /aws_boxes\.kind's source isn't in the notation/ },
  {
    rule: "a nullable column that doesn't say what NULL means",
    change: withBoxColumn("size", { description: "The size." }),
    expect: /aws_boxes\.size is nullable but/,
  },
  {
    rule: "nullMeans on a column that is never NULL",
    change: withBoxColumn("kind", { nullMeans: "none" }),
    expect: /aws_boxes\.kind has nullMeans but isn't nullable/,
  },
  { rule: "values on a column that isn't text", change: withBoxColumn("size", { values: ["1", "2"] }), expect: /aws_boxes\.size's values/ },
  { rule: "the same value twice", change: withBoxColumn("kind", { values: ["a", "a"] }), expect: /aws_boxes\.kind's values/ },
  {
    rule: "a description that lists values the column doesn't declare",
    change: withBoxColumn("kind", { description: "small, large or huge." }),
    expect: /aws_boxes\.kind's description lists small, large, huge, but its values are missing/,
  },
  {
    rule: "values in another order than the description lists them",
    change: withBoxColumn("kind", { description: "small or large. Set by the box.", values: ["large", "small"] }),
    expect: /aws_boxes\.kind's description lists small, large, but its values are large, small/,
  },
  {
    rule: "a join to a table that doesn't exist",
    change: withBoxColumn("kind", { joins: [{ table: "sorts", column: "kind", account: "none" }] }),
    expect: /aws_boxes\.kind joins sorts\.kind, which doesn't exist/,
  },
  {
    rule: "a join to a column that doesn't exist",
    change: withBoxColumn("kind", { joins: [{ table: "kinds", column: "name", account: "none" }] }),
    expect: /joins kinds\.name, which doesn't exist/,
  },
  {
    rule: "a join between types",
    change: withBoxColumn("size", { joins: [{ table: "kinds", column: "kind", account: "none" }] }),
    expect: /aws_boxes\.size joins kinds\.kind, a integer to a text/,
  },
  {
    rule: "a join on account_id to a global table",
    change: withBoxColumn("kind", { joins: [{ table: "kinds", column: "kind", account: "same" }] }),
    expect: /on account_id too, but they aren't both account tables/,
  },
  {
    rule: "a join whose account column doesn't exist",
    change: withBoxColumn("other_box_key", { joins: [{ table: "aws_boxes", column: "box_key", account: "owner_account_id" }] }),
    expect: /the account in owner_account_id, which isn't a text column/,
  },
  {
    rule: "a join with an account column to a table that isn't an account table",
    change: withBoxColumn("kind", { joins: [{ table: "kinds", column: "kind", account: "other_account_id" }] }),
    expect: /but kinds isn't an account table/,
  },
  {
    rule: "a table of 200 columns",
    change: withTable(2, (t) => ({ columns: [...t.columns, ...Array.from({ length: 200 - 3 - t.columns.length }, (_, i) => maybe(`extra_${i}`))] })),
    expect: /aws_boxes has 200 columns/,
  },
  {
    rule: "a renamed table that RENAMED_IN doesn't date",
    change: withTable(0, () => ({ renamedFrom: ["sorts"] })),
    expect: /kinds was renamed from sorts, which RENAMED_IN/,
  },
  {
    rule: "a renamed column that RENAMED_IN doesn't date",
    change: withBoxColumn("size", { renamedFrom: ["bulk"] }),
    expect: /aws_boxes\.size was renamed from bulk/,
  },
  {
    rule: "a renamed column whose old name is taken",
    change: withBoxColumn("size", { renamedFrom: ["kind"] }),
    renamedIn: { "aws_boxes.kind": "0.23" },
    expect: /aws_boxes\.kind is used twice/,
  },
  {
    rule: "RENAMED_IN dating a name nothing has",
    change: (t) => t,
    renamedIn: { sorts: "0.23" },
    expect: /RENAMED_IN dates sorts, which nothing is renamed from/,
  },
  {
    rule: "a removed column the catalog still has",
    change: (t) => t,
    removed: { "aws_boxes.size": { became: null, version: "0.23" } },
    expect: /REMOVED lists aws_boxes\.size/,
  },
  {
    rule: "a removal that became nothing real",
    change: (t) => t,
    removed: { "aws_boxes.bulk": { became: "aws_boxes.volume", version: "0.23" } },
    expect: /became aws_boxes\.volume, which doesn't exist/,
  },
  { rule: "a removal without a version", change: (t) => t, removed: { sorts: { became: "kinds", version: "" } }, expect: /REMOVED gives sorts no version/ },
];

describe("the catalog's rules", () => {
  test("the sample catalog keeps every rule, so each break below is the only problem", () => {
    assert.deepEqual(catalogProblems(sample()), []);
  });

  for (const b of BREAKS)
    test(`catch ${b.rule}`, () => {
      const problems = catalogProblems(b.change(sample()), b.removed, b.renamedIn);
      assert.ok(
        problems.some((p) => b.expect.test(p)),
        `expected a problem matching ${b.expect}, got:\n${problems.join("\n")}`,
      );
    });

  test("names like a secret are refused as whole words, and the catalog's counts of secrets aren't", () => {
    for (const name of [
      "token",
      "api_token",
      "token_id",
      "tokens",
      "password",
      "password_sign_in",
      "content_hash",
      "hashes",
      "external_id",
      "external_ids",
      "private_key",
      "private_key_pem",
    ])
      assert.ok(secretLike(name), `${name} should be refused`);
    for (const name of ["secret", "client_secret", "secret_id", "secret_value", "webhook", "webhook_url", "slack_webhook", "credential", "credential_key"])
      assert.ok(secretLike(name), `${name} should be refused`);
    for (const name of [
      "secret_scanning",
      "secret_alerts",
      "webhook_alerts",
      "credential_word",
      "secrets",
      "leaked_credentials",
      "image_secrets",
      "hashed",
      "id",
      "key",
      "external",
      "private",
    ])
      assert.ok(!secretLike(name), `${name} should be accepted`);
  });
});

describe("the catalog", () => {
  test("breaks none of the rules", () => {
    assert.deepEqual(catalogProblems(TABLES, REMOVED, RENAMED_IN), []);
  });

  test("has a table in every group, and a projector version for each", () => {
    const groups = Object.keys(PROJECTOR_VERSIONS).sort();
    assert.deepEqual([...new Set(TABLES.map((t) => t.group))].sort(), groups);
  });

  test("marks exactly these columns as personal data", () => {
    const pii = TABLES.flatMap((t) =>
      columnsOf(t)
        .filter((c) => c.pii)
        .map((c) => `${t.name}.${c.name}`),
    ).sort();
    assert.deepEqual(
      pii,
      [
        "accounts.display_name",
        "accounts.name",
        "attack_paths.steps",
        "attack_paths.title",
        "attack_paths.why",
        "cloudflare_audit_events.actor",
        "cloudflare_audit_events.ip",
        "coverage.message",
        "finding_last_change.history_link",
        "finding_last_change.looked_up_name",
        "finding_last_change.person",
        "finding_last_change.session_name",
        "finding_last_change.summary",
        "finding_last_change.user_name",
        "findings.detail",
        "findings.evidence",
        "findings.link",
        "findings.note",
        "findings.owner",
        "findings.resource",
        "findings.title",
        "findings.triaged_by",
        "images.error",
        "known_addresses.note",
        "known_addresses.updated_by",
        "resolved_findings.owner",
        "resolved_findings.resource",
        "resolved_findings.title",
        "resolved_findings.triaged_by",
        "resource_identity_data.names",
        "resource_findings.resource_key",
        "resources.facts",
        "resources.link",
        "resources.name",
        "resources.resource_id",
        "resources.resource_key",
        "scans.error",
        "triage_events.changed_by",
        "triage_events.new_value",
        "triage_events.old_value",
        "workspace_users.email",
        "workspace_users.last_login_at",
      ].sort(),
    );
  });

  test("names only data sources its platforms have for coverage", () => {
    const registry: Record<ProviderId, Record<string, unknown>> = {
      cloudflare: SOURCES,
      vercel: VERCEL_SOURCES,
      aws: AWS_SOURCES,
      alibaba: ALIBABA_SOURCES,
      gcp: GCP_SOURCES,
      googleworkspace: WORKSPACE_SOURCES,
      github: GITHUB_SOURCES,
      gitlab: GITLAB_SOURCES,
      gitea: GITEA_SOURCES,
      internet: INTERNET_SOURCES,
    };
    for (const t of TABLES) {
      const platforms = t.platforms === "all" ? PROVIDERS : t.platforms;
      for (const key of t.coverage ?? [])
        assert.ok(
          platforms.some((p) => Object.hasOwn(registry[p], key)),
          `${t.name}'s coverage names ${key}, which none of its platforms reads`,
        );
    }
  });

  test("declares the joins between tables that queries rely on", () => {
    const declared = new Set(JOINS.map((j) => `${j.from}.${j.column} ${j.to.table}.${j.to.column} ${j.to.account}`));
    const expected = [
      "image_builders.builder_repository repositories.name builder_account_id",
      "workload_containers.image_key images.image_key image_account_id",
      "surface_lb_hosts.lb_key load_balancers.lb_key lb_account_id",
      "finding_targets.value dns_records.hostname none",
      "finding_targets.value surface_hostnames.hostname none",
      "workload_hosts.hostname dns_records.hostname none",
      "workload_hosts.hostname surface_hostnames.hostname none",
      "dns_records.target load_balancers.dns_name none",
      "dependency_vulnerabilities.cve image_vulnerabilities.cve none",
      "dependencies.ecosystem image_components.ecosystem none",
      "dependencies.name image_components.name none",
      "findings.check_id checks.check_id none",
      "findings.category categories.category none",
      "findings.severity sla_days.severity none",
      "checks.platform platforms.platform none",
      "findings.reported_by detectors.detector none",
      "checks.reported_by detectors.detector none",
      "control_checks.framework_id compliance_frameworks.framework_id none",
      "control_checks.control_id compliance_controls.control_id none",
      ...["finding_ranges", "resource_ranges", "address_ranges", "lb_ranges", "origin_ranges"].map((t) => `${t}.cidr known_addresses.cidr none`),
      "apis.resource_key resources.resource_key same",
      "api_domains.api_id apis.api_id same",
      "api_routes.api_id apis.api_id same",
      "surface_address_services.ip surface_addresses.ip same",
      "image_build_inputs.image_key images.image_key same",
      "image_build_inputs.input_digest images.digest none",
      "workload_target_groups.workload_key workloads.workload_key same",
      "workload_target_groups.target_group lb_targets.target_group same",
      "workloads.resource_key resources.resource_key same",
      "servers.resource_key resources.resource_key same",
      "server_addresses.ip public_addresses.ip same",
      "server_addresses.server_key servers.server_key same",
      "server_vulnerabilities.server_key servers.server_key same",
      "server_vulnerabilities.cve image_vulnerabilities.cve none",
      "server_vulnerabilities.cve dependency_vulnerabilities.cve none",
      "resource_identity_data.resource_key resources.resource_key same",
      "resource_guards.resource_key resources.resource_key same",
      "resource_guards.guard_key resources.resource_key same",
      "thing_reach.resource_key resources.resource_key same",
      "thing_reach.workload_key workloads.workload_key same",
      "thing_reach.hostname dns_records.hostname none",
      "thing_reach.ip public_addresses.ip same",
      "thing_reach.project_id vercel_projects.project_id same",
      "thing_reach.repository repositories.name same",
      "attack_paths.thing_key thing_reach.thing_key same",
      "attack_path_ways_in.thing_key attack_paths.thing_key same",
      "attack_path_ways_in.fingerprint findings.fingerprint none",
      ...["finding_last_change", "finding_sightings", "finding_sighting_addresses", "finding_detectors"].map(
        (t) => `${t}.fingerprint findings.fingerprint same`,
      ),
      "finding_detectors.detector detectors.detector none",
    ];
    for (const j of expected) assert.ok(declared.has(j), `missing join ${j}`);
  });

  test("JOINS is every column's joins, in catalog order", () => {
    const flat = TABLES.flatMap((t) => t.columns.flatMap((c) => (c.joins ?? []).map((to) => ({ from: t.name, column: c.name, to }))));
    assert.deepEqual(JOINS, flat);
    for (const t of TABLES) for (const c of standardColumns(t)) assert.equal(c.joins, undefined, `${t.name}.${c.name} is a standard column with joins`);
  });

  test("docs/data.md joins on every part of a key, and on every column that joins the same rows", () => {
    const how = (from: string, column: string, to: string) => {
      const j = JOINS.find((x) => x.from === from && x.column === column && `${x.to.table}.${x.to.column}` === to);
      assert.ok(j, `no join from ${from}.${column} to ${to}`);
      return joinHow(j);
    };
    assert.equal(how("findings", "check_id", "checks.check_id"), "a global table: nothing else");
    assert.equal(how("findings", "scan_id", "scans.scan_id"), "the same account: join `account_id` too");
    assert.equal(how("control_checks", "control_id", "compliance_controls.control_id"), "a global table: join `framework_id` too");
    for (const t of ["dependency_usages", "dependency_vulnerabilities", "dependency_vulnerability_aliases", "dependency_licenses"])
      assert.equal(how(t, "package_key", "dependencies.package_key"), "the same account: join `account_id` and `repository` too", t);
    assert.equal(
      how("dependency_vulnerability_aliases", "vuln_id", "dependency_vulnerabilities.vuln_id"),
      "the same account: join `account_id`, `repository` and `package_key` too",
    );
    assert.equal(how("origin_ranges", "name", "origins.name"), "the same account: join `account_id` and `origin_kind` too");
    assert.equal(how("dependencies", "name", "image_components.name"), "any account of the same entity: join `entity_id` and `ecosystem` too");
    assert.equal(how("image_components", "ecosystem", "dependencies.ecosystem"), "any account of the same entity: join `entity_id` and `name` too");
    assert.equal(
      how("dependencies", "repository", "findings.location"),
      "the same account: join `account_id` too, and `finding_resource` to `findings.resource`",
    );
    assert.equal(
      how("image_builders", "builder_repository", "repositories.name"),
      "the account in `builder_account_id`: join it to `repositories.account_id`, and `entity_id` too",
    );
    assert.equal(how("finding_targets", "value", "dns_records.hostname"), "any account of the same entity: join `entity_id` too");
    // Two joins to one table that reach different accounts name two rows, and neither names the other.
    assert.equal(how("image_build_inputs", "image_key", "images.image_key"), "the same account: join `account_id` too");
    assert.equal(how("image_build_inputs", "input_digest", "images.digest"), "any account of the same entity: join `entity_id` too");
    assert.equal(how("finding_ranges", "cidr", "known_addresses.cidr"), "the entity's entries (`entity_id`) and those for every entity (`entity_id IS NULL`)");
    // As a rule: a join that names a row by its key (in the same account, the account a column names, or a global table)
    // names the key's other parts this table has, and every join names the other columns this table joins the same table by.
    for (const j of JOINS) {
      const text = joinHow(j);
      const from = TABLE_BY_NAME.get(j.from);
      const target = TABLE_BY_NAME.get(j.to.table);
      assert.ok(from && target, `${j.from} or ${j.to.table} isn't a table`);
      const mine = new Set(columnsOf(from).map((c) => c.name));
      const names = (column: string) => assert.ok(text.includes(`\`${column}\``), `${j.from}.${j.column} to ${j.to.table}: "${text}" doesn't name ${column}`);
      if (j.to.account !== "none" || target.scope === "global")
        for (const k of keyOf(target)) if (k !== j.to.column && k !== "account_id" && k !== "entity_id" && mine.has(k)) names(k);
      for (const other of JOINS) if (joinsSameRow(j, other)) names(other.column);
      if (j.to.account === "same") names("account_id");
      else if (target.scope !== "global") names("entity_id");
    }
  });

  test("compliance_controls.control_id's examples are control IDs as stored, of the framework each names, and the frameworks share some", () => {
    const controls = TABLE_BY_NAME.get("compliance_controls");
    const column = controls && columnsOf(controls).find((c) => c.name === "control_id");
    assert.ok(column);
    const examples = [...column.description.matchAll(/"([^"]+)"(?: for (ISO\/IEC 27001|PCI DSS))?/g)];
    assert.ok(examples.length > 0, column.description);
    for (const [, id, standard] of examples) {
      const frameworks = standard ? [FRAMEWORKS[standard === "PCI DSS" ? "pci-dss" : "iso27001"]] : Object.values(FRAMEWORKS);
      assert.ok(
        frameworks.some((f) => f.controls.some((c) => c.id === id)),
        `"${id}" isn't a control ID of ${standard ?? "any framework"}`,
      );
    }
    const pci = new Set(FRAMEWORKS["pci-dss"].controls.map((c) => c.id));
    assert.ok(FRAMEWORKS.iso27001.controls.some((c) => pci.has(c.id)));
  });
});

// ── Names kept across releases ────────────────────────────────────────────────

describe("the data layer's code", () => {
  test("never compares a provider's name (AGENTS.md): what a provider is comes from PROVIDER_INFO", () => {
    const ids = PROVIDERS.join("|");
    const compares = new RegExp(`(===|!==)\\s*"(${ids})"|"(${ids})"\\s*(===|!==)|case "(${ids})":`);
    const files = ["src/data", "src/shared/data"].flatMap((dir) =>
      readdirSync(join(ROOT, dir), { recursive: true, encoding: "utf8" })
        .filter((f) => f.endsWith(".ts"))
        .map((f) => join(dir, f)),
    );
    files.push("src/store/saved.ts", "scripts/data-doc.ts");
    const found = files.flatMap((f) =>
      readFileSync(join(ROOT, f), "utf8")
        .split("\n")
        .flatMap((line, i) => (compares.test(line) ? [`${f}:${i + 1}: ${line.trim()}`] : [])),
    );
    assert.deepEqual(found, []);
  });
});

describe("names that shipped", () => {
  const lines = readFileSync(new URL("./data-names.txt", import.meta.url), "utf8").split("\n");
  const listed = lines.filter((l) => l !== "" && !l.startsWith("#"));

  test("test/data-names.txt lists table.column names, once each", () => {
    for (const l of listed) assert.match(l, /^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/, `"${l}" isn't table.column`);
    assert.deepEqual(twice(listed), [], "a name is listed twice");
  });

  test("every listed name is still answered, and every name the catalog has is listed", () => {
    const { unknown, missing } = shippedNames(listed, NAMES);
    assert.deepEqual(unknown, [], `the catalog no longer answers these, and REMOVED doesn't list them:\n${unknown.join("\n")}`);
    assert.deepEqual(missing, [], `add these lines to test/data-names.txt:\n${missing.join("\n")}`);
  });

  // A catalog of a later release, with a table and a column renamed and names removed.
  const later: TableDef[] = [
    {
      name: "orders",
      group: "core",
      scope: "account",
      description: "Orders.",
      columns: [col("order_key"), maybe("region", "text", { renamedFrom: ["location"] }), maybe("total", "real")],
      key: ["order_key"],
      indexes: [],
      platforms: "all",
      renamedFrom: ["purchases"],
    },
  ];
  const removed: Removed = { refunds: { became: null, version: "0.23" }, "orders.coupon": { became: null, version: "0.23" } };
  const renamedIn = { purchases: "0.24", "orders.location": "0.24" };

  test("a renamed table and column, and removed names, keep the names that shipped answered", () => {
    assert.deepEqual(catalogProblems(later, removed, renamedIn), []);
    const names = catalogNames(later, removed, renamedIn);
    const standard = ["orders.account_id", "orders.entity_id", "orders.platform"];
    const shipped = [
      ...standard,
      "purchases.order_key",
      "purchases.location",
      "orders.location",
      "orders.region",
      "orders.order_key",
      "refunds.amount",
      "orders.coupon",
    ];
    assert.deepEqual(shippedNames([...shipped, "orders.total", "orders.ghost", "nowhere.x"], names), { unknown: ["orders.ghost", "nowhere.x"], missing: [] });
    assert.deepEqual(shippedNames(shipped, names).missing, ["orders.total"]);
  });

  test("columnsOf keeps a renamed column's old name as a stored copy, and catalogNames answers old names", () => {
    const [orders] = later;
    assert.deepEqual(
      columnsOf(orders).map((c) => c.name),
      ["account_id", "entity_id", "platform", "order_key", "region", "total", "location"],
    );
    const copy = columnsOf(orders).find((c) => c.name === "location");
    assert.equal(copy?.description, "Renamed to region. The region. NULL: unknown.");
    assert.equal(copy?.renamedFrom, undefined);
    assert.equal(copy?.type, "text");
    const names = catalogNames(later, removed, renamedIn);
    assert.equal(names.byName.get("purchases"), orders);
    assert.equal(names.byName.get("orders"), orders);
    assert.deepEqual(names.aliases, { tables: { purchases: "orders" }, columns: { orders: { location: "region" } }, removed: ["refunds", "orders.coupon"] });
    assert.equal(suggestTableIn("purchase", names), "purchases");
  });

  test("TABLE_BY_NAME and aliasesOf answer the catalog's names, and aliasesOf's answer is a copy", () => {
    for (const t of TABLES) assert.equal(TABLE_BY_NAME.get(t.name), t);
    const aliases = aliasesOf();
    assert.equal(Object.keys(aliases.tables).length + TABLES.length, TABLE_BY_NAME.size);
    aliases.tables.made_up = "findings";
    (aliases.removed as string[]).push("made_up");
    assert.equal(aliasesOf().tables.made_up, undefined);
    assert.ok(!aliasesOf().removed.includes("made_up"));
  });

  test("suggestTable offers the nearest name within two edits", () => {
    assert.equal(suggestTable("finding"), "findings");
    assert.equal(suggestTable("FINDING"), "findings");
    assert.equal(suggestTable("imgaes"), "images");
    assert.equal(suggestTable("dns_record"), "dns_records");
    assert.equal(suggestTable("scan"), "scans");
    assert.equal(suggestTable("nothing_like_it"), null);
    assert.equal(suggestTable(""), null);
  });
});

// ── Names on SQLite ───────────────────────────────────────────────────────────

// SQLite's keywords (https://sqlite.org/lang_keywords.html). Those it refuses where a catalog name goes must be in
// RESERVED; the others work unquoted, which the next test shows for every name the catalog has.
const SQLITE_KEYWORDS = `abort action add after all alter always analyze and as asc attach autoincrement before begin between by cascade case
cast check collate column commit conflict constraint create cross current current_date current_time current_timestamp database default deferrable
deferred delete desc detach distinct do drop each else end escape except exclude exclusive exists explain fail filter first following for foreign
from full generated glob group groups having if ignore immediate in index indexed initially inner insert instead intersect into is isnull join key
last left like limit match materialized natural no not nothing notnull null nulls of offset on or order others outer over partition plan pragma
preceding primary query raise range recursive references regexp reindex release rename replace restrict returning right rollback row rows
savepoint select set table temp temporary then ties to transaction trigger unbounded union unique update using vacuum values view virtual when
where window with without`.split(/\s+/);

/** The statements a catalog name appears in: as a column, then as a table. */
const PLACES = (name: string) => [
  `CREATE TABLE t (x INTEGER, ${name} INTEGER)`,
  `SELECT ${name} FROM t`,
  `SELECT t.${name} FROM t`,
  `SELECT x FROM t WHERE ${name} = 1`,
  `SELECT x FROM t WHERE ${name} IS NULL AND x = 1`,
  `SELECT ${name}, count(*) FROM t GROUP BY ${name} ORDER BY ${name}`,
  `SELECT x FROM t ORDER BY ${name} DESC`,
  `SELECT a.${name} FROM t a JOIN t b ON a.${name} = b.${name}`,
  `SELECT x FROM t WHERE x = 1 AND ${name} > 0`,
  `SELECT max(${name}) FROM t`,
  `CREATE TABLE ${name} (y INTEGER)`,
  `SELECT y FROM ${name}`,
  `SELECT ${name}.y FROM ${name}`,
  `SELECT a.y FROM ${name} a JOIN t ON a.y = t.x`,
  `SELECT y FROM t JOIN ${name} ON ${name}.y = t.x`,
];

const SQLITE_TYPE: Record<LogicalType, string> = {
  text: "TEXT",
  integer: "INTEGER",
  real: "REAL",
  boolean: "INTEGER",
  timestamp: "TEXT",
  date: "TEXT",
  json: "TEXT",
  cidr: "TEXT",
  inet: "TEXT",
};

/** An empty database with every catalog table, named and with columns as the catalog says, unquoted. */
function catalogDatabase(): DatabaseSync {
  const db = new DatabaseSync(":memory:");
  for (const t of TABLES) {
    const columns = columnsOf(t).map((c) => `${c.name} ${SQLITE_TYPE[c.type]}${c.nullable ? "" : " NOT NULL"}`);
    db.exec(`CREATE TABLE ${t.name} (${columns.join(", ")}, PRIMARY KEY (${keyOf(t).join(", ")}))${t.narrow ? " WITHOUT ROWID" : ""}`);
    for (const [i, index] of t.indexes.entries()) db.exec(`CREATE INDEX ${t.name}_${i} ON ${t.name} (${index.join(", ")})`);
  }
  return db;
}

describe("names on SQLite", () => {
  test("every SQLite keyword refused where a catalog name goes is in RESERVED", () => {
    assert.equal(SQLITE_KEYWORDS.length, 147);
    const refused: string[] = [];
    for (const word of SQLITE_KEYWORDS) {
      const db = new DatabaseSync(":memory:");
      try {
        for (const sql of PLACES(word))
          try {
            db.prepare(sql).all();
          } catch {
            refused.push(word);
            break;
          }
      } finally {
        db.close();
      }
    }
    assert.ok(refused.length > 50, "SQLite refused too few keywords for the probe to be working");
    assert.deepEqual(
      refused.filter((w) => !RESERVED.has(w)),
      [],
      "add these to SQLITE_RESERVED in src/shared/data/catalog.ts",
    );
    // A keyword SQLite accepts as a name still works in every place, so the probe can tell the two apart.
    const db = new DatabaseSync(":memory:");
    for (const sql of PLACES("action")) db.prepare(sql).all();
    db.close();
  });

  test("every table and column works unquoted, in every place a query names it", () => {
    const db = catalogDatabase();
    try {
      for (const t of TABLES) {
        db.prepare(`WITH ${t.name} AS (SELECT * FROM main.${t.name}) SELECT count(*) FROM ${t.name} AS ${t.name}`).all();
        for (const { name } of columnsOf(t)) {
          db.prepare(
            `SELECT ${name}, t.${name} AS ${name}, count(${name}) FROM ${t.name} t WHERE ${name} IS NOT NULL AND ${name} = ${name} OR t.${name} IN (SELECT ${name} FROM ${t.name}) GROUP BY ${name} HAVING count(*) > 0 ORDER BY ${name} DESC, t.${name}`,
          ).all();
          db.prepare(`SELECT a.${name} FROM ${t.name} a JOIN ${t.name} b ON a.${name} = b.${name}`).all();
          db.prepare(`SELECT ${name} FROM ${t.name} a LEFT JOIN ${t.name} b USING (${name})`).all();
        }
      }
    } finally {
      db.close();
    }
  });

  test("docs/data.md's sentence on personal data speaks to every table with a column marked as personal data", () => {
    // What the sentence says for each table's personal data. A new table with such a column fails here until the
    // sentence names it: the findings' resource and detail were once left out.
    const SAID: Record<string, string> = {
      findings: "what a finding is about, its title, detail, evidence and console link",
      resolved_findings: "resolved findings' resources and titles",
      resource_findings: "the key of the findings that name it",
      finding_last_change: "who last changed a resource",
      triage_events: "triage owners, notes and who changed them",
      known_addresses: "who edited known addresses and their notes",
      accounts: "accounts' names where a platform names an account after a person",
      scans: "the refusals a scan or a source records",
      coverage: "the refusals a scan or a source records",
      images: "why an image couldn't be read",
      resources: "where a resource row is a user, its ID, name, key, facts and console link",
      resource_identity_data: "the database users an identity reaches",
      workspace_users: "Google Workspace users' emails and sign-ins",
      cloudflare_audit_events: "Cloudflare audit log actors and their addresses",
      attack_paths: "the attack paths that name them",
    };
    const sentence = dataDoc()
      .split("\n")
      .find((l) => l.startsWith("Columns marked **Personal data**"));
    assert.ok(sentence, "docs/data.md has the sentence on personal data");
    for (const t of TABLES) {
      if (!columnsOf(t).some((c) => c.pii)) continue;
      assert.ok(SAID[t.name], `${t.name} has personal data the sentence isn't checked for: add it to the sentence and here`);
      assert.ok(sentence.includes(SAID[t.name]), `the sentence on personal data doesn't say "${SAID[t.name]}" (${t.name})`);
    }
  });

  test("docs/data.md's examples pass the text checks and name only catalog tables, columns and helpers", () => {
    const db = catalogDatabase();
    const takes = [() => null, (_a: unknown) => null, (_a: unknown, _b: unknown) => null, (_a: unknown, _b: unknown, _c: unknown) => null];
    try {
      for (const name of new Set(HELPERS.map((h) => h.name))) {
        const counts = new Set(HELPERS.filter((h) => h.name === name).map((h) => h.args.length));
        assert.equal(counts.size, 1, `${name}'s entries take different numbers of arguments, which SQLite can't register as one function`);
        db.function(name, { deterministic: true }, takes[[...counts][0]]);
      }
      assert.ok(DATA_DOC_EXAMPLES.length >= 3);
      for (const e of DATA_DOC_EXAMPLES) {
        for (const backend of ["sqlite", "postgres"] as const) assert.equal(checkText(e.sql, { backend, plan: false }).ok, true, `${e.title} on ${backend}`);
        assert.deepEqual(staleNames(e.sql), [], e.title);
        assert.ok(namedTables(e.sql).length > 0, e.title);
        // Booleans are bound as SQLite stores them.
        const params = Object.fromEntries(Object.entries(e.params).map(([k, v]) => [k, typeof v === "boolean" ? Number(v) : v]));
        assert.deepEqual(db.prepare(e.sql).all(params), [], e.title);
      }
    } finally {
      db.close();
    }
  });
});

// ── Shapes and hashes ─────────────────────────────────────────────────────────

describe("shapes and hashes", () => {
  /** FNV-1a 64 over bytes, written out separately so fnv1a64's reading of text as UTF-8 is checked. */
  const reference = (bytes: number[]) => {
    let h = 0xcbf29ce484222325n;
    for (const b of bytes) h = BigInt.asUintN(64, (h ^ BigInt(b)) * 0x100000001b3n);
    return h.toString(16).padStart(16, "0");
  };

  test("fnv1a64 is FNV-1a 64 of the text's UTF-8 bytes", () => {
    assert.equal(fnv1a64(""), "cbf29ce484222325");
    assert.equal(fnv1a64("a"), "af63dc4c8601ec8c");
    assert.equal(fnv1a64("foobar"), "85944171f73967e8");
    assert.equal(fnv1a64("é"), reference([0xc3, 0xa9]));
    assert.equal(fnv1a64("😀"), reference([0xf0, 0x9f, 0x98, 0x80]));
    assert.match(fnv1a64("x"), /^[0-9a-f]{16}$/);
  });

  test("shapeOf is the Shape in src/shared/data/types.ts, keys in order, with the standard columns and the standard key column first", () => {
    for (const t of TABLES) {
      const shape = JSON.parse(shapeOf(t)) as Shape;
      assert.deepEqual(Object.keys(shape), ["name", "scope", "alsoGlobal", "columns", "key", "indexes", "narrow"]);
      assert.equal(shape.name, t.name);
      assert.equal(shape.scope, t.scope);
      assert.equal(shape.alsoGlobal, !!t.alsoGlobal);
      assert.equal(shape.narrow, !!t.narrow);
      assert.deepEqual(
        shape.columns,
        columnsOf(t).map((c) => ({ name: c.name, type: c.type, nullable: c.nullable })),
      );
      for (const c of shape.columns) assert.deepEqual(Object.keys(c), ["name", "type", "nullable"]);
      assert.deepEqual(shape.key, keyOf(t));
      assert.deepEqual(shape.indexes, t.indexes);
      assert.equal(shapeHash(t), fnv1a64(shapeOf(t)));
    }
    const account = TABLES.find((t) => t.name === "findings");
    const entity = TABLES.find((t) => t.name === "entity_domains");
    const shared = TABLES.find((t) => t.name === "known_addresses");
    const global = TABLES.find((t) => t.name === "checks");
    assert.ok(account && entity && shared && global);
    assert.deepEqual(
      columnsOf(account)
        .slice(0, 3)
        .map((c) => c.name),
      ["account_id", "entity_id", "platform"],
    );
    assert.deepEqual(keyOf(account), ["account_id", "fingerprint"]);
    assert.equal(columnsOf(entity)[0].name, "entity_id");
    assert.equal(keyOf(entity)[0], "entity_id");
    assert.equal(columnsOf(shared)[0].nullable, true);
    assert.ok(!keyOf(shared).includes("entity_id"));
    assert.ok(!columnsOf(global).some((c) => c.name === "entity_id" || c.name === "account_id"));
    assert.deepEqual(keyOf(global), global.key);
  });

  test("a table's hash changes with its physical shape and with nothing else", () => {
    const t = TABLES.find((x) => x.name === "findings");
    assert.ok(t);
    const first = t.columns[0];
    const same: TableDef[] = [
      { ...t, description: `${t.description} More.` },
      { ...t, columns: t.columns.map((c) => ({ ...c, description: `${c.description} More.`, source: "computed: elsewhere" })) },
      { ...t, coverage: ["somewhere"], platforms: ["aws"], group: "network", history: true },
      { ...t, columns: t.columns.map((c, i) => (i === 0 ? { ...c, joins: [], pii: true as const, values: ["x"], nullMeans: "none" as const } : c)) },
    ];
    for (const copy of same) assert.equal(shapeHash(copy), shapeHash(t));
    const different: TableDef[] = [
      { ...t, name: "findings_2" },
      { ...t, columns: [{ ...first, type: first.type === "text" ? "integer" : "text" }, ...t.columns.slice(1)] },
      { ...t, columns: [{ ...first, nullable: !first.nullable }, ...t.columns.slice(1)] },
      { ...t, columns: [{ ...first, name: `${first.name}_2` }, ...t.columns.slice(1)] },
      { ...t, columns: [...t.columns.slice(1), first] },
      { ...t, columns: [...t.columns, maybe("added")] },
      { ...t, columns: [{ ...first, renamedFrom: ["older"] }, ...t.columns.slice(1)] },
      { ...t, key: [...t.key, "check_id"] },
      { ...t, indexes: [...t.indexes, ["title"]] },
      { ...t, narrow: true },
      { ...t, scope: "entity" },
    ];
    const hashes = different.map(shapeHash);
    for (const [i, h] of hashes.entries()) assert.notEqual(h, shapeHash(t), `change ${i} kept the hash`);
    assert.equal(new Set(hashes).size, hashes.length);
  });

  test("a group's hash is FNV-1a 64 of its tables' shape hashes and its projector version", () => {
    const groups = Object.keys(PROJECTOR_VERSIONS) as TableGroup[];
    for (const g of groups) {
      const hashes = TABLES.filter((t) => t.group === g).map(shapeHash);
      assert.equal(groupHash(g), fnv1a64([...hashes, String(PROJECTOR_VERSIONS[g])].join("\n")));
    }
    assert.equal(new Set(groups.map(groupHash)).size, groups.length);
  });
});

// ── The helpers ───────────────────────────────────────────────────────────────

const PG_TYPE: Record<LogicalType, string> = {
  text: "text",
  integer: "int8",
  real: "float8",
  boolean: "bool",
  timestamp: "timestamptz",
  date: "date",
  json: "jsonb",
  cidr: "cidr",
  inet: "inet",
};

/** Words a PostgreSQL body may follow with "(" without pg_catalog.: SQL's own syntax, and the alias e(v). */
const NOT_CALLS = new Set(["cast", "exists", "operator", "and", "or", "not", "in", "when", "then", "else", "return", "if", "select", "values", "e"]);

/** What in a helper's PostgreSQL body isn't qualified, or would read differently with another search_path. */
function bodyProblems(body: string): string[] {
  const problems: string[] = [];
  const tokens = tokenize(body).filter((t) => t.kind !== "space" && t.kind !== "comment");
  let depth = 0;
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    const previous = tokens[k - 1];
    const next = tokens[k + 1];
    const word = t.kind === "word" ? t.text.toLowerCase() : null;
    if (depth > 0) {
      // Inside OPERATOR(pg_catalog.…): the qualified operator itself.
      if (t.text === ")") depth--;
      continue;
    }
    if (word === "operator") {
      if (next?.text !== "(" || tokens[k + 2]?.text.toLowerCase() !== "pg_catalog" || tokens[k + 3]?.text !== ".")
        problems.push(`an operator not in pg_catalog at ${t.start}`);
      depth = 1;
      k++;
      continue;
    }
    if (word && next?.text === "(" && previous?.text !== "." && !NOT_CALLS.has(word)) problems.push(`${t.text}( isn't qualified with pg_catalog.`);
    if (word === "as" && next?.text.toLowerCase() !== "pg_catalog" && next?.text !== "e") problems.push(`AS ${next?.text} isn't a pg_catalog type`);
    if (t.kind === "op" && ![",", ".", "(", ")"].includes(t.text) && !(t.text === ":" && next?.text === "=") && !(t.text === "=" && previous?.text === ":"))
      problems.push(`the operator ${t.text} isn't written OPERATOR(pg_catalog.${t.text})`);
  }
  return problems;
}

describe("the helpers", () => {
  test("each entry is one PostgreSQL function in the helpers schema, with its own signature", () => {
    const signatures = HELPERS.map((h) => `${h.name}(${h.args.map((a) => PG_TYPE[a.type]).join(",")})`);
    assert.deepEqual(twice(signatures), []);
    for (const name of new Set(HELPERS.map((h) => h.name))) {
      const entries = HELPERS.filter((h) => h.name === name);
      assert.equal(new Set(entries.map((h) => h.returns)).size, 1, `${name}'s entries return different types`);
    }
    for (const h of HELPERS) {
      assert.match(h.name, SNAKE);
      assert.ok(!RESERVED.has(h.name), h.name);
      assert.ok(h.description.trim(), `${h.name} has no description`);
      const head = `CREATE OR REPLACE FUNCTION keelson.${h.name}(${h.args.map((a) => `pg_catalog.${PG_TYPE[a.type]}`).join(", ")}) RETURNS pg_catalog.${PG_TYPE[h.returns]}\n`;
      assert.ok(h.postgres.startsWith(head), `${h.name}'s definition starts with something other than\n${head}`);
    }
  });

  test("definitions are IMMUTABLE, STABLE only where they read the date, parallel safe, with no SET clause or SECURITY DEFINER", () => {
    for (const h of HELPERS) {
      const volatility = h.name === "utc_today" || h.name === "days_ago" ? "STABLE" : "IMMUTABLE";
      const head = h.postgres.slice(0, h.postgres.indexOf("AS $$"));
      assert.match(head, new RegExp(`\\nLANGUAGE (sql|plpgsql) ${volatility} PARALLEL SAFE\\n$`), h.name);
      assert.doesNotMatch(head, /\bSET\b|SECURITY|STRICT|LEAKPROOF/i, h.name);
      assert.ok(h.postgres.endsWith("$$"), h.name);
      assert.equal(h.postgres.split("$$").length, 3, `${h.name}'s body contains $$`);
    }
  });

  test("bodies qualify every function, type and operator with pg_catalog", () => {
    for (const h of HELPERS) {
      const body = h.postgres.slice(h.postgres.indexOf("AS $$") + 5, -2);
      assert.deepEqual(bodyProblems(body), [], h.name);
      if (/^LANGUAGE plpgsql/m.test(h.postgres)) {
        const declared = body
          .slice(body.indexOf("DECLARE") + 7, body.indexOf("BEGIN"))
          .trim()
          .split("\n");
        for (const line of declared) assert.match(line.trim(), /^[a-z_]+ pg_catalog\.[a-z0-9_]+( := .+)?;$/, `${h.name}: ${line}`);
      }
    }
    // The check catches what it is for.
    assert.deepEqual(bodyProblems("SELECT lower($1) = 'x'"), [
      "lower( isn't qualified with pg_catalog.",
      "the operator = isn't written OPERATOR(pg_catalog.=)",
    ]);
    assert.deepEqual(bodyProblems("SELECT CAST($1 AS date) OPERATOR(public.=) $2"), ["AS date isn't a pg_catalog type", "an operator not in pg_catalog at 24"]);
  });

  test("the cases cover every entry, and every case fits a helper", () => {
    const fits = (given: LogicalType, wanted: LogicalType) => given === wanted || (given === "cidr" && wanted === "inet");
    const covered = new Set<number>();
    for (const c of HELPER_CASES) {
      const entries = HELPERS.map((h, i) => ({ h, i })).filter(({ h }) => h.name === c.helper && h.args.length === c.args.length);
      const match = entries.find(({ h }) => h.args.every((a, k) => fits(c.args[k].type, a.type)));
      assert.ok(match, `no entry of ${c.helper} takes ${c.args.map((a) => a.type).join(", ")}`);
      covered.add(match.i);
      const returns = returnsOf(c);
      if (c.expected !== null) {
        if (returns === "boolean") assert.equal(typeof c.expected, "boolean", `${c.helper}: ${c.expected}`);
        if (returns === "integer") assert.ok(Number.isInteger(c.expected), `${c.helper}: ${c.expected}`);
        if (returns === "date") assert.match(String(c.expected), /^\d{4}-\d{2}-\d{2}$/, c.helper);
      }
      if (c.clock !== undefined) assert.ok(c.helper === "utc_today" || c.helper === "days_ago", `${c.helper} doesn't read the clock`);
      if (c.helper === "utc_today") assert.ok(c.clock, "utc_today needs a clock");
      for (const backend of ["sqlite", "postgres"] as const) {
        const sql = caseSql(c, backend);
        assert.deepEqual(checkText(sql, { backend, plan: false }), { ok: true, params: [], statementEnd: sql.length }, sql);
      }
    }
    assert.deepEqual(
      HELPERS.filter((_, i) => !covered.has(i)).map((h) => `${h.name}(${h.args.map((a) => a.type).join(", ")})`),
      [],
      "entries without a case",
    );
  });

  test("caseSql writes values as each backend stores them, and caseValue reads answers back", () => {
    const c = HELPER_CASES.find((x) => x.helper === "range_contains" && x.args[0].type === "cidr");
    assert.ok(c);
    assert.equal(caseSql(c, "sqlite"), "SELECT range_contains('10.0.0.0/8', '10.1.2.3') AS answer");
    assert.equal(caseSql(c, "postgres"), "SELECT range_contains(CAST('10.0.0.0/8' AS cidr), CAST('10.1.2.3' AS inet)) AS answer");
    const quote = {
      helper: "has_item",
      args: [
        { type: "text" as const, value: "it's" },
        { type: "text" as const, value: null },
      ],
      expected: null,
    };
    assert.equal(caseSql(quote, "sqlite"), "SELECT has_item('it''s', NULL) AS answer");
    assert.equal(caseValue(1, "boolean"), true);
    assert.equal(caseValue(0, "boolean"), false);
    assert.equal(caseValue(1n, "boolean"), true);
    assert.equal(caseValue(5n, "integer"), 5);
    assert.equal(caseValue("2026-03-04", "date"), "2026-03-04");
    assert.equal(caseValue(null, "integer"), null);
    assert.equal(caseValue(undefined, "boolean"), null);
  });
});

test("docs/data.md is current (run npm run docs)", () => {
  assert.equal(DOCS["docs/data.md"], dataDoc);
  assert.equal(readFileSync(new URL("../docs/data.md", import.meta.url), "utf8"), dataDoc());
});
