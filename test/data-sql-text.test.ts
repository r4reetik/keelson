// Reading SQL as text (src/shared/data/sql-text.ts): the tokenizer reads every kind of token as SQLite does,
// checkText refuses in its numbered order with each MSG sentence and the position of the first
// character at fault (UTF-16 offsets, so a character outside the Basic Multilingual Plane
// counts two), parameters are found and made positional with every offset mapped back,
// and saved SQL that uses renamed or removed names is told so. Nothing here throws, on any
// text.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { type CatalogNames, catalogNames, columnsOf, TABLES } from "../src/shared/data/catalog.ts";
import { MSG } from "../src/shared/data/messages.ts";
import {
  checkText,
  firstWords,
  namedTables,
  namedTablesIn,
  paramNames,
  RESERVED_PREFIX,
  staleNames,
  staleNamesIn,
  type TextCheck,
  type Token,
  tokenize,
  toPositional,
} from "../src/shared/data/sql-text.ts";
import type { ColumnDef, DataBackend, TableDef } from "../src/shared/data/types.ts";

const BACKENDS: readonly DataBackend[] = ["sqlite", "postgres"];
const refused = (message: string, position: number | null): TextCheck => ({ ok: false, message, position });

/** Characters the tokenizer treats specially. */
const PARTS = ["a", "Z", "_", "$", "0", "9", ".", "'", '"', "`", "[", "]", "-", "/", "*", "\n", "\r", " ", "\t", ":", "?", "@", "#", ";", "(", ")"];
PARTS.push("x", "e", "E", "😀", "é", "\0", "<", ">", "=", "!", "|", "~", "SELECT ", "__kd_", "$$", "--", "/*", "*/", ":a", "::", "''");

/** Texts pseudo-random but the same on every run (mulberry32), each of up to 23 parts. */
function texts(count: number, seed: number, parts: readonly string[] = PARTS): string[] {
  let state = seed;
  const random = () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return Array.from({ length: count }, () => Array.from({ length: Math.floor(random() * 24) }, () => parts[Math.floor(random() * parts.length)]).join(""));
}

describe("tokenize", () => {
  const ONE: [string, Token["kind"]][] = [
    ["SELECT", "word"],
    ["a1", "word"],
    ["a$b", "word"],
    ["_x", "word"],
    ["é_x", "word"],
    ["😀", "word"],
    ['"x""y"', "quoted"],
    ['""', "quoted"],
    ["`d``e`", "quoted"],
    ["[b c]", "quoted"],
    ["[]", "quoted"],
    ["'it''s'", "string"],
    ["''", "string"],
    ["x'0A'", "string"],
    ["X'0a'", "string"],
    ["1", "number"],
    ["1.", "number"],
    [".5", "number"],
    ["1.5e3", "number"],
    ["1.5E-3", "number"],
    ["0x1F", "number"],
    ["1_000", "number"],
    ["12abc", "number"],
    ["?", "param"],
    ["?3", "param"],
    [":name", "param"],
    [":1", "param"],
    ["@at", "param"],
    ["#h", "param"],
    ["$d", "param"],
    ["$", "param"],
    ["::", "op"],
    ["->>", "op"],
    ["->", "op"],
    ["||", "op"],
    ["<=", "op"],
    [">=", "op"],
    ["<>", "op"],
    ["<<", "op"],
    [">>", "op"],
    ["==", "op"],
    ["!=", "op"],
    [":", "op"],
    ["@", "op"],
    ["#", "op"],
    ["(", "op"],
    ["*", "op"],
    ["~", "op"],
    [";", "semicolon"],
    ["-- line", "comment"],
    ["/* block */", "comment"],
    ["/**/", "comment"],
    [" \t\n\f\r", "space"],
  ];

  test("reads each kind of token, whole", () => {
    for (const [text, kind] of ONE) assert.deepEqual(tokenize(text), [{ kind, text, start: 0, end: text.length }], text);
  });

  test("gives each token's offsets in the text", () => {
    assert.deepEqual(
      tokenize("SELECT a FROM t -- c\nWHERE b = 'x'").map((t) => [t.kind, t.text, t.start, t.end]),
      [
        ["word", "SELECT", 0, 6],
        ["space", " ", 6, 7],
        ["word", "a", 7, 8],
        ["space", " ", 8, 9],
        ["word", "FROM", 9, 13],
        ["space", " ", 13, 14],
        ["word", "t", 14, 15],
        ["space", " ", 15, 16],
        ["comment", "-- c", 16, 20],
        ["space", "\n", 20, 21],
        ["word", "WHERE", 21, 26],
        ["space", " ", 26, 27],
        ["word", "b", 27, 28],
        ["space", " ", 28, 29],
        ["op", "=", 29, 30],
        ["space", " ", 30, 31],
        ["string", "'x'", 31, 34],
      ],
    );
  });

  test("counts a character outside the Basic Multilingual Plane as two", () => {
    assert.deepEqual(
      tokenize("SELECT '😀' AS x").map((t) => [t.kind, t.start, t.end]),
      [
        ["word", 0, 6],
        ["space", 6, 7],
        ["string", 7, 11],
        ["space", 11, 12],
        ["word", 12, 14],
        ["space", 14, 15],
        ["word", 15, 16],
      ],
    );
  });

  test("ends a -- comment at a line feed and a block comment at its first */, as SQLite does", () => {
    const kinds = (sql: string) => tokenize(sql).map((t) => [t.kind, t.text]);
    assert.deepEqual(kinds("--x\r\nSELECT"), [
      ["comment", "--x\r"],
      ["space", "\n"],
      ["word", "SELECT"],
    ]);
    assert.deepEqual(kinds("-- to the end"), [["comment", "-- to the end"]]);
    assert.deepEqual(kinds("/* a /* b */ c */"), [
      ["comment", "/* a /* b */"],
      ["space", " "],
      ["word", "c"],
      ["space", " "],
      ["op", "*"],
      ["op", "/"],
    ]);
    assert.deepEqual(kinds("1-2"), [
      ["number", "1"],
      ["op", "-"],
      ["number", "2"],
    ]);
  });

  test("reads doubled quotes as one quote inside a string or quoted name", () => {
    const kinds = (sql: string) => tokenize(sql).map((t) => [t.kind, t.text]);
    assert.deepEqual(kinds(`"a""b" 'c''d' \`e\`\`f\``), [
      ["quoted", '"a""b"'],
      ["space", " "],
      ["string", "'c''d'"],
      ["space", " "],
      ["quoted", "`e``f`"],
    ]);
    assert.deepEqual(kinds("'a'''"), [["string", "'a'''"]]);
    assert.deepEqual(kinds("'a' 'b'"), [
      ["string", "'a'"],
      ["space", " "],
      ["string", "'b'"],
    ]);
    assert.deepEqual(kinds("[a]]"), [
      ["quoted", "[a]"],
      ["op", "]"],
    ]);
  });

  test("makes an unterminated string, quoted name or comment one token to the end", () => {
    for (const [sql, kind] of [
      ["'abc", "string"],
      ["'ab''", "string"],
      ["x'ab", "string"],
      ['"abc', "quoted"],
      ["`abc", "quoted"],
      ["[abc", "quoted"],
      ["/* abc", "comment"],
    ] as const)
      assert.deepEqual(tokenize(`SELECT ${sql}`).at(-1), { kind, text: sql, start: 7, end: 7 + sql.length }, sql);
  });

  test("never throws, and its tokens cover the text exactly", () => {
    for (const sql of texts(3000, 1)) {
      const tokens = tokenize(sql);
      let at = 0;
      for (const t of tokens) {
        assert.equal(t.start, at, JSON.stringify(sql));
        assert.ok(t.end > t.start, JSON.stringify(sql));
        assert.equal(t.text, sql.slice(t.start, t.end));
        at = t.end;
      }
      assert.equal(at, sql.length, JSON.stringify(sql));
    }
  });
});

test("firstWords skips whitespace, both comment styles and opening parentheses", () => {
  assert.deepEqual(firstWords("  /* c */ -- x\n ((SELECT a FROM t", 3), ["select", "a", "from"]);
  assert.deepEqual(firstWords("WITH x AS (SELECT 1)", 1), ["with"]);
  assert.deepEqual(firstWords("EXPLAIN QUERY PLAN SELECT 1", 3), ["explain", "query", "plan"]);
  assert.deepEqual(firstWords("SELECT 1", 0), []);
  assert.deepEqual(firstWords("", 2), []);
  assert.deepEqual(firstWords("-- only\n/* comments */", 2), []);
  assert.deepEqual(firstWords("'A' B", 2), ["'a'", "b"]);
});

describe("checkText", () => {
  const check = (sql: string, backend: DataBackend = "sqlite") => checkText(sql, { backend, plan: false });
  /** Both backends refuse alike. */
  const both = (sql: string, expected: TextCheck) => {
    for (const backend of BACKENDS) assert.deepEqual(check(sql, backend), expected, `${backend}: ${JSON.stringify(sql.slice(0, 80))}`);
  };

  test("refuses Show plan on PostgreSQL before anything else", () => {
    assert.deepEqual(checkText("SELECT 1", { backend: "postgres", plan: true }), refused(MSG.plan, null));
    assert.deepEqual(checkText("DELETE FROM __kd_x", { backend: "postgres", plan: true }), refused(MSG.plan, null));
    assert.deepEqual(checkText("SELECT 1", { backend: "sqlite", plan: true }), { ok: true, params: [], statementEnd: 8 });
  });

  test("1. refuses empty text, text over 100,000 characters and NUL", () => {
    for (const sql of ["", " \t\n\r\f", "-- only a comment", "/* only */ -- comments\n"]) both(sql, refused(MSG.empty, null));
    const long = `SELECT 1${" ".repeat(100_000 - 8)}`;
    assert.equal(long.length, 100_000);
    both(long, { ok: true, params: [], statementEnd: 8 });
    both(`${long} `, refused(MSG.tooLong, null));
    both(`\0${long}`, refused(MSG.tooLong, null));
    both("SELECT '\0'", refused(MSG.nul, 8));
    both("DELETE __kd_x\0", refused(MSG.nul, 13));
    both("SELECT '😀\0'", refused(MSG.nul, 10));
  });

  test("2. refuses __kd_ in any word, string or comment, before reading the statement", () => {
    both("SELECT * FROM __kd_x_meta", refused(MSG.noTable("__kd_x_meta", null), 14));
    both('SELECT * FROM "__KD_T_ABC"', refused(MSG.noTable("__kd_t_abc", null), 15));
    both("SELECT 'a__kd_$b'", refused(MSG.noTable("a__kd_$b", null), 8));
    both("SELECT 1 -- see __kd_t_1\n", refused(MSG.noTable("__kd_t_1", null), 16));
    both("DELETE FROM __kd_x", refused(MSG.noTable("__kd_x", null), 12));
    both("SELECT '😀', __kd_x", refused(MSG.noTable("__kd_x", null), 13));
    assert.equal(RESERVED_PREFIX, "__kd_");
  });

  test("3. refuses a first word other than SELECT, WITH or VALUES", () => {
    both("DELETE FROM findings", refused(MSG.readOnly, 0));
    both("EXPLAIN QUERY PLAN SELECT 1", refused(MSG.readOnly, 0));
    both(" ( /* c */ (INSERT INTO t VALUES (1))", refused(MSG.readOnly, 12));
    both("'select'", refused(MSG.readOnly, 0));
    both("((", refused(MSG.readOnly, null));
    both("UPDATE findings SET x = 1; SELECT 1", refused(MSG.readOnly, 0));
    both("/* 😀 */ DELETE FROM findings", refused(MSG.readOnly, 9));
    for (const sql of ["select 1", "  (WITH a AS (SELECT 1) SELECT * FROM a)", "VALUES (1), (2)", "-- first\nSELECT 1"])
      both(sql, { ok: true, params: [], statementEnd: sql.length });
    // The refusal names every first word that is accepted, as the docs do.
    for (const word of ["SELECT", "WITH", "VALUES"]) assert.match(MSG.readOnly, new RegExp(`\\b${word}\\b`), word);
  });

  test("4. refuses anything but whitespace and comments after the first ;", () => {
    both("SELECT 1; SELECT 2", refused(MSG.oneStatement, 10));
    both("SELECT 1;;", refused(MSG.oneStatement, 9));
    both("SELECT 1; SELECT $$x$$", refused(MSG.oneStatement, 10));
    both("SELECT '😀'; SELECT 2", refused(MSG.oneStatement, 13));
    both("SELECT 1; -- done\n/* and */ ", { ok: true, params: [], statementEnd: 8 });
    const inside = `SELECT ';', ";" -- ;\n`;
    both(inside, { ok: true, params: [], statementEnd: inside.indexOf(" --") });
  });

  test("5. refuses what SQLite and PostgreSQL read differently", () => {
    const nested = MSG.notPortable("a /* inside a comment");
    const escaped = MSG.notPortable("escape strings (E'…')");
    const dollar = MSG.notPortable("dollar quoting ($$)");
    const cr = MSG.notPortable("a carriage return without a line feed in a -- comment");
    both("SELECT 1 /* a /* b */", refused(nested, 14));
    both("SELECT E'\\n'", refused(escaped, 7));
    both("SELECT e'x'", refused(escaped, 7));
    both("SELECT $$x$$", refused(dollar, 7));
    both("SELECT $tag$x$tag$", refused(dollar, 7));
    both("SELECT 1$$x$$", refused(dollar, 8));
    both("SELECT 1 -- a\rb\nFROM x", refused(cr, 13));
    both("SELECT $$x$$, ?", refused(dollar, 7));
    both("SELECT E'x', 'open", refused(escaped, 7));
    both("SELECT '😀' /* /* */", refused(nested, 15));
    for (const sql of ["SELECT e FROM t", "SELECT x::text", "SELECT a$b FROM t", "SELECT 'it''s $$ fine'", "-- $$\nSELECT 1", "SELECT 1 -- a\r\nFROM t"])
      assert.equal(check(sql).ok, true, sql);
  });

  test("5. refuses names quoted with [ ] or backticks, which PostgreSQL reads as code", () => {
    const quoted = MSG.notPortable('names quoted with [ ] or backticks (write "name")');
    // PostgreSQL runs what is inside a subscript, which the tokenizer read as one quoted name: these all ran on
    // PostgreSQL 16, past what the deny-list (src/data/postgres/denylist.ts) would refuse written plainly.
    both("SELECT (ARRAY[1])[length(repeat('x', 10))]", refused(quoted, 13));
    both("SELECT (ARRAY[1])[(SELECT count(*) FROM pg_stat_activity)]", refused(quoted, 13));
    both("SELECT (ARRAY[1])[CASE WHEN current_setting('server_version_num') > '0' THEN 1 END]", refused(quoted, 13));
    both("SELECT (ARRAY[1])[1 + 0*length(CAST(pg_sleep(0.1) AS text))]", refused(quoted, 13));
    // A backtick is an operator character to PostgreSQL, which refuses the statement.
    both("SELECT `a`", refused(quoted, 7));
    both("SELECT 1 `pg_sleep(0.2)`", refused(quoted, 9));
    both("SELECT title FROM [findings]", refused(quoted, 18));
    both("SELECT [;]", refused(quoted, 7));
    both("SELECT '😀', [a]", refused(quoted, 13));
    for (const open of ["`abc", "[abc"]) both(`SELECT ${open}`, refused(quoted, 7));
    // Inside a string, a double-quoted name or a comment they are only characters.
    for (const sql of ['SELECT "[a]", \'[1]\', "`b`" FROM t', "SELECT 1 -- [x] `y`\n", "SELECT '`' /* [ */", "SELECT has_item(labels, '[') FROM t"])
      for (const backend of BACKENDS) assert.equal(check(sql, backend).ok, true, `${backend}: ${sql}`);
  });

  test("6. refuses parameters other than :name", () => {
    for (const p of ["?", "?1", "$1", "@x", "$x", "#x", ":X", ":1", "$", `:${"a".repeat(65)}`]) both(`SELECT ${p}`, refused(MSG.params, 7));
    both(`SELECT :${"a".repeat(64)}`, { ok: true, params: ["a".repeat(64)], statementEnd: 72 });
    both("SELECT ?, 'open", refused(MSG.params, 7));
    both("SELECT '😀', ?", refused(MSG.params, 13));
    both("SELECT x::int, :a_1, :_b", { ok: true, params: ["a_1", "_b"], statementEnd: 24 });
  });

  test("7. refuses a string, quoted name or comment that isn't closed", () => {
    for (const open of ["'abc", '"abc', "x'0a"]) both(`SELECT ${open}`, refused(MSG.unterminated, 7));
    both("SELECT 1 /* abc", refused(MSG.unterminated, 9));
    both("SELECT 'abc; DELETE", refused(MSG.unterminated, 7));
    both("SELECT '😀', 'abc", refused(MSG.unterminated, 13));
  });

  test("passes the rest, with its parameters in order of first use and where the statement ends", () => {
    both("SELECT :b, :a, :b", { ok: true, params: ["b", "a"], statementEnd: 17 });
    both("SELECT 1 ; -- after", { ok: true, params: [], statementEnd: 8 });
    both("SELECT 1 -- note", { ok: true, params: [], statementEnd: 8 });
    both("  SELECT '😀'  ", { ok: true, params: [], statementEnd: 13 });
    both("SELECT ':a', \":b\", :c -- :d", { ok: true, params: ["c"], statementEnd: 21 });
  });

  test("never throws, and agrees with the tokenizer on any text", () => {
    for (const sql of texts(3000, 2)) {
      const result = check(sql);
      if (result.ok) {
        assert.deepEqual(result.params, paramNames(sql));
        assert.ok(result.statementEnd > 0 && result.statementEnd <= sql.length);
        // Every quoted name it lets through is one PostgreSQL reads as a quoted name too.
        assert.ok(!tokenize(sql).some((t) => t.kind === "quoted" && !t.text.startsWith('"')), JSON.stringify(sql));
      } else if (result.position !== null) assert.ok(result.position >= 0 && result.position < sql.length, JSON.stringify(sql));
    }
  });

  test("2. finds what the regular expression it stands for finds, the same match at the same place", () => {
    const expression = /[A-Za-z0-9_$]*__kd_[A-Za-z0-9_$]*/i;
    // Characters the expression's class takes or leaves out, upper and lower case, and characters that change length or
    // case-fold onto ASCII letters (İ, ſ, the Kelvin sign), which a case-insensitive class without the u flag leaves out.
    const parts = [
      "__kd_",
      "__KD_",
      "__kD_",
      "_",
      "_k",
      "d_",
      "k",
      "K",
      "d",
      "D",
      "$",
      "a",
      "Z",
      "9",
      " ",
      "'",
      '"',
      "-",
      "\n",
      "é",
      "\u0130",
      "\u017f",
      "\u212a",
      "😀",
      "(",
      ".",
    ];
    let refusedHere = 0;
    for (const text of texts(20_000, 5, parts)) {
      const sql = `SELECT ${text}`;
      const match = expression.exec(sql);
      const result = check(sql);
      if (match) {
        refusedHere++;
        assert.deepEqual(result, refused(MSG.noTable(match[0].toLowerCase(), null), match.index), JSON.stringify(sql));
      } else assert.ok(result.ok || !result.message.startsWith("There's no table"), JSON.stringify(sql));
    }
    assert.ok(refusedHere > 1000);
  });

  test("2. reads a run of 100,000 name characters in linear time", () => {
    // The expression itself backtracked from every start of the run: about four seconds for these on an idle machine.
    const long = [`SELECT ${"a".repeat(99_990)}`, `SELECT '${"_".repeat(99_990)}'`, `SELECT ${"_kd".repeat(33_330)}`, `SELECT a${"$a".repeat(49_995)}`];
    const started = performance.now();
    for (const sql of long) assert.equal(check(sql).ok, true);
    both(`SELECT ${"a".repeat(99_000)}__KD_x`, refused(MSG.noTable(`${"a".repeat(99_000)}__kd_x`, null), 7));
    const elapsed = performance.now() - started;
    assert.ok(elapsed < 1000, `took ${Math.round(elapsed)} ms`);
  });
});

test("paramNames gives each :name once, in order of first use, and nothing from strings, names or comments", () => {
  assert.deepEqual(paramNames("SELECT :b, :a, :b, ':c', \":d\", -- :e\n :f_1, x::int, ?, $1, @g, :H"), ["b", "a", "f_1"]);
  assert.deepEqual(paramNames("SELECT 1"), []);
});

test("paramNames and toPositional take no longer than reading the text, however many names it uses", () => {
  // Each use of a name was looked for among the names before it, and toPositional read the last character back from the
  // text it was building, which joins that text again on every parameter: many seconds for these on an idle machine.
  // checkText reads its parameters the same way, before a request's limit of 50 names can refuse them.
  const names = Array.from({ length: 60_000 }, (_, i) => `p${i.toString(36)}`);
  const sql = `SELECT ${names.map((n) => `:${n}, :${n}`).join(", ")}`;
  const started = performance.now();
  assert.deepEqual(paramNames(sql), names);
  const pg = toPositional(sql, "postgres");
  assert.deepEqual(pg.order, names);
  assert.ok(pg.text.endsWith(`$${names.length}, $${names.length}`));
  assert.equal(toPositional(sql, "sqlite").order.length, names.length * 2);
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 1500, `took ${Math.round(elapsed)} ms`);
});

describe("toPositional", () => {
  /** Every offset of the text maps to the offset it came from, in order, a parameter to its ":". */
  function mapsBack(sql: string, backend: DataBackend) {
    const { text, back } = toPositional(sql, backend);
    const starts = new Set(
      tokenize(sql)
        .filter((t) => t.kind === "param")
        .map((t) => t.start),
    );
    let last = 0;
    for (let i = 0; i <= text.length; i++) {
      const j = back(i);
      assert.ok(j >= last && j <= sql.length, `${backend} ${JSON.stringify(sql)}: back(${i}) = ${j}`);
      if (i < text.length) assert.ok(text[i] === sql[j] || (sql[j] === ":" && starts.has(j)), `${backend} ${JSON.stringify(sql)}: back(${i}) = ${j}`);
      last = j;
    }
    assert.equal(back(0), 0);
    assert.equal(back(text.length), sql.length);
    assert.equal(back(-5), 0);
    assert.equal(back(text.length + 5), sql.length);
  }

  test("writes ? on SQLite, one per use", () => {
    const p = toPositional("SELECT :a, :b, :a", "sqlite");
    assert.equal(p.text, "SELECT ?, ?, ?");
    assert.deepEqual(p.order, ["a", "b", "a"]);
  });

  test("writes $n on PostgreSQL, one per name, numbered in order of first use", () => {
    const p = toPositional("SELECT :a, :b, :a", "postgres");
    assert.equal(p.text, "SELECT $1, $2, $1");
    assert.deepEqual(p.order, ["a", "b"]);
  });

  test("puts a space before $n where PostgreSQL would read it as part of a name", () => {
    const sql = "SELECT CASE WHEN x THEN:a ELSE:b END";
    const p = toPositional(sql, "postgres");
    assert.equal(p.text, "SELECT CASE WHEN x THEN $1 ELSE $2 END");
    assert.equal(p.back(p.text.indexOf(" $1")), sql.indexOf(":a"));
    assert.equal(p.back(p.text.indexOf("$1")), sql.indexOf(":a"));
    assert.equal(toPositional(sql, "sqlite").text, "SELECT CASE WHEN x THEN? ELSE? END");
    assert.equal(toPositional("SELECT (:a)", "postgres").text, "SELECT ($1)");
  });

  test("leaves strings, quoted names, comments, casts and other parameters as written", () => {
    const sql = "SELECT ':a', \":b\", :c::text, ? -- :d\n";
    assert.equal(toPositional(sql, "sqlite").text, "SELECT ':a', \":b\", ?::text, ? -- :d\n");
    assert.equal(toPositional(sql, "postgres").text, "SELECT ':a', \":b\", $1::text, ? -- :d\n");
    const none = toPositional("SELECT 1", "postgres");
    assert.equal(none.text, "SELECT 1");
    assert.deepEqual(none.order, []);
  });

  test("maps an error's position in the text back to the text as written", () => {
    const p = toPositional("SELECT 1, :abc, x", "sqlite");
    assert.equal(p.text, "SELECT 1, ?, x");
    assert.equal(p.back(p.text.indexOf("?")), 10);
    assert.equal(p.back(p.text.indexOf(", x")), 14);
    assert.equal(p.back(p.text.indexOf("x")), 16);
    const q = toPositional("SELECT '😀', :value, x", "postgres");
    assert.equal(q.text, "SELECT '😀', $1, x");
    assert.equal(q.back(q.text.indexOf("x")), 21);
  });

  test("maps every offset back, on both backends, for any text", () => {
    for (const sql of ["SELECT :a, :bb, :a", "SELECT CASE WHEN x THEN:a END", "SELECT ':a', :b -- :c\n, :d", "SELECT '😀', :value, x", "SELECT 1"])
      for (const backend of BACKENDS) mapsBack(sql, backend);
    for (const sql of texts(1500, 3)) for (const backend of BACKENDS) mapsBack(sql, backend);
  });
});

describe("namedTables", () => {
  test("gives the catalog tables a query names, lowercase and once, counting quoted names and not strings or comments", () => {
    const sql = `SELECT * FROM findings f JOIN "Images" i ON i.account_id = f.account_id WHERE f.title = 'accounts' -- scans
      AND EXISTS (SELECT 1 FROM [checks]) AND FINDINGS.title <> '' AND f.check_id IN (SELECT check_id FROM \`checks\`)`;
    assert.deepEqual(namedTables(sql), ["findings", "images", "checks"]);
    assert.deepEqual(namedTables("SELECT * FROM nowhere"), []);
    assert.deepEqual(
      namedTables(`SELECT * FROM ${TABLES.map((t) => t.name).join(", ")}`),
      TABLES.map((t) => t.name),
    );
  });

  test("counts old names the catalog still answers", () => {
    assert.deepEqual(namedTablesIn("SELECT * FROM purchases JOIN orders USING (order_key)", laterNames()), ["purchases", "orders"]);
  });
});

// A catalog of a later release: orders was purchases until 0.24, and its region was location; refunds and returns are
// gone, returns into orders; orders.coupon is gone, and orders.discount became orders.total. sites has a location of
// its own.
const col = (name: string, extra: Partial<ColumnDef> = {}): ColumnDef => ({
  name,
  type: "text",
  nullable: false,
  description: `The ${name}.`,
  source: "computed: x",
  ...extra,
});
const LATER: TableDef[] = [
  {
    name: "orders",
    group: "core",
    scope: "account",
    description: "Orders.",
    columns: [col("order_key"), col("region", { renamedFrom: ["location"] }), col("total", { type: "real" })],
    key: ["order_key"],
    indexes: [],
    platforms: "all",
    renamedFrom: ["purchases"],
  },
  {
    name: "sites",
    group: "core",
    scope: "account",
    description: "Sites.",
    columns: [col("site_key"), col("location")],
    key: ["site_key"],
    indexes: [],
    platforms: "all",
  },
];

function laterNames(): CatalogNames {
  return catalogNames(
    LATER,
    {
      refunds: { became: null, version: "0.23" },
      returns: { became: "orders", version: "0.23" },
      "orders.coupon": { became: null, version: "0.23" },
      "orders.discount": { became: "orders.total", version: "0.23" },
    },
    { purchases: "0.24", "orders.location": "0.24" },
  );
}

describe("staleNames", () => {
  const stale = (sql: string) => staleNamesIn(sql, laterNames());

  test("says which renamed table or column a query uses, and since when", () => {
    assert.deepEqual(stale("SELECT * FROM purchases"), [MSG.usesRenamed("purchases", "orders", "0.24")]);
    assert.deepEqual(stale('SELECT * FROM "Purchases"'), [MSG.usesRenamed("purchases", "orders", "0.24")]);
    assert.deepEqual(stale("SELECT location FROM orders"), [MSG.usesRenamed("orders.location", "orders.region", "0.24")]);
    assert.deepEqual(stale("SELECT p.location FROM purchases p"), [
      MSG.usesRenamed("purchases", "orders", "0.24"),
      MSG.usesRenamed("orders.location", "orders.region", "0.24"),
    ]);
    assert.equal(MSG.usesRenamed("orders.location", "orders.region", "0.24"), "This query uses orders.location, which was renamed to orders.region in 0.24.");
  });

  test("says which removed table or column a query uses, or what it became", () => {
    assert.deepEqual(stale("SELECT * FROM refunds"), [MSG.usesRemoved("refunds")]);
    assert.deepEqual(stale("SELECT * FROM returns"), [MSG.usesRenamed("returns", "orders", "0.23")]);
    assert.deepEqual(stale("SELECT coupon FROM orders"), [MSG.usesRemoved("orders.coupon")]);
    assert.deepEqual(stale("SELECT discount FROM orders"), [MSG.usesRenamed("orders.discount", "orders.total", "0.23")]);
    assert.equal(MSG.usesRemoved("orders.coupon"), "This query uses orders.coupon, which this Keelson no longer has.");
  });

  test("says each once, and nothing for strings, comments, other tables' columns or words that aren't names", () => {
    assert.deepEqual(stale("SELECT * FROM purchases a JOIN purchases b USING (order_key)"), [MSG.usesRenamed("purchases", "orders", "0.24")]);
    assert.deepEqual(stale("SELECT 'purchases', 'location' FROM orders -- refunds\n"), []);
    assert.deepEqual(stale("SELECT o.location FROM orders o JOIN sites s ON s.location = o.region"), []);
    assert.deepEqual(stale("SELECT location, coupon FROM nowhere"), []);
    assert.deepEqual(stale("SELECT constructor, __proto__, toString, hasOwnProperty, valueOf FROM orders"), []);
    assert.deepEqual(stale("SELECT region, total FROM orders"), []);
  });

  test("takes no longer than reading the text, however many tables and names it uses", () => {
    // Every name the text used was looked for in every named table's columns, once for each named table: seconds for a
    // saved query of 100,000 characters that names every table. Here every table has a renamed and a removed column.
    const tables = TABLES.map((t) => ({ ...t, columns: t.columns.map((c, i) => (i === 0 ? { ...c, renamedFrom: [`was_${t.name}`] } : c)) }));
    const removed = Object.fromEntries(TABLES.map((t) => [`${t.name}.gone_${t.name}`, { became: null, version: "0.29" }]));
    const renamedIn = Object.fromEntries(TABLES.map((t) => [`${t.name}.was_${t.name}`, "0.30"]));
    const names = catalogNames(tables, removed, renamedIn);
    const findings = TABLES.find((t) => t.name === "findings");
    assert.ok(findings);
    const others = TABLES.filter((t) => t.name !== "findings" && t.name !== "checks").map((t) => t.name);
    const from = ` FROM findings, checks, ${others.join(", ")}`;
    let select = "SELECT was_findings, gone_checks";
    for (let i = 0; select.length + from.length < 99_000; i++) select += `, w${i.toString(36)}`;
    const started = performance.now();
    assert.deepEqual(staleNamesIn(select + from, names), [
      MSG.usesRenamed("findings.was_findings", `findings.${findings.columns[0].name}`, "0.30"),
      MSG.usesRemoved("checks.gone_checks"),
    ]);
    const elapsed = performance.now() - started;
    assert.ok(elapsed < 500, `took ${Math.round(elapsed)} ms`);
  });

  test("is empty for the catalog as it is, and never throws", () => {
    for (const t of TABLES)
      assert.deepEqual(
        staleNames(
          `SELECT ${columnsOf(t)
            .map((c) => c.name)
            .join(", ")} FROM ${t.name}`,
        ),
        [],
        t.name,
      );
    for (const sql of texts(1000, 4)) {
      assert.ok(Array.isArray(staleNames(sql)));
      assert.ok(Array.isArray(namedTables(sql)));
    }
    const broken = { ...laterNames(), byName: { get: () => assert.fail("read"), has: () => assert.fail("read") } } as unknown as CatalogNames;
    assert.deepEqual(staleNamesIn("SELECT * FROM purchases", broken), []);
  });
});
