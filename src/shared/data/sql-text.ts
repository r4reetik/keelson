// Reading SQL as text before anything runs it: a tokenizer that reads text as
// SQLite does, the checks that refuse what Keelson's SQL never runs (writes, a second
// statement, what its two databases read differently), parameters, the catalog names a
// query uses, and the names a saved item uses that this Keelson no longer has.
// Portable: the server, the query processes and the editor use the same code.
//
// Offsets are 0-based UTF-16 offsets in the text as written, which is what JavaScript
// strings count, so a character outside the Basic Multilingual Plane counts two.

import { type CatalogNames, columnsOf, NAMES } from "./catalog.ts";
import { MSG } from "./messages.ts";
import type { DataBackend, TableDef } from "./types.ts";

export const RESERVED_PREFIX = "__kd_";

export interface Token {
  kind: "word" | "quoted" | "string" | "number" | "param" | "op" | "comment" | "space" | "semicolon";
  text: string;
  start: number;
  end: number;
}

/** The longest query Keelson runs, in characters (UTF-16 units, as the editor counts them). */
const MAX_LENGTH = 100_000;

/** A parameter Keelson binds: ":" and a lowercase name of up to 64 characters. */
const NAMED_PARAM = /^:[a-z_][a-z0-9_]{0,63}$/;

/** A dollar quote's opening as PostgreSQL reads it: "$$" or "$tag$". */
const DOLLAR_QUOTE = /^\$(?:[A-Za-z_\u0080-￿][A-Za-z0-9_\u0080-￿]*)?\$/;

// Character classes, as SQLite's tokenizer has them (tokenize.c): whitespace is space, tab, line feed, form feed and
// carriage return; letters, digits, "_", "$" and every character from U+0080 up make names, and "$" can't start one.
const isSpace = (c: number): boolean => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0c || c === 0x0d;
const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39;
const isHex = (c: number): boolean => isDigit(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
const isIdStart = (c: number): boolean => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f || c >= 0x80;
const isIdChar = (c: number): boolean => isIdStart(c) || isDigit(c) || c === 0x24;

// What only Keelson's own tables are named with, anywhere in the text. The rule is the regular
// expression /[A-Za-z0-9_$]*__kd_[A-Za-z0-9_$]*/i, whose leftmost match is the run of its class's characters around the
// first "__kd_". Without the u flag that class takes ASCII letters, digits, "_" and "$" and nothing else, whatever the
// case. Running the expression itself backtracks from every start of a long run of name characters: a text of 100,000
// of them took seconds of the main process. Widening the first "__kd_" finds the same match in linear time.
const inReservedRun = (c: number): boolean => isDigit(c) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f || c === 0x24;

/** The match of that expression, lowercase, and where it starts; null when the text has no "__kd_" in any case. */
function reservedWord(sql: string): { word: string; index: number } | null {
  const first = /__kd_/i.exec(sql);
  if (!first) return null;
  let start = first.index;
  while (start > 0 && inReservedRun(sql.charCodeAt(start - 1))) start--;
  let end = first.index + RESERVED_PREFIX.length;
  while (end < sql.length && inReservedRun(sql.charCodeAt(end))) end++;
  return { word: sql.slice(start, end).toLowerCase(), index: start };
}

/** SQLite's operators of more than one character, longest first, and PostgreSQL's "::", which is a cast and never a parameter. */
const OPERATORS = ["->>", "->", "::", "||", "<=", ">=", "<>", "<<", ">>", "==", "!="];

interface Scan {
  tokens: Token[];
  /** The string, quoted name or block comment that runs to the end without being closed; only the last token can be. */
  open: Token | null;
}

/** Where a quoted run that starts at `from` (just after its opening quote) ends: after its closing quote, a doubled one
 *  standing for itself, or at the end of the text with `closed` false. */
function closeQuote(sql: string, from: number, quote: number): { end: number; closed: boolean } {
  for (let i = from; i < sql.length; i++) {
    if (sql.charCodeAt(i) !== quote) continue;
    if (sql.charCodeAt(i + 1) === quote) {
      i++;
      continue;
    }
    return { end: i + 1, closed: true };
  }
  return { end: sql.length, closed: false };
}

/** Where a number that starts at `i` ends, as SQLite reads one: decimal or hexadecimal, "_" between digits, a fraction and
 *  an exponent; letters straight after it stay in the token (SQLite refuses the whole token, and so does PostgreSQL). */
function numberEnd(sql: string, i: number): number {
  const at = (k: number) => sql.charCodeAt(k);
  if (at(i) === 0x30 && (at(i + 1) === 0x78 || at(i + 1) === 0x58) && isHex(at(i + 2))) {
    i += 3;
    while (isHex(at(i)) || at(i) === 0x5f) i++;
  } else {
    while (isDigit(at(i)) || at(i) === 0x5f) i++;
    if (at(i) === 0x2e) {
      i++;
      while (isDigit(at(i)) || at(i) === 0x5f) i++;
    }
    if ((at(i) === 0x65 || at(i) === 0x45) && (isDigit(at(i + 1)) || ((at(i + 1) === 0x2b || at(i + 1) === 0x2d) && isDigit(at(i + 2))))) {
      i += 2;
      while (isDigit(at(i)) || at(i) === 0x5f) i++;
    }
  }
  while (i < sql.length && isIdChar(at(i))) i++;
  return i;
}

function scan(sql: string): Scan {
  const tokens: Token[] = [];
  let open: Token | null = null;
  const n = sql.length;
  const push = (kind: Token["kind"], start: number, end: number): Token => {
    const token = { kind, text: sql.slice(start, end), start, end };
    tokens.push(token);
    return token;
  };
  let i = 0;
  while (i < n) {
    const start = i;
    const c = sql.charCodeAt(i);
    const next = sql.charCodeAt(i + 1);
    if (isSpace(c)) {
      while (i < n && isSpace(sql.charCodeAt(i))) i++;
      push("space", start, i);
    } else if (c === 0x2d && next === 0x2d) {
      // "--" runs to the end of the line, the line feed left out.
      const lf = sql.indexOf("\n", i + 2);
      i = lf < 0 ? n : lf;
      push("comment", start, i);
    } else if (c === 0x2f && next === 0x2a) {
      // "/*" runs to the first "*/": SQLite doesn't nest them.
      const close = sql.indexOf("*/", i + 2);
      i = close < 0 ? n : close + 2;
      const token = push("comment", start, i);
      if (close < 0) open = token;
    } else if (c === 0x27 || ((c === 0x78 || c === 0x58) && next === 0x27)) {
      // A string, or a blob written x'…'.
      const q = closeQuote(sql, c === 0x27 ? i + 1 : i + 2, 0x27);
      i = q.end;
      const token = push("string", start, i);
      if (!q.closed) open = token;
    } else if (c === 0x22 || c === 0x60) {
      const q = closeQuote(sql, i + 1, c);
      i = q.end;
      const token = push("quoted", start, i);
      if (!q.closed) open = token;
    } else if (c === 0x5b) {
      // [name] ends at the first "]", with nothing doubled.
      const close = sql.indexOf("]", i + 1);
      i = close < 0 ? n : close + 1;
      const token = push("quoted", start, i);
      if (close < 0) open = token;
    } else if (isDigit(c) || (c === 0x2e && isDigit(next))) {
      i = numberEnd(sql, i);
      push("number", start, i);
    } else if (isIdStart(c)) {
      i++;
      while (i < n && isIdChar(sql.charCodeAt(i))) i++;
      push("word", start, i);
    } else if (c === 0x3f) {
      // ?, ?NNN
      i++;
      while (i < n && isDigit(sql.charCodeAt(i))) i++;
      push("param", start, i);
    } else if (c === 0x3a && next === 0x3a) {
      i += 2;
      push("op", start, i);
    } else if (c === 0x3a || c === 0x40 || c === 0x23 || c === 0x24) {
      // :name, @name, #name and $name are parameters to SQLite. A "$" on its own is one too (and refused); a ":", "@" or
      // "#" on its own is an operator (PostgreSQL's array slices, @>, #>>).
      let j = i + 1;
      while (j < n && isIdChar(sql.charCodeAt(j))) j++;
      if (j > i + 1 || c === 0x24) {
        i = j;
        push("param", start, i);
      } else {
        i++;
        push("op", start, i);
      }
    } else if (c === 0x3b) {
      i++;
      push("semicolon", start, i);
    } else {
      const op = OPERATORS.find((o) => sql.startsWith(o, i));
      i += op ? op.length : 1;
      push("op", start, i);
    }
  }
  return { tokens, open };
}

/** Never throws; an unterminated string or comment is one token to the end. */
export function tokenize(sql: string): Token[] {
  return scan(sql).tokens;
}

const isOpening = (t: Token): boolean => t.kind === "op" && t.text === "(";
const isBlank = (t: Token): boolean => t.kind === "space" || t.kind === "comment";

/** Lowercase, skipping whitespace, both comment styles and "(". */
export function firstWords(sql: string, n: number): string[] {
  const words: string[] = [];
  for (const t of tokenize(sql)) {
    if (words.length >= n) break;
    if (isBlank(t) || isOpening(t)) continue;
    words.push(t.text.toLowerCase());
  }
  return words;
}

export type TextCheck = { ok: true; params: string[]; statementEnd: number } | { ok: false; message: string; position: number | null };

const refuse = (message: string, position: number | null): TextCheck => ({ ok: false, message, position });

/** The first thing in the text that PostgreSQL would read differently from SQLite, or null. */
function notPortable(tokens: Token[]): TextCheck | null {
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.kind === "comment" && t.text.startsWith("/*")) {
      const inner = t.text.indexOf("/*", 2);
      if (inner >= 0) return refuse(MSG.notPortable("a /* inside a comment"), t.start + inner);
    } else if (t.kind === "comment") {
      // PostgreSQL ends a -- comment at a carriage return as well as at a line feed; SQLite only at a line feed. A
      // carriage return just before the line feed that ends the comment is the last character of the token.
      const cr = t.text.indexOf("\r");
      if (cr >= 0 && cr < t.text.length - 1) return refuse(MSG.notPortable("a carriage return without a line feed in a -- comment"), t.start + cr);
    } else if (t.kind === "word" && (t.text === "e" || t.text === "E")) {
      const after = tokens[k + 1];
      if (after && after.kind === "string" && after.start === t.end && after.text.startsWith("'"))
        return refuse(MSG.notPortable("escape strings (E'…')"), t.start);
    } else if (t.kind === "param" && DOLLAR_QUOTE.test(t.text)) {
      return refuse(MSG.notPortable("dollar quoting ($$)"), t.start);
    } else if (t.kind === "quoted" && (t.text.startsWith("[") || t.text.startsWith("`"))) {
      // SQLite reads [name] and `name` as quoted names. PostgreSQL never does: "[" opens a subscript whose inside it runs
      // as SQL, strings, comments and parameters included, and "`" is an operator character. Refused on both, so the
      // tokenizer, namedTables and PostgreSQL's deny-list (src/data/postgres/denylist.ts) see what PostgreSQL would run.
      return refuse(MSG.notPortable('names quoted with [ ] or backticks (write "name")'), t.start);
    } else if (t.kind === "number") {
      // PostgreSQL starts a dollar quote straight after a number ("1$$…$$"); SQLite reads the whole run as one bad number.
      const dollar = t.text.indexOf("$");
      if (dollar >= 0 && DOLLAR_QUOTE.test(t.text.slice(dollar))) return refuse(MSG.notPortable("dollar quoting ($$)"), t.start + dollar);
    }
  }
  return null;
}

/**
 * Refuses, in this order, with the position of the first character at fault: Show plan on PostgreSQL; empty text,
 * text over 100,000 characters or with NUL; anything naming __kd_; a first word other than SELECT, WITH or VALUES; a
 * second statement; what the two databases read differently; parameters other than :name; anything left unclosed.
 * statementEnd is where the statement ends: just after its last token that isn't whitespace or a comment, before the
 * first ";".
 */
export function checkText(sql: string, o: { backend: DataBackend; plan: boolean }): TextCheck {
  if (o.plan && o.backend === "postgres") return refuse(MSG.plan, null);
  // 1. Empty, too long, NUL.
  if (/^[ \t\n\f\r]*$/.test(sql)) return refuse(MSG.empty, null);
  if (sql.length > MAX_LENGTH) return refuse(MSG.tooLong, null);
  const nul = sql.indexOf("\0");
  if (nul >= 0) return refuse(MSG.nul, nul);
  const { tokens, open } = scan(sql);
  const meaningful = tokens.filter((t) => !isBlank(t));
  if (!meaningful.length) return refuse(MSG.empty, null);
  // 2. Keelson's own tables, named anywhere: words, strings and comments alike.
  const reserved = reservedWord(sql);
  if (reserved) return refuse(MSG.noTable(reserved.word, null), reserved.index);
  // 3. Only reads.
  const first = meaningful.find((t) => !isOpening(t));
  if (first?.kind !== "word" || !["select", "with", "values"].includes(first.text.toLowerCase())) return refuse(MSG.readOnly, first?.start ?? null);
  // 4. One statement.
  const semicolon = tokens.findIndex((t) => t.kind === "semicolon");
  if (semicolon >= 0) {
    const more = tokens.slice(semicolon + 1).find((t) => !isBlank(t));
    if (more) return refuse(MSG.oneStatement, more.start);
  }
  // 5. What PostgreSQL would read differently.
  const differs = notPortable(tokens);
  if (differs) return differs;
  // 6. Parameters.
  const badParam = tokens.find((t) => t.kind === "param" && !NAMED_PARAM.test(t.text));
  if (badParam) return refuse(MSG.params, badParam.start);
  // 7. Unclosed strings, quoted names and comments.
  if (open) return refuse(MSG.unterminated, open.start);
  const statement = semicolon >= 0 ? tokens.slice(0, semicolon) : tokens;
  const last = statement.findLast((t) => !isBlank(t));
  return { ok: true, params: namesOf(tokens), statementEnd: last ? last.end : 0 };
}

/** The :name parameters' names, unique, in the order they are first used (a Set keeps that order). */
function namesOf(tokens: Token[]): string[] {
  const names = new Set<string>();
  for (const t of tokens) if (t.kind === "param" && NAMED_PARAM.test(t.text)) names.add(t.text.slice(1));
  return [...names];
}

export function paramNames(sql: string): string[] {
  return namesOf(tokenize(sql));
}

/** A quoted name's name ("a""b" is a"b, [x] is x), or null when it isn't closed. */
function unquote(text: string): string | null {
  const q = text[0];
  if (q === "[") return text.length > 1 && text.endsWith("]") ? text.slice(1, -1) : null;
  if (text.length < 2 || !text.endsWith(q)) return null;
  return text.slice(1, -1).replaceAll(q + q, q);
}

/** Every name in the text, lowercase, in order: words, and quoted names without their quotes. Strings are values. */
function identifiers(sql: string): string[] {
  const names: string[] = [];
  for (const t of tokenize(sql)) {
    if (t.kind === "word") names.push(t.text.toLowerCase());
    else if (t.kind === "quoted") {
      const name = unquote(t.text);
      if (name !== null) names.push(name.toLowerCase());
    }
  }
  return names;
}

/** As namedTables, over a given catalog's names (for tests with renamed tables). */
export function namedTablesIn(sql: string, names: CatalogNames): string[] {
  const tables: string[] = [];
  for (const id of identifiers(sql)) if (names.byName.has(id) && !tables.includes(id)) tables.push(id);
  return tables;
}

/** Words that are catalog tables or aliases, lowercase, unique. Quoted names count; strings don't. */
export function namedTables(sql: string): string[] {
  return namedTablesIn(sql, NAMES);
}

/** :name → ? on SQLite or $n on PostgreSQL. order: the parameter names in positional order. back(i): an offset in text →
 *  the offset in sql it came from, for positions in errors. On SQLite each use is its own ?, so order repeats a
 *  name used twice; on PostgreSQL every use of a name is the same $n, numbered in order of first use. A $n that would
 *  follow a name's character directly ("THEN:x") gets a space before it, since PostgreSQL would read "THEN$1" as one
 *  name; back() maps that space to the parameter. */
export function toPositional(sql: string, backend: DataBackend): { text: string; order: string[]; back(index: number): number } {
  const segments: { at: number; from: number; length: number; replaced: boolean }[] = [];
  const order: string[] = [];
  /** PostgreSQL's $n of each name, so a name used again is looked up rather than searched for in order. */
  const numbers = new Map<string, number>();
  let text = "";
  // The last character written, -1 before any. Kept rather than read back from text: reading a character of a string
  // built by += makes the engine join every piece written so far, on every parameter.
  let last = -1;
  let copied = 0;
  const copy = (until: number) => {
    if (until <= copied) return;
    segments.push({ at: text.length, from: copied, length: until - copied, replaced: false });
    text += sql.slice(copied, until);
    last = sql.charCodeAt(until - 1);
    copied = until;
  };
  for (const t of tokenize(sql)) {
    if (t.kind !== "param" || !NAMED_PARAM.test(t.text)) continue;
    copy(t.start);
    const name = t.text.slice(1);
    let mark = "?";
    if (backend === "postgres") {
      let n = numbers.get(name);
      if (n === undefined) {
        n = order.push(name);
        numbers.set(name, n);
      }
      mark = `$${n}`;
      if (last >= 0 && isIdChar(last)) mark = ` ${mark}`;
    } else order.push(name);
    segments.push({ at: text.length, from: t.start, length: mark.length, replaced: true });
    text += mark;
    last = mark.charCodeAt(mark.length - 1);
    copied = t.end;
  }
  copy(sql.length);
  const back = (index: number): number => {
    if (index <= 0) return 0;
    if (index >= text.length) return sql.length;
    let lo = 0;
    let hi = segments.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (segments[mid].at <= index) lo = mid;
      else hi = mid - 1;
    }
    const s = segments[lo];
    return s.replaced ? s.from : s.from + (index - s.at);
  };
  return { text, order, back };
}

/** A record's own entry: a word such as "constructor" must not find Object.prototype's. */
const own = <T>(record: Readonly<Record<string, T>>, key: string): T | undefined => (Object.hasOwn(record, key) ? record[key] : undefined);

/** As staleNames, over a given catalog's names (for tests with renamed and removed names). */
export function staleNamesIn(sql: string, names: CatalogNames): string[] {
  try {
    // Each name the text uses, with its place in order of first use.
    const firstUse = new Map<string, number>();
    for (const id of identifiers(sql)) if (!firstUse.has(id)) firstUse.set(id, firstUse.size);
    const problems = new Set<string>();
    const add = (sentence: string) => problems.add(sentence);
    const renamedIn = (name: string) => own(names.renamedIn, name) ?? "an earlier release";
    const removed = (name: string, gone: { became: string | null; version: string }) =>
      add(gone.became ? MSG.usesRenamed(name, gone.became, gone.version) : MSG.usesRemoved(name));
    // Tables: an old name still answered, or one removed for good.
    const named = new Map<string, TableDef>();
    for (const id of firstUse.keys()) {
      const table = names.byName.get(id);
      if (table) named.set(table.name, table);
      const now = own(names.aliases.tables, id);
      if (now) add(MSG.usesRenamed(id, now, renamedIn(id)));
      const gone = own(names.removed, id);
      if (gone && !table) removed(id, gone);
    }
    // Columns of the tables the text names, unless another named table has a column of that name. Only each table's
    // renamed and removed columns are looked up among the text's names, never every name against every table, so a long
    // text that names many tables costs no more than reading it (the catalog has few such names, often none).
    const removedColumns = new Map<string, string[]>();
    for (const key of Object.keys(names.removed)) {
      const dot = key.indexOf(".");
      if (dot < 1) continue;
      const list = removedColumns.get(key.slice(0, dot)) ?? [];
      list.push(key.slice(dot + 1));
      removedColumns.set(key.slice(0, dot), list);
    }
    if (!removedColumns.size && !Object.keys(names.aliases.columns).length) return [...problems];
    const columns = new Map<string, Set<string>>();
    /** How many of the tables the text names have a column of each name. */
    const holders = new Map<string, number>();
    for (const t of named.values()) {
      const set = new Set(columnsOf(t).map((c) => c.name));
      columns.set(t.name, set);
      for (const c of set) holders.set(c, (holders.get(c) ?? 0) + 1);
    }
    const elsewhere = (column: string, table: string) => (holders.get(column) ?? 0) > (columns.get(table)?.has(column) ? 1 : 0);
    for (const table of named.keys()) {
      const renamed = own(names.aliases.columns, table) ?? {};
      // The old and removed names of this table's columns that the text uses, in order of first use.
      const used = [...new Set([...Object.keys(renamed), ...(removedColumns.get(table) ?? [])])]
        .filter((id) => firstUse.has(id) && !elsewhere(id, table))
        .sort((a, b) => (firstUse.get(a) ?? 0) - (firstUse.get(b) ?? 0));
      for (const id of used) {
        const old = `${table}.${id}`;
        const now = own(renamed, id);
        if (now) add(MSG.usesRenamed(old, `${table}.${now}`, renamedIn(old)));
        const gone = own(names.removed, old);
        if (gone && !columns.get(table)?.has(id)) removed(old, gone);
      }
    }
    return [...problems];
  } catch {
    return [];
  }
}

/** Saved items' problems: one sentence for each renamed or removed table or column the text uses (REMOVED, aliasesOf;
 *  MSG.usesRenamed, MSG.usesRemoved). Never throws; empty when all is well. */
export function staleNames(sql: string): string[] {
  return staleNamesIn(sql, NAMES);
}
