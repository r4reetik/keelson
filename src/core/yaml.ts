// A small reader for the YAML that workflow files are written in: block mappings
// and sequences, compact mappings in sequence items, literal and folded block
// scalars, quoted and plain scalars, one-line or wrapped flow collections, and
// anchors with their aliases. Every node keeps the line it starts on, so a finding
// can say where in a file something is.
//
// It is not a full YAML parser and doesn't try to be: no tags beyond skipping
// them, no complex keys, no merge keys, no multi-document streams. A workflow that
// uses those reads as far as it can; the checks treat what they can't read as
// unknown, never as safe. Keelson keeps no dependency for this because the
// workflows it reads are small and regular, and only what they mean is kept.

export type YamlNode = YamlMap | YamlSeq | YamlScalar;
export interface YamlMap {
  kind: "map";
  line: number;
  entries: YamlEntry[];
}
export interface YamlSeq {
  kind: "seq";
  line: number;
  items: (YamlNode | null)[];
}
export interface YamlScalar {
  kind: "scalar";
  /** The line the scalar starts on (its key's line). */
  line: number;
  /** The line its text starts on: the next one for a block scalar. */
  textLine: number;
  value: string;
}
export interface YamlEntry {
  key: string;
  line: number;
  value: YamlNode | null;
}

/** "key: rest", with the key plain or quoted. */
const KEY = /^(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|([^\s"'#[\]{}&*!|>%@`,][^#]*?|-[^\s#][^#]*?))\s*:(?:[ \t]+(.*)|)$/;

const indentOf = (line: string) => /^[ \t]*/.exec(line)![0].length;
const blank = (line: string) => /^\s*(#.*)?$/.test(line);
const isSeqItem = (content: string) => content === "-" || content.startsWith("- ") || content.startsWith("-\t");

/** Parses a YAML document; null when it is empty. Throws only on input it can't make sense of at all. */
export function parseYaml(text: string): YamlNode | null {
  return new Reader(text).document();
}

/**
 * The same document with every line that continues quoted text or a flow collection indented further than its key.
 * YAML asks for that; GitHub doesn't, and closes such text at the key's own indent just as well, while a stricter
 * parser gives up on the file. The space at the start of those lines means nothing, so what the document says stays
 * the same, and so does the line everything is on. Throws as parseYaml does.
 */
export function indentWrapped(text: string): string {
  const reader = new Reader(text);
  reader.document();
  // Lines at the even places, and the line break that follows each at the odd ones.
  const parts = text.split(/(\r\n?|\n)/);
  for (const [line, least] of reader.wrapped) {
    const raw = parts[line * 2];
    const space = /^[ \t]*/.exec(raw)![0];
    if (space.length < least || space.includes("\t")) parts[line * 2] = " ".repeat(least) + raw.slice(space.length);
  }
  return parts.join("");
}

class Reader {
  private lines: string[];
  private i = 0;
  private anchors = new Map<string, YamlNode | null>();
  /** Lines (from 0) that continue quoted text or a flow collection begun above, with the least indent YAML asks of each. */
  readonly wrapped = new Map<number, number>();

  constructor(text: string) {
    this.lines = text.replace(/\r\n?/g, "\n").replace(/\t/g, "  ").split("\n");
  }

  document(): YamlNode | null {
    const j = this.next(this.i);
    if (j < 0) return null;
    return this.node(indentOf(this.lines[j]));
  }

  /** The next line from `from` with something on it, skipping comments and document markers; -1 at the end. */
  private next(from: number): number {
    for (let j = from; j < this.lines.length; j++) {
      const l = this.lines[j];
      if (blank(l) || /^(---|\.\.\.)(\s|$)/.test(l)) continue;
      return j;
    }
    return -1;
  }

  /** A block node that starts at the next line, indented `indent` or more. */
  private node(min: number): YamlNode | null {
    const j = this.next(this.i);
    if (j < 0 || indentOf(this.lines[j]) < min) return null;
    const ind = indentOf(this.lines[j]);
    const content = this.lines[j].slice(ind);
    if (isSeqItem(content)) return this.seq(ind);
    if (KEY.test(content)) return this.map(ind);
    this.i = j + 1;
    return this.value(content, ind - 1, j, false);
  }

  private map(ind: number): YamlMap {
    const first = this.next(this.i);
    const out: YamlMap = { kind: "map", line: first + 1, entries: [] };
    for (;;) {
      const j = this.next(this.i);
      if (j < 0 || indentOf(this.lines[j]) !== ind) break;
      const content = this.lines[j].slice(ind);
      const m = isSeqItem(content) ? null : KEY.exec(content);
      if (!m) break;
      const key = m[1] != null ? unescapeDouble(m[1]) : m[2] != null ? m[2].replace(/''/g, "'") : m[3].trim();
      this.i = j + 1;
      out.entries.push({ key, line: j + 1, value: this.value(m[4] ?? "", ind, j, true) });
    }
    return out;
  }

  private seq(ind: number): YamlSeq {
    const first = this.next(this.i);
    const out: YamlSeq = { kind: "seq", line: first + 1, items: [] };
    for (;;) {
      const j = this.next(this.i);
      if (j < 0 || indentOf(this.lines[j]) !== ind) break;
      const content = this.lines[j].slice(ind);
      if (!isSeqItem(content)) break;
      const after = content.slice(1);
      const rest = after.trimStart();
      const col = ind + 1 + (after.length - rest.length);
      if (rest && !rest.startsWith("#") && (KEY.test(rest) || isSeqItem(rest))) {
        // "- key: value" or "- - item": the item is a block node that starts at this column, on this line.
        this.lines[j] = " ".repeat(col) + rest;
        this.i = j;
        out.items.push(isSeqItem(rest) ? this.seq(col) : this.map(col));
        continue;
      }
      this.i = j + 1;
      out.items.push(this.value(rest, ind, j, false));
    }
    return out;
  }

  /** The value after a key's colon or a sequence item's dash, on line `at`; `ind` is the key's or the dash's indent. */
  private value(raw: string, ind: number, at: number, inMap: boolean): YamlNode | null {
    let rest = raw.trim();
    let anchor: string | null = null;
    for (;;) {
      const a = /^&(\S+)\s*/.exec(rest);
      if (a) {
        anchor = a[1];
        rest = rest.slice(a[0].length);
        continue;
      }
      const t = /^!\S*\s*/.exec(rest);
      if (t && !rest.startsWith("!=")) {
        rest = rest.slice(t[0].length);
        continue;
      }
      break;
    }
    const keep = (n: YamlNode | null) => {
      if (anchor) this.anchors.set(anchor, n);
      return n;
    };
    const alias = /^\*(\S+)/.exec(rest);
    if (alias) return this.anchors.get(alias[1]) ?? null;

    if (!rest || rest.startsWith("#")) {
      const j = this.next(this.i);
      if (j < 0) return keep(null);
      const next = indentOf(this.lines[j]);
      if (next > ind) return keep(this.node(next));
      // A mapping's value may be a sequence at the key's own indent.
      if (inMap && next === ind && isSeqItem(this.lines[j].slice(ind))) return keep(this.seq(ind));
      return keep(null);
    }
    if (/^[|>]/.test(rest)) return keep(this.block(rest, ind, at));
    if (rest.startsWith("[") || rest.startsWith("{")) return keep(this.flow(rest, ind, at));
    if (rest.startsWith('"') || rest.startsWith("'")) return keep(this.quoted(rest, ind, at));
    return keep(this.plain(rest, ind, at));
  }

  private block(header: string, ind: number, at: number): YamlScalar {
    const folded = header.startsWith(">");
    const explicit = /^[|>][+-]?(\d)|^[|>](\d)/.exec(header);
    const lines: string[] = [];
    let contentIndent = explicit ? ind + Number(explicit[1] ?? explicit[2]) : -1;
    let j = this.i;
    for (; j < this.lines.length; j++) {
      const l = this.lines[j];
      if (!l.trim()) {
        lines.push("");
        continue;
      }
      const li = indentOf(l);
      if (contentIndent < 0) {
        if (li <= ind) break;
        contentIndent = li;
      }
      if (li < contentIndent) break;
      lines.push(l.slice(contentIndent));
    }
    while (lines.length && !lines.at(-1)) lines.pop();
    this.i = j;
    const body = folded ? lines.join("\n").replace(/([^\n])\n(?=[^\n\s])/g, "$1 ") : lines.join("\n");
    // "|-" drops the final line break; "|" and "|+" keep it (trailing blank lines aren't kept: nothing here reads them).
    const value = /^[|>]\d?-/.test(header) || !lines.length ? body : `${body}\n`;
    return { kind: "scalar", line: at + 1, textLine: at + 2, value };
  }

  private quoted(start: string, ind: number, at: number): YamlScalar {
    const q = start[0];
    let text = start;
    // A quoted scalar continues on the lines below until its closing quote, however little they are indented: GitHub
    // reads one that closes at its key's own indent. Stopping there dropped the rest of the file, jobs included, unseen.
    while (closingQuote(text, q) < 0 && this.i < this.lines.length) text += ` ${this.wrap(ind)}`;
    const end = closingQuote(text, q);
    // A quote never closed: the file isn't YAML a runner would accept, so nothing is read from it.
    if (end < 0) throw new SyntaxError(`Unclosed quote on line ${at + 1}`);
    const body = text.slice(1, end);
    return { kind: "scalar", line: at + 1, textLine: at + 1, value: q === "'" ? body.replace(/''/g, "'") : unescapeDouble(body) };
  }

  private plain(start: string, ind: number, at: number): YamlScalar {
    const parts = [cutComment(start)];
    // A plain scalar continues on lines indented further than its key, until a comment or a line that isn't.
    while (this.i < this.lines.length) {
      const l = this.lines[this.i];
      if (!l.trim()) {
        const j = this.next(this.i);
        if (j < 0 || indentOf(this.lines[j]) <= ind) break;
        this.i++;
        continue;
      }
      if (indentOf(l) <= ind || /^\s*#/.test(l)) break;
      parts.push(cutComment(l.trim()));
      this.i++;
    }
    return { kind: "scalar", line: at + 1, textLine: at + 1, value: parts.join(" ").trim() };
  }

  /** The next line, as one that continues what began at `ind`, without the space around it. */
  private wrap(ind: number): string {
    const line = this.lines[this.i].trim();
    if (line) this.wrapped.set(this.i, ind + 1);
    this.i++;
    return line;
  }

  private flow(start: string, ind: number, at: number): YamlNode | null {
    let text = cutFlowComment(start);
    while (!balanced(text) && this.i < this.lines.length) text += ` ${cutFlowComment(this.wrap(ind))}`;
    // A bracket never closed: the file isn't YAML a runner would accept, so nothing is read from it.
    if (!balanced(text)) throw new SyntaxError(`Unclosed flow collection on line ${at + 1}`);
    const p = new Flow(text, at + 1);
    return p.node();
  }
}

/** One-line (or joined) flow collections: [a, "b", {c: d}]. */
class Flow {
  private pos = 0;
  private s: string;
  private line: number;
  constructor(s: string, line: number) {
    this.s = s;
    this.line = line;
  }

  node(): YamlNode | null {
    this.space();
    const c = this.s[this.pos];
    if (c === "[") return this.seq();
    if (c === "{") return this.map();
    return this.scalar();
  }

  private space() {
    while (this.pos < this.s.length && /\s/.test(this.s[this.pos])) this.pos++;
  }

  private seq(): YamlSeq {
    this.pos++;
    const out: YamlSeq = { kind: "seq", line: this.line, items: [] };
    for (;;) {
      this.space();
      if (this.pos >= this.s.length) break;
      if (this.s[this.pos] === "]") {
        this.pos++;
        break;
      }
      out.items.push(this.node());
      this.space();
      if (this.s[this.pos] === ",") this.pos++;
    }
    return out;
  }

  private map(): YamlMap {
    this.pos++;
    const out: YamlMap = { kind: "map", line: this.line, entries: [] };
    for (;;) {
      this.space();
      if (this.pos >= this.s.length) break;
      if (this.s[this.pos] === "}") {
        this.pos++;
        break;
      }
      const key = this.scalar(true);
      this.space();
      let value: YamlNode | null = null;
      if (this.s[this.pos] === ":") {
        this.pos++;
        value = this.node();
      }
      out.entries.push({ key: key?.value ?? "", line: this.line, value });
      this.space();
      if (this.s[this.pos] === ",") this.pos++;
    }
    return out;
  }

  private scalar(isKey = false): YamlScalar | null {
    this.space();
    const c = this.s[this.pos];
    if (c === '"' || c === "'") {
      const end = closingQuote(this.s.slice(this.pos), c);
      const body = end < 0 ? this.s.slice(this.pos + 1) : this.s.slice(this.pos + 1, this.pos + end);
      this.pos = end < 0 ? this.s.length : this.pos + end + 1;
      return { kind: "scalar", line: this.line, textLine: this.line, value: c === "'" ? body.replace(/''/g, "'") : unescapeDouble(body) };
    }
    const start = this.pos;
    // An expression's braces belong to the scalar, not to a flow mapping.
    let depth = 0;
    while (this.pos < this.s.length) {
      const ch = this.s[this.pos];
      if (ch === "$" && this.s[this.pos + 1] === "{" && this.s[this.pos + 2] === "{") {
        depth++;
        this.pos += 3;
        continue;
      }
      if (depth && ch === "}" && this.s[this.pos + 1] === "}") {
        depth--;
        this.pos += 2;
        continue;
      }
      if (!depth && (ch === "," || ch === "]" || ch === "}" || (isKey && ch === ":" && /[\s,}]|$/.test(this.s[this.pos + 1] ?? "")))) break;
      this.pos++;
    }
    const value = this.s.slice(start, this.pos).trim();
    if (!value) return null;
    return { kind: "scalar", line: this.line, textLine: this.line, value };
  }
}

/** Where the quote that closes a scalar opened by `text[0]` is, or -1. */
function closingQuote(text: string, q: string): number {
  for (let k = 1; k < text.length; k++) {
    if (q === '"' && text[k] === "\\") {
      k++;
      continue;
    }
    if (text[k] === q) {
      if (q === "'" && text[k + 1] === "'") {
        k++;
        continue;
      }
      return k;
    }
  }
  return -1;
}

/** A plain scalar ends where a comment starts: a # after whitespace. */
const cutComment = (s: string) => s.replace(/\s+#.*$/, "");

/** A comment after a flow collection, outside its quotes. */
function cutFlowComment(s: string): string {
  let q: string | null = null;
  for (let k = 0; k < s.length; k++) {
    const c = s[k];
    if (q) {
      if (c === "\\" && q === '"') k++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === "#" && (k === 0 || /\s/.test(s[k - 1]))) return s.slice(0, k).trimEnd();
  }
  return s;
}

function balanced(s: string): boolean {
  let depth = 0;
  let q: string | null = null;
  for (let k = 0; k < s.length; k++) {
    const c = s[k];
    if (q) {
      if (c === "\\" && q === '"') k++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") depth--;
  }
  return depth <= 0;
}

function unescapeDouble(s: string): string {
  return s.replace(/\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)/g, (_m, e: string) => {
    if (e[0] === "u" || e[0] === "x") return String.fromCharCode(Number.parseInt(e.slice(1), 16));
    return ({ n: "\n", t: "\t", r: "\r", "0": "\0", '"': '"', "\\": "\\", "/": "/", " ": " " } as Record<string, string>)[e] ?? e;
  });
}

/** A mapping's value for `key` (the last one, as YAML readers keep), or null. */
export const yget = (n: YamlNode | null | undefined, key: string): YamlNode | null =>
  n?.kind === "map" ? (n.entries.findLast((e) => e.key === key)?.value ?? null) : null;
/** A scalar's text, or null for anything else. */
export const ytext = (n: YamlNode | null | undefined): string | null => (n?.kind === "scalar" ? n.value : null);
/** A sequence's items, or none. */
export const yitems = (n: YamlNode | null | undefined): (YamlNode | null)[] => (n?.kind === "seq" ? n.items : []);
/** A mapping's entries, or none. */
export const yentries = (n: YamlNode | null | undefined): YamlEntry[] => (n?.kind === "map" ? n.entries : []);
/** Every scalar under a node, depth first, with the line its text starts on. */
export function yscalars(n: YamlNode | null | undefined, out: YamlScalar[] = []): YamlScalar[] {
  if (!n) return out;
  if (n.kind === "scalar") out.push(n);
  else if (n.kind === "seq") for (const i of n.items) yscalars(i, out);
  else for (const e of n.entries) yscalars(e.value, out);
  return out;
}
