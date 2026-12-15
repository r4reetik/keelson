// Values between Keelson and PostgreSQL, in text form: each field of a row
// read by its column's type OID, COPY's text encoding for the writer's rows, and arrays
// written as literals for array parameters. Text only: the client never uses the binary
// format.
//
// The text forms read here are the ones the connection's settings fix (wire.ts checks them at startup): DateStyle ISO,
// TimeZone UTC, IntervalStyle iso_8601, extra_float_digits 3. A connection whose settings
// change mid-command is closed before its text is read this way.

import type { LogicalType } from "../../shared/data/types.ts";
import { formatAddress, parseAddress, parseCidr } from "../../shared/cidr.ts";
import type { Cell } from "../project/types.ts";
import type { PgValue } from "./client.ts";

const utf8 = new TextDecoder("utf-8", { fatal: false });

/** One field of a DataRow: null for SQL NULL, else its UTF-8 decoded once and read by the column's type OID. */
export function decodeField(typeOid: number, bytes: Uint8Array | null): PgValue {
  if (bytes === null) return null;
  return decodeText(typeOid, Buffer.isBuffer(bytes) ? bytes.toString("utf8") : utf8.decode(bytes));
}

// Type OIDs (pg_type.h), fixed since PostgreSQL 7.x.
const BOOL = 16;
const BYTEA = 17;
const INT8 = 20;
const INT2 = 21;
const INT4 = 23;
const OID = 26;
const FLOAT4 = 700;
const FLOAT8 = 701;
const TIMESTAMP = 1114;
const TIMESTAMPTZ = 1184;
const NUMERIC = 1700;
const CIDR = 650;
const INET = 869;

/** A one-dimensional array's type OID → its element's (pg_type.typelem), for the element types decodeText reads. */
const ARRAY_ELEMENT: ReadonlyMap<number, number> = new Map([
  [1000, BOOL],
  [1001, BYTEA],
  [1002, 18], // char
  [1003, 19], // name
  [1005, INT2],
  [1007, INT4],
  [1009, 25], // text
  [1014, 1042], // bpchar
  [1015, 1043], // varchar
  [1016, INT8],
  [1021, FLOAT4],
  [1022, FLOAT8],
  [1028, OID],
  [1041, INET],
  [651, CIDR],
  [1182, 1082], // date
  [1115, TIMESTAMP],
  [1185, TIMESTAMPTZ],
  [1187, 1186], // interval
  [1231, NUMERIC],
  [2951, 2950], // uuid
  [199, 114], // json
  [3807, 3802], // jsonb
]);

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const BYTEA_SHOWN = 1024;
const ZERO = 0x30;

/** A field's text read by its type OID: booleans, integers within ±(2^53−1) and floats as
 *  values, timestamps in Keelson's form, bytea as 0x and hex, addresses and ranges in src/shared/cidr.ts's canonical
 *  form, a one-dimensional array of a known type as JSON text, anything else as the text. */
export function decodeText(typeOid: number, text: string): PgValue {
  switch (typeOid) {
    case BOOL:
      return text === "t" ? true : text === "f" ? false : text;
    case INT2:
    case INT4:
    case OID:
      return /^-?\d+$/.test(text) ? Number(text) : text;
    case INT8:
      return int8(text);
    case FLOAT4:
    case FLOAT8:
      return text === "NaN" || text === "Infinity" || text === "-Infinity" ? text : Number(text);
    case NUMERIC:
      return numeric(text);
    case TIMESTAMP:
      return timestamp(text, false);
    case TIMESTAMPTZ:
      return timestamp(text, true);
    case BYTEA:
      return bytea(text);
    case INET:
    case CIDR:
      return canonicalAddress(text);
    default: {
      const element = ARRAY_ELEMENT.get(typeOid);
      return element === undefined ? text : array(element, text);
    }
  }
}

function int8(text: string): PgValue {
  // Fifteen characters, sign included, are always within 2^53: no BigInt needed.
  if (text.length <= 15) return /^-?\d+$/.test(text) ? Number(text) : text;
  if (!/^-?\d+$/.test(text)) return text;
  const n = BigInt(text);
  return n > MAX_SAFE || n < -MAX_SAFE ? text : Number(n);
}

/** A decimal's value as sign, significant digits and exponent, so "1.50" and "1.50000000000000" compare equal. The zeros
 *  at either end are counted a character at a time: a pattern such as /0+$/ tries every zero of a run that stops short
 *  of the end, and numeric's 16,383 digits after the point would make one value cost a query's whole time limit, on a
 *  thread every other request waits for. */
function decimalValue(text: string): string | null {
  const m = /^([+-]?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!m || (!m[2] && !m[3])) return null;
  const digits = m[2] + (m[3] ?? "");
  let lead = 0;
  while (lead < digits.length && digits.charCodeAt(lead) === ZERO) lead++;
  let end = digits.length;
  while (end > lead && digits.charCodeAt(end - 1) === ZERO) end--;
  if (end === lead) return "0";
  return `${m[1] === "-" ? "-" : ""}${digits.slice(lead, end)}e${Number(m[4] ?? 0) + m[2].length - lead}`;
}

function numeric(text: string): PgValue {
  const n = Number(text);
  if (!Number.isFinite(n)) return text;
  const value = decimalValue(text);
  return value !== null && value === decimalValue(n.toPrecision(15)) ? n : text;
}

// With DateStyle ISO and TimeZone UTC: "2026-11-10 12:34:56.123456+00", without the offset for timestamp.
const ISO_TIMESTAMP = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(\+00)?$/;

function timestamp(text: string, zoned: boolean): PgValue {
  const m = ISO_TIMESTAMP.exec(text);
  // infinity, BC dates, years past 9999 and any other offset stay as PostgreSQL printed them.
  if (!m || (m[4] !== undefined) !== zoned) return text;
  return `${m[1]}T${m[2]}.${(m[3] ?? "").padEnd(3, "0").slice(0, 3)}Z`;
}

/**
 * An inet or cidr in the canonical form src/shared/cidr.ts writes, which is what SQLite stores and the pages show.
 * PostgreSQL's own text differs for one kind of value only: an IPv6 address whose first 96 bits are zero and whose
 * seventh group isn't (an IPv4-compatible address, "::a:b", "::102:300/120"), which it writes dotted ("::0.10.0.11",
 * "::1.2.3.0/120"). Its other forms are already canonical (both write "::ffff:192.0.2.1" and "64:ff9b::c000:201"), so
 * only text starting "::" with a dot in it is read again. An inet keeps its prefix and its host bits.
 */
export function canonicalAddress(text: string): string {
  if (!text.startsWith("::") || !text.includes(".")) return text;
  const slash = text.indexOf("/");
  const parsed = parseAddress(slash < 0 ? text : text.slice(0, slash));
  if (!parsed?.v6) return text;
  const formatted = formatAddress(parsed.n, true);
  return slash < 0 ? formatted : `${formatted}${text.slice(slash)}`;
}

function bytea(text: string): PgValue {
  if (!text.startsWith("\\x")) return text;
  const hex = text.slice(2);
  return hex.length > 2 * BYTEA_SHOWN ? `0x${hex.slice(0, 2 * BYTEA_SHOWN)}…` : `0x${hex}`;
}

const COMMA = 0x2c;
const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const OPEN = 0x7b;
const CLOSE = 0x7d;
/** A quoted element's slices are joined this many at a time, and the joined pieces once at the end. */
const JOIN_EVERY = 4096;

/** The elements of a one-dimensional array literal as array_out writes it, or null for anything else (nested arrays,
 *  explicit bounds, a literal that doesn't parse).
 *
 *  An element is taken in slices of the text, never a character at a time: built that way, a long element would hold a
 *  rope node per character (some 35 bytes of heap for each byte received) until something flattened it, and a row just
 *  under the command's byte budget could take the process's whole heap. */
export function parseArrayLiteral(text: string): (string | null)[] | null {
  const last = text.length - 1;
  if (last < 1 || text.charCodeAt(0) !== OPEN || text.charCodeAt(last) !== CLOSE) return null;
  if (last === 1) return [];
  const out: (string | null)[] = [];
  // The first backslash at or after where reading is. It is searched for again only once reading passes it, so a
  // backslash far ahead isn't scanned for anew by every element before it.
  let slash = text.indexOf("\\");
  let i = 1;
  for (;;) {
    if (text.charCodeAt(i) === QUOTE) {
      let start = i + 1;
      let quote = text.indexOf('"', start);
      // Slices between escapes, joined JOIN_EVERY at a time, so that many short ones aren't all held at once either.
      let parts: string[] | null = null;
      let chunks: string[] | null = null;
      for (;;) {
        if (quote < 0 || quote >= last) return null;
        if (slash < 0 || slash > quote) break;
        // A backslash keeps the character after it, whatever it is, as array_in does: the slice before the backslash is
        // taken, and that character starts the next one.
        if (slash + 1 >= last) return null;
        if (slash > start) (parts ??= []).push(text.slice(start, slash));
        start = slash + 1;
        if (quote === start) quote = text.indexOf('"', start + 1);
        slash = text.indexOf("\\", start + 1);
        if (parts !== null && parts.length >= JOIN_EVERY) {
          (chunks ??= []).push(parts.join(""));
          parts = null;
        }
      }
      const tail = text.slice(start, quote);
      if (parts === null && chunks === null) out.push(tail);
      else {
        (parts ??= []).push(tail);
        if (chunks === null) out.push(parts.join(""));
        else {
          chunks.push(parts.join(""));
          out.push(chunks.join(""));
        }
      }
      i = quote + 1;
    } else {
      const start = i;
      while (i < last) {
        const c = text.charCodeAt(i);
        if (c === COMMA) break;
        if (c === OPEN || c === CLOSE || c === QUOTE || c === BACKSLASH) return null;
        i++;
      }
      if (i === start) return null;
      const item = text.slice(start, i);
      out.push(item.length === 4 && item.toUpperCase() === "NULL" ? null : item);
    }
    if (i === last) return out;
    if (text.charCodeAt(i) !== COMMA) return null;
    i++;
  }
}

function array(element: number, text: string): PgValue {
  const items = parseArrayLiteral(text);
  return items === null ? text : JSON.stringify(items.map((item) => (item === null ? null : decodeText(element, item))));
}

// ---- Writing ----

/** COPY's text form of one value: the four characters COPY reads as delimiters or escapes, escaped. */
function escaped(text: string, type: string): string {
  if (text.includes("\0")) throw nulError(type);
  return text.replace(/[\\\t\n\r]/g, (c) => (c === "\\" ? "\\\\" : c === "\t" ? "\\t" : c === "\n" ? "\\n" : "\\r"));
}

const CANONICAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
// ISO 8601 as projectors and platforms write it: a date, or a date and time with an optional fraction and offset. A time
// without an offset is UTC, never the machine's own zone.
const ISO_LIKE = /^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)(Z|[+-]\d{2}(?::?\d{2})?)?)?$/i;

/** A timestamp in Date#toISOString's form, or null when it can't be read or falls outside years 0 to 9999. */
function isoTimestamp(value: Date | string): string | null {
  if (typeof value === "string" && CANONICAL.test(value)) return value;
  const date = typeof value === "string" ? fromIso(value) : value;
  if (date === null || !Number.isFinite(date.getTime())) return null;
  const year = date.getUTCFullYear();
  return year < 0 || year > 9999 ? null : date.toISOString();
}

function fromIso(text: string): Date | null {
  const m = ISO_LIKE.exec(text.trim());
  if (!m) return null;
  const offset = m[3]?.toUpperCase();
  const zone =
    !offset || offset === "Z" ? "Z" : offset.length === 3 ? `${offset}:00` : offset.includes(":") ? offset : `${offset.slice(0, 3)}:${offset.slice(3)}`;
  return new Date(`${m[1]}T${m[2] ?? "00:00:00"}${zone}`);
}

// JSON.stringify writes half of a surrogate pair that stands alone (text cut between the two halves of an emoji) as an
// escape, \ud83d, which jsonb refuses, failing the whole COPY; and it writes a whole pair as it is. So every surrogate
// escape in its text stands alone, and becomes U+FFFD, as Node writes a lone surrogate in a text column. Escapes are read
// from the left, so the second backslash of an escaped backslash never starts one.
const JSON_ESCAPE = /\\(?:u[0-9a-f]{4}|[\s\S])/g;
const SURROGATE_ESCAPE = /^\\ud[89a-f]/;
const wellFormedJson = (text: string): string =>
  text.includes("\\ud") ? text.replace(JSON_ESCAPE, (found) => (SURROGATE_ESCAPE.test(found) ? "\ufffd" : found)) : text;

const nulError = (type: string) => new TypeError(`A ${type} value for PostgreSQL holds U+0000, which PostgreSQL can't store.`);
const kindOf = (value: unknown): string => (Array.isArray(value) ? "array" : value instanceof Date ? "date object" : value === null ? "null" : typeof value);
const wrongKind = (type: string, value: unknown) => new TypeError(`A ${type} value for PostgreSQL can't be a ${kindOf(value)}.`);

/** One value in COPY's text form: NULL as \N, backslash, tab, line feed and carriage return escaped, booleans t and
 *  f, json as its text. Throws on a value holding U+0000, which the writer has already removed (cleanRow). Half of a
 *  surrogate pair standing alone in a string reaches PostgreSQL as U+FFFD, which it can store: Node writes it so in a
 *  text value's UTF-8, and json's text gets it in place of the escape jsonb would refuse. */
export function copyText(type: LogicalType, value: Cell): string {
  if (value === null || value === undefined) return "\\N";
  switch (type) {
    case "text":
      if (typeof value === "string") return escaped(value, type);
      if ((typeof value === "number" && Number.isFinite(value)) || typeof value === "bigint") return String(value);
      throw wrongKind(type, value);
    case "integer":
      if (typeof value === "number" && Number.isSafeInteger(value)) return String(value === 0 ? 0 : value);
      if (typeof value === "bigint") return String(value);
      throw wrongKind(type, value);
    case "real":
      // String() gives the shortest text that reads back as the same double, and NaN and ±Infinity as float8 reads them.
      if (typeof value === "number" || typeof value === "bigint") return String(value);
      throw wrongKind(type, value);
    case "boolean":
      if (value === true || value === 1) return "t";
      if (value === false || value === 0) return "f";
      throw wrongKind(type, value);
    case "timestamp":
    case "date": {
      if (!(value instanceof Date) && typeof value !== "string") throw wrongKind(type, value);
      // The writer's rule: every timestamp in Date#toISOString's form, and one that can't be read is NULL.
      const iso = isoTimestamp(value);
      if (iso === null) return "\\N";
      return type === "date" ? iso.slice(0, 10) : iso;
    }
    case "json": {
      const text = JSON.stringify(value, (key: string, v: unknown) => {
        if (key.includes("\0") || (typeof v === "string" && v.includes("\0"))) throw nulError(type);
        if (typeof v === "bigint") throw new TypeError("A json value for PostgreSQL can't hold a bigint.");
        return v;
      });
      if (text === undefined) throw wrongKind(type, value);
      return escaped(wellFormedJson(text), type);
    }
    case "cidr": {
      if (typeof value !== "string") throw wrongKind(type, value);
      const range = parseCidr(value);
      if (!range) throw new TypeError("A cidr value for PostgreSQL isn't an address range.");
      return range.text;
    }
    case "inet": {
      if (typeof value !== "string") throw wrongKind(type, value);
      const [address, bits, more] = value.trim().split("/");
      const parsed = parseAddress(address);
      const width = parsed?.v6 ? 128 : 32;
      if (!parsed || more !== undefined || (bits !== undefined && (!/^\d{1,3}$/.test(bits) || Number(bits) > width)))
        throw new TypeError("An inet value for PostgreSQL isn't an address.");
      const text = formatAddress(parsed.n, parsed.v6);
      return bits === undefined || Number(bits) === width ? text : `${text}/${Number(bits)}`;
    }
    default:
      throw new TypeError(`copyText doesn't know the type ${String(type)}.`);
  }
}

/** An array literal for an array parameter (runner.ts passes a job's scope and table names so), with every element quoted: {"a","b"}. */
export function textArray(values: readonly (string | number | bigint | null)[]): string {
  const items = values.map((v) => {
    if (v === null) return "NULL";
    const text = String(v);
    if (text.includes("\0")) throw nulError("array element");
    return `"${text.replace(/[\\"]/g, "\\$&")}"`;
  });
  return `{${items.join(",")}}`;
}
