// What a projector's cells become in the data store: every timestamp in one
// form, so text order is time order; dates, addresses and ranges canonical; booleans and
// JSON in SQLite's storage classes. A cell that doesn't fit its column is an error that
// names the table and the column, never the value, since a value can be scanned data.

import type { ColumnDef, TableDef } from "../../shared/data/types.ts";
import { formatAddress, parseAddress, parseCidr } from "../../shared/cidr.ts";
import type { Cell, Row } from "../project/types.ts";
import type { SqlValue } from "./sink.ts";

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

const wrong = (column: ColumnDef, table: string): Error =>
  new Error(`${table}.${column.name} is a ${column.type} column, and a projector gave it something else.`);

/** YYYY-MM-DDTHH:MM:SS.sssZ (UTC), or null when the text or number isn't a time. */
export function normalTimestamp(cell: string | number): string | null {
  if (typeof cell === "string" && ISO.test(cell)) return cell;
  const ms = typeof cell === "number" ? cell : Date.parse(cell);
  if (!Number.isFinite(ms)) return null;
  const date = new Date(ms);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/** YYYY-MM-DD, or null when it isn't a date. A timestamp gives its UTC date. */
export function normalDate(cell: string | number): string | null {
  if (typeof cell === "string" && DAY.test(cell)) return Number.isNaN(Date.parse(`${cell}T00:00:00.000Z`)) ? null : cell;
  const stamp = normalTimestamp(cell);
  return stamp ? stamp.slice(0, 10) : null;
}

/** JSON text; a bigint is written as a number's digits. */
function jsonText(cell: Cell): string {
  return JSON.stringify(cell, (_k, v: unknown) => (typeof v === "bigint" ? (Number.isSafeInteger(Number(v)) ? Number(v) : v.toString()) : v));
}

/** A Cell as SQLite stores it: booleans 1 or 0, json as its text, timestamps and dates as text, cidr and inet
 *  canonical (src/shared/cidr.ts). Throws an Error naming the table and column, never the value, when the cell doesn't fit. */
export function sqliteValue(cell: Cell, column: ColumnDef, table: string): SqlValue {
  const value = cellValue(cell, column, table);
  if (value === null && !column.nullable) throw new Error(`${table}.${column.name} can't be NULL, and a projector left it without a value.`);
  return value;
}

function cellValue(cell: Cell | undefined, column: ColumnDef, table: string): SqlValue {
  if (cell === null || cell === undefined) return null;
  switch (column.type) {
    case "boolean":
      if (typeof cell === "boolean") return cell ? 1 : 0;
      if (cell === 0 || cell === 1) return cell;
      throw wrong(column, table);
    case "integer":
      if (typeof cell === "bigint") return cell;
      if (typeof cell === "number" && Number.isInteger(cell)) return cell;
      if (typeof cell === "boolean") return cell ? 1 : 0;
      throw wrong(column, table);
    case "real":
      if (typeof cell === "number") return Number.isNaN(cell) ? null : cell;
      if (typeof cell === "bigint") return Number(cell);
      throw wrong(column, table);
    case "json":
      return jsonText(cell);
    case "timestamp":
      if (typeof cell === "string" || typeof cell === "number") return normalTimestamp(cell);
      throw wrong(column, table);
    case "date":
      if (typeof cell === "string" || typeof cell === "number") return normalDate(cell);
      throw wrong(column, table);
    case "cidr": {
      if (typeof cell !== "string") throw wrong(column, table);
      return parseCidr(cell)?.text ?? null;
    }
    case "inet": {
      if (typeof cell !== "string") throw wrong(column, table);
      const slash = cell.indexOf("/");
      const address = parseAddress(slash < 0 ? cell : cell.slice(0, slash));
      return address ? formatAddress(address.n, address.v6) : null;
    }
    default:
      if (typeof cell === "string") return cell;
      throw wrong(column, table);
  }
}

/** A stored value back as a Cell (a move copies rows between entities' tables): 1 and 0 as booleans, JSON parsed. */
export function cellOf(value: unknown, column: ColumnDef): Cell {
  if (value === null || value === undefined) return null;
  if (column.type === "boolean") return value === 1 || value === 1n || value === true;
  if (column.type === "json" && typeof value === "string") {
    try {
      return JSON.parse(value) as Cell;
    } catch {
      return null;
    }
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "bigint" || typeof value === "boolean") return value;
  return null;
}

const NUL = "\u0000";

/** Removes U+0000 from a JSON value's strings, keys included; the same value when there is none. */
function cleanJson(value: unknown): unknown {
  if (typeof value === "string") return value.includes(NUL) ? value.replaceAll(NUL, "") : value;
  if (Array.isArray(value)) {
    let out: unknown[] | null = null;
    for (let i = 0; i < value.length; i++) {
      const next = cleanJson(value[i]);
      if (next !== value[i]) {
        out ??= [...value];
        out[i] = next;
      }
    }
    return out ?? value;
  }
  if (value && typeof value === "object") {
    let out: Record<string, unknown> | null = null;
    for (const [k, v] of Object.entries(value)) {
      const key = k.includes(NUL) ? k.replaceAll(NUL, "") : k;
      const next = cleanJson(v);
      if (key !== k || next !== v) {
        out ??= {};
        break;
      }
    }
    if (!out) return value;
    for (const [k, v] of Object.entries(value)) out[k.includes(NUL) ? k.replaceAll(NUL, "") : k] = cleanJson(v);
    return out;
  }
  return value;
}

/** Removes U+0000 from every text and json cell before either sink writes it: neither SQLite's text functions nor
 *  PostgreSQL accept it. Returns the same object when nothing changed. */
export function cleanRow(row: Row, table: TableDef): Row {
  let out: Record<string, Cell> | null = null;
  for (const column of table.columns) {
    const cell = row[column.name];
    if (cell === null || cell === undefined) continue;
    let next: Cell = cell;
    if (column.type === "json") next = cleanJson(cell) as Cell;
    else if (typeof cell === "string" && cell.includes(NUL)) next = cell.replaceAll(NUL, "");
    if (next !== cell) {
      out ??= { ...row };
      out[column.name] = next;
    }
  }
  return out ?? row;
}
