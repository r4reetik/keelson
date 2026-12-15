// One CSV cell, the way every export Keelson writes makes it: quoted, with a value that
// a spreadsheet would run as a formula made inert. Shared by the server's exports, the
// SQL data layer's (which a query process or the PostgreSQL engine writes) and the CSVs
// the browser makes from rows a page holds (web/src/lib/csv.ts), so a file reads the
// same whichever wrote it. Portable.

/** A plain number as both engines write one (`-3`, `-2.5`, `-1e+21`): a spreadsheet reads it as a number, never a formula. */
const NUMBER = /^-?(\d+(\.\d*)?|\.\d+)(e[+-]?\d+)?$/i;

export function csvCell(v: unknown): string {
  let s = v == null ? "" : String(v);
  // Neutralize spreadsheet formula injection. A negative number is left as it is: with an apostrophe a
  // spreadsheet takes it for text, and its sums and charts leave it out.
  if (/^[=+\-@\t\r]/.test(s) && !NUMBER.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}
